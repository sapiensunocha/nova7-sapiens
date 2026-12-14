-- Public survey RPC functions for SurveyPublic.jsx
-- All three functions are SECURITY DEFINER so anon users can call them without auth

-- 1. Look up a participant by email and return their survey + cert status
CREATE OR REPLACE FUNCTION get_survey_status_by_email(p_email TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_user_id   UUID;
  v_full_name TEXT;
  v_survey    RECORD;
  v_cert      RECORD;
  v_has_resp  BOOLEAN := FALSE;
BEGIN
  -- Resolve user
  SELECT u.id,
         COALESCE(upe.display_name, u.raw_user_meta_data->>'display_name', split_part(u.email,'@',1))
  INTO   v_user_id, v_full_name
  FROM   auth.users u
  LEFT JOIN user_profiles_extended upe ON upe.id = u.id
  WHERE  lower(u.email) = lower(p_email)
  LIMIT  1;

  IF v_user_id IS NULL THEN
    RETURN jsonb_build_object('error', 'email_not_found');
  END IF;

  -- Published survey
  SELECT id, title, description, questions
  INTO   v_survey
  FROM   learning_end_surveys
  WHERE  published = TRUE
  LIMIT  1;

  -- Already responded?
  SELECT EXISTS(
    SELECT 1 FROM learning_end_survey_responses
    WHERE  user_id = v_user_id AND survey_id = v_survey.id
  ) INTO v_has_resp;

  -- Existing certificate
  SELECT cert_number, issued_at
  INTO   v_cert
  FROM   learning_certificates
  WHERE  user_id = v_user_id
  LIMIT  1;

  RETURN jsonb_build_object(
    'full_name',        v_full_name,
    'survey',           jsonb_build_object(
                          'id',          v_survey.id,
                          'title',       v_survey.title,
                          'description', v_survey.description,
                          'questions',   v_survey.questions
                        ),
    'has_filled_survey', v_has_resp,
    'certificate',      CASE
                          WHEN v_cert.cert_number IS NOT NULL
                          THEN jsonb_build_object(
                                 'cert_number', v_cert.cert_number,
                                 'issued_at',   v_cert.issued_at
                               )
                          ELSE NULL
                        END
  );
END;
$$;

-- 2. Submit answers and issue (or return existing) certificate
CREATE OR REPLACE FUNCTION submit_survey_by_email(
  p_email     TEXT,
  p_survey_id UUID,
  p_answers   JSONB
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_user_id    UUID;
  v_cert_num   TEXT;
  v_issued_at  TIMESTAMPTZ;
BEGIN
  SELECT id INTO v_user_id
  FROM   auth.users
  WHERE  lower(email) = lower(p_email)
  LIMIT  1;

  IF v_user_id IS NULL THEN
    RETURN jsonb_build_object('error', 'email_not_found');
  END IF;

  -- Upsert response
  INSERT INTO learning_end_survey_responses (survey_id, user_id, answers)
  VALUES (p_survey_id, v_user_id, p_answers)
  ON CONFLICT (user_id, survey_id) DO UPDATE SET answers = EXCLUDED.answers;

  -- Get or create certificate
  SELECT cert_number, issued_at
  INTO   v_cert_num, v_issued_at
  FROM   learning_certificates
  WHERE  user_id = v_user_id
  LIMIT  1;

  IF v_cert_num IS NULL THEN
    v_cert_num := 'XELTIS-LEARN-' || floor(extract(epoch from now()) * 1000)::bigint::text;
    INSERT INTO learning_certificates (user_id, path_id, survey_id, cert_number)
    VALUES (v_user_id, NULL, p_survey_id, v_cert_num)
    RETURNING issued_at INTO v_issued_at;
  END IF;

  RETURN jsonb_build_object(
    'cert_number', v_cert_num,
    'issued_at',   v_issued_at
  );
END;
$$;

-- 3. Live results for a survey (aggregate answers from all respondents)
CREATE OR REPLACE FUNCTION get_survey_live_results(p_survey_id UUID)
RETURNS JSONB
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT jsonb_build_object(
    'total',        COUNT(*),
    'answers_list', COALESCE(jsonb_agg(answers ORDER BY submitted_at), '[]'::jsonb)
  )
  FROM learning_end_survey_responses
  WHERE survey_id = p_survey_id;
$$;

-- Grant to anon so public survey page can call without login
GRANT EXECUTE ON FUNCTION get_survey_status_by_email(TEXT)         TO anon, authenticated;
GRANT EXECUTE ON FUNCTION submit_survey_by_email(TEXT, UUID, JSONB) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION get_survey_live_results(UUID)             TO anon, authenticated;
