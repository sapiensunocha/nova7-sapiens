-- Admin-only function: returns all survey responses + display names
-- Only works when called by Sapiens (c2860a26-7b07-43b5-9d5c-5b6b58ebacd1)
CREATE OR REPLACE FUNCTION get_all_survey_responses_admin()
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_caller UUID;
BEGIN
  v_caller := auth.uid();

  IF v_caller IS NULL OR v_caller::text != 'c2860a26-7b07-43b5-9d5c-5b6b58ebacd1' THEN
    RETURN jsonb_build_object('error', 'unauthorized');
  END IF;

  RETURN (
    SELECT jsonb_agg(
      jsonb_build_object(
        'user_id',      r.user_id,
        'submitted_at', r.submitted_at,
        'answers',      r.answers,
        'display_name', COALESCE(upe.display_name, u.email)
      ) ORDER BY r.submitted_at
    )
    FROM learning_end_survey_responses r
    JOIN auth.users u ON u.id = r.user_id
    LEFT JOIN user_profiles_extended upe ON upe.id = r.user_id
  );
END;
$$;

GRANT EXECUTE ON FUNCTION get_all_survey_responses_admin() TO authenticated;
