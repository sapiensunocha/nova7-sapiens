-- PIN-gated function for SurveyDashboard — callable by anon (no login required)
-- PIN is checked server-side; SECURITY DEFINER grants access to auth tables
CREATE OR REPLACE FUNCTION get_survey_responses_by_pin(p_pin TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF p_pin IS DISTINCT FROM '2231' THEN
    RETURN jsonb_build_object('error', 'invalid_pin');
  END IF;

  RETURN COALESCE(
    (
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
    ),
    '[]'::jsonb
  );
END;
$$;

GRANT EXECUTE ON FUNCTION get_survey_responses_by_pin(TEXT) TO anon, authenticated;
