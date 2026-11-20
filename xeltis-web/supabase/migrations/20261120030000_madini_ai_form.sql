-- MADINI AI Design Form — one submission per group, real-time enabled

CREATE TABLE IF NOT EXISTS madini_ai_design_forms (
  id                 UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  group_id           INT         NOT NULL CHECK (group_id BETWEEN 1 AND 6),
  group_name         TEXT        NOT NULL,
  group_leader       TEXT,
  participant_count  INT,
  main_task          TEXT,
  task_difficulties  TEXT[]      DEFAULT '{}',
  time_spent         TEXT,
  assistant_name     TEXT,
  functionalities    TEXT[]      DEFAULT '{}',
  specific_task      TEXT,
  document_types     TEXT[]      DEFAULT '{}',
  has_confidential   TEXT,
  access_level       TEXT,
  expected_results   TEXT[]      DEFAULT '{}',
  time_saved         TEXT,
  success_criteria   TEXT,
  importance         TEXT,
  has_example        TEXT,
  assistant_vision   TEXT,
  submitted_at       TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(group_id)
);

ALTER TABLE madini_ai_design_forms ENABLE ROW LEVEL SECURITY;

CREATE POLICY "public read madini forms"
  ON madini_ai_design_forms FOR SELECT TO anon, authenticated USING (TRUE);

CREATE POLICY "public insert madini forms"
  ON madini_ai_design_forms FOR INSERT TO anon, authenticated
  WITH CHECK (TRUE);

CREATE POLICY "public upsert madini forms"
  ON madini_ai_design_forms FOR UPDATE TO anon, authenticated
  USING (TRUE) WITH CHECK (TRUE);

ALTER PUBLICATION supabase_realtime ADD TABLE madini_ai_design_forms;
