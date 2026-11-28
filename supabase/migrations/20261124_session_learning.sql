-- ══════════════════════════════════════════════════════════════
-- MADINI session learning: sections, exercises, per-session quiz
-- ══════════════════════════════════════════════════════════════

-- 1. Session sections (video modules per session)
CREATE TABLE IF NOT EXISTS learning_session_sections (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id  UUID REFERENCES learning_live_sessions(id) ON DELETE CASCADE,
  sort_order  INT  DEFAULT 0,
  title       TEXT NOT NULL,
  content     TEXT,
  video_url   TEXT,
  duration_min INT DEFAULT 15,
  created_at  TIMESTAMPTZ DEFAULT NOW()
);

-- 2. Online exercises
CREATE TABLE IF NOT EXISTS learning_exercises (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id  UUID REFERENCES learning_live_sessions(id) ON DELETE CASCADE,
  sort_order  INT  DEFAULT 0,
  title       TEXT NOT NULL,
  description TEXT,
  type        TEXT DEFAULT 'practical',
  instructions TEXT,
  fields      JSONB,
  created_at  TIMESTAMPTZ DEFAULT NOW()
);

-- 3. Exercise submissions
CREATE TABLE IF NOT EXISTS learning_exercise_submissions (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  exercise_id UUID REFERENCES learning_exercises(id) ON DELETE CASCADE,
  user_id     UUID REFERENCES auth.users(id),
  answers     JSONB,
  submitted_at TIMESTAMPTZ DEFAULT NOW()
);

-- 4. Add session_id + explanation to quiz questions
ALTER TABLE learning_quiz_questions
  ADD COLUMN IF NOT EXISTS session_id  UUID REFERENCES learning_live_sessions(id),
  ADD COLUMN IF NOT EXISTS explanation TEXT;

-- 5. Add presentation_url to live sessions
ALTER TABLE learning_live_sessions
  ADD COLUMN IF NOT EXISTS presentation_url TEXT;

-- ── RLS ──
ALTER TABLE learning_session_sections      ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_exercises             ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_exercise_submissions  ENABLE ROW LEVEL SECURITY;

CREATE POLICY "auth read sections"    ON learning_session_sections     FOR SELECT TO authenticated USING (TRUE);
CREATE POLICY "service sections"      ON learning_session_sections     FOR ALL    TO service_role  USING (TRUE);

CREATE POLICY "auth read exercises"   ON learning_exercises            FOR SELECT TO authenticated USING (TRUE);
CREATE POLICY "service exercises"     ON learning_exercises            FOR ALL    TO service_role  USING (TRUE);

CREATE POLICY "own submissions"       ON learning_exercise_submissions FOR ALL    TO authenticated
  USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
CREATE POLICY "service submissions"   ON learning_exercise_submissions FOR ALL    TO service_role  USING (TRUE);
