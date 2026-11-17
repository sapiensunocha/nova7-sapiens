-- ============================================================
-- STEP 1: Paste this entire file into Supabase SQL Editor
-- Dashboard → SQL Editor → New Query → Paste → Run
-- ============================================================

-- ── Tables ──────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS learning_paths (
  id          UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  title       TEXT        NOT NULL,
  description TEXT,
  provider    TEXT,
  level       TEXT        DEFAULT 'Intermediate',
  color       TEXT        DEFAULT '#F59E0B',
  icon        TEXT        DEFAULT NULL,
  updated_at  TIMESTAMPTZ DEFAULT NOW(),
  published   BOOLEAN     DEFAULT TRUE,
  created_at  TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS learning_courses (
  id          UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  path_id     UUID        REFERENCES learning_paths(id) ON DELETE CASCADE,
  title       TEXT        NOT NULL,
  description TEXT,
  level       TEXT        DEFAULT 'Intermediate',
  color       TEXT        DEFAULT '#F59E0B',
  icon        TEXT        DEFAULT NULL,
  sort_order  INT         DEFAULT 0,
  published   BOOLEAN     DEFAULT TRUE,
  created_at  TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS learning_lessons (
  id          UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  course_id   UUID        REFERENCES learning_courses(id) ON DELETE CASCADE,
  title       TEXT        NOT NULL,
  content     TEXT,
  duration    TEXT        DEFAULT '5 min',
  sort_order  INT         DEFAULT 0,
  published   BOOLEAN     DEFAULT TRUE,
  created_at  TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS learning_progress (
  id           UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id      UUID        REFERENCES auth.users(id) ON DELETE CASCADE,
  lesson_id    UUID        REFERENCES learning_lessons(id) ON DELETE CASCADE,
  completed_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(user_id, lesson_id)
);

CREATE TABLE IF NOT EXISTS learning_notes (
  id         UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id    UUID        REFERENCES auth.users(id) ON DELETE CASCADE,
  lesson_id  UUID        REFERENCES learning_lessons(id) ON DELETE CASCADE,
  content    TEXT        DEFAULT '',
  updated_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(user_id, lesson_id)
);

CREATE TABLE IF NOT EXISTS learning_live_sessions (
  id             UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  title          TEXT        NOT NULL,
  description    TEXT,
  host           TEXT,
  scheduled_at   TIMESTAMPTZ,
  zoom_url       TEXT,
  status         TEXT        DEFAULT 'upcoming',
  recording_url  TEXT,
  color          TEXT        DEFAULT '#F59E0B',
  icon           TEXT        DEFAULT NULL,
  created_at     TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS learning_quiz_questions (
  id         UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  path_id    UUID        REFERENCES learning_paths(id) ON DELETE CASCADE,
  question   TEXT        NOT NULL,
  options    JSONB       NOT NULL,
  answer     INT         NOT NULL,
  sort_order INT         DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS learning_reviews (
  id          UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id     UUID        REFERENCES auth.users(id) ON DELETE CASCADE,
  course_id   UUID        REFERENCES learning_courses(id) ON DELETE CASCADE,
  stars       INT         CHECK (stars BETWEEN 1 AND 5),
  review_text TEXT,
  created_at  TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(user_id, course_id)
);

-- ── RLS policies ─────────────────────────────────────────────

ALTER TABLE learning_paths           ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_courses         ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_lessons         ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_live_sessions   ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_quiz_questions  ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_progress        ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_notes           ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_reviews         ENABLE ROW LEVEL SECURITY;

CREATE POLICY "auth read paths"    ON learning_paths          FOR SELECT TO authenticated USING (published = TRUE);
CREATE POLICY "auth read courses"  ON learning_courses        FOR SELECT TO authenticated USING (published = TRUE);
CREATE POLICY "auth read lessons"  ON learning_lessons        FOR SELECT TO authenticated USING (published = TRUE);
CREATE POLICY "auth read sessions" ON learning_live_sessions  FOR SELECT TO authenticated USING (TRUE);
CREATE POLICY "auth read quiz"     ON learning_quiz_questions FOR SELECT TO authenticated USING (TRUE);
CREATE POLICY "auth read reviews"  ON learning_reviews        FOR SELECT TO authenticated USING (TRUE);

CREATE POLICY "own progress" ON learning_progress FOR ALL TO authenticated
  USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

CREATE POLICY "own notes" ON learning_notes FOR ALL TO authenticated
  USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

CREATE POLICY "own review insert" ON learning_reviews FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid());

CREATE POLICY "own review update" ON learning_reviews FOR UPDATE TO authenticated
  USING (user_id = auth.uid());

-- ── Service role bypass (for seed script) ────────────────────
CREATE POLICY "service insert paths"    ON learning_paths          FOR INSERT TO service_role WITH CHECK (TRUE);
CREATE POLICY "service insert courses"  ON learning_courses        FOR INSERT TO service_role WITH CHECK (TRUE);
CREATE POLICY "service insert lessons"  ON learning_lessons        FOR INSERT TO service_role WITH CHECK (TRUE);
CREATE POLICY "service insert sessions" ON learning_live_sessions  FOR INSERT TO service_role WITH CHECK (TRUE);
CREATE POLICY "service insert quiz"     ON learning_quiz_questions FOR INSERT TO service_role WITH CHECK (TRUE);
CREATE POLICY "service select all"      ON learning_paths          FOR SELECT TO service_role USING (TRUE);
CREATE POLICY "service select courses"  ON learning_courses        FOR SELECT TO service_role USING (TRUE);
CREATE POLICY "service select lessons"  ON learning_lessons        FOR SELECT TO service_role USING (TRUE);
CREATE POLICY "service select quiz"     ON learning_quiz_questions FOR SELECT TO service_role USING (TRUE);
