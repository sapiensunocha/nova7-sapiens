-- Learning platform — phase 2 features
-- Video, bookmarks, discussions, instructors, badges, user skills

-- ── Extend existing tables ───────────────────────────────────────────────────

ALTER TABLE learning_lessons
  ADD COLUMN IF NOT EXISTS video_url TEXT;

ALTER TABLE learning_courses
  ADD COLUMN IF NOT EXISTS skills       TEXT[]  DEFAULT '{}',
  ADD COLUMN IF NOT EXISTS instructor_id UUID;

-- ── Instructors ───────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS learning_instructors (
  id           UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  name         TEXT        NOT NULL,
  title        TEXT,
  bio          TEXT,
  avatar_url   TEXT,
  linkedin_url TEXT,
  created_at   TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE learning_courses
  ADD CONSTRAINT fk_course_instructor
  FOREIGN KEY (instructor_id) REFERENCES learning_instructors(id) ON DELETE SET NULL;

-- ── Bookmarks ─────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS learning_bookmarks (
  id         UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id    UUID        REFERENCES auth.users(id) ON DELETE CASCADE,
  course_id  UUID        REFERENCES learning_courses(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(user_id, course_id)
);

-- ── Discussions (one thread per lesson) ───────────────────────────────────────

CREATE TABLE IF NOT EXISTS learning_discussions (
  id         UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  lesson_id  UUID        REFERENCES learning_lessons(id) ON DELETE CASCADE,
  user_id    UUID        REFERENCES auth.users(id) ON DELETE CASCADE,
  content    TEXT        NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS learning_discussion_replies (
  id              UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  discussion_id   UUID        REFERENCES learning_discussions(id) ON DELETE CASCADE,
  user_id         UUID        REFERENCES auth.users(id) ON DELETE CASCADE,
  content         TEXT        NOT NULL,
  created_at      TIMESTAMPTZ DEFAULT NOW()
);

-- ── Badges (one per course, auto-awarded on 100% completion) ─────────────────

CREATE TABLE IF NOT EXISTS learning_badges (
  id          UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  course_id   UUID        REFERENCES learning_courses(id) ON DELETE CASCADE,
  title       TEXT        NOT NULL,
  description TEXT,
  color       TEXT        DEFAULT '#F59E0B',
  created_at  TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS learning_user_badges (
  id        UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id   UUID        REFERENCES auth.users(id) ON DELETE CASCADE,
  badge_id  UUID        REFERENCES learning_badges(id) ON DELETE CASCADE,
  earned_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(user_id, badge_id)
);

-- ── User skill levels (derived from course completions) ──────────────────────

CREATE TABLE IF NOT EXISTS learning_user_skills (
  id         UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id    UUID        REFERENCES auth.users(id) ON DELETE CASCADE,
  skill_name TEXT        NOT NULL,
  level      INT         DEFAULT 0 CHECK (level BETWEEN 0 AND 100),
  updated_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(user_id, skill_name)
);

-- ── RLS ───────────────────────────────────────────────────────────────────────

ALTER TABLE learning_instructors        ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_bookmarks          ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_discussions        ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_discussion_replies ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_badges             ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_user_badges        ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_user_skills        ENABLE ROW LEVEL SECURITY;

CREATE POLICY "auth read instructors"
  ON learning_instructors FOR SELECT TO authenticated USING (TRUE);

CREATE POLICY "auth read badges"
  ON learning_badges FOR SELECT TO authenticated USING (TRUE);

CREATE POLICY "auth read discussions"
  ON learning_discussions FOR SELECT TO authenticated USING (TRUE);

CREATE POLICY "auth read replies"
  ON learning_discussion_replies FOR SELECT TO authenticated USING (TRUE);

CREATE POLICY "own bookmarks"
  ON learning_bookmarks FOR ALL TO authenticated
  USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

CREATE POLICY "own discussions insert"
  ON learning_discussions FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid());

CREATE POLICY "own discussions update"
  ON learning_discussions FOR UPDATE TO authenticated
  USING (user_id = auth.uid());

CREATE POLICY "own replies insert"
  ON learning_discussion_replies FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid());

CREATE POLICY "own user badges"
  ON learning_user_badges FOR ALL TO authenticated
  USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

CREATE POLICY "own skills"
  ON learning_user_skills FOR ALL TO authenticated
  USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

-- Service role
CREATE POLICY "service insert instructors" ON learning_instructors FOR INSERT TO service_role WITH CHECK (TRUE);
CREATE POLICY "service select instructors" ON learning_instructors FOR SELECT TO service_role USING (TRUE);
CREATE POLICY "service insert badges"      ON learning_badges      FOR INSERT TO service_role WITH CHECK (TRUE);
CREATE POLICY "service select badges"      ON learning_badges      FOR SELECT TO service_role USING (TRUE);
CREATE POLICY "service insert courses ext" ON learning_courses     FOR INSERT TO service_role WITH CHECK (TRUE);
CREATE POLICY "service update courses"     ON learning_courses     FOR UPDATE TO service_role USING (TRUE);
CREATE POLICY "service insert lessons ext" ON learning_lessons     FOR INSERT TO service_role WITH CHECK (TRUE);
CREATE POLICY "service update lessons"     ON learning_lessons     FOR UPDATE TO service_role USING (TRUE);
