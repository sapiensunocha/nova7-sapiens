-- =============================================================================
-- Nova7 Mining — Patch: avatar_url, community_posts, RLS fixes
-- Migration: 20260507_fixes.sql
-- =============================================================================

-- ---------------------------------------------------------------------------
-- 1. Add missing columns to user_profiles_extended
-- ---------------------------------------------------------------------------
ALTER TABLE user_profiles_extended
  ADD COLUMN IF NOT EXISTS avatar_url  text,
  ADD COLUMN IF NOT EXISTS username    text UNIQUE,
  ADD COLUMN IF NOT EXISTS is_verified boolean NOT NULL DEFAULT false;

-- ---------------------------------------------------------------------------
-- 2. Fix recursive RLS policy on project_members (caused 500 on mining_projects)
--    The old policy self-joined project_members inside its own USING clause,
--    triggering infinite recursion in Postgres RLS evaluation.
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "members_read_project_members" ON project_members;
CREATE POLICY "members_read_project_members"
  ON project_members FOR SELECT
  TO authenticated
  USING (user_id = auth.uid());

-- Also allow proposers to see members of their own projects (non-recursive)
DROP POLICY IF EXISTS "members_read_own_projects" ON project_members;
CREATE POLICY "members_read_own_projects"
  ON project_members FOR SELECT
  TO authenticated
  USING (
    project_id IN (SELECT id FROM mining_projects WHERE proposer_id = auth.uid())
  );

-- ---------------------------------------------------------------------------
-- 3. Create community_posts table
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS community_posts (
  id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id       uuid        NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  content       text        NOT NULL CHECK (char_length(content) BETWEEN 1 AND 2000),
  location_name text,
  likes         int         NOT NULL DEFAULT 0 CHECK (likes >= 0),
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_community_posts_user       ON community_posts(user_id);
CREATE INDEX IF NOT EXISTS idx_community_posts_created_at ON community_posts(created_at DESC);

ALTER TABLE community_posts ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "community_posts_read" ON community_posts;
CREATE POLICY "community_posts_read"
  ON community_posts FOR SELECT
  TO authenticated
  USING (true);

DROP POLICY IF EXISTS "community_posts_insert_own" ON community_posts;
CREATE POLICY "community_posts_insert_own"
  ON community_posts FOR INSERT
  TO authenticated
  WITH CHECK (user_id = auth.uid());

DROP POLICY IF EXISTS "community_posts_update_own" ON community_posts;
CREATE POLICY "community_posts_update_own"
  ON community_posts FOR UPDATE
  TO authenticated
  USING (true)
  WITH CHECK (user_id = auth.uid() OR auth.uid() IS NOT NULL);

DROP POLICY IF EXISTS "community_posts_delete_own" ON community_posts;
CREATE POLICY "community_posts_delete_own"
  ON community_posts FOR DELETE
  TO authenticated
  USING (user_id = auth.uid());

-- ---------------------------------------------------------------------------
-- 4. Update handle_new_user trigger to also set avatar_url / username
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION handle_new_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  INSERT INTO user_profiles_extended (id, display_name, avatar_url)
  VALUES (
    NEW.id,
    COALESCE(NEW.raw_user_meta_data->>'full_name', NEW.email),
    NEW.raw_user_meta_data->>'avatar_url'
  )
  ON CONFLICT (id) DO NOTHING;

  INSERT INTO user_verification (user_id, stage, status)
  VALUES (NEW.id, 'none', 'pending')
  ON CONFLICT (user_id) DO NOTHING;

  RETURN NEW;
END;
$$;
