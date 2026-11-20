-- Zoom integration + Live chat + Live events

-- ── Extend live sessions ─────────────────────────────────────────────────────

ALTER TABLE learning_live_sessions
  ADD COLUMN IF NOT EXISTS zoom_meeting_id    TEXT,
  ADD COLUMN IF NOT EXISTS summary            TEXT,
  ADD COLUMN IF NOT EXISTS participants_count INT,
  ADD COLUMN IF NOT EXISTS is_live            BOOLEAN DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS stream_url         TEXT;

-- ── Live chat ────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS learning_chat_messages (
  id           UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  session_id   UUID        REFERENCES learning_live_sessions(id) ON DELETE CASCADE,
  user_id      UUID        REFERENCES auth.users(id) ON DELETE CASCADE,
  display_name TEXT        NOT NULL,
  content      TEXT        NOT NULL,
  type         TEXT        DEFAULT 'message',   -- message | question | announcement
  is_answered  BOOLEAN     DEFAULT FALSE,
  created_at   TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE learning_chat_messages ENABLE ROW LEVEL SECURITY;

CREATE POLICY "auth read chat"
  ON learning_chat_messages FOR SELECT TO authenticated USING (TRUE);

CREATE POLICY "own chat insert"
  ON learning_chat_messages FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid());

CREATE POLICY "service chat"
  ON learning_chat_messages FOR ALL TO service_role
  USING (TRUE) WITH CHECK (TRUE);

-- ── Enable Supabase Realtime ──────────────────────────────────────────────────

ALTER PUBLICATION supabase_realtime ADD TABLE learning_chat_messages;
ALTER PUBLICATION supabase_realtime ADD TABLE learning_live_sessions;

-- ── Wire Session 1 to today's Zoom meeting ───────────────────────────────────

UPDATE learning_live_sessions
  SET zoom_meeting_id = '86406461275'
  WHERE id = 'c55c82f0-6605-4393-9953-99b635353bc3';
