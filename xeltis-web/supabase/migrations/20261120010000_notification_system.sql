-- Full notification system: dedup tracking + general subscribers

-- ── Track sent reminders (prevents duplicates) ───────────────────────────────
CREATE TABLE IF NOT EXISTS learning_reminder_sent (
  id            UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  session_id    UUID        REFERENCES learning_live_sessions(id) ON DELETE CASCADE,
  email         TEXT        NOT NULL,
  reminder_type TEXT        NOT NULL,  -- '24h','6h','5h','4h','3h','2h','1h','recap','activity_<type>'
  sent_at       TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(session_id, email, reminder_type)
);
ALTER TABLE learning_reminder_sent ENABLE ROW LEVEL SECURITY;
CREATE POLICY "service reminder_sent" ON learning_reminder_sent FOR ALL TO service_role
  USING (TRUE) WITH CHECK (TRUE);

-- ── General notification subscribers ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS learning_notification_subscribers (
  id              UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id         UUID        REFERENCES auth.users(id) ON DELETE CASCADE,
  email           TEXT        NOT NULL UNIQUE,
  name            TEXT,
  notify_sessions BOOLEAN     DEFAULT TRUE,
  notify_courses  BOOLEAN     DEFAULT TRUE,
  notify_docs     BOOLEAN     DEFAULT TRUE,
  notify_recap    BOOLEAN     DEFAULT TRUE,
  created_at      TIMESTAMPTZ DEFAULT NOW()
);
ALTER TABLE learning_notification_subscribers ENABLE ROW LEVEL SECURITY;
CREATE POLICY "own notif sub" ON learning_notification_subscribers
  FOR ALL TO authenticated USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
CREATE POLICY "service notif sub" ON learning_notification_subscribers
  FOR ALL TO service_role USING (TRUE) WITH CHECK (TRUE);

-- ── Auto-subscribe reminder registrants as general subscribers ────────────────
CREATE OR REPLACE FUNCTION sync_reminder_to_subscriber()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  INSERT INTO learning_notification_subscribers (user_id, email, name)
  VALUES (NEW.user_id, NEW.email, NEW.name)
  ON CONFLICT (email) DO NOTHING;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_sync_subscriber ON learning_session_reminders;
CREATE TRIGGER trg_sync_subscriber
  AFTER INSERT ON learning_session_reminders
  FOR EACH ROW EXECUTE FUNCTION sync_reminder_to_subscriber();

-- ── Seed all existing reminder registrants as subscribers ─────────────────────
INSERT INTO learning_notification_subscribers (user_id, email, name)
SELECT DISTINCT user_id, email, name FROM learning_session_reminders
ON CONFLICT (email) DO NOTHING;
