-- Zoom integration: auto-recording, transcripts, AI summaries

ALTER TABLE learning_live_sessions
  ADD COLUMN IF NOT EXISTS zoom_meeting_id   TEXT,
  ADD COLUMN IF NOT EXISTS summary           TEXT,
  ADD COLUMN IF NOT EXISTS participants_count INT;

-- Session 1 (today) — meeting ID from Zoom invite
UPDATE learning_live_sessions
  SET zoom_meeting_id = '86406461275'
  WHERE id = 'c55c82f0-6605-4393-9953-99b635353bc3';
