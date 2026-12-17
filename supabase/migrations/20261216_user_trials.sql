-- Track 14-day free trial start per user
CREATE TABLE IF NOT EXISTS user_trials (
    email            text        PRIMARY KEY,
    trial_started_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS user_trials_email_idx ON user_trials (email);
