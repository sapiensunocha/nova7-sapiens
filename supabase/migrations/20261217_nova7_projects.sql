-- NOVA7 Projects Table
-- Persistent project workspace for exploration intelligence
-- Created: 2026-12-17

CREATE TABLE IF NOT EXISTS nova7_projects (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         TEXT NOT NULL,
    name            TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted         BOOLEAN NOT NULL DEFAULT false,
    deleted_at      TIMESTAMPTZ,

    -- Geometry
    geometry        JSONB,
    centroid        JSONB,
    area_km2        NUMERIC(12,4),

    -- Configuration
    commodities     JSONB NOT NULL DEFAULT '[]'::jsonb,
    notes           TEXT DEFAULT '',

    -- Enriched context (auto-populated on create/update)
    geo_context         JSONB,
    commodity_tiers     JSONB DEFAULT '{}'::jsonb,

    -- Analysis
    analysis_status     TEXT NOT NULL DEFAULT 'pending'
                        CHECK (analysis_status IN ('pending','running','complete','failed')),
    analysis_version    INTEGER NOT NULL DEFAULT 0,
    analysis_lock_at    TIMESTAMPTZ,
    analysis_lock_id    TEXT,
    analysis_error      TEXT,

    -- Results (versioned — latest is last element)
    scan_results        JSONB NOT NULL DEFAULT '[]'::jsonb,
    ml_results          JSONB,
    targets             JSONB NOT NULL DEFAULT '[]'::jsonb,
    maps                JSONB NOT NULL DEFAULT '{}'::jsonb,
    reports             JSONB NOT NULL DEFAULT '[]'::jsonb,
    historical_records  JSONB NOT NULL DEFAULT '[]'::jsonb
);

-- Indexes
CREATE INDEX IF NOT EXISTS nova7_projects_user_id_idx
    ON nova7_projects(user_id) WHERE NOT deleted;

CREATE INDEX IF NOT EXISTS nova7_projects_updated_idx
    ON nova7_projects(updated_at DESC) WHERE NOT deleted;

CREATE INDEX IF NOT EXISTS nova7_projects_status_idx
    ON nova7_projects(analysis_status) WHERE NOT deleted;

-- Soft-delete trigger
CREATE OR REPLACE FUNCTION nova7_projects_soft_delete()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.deleted AND NOT OLD.deleted THEN
        NEW.deleted_at := now();
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS nova7_projects_soft_delete_trig ON nova7_projects;
CREATE TRIGGER nova7_projects_soft_delete_trig
    BEFORE UPDATE ON nova7_projects
    FOR EACH ROW EXECUTE FUNCTION nova7_projects_soft_delete();

-- Row-Level Security
ALTER TABLE nova7_projects ENABLE ROW LEVEL SECURITY;

-- Users can only access their own projects
CREATE POLICY nova7_projects_own_policy ON nova7_projects
    USING (user_id = auth.uid()::text);

-- Service role bypass (backend service account)
CREATE POLICY nova7_projects_service_policy ON nova7_projects
    TO service_role
    USING (true)
    WITH CHECK (true);

-- Lock acquisition function (prevents duplicate analyses)
CREATE OR REPLACE FUNCTION nova7_acquire_analysis_lock(
    p_project_id UUID,
    p_lock_id    TEXT,
    p_timeout_s  INTEGER DEFAULT 300
)
RETURNS BOOLEAN LANGUAGE plpgsql AS $$
DECLARE
    v_lock_at TIMESTAMPTZ;
    v_status  TEXT;
BEGIN
    SELECT analysis_lock_at, analysis_status
      INTO v_lock_at, v_status
      FROM nova7_projects
     WHERE id = p_project_id AND NOT deleted;

    IF NOT FOUND THEN RETURN FALSE; END IF;

    -- Already running and lock is recent
    IF v_status = 'running' AND v_lock_at IS NOT NULL
       AND (now() - v_lock_at) < make_interval(secs => p_timeout_s) THEN
        RETURN FALSE;
    END IF;

    UPDATE nova7_projects
       SET analysis_status   = 'running',
           analysis_lock_at  = now(),
           analysis_lock_id  = p_lock_id,
           updated_at        = now()
     WHERE id = p_project_id;
    RETURN TRUE;
END;
$$;
