-- =============================================================================
-- XELTIS STANDARD — 20-Pillar Compliance Schema
-- Migration: 20261211_xeltis_standard.sql
-- =============================================================================

-- ── xeltis_projects ───────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS xeltis_projects (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL,
    coordinates     JSONB,
    mineral_target  TEXT,
    deposit_type    TEXT,
    current_stage   TEXT NOT NULL DEFAULT 'PROSPECTING',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by      TEXT NOT NULL DEFAULT 'system',
    CONSTRAINT xeltis_projects_stage_check CHECK (
        current_stage IN (
            'PROSPECTING','TARGET_GENERATION','PRELIMINARY_ASSESSMENT',
            'DESKTOP_STUDY','FIELD_RECONNAISSANCE','GEOPHYSICAL_SURVEY',
            'GEOCHEMICAL_SURVEY','GEOLOGICAL_MAPPING','DRILLING_PROGRAM',
            'SAMPLE_ANALYSIS','RESOURCE_ESTIMATION','SCOPING_STUDY',
            'PEA','PREFEASIBILITY','FEASIBILITY','PERMITTING',
            'CONSTRUCTION','COMMISSIONING','PRODUCTION','CLOSURE'
        )
    )
);

CREATE INDEX IF NOT EXISTS idx_xeltis_projects_stage   ON xeltis_projects (current_stage);
CREATE INDEX IF NOT EXISTS idx_xeltis_projects_created ON xeltis_projects (created_at DESC);

-- ── xeltis_workflow_history ───────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS xeltis_workflow_history (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id  UUID NOT NULL REFERENCES xeltis_projects(id) ON DELETE CASCADE,
    from_stage  TEXT,
    to_stage    TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'IN_PROGRESS',
    changed_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    changed_by  TEXT NOT NULL DEFAULT 'system',
    notes       TEXT,
    CONSTRAINT xeltis_workflow_status_check CHECK (
        status IN (
            'PENDING','IN_PROGRESS','BLOCKED','AWAITING_EVIDENCE',
            'AWAITING_PROFESSIONAL_REVIEW','PROFESSIONAL_REVIEW_PASSED',
            'PROFESSIONAL_REVIEW_FAILED','AWAITING_REGULATORY_APPROVAL',
            'REGULATORY_APPROVED','REGULATORY_REJECTED','COMPLETED',
            'SUPERSEDED','ARCHIVED'
        )
    )
);

CREATE INDEX IF NOT EXISTS idx_xeltis_wf_project  ON xeltis_workflow_history (project_id);
CREATE INDEX IF NOT EXISTS idx_xeltis_wf_changed  ON xeltis_workflow_history (changed_at DESC);

-- ── xeltis_evidence ───────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS xeltis_evidence (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id          UUID NOT NULL REFERENCES xeltis_projects(id) ON DELETE CASCADE,
    evidence_type       TEXT NOT NULL,
    submitted_by        TEXT NOT NULL DEFAULT 'system',
    submitted_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    file_hash           TEXT NOT NULL,
    file_url            TEXT,
    verification_status TEXT NOT NULL DEFAULT 'PENDING',
    verified_by         TEXT,
    metadata            JSONB,
    CONSTRAINT xeltis_evidence_type_check CHECK (
        evidence_type IN (
            'FIELD_SAMPLE','DRILL_CORE','ASSAY_CERTIFICATE','SURVEY_REPORT',
            'QUALIFIED_PERSON_REPORT','REGULATORY_PERMIT','COMMUNITY_CONSENT',
            'ESG_ASSESSMENT','CHAIN_OF_CUSTODY','SATELLITE_SCAN','THIRD_PARTY_AUDIT'
        )
    ),
    CONSTRAINT xeltis_evidence_status_check CHECK (
        verification_status IN ('PENDING','VERIFIED','REJECTED')
    )
);

CREATE INDEX IF NOT EXISTS idx_xeltis_ev_project  ON xeltis_evidence (project_id);
CREATE INDEX IF NOT EXISTS idx_xeltis_ev_type     ON xeltis_evidence (evidence_type);
CREATE INDEX IF NOT EXISTS idx_xeltis_ev_status   ON xeltis_evidence (verification_status);
CREATE INDEX IF NOT EXISTS idx_xeltis_ev_hash     ON xeltis_evidence (file_hash);

-- ── xeltis_assurance_reviews ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS xeltis_assurance_reviews (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id              UUID NOT NULL REFERENCES xeltis_projects(id) ON DELETE CASCADE,
    qp_name                 TEXT NOT NULL,
    qp_credentials          TEXT,
    qp_organization         TEXT,
    qp_registration_number  TEXT,
    qp_jurisdiction         TEXT,
    review_type             TEXT NOT NULL,
    review_date             DATE NOT NULL DEFAULT CURRENT_DATE,
    sign_off_status         TEXT NOT NULL DEFAULT 'PENDING',
    limitations             TEXT,
    certificate_hash        TEXT,
    metadata                JSONB,
    CONSTRAINT xeltis_ar_review_type_check CHECK (
        review_type IN ('TECHNICAL','RESOURCE_ESTIMATE','FINANCIAL','ESG')
    ),
    CONSTRAINT xeltis_ar_signoff_check CHECK (
        sign_off_status IN ('PENDING','APPROVED','CONDITIONAL','REJECTED')
    )
);

CREATE INDEX IF NOT EXISTS idx_xeltis_ar_project    ON xeltis_assurance_reviews (project_id);
CREATE INDEX IF NOT EXISTS idx_xeltis_ar_type       ON xeltis_assurance_reviews (review_type);
CREATE INDEX IF NOT EXISTS idx_xeltis_ar_status     ON xeltis_assurance_reviews (sign_off_status);
CREATE INDEX IF NOT EXISTS idx_xeltis_ar_cert_hash  ON xeltis_assurance_reviews (certificate_hash);

-- ── xeltis_standard_assessments ───────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS xeltis_standard_assessments (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL REFERENCES xeltis_projects(id) ON DELETE CASCADE,
    scan_id         TEXT,
    pillar_scores   JSONB NOT NULL DEFAULT '{}',
    overall_score   NUMERIC(5,2),
    assessed_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    assessed_by     TEXT NOT NULL DEFAULT 'system'
);

CREATE INDEX IF NOT EXISTS idx_xeltis_sa_project    ON xeltis_standard_assessments (project_id);
CREATE INDEX IF NOT EXISTS idx_xeltis_sa_scan       ON xeltis_standard_assessments (scan_id);
CREATE INDEX IF NOT EXISTS idx_xeltis_sa_assessed   ON xeltis_standard_assessments (assessed_at DESC);

-- ── Row-Level Security (RLS) ──────────────────────────────────────────────────
-- Enable RLS — service role key bypasses; adjust per your auth scheme.

ALTER TABLE xeltis_projects               ENABLE ROW LEVEL SECURITY;
ALTER TABLE xeltis_workflow_history       ENABLE ROW LEVEL SECURITY;
ALTER TABLE xeltis_evidence               ENABLE ROW LEVEL SECURITY;
ALTER TABLE xeltis_assurance_reviews      ENABLE ROW LEVEL SECURITY;
ALTER TABLE xeltis_standard_assessments   ENABLE ROW LEVEL SECURITY;

-- Allow service role full access (backend uses service role key)
CREATE POLICY IF NOT EXISTS "service_role_all_xeltis_projects"
    ON xeltis_projects FOR ALL TO service_role USING (true) WITH CHECK (true);

CREATE POLICY IF NOT EXISTS "service_role_all_xeltis_workflow_history"
    ON xeltis_workflow_history FOR ALL TO service_role USING (true) WITH CHECK (true);

CREATE POLICY IF NOT EXISTS "service_role_all_xeltis_evidence"
    ON xeltis_evidence FOR ALL TO service_role USING (true) WITH CHECK (true);

CREATE POLICY IF NOT EXISTS "service_role_all_xeltis_assurance_reviews"
    ON xeltis_assurance_reviews FOR ALL TO service_role USING (true) WITH CHECK (true);

CREATE POLICY IF NOT EXISTS "service_role_all_xeltis_standard_assessments"
    ON xeltis_standard_assessments FOR ALL TO service_role USING (true) WITH CHECK (true);

-- =============================================================================
-- END OF MIGRATION
-- =============================================================================
