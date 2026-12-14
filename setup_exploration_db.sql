-- ============================================================
-- Xeltis Exploration Workflow — Minimal SQL Migration
-- Run this in Supabase SQL Editor (once only)
-- Only creates tables that DO NOT already exist
-- Uses existing: project_stages, project_documents, geological_archives
-- ============================================================

-- ── 1. DRILL HOLES ────────────────────────────────────────────────────────────
-- Needs its own table (FK chain: hole → logs → assays for QAQC)
CREATE TABLE IF NOT EXISTS drill_holes (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id      uuid REFERENCES mining_projects(id) ON DELETE CASCADE,
  hole_id         text NOT NULL,
  drill_type      text NOT NULL CHECK (drill_type IN ('rab','rc','diamond','air_core','auger')),
  date_started    date,
  date_completed  date,
  contractor      text,
  collar_lat      numeric NOT NULL,
  collar_lng      numeric NOT NULL,
  collar_elev_m   numeric,
  azimuth_deg     numeric,
  dip_deg         numeric,
  total_depth_m   numeric,
  core_size       text CHECK (core_size IN ('HQ','NQ','BQ','AQ', NULL)),
  avg_recovery_pct numeric,
  created_at      timestamptz DEFAULT now()
);

-- ── 2. DRILL LOGS (lithology intervals per hole) ──────────────────────────────
CREATE TABLE IF NOT EXISTS drill_logs (
  id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  hole_id                 uuid REFERENCES drill_holes(id) ON DELETE CASCADE,
  from_m                  numeric NOT NULL,
  to_m                    numeric NOT NULL,
  lithology               text,
  alteration_type         text,
  alteration_intensity    text CHECK (alteration_intensity IN ('weak','moderate','strong','pervasive', NULL)),
  mineralisation_type     text,
  mineralisation_intensity text CHECK (mineralisation_intensity IN ('trace','weak','moderate','strong','massive', NULL)),
  structure_notes         text,
  recovery_pct            numeric,
  rqd_pct                 numeric,
  notes                   text
);

-- ── 3. ASSAY RESULTS (drill + surface) ────────────────────────────────────────
CREATE TABLE IF NOT EXISTS assay_results (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id    uuid REFERENCES mining_projects(id) ON DELETE CASCADE,
  sample_id     text NOT NULL,
  sample_source text NOT NULL CHECK (sample_source IN ('drill','surface')),
  hole_id       uuid REFERENCES drill_holes(id),
  from_m        numeric,
  to_m          numeric,
  lab_name      text,
  date_reported date,
  method        text,
  elements      jsonb NOT NULL DEFAULT '[]',
  batch_id      text,
  qaqc_type     text CHECK (qaqc_type IN ('standard','blank','crm','dup_field','dup_pulp','umpire', NULL)),
  qaqc_pass     boolean,
  created_at    timestamptz DEFAULT now()
);

-- ── 4. QAQC BATCHES ───────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS qaqc_batches (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id      uuid REFERENCES mining_projects(id) ON DELETE CASCADE,
  batch_id        text NOT NULL,
  lab_name        text,
  date_submitted  date,
  sample_count    integer DEFAULT 0,
  blank_count     integer DEFAULT 0,
  crm_count       integer DEFAULT 0,
  duplicate_count integer DEFAULT 0,
  umpire_count    integer DEFAULT 0,
  status          text DEFAULT 'pending' CHECK (status IN ('pending','pass','fail','review')),
  failures        jsonb DEFAULT '[]',
  created_at      timestamptz DEFAULT now()
);

-- ── 5. RESOURCE ESTIMATES ─────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS resource_estimates (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id      uuid REFERENCES mining_projects(id) ON DELETE CASCADE,
  version         integer DEFAULT 1,
  estimation_date date,
  estimated_by    text,
  method          text CHECK (method IN ('idw','ordinary_kriging','indicator_kriging','nn','simulation')),
  domain          text,
  block_size_xyz  text,
  variogram_params jsonb DEFAULT '{}',
  cutoff_grade    numeric,
  grade_unit      text,
  measured_t      numeric,
  measured_grade  numeric,
  indicated_t     numeric,
  indicated_grade numeric,
  inferred_t      numeric,
  inferred_grade  numeric,
  swath_plot_url  text,
  validation_notes text,
  cp_name         text,
  cp_credentials  text,
  cp_signed_at    date,
  report_url      text,
  created_at      timestamptz DEFAULT now()
);

-- ── PERFORMANCE INDEXES ───────────────────────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_drill_holes_project ON drill_holes(project_id);
CREATE INDEX IF NOT EXISTS idx_drill_logs_hole ON drill_logs(hole_id);
CREATE INDEX IF NOT EXISTS idx_assay_results_project ON assay_results(project_id);
CREATE INDEX IF NOT EXISTS idx_assay_results_hole ON assay_results(hole_id);
CREATE INDEX IF NOT EXISTS idx_assay_results_batch ON assay_results(batch_id);
CREATE INDEX IF NOT EXISTS idx_qaqc_batches_project ON qaqc_batches(project_id);
CREATE INDEX IF NOT EXISTS idx_resource_estimates_project ON resource_estimates(project_id);

-- ── ROW LEVEL SECURITY ────────────────────────────────────────────────────────
ALTER TABLE drill_holes       ENABLE ROW LEVEL SECURITY;
ALTER TABLE drill_logs        ENABLE ROW LEVEL SECURITY;
ALTER TABLE assay_results     ENABLE ROW LEVEL SECURITY;
ALTER TABLE qaqc_batches      ENABLE ROW LEVEL SECURITY;
ALTER TABLE resource_estimates ENABLE ROW LEVEL SECURITY;

-- Users can read/write their own project data
CREATE POLICY "Users manage own drill_holes"       ON drill_holes       FOR ALL USING (project_id IN (SELECT id FROM mining_projects WHERE proposer_id = auth.uid()));
CREATE POLICY "Users manage own drill_logs"        ON drill_logs        FOR ALL USING (hole_id IN (SELECT id FROM drill_holes WHERE project_id IN (SELECT id FROM mining_projects WHERE proposer_id = auth.uid())));
CREATE POLICY "Users manage own assay_results"     ON assay_results     FOR ALL USING (project_id IN (SELECT id FROM mining_projects WHERE proposer_id = auth.uid()));
CREATE POLICY "Users manage own qaqc_batches"      ON qaqc_batches      FOR ALL USING (project_id IN (SELECT id FROM mining_projects WHERE proposer_id = auth.uid()));
CREATE POLICY "Users manage own resource_estimates" ON resource_estimates FOR ALL USING (project_id IN (SELECT id FROM mining_projects WHERE proposer_id = auth.uid()));

-- ── EXISTING TABLES: add project_id to geological_archives if missing ─────────
-- geological_archives already exists. Add project_id FK if not there yet.
DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_name='geological_archives' AND column_name='project_id'
  ) THEN
    ALTER TABLE geological_archives ADD COLUMN project_id uuid REFERENCES mining_projects(id);
    ALTER TABLE geological_archives ADD COLUMN extraction_status text DEFAULT 'complete';
    ALTER TABLE geological_archives ADD COLUMN doc_type text DEFAULT 'historical';
    ALTER TABLE geological_archives ADD COLUMN source text;
    ALTER TABLE geological_archives ADD COLUMN author text;
    ALTER TABLE geological_archives ADD COLUMN year integer;
    ALTER TABLE geological_archives ADD COLUMN uploaded_by uuid;
  END IF;
END $$;

-- ── NOTE ON SCAN RESULTS ──────────────────────────────────────────────────────
-- Scans are stored in holistic_discoveries (not scan_records).
-- gold.py save_scan must write to holistic_discoveries. See fix in gold.py.
-- Quota uses scan_credits (not scan_quota). See fix in gold.py.
