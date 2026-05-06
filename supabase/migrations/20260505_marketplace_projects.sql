-- =============================================================================
-- Nova7 Mining — Marketplace, Blockchain, Verification & Mining Projects
-- Migration: 20260505_marketplace_projects.sql
-- JORC 2012 compliant 14-stage project lifecycle
-- =============================================================================

-- ---------------------------------------------------------------------------
-- EXTENSIONS
-- ---------------------------------------------------------------------------
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ---------------------------------------------------------------------------
-- SEQUENCES
-- ---------------------------------------------------------------------------
CREATE SEQUENCE IF NOT EXISTS blockchain_block_seq
  START WITH 1
  INCREMENT BY 1
  NO MAXVALUE
  CACHE 1;

-- ---------------------------------------------------------------------------
-- HELPER FUNCTIONS
-- ---------------------------------------------------------------------------

-- Returns the next block number from the sequence
CREATE OR REPLACE FUNCTION get_next_block_number()
RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
AS $$
  SELECT nextval('blockchain_block_seq');
$$;

-- Calculates transport allocation: 12% of total, capped, minimum 0
CREATE OR REPLACE FUNCTION calculate_transport_allocation(total_value numeric)
RETURNS numeric
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT GREATEST(0, LEAST(total_value * 0.12, total_value - 500));
$$;

-- Automatically update updated_at columns on row modification
CREATE OR REPLACE FUNCTION trigger_set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;

-- =============================================================================
-- USER PROFILES & VERIFICATION
-- =============================================================================

-- ---------------------------------------------------------------------------
-- user_profiles_extended
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_profiles_extended (
  id                  uuid        PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  role                text        NOT NULL DEFAULT 'user'
                                  CHECK (role IN ('user', 'delivery_agent', 'superuser')),
  display_name        text,
  bio                 text,
  location_name       text,
  lat                 numeric,
  lng                 numeric,
  minerals_specialty  text[]      DEFAULT '{}',
  rating_avg          numeric     NOT NULL DEFAULT 0,
  total_reviews       int         NOT NULL DEFAULT 0,
  total_sales         int         NOT NULL DEFAULT 0,
  total_purchases     int         NOT NULL DEFAULT 0,
  is_seller           boolean     NOT NULL DEFAULT false,
  stripe_account_id   text,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TRIGGER set_updated_at_user_profiles_extended
  BEFORE UPDATE ON user_profiles_extended
  FOR EACH ROW EXECUTE FUNCTION trigger_set_updated_at();

-- ---------------------------------------------------------------------------
-- user_verification
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_verification (
  id                  uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id             uuid        NOT NULL UNIQUE REFERENCES auth.users(id) ON DELETE CASCADE,
  stage               text        NOT NULL DEFAULT 'none'
                                  CHECK (stage IN ('none', 'email', 'identity', 'professional', 'location', 'verified_plus')),
  identity_doc_url    text,
  professional_doc_url text,
  notes               text,
  reviewed_by         uuid        REFERENCES auth.users(id),
  reviewed_at         timestamptz,
  status              text        NOT NULL DEFAULT 'pending'
                                  CHECK (status IN ('pending', 'approved', 'rejected')),
  created_at          timestamptz NOT NULL DEFAULT now()
);

-- =============================================================================
-- MARKETPLACE
-- =============================================================================

-- ---------------------------------------------------------------------------
-- marketplace_listings
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS marketplace_listings (
  id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  seller_id       uuid        NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  title           text        NOT NULL,
  description     text,
  mineral_type    text        NOT NULL,
  quantity        numeric     NOT NULL CHECK (quantity > 0),
  unit            text        NOT NULL CHECK (unit IN ('kg', 'ton', 'gram', 'oz')),
  price_per_unit  numeric     NOT NULL CHECK (price_per_unit >= 0),
  currency        text        NOT NULL DEFAULT 'USD',
  location_name   text,
  lat             numeric,
  lng             numeric,
  images          text[]      DEFAULT '{}',
  status          text        NOT NULL DEFAULT 'active'
                              CHECK (status IN ('active', 'sold', 'pending', 'suspended')),
  verified        boolean     NOT NULL DEFAULT false,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_marketplace_listings_seller     ON marketplace_listings(seller_id);
CREATE INDEX IF NOT EXISTS idx_marketplace_listings_status     ON marketplace_listings(status);
CREATE INDEX IF NOT EXISTS idx_marketplace_listings_mineral    ON marketplace_listings(mineral_type);

CREATE TRIGGER set_updated_at_marketplace_listings
  BEFORE UPDATE ON marketplace_listings
  FOR EACH ROW EXECUTE FUNCTION trigger_set_updated_at();

-- ---------------------------------------------------------------------------
-- marketplace_orders
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS marketplace_orders (
  id                        uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  listing_id                uuid        NOT NULL REFERENCES marketplace_listings(id),
  buyer_id                  uuid        NOT NULL REFERENCES auth.users(id),
  seller_id                 uuid        NOT NULL REFERENCES auth.users(id),
  quantity                  numeric     NOT NULL CHECK (quantity > 0),
  total_price               numeric     NOT NULL CHECK (total_price >= 0),
  transport_allocation      numeric     NOT NULL DEFAULT 0 CHECK (transport_allocation >= 0),
  stripe_payment_intent_id  text,
  stripe_status             text,
  status                    text        NOT NULL DEFAULT 'pending_payment'
                                        CHECK (status IN (
                                          'pending_payment', 'escrowed', 'delivery_assigned',
                                          'in_transit', 'delivered', 'completed',
                                          'disputed', 'refunded'
                                        )),
  delivery_provider_id      uuid        REFERENCES auth.users(id),
  created_at                timestamptz NOT NULL DEFAULT now(),
  completed_at              timestamptz
);

CREATE INDEX IF NOT EXISTS idx_marketplace_orders_buyer    ON marketplace_orders(buyer_id);
CREATE INDEX IF NOT EXISTS idx_marketplace_orders_seller   ON marketplace_orders(seller_id);
CREATE INDEX IF NOT EXISTS idx_marketplace_orders_listing  ON marketplace_orders(listing_id);
CREATE INDEX IF NOT EXISTS idx_marketplace_orders_status   ON marketplace_orders(status);

-- ---------------------------------------------------------------------------
-- marketplace_reviews
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS marketplace_reviews (
  id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  order_id     uuid        NOT NULL REFERENCES marketplace_orders(id),
  reviewer_id  uuid        NOT NULL REFERENCES auth.users(id),
  reviewed_id  uuid        NOT NULL REFERENCES auth.users(id),
  rating       int         NOT NULL CHECK (rating BETWEEN 1 AND 5),
  comment      text,
  type         text        NOT NULL CHECK (type IN ('seller', 'buyer', 'delivery')),
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_marketplace_reviews_order      ON marketplace_reviews(order_id);
CREATE INDEX IF NOT EXISTS idx_marketplace_reviews_reviewer   ON marketplace_reviews(reviewer_id);
CREATE INDEX IF NOT EXISTS idx_marketplace_reviews_reviewed   ON marketplace_reviews(reviewed_id);

-- ---------------------------------------------------------------------------
-- delivery_bids
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS delivery_bids (
  id                  uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  order_id            uuid        NOT NULL REFERENCES marketplace_orders(id),
  bidder_id           uuid        NOT NULL REFERENCES auth.users(id),
  proposed_price      numeric     NOT NULL CHECK (proposed_price >= 0),
  estimated_days      int         NOT NULL CHECK (estimated_days > 0),
  route_description   text,
  status              text        NOT NULL DEFAULT 'pending'
                                  CHECK (status IN ('pending', 'accepted', 'rejected')),
  created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_delivery_bids_order   ON delivery_bids(order_id);
CREATE INDEX IF NOT EXISTS idx_delivery_bids_bidder  ON delivery_bids(bidder_id);

-- =============================================================================
-- BLOCKCHAIN
-- =============================================================================

-- ---------------------------------------------------------------------------
-- blockchain_blocks
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS blockchain_blocks (
  id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  block_number  bigint      NOT NULL UNIQUE DEFAULT get_next_block_number(),
  block_hash    text        NOT NULL UNIQUE,
  prev_hash     text        NOT NULL,
  block_type    text        NOT NULL
                            CHECK (block_type IN (
                              'ORDER_CREATED',
                              'PAYMENT_ESCROWED',
                              'DELIVERY_BID_ACCEPTED',
                              'DELIVERY_PICKUP',
                              'DELIVERY_CHECKPOINT',
                              'DELIVERY_COMPLETE',
                              'FUNDS_RELEASED',
                              'PROJECT_STAGE',
                              'COMPLIANCE_CHECK',
                              'CERTIFICATE_ISSUED'
                            )),
  entity_id     uuid        NOT NULL,
  entity_type   text        NOT NULL CHECK (entity_type IN ('order', 'project', 'stage')),
  data_json     jsonb       NOT NULL DEFAULT '{}',
  verified_by   uuid        REFERENCES auth.users(id),
  verified_at   timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_blockchain_blocks_entity      ON blockchain_blocks(entity_id);
CREATE INDEX IF NOT EXISTS idx_blockchain_blocks_block_type  ON blockchain_blocks(block_type);
CREATE INDEX IF NOT EXISTS idx_blockchain_blocks_block_num   ON blockchain_blocks(block_number);

-- ---------------------------------------------------------------------------
-- marketplace_contracts
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS marketplace_contracts (
  id                    uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  order_id              uuid        NOT NULL UNIQUE REFERENCES marketplace_orders(id),
  buyer_id              uuid        NOT NULL REFERENCES auth.users(id),
  seller_id             uuid        NOT NULL REFERENCES auth.users(id),
  delivery_provider_id  uuid        REFERENCES auth.users(id),
  mineral_type          text        NOT NULL,
  quantity              numeric     NOT NULL CHECK (quantity > 0),
  unit                  text        NOT NULL,
  price_per_unit        numeric     NOT NULL CHECK (price_per_unit >= 0),
  total_value           numeric     NOT NULL CHECK (total_value >= 0),
  transport_allocation  numeric     NOT NULL DEFAULT 0,
  escrow_amount         numeric     NOT NULL DEFAULT 0,
  terms_hash            text        NOT NULL,
  status                text        NOT NULL DEFAULT 'active'
                                    CHECK (status IN ('active', 'completed', 'disputed', 'refunded')),
  dispute_reason        text,
  dispute_raised_at     timestamptz,
  auto_release_at       timestamptz,
  created_at            timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_marketplace_contracts_order   ON marketplace_contracts(order_id);
CREATE INDEX IF NOT EXISTS idx_marketplace_contracts_buyer   ON marketplace_contracts(buyer_id);
CREATE INDEX IF NOT EXISTS idx_marketplace_contracts_seller  ON marketplace_contracts(seller_id);
CREATE INDEX IF NOT EXISTS idx_marketplace_contracts_status  ON marketplace_contracts(status);

-- =============================================================================
-- MINING PROJECTS (JORC 2012 — 14-stage cycle)
-- =============================================================================

-- ---------------------------------------------------------------------------
-- mining_projects
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS mining_projects (
  id                uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  proposer_id       uuid        NOT NULL REFERENCES auth.users(id),
  title             text        NOT NULL,
  description       text,
  scan_id           uuid,       -- nullable link to user_scans if that table exists
  location_name     text,
  lat               numeric,
  lng               numeric,
  mineral_type      text        NOT NULL,
  area_hectares     numeric     CHECK (area_hectares > 0),
  status            text        NOT NULL DEFAULT 'proposed'
                                CHECK (status IN (
                                  'proposed', 'under_review', 'approved',
                                  'in_progress', 'completed', 'rejected'
                                )),
  validator_id      uuid        REFERENCES auth.users(id),
  validation_notes  text,
  current_stage     int         NOT NULL DEFAULT 1 CHECK (current_stage BETWEEN 1 AND 14),
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_mining_projects_proposer ON mining_projects(proposer_id);
CREATE INDEX IF NOT EXISTS idx_mining_projects_status   ON mining_projects(status);
CREATE INDEX IF NOT EXISTS idx_mining_projects_mineral  ON mining_projects(mineral_type);

CREATE TRIGGER set_updated_at_mining_projects
  BEFORE UPDATE ON mining_projects
  FOR EACH ROW EXECUTE FUNCTION trigger_set_updated_at();

-- ---------------------------------------------------------------------------
-- project_members
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS project_members (
  id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id  uuid        NOT NULL REFERENCES mining_projects(id) ON DELETE CASCADE,
  user_id     uuid        NOT NULL REFERENCES auth.users(id),
  role        text        NOT NULL
              CHECK (role IN ('lead', 'geologist', 'analyst', 'investor', 'observer')),
  joined_at   timestamptz NOT NULL DEFAULT now(),
  invited_by  uuid        REFERENCES auth.users(id),
  UNIQUE (project_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_project_members_project ON project_members(project_id);
CREATE INDEX IF NOT EXISTS idx_project_members_user    ON project_members(user_id);

-- ---------------------------------------------------------------------------
-- project_stages
-- Stage types in JORC 2012 order (1-14)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS project_stages (
  id                  uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id          uuid        NOT NULL REFERENCES mining_projects(id) ON DELETE CASCADE,
  stage_number        int         NOT NULL CHECK (stage_number BETWEEN 1 AND 14),
  stage_type          text        NOT NULL
                                  CHECK (stage_type IN (
                                    'EXPLORATION_TARGET',
                                    'INITIAL_SURVEY',
                                    'SAMPLING_DESIGN',
                                    'FIELD_SAMPLING',
                                    'CHEMICAL_ANALYSIS',
                                    'RESOURCE_ESTIMATION',
                                    'PREFEASIBILITY',
                                    'ENVIRONMENTAL_IMPACT',
                                    'PERMITTING',
                                    'RESERVE_DECLARATION',
                                    'MINE_PLAN',
                                    'FIRST_EXTRACTION',
                                    'PROCESSING',
                                    'COMMERCIAL_SALE'
                                  )),
  title               text        NOT NULL,
  description         text,
  status              text        NOT NULL DEFAULT 'locked'
                                  CHECK (status IN (
                                    'locked', 'in_progress', 'pending_validation',
                                    'validated', 'rejected'
                                  )),
  data_json           jsonb       NOT NULL DEFAULT '{}',
  blockchain_block_id uuid        REFERENCES blockchain_blocks(id),
  requires_superuser  boolean     NOT NULL DEFAULT false,
  validated_by        uuid        REFERENCES auth.users(id),
  validated_at        timestamptz,
  documents           text[]      DEFAULT '{}',
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (project_id, stage_number)
);

CREATE INDEX IF NOT EXISTS idx_project_stages_project ON project_stages(project_id);
CREATE INDEX IF NOT EXISTS idx_project_stages_status  ON project_stages(status);

CREATE TRIGGER set_updated_at_project_stages
  BEFORE UPDATE ON project_stages
  FOR EACH ROW EXECUTE FUNCTION trigger_set_updated_at();

-- ---------------------------------------------------------------------------
-- project_documents
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS project_documents (
  id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id   uuid        NOT NULL REFERENCES mining_projects(id) ON DELETE CASCADE,
  stage_id     uuid        REFERENCES project_stages(id),
  doc_type     text        NOT NULL,
  title        text        NOT NULL,
  url          text        NOT NULL,
  uploaded_by  uuid        NOT NULL REFERENCES auth.users(id),
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_project_documents_project ON project_documents(project_id);
CREATE INDEX IF NOT EXISTS idx_project_documents_stage   ON project_documents(stage_id);

-- =============================================================================
-- ROW LEVEL SECURITY POLICIES
-- =============================================================================

-- ---------------------------------------------------------------------------
-- Enable RLS on all tables
-- ---------------------------------------------------------------------------
ALTER TABLE user_profiles_extended    ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_verification         ENABLE ROW LEVEL SECURITY;
ALTER TABLE marketplace_listings      ENABLE ROW LEVEL SECURITY;
ALTER TABLE marketplace_orders        ENABLE ROW LEVEL SECURITY;
ALTER TABLE marketplace_reviews       ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery_bids             ENABLE ROW LEVEL SECURITY;
ALTER TABLE blockchain_blocks         ENABLE ROW LEVEL SECURITY;
ALTER TABLE marketplace_contracts           ENABLE ROW LEVEL SECURITY;
ALTER TABLE mining_projects           ENABLE ROW LEVEL SECURITY;
ALTER TABLE project_members           ENABLE ROW LEVEL SECURITY;
ALTER TABLE project_stages            ENABLE ROW LEVEL SECURITY;
ALTER TABLE project_documents         ENABLE ROW LEVEL SECURITY;

-- ---------------------------------------------------------------------------
-- user_profiles_extended
-- All authenticated users read; user updates own
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "profiles_read_authenticated" ON user_profiles_extended;
CREATE POLICY "profiles_read_authenticated"
  ON user_profiles_extended FOR SELECT
  TO authenticated
  USING (true);

DROP POLICY IF EXISTS "profiles_update_own" ON user_profiles_extended;
CREATE POLICY "profiles_update_own"
  ON user_profiles_extended FOR UPDATE
  TO authenticated
  USING (id = auth.uid())
  WITH CHECK (id = auth.uid());

DROP POLICY IF EXISTS "profiles_insert_own" ON user_profiles_extended;
CREATE POLICY "profiles_insert_own"
  ON user_profiles_extended FOR INSERT
  TO authenticated
  WITH CHECK (id = auth.uid());

-- ---------------------------------------------------------------------------
-- user_verification
-- User reads own; service role can do everything (bypass RLS)
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "verification_read_own" ON user_verification;
CREATE POLICY "verification_read_own"
  ON user_verification FOR SELECT
  TO authenticated
  USING (user_id = auth.uid());

DROP POLICY IF EXISTS "verification_insert_own" ON user_verification;
CREATE POLICY "verification_insert_own"
  ON user_verification FOR INSERT
  TO authenticated
  WITH CHECK (user_id = auth.uid());

-- Service role bypasses RLS by default in Supabase; no additional policy needed

-- ---------------------------------------------------------------------------
-- marketplace_listings
-- Anyone authenticated reads active ones; seller inserts/updates own
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "listings_read_active" ON marketplace_listings;
CREATE POLICY "listings_read_active"
  ON marketplace_listings FOR SELECT
  TO authenticated
  USING (status = 'active' OR seller_id = auth.uid());

DROP POLICY IF EXISTS "listings_insert_own" ON marketplace_listings;
CREATE POLICY "listings_insert_own"
  ON marketplace_listings FOR INSERT
  TO authenticated
  WITH CHECK (seller_id = auth.uid());

DROP POLICY IF EXISTS "listings_update_own" ON marketplace_listings;
CREATE POLICY "listings_update_own"
  ON marketplace_listings FOR UPDATE
  TO authenticated
  USING (seller_id = auth.uid())
  WITH CHECK (seller_id = auth.uid());

-- ---------------------------------------------------------------------------
-- marketplace_orders
-- Buyer and seller can read their own; buyer inserts; service role updates status
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "orders_read_parties" ON marketplace_orders;
CREATE POLICY "orders_read_parties"
  ON marketplace_orders FOR SELECT
  TO authenticated
  USING (buyer_id = auth.uid() OR seller_id = auth.uid() OR delivery_provider_id = auth.uid());

DROP POLICY IF EXISTS "orders_insert_buyer" ON marketplace_orders;
CREATE POLICY "orders_insert_buyer"
  ON marketplace_orders FOR INSERT
  TO authenticated
  WITH CHECK (buyer_id = auth.uid());

-- Status updates are performed by the service role (backend) which bypasses RLS
-- Delivery provider can also read orders assigned to them (covered by SELECT policy above)

-- ---------------------------------------------------------------------------
-- marketplace_reviews
-- Parties to an order can read; reviewer inserts their own
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "reviews_read_authenticated" ON marketplace_reviews;
CREATE POLICY "reviews_read_authenticated"
  ON marketplace_reviews FOR SELECT
  TO authenticated
  USING (true);

DROP POLICY IF EXISTS "reviews_insert_reviewer" ON marketplace_reviews;
CREATE POLICY "reviews_insert_reviewer"
  ON marketplace_reviews FOR INSERT
  TO authenticated
  WITH CHECK (reviewer_id = auth.uid());

-- ---------------------------------------------------------------------------
-- delivery_bids
-- Order parties and bidder can read; delivery agents insert their own bids
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "bids_read_parties" ON delivery_bids;
CREATE POLICY "bids_read_parties"
  ON delivery_bids FOR SELECT
  TO authenticated
  USING (
    bidder_id = auth.uid()
    OR order_id IN (
      SELECT id FROM marketplace_orders
      WHERE buyer_id = auth.uid() OR seller_id = auth.uid()
    )
  );

DROP POLICY IF EXISTS "bids_insert_agent" ON delivery_bids;
CREATE POLICY "bids_insert_agent"
  ON delivery_bids FOR INSERT
  TO authenticated
  WITH CHECK (bidder_id = auth.uid());

-- ---------------------------------------------------------------------------
-- blockchain_blocks
-- All authenticated users read; only service role inserts (bypasses RLS)
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "blockchain_read_authenticated" ON blockchain_blocks;
CREATE POLICY "blockchain_read_authenticated"
  ON blockchain_blocks FOR SELECT
  TO authenticated
  USING (true);

-- No INSERT policy for authenticated role — service role only

-- ---------------------------------------------------------------------------
-- marketplace_contracts
-- Parties to the order can read; service role manages writes
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "contracts_read_parties" ON marketplace_contracts;
CREATE POLICY "contracts_read_parties"
  ON marketplace_contracts FOR SELECT
  TO authenticated
  USING (buyer_id = auth.uid() OR seller_id = auth.uid() OR delivery_provider_id = auth.uid());

-- ---------------------------------------------------------------------------
-- mining_projects
-- Authenticated users read approved + own; proposer inserts; superuser updates
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "projects_read_approved_or_own" ON mining_projects;
CREATE POLICY "projects_read_approved_or_own"
  ON mining_projects FOR SELECT
  TO authenticated
  USING (
    status = 'approved'
    OR status = 'in_progress'
    OR status = 'completed'
    OR proposer_id = auth.uid()
    OR id IN (SELECT project_id FROM project_members WHERE user_id = auth.uid())
  );

DROP POLICY IF EXISTS "projects_insert_proposer" ON mining_projects;
CREATE POLICY "projects_insert_proposer"
  ON mining_projects FOR INSERT
  TO authenticated
  WITH CHECK (proposer_id = auth.uid());

DROP POLICY IF EXISTS "projects_update_superuser_or_proposer" ON mining_projects;
CREATE POLICY "projects_update_superuser_or_proposer"
  ON mining_projects FOR UPDATE
  TO authenticated
  USING (
    proposer_id = auth.uid()
    OR EXISTS (
      SELECT 1 FROM user_profiles_extended
      WHERE id = auth.uid() AND role = 'superuser'
    )
  )
  WITH CHECK (
    proposer_id = auth.uid()
    OR EXISTS (
      SELECT 1 FROM user_profiles_extended
      WHERE id = auth.uid() AND role = 'superuser'
    )
  );

-- ---------------------------------------------------------------------------
-- project_members
-- Project members can read membership list; service role manages inserts
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "members_read_project_members" ON project_members;
CREATE POLICY "members_read_project_members"
  ON project_members FOR SELECT
  TO authenticated
  USING (
    user_id = auth.uid()
    OR project_id IN (SELECT project_id FROM project_members WHERE user_id = auth.uid())
  );

DROP POLICY IF EXISTS "members_insert_lead_or_proposer" ON project_members;
CREATE POLICY "members_insert_lead_or_proposer"
  ON project_members FOR INSERT
  TO authenticated
  WITH CHECK (
    invited_by = auth.uid()
    AND (
      -- Inviter must be the project proposer or a lead member
      invited_by IN (SELECT proposer_id FROM mining_projects WHERE id = project_id)
      OR invited_by IN (
        SELECT user_id FROM project_members
        WHERE project_id = project_members.project_id AND role = 'lead'
      )
    )
  );

-- ---------------------------------------------------------------------------
-- project_stages
-- Project members read; service role / superuser updates
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "stages_read_members" ON project_stages;
CREATE POLICY "stages_read_members"
  ON project_stages FOR SELECT
  TO authenticated
  USING (
    project_id IN (
      SELECT id FROM mining_projects WHERE proposer_id = auth.uid()
      UNION
      SELECT project_id FROM project_members WHERE user_id = auth.uid()
    )
    OR project_id IN (SELECT id FROM mining_projects WHERE status IN ('approved', 'in_progress', 'completed'))
  );

-- Stage writes handled by service role (bypasses RLS) or superuser via direct update
DROP POLICY IF EXISTS "stages_update_superuser" ON project_stages;
CREATE POLICY "stages_update_superuser"
  ON project_stages FOR UPDATE
  TO authenticated
  USING (
    EXISTS (
      SELECT 1 FROM user_profiles_extended
      WHERE id = auth.uid() AND role = 'superuser'
    )
    OR project_id IN (
      SELECT id FROM mining_projects WHERE proposer_id = auth.uid()
    )
  );

-- ---------------------------------------------------------------------------
-- project_documents
-- Project members read; project members insert
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "docs_read_members" ON project_documents;
CREATE POLICY "docs_read_members"
  ON project_documents FOR SELECT
  TO authenticated
  USING (
    project_id IN (
      SELECT id FROM mining_projects WHERE proposer_id = auth.uid()
      UNION
      SELECT project_id FROM project_members WHERE user_id = auth.uid()
    )
    OR project_id IN (SELECT id FROM mining_projects WHERE status IN ('approved', 'in_progress', 'completed'))
  );

DROP POLICY IF EXISTS "docs_insert_members" ON project_documents;
CREATE POLICY "docs_insert_members"
  ON project_documents FOR INSERT
  TO authenticated
  WITH CHECK (
    uploaded_by = auth.uid()
    AND (
      project_id IN (SELECT id FROM mining_projects WHERE proposer_id = auth.uid())
      OR project_id IN (SELECT project_id FROM project_members WHERE user_id = auth.uid())
    )
  );

-- =============================================================================
-- SEED FUNCTIONS — auto-create profile & verification rows for new users
-- =============================================================================

CREATE OR REPLACE FUNCTION handle_new_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  INSERT INTO user_profiles_extended (id, display_name)
  VALUES (NEW.id, COALESCE(NEW.raw_user_meta_data->>'full_name', NEW.email))
  ON CONFLICT (id) DO NOTHING;

  INSERT INTO user_verification (user_id, stage, status)
  VALUES (NEW.id, 'none', 'pending')
  ON CONFLICT (user_id) DO NOTHING;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION handle_new_user();

-- =============================================================================
-- SEED STAGE ROWS — auto-create 14 locked stages for each new mining project
-- =============================================================================

CREATE OR REPLACE FUNCTION create_project_stages()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  stage_defs CONSTANT jsonb[] := ARRAY[
    '{"stage_number":1,  "stage_type":"EXPLORATION_TARGET",  "title":"Exploration Target",    "requires_superuser":true}'::jsonb,
    '{"stage_number":2,  "stage_type":"INITIAL_SURVEY",      "title":"Initial Survey",         "requires_superuser":false}'::jsonb,
    '{"stage_number":3,  "stage_type":"SAMPLING_DESIGN",     "title":"Sampling Design",        "requires_superuser":false}'::jsonb,
    '{"stage_number":4,  "stage_type":"FIELD_SAMPLING",      "title":"Field Sampling",         "requires_superuser":false}'::jsonb,
    '{"stage_number":5,  "stage_type":"CHEMICAL_ANALYSIS",   "title":"Chemical Analysis",      "requires_superuser":false}'::jsonb,
    '{"stage_number":6,  "stage_type":"RESOURCE_ESTIMATION", "title":"Resource Estimation",    "requires_superuser":true}'::jsonb,
    '{"stage_number":7,  "stage_type":"PREFEASIBILITY",      "title":"Pre-Feasibility Study",  "requires_superuser":false}'::jsonb,
    '{"stage_number":8,  "stage_type":"ENVIRONMENTAL_IMPACT","title":"Environmental Impact",   "requires_superuser":false}'::jsonb,
    '{"stage_number":9,  "stage_type":"PERMITTING",          "title":"Permitting",             "requires_superuser":true}'::jsonb,
    '{"stage_number":10, "stage_type":"RESERVE_DECLARATION", "title":"Reserve Declaration",    "requires_superuser":true}'::jsonb,
    '{"stage_number":11, "stage_type":"MINE_PLAN",           "title":"Mine Plan",              "requires_superuser":true}'::jsonb,
    '{"stage_number":12, "stage_type":"FIRST_EXTRACTION",    "title":"First Extraction",       "requires_superuser":false}'::jsonb,
    '{"stage_number":13, "stage_type":"PROCESSING",          "title":"Processing",             "requires_superuser":false}'::jsonb,
    '{"stage_number":14, "stage_type":"COMMERCIAL_SALE",     "title":"Commercial Sale",        "requires_superuser":true}'::jsonb
  ];
  s jsonb;
BEGIN
  FOREACH s IN ARRAY stage_defs LOOP
    INSERT INTO project_stages (
      project_id,
      stage_number,
      stage_type,
      title,
      status,
      requires_superuser
    ) VALUES (
      NEW.id,
      (s->>'stage_number')::int,
      s->>'stage_type',
      s->>'title',
      CASE WHEN (s->>'stage_number')::int = 1 THEN 'in_progress' ELSE 'locked' END,
      (s->>'requires_superuser')::boolean
    );
  END LOOP;

  -- Automatically add proposer as lead member
  INSERT INTO project_members (project_id, user_id, role, invited_by)
  VALUES (NEW.id, NEW.proposer_id, 'lead', NEW.proposer_id)
  ON CONFLICT (project_id, user_id) DO NOTHING;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_mining_project_created ON mining_projects;
CREATE TRIGGER on_mining_project_created
  AFTER INSERT ON mining_projects
  FOR EACH ROW EXECUTE FUNCTION create_project_stages();
