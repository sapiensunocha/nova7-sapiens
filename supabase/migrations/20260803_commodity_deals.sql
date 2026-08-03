-- ══════════════════════════════════════════════════════════════════════════════
-- Commodity Deals Engine — RFQ → Quote → Deal → Escrow → Skyhol → Release
-- ══════════════════════════════════════════════════════════════════════════════

-- ── RFQs (Requests for Quote) ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS commodity_rfqs (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  buyer_id        UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  mineral_type    TEXT NOT NULL,
  quantity        NUMERIC NOT NULL,
  unit            TEXT NOT NULL DEFAULT 'tonnes',
  purity_min      TEXT,                    -- e.g. "95% S min"
  destination_country TEXT,
  destination_port    TEXT,
  incoterms_preference TEXT,              -- CIF/CFR/FOB
  budget_max_per_unit  NUMERIC,
  description     TEXT,
  routing_notes   TEXT,                    -- e.g. "avoid Red Sea, prefer Jebel Ali"
  status          TEXT NOT NULL DEFAULT 'open',
  -- open | quoted | accepted | expired | cancelled
  expires_at      TIMESTAMPTZ NOT NULL DEFAULT NOW() + INTERVAL '14 days',
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── Supplier Quotes ───────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS rfq_quotes (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  rfq_id            UUID REFERENCES commodity_rfqs(id) ON DELETE CASCADE,
  supplier_id       UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  price_per_unit    NUMERIC NOT NULL,
  total_price       NUMERIC NOT NULL,
  currency          TEXT NOT NULL DEFAULT 'USD',
  lead_time_days    INTEGER,
  port_of_loading   TEXT,
  incoterms         TEXT,
  purity_guaranteed TEXT,
  inspection_provider TEXT,               -- SGS / Bureau Veritas / Intertek
  certificate_of_analysis BOOLEAN DEFAULT FALSE,
  war_zone_safe_route     BOOLEAN DEFAULT FALSE,
  route_description TEXT,                 -- e.g. "Jubail → Jebel Ali → Mombasa"
  valid_until       TIMESTAMPTZ NOT NULL DEFAULT NOW() + INTERVAL '7 days',
  notes             TEXT,
  status            TEXT NOT NULL DEFAULT 'pending',
  -- pending | accepted | rejected | expired | withdrawn
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── Finalized Deals ───────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS commodity_deals (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  rfq_id          UUID REFERENCES commodity_rfqs(id),
  quote_id        UUID REFERENCES rfq_quotes(id),
  buyer_id        UUID REFERENCES auth.users(id),
  supplier_id     UUID REFERENCES auth.users(id),
  mineral_type    TEXT NOT NULL,
  quantity        NUMERIC NOT NULL,
  unit            TEXT NOT NULL,
  total_price     NUMERIC NOT NULL,
  currency        TEXT NOT NULL DEFAULT 'USD',
  incoterms       TEXT,
  port_of_loading TEXT,
  destination_port TEXT,

  -- Status pipeline
  status TEXT NOT NULL DEFAULT 'pending_payment',
  -- pending_payment | payment_processing | escrowed | supplier_preparing
  -- dispatched | in_transit | arrived | delivered | completed | disputed | cancelled

  -- IFB/DEUS Payment
  payment_method        TEXT,             -- 'deus_ifb' | 'stripe' | 'wire'
  ifb_intent_id         TEXT,             -- IFB payment intent ID
  ifb_buyer_network_id  TEXT,             -- Buyer's IFB network ID
  payment_confirmed_at  TIMESTAMPTZ,
  escrow_amount         NUMERIC,
  escrow_released_at    TIMESTAMPTZ,

  -- Skyhol Logistics
  skyhol_order_id       TEXT,
  skyhol_tracking_url   TEXT,
  estimated_delivery_date DATE,
  actual_delivery_date    DATE,
  delivery_confirmed_at   TIMESTAMPTZ,
  delivery_confirmed_by   UUID,

  -- Admin
  admin_id          UUID REFERENCES auth.users(id),
  admin_notes       TEXT,
  dispute_reason    TEXT,
  dispute_raised_by UUID,
  dispute_raised_at TIMESTAMPTZ,

  -- Blockchain
  blockchain_tx_hash TEXT,

  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── Delivery Tracking (like Uber) ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS deal_tracking_events (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  deal_id       UUID REFERENCES commodity_deals(id) ON DELETE CASCADE,
  event_type    TEXT NOT NULL,
  -- dispatched | checkpoint | port_loading | port_arrival | customs | delivered
  lat           NUMERIC,
  lng           NUMERIC,
  location_name TEXT,
  vessel_name   TEXT,
  notes         TEXT,
  recorded_by   UUID REFERENCES auth.users(id),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── Notifications ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS deal_notifications (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  deal_id    UUID REFERENCES commodity_deals(id) ON DELETE CASCADE,
  rfq_id     UUID REFERENCES commodity_rfqs(id) ON DELETE CASCADE,
  type       TEXT NOT NULL,
  -- rfq_posted | quote_received | deal_accepted | payment_confirmed
  -- dispatched | checkpoint | delivered | dispute_raised | escrow_released
  title      TEXT NOT NULL,
  message    TEXT NOT NULL,
  read       BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── Indexes ───────────────────────────────────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_rfqs_buyer      ON commodity_rfqs(buyer_id);
CREATE INDEX IF NOT EXISTS idx_rfqs_status     ON commodity_rfqs(status);
CREATE INDEX IF NOT EXISTS idx_rfqs_mineral    ON commodity_rfqs(mineral_type);
CREATE INDEX IF NOT EXISTS idx_quotes_rfq      ON rfq_quotes(rfq_id);
CREATE INDEX IF NOT EXISTS idx_quotes_supplier ON rfq_quotes(supplier_id);
CREATE INDEX IF NOT EXISTS idx_deals_buyer     ON commodity_deals(buyer_id);
CREATE INDEX IF NOT EXISTS idx_deals_supplier  ON commodity_deals(supplier_id);
CREATE INDEX IF NOT EXISTS idx_deals_status    ON commodity_deals(status);
CREATE INDEX IF NOT EXISTS idx_tracking_deal   ON deal_tracking_events(deal_id);
CREATE INDEX IF NOT EXISTS idx_notif_user      ON deal_notifications(user_id, read);

-- ── Updated_at trigger ────────────────────────────────────────────────────────
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN NEW.updated_at = NOW(); RETURN NEW; END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_rfqs_updated    BEFORE UPDATE ON commodity_rfqs    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_deals_updated   BEFORE UPDATE ON commodity_deals   FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ── RLS Policies ─────────────────────────────────────────────────────────────
ALTER TABLE commodity_rfqs        ENABLE ROW LEVEL SECURITY;
ALTER TABLE rfq_quotes            ENABLE ROW LEVEL SECURITY;
ALTER TABLE commodity_deals       ENABLE ROW LEVEL SECURITY;
ALTER TABLE deal_tracking_events  ENABLE ROW LEVEL SECURITY;
ALTER TABLE deal_notifications    ENABLE ROW LEVEL SECURITY;

-- RFQs: buyers see their own; suppliers see all open RFQs
CREATE POLICY "buyers see own rfqs"    ON commodity_rfqs FOR SELECT USING (buyer_id = auth.uid());
CREATE POLICY "suppliers see open rfqs" ON commodity_rfqs FOR SELECT USING (status = 'open');
CREATE POLICY "buyers insert rfqs"     ON commodity_rfqs FOR INSERT WITH CHECK (buyer_id = auth.uid());
CREATE POLICY "buyers update own rfqs" ON commodity_rfqs FOR UPDATE USING (buyer_id = auth.uid());

-- Quotes: suppliers manage their own; buyer sees quotes on their RFQs
CREATE POLICY "suppliers see own quotes"  ON rfq_quotes FOR SELECT USING (supplier_id = auth.uid());
CREATE POLICY "buyers see their rfq quotes" ON rfq_quotes FOR SELECT
  USING (EXISTS (SELECT 1 FROM commodity_rfqs WHERE id = rfq_id AND buyer_id = auth.uid()));
CREATE POLICY "suppliers insert quotes"   ON rfq_quotes FOR INSERT WITH CHECK (supplier_id = auth.uid());
CREATE POLICY "suppliers update quotes"   ON rfq_quotes FOR UPDATE  USING (supplier_id = auth.uid());

-- Deals: buyer and supplier see their own deals
CREATE POLICY "parties see own deals" ON commodity_deals FOR SELECT
  USING (buyer_id = auth.uid() OR supplier_id = auth.uid());

-- Tracking: parties on the deal can see tracking
CREATE POLICY "parties see tracking" ON deal_tracking_events FOR SELECT
  USING (EXISTS (SELECT 1 FROM commodity_deals WHERE id = deal_id AND (buyer_id = auth.uid() OR supplier_id = auth.uid())));

-- Notifications: user sees own
CREATE POLICY "user sees own notifications" ON deal_notifications FOR SELECT USING (user_id = auth.uid());
CREATE POLICY "user updates own notifications" ON deal_notifications FOR UPDATE USING (user_id = auth.uid());
