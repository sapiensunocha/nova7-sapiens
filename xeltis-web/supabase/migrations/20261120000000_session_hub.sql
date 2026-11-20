-- Session hub: documents, reminders, transcript, breakout rooms

ALTER TABLE learning_live_sessions
  ADD COLUMN IF NOT EXISTS transcript     TEXT,
  ADD COLUMN IF NOT EXISTS breakout_rooms JSONB;

-- ── Session documents / exercises ────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS learning_session_documents (
  id          UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  session_id  UUID        REFERENCES learning_live_sessions(id) ON DELETE CASCADE,
  title       TEXT        NOT NULL,
  url         TEXT        NOT NULL,
  type        TEXT        DEFAULT 'document',  -- document | exercise | slides | template | reference
  description TEXT,
  size_kb     INT,
  uploaded_by UUID        REFERENCES auth.users(id),
  created_at  TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE learning_session_documents ENABLE ROW LEVEL SECURITY;

CREATE POLICY "auth read session docs"
  ON learning_session_documents FOR SELECT TO authenticated USING (TRUE);

CREATE POLICY "service session docs"
  ON learning_session_documents FOR ALL TO service_role
  USING (TRUE) WITH CHECK (TRUE);

-- ── Reminders ────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS learning_session_reminders (
  id         UUID        DEFAULT gen_random_uuid() PRIMARY KEY,
  session_id UUID        REFERENCES learning_live_sessions(id) ON DELETE CASCADE,
  user_id    UUID        REFERENCES auth.users(id) ON DELETE CASCADE,
  email      TEXT        NOT NULL,
  name       TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(session_id, email)
);

ALTER TABLE learning_session_reminders ENABLE ROW LEVEL SECURITY;

CREATE POLICY "own reminder insert"
  ON learning_session_reminders FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid());

CREATE POLICY "own reminder read"
  ON learning_session_reminders FOR SELECT TO authenticated
  USING (user_id = auth.uid());

CREATE POLICY "service reminders"
  ON learning_session_reminders FOR ALL TO service_role
  USING (TRUE) WITH CHECK (TRUE);

-- ── Seed breakout groups for all MADINI sessions ─────────────────────────────

UPDATE learning_live_sessions
SET breakout_rooms = '[
  {"name":"Groupe 1 — Contrôle Budgétaire & Conformité Financière","members":["Adalbert MULENGO","Bernilla Mirindi","Patient Bashakineza","Marie Shamavu","Nadine Furaha","Esperance KITUMAINI","Olive MPENZI","Christian MBONEKUBE"]},
  {"name":"Groupe 2 — Suivi-Évaluation, MEAL & Analyse Terrain","members":["Rodrigue Mubalama","Renide BAGUMA","Francisco CIRHUZA","Stephanie Ruvunangiza","Justin SIVINWA","Masma Silulegha","Pascal LWANZO"]},
  {"name":"Groupe 3 — Chaînes d''Approvisionnement, Logistique & Achats","members":["MWAMINI MWANGILWA","Patient Birindwa","Bienvenu MAKURU"]},
  {"name":"Groupe 4 — MGP & Retours Communautaires","members":["DIANE MALIKEWA","Jemima Unega","Alain Chitona","Nestor Maroy"]},
  {"name":"Groupe 5 — Gouvernance, Éthique & Veille Stratégique","members":["Aristide Baguma","Narcisse Zihindula","Prisca BAGULA","Eugenie Katagata","Philippe Ruvunangiza","John KAZEME","Josephine NENDE"]},
  {"name":"Groupe 6 — Gestion de Projet & Pilotage Opérationnel","members":["Dabson Etungano Abwe","Yvonne Tshikudju","Déo MUSAFIRI ESONGO","Yannick BAMUNOBA","Thomas Ramazani","Franck Assani"]},
  {"name":"Groupe 7 — Operations","members":["Joseph Kabugoyi","Bahati Maoneo","Barnabe WANGU"]}
]'::jsonb
WHERE id IN (
  'c55c82f0-6605-4393-9953-99b635353bc3',
  'e7861002-2841-4a9a-8855-407b83bd79a9',
  '35bf2dfd-95be-42c9-b2b7-cb0dc423ec05',
  '5861416c-7985-436c-9849-9ab552e5cd28',
  '40b8c2f6-275f-4aa2-9bf1-e3e939e428b4',
  'af270b69-52ce-495d-9049-6c8fe54a797a'
);
