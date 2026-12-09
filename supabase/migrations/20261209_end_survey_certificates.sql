-- End-of-program survey and certificate activation

CREATE TABLE IF NOT EXISTS learning_end_surveys (
  id          UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  path_id     UUID REFERENCES learning_paths(id) ON DELETE CASCADE,
  title       TEXT NOT NULL,
  description TEXT,
  questions   JSONB NOT NULL,
  published   BOOLEAN DEFAULT TRUE,
  created_at  TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS learning_end_survey_responses (
  id           UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  survey_id    UUID REFERENCES learning_end_surveys(id) ON DELETE CASCADE,
  user_id      UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  answers      JSONB NOT NULL,
  submitted_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(user_id, survey_id)
);

CREATE TABLE IF NOT EXISTS learning_certificates (
  id          UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id     UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  path_id     UUID REFERENCES learning_paths(id) ON DELETE CASCADE,
  survey_id   UUID REFERENCES learning_end_surveys(id),
  cert_number TEXT NOT NULL,
  issued_at   TIMESTAMPTZ DEFAULT NOW(),
);
-- partial unique indexes so NULL path_id (MADINI-style certs) works correctly
CREATE UNIQUE INDEX lc_user_path_key    ON learning_certificates(user_id, path_id) WHERE path_id IS NOT NULL;
CREATE UNIQUE INDEX lc_user_no_path_key ON learning_certificates(user_id)          WHERE path_id IS NULL;

-- RLS
ALTER TABLE learning_end_surveys          ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_end_survey_responses ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_certificates         ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Public read surveys"      ON learning_end_surveys          FOR SELECT USING (true);
CREATE POLICY "Users submit own response" ON learning_end_survey_responses FOR INSERT WITH CHECK (auth.uid() = user_id);
CREATE POLICY "Users read own response"  ON learning_end_survey_responses  FOR SELECT USING (auth.uid() = user_id);
CREATE POLICY "Users read own cert"      ON learning_certificates          FOR SELECT USING (auth.uid() = user_id);
CREATE POLICY "Users insert own cert"    ON learning_certificates          FOR INSERT WITH CHECK (auth.uid() = user_id);

-- MADINI 2026 survey seed
INSERT INTO learning_end_surveys (title, description, questions) VALUES (
  'Évaluation Finale — Programme MADINI 2026',
  'Votre retour nous aide à améliorer les formations futures. Cette évaluation est requise pour activer votre certificat.',
  '[
    {
      "id": "q1",
      "type": "stars",
      "question": "Quelle est votre satisfaction globale par rapport au programme MADINI 2026 ?",
      "required": true
    },
    {
      "id": "q2",
      "type": "stars",
      "question": "Comment évaluez-vous la qualité de l''animation par Dr. Sapiens Ndatabaye ?",
      "required": true
    },
    {
      "id": "q3",
      "type": "stars",
      "question": "Comment évaluez-vous la plateforme de formation app.xeltis.org/training ?",
      "required": true
    },
    {
      "id": "q4",
      "type": "checkboxes",
      "question": "Quelles sessions ont été les plus utiles pour votre travail ? (Plusieurs choix possibles)",
      "options": [
        "S0 — Cadrage & Diagnostic",
        "S1 — IA Générative & Productivité",
        "S2 — Microsoft Word Avancé",
        "S3 — Microsoft PowerPoint Avancé",
        "S4 — Excel Avancé & Automatisation",
        "S5 — Tableaux de Bord Excel",
        "S6 — Cas Pratique & Clôture"
      ],
      "required": true
    },
    {
      "id": "q5",
      "type": "radio",
      "question": "Avez-vous déjà utilisé les outils appris dans votre travail professionnel ?",
      "options": ["Oui, régulièrement", "Oui, quelques fois", "Pas encore, mais je prévois de le faire", "Non"],
      "required": true
    },
    {
      "id": "q6",
      "type": "radio",
      "question": "Recommanderiez-vous ce programme à un(e) collègue ?",
      "options": ["Oui, absolument", "Probablement", "Je ne sais pas", "Non"],
      "required": true
    },
    {
      "id": "q7",
      "type": "textarea",
      "question": "Vos commentaires, suggestions ou retours libres sur le programme MADINI 2026 :",
      "required": false
    }
  ]'::jsonb
);
