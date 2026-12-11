-- MADINI 2026 — Final questionnaire v2 (14 questions, 5 sections)
-- Uses dollar-quoting to avoid single-quote escaping in French text

UPDATE learning_end_surveys
SET
  title       = 'Évaluation post-formation — Programme MADINI 2026',
  description = 'Intelligence artificielle et outils numériques avancés — MADINI Kwa Amani na Maendeleo. Durée cible : 2 minutes. Questionnaire anonyme.',
  questions   = $q$[
  {
    "id":       "q1",
    "type":     "before_after",
    "section":  "Acquis de la formation",
    "question": "Comment évaluez-vous votre niveau de compétences avant et après la formation ?",
    "scale":    ["Très faible", "Faible", "Moyen", "Bon", "Excellent"],
    "required": true
  },
  {
    "id":       "q2",
    "type":     "checkboxes",
    "section":  "Acquis de la formation",
    "question": "Dans quels domaines avez-vous effectivement renforcé vos compétences ?",
    "options":  [
      "Intelligence artificielle générative",
      "Conception de prompts",
      "Création d'assistants IA",
      "Microsoft Word",
      "Microsoft PowerPoint",
      "Microsoft Excel",
      "Analyse et visualisation des données",
      "Automatisation des tâches professionnelles",
      "Aucun"
    ],
    "required": true
  },
  {
    "id":       "q3",
    "type":     "radio",
    "section":  "Acquis de la formation",
    "question": "Depuis la fin de la formation, avez-vous déjà appliqué les compétences acquises dans votre travail ?",
    "options":  [
      "Oui, plusieurs fois",
      "Oui, au moins une fois",
      "Pas encore, mais je prévois de le faire",
      "Non"
    ],
    "required": true
  },
  {
    "id":       "q4",
    "type":     "rating_grid",
    "section":  "Évaluation de la formation",
    "question": "Comment évaluez-vous les aspects suivants de la formation ?",
    "items":    [
      "Pertinence des contenus",
      "Qualité des supports pédagogiques",
      "Utilité des exercices pratiques",
      "Organisation des séances",
      "Adéquation avec vos besoins professionnels"
    ],
    "required": true
  },
  {
    "id":       "q5",
    "type":     "rating_grid",
    "section":  "Évaluation du formateur",
    "question": "Comment évaluez-vous les prestations du formateur, Sapiens Ndatabaye Kanyunyi ?",
    "items":    [
      "Expertise technique",
      "Clarté des explications",
      "Approche pédagogique",
      "Disponibilité et écoute",
      "Capacité à répondre aux questions",
      "Professionnalisme"
    ],
    "required": true
  },
  {
    "id":       "q6",
    "type":     "radio",
    "section":  "Évaluation du formateur",
    "question": "Recommanderiez-vous ce formateur pour de futures formations ?",
    "options":  ["Certainement", "Probablement", "Peut-être", "Probablement pas", "Non"],
    "required": true
  },
  {
    "id":       "q7",
    "type":     "stars",
    "section":  "Impact et satisfaction",
    "question": "Quel est votre niveau de satisfaction globale à l'issue de cette formation ?",
    "required": true
  },
  {
    "id":       "q8",
    "type":     "textarea",
    "section":  "Impact et satisfaction",
    "question": "Quelles améliorations recommanderiez-vous pour les prochaines formations ?",
    "required": false
  },
  {
    "id":              "q9",
    "type":            "radio",
    "section":         "Évaluation XELTIS — Facultatif",
    "question":        "Avez-vous téléchargé l'application XELTIS ?",
    "options":         ["Oui", "Non", "J'ai rencontré des difficultés techniques"],
    "play_store_link": true,
    "required":        true
  },
  {
    "id":       "q10",
    "type":     "radio",
    "section":  "Évaluation XELTIS — Facultatif",
    "question": "Avez-vous utilisé XELTIS pour rechercher des zones à potentiel minier ?",
    "options":  [
      "Oui, plusieurs fois",
      "Oui, une fois",
      "J'ai exploré l'application sans effectuer de recherche",
      "Non"
    ],
    "required": true
  },
  {
    "id":       "q11",
    "type":     "checkboxes",
    "section":  "Évaluation XELTIS — Facultatif",
    "question": "Quelles ressources minérales avez-vous recherchées avec XELTIS ?",
    "options":  ["Or", "Coltan", "Cassitérite", "Cuivre", "Cobalt", "Lithium", "Autres", "Aucune"],
    "required": false
  },
  {
    "id":       "q12",
    "type":     "rating_grid",
    "section":  "Évaluation XELTIS — Facultatif",
    "question": "Comment évaluez-vous votre expérience avec XELTIS ?",
    "items":    [
      "Facilité d'utilisation",
      "Clarté des résultats",
      "Pertinence des analyses",
      "Utilité pour la prospection minière",
      "Utilité dans votre contexte professionnel"
    ],
    "required": false
  },
  {
    "id":       "q13",
    "type":     "radio",
    "section":  "Évaluation XELTIS — Facultatif",
    "question": "Envisagez-vous de continuer à utiliser XELTIS après cette formation ?",
    "options":  ["Certainement", "Probablement", "Peut-être", "Non"],
    "required": false
  },
  {
    "id":       "q14",
    "type":     "textarea",
    "section":  "Évaluation XELTIS — Facultatif",
    "question": "Quelles améliorations souhaiteriez-vous apporter à l'application XELTIS ?",
    "required": false
  }
]$q$::jsonb
WHERE title IN (
  'Évaluation Finale — Programme MADINI 2026',
  'Évaluation post-formation — Programme MADINI 2026'
);
