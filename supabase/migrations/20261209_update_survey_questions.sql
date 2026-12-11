-- Update MADINI 2026 survey questions to align with ToR objectives
-- Ref /ALERT/DRC/007/2026 — objectives: strengthen digital capacities (IA, Word, PPT, Excel),
-- participatory methodology, professional application within Madini project teams

UPDATE learning_end_surveys
SET questions = '[
  {
    "id": "q1",
    "type": "stars",
    "question": "Dans quelle mesure ce programme a-t-il renforcé votre capacité à utiliser les outils numériques dans votre travail au sein du Projet Madini ?",
    "required": true
  },
  {
    "id": "q2",
    "type": "checkboxes",
    "question": "Quels outils maîtrisez-vous désormais de manière plus avancée ? (Plusieurs réponses possibles)",
    "options": [
      "IA générative (ChatGPT, Copilot) — rédaction et synthèse de documents",
      "Microsoft Word — structuration avancée de documents institutionnels",
      "Microsoft PowerPoint — présentations professionnelles et storytelling",
      "Microsoft Excel — tableaux de bord, formules avancées et analyses de données",
      "Interconnexion des outils (Excel → Word, automatisation de rapports)"
    ],
    "required": true
  },
  {
    "id": "q3",
    "type": "radio",
    "question": "Avez-vous déjà appliqué les compétences acquises dans vos tâches professionnelles au sein du Projet Madini ?",
    "options": [
      "Oui, régulièrement — ces outils font désormais partie de mon travail quotidien",
      "Oui, dans au moins une tâche concrète (rapport, présentation ou analyse)",
      "Pas encore, mais j''ai un projet précis où je compte les appliquer",
      "Non, je n''ai pas encore eu l''occasion"
    ],
    "required": true
  },
  {
    "id": "q4",
    "type": "stars",
    "question": "Comment évaluez-vous la qualité pédagogique : démonstrations pratiques, exercices sur données réelles du projet, accompagnement personnalisé ?",
    "required": true
  },
  {
    "id": "q5",
    "type": "stars",
    "question": "Comment évaluez-vous la facilitation assurée par Dr. Sapiens Ndatabaye : clarté des explications, disponibilité et capacité à adapter la formation à vos besoins ?",
    "required": true
  },
  {
    "id": "q6",
    "type": "radio",
    "question": "Recommanderiez-vous ce programme à d''autres équipes de projets similaires au Projet Madini ?",
    "options": [
      "Oui, absolument — c''est une formation indispensable pour toute équipe projet",
      "Oui, probablement",
      "Peut-être, selon le profil et les besoins des participants",
      "Non"
    ],
    "required": true
  },
  {
    "id": "q7",
    "type": "textarea",
    "question": "Quels aspects du programme souhaiteriez-vous voir approfondis ou améliorés lors d''une prochaine formation ? (Vos suggestions sont précieuses)",
    "required": false
  }
]'::jsonb
WHERE title = 'Évaluation Finale — Programme MADINI 2026';
