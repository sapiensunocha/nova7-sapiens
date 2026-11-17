/**
 * MADINI Digital Skills & AI Academy — Full LMS Seed
 * Supabase REST API via native Node 22 fetch
 */

const SB_URL = 'https://weabfpujnqiefcoypybf.supabase.co/rest/v1';
const SRK    = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6IndlYWJmcHVqbnFpZWZjb3lweWJmIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTc3MDQzODMxNywiZXhwIjoyMDg2MDE0MzE3fQ.cqTpCa3Iv3ynd4NGn1hhjhRastTQyJmlcAxBmVBYzf8';

const H = {
  'apikey': SRK,
  'Authorization': `Bearer ${SRK}`,
  'Content-Type': 'application/json',
  'Prefer': 'return=representation',
};

async function insert(table, body) {
  const r = await fetch(`${SB_URL}/${table}`, { method: 'POST', headers: H, body: JSON.stringify(body) });
  const d = await r.json();
  if (!r.ok) { console.error(`❌ ${table}:`, JSON.stringify(d)); process.exit(1); }
  return Array.isArray(d) ? d[0] : d;
}

async function insertMany(table, rows) {
  const r = await fetch(`${SB_URL}/${table}`, { method: 'POST', headers: H, body: JSON.stringify(rows) });
  const d = await r.json();
  if (!r.ok) { console.error(`❌ ${table}:`, JSON.stringify(d)); process.exit(1); }
  return d;
}

// ═══════════════════════════════════════════════════════════
// 1. INSTRUCTOR
// ═══════════════════════════════════════════════════════════
console.log('1/7 — Instructor…');
const instructor = await insert('learning_instructors', {
  name:        'Dr. Sapiens Ndatabaye Kanyunyi',
  title:       'Lead Instructor — Artificial Intelligence, Digital Transformation & Data Analytics',
  bio:         "Dr. Sapiens Ndatabaye Kanyunyi est un spécialiste des technologies numériques, de l'intelligence artificielle, de l'analyse des données et des systèmes d'information géographique.\n\nSon expérience couvre la transformation numérique, l'automatisation des processus, la gestion de l'information, les technologies géospatiales et le développement de solutions numériques pour les organisations internationales et les entreprises.\n\nDans le cadre du projet Madini, il accompagne les participants dans l'acquisition de compétences numériques avancées et le développement d'applications pratiques de l'intelligence artificielle adaptées à leurs fonctions professionnelles.",
  avatar_url:  null,
  linkedin_url: null,
});
console.log(`   ✓ ${instructor.id}`);

// ═══════════════════════════════════════════════════════════
// 2. LEARNING PATH
// ═══════════════════════════════════════════════════════════
console.log('2/7 — Learning path…');
const path = await insert('learning_paths', {
  title:       'Transformation Numérique et Intelligence Artificielle — Programme MADINI 2026',
  description: "Un programme professionnel de renforcement des compétences numériques destiné aux équipes du projet Madini et à leurs partenaires.\n\nCe parcours permet aux participants de développer des compétences pratiques en intelligence artificielle générative, Microsoft Word, PowerPoint, Excel, automatisation des tâches, analyse des données et conception d'agents IA spécialisés.\n\nÀ travers six modules progressifs, les apprenants développeront des solutions directement applicables à leurs activités professionnelles.\n\nLe programme combine apprentissage autonome, formations interactives, exercices pratiques, études de cas et développement de solutions numériques.",
  provider:    'XELTIS — International Alert RDC | Projet Madini Kwa Amani na Maendeleo',
  level:       'Intermediate',
  color:       '#D4AF37',
  icon:        'GraduationCap',
  published:   true,
  updated_at:  new Date().toISOString(),
});
console.log(`   ✓ ${path.id}`);

// ═══════════════════════════════════════════════════════════
// 3. COURSES (6)
// ═══════════════════════════════════════════════════════════
console.log('3/7 — 6 courses…');
const courseDefs = [
  {
    sort_order:  1,
    title:       'Intelligence Artificielle Générative et Productivité Professionnelle',
    description: "Découvrez comment utiliser efficacement l'intelligence artificielle générative pour améliorer la productivité, automatiser certaines tâches et produire des contenus professionnels.\n\nCe module présente les principes fondamentaux de l'IA générative, les techniques de rédaction de prompts, les applications professionnelles et les bonnes pratiques de confidentialité et de sécurité.",
    level:       'Beginner',
    color:       '#2563EB',
    icon:        'GraduationCap',
    skills:      ['Generative AI fundamentals', 'Prompt engineering', 'AI-assisted professional writing', 'Document summarization', 'Information analysis', 'Responsible AI', 'AI agent fundamentals'],
  },
  {
    sort_order:  2,
    title:       'Microsoft Word Avancé et Automatisation Documentaire',
    description: "Maîtrisez les fonctionnalités avancées de Microsoft Word pour produire des documents professionnels, automatiser leur structuration et faciliter la collaboration.",
    level:       'Intermediate',
    color:       '#1D4ED8',
    icon:        'BookOpen',
    skills:      ['Advanced document formatting', 'Styles and headings', 'Automatic tables of contents', 'Institutional templates', 'Track changes', 'Document review', 'Report standardization'],
  },
  {
    sort_order:  3,
    title:       'PowerPoint Avancé et Communication Visuelle',
    description: "Développez des présentations professionnelles, structurées et visuellement efficaces pour communiquer les résultats, les activités et les impacts du projet Madini.",
    level:       'Intermediate',
    color:       '#EA580C',
    icon:        'Layers',
    skills:      ['Presentation design', 'Visual storytelling', 'Slide structure', 'Data visualization', 'Professional layouts', 'Donor presentations', 'AI-assisted presentation preparation'],
  },
  {
    sort_order:  4,
    title:       'Microsoft Excel Avancé et Analyse des Données',
    description: "Développez les compétences nécessaires pour organiser, nettoyer, analyser et exploiter efficacement les données professionnelles à l'aide des fonctionnalités avancées de Microsoft Excel.",
    level:       'Intermediate',
    color:       '#15803D',
    icon:        'ClipboardList',
    skills:      ['Excel formulas', 'IF functions', 'SUMIF and COUNTIF', 'Data cleaning', 'Data validation', 'Pivot tables', 'Conditional formatting', 'Budget monitoring'],
  },
  {
    sort_order:  5,
    title:       'Tableaux de Bord et Automatisation du Reporting',
    description: "Apprenez à concevoir des tableaux de bord interactifs et à améliorer la production des rapports professionnels en intégrant les données Excel aux documents Word.",
    level:       'Advanced',
    color:       '#0891B2',
    icon:        'LayoutDashboard',
    skills:      ['Dashboard development', 'KPI monitoring', 'Data visualization', 'Automated reporting', 'Excel–Word integration', 'MEAL dashboards', 'Financial reporting'],
  },
  {
    sort_order:  6,
    title:       'Agents IA Métiers, Intégration et Projet Final',
    description: "Ce module final permet aux participants de consolider leurs compétences et de concevoir des agents d'intelligence artificielle adaptés aux besoins opérationnels du projet Madini.\n\nLes participants travaillent en groupes spécialisés afin de développer des solutions pratiques pouvant améliorer les processus professionnels.",
    level:       'Advanced',
    color:       '#7C3AED',
    icon:        'Shield',
    skills:      ['AI agent design', 'Workflow analysis', 'Process automation', 'AI governance', 'Project monitoring', 'Agent testing', 'Practical implementation'],
  },
];

const courses = [];
for (const cd of courseDefs) {
  const c = await insert('learning_courses', {
    ...cd,
    path_id:       path.id,
    instructor_id: instructor.id,
    published:     true,
  });
  courses.push(c);
  console.log(`   ✓ ${c.sort_order}. ${c.title.slice(0, 50)}…`);
}

// ═══════════════════════════════════════════════════════════
// 4. LESSONS (31 total across 6 courses)
// ═══════════════════════════════════════════════════════════
console.log('4/7 — 31 lessons…');

const lessonsByCourse = [
  // COURSE 1 — 6 lessons
  [
    {
      sort_order: 1,
      title:    "Leçon 1.1 — Introduction à l'intelligence artificielle générative",
      duration: '15 min',
      content:  "L'intelligence artificielle générative désigne une catégorie de technologies capables de produire du texte, des images, des synthèses et d'autres contenus à partir d'instructions formulées par les utilisateurs.\n\nCette leçon explique les concepts fondamentaux de l'IA, ses principales applications et ses limites.\n\nLes participants découvriront comment identifier les tâches professionnelles susceptibles de bénéficier de l'IA.",
    },
    {
      sort_order: 2,
      title:    "Leçon 1.2 — Maîtriser l'ingénierie des prompts",
      duration: '20 min',
      content:  "Un prompt est une instruction donnée à un système d'intelligence artificielle.\n\nUn prompt efficace doit préciser le contexte, l'objectif, les informations disponibles, les contraintes et le format attendu.\n\nExercice : rédiger un prompt permettant de produire un compte rendu de réunion du projet Madini.",
    },
    {
      sort_order: 3,
      title:    "Leçon 1.3 — Utiliser l'IA pour la rédaction professionnelle",
      duration: '20 min',
      content:  "Cette leçon présente les méthodes permettant d'utiliser l'IA pour préparer des courriels, rapports, notes conceptuelles, comptes rendus et synthèses.\n\nLes participants apprendront à améliorer la qualité des textes tout en conservant la maîtrise du contenu final.\n\nExercice : transformer des notes de terrain anonymisées en synthèse professionnelle.",
    },
    {
      sort_order: 4,
      title:    "Leçon 1.4 — Analyser et synthétiser des documents avec l'IA",
      duration: '20 min',
      content:  "Apprendre à extraire les informations essentielles d'un document, identifier les points importants, comparer plusieurs sources et préparer une synthèse structurée.\n\nExercice : produire une synthèse d'un rapport d'activité Madini à partir d'un document d'entraînement.",
    },
    {
      sort_order: 5,
      title:    "Leçon 1.5 — Éthique, confidentialité et utilisation responsable",
      duration: '20 min',
      content:  "Comprendre les risques associés à l'utilisation de l'intelligence artificielle, notamment la divulgation d'informations confidentielles, les biais, les erreurs factuelles et les résultats inexacts.\n\nLes participants apprendront à anonymiser les informations sensibles et à vérifier les résultats produits par l'IA.\n\nLes données relatives aux plaintes communautaires, aux personnes vulnérables et aux opérations sensibles ne doivent pas être transmises à des outils non autorisés.",
    },
    {
      sort_order: 6,
      title:    "Leçon 1.6 — Introduction aux agents IA spécialisés",
      duration: '25 min',
      content:  "Découvrez comment concevoir un assistant IA spécialisé dans une fonction professionnelle.\n\nLes participants identifieront les instructions, les connaissances, les règles de fonctionnement et les tâches qu'un agent peut exécuter.\n\nExercice : concevoir la structure d'un assistant IA adapté à une fonction du projet Madini.",
    },
  ],
  // COURSE 2 — 5 lessons
  [
    {
      sort_order: 1,
      title:    'Leçon 2.1 — Structuration professionnelle des documents',
      duration: '15 min',
      content:  "Apprendre à organiser un document institutionnel à l'aide d'une structure hiérarchique claire.\n\nExercice : structurer un rapport d'activité Madini.",
    },
    {
      sort_order: 2,
      title:    'Leçon 2.2 — Styles et tables des matières automatiques',
      duration: '20 min',
      content:  "Utiliser les styles de titres pour automatiser la mise en forme, faciliter la navigation et générer une table des matières actualisable.\n\nExercice : créer une table des matières automatique.",
    },
    {
      sort_order: 3,
      title:    'Leçon 2.3 — Création de modèles institutionnels',
      duration: '20 min',
      content:  "Créer des modèles réutilisables pour les rapports mensuels, comptes rendus, notes de réunion et documents administratifs.\n\nExercice : développer un modèle de rapport Madini.",
    },
    {
      sort_order: 4,
      title:    'Leçon 2.4 — Révision collaborative et suivi des modifications',
      duration: '15 min',
      content:  "Utiliser les commentaires, le suivi des modifications et les fonctionnalités de comparaison des documents.\n\nExercice : réviser un rapport préparé par plusieurs collaborateurs.",
    },
    {
      sort_order: 5,
      title:    "Leçon 2.5 — Automatisation documentaire avec l'IA",
      duration: '20 min',
      content:  "Utiliser l'intelligence artificielle pour préparer des structures documentaires, améliorer la rédaction et faciliter la synthèse de contenus.\n\nExercice : produire un rapport standardisé à partir de notes anonymisées.",
    },
  ],
  // COURSE 3 — 5 lessons
  [
    {
      sort_order: 1,
      title:    "Leçon 3.1 — Principes de conception d'une présentation professionnelle",
      duration: '15 min',
      content:  "Découvrir les principes de hiérarchie visuelle, lisibilité, contraste, cohérence graphique et simplicité.",
    },
    {
      sort_order: 2,
      title:    'Leçon 3.2 — Storytelling et structuration du message',
      duration: '20 min',
      content:  "Apprendre à organiser une présentation autour d'un problème, d'une intervention, des résultats et des recommandations.\n\nExercice : présenter les résultats d'une activité Madini.",
    },
    {
      sort_order: 3,
      title:    'Leçon 3.3 — Graphiques, tableaux et infographies',
      duration: '20 min',
      content:  "Transformer des données Excel en graphiques et éléments visuels compréhensibles.\n\nExercice : représenter les indicateurs d'un projet à l'aide de graphiques adaptés.",
    },
    {
      sort_order: 4,
      title:    'Leçon 3.4 — Présentations destinées aux partenaires et bailleurs',
      duration: '20 min',
      content:  "Structurer une présentation de résultats autour des réalisations, indicateurs, difficultés et prochaines étapes.",
    },
    {
      sort_order: 5,
      title:    "Leçon 3.5 — Utilisation de l'IA pour préparer les présentations",
      duration: '15 min',
      content:  "Utiliser l'IA pour préparer un plan, synthétiser des messages, organiser les diapositives et améliorer les notes de présentation.",
    },
  ],
  // COURSE 4 — 5 lessons
  [
    {
      sort_order: 1,
      title:    'Leçon 4.1 — Organisation et structuration des données',
      duration: '20 min',
      content:  "Comprendre les principes d'organisation d'une base de données Excel.\n\nCréer des tableaux structurés et appliquer les bonnes pratiques de saisie.",
    },
    {
      sort_order: 2,
      title:    'Leçon 4.2 — Formules et fonctions avancées',
      duration: '25 min',
      content:  "Utiliser les fonctions SI, SOMME.SI, NB.SI et les fonctions de recherche pour automatiser les calculs.\n\nExercice : automatiser le calcul d'indicateurs financiers.",
    },
    {
      sort_order: 3,
      title:    'Leçon 4.3 — Nettoyage et consolidation des données',
      duration: '25 min',
      content:  "Identifier les doublons, harmoniser les formats, corriger les incohérences et consolider plusieurs fichiers.\n\nExercice : fusionner deux jeux de données provenant de Goma et Bukavu.",
    },
    {
      sort_order: 4,
      title:    'Leçon 4.4 — Tableaux croisés dynamiques',
      duration: '25 min',
      content:  "Créer des tableaux croisés dynamiques pour synthétiser et analyser rapidement les informations.\n\nExercice : analyser les dépenses par activité et localisation.",
    },
    {
      sort_order: 5,
      title:    'Leçon 4.5 — Contrôle budgétaire et analyse des écarts',
      duration: '25 min',
      content:  "Comparer les budgets prévisionnels et les dépenses réelles.\n\nCalculer les écarts et identifier les dépassements.\n\nExercice : préparer un tableau de suivi budgétaire.",
    },
  ],
  // COURSE 5 — 5 lessons
  [
    {
      sort_order: 1,
      title:    'Leçon 5.1 — Introduction aux tableaux de bord',
      duration: '15 min',
      content:  "Comprendre le rôle des tableaux de bord dans le suivi des activités et la prise de décision.\n\nIdentifier les indicateurs clés de performance.",
    },
    {
      sort_order: 2,
      title:    "Leçon 5.2 — Construction d'un tableau de bord Excel",
      duration: '25 min',
      content:  "Créer des graphiques, indicateurs, filtres et tableaux de synthèse.\n\nExercice : développer un tableau de bord de suivi des activités Madini.",
    },
    {
      sort_order: 3,
      title:    'Leçon 5.3 — Visualisation des indicateurs MEAL',
      duration: '20 min',
      content:  "Organiser les indicateurs de résultats et représenter leur évolution.\n\nExercice : comparer les résultats de plusieurs sites.",
    },
    {
      sort_order: 4,
      title:    'Leçon 5.4 — Intégration dynamique Excel vers Word',
      duration: '20 min',
      content:  "Apprendre à lier des tableaux et graphiques Excel à des documents Word afin de faciliter l'actualisation des rapports.",
    },
    {
      sort_order: 5,
      title:    'Leçon 5.5 — Automatisation du reporting périodique',
      duration: '10 min',
      content:  "Structurer un processus de production de rapports reposant sur des données vérifiées, des modèles standardisés et des contrôles de qualité.",
    },
  ],
  // COURSE 6 — 5 lessons
  [
    {
      sort_order: 1,
      title:    "Leçon 6.1 — Architecture d'un agent IA professionnel",
      duration: '20 min',
      content:  "Définir le rôle, les instructions, les sources de connaissances, les limites et les résultats attendus d'un agent IA.",
    },
    {
      sort_order: 2,
      title:    "Leçon 6.2 — Identification et automatisation des processus",
      duration: '20 min',
      content:  "Identifier les tâches répétitives pouvant être améliorées par l'IA.\n\nDocumenter les étapes du processus et définir les points de contrôle humain.",
    },
    {
      sort_order: 3,
      title:    "Leçon 6.3 — Configuration d'un agent spécialisé",
      duration: '20 min',
      content:  "Configurer un agent à partir d'instructions métier, de procédures validées et de documents d'entraînement autorisés.",
    },
    {
      sort_order: 4,
      title:    'Leçon 6.4 — Tests, qualité et sécurité',
      duration: '15 min',
      content:  "Évaluer la pertinence des réponses, identifier les erreurs et appliquer les règles de confidentialité.",
    },
    {
      sort_order: 5,
      title:    'Leçon 6.5 — Présentation du projet final',
      duration: '15 min',
      content:  "Chaque groupe présente son agent, explique le problème traité, démontre les fonctionnalités développées et propose les prochaines étapes.\n\nGroupes et agents :\n• Groupe 1 — Finance & Compliance : MADINI FINANCE AI\n• Groupe 2 — Monitoring, Evaluation & Learning : MADINI MEAL AI\n• Groupe 3 — Procurement & Logistics : MADINI PROCUREMENT AI\n• Groupe 4 — Community Feedback : MADINI COMMUNITY AI\n• Groupe 5 — Governance & Ethics : MADINI GOVERNANCE AI\n• Groupe 6 — Project Management : MADINI PROJECT COPILOT",
    },
  ],
];

let totalLessons = 0;
for (let ci = 0; ci < courses.length; ci++) {
  const rows = lessonsByCourse[ci].map(l => ({
    ...l,
    course_id: courses[ci].id,
    published: true,
    video_url: null,
  }));
  await insertMany('learning_lessons', rows);
  totalLessons += rows.length;
  console.log(`   ✓ Course ${ci + 1}: ${rows.length} lessons`);
}
console.log(`   Total: ${totalLessons} lessons`);

// ═══════════════════════════════════════════════════════════
// 5. QUIZ QUESTIONS (15, path-level)
// ═══════════════════════════════════════════════════════════
console.log('5/7 — 15 quiz questions…');

// options array is 0-indexed; answer is the index of the correct option
const quizRows = [
  // Course 1 — 3 questions
  {
    sort_order: 1,
    question: 'Quel est l\'objectif principal d\'un prompt bien structuré ?',
    options:  ['Augmenter la longueur des réponses', 'Fournir des instructions claires et contextualisées', 'Remplacer toute vérification humaine', 'Supprimer les données sources'],
    answer:   1,
  },
  {
    sort_order: 2,
    question: 'Quelle pratique est recommandée avant de transmettre un document à un outil d\'IA ?',
    options:  ['Publier toutes les informations', 'Supprimer les références', 'Vérifier les règles de confidentialité et anonymiser les données sensibles', 'Ignorer les restrictions'],
    answer:   2,
  },
  {
    sort_order: 3,
    question: 'Un agent IA spécialisé est principalement conçu pour :',
    options:  ['Exécuter des tâches adaptées à un domaine précis', 'Remplacer automatiquement tous les employés', 'Fonctionner sans instructions', 'Supprimer les procédures internes'],
    answer:   0,
  },
  // Course 2 — 2 questions
  {
    sort_order: 4,
    question: 'Quelle fonctionnalité permet de générer une table des matières automatique ?',
    options:  ['Les styles de titres', 'Les couleurs de police', 'Les commentaires', 'Les zones de texte'],
    answer:   0,
  },
  {
    sort_order: 5,
    question: 'Quelle fonctionnalité permet d\'identifier les modifications apportées à un document ?',
    options:  ['SmartArt', 'Suivi des modifications', 'Orientation des pages', 'Filigrane'],
    answer:   1,
  },
  // Course 3 — 2 questions
  {
    sort_order: 6,
    question: 'Quel principe améliore généralement la lisibilité d\'une diapositive ?',
    options:  ['Multiplier les paragraphes', 'Utiliser plusieurs polices sans cohérence', 'Organiser clairement les informations', 'Réduire systématiquement la taille du texte'],
    answer:   2,
  },
  {
    sort_order: 7,
    question: 'Quel graphique convient généralement pour comparer plusieurs catégories ?',
    options:  ['Diagramme en barres', 'Image décorative', 'Zone de texte', 'Tableau sans données'],
    answer:   0,
  },
  // Course 4 — 3 questions
  {
    sort_order: 8,
    question: 'Quelle fonction permet d\'effectuer une somme selon un critère ?',
    options:  ['NB', 'SOMME.SI', 'GAUCHE', 'MAINTENANT'],
    answer:   1,
  },
  {
    sort_order: 9,
    question: 'Quel outil permet de synthétiser rapidement un grand tableau de données ?',
    options:  ['Tableau croisé dynamique', 'Zone de texte', 'WordArt', 'En-tête de page'],
    answer:   0,
  },
  {
    sort_order: 10,
    question: 'Quelle opération est recommandée avant l\'analyse d\'une base de données ?',
    options:  ['Ajouter des doublons', 'Supprimer les titres', 'Nettoyer et vérifier les données', 'Modifier les résultats attendus'],
    answer:   2,
  },
  // Course 5 — 2 questions
  {
    sort_order: 11,
    question: 'Quel est l\'objectif principal d\'un tableau de bord ?',
    options:  ['Multiplier les fichiers', 'Présenter les indicateurs essentiels pour faciliter le suivi et la décision', 'Remplacer toutes les données sources', 'Supprimer les contrôles'],
    answer:   1,
  },
  {
    sort_order: 12,
    question: 'Quel est l\'intérêt de lier un graphique Excel à Word ?',
    options:  ['Faciliter sa mise à jour lorsque les données changent', 'Empêcher toute modification', 'Supprimer les formules', 'Convertir automatiquement les données en images fixes'],
    answer:   0,
  },
  // Course 6 — 3 questions
  {
    sort_order: 13,
    question: 'Quel élément doit être défini avant de configurer un agent IA ?',
    options:  ['Sa couleur uniquement', 'Son objectif, ses instructions et ses limites', 'Le nombre de fichiers disponibles uniquement', 'Le nombre d\'utilisateurs uniquement'],
    answer:   1,
  },
  {
    sort_order: 14,
    question: 'Pourquoi faut-il tester un agent IA avant son utilisation professionnelle ?',
    options:  ['Pour garantir qu\'il ne commettra jamais d\'erreur', 'Pour supprimer les procédures de validation', 'Pour évaluer la qualité de ses réponses et identifier les risques', 'Pour éviter toute intervention humaine'],
    answer:   2,
  },
  {
    sort_order: 15,
    question: 'Quelle approche convient aux données sensibles ?',
    options:  ['Les publier librement', 'Les partager sans contrôle', 'Utiliser uniquement des environnements et traitements autorisés', 'Ignorer les règles internes'],
    answer:   2,
  },
].map(q => ({ ...q, path_id: path.id }));

await insertMany('learning_quiz_questions', quizRows);
console.log('   ✓ 15 questions inserted');

// ═══════════════════════════════════════════════════════════
// 6. BADGES (6, one per course)
// ═══════════════════════════════════════════════════════════
console.log('6/7 — 6 badges…');
const badgeDefs = [
  { title: 'MADINI AI Productivity Practitioner',       description: "Décerné aux participants ayant terminé toutes les leçons du module d'intelligence artificielle générative et de productivité professionnelle.", color: '#2563EB' },
  { title: 'MADINI Advanced Word Professional',          description: "Récompense la maîtrise des techniques avancées de production, structuration et révision de documents professionnels.", color: '#1D4ED8' },
  { title: 'MADINI Visual Communication Specialist',     description: "Attribué aux apprenants ayant terminé le module de communication visuelle et de présentation professionnelle.", color: '#EA580C' },
  { title: 'MADINI Excel Data Analyst',                  description: "Certifie l'achèvement du module consacré à l'analyse des données et aux fonctionnalités avancées de Microsoft Excel.", color: '#15803D' },
  { title: 'MADINI Dashboard & Reporting Specialist',    description: "Décerné aux participants ayant terminé le module de conception de tableaux de bord et d'automatisation du reporting.", color: '#0891B2' },
  { title: 'MADINI AI Solutions Developer',              description: "Décerné aux participants ayant terminé les leçons consacrées aux agents IA métiers, à l'intégration et au projet final.", color: '#7C3AED' },
];

for (let i = 0; i < 6; i++) {
  await insert('learning_badges', { ...badgeDefs[i], course_id: courses[i].id });
  console.log(`   ✓ ${badgeDefs[i].title}`);
}

// ═══════════════════════════════════════════════════════════
// 7. LIVE SESSIONS (7)  — UTC+2 → stored as UTC
// ═══════════════════════════════════════════════════════════
console.log('7/7 — 7 live sessions…');

const sessionRows = [
  {
    title:        'Session 0 — Cadrage et diagnostic',
    description:  'Présentation du programme, diagnostic des besoins et constitution des groupes de travail.',
    host:         'Dr. Sapiens Ndatabaye Kanyunyi',
    scheduled_at: '2026-11-13T12:30:00Z',   // 14:30 UTC+2
    status:       'recorded',
    color:        '#D4AF37',
    icon:         'Video',
    zoom_url:     null,
    recording_url: null,
  },
  {
    title:        'Session 1 — IA générative et productivité',
    description:  "Introduction à l'IA générative, ingénierie des prompts, éthique et agents IA métiers.",
    host:         'Dr. Sapiens Ndatabaye Kanyunyi',
    scheduled_at: '2026-11-19T13:30:00Z',   // 15:30 UTC+2
    status:       'upcoming',
    color:        '#2563EB',
    icon:         'Video',
    zoom_url:     null,
    recording_url: null,
  },
  {
    title:        'Session 2 — Microsoft Word avancé',
    description:  'Styles hiérarchiques, modèles institutionnels et révision collaborative.',
    host:         'Dr. Sapiens Ndatabaye Kanyunyi',
    scheduled_at: '2026-11-20T12:30:00Z',   // 14:30 UTC+2
    status:       'upcoming',
    color:        '#1D4ED8',
    icon:         'Video',
    zoom_url:     null,
    recording_url: null,
  },
  {
    title:        'Session 3 — PowerPoint et narration visuelle',
    description:  'Storytelling, conception professionnelle et visualisation des résultats.',
    host:         'Dr. Sapiens Ndatabaye Kanyunyi',
    scheduled_at: '2026-11-26T13:30:00Z',   // 15:30 UTC+2
    status:       'upcoming',
    color:        '#EA580C',
    icon:         'Video',
    zoom_url:     null,
    recording_url: null,
  },
  {
    title:        'Session 4 — Microsoft Excel avancé',
    description:  "Fonctions avancées, nettoyage des données, tableaux croisés dynamiques et suivi budgétaire.",
    host:         'Dr. Sapiens Ndatabaye Kanyunyi',
    scheduled_at: '2026-11-27T12:30:00Z',   // 14:30 UTC+2
    status:       'upcoming',
    color:        '#15803D',
    icon:         'Video',
    zoom_url:     null,
    recording_url: null,
  },
  {
    title:        'Session 5 — Tableaux de bord et intégration',
    description:  "Création de tableaux de bord, indicateurs et intégration Excel–Word.",
    host:         'Dr. Sapiens Ndatabaye Kanyunyi',
    scheduled_at: '2026-12-03T13:30:00Z',   // 15:30 UTC+2
    status:       'upcoming',
    color:        '#0891B2',
    icon:         'Video',
    zoom_url:     null,
    recording_url: null,
  },
  {
    title:        'Session 6 — Intégration, évaluation et clôture',
    description:  "Présentation des agents IA, évaluation des acquis et clôture des sessions.",
    host:         'Dr. Sapiens Ndatabaye Kanyunyi',
    scheduled_at: '2026-12-04T12:30:00Z',   // 14:30 UTC+2
    status:       'upcoming',
    color:        '#7C3AED',
    icon:         'Video',
    zoom_url:     null,
    recording_url: null,
  },
];

await insertMany('learning_live_sessions', sessionRows);
console.log('   ✓ 7 sessions inserted');

// ═══════════════════════════════════════════════════════════
// SUMMARY
// ═══════════════════════════════════════════════════════════
console.log('\n╔══════════════════════════════════════════════════════╗');
console.log('║  MADINI LMS SEED COMPLETE                           ║');
console.log('╠══════════════════════════════════════════════════════╣');
console.log(`║  Path:          ${path.id.slice(0, 36)} ║`);
console.log(`║  Instructor:    ${instructor.id.slice(0, 36)} ║`);
console.log('║  Courses:       6                                    ║');
console.log(`║  Lessons:       ${totalLessons}                                   ║`);
console.log('║  Quiz Q:        15                                   ║');
console.log('║  Badges:        6                                    ║');
console.log('║  Live sessions: 7 (1 recorded, 6 upcoming)          ║');
console.log('╚══════════════════════════════════════════════════════╝');
