"""
Seed MADINI learning content:
  - Quiz questions (8 per session)
  - Exercises (3 per session)
  - Session sections / modules (5 per session)
Run: python3 seed_madini_learning.py
"""
import os, requests, json
from dotenv import load_dotenv
load_dotenv()

URL  = os.getenv("SUPABASE_URL")
KEY  = os.getenv("SUPABASE_SERVICE_ROLE_KEY")
H    = {"apikey": KEY, "Authorization": f"Bearer {KEY}", "Content-Type": "application/json", "Prefer": "return=minimal"}

def post(table, rows):
    r = requests.post(f"{URL}/rest/v1/{table}", headers=H, json=rows)
    if r.status_code not in (200, 201):
        print(f"  ERROR {table}: {r.text[:200]}")
    else:
        print(f"  ✅ {len(rows)} rows → {table}")

def get_sessions():
    r = requests.get(f"{URL}/rest/v1/learning_live_sessions?select=id,title&order=scheduled_at", headers=H)
    return r.json()

sessions = get_sessions()
sid = {s["title"][:30]: s["id"] for s in sessions}
print("Sessions found:")
for t, i in sid.items():
    print(f"  {t[:45]}  →  {i[:8]}")

# ─────────────────────────────────────────────
# helper: resolve session id by partial title
# ─────────────────────────────────────────────
def S(partial):
    for t, i in sid.items():
        if partial.lower() in t.lower():
            return i
    raise ValueError(f"Session not found: {partial}")

# ══════════════════════════════════════════════
#  QUIZ QUESTIONS  (8 per session)
# ══════════════════════════════════════════════
print("\n── Quiz questions ──")

quiz = []

# Session 0 — Cadrage & diagnostic
s0 = S("cadrage")
quiz += [
    {"session_id": s0, "sort_order": 1,
     "question": "Que signifie l'acronyme MADINI dans le contexte de ce programme ?",
     "options": ["Méthodes d'Administration Digitale et Numérique Innovante", "Module d'Apprentissage Digital et Numérique Intégré", "Mécanisme d'Appui au Développement des Industries Numériques et Informatiques", "Formation aux Outils Bureautiques du Secteur Minier"],
     "answer": 2,
     "explanation": "MADINI signifie Mécanisme d'Appui au Développement des Industries Numériques et Informatiques — un programme porté par International Alert RDC et BEST RDC."},
    {"session_id": s0, "sort_order": 2,
     "question": "Quel est l'objectif principal du programme MADINI ?",
     "options": ["Former des ingénieurs en informatique", "Renforcer les compétences numériques des acteurs du secteur extractif en RDC", "Créer une plateforme de e-commerce pour les minerais", "Développer des logiciels spécialisés pour les mines"],
     "answer": 1,
     "explanation": "MADINI vise à renforcer les compétences numériques — bureautique avancée et IA — des professionnels du secteur extractif en RDC."},
    {"session_id": s0, "sort_order": 3,
     "question": "Combien de sessions de formation compose le programme MADINI ?",
     "options": ["4 sessions", "5 sessions", "7 sessions", "10 sessions"],
     "answer": 2,
     "explanation": "Le programme compte 7 sessions allant du cadrage initial au cas pratique d'intégration finale."},
    {"session_id": s0, "sort_order": 4,
     "question": "Quelle organisation co-implémente le programme MADINI avec International Alert RDC ?",
     "options": ["MONUSCO", "BEST RDC", "GIZ", "Banque Mondiale"],
     "answer": 1,
     "explanation": "BEST RDC est le partenaire co-implémenteur aux côtés d'International Alert RDC."},
    {"session_id": s0, "sort_order": 5,
     "question": "Qu'est-ce qu'un diagnostic de compétences numériques ?",
     "options": ["Un test d'aptitude physique", "Une évaluation des niveaux actuels de maîtrise des outils digitaux", "Un audit financier de l'organisation", "Un contrôle de la connexion Internet"],
     "answer": 1,
     "explanation": "Le diagnostic de compétences numériques permet d'identifier le niveau actuel de chaque participant pour adapter la formation."},
    {"session_id": s0, "sort_order": 6,
     "question": "Quel outil principal est utilisé dans la bureautique professionnelle selon ce programme ?",
     "options": ["Google Suite uniquement", "Open Office", "Microsoft Office 365", "LibreOffice"],
     "answer": 2,
     "explanation": "Le programme se concentre sur Microsoft Office 365 (Word, Excel, PowerPoint) largement utilisé dans le secteur extractif en RDC."},
    {"session_id": s0, "sort_order": 7,
     "question": "Quel est l'avantage principal d'une formation en présentiel combinée à des ressources en ligne ?",
     "options": ["Réduire les coûts de formation", "Permettre des interactions directes et l'accès aux ressources à distance", "Remplacer complètement le formateur", "Éviter les devoirs et exercices"],
     "answer": 1,
     "explanation": "La formation hybride combine les interactions riches du présentiel avec la flexibilité des ressources numériques accessibles à tout moment."},
    {"session_id": s0, "sort_order": 8,
     "question": "Pourquoi la transformation numérique est-elle importante pour le secteur minier en RDC ?",
     "options": ["Elle n'est pas pertinente pour ce secteur", "Elle améliore la traçabilité, la transparence et l'efficacité opérationnelle", "Elle remplace entièrement les travailleurs sur le terrain", "Elle concerne uniquement les grandes entreprises internationales"],
     "answer": 1,
     "explanation": "La transformation numérique améliore la gouvernance, la traçabilité des minerais, la transparence et l'efficacité — enjeux cruciaux pour le secteur extractif en RDC."},
]

# Session 1 — IA Générative
s1 = S("artificielle")
quiz += [
    {"session_id": s1, "sort_order": 1,
     "question": "Qu'est-ce que l'Intelligence Artificielle Générative ?",
     "options": ["Un robot physique qui remplace l'humain", "Un système IA capable de créer du contenu original (texte, images, code)", "Un antivirus avancé", "Un logiciel de comptabilité automatisée"],
     "answer": 1,
     "explanation": "L'IA générative utilise des modèles d'apprentissage profond pour produire du contenu original — textes, images, code, musique — en réponse à des instructions."},
    {"session_id": s1, "sort_order": 2,
     "question": "Quel est le rôle d'un 'prompt' dans l'utilisation d'un outil d'IA générative ?",
     "options": ["C'est le nom du logiciel IA", "C'est l'instruction ou la question envoyée à l'IA pour obtenir une réponse", "C'est un type de virus informatique", "C'est le bouton pour démarrer le programme"],
     "answer": 1,
     "explanation": "Un prompt est l'instruction textuelle fournie à l'IA. La qualité du prompt détermine directement la qualité et la pertinence de la réponse obtenue."},
    {"session_id": s1, "sort_order": 3,
     "question": "Parmi ces outils, lequel est un assistant IA génératif ?",
     "options": ["Microsoft Excel", "ChatGPT", "Adobe Photoshop", "Google Maps"],
     "answer": 1,
     "explanation": "ChatGPT (OpenAI), Claude (Anthropic) et Microsoft Copilot sont des assistants IA génératifs. Excel, Photoshop et Maps sont des logiciels classiques."},
    {"session_id": s1, "sort_order": 4,
     "question": "Qu'est-ce que Microsoft Copilot ?",
     "options": ["Un nouveau nom pour Microsoft Word", "L'assistant IA intégré à Microsoft 365 pour améliorer la productivité", "Un service cloud de sauvegarde de données", "Un outil de conception graphique"],
     "answer": 1,
     "explanation": "Microsoft Copilot est l'assistant IA intégré à toute la suite Microsoft 365 (Word, Excel, PowerPoint, Teams) pour automatiser et améliorer le travail."},
    {"session_id": s1, "sort_order": 5,
     "question": "Quel est le principal risque à connaître lors de l'utilisation d'une IA générative pour des rapports professionnels ?",
     "options": ["L'IA est trop lente à répondre", "L'IA peut produire des informations inexactes ou inventées (hallucinations)", "L'IA refuse toujours les demandes professionnelles", "L'IA coûte toujours très cher"],
     "answer": 1,
     "explanation": "Les 'hallucinations' sont le principal risque : l'IA peut présenter avec confiance des informations incorrectes. Il faut toujours vérifier les faits importants."},
    {"session_id": s1, "sort_order": 6,
     "question": "Quelle technique de prompt améliore significativement les résultats de l'IA ?",
     "options": ["Écrire en majuscules pour être compris", "Fournir un contexte précis, un rôle et des exemples dans le prompt", "Écrire le plus court possible", "Utiliser des mots-clés sans phrases complètes"],
     "answer": 1,
     "explanation": "Un bon prompt spécifie un rôle ('Tu es un expert en...'), fournit du contexte, indique le format souhaité et donne des exemples si nécessaire."},
    {"session_id": s1, "sort_order": 7,
     "question": "Comment l'IA générative peut-elle être utile pour rédiger un rapport sectoriel ?",
     "options": ["Elle ne peut pas aider pour ce type de document", "Elle peut proposer une structure, reformuler, traduire et synthétiser des informations", "Elle remplace entièrement l'expertise du rédacteur", "Elle envoie automatiquement le rapport aux destinataires"],
     "answer": 1,
     "explanation": "L'IA est un puissant assistant pour la rédaction : elle structure, reformule, améliore le style et synthétise — mais l'expertise et la validation restent humaines."},
    {"session_id": s1, "sort_order": 8,
     "question": "Dans le secteur extractif, quelle application concrète de l'IA générative est la plus immédiate ?",
     "options": ["Remplacer les géologues sur le terrain", "Automatiser la rédaction de rapports, synthétiser des données et préparer des communications", "Contrôler physiquement les machines minières", "Prédire les prix des minerais avec 100% de précision"],
     "answer": 1,
     "explanation": "L'application la plus immédiate est la productivité bureautique : rédaction de rapports, synthèses de réunions, traduction de documents, préparation de présentations."},
]

# Session 2 — Microsoft Word
s2 = S("word")
quiz += [
    {"session_id": s2, "sort_order": 1,
     "question": "À quoi servent les 'Styles' dans Microsoft Word ?",
     "options": ["Changer la couleur de fond de la page", "Appliquer une mise en forme cohérente et permettre la navigation dans le document", "Insérer des images automatiquement", "Enregistrer le document en PDF"],
     "answer": 1,
     "explanation": "Les styles (Titre 1, Titre 2, Normal...) assurent la cohérence visuelle et permettent de générer automatiquement une table des matières et de naviguer dans le document."},
    {"session_id": s2, "sort_order": 2,
     "question": "Quelle fonctionnalité Word permet d'envoyer un même document à plusieurs personnes avec des informations personnalisées ?",
     "options": ["Suivi des modifications", "Publipostage (Mail Merge)", "Protection du document", "Insertion de commentaires"],
     "answer": 1,
     "explanation": "Le publipostage (Mailings > Démarrer la fusion et le publipostage) permet de créer automatiquement des lettres, étiquettes ou emails personnalisés à partir d'une base de données."},
    {"session_id": s2, "sort_order": 3,
     "question": "Comment activer le suivi des modifications dans Word ?",
     "options": ["Fichier > Enregistrer sous", "Révision > Suivi des modifications (ou Ctrl+Maj+E)", "Insertion > Tableau", "Affichage > Zoom"],
     "answer": 1,
     "explanation": "Le suivi des modifications (Révision > Suivi des modifications) enregistre toutes les corrections faites par chaque collaborateur, permettant leur acceptation ou rejet."},
    {"session_id": s2, "sort_order": 4,
     "question": "Qu'est-ce qu'un modèle (template) Word ?",
     "options": ["Un document vierge standard", "Un fichier .dotx contenant mise en forme, styles et éléments réutilisables", "Une image insérée dans le document", "Un raccourci clavier personnalisé"],
     "answer": 1,
     "explanation": "Un modèle (.dotx) est un document pré-formaté avec styles, en-têtes, pieds de page et structures réutilisables — idéal pour standardiser les rapports d'organisation."},
    {"session_id": s2, "sort_order": 5,
     "question": "Quel est le raccourci clavier pour créer un tableau des matières automatique dans Word ?",
     "options": ["Ctrl+T", "Références > Table des matières (puis choisir le format)", "Ctrl+Maj+M", "Insertion > Tableau"],
     "answer": 1,
     "explanation": "La table des matières automatique se génère via Références > Table des matières, en utilisant les styles Titre 1, Titre 2, etc. Elle se met à jour automatiquement."},
    {"session_id": s2, "sort_order": 6,
     "question": "Pourquoi utiliser les 'sauts de section' dans un long document professionnel ?",
     "options": ["Pour imprimer rapidement", "Pour appliquer des mises en page différentes (portrait/paysage) dans le même document", "Pour supprimer des pages vides", "Pour insérer des numéros de page"],
     "answer": 1,
     "explanation": "Les sauts de section permettent d'avoir des orientations, marges ou numérotations différentes dans différentes parties du même document — utile pour les rapports complexes."},
    {"session_id": s2, "sort_order": 7,
     "question": "Comment protéger un document Word contre les modifications non autorisées ?",
     "options": ["Enregistrer en lecture seule sur le bureau", "Révision > Restreindre la modification, ou Fichier > Informations > Protéger le document", "Supprimer le fichier original", "Envoyer par email en BCC"],
     "answer": 1,
     "explanation": "Word permet de protéger les documents avec un mot de passe (Révision > Restreindre la modification) pour contrôler qui peut modifier quoi."},
    {"session_id": s2, "sort_order": 8,
     "question": "Quelle est la meilleure pratique pour un document rapport professionnel dans le secteur minier ?",
     "options": ["Utiliser des polices différentes pour chaque section", "Appliquer des styles cohérents, une table des matières, des en-têtes avec logo et une numérotation de pages", "Écrire tout en majuscules pour la lisibilité", "Éviter les images et tableaux pour réduire la taille du fichier"],
     "answer": 1,
     "explanation": "Un rapport professionnel de qualité utilise des styles cohérents, une table des matières automatique, des en-têtes avec logo organisationnel et une pagination claire."},
]

# Session 3 — PowerPoint
s3 = S("powerpoint")
quiz += [
    {"session_id": s3, "sort_order": 1,
     "question": "Qu'est-ce que le masque des diapositives dans PowerPoint ?",
     "options": ["Une diapositive cachée dans la présentation", "Le modèle global qui contrôle l'apparence de toutes les diapositives", "Un outil pour masquer du texte confidentiel", "Un thème téléchargeable en ligne"],
     "answer": 1,
     "explanation": "Le masque des diapositives (Affichage > Masque des diapositives) définit la mise en page, les polices, les couleurs et le logo qui s'appliquent à toute la présentation."},
    {"session_id": s3, "sort_order": 2,
     "question": "Quel est le principe du storytelling dans une présentation professionnelle ?",
     "options": ["Raconter des histoires fictives pour divertir", "Structurer le contenu comme un récit avec problème, analyse et solution pour engager l'audience", "Utiliser le maximum d'animations possibles", "Remplir chaque diapositive de texte détaillé"],
     "answer": 1,
     "explanation": "Le storytelling structure la présentation comme un récit : contexte/problème → analyse → solution → appel à l'action. Cela engage l'audience émotionnellement et cognitivement."},
    {"session_id": s3, "sort_order": 3,
     "question": "Quelle règle de conception aide à rendre une diapositive plus lisible ?",
     "options": ["Mettre le maximum d'informations sur chaque diapositive", "La règle des 6×6 : maximum 6 points par diapositive, 6 mots par point", "Utiliser au moins 5 couleurs différentes par slide", "Écrire en police taille 10 pour plus d'informations"],
     "answer": 1,
     "explanation": "La règle des 6×6 (ou similaire) limite le texte pour garder les slides aérées. La présentation doit compléter ce que vous dites, pas le répéter entièrement."},
    {"session_id": s3, "sort_order": 4,
     "question": "Comment créer une infographie percutante dans PowerPoint ?",
     "options": ["Copier-coller depuis Excel directement", "Utiliser les formes SmartArt, les icônes et les graphiques intégrés avec une palette de couleurs cohérente", "Insérer uniquement des photos", "Utiliser uniquement des listes à puces"],
     "answer": 1,
     "explanation": "PowerPoint offre SmartArt, des graphiques liés à Excel, des icônes et des formes personnalisables pour créer des visuels professionnels — clé du storytelling visuel."},
    {"session_id": s3, "sort_order": 5,
     "question": "Quelle est la meilleure pratique pour les animations dans une présentation professionnelle ?",
     "options": ["Utiliser toutes les animations disponibles pour montrer la maîtrise de l'outil", "Utiliser des animations subtiles et cohérentes uniquement pour guider l'attention", "Éviter complètement toute animation", "Utiliser des animations sonores pour chaque élément"],
     "answer": 1,
     "explanation": "Les animations doivent être subtiles (apparition, fondu) et utilisées avec parcimonie pour guider l'œil — pas pour impressionner. L'excès distrait du message."},
    {"session_id": s3, "sort_order": 6,
     "question": "Comment partager une présentation PowerPoint pour qu'elle soit accessible sans PowerPoint installé ?",
     "options": ["L'envoyer uniquement en .pptx", "L'exporter en PDF ou la partager via Microsoft OneDrive/PowerPoint Online", "La convertir en document Word", "L'imprimer en papier uniquement"],
     "answer": 1,
     "explanation": "Exporter en PDF préserve la mise en forme et est universellement lisible. OneDrive permet de partager un lien pour présenter depuis n'importe quel navigateur."},
    {"session_id": s3, "sort_order": 7,
     "question": "Quel format de diapositive est recommandé pour les présentations modernes ?",
     "options": ["4:3 (format standard)", "16:9 (format large)", "16:10 (format tablette)", "Carré 1:1"],
     "answer": 1,
     "explanation": "Le format 16:9 est devenu le standard pour les présentations modernes — il correspond aux écrans larges, projecteurs et téléconférences actuels."},
    {"session_id": s3, "sort_order": 8,
     "question": "Comment préparer une présentation percutante pour des parties prenantes du secteur minier ?",
     "options": ["Mettre le plus possible de données brutes", "Synthétiser les points clés avec des visuels de données clairs, un récit structuré et des recommandations concrètes", "Lire mot à mot le texte sur les diapositives", "Éviter les graphiques pour plus de simplicité"],
     "answer": 1,
     "explanation": "Pour les décideurs du secteur minier, une présentation efficace synthétise les données en visuels clairs (graphiques, cartes), suit un récit logique et propose des recommandations actionnables."},
]

# Session 4 — Excel Avancé
s4 = S("excel avancé")
quiz += [
    {"session_id": s4, "sort_order": 1,
     "question": "Quelle formule Excel permet de rechercher une valeur dans une colonne et de retourner une valeur d'une autre colonne de la même ligne ?",
     "options": ["SOMME", "RECHERCHEV (VLOOKUP)", "NB.SI", "CONCATENER"],
     "answer": 1,
     "explanation": "RECHERCHEV (ou VLOOKUP) cherche une valeur dans la première colonne d'une plage et retourne la valeur d'une autre colonne de la même ligne. Ex: =RECHERCHEV(A2;Tableau;3;0)"},
    {"session_id": s4, "sort_order": 2,
     "question": "Qu'est-ce qu'un Tableau Croisé Dynamique (TCD) dans Excel ?",
     "options": ["Un tableau avec des formules complexes", "Un outil pour résumer, analyser et visualiser de grandes quantités de données interactivement", "Un graphique automatique", "Une feuille de calcul protégée"],
     "answer": 1,
     "explanation": "Un TCD (Insertion > Tableau Croisé Dynamique) permet de synthétiser des milliers de lignes de données en quelques clics — regroupements, sommes, moyennes, filtres interactifs."},
    {"session_id": s4, "sort_order": 3,
     "question": "Quelle combinaison de formules remplace avantageusement RECHERCHEV pour des recherches flexibles ?",
     "options": ["SOMME + NB.SI", "INDEX + EQUIV (INDEX/MATCH)", "SI + OU", "CONCATENER + GAUCHE"],
     "answer": 1,
     "explanation": "INDEX+EQUIV est plus puissant que RECHERCHEV : recherche dans n'importe quelle direction, non sensible à l'ordre des colonnes, et plus rapide sur de grandes plages."},
    {"session_id": s4, "sort_order": 4,
     "question": "Comment 'figer' des cellules dans une formule pour qu'elles ne changent pas lors de la copie ?",
     "options": ["Utiliser des guillemets autour des références", "Ajouter le symbole $ avant la colonne et/ou la ligne (ex: $A$1)", "Mettre la formule en gras", "Utiliser la touche F4 sur la référence"],
     "answer": 3,
     "explanation": "F4 (ou saisir manuellement $) fige les références. $A$1 = référence absolue ; $A1 = colonne fixe, ligne variable ; A$1 = ligne fixe, colonne variable."},
    {"session_id": s4, "sort_order": 5,
     "question": "À quoi sert la formule SOMMEPROD dans Excel ?",
     "options": ["Additionner des produits achetés", "Multiplier des plages de cellules et sommer les résultats — très utile pour des calculs conditionnels complexes", "Créer automatiquement des graphiques", "Fusionner plusieurs feuilles en une"],
     "answer": 1,
     "explanation": "SOMMEPROD multiplie des matrices élément par élément puis additionne. Utilisé pour des SOMME.SI multi-critères complexes : =SOMMEPROD((A:A=\"or\")*(B:B>100)*C:C)"},
    {"session_id": s4, "sort_order": 6,
     "question": "Qu'est-ce que la validation des données dans Excel et pourquoi l'utiliser ?",
     "options": ["Un outil de vérification orthographique", "Une fonctionnalité qui restreint le type de données saisissables dans une cellule pour éviter les erreurs", "Un rapport automatique de qualité des données", "Un outil de sauvegarde automatique"],
     "answer": 1,
     "explanation": "La validation des données (Données > Validation) crée des listes déroulantes, limite les saisies (nombre, date, longueur) et affiche des messages d'erreur — clé pour les formulaires de collecte."},
    {"session_id": s4, "sort_order": 7,
     "question": "Qu'est-ce qu'une macro VBA dans Excel ?",
     "options": ["Un raccourci clavier personnalisé", "Un programme enregistré ou écrit en Visual Basic qui automatise des tâches répétitives", "Un modèle de tableau coloré", "Un filtre automatique avancé"],
     "answer": 1,
     "explanation": "Les macros VBA (Développeur > Macros) permettent d'automatiser des séquences d'actions répétitives — idéal pour les mises en forme hebdomadaires, imports de données, etc."},
    {"session_id": s4, "sort_order": 8,
     "question": "Dans le secteur minier, pour quelle tâche Excel avancé est-il particulièrement utile ?",
     "options": ["Concevoir des plans géologiques en 3D", "Analyser les données de production, suivi des coûts et reporting consolidé par site/minerai", "Remplacer les logiciels spécialisés de géologie", "Gérer les communications par email"],
     "answer": 1,
     "explanation": "Excel avancé est indispensable pour l'analyse de production, le suivi des coûts opérationnels, la consolidation de données multi-sites et la préparation des rapports de conformité."},
]

# Session 5 — Dashboards
s5 = S("dashboard")
quiz += [
    {"session_id": s5, "sort_order": 1,
     "question": "Qu'est-ce qu'un tableau de bord (dashboard) dans Excel ?",
     "options": ["Un tableau avec des formules complexes", "Un espace visuel unique regroupant les indicateurs clés de performance pour la prise de décision", "Une feuille protégée avec mots de passe", "Un ensemble de macros automatisées"],
     "answer": 1,
     "explanation": "Un dashboard est une vue synthétique et visuelle des KPIs essentiels d'une organisation, permettant aux décideurs de comprendre rapidement la situation et d'agir."},
    {"session_id": s5, "sort_order": 2,
     "question": "Qu'est-ce que Power Query dans Excel ?",
     "options": ["Un outil de dessin graphique", "Un moteur de transformation et de nettoyage de données qui connecte Excel à des sources multiples", "Un langage de programmation comme VBA", "Un service cloud de stockage"],
     "answer": 1,
     "explanation": "Power Query (Données > Obtenir et transformer) permet d'importer, nettoyer et transformer automatiquement des données depuis Excel, CSV, bases de données, web — sans formules complexes."},
    {"session_id": s5, "sort_order": 3,
     "question": "Qu'est-ce qu'un Segment (Slicer) dans un tableau croisé dynamique Excel ?",
     "options": ["Un outil pour couper une image", "Un bouton de filtre visuel et interactif pour filtrer facilement le TCD et les graphiques liés", "Une formule de découpage de texte", "Un type de graphique spécial"],
     "answer": 1,
     "explanation": "Un segment (Insertion > Segment) crée des boutons de filtres visuels reliés à un TCD. Les utilisateurs cliquent pour filtrer — idéal pour les dashboards interactifs."},
    {"session_id": s5, "sort_order": 4,
     "question": "Comment relier plusieurs graphiques Excel à une seule source de données mise à jour automatiquement ?",
     "options": ["Copier-coller les données manuellement dans chaque graphique", "Utiliser des TCD liés à la même plage de données source et des segments partagés", "Créer des graphiques indépendants sur chaque feuille", "Exporter les données vers PowerPoint"],
     "answer": 1,
     "explanation": "Des TCD basés sur la même source de données, avec des segments connectés (clic droit > Connexion de rapport), permettent des graphiques synchronisés qui se filtrent ensemble."},
    {"session_id": s5, "sort_order": 5,
     "question": "Quel type de graphique Excel est le plus adapté pour montrer l'évolution des volumes de production dans le temps ?",
     "options": ["Graphique en secteurs (camembert)", "Graphique en courbes ou histogramme avec axe temporel", "Graphique en nuage de points", "Graphique en radar"],
     "answer": 1,
     "explanation": "Les courbes ou histogrammes avec axe temporel montrent clairement les tendances. Les secteurs (camembert) servent pour les proportions, pas pour les évolutions temporelles."},
    {"session_id": s5, "sort_order": 6,
     "question": "Qu'est-ce que la mise en forme conditionnelle dans Excel et comment est-elle utile dans un dashboard ?",
     "options": ["Une façon de protéger les cellules", "Une fonctionnalité qui change automatiquement la couleur des cellules selon leur valeur (vert = bon, rouge = alerte)", "Un outil d'impression automatique", "Un type de validation des données"],
     "answer": 1,
     "explanation": "La mise en forme conditionnelle (Accueil > Mise en forme conditionnelle) colore automatiquement les cellules selon des seuils — idéal pour les indicateurs de performance dans un dashboard."},
    {"session_id": s5, "sort_order": 7,
     "question": "Comment automatiser l'actualisation des données d'un dashboard Excel connecté à une source externe ?",
     "options": ["Copier-coller les nouvelles données manuellement chaque semaine", "Utiliser Power Query avec actualisation automatique au démarrage ou planifiée", "Supprimer et recréer le fichier chaque fois", "Envoyer un email avec les nouvelles données"],
     "answer": 1,
     "explanation": "Power Query peut être configuré pour s'actualiser automatiquement à l'ouverture du fichier (Données > Actualiser tout ou propriétés de connexion > Actualiser en arrière-plan)."},
    {"session_id": s5, "sort_order": 8,
     "question": "Pour un dashboard de suivi minier en RDC, quels KPIs sont les plus pertinents à inclure ?",
     "options": ["Uniquement les KPIs financiers de la maison mère", "Volumes de production par site/minerai, coûts opérationnels, incidents de sécurité, conformité réglementaire", "Données météorologiques locales uniquement", "Statistiques des réseaux sociaux de l'entreprise"],
     "answer": 1,
     "explanation": "Un dashboard minier pertinent suit : volumes de production (par minerai et par site), coûts unitaires, ratio incidents/sécurité, conformité ITIE/OCDE et état des paiements de redevances."},
]

# Session 6 — Intégration & Évaluation
s6 = S("intégration")
quiz += [
    {"session_id": s6, "sort_order": 1,
     "question": "Qu'est-ce qu'un projet intégrateur dans le cadre d'une formation bureautique ?",
     "options": ["Un examen théorique sur les logiciels", "Un projet pratique qui combine plusieurs compétences apprises pour résoudre un problème réel de l'organisation", "Un rapport sur l'historique des logiciels", "Une présentation sans rapport avec le travail"],
     "answer": 1,
     "explanation": "Le projet intégrateur est l'aboutissement de la formation : créer un livrable réel (rapport Word + présentation PowerPoint + dashboard Excel + IA) pour votre organisation."},
    {"session_id": s6, "sort_order": 2,
     "question": "Comment l'IA générative peut-elle être intégrée dans votre workflow de rédaction de rapports professionnels ?",
     "options": ["En remplaçant complètement le travail de rédaction", "En aidant à structurer, reformuler, synthétiser et vérifier la cohérence — tout en conservant la validation humaine finale", "En envoyant automatiquement les rapports aux parties prenantes", "En créant uniquement des images pour le rapport"],
     "answer": 1,
     "explanation": "L'IA est un collaborateur : elle accélère la rédaction (structure, reformulation, synthèse) mais l'expertise sectorielle, la validation des faits et la signature restent humaines."},
    {"session_id": s6, "sort_order": 3,
     "question": "Quelle est la démarche recommandée pour développer un tableau de bord de suivi pour votre organisation ?",
     "options": ["Commencer directement à coder des formules complexes", "Identifier les KPIs avec les parties prenantes, collecter/nettoyer les données, puis construire le dashboard", "Copier un modèle générique sur Internet", "Déléguer entièrement la tâche à un prestataire IT"],
     "answer": 1,
     "explanation": "Un bon dashboard nécessite : (1) définir les KPIs avec les décideurs, (2) auditer les sources de données disponibles, (3) nettoyer et structurer, puis (4) construire et tester le dashboard."},
    {"session_id": s6, "sort_order": 4,
     "question": "Comment maintenir vos compétences numériques après la formation ?",
     "options": ["Attendre la prochaine formation formelle", "Pratiquer régulièrement, suivre des ressources en ligne (Microsoft Learn, YouTube), rejoindre des communautés pratiques", "Utiliser uniquement les fonctionnalités déjà maîtrisées", "Acheter tous les livres disponibles sur le sujet"],
     "answer": 1,
     "explanation": "Le maintien des compétences passe par la pratique quotidienne, les ressources gratuites (Microsoft Learn, YouTube, cours en ligne), et le partage des connaissances avec les collègues."},
    {"session_id": s6, "sort_order": 5,
     "question": "Qu'est-ce que la transformation numérique implique pour une organisation du secteur extractif ?",
     "options": ["Acheter les derniers équipements technologiques uniquement", "Repenser les processus, développer les compétences, adopter des outils digitaux et changer la culture organisationnelle", "Remplacer tous les employés par des robots", "Sous-traiter toutes les activités IT à des experts"],
     "answer": 1,
     "explanation": "La transformation numérique est un changement organisationnel profond : elle nécessite de nouvelles compétences, des processus repensés, une culture d'innovation et des outils adaptés."},
    {"session_id": s6, "sort_order": 6,
     "question": "Comment partager efficacement les connaissances acquises avec vos collègues non-participants ?",
     "options": ["Garder les connaissances pour soi afin d'avoir un avantage concurrentiel", "Organiser des sessions de partage, créer des guides simples et accompagner les collègues dans la pratique", "Envoyer uniquement les supports de cours par email", "Attendre que la direction organise une autre formation"],
     "answer": 1,
     "explanation": "Le partage de connaissances multiplie l'impact de la formation : sessions de partage internes, coaching pair-à-pair, création de guides pratiques pour le contexte spécifique de l'organisation."},
    {"session_id": s6, "sort_order": 7,
     "question": "Quel format est le plus professionnel pour soumettre un rapport final dans le secteur minier congolais ?",
     "options": ["Un email avec des notes en vrac", "Un document Word bien structuré (Table des matières, styles, pagination) + PDF pour la diffusion", "Un fichier Excel brut sans mise en forme", "Un message WhatsApp avec pièces jointes"],
     "answer": 1,
     "explanation": "Le standard professionnel est un document Word maîtrisé (styles, TDM, pagination, logo) exporté en PDF pour la distribution — format universel, professionnel et non-modifiable."},
    {"session_id": s6, "sort_order": 8,
     "question": "Après cette formation, quel est l'indicateur principal de succès pour votre organisation ?",
     "options": ["Avoir passé tous les quiz avec 100%", "Appliquer concrètement les compétences dans le travail quotidien pour améliorer l'efficacité organisationnelle", "Acheter tous les logiciels Microsoft", "Former 10 autres personnes immédiatement"],
     "answer": 1,
     "explanation": "Le vrai succès est l'application : rapports mieux structurés, tableaux de bord opérationnels, utilisation de l'IA pour gagner du temps — impacts mesurables sur la performance organisationnelle."},
]

post("learning_quiz_questions", quiz)

# ══════════════════════════════════════════════
#  EXERCISES  (3 per session)
# ══════════════════════════════════════════════
print("\n── Exercises ──")

exercises = []

# Session 0
exercises += [
    {"session_id": s0, "sort_order": 1,
     "title": "Exercice 1 — Diagnostic de compétences numériques",
     "description": "Évaluez votre niveau actuel sur les principaux outils numériques.",
     "type": "reflection",
     "instructions": "Pour chaque outil ou compétence, indiquez votre niveau sur 5 (1 = débutant, 5 = expert). Soyez honnête — c'est la base de votre parcours de formation.",
     "fields": [
       {"key": "word_level", "label": "Microsoft Word", "type": "select", "options": ["1 - Débutant", "2 - Basique", "3 - Intermédiaire", "4 - Avancé", "5 - Expert"], "required": True},
       {"key": "excel_level", "label": "Microsoft Excel", "type": "select", "options": ["1 - Débutant", "2 - Basique", "3 - Intermédiaire", "4 - Avancé", "5 - Expert"], "required": True},
       {"key": "ppt_level", "label": "Microsoft PowerPoint", "type": "select", "options": ["1 - Débutant", "2 - Basique", "3 - Intermédiaire", "4 - Avancé", "5 - Expert"], "required": True},
       {"key": "ai_level", "label": "Outils d'Intelligence Artificielle (ChatGPT, Copilot...)", "type": "select", "options": ["1 - Jamais utilisé", "2 - Testé quelques fois", "3 - Utilisation régulière", "4 - Utilisateur avancé", "5 - Expert"], "required": True},
       {"key": "main_challenge", "label": "Quel est votre principal défi numérique au quotidien ?", "type": "textarea", "placeholder": "Décrivez en 2-3 phrases la difficulté numérique que vous rencontrez le plus souvent dans votre travail...", "required": True},
     ]},
    {"session_id": s0, "sort_order": 2,
     "title": "Exercice 2 — Mes objectifs de formation",
     "description": "Définissez ce que vous souhaitez accomplir grâce à cette formation.",
     "type": "reflection",
     "instructions": "La définition claire d'objectifs augmente significativement les chances d'apprentissage. Prenez 10 minutes pour répondre à ces questions avec soin.",
     "fields": [
       {"key": "goal_1", "label": "Objectif professionnel principal que vous voulez atteindre", "type": "textarea", "placeholder": "Ex: Créer des rapports trimestriels professionnels pour notre département...", "required": True},
       {"key": "goal_2", "label": "Compétence spécifique que vous voulez développer en priorité", "type": "text", "placeholder": "Ex: Maîtriser les tableaux croisés dynamiques Excel pour analyser les données de production", "required": True},
       {"key": "application", "label": "Comment allez-vous appliquer ces compétences dans votre organisation ?", "type": "textarea", "placeholder": "Décrivez un projet ou une tâche concrète dans votre organisation où ces compétences seront utilisées...", "required": True},
       {"key": "commitment", "label": "Quel est votre engagement de pratique hebdomadaire ?", "type": "select", "options": ["30 minutes par semaine", "1 heure par semaine", "2 heures par semaine", "Plus de 2 heures par semaine"], "required": True},
     ]},
    {"session_id": s0, "sort_order": 3,
     "title": "Exercice 3 — Portrait numérique de votre organisation",
     "description": "Analysez le niveau de maturité numérique de votre organisation.",
     "type": "reflection",
     "instructions": "Réfléchissez au contexte numérique de votre structure professionnelle. Ces informations aideront à adapter les exemples pratiques de la formation.",
     "fields": [
       {"key": "org_name", "label": "Nom de votre organisation / structure", "type": "text", "placeholder": "Ex: International Alert RDC, Mine de Rubaya, SAESSCAM...", "required": True},
       {"key": "org_sector", "label": "Secteur d'activité", "type": "select", "options": ["Exploitation minière", "Société civile / ONG", "Gouvernement / Administration", "Commerce / Services", "Autre"], "required": True},
       {"key": "tools_used", "label": "Quels outils numériques utilisez-vous actuellement ?", "type": "textarea", "placeholder": "Listez les logiciels, outils digitaux et plateformes utilisés dans votre organisation...", "required": True},
       {"key": "digital_gap", "label": "Quelle lacune numérique freine le plus votre organisation ?", "type": "textarea", "placeholder": "Ex: Pas de système de suivi des données de production, rapports manuels, absence de tableaux de bord...", "required": True},
     ]},
]

# Session 1 — IA Générative
exercises += [
    {"session_id": s1, "sort_order": 1,
     "title": "Exercice 1 — Rédigez vos premiers prompts professionnels",
     "description": "Pratiquez l'ingénierie des prompts pour des cas concrets de votre secteur.",
     "type": "practical",
     "instructions": "Pour chaque scénario, rédigez un prompt complet et efficace. Testez-le ensuite sur ChatGPT ou Copilot et copiez la réponse obtenue. Rappel d'un bon prompt : RÔLE + CONTEXTE + TÂCHE + FORMAT souhaité.",
     "fields": [
       {"key": "prompt_rapport", "label": "Prompt pour rédiger une introduction de rapport sectoriel", "type": "textarea", "placeholder": "Ex: 'Tu es un expert en gouvernance du secteur extractif en Afrique centrale. Rédige une introduction de 3 paragraphes pour un rapport sur la traçabilité des minerais en RDC, destiné aux partenaires internationaux. Commence par le contexte, puis les enjeux, puis les objectifs du rapport.'", "required": True},
       {"key": "prompt_synthese", "label": "Prompt pour synthétiser un document long", "type": "textarea", "placeholder": "Rédigez un prompt pour demander à l'IA de synthétiser en 10 points clés un long document technique de votre domaine...", "required": True},
       {"key": "prompt_traduction", "label": "Prompt pour une traduction professionnelle", "type": "textarea", "placeholder": "Rédigez un prompt pour obtenir une traduction professionnelle (non littérale) d'un document technique de l'anglais vers le français...", "required": True},
       {"key": "ai_response_quality", "label": "Évaluation de la qualité des réponses obtenues", "type": "textarea", "placeholder": "Après avoir testé vos prompts, qu'avez-vous observé ? Qu'est-ce qui a bien fonctionné ? Qu'est-ce qui nécessitait amélioration ?", "required": True},
     ]},
    {"session_id": s1, "sort_order": 2,
     "title": "Exercice 2 — Identifier les usages IA dans votre travail",
     "description": "Cartographiez comment l'IA peut améliorer votre productivité quotidienne.",
     "type": "reflection",
     "instructions": "Pensez à votre semaine de travail type. Identifiez des tâches spécifiques où l'IA générative pourrait vous faire gagner du temps ou améliorer la qualité.",
     "fields": [
       {"key": "tasks_ai_writing", "label": "Tâches de rédaction/communication où l'IA peut aider", "type": "textarea", "placeholder": "Ex: Rédaction de comptes-rendus de réunion, emails formels, rapports mensuels, propositions...", "required": True},
       {"key": "tasks_ai_analysis", "label": "Tâches d'analyse/recherche où l'IA peut aider", "type": "textarea", "placeholder": "Ex: Synthétiser des rapports externes, rechercher des informations réglementaires, analyser des tendances...", "required": True},
       {"key": "tasks_ai_creation", "label": "Tâches de création (présentations, tableaux) où l'IA peut aider", "type": "textarea", "placeholder": "Ex: Créer des plans de présentation, proposer des structures de tableaux, générer des idées...", "required": True},
       {"key": "ai_boundaries", "label": "Quelles tâches ne devriez PAS déléguer à l'IA dans votre contexte ?", "type": "textarea", "placeholder": "Réfléchissez aux décisions critiques, informations confidentielles, validations finales qui doivent rester humaines...", "required": True},
     ]},
    {"session_id": s1, "sort_order": 3,
     "title": "Exercice 3 — Évaluation critique d'une réponse IA",
     "description": "Développez votre sens critique face aux sorties d'IA générative.",
     "type": "practical",
     "instructions": "Voici une réponse générée par une IA à une question sur le secteur minier. Lisez-la attentivement et analysez sa qualité selon les critères fournis.",
     "fields": [
       {"key": "ai_sample", "label": "Réponse IA analysée (copiez ici la réponse que vous avez testée)", "type": "textarea", "placeholder": "Copiez ici une réponse obtenue d'une IA à une question professionnelle...", "required": True},
       {"key": "accuracy_assessment", "label": "Exactitude : les informations sont-elles factuellement correctes ?", "type": "textarea", "placeholder": "Identifiez ce qui vous semble exact vs. ce qui nécessite vérification...", "required": True},
       {"key": "completeness_assessment", "label": "Complétude : manque-t-il des éléments importants ?", "type": "textarea", "placeholder": "Qu'est-ce que l'IA a omis ou survolé superficiellement ?", "required": True},
       {"key": "improvement_prompt", "label": "Prompt de suivi pour améliorer la réponse", "type": "textarea", "placeholder": "Rédigez un prompt de suivi pour corriger les lacunes identifiées...", "required": True},
     ]},
]

# Session 2 — Word
exercises += [
    {"session_id": s2, "sort_order": 1,
     "title": "Exercice 1 — Structurer un rapport professionnel avec les Styles",
     "description": "Créez la structure d'un rapport type de votre organisation en utilisant les styles Word.",
     "type": "practical",
     "instructions": "Ouvrez Microsoft Word et créez un nouveau document. Utilisez les styles intégrés (Titre 1, Titre 2, Normal) pour structurer un rapport type de votre organisation. Répondez aux questions suivantes basées sur votre travail pratique.",
     "fields": [
       {"key": "report_title", "label": "Titre du rapport que vous avez créé", "type": "text", "placeholder": "Ex: Rapport Mensuel de Production — Mine de Rubaya, Novembre 2026", "required": True},
       {"key": "styles_used", "label": "Quels styles avez-vous utilisés et pour quels niveaux de titre ?", "type": "textarea", "placeholder": "Ex: Titre 1 pour les sections principales (Introduction, Résultats...), Titre 2 pour les sous-sections...", "required": True},
       {"key": "table_of_contents", "label": "Avez-vous généré une table des matières automatique ? Comment avez-vous procédé ?", "type": "textarea", "placeholder": "Décrivez les étapes suivies : Références > Table des matières > ...", "required": True},
       {"key": "difficulty_encountered", "label": "Quelle difficulté avez-vous rencontrée et comment l'avez-vous résolue ?", "type": "textarea", "placeholder": "Ex: Les styles ne s'appliquaient pas correctement, j'ai résolu en...", "required": False},
     ]},
    {"session_id": s2, "sort_order": 2,
     "title": "Exercice 2 — Réaliser un publipostage simple",
     "description": "Créez une lettre type personnalisée pour 3 destinataires fictifs de votre secteur.",
     "type": "practical",
     "instructions": "Vous allez créer un publipostage pour envoyer une convocation à une réunion à plusieurs participants. Préparez d'abord une liste de 3 participants fictifs dans Excel, puis créez la lettre dans Word.",
     "fields": [
       {"key": "source_data", "label": "Décrivez votre source de données Excel (colonnes utilisées)", "type": "text", "placeholder": "Ex: Prénom, Nom, Organisation, Poste, Email — 3 lignes de données fictives", "required": True},
       {"key": "merge_fields", "label": "Quels champs de fusion avez-vous insérés dans la lettre ?", "type": "textarea", "placeholder": "Ex: «Prénom» «Nom», «Poste» à «Organisation»...", "required": True},
       {"key": "result", "label": "Décrivez le résultat final obtenu", "type": "textarea", "placeholder": "Combien de documents fusionnés ? Les données ont-elles bien été intégrées ? Problèmes rencontrés ?", "required": True},
       {"key": "real_use_case", "label": "Dans votre organisation, pour quel cas concret utiliseriez-vous le publipostage ?", "type": "textarea", "placeholder": "Ex: Envoyer des convocations aux membres du comité, générer des certificats personnalisés...", "required": True},
     ]},
    {"session_id": s2, "sort_order": 3,
     "title": "Exercice 3 — Créer un modèle de document organisationnel",
     "description": "Développez un modèle Word réutilisable pour un document récurrent de votre organisation.",
     "type": "practical",
     "instructions": "Choisissez un document que vous créez régulièrement (rapport mensuel, compte-rendu de réunion, note de service...). Créez un modèle professionnel avec logo, en-tête, pied de page, styles et zones de remplissage.",
     "fields": [
       {"key": "document_type", "label": "Type de document modélisé", "type": "select", "options": ["Rapport mensuel", "Compte-rendu de réunion", "Note de service / mémo", "Rapport de terrain", "Proposition technique", "Autre"], "required": True},
       {"key": "template_elements", "label": "Éléments inclus dans votre modèle", "type": "textarea", "placeholder": "Ex: En-tête avec logo, titre automatique, pied de page avec numéros de page, styles Titre 1/2, tableau de suivi des révisions...", "required": True},
       {"key": "time_saved", "label": "Estimation du temps économisé par rapport à un document sans modèle", "type": "text", "placeholder": "Ex: Environ 30 minutes par rapport par rapport à la méthode habituelle", "required": False},
       {"key": "template_improvement", "label": "Qu'ajouteriez-vous à ce modèle après plus de pratique ?", "type": "textarea", "placeholder": "Fonctionnalités supplémentaires que vous souhaiteriez intégrer...", "required": False},
     ]},
]

# Session 3 — PowerPoint
exercises += [
    {"session_id": s3, "sort_order": 1,
     "title": "Exercice 1 — Storyboard d'une présentation professionnelle",
     "description": "Planifiez une présentation sur un sujet de votre organisation en 8 diapositives.",
     "type": "reflection",
     "instructions": "Avant de toucher PowerPoint, planifiez votre présentation sur papier (ou ici). Un bon storyboard définit le message de chaque diapositive avant de créer visuellement. Choisissez un sujet réel de votre organisation.",
     "fields": [
       {"key": "presentation_topic", "label": "Sujet de votre présentation", "type": "text", "placeholder": "Ex: Résultats de production du 3ème trimestre 2026, Présentation du plan de sécurité minière, Rapport de conformité ITIE...", "required": True},
       {"key": "target_audience", "label": "Audience cible", "type": "text", "placeholder": "Ex: Direction générale et partenaires financiers, Équipe terrain, Autorités de régulation...", "required": True},
       {"key": "slide_1", "label": "Diapositive 1 — Titre et accroche", "type": "text", "placeholder": "Message principal et visuel de la diapositive de titre", "required": True},
       {"key": "slide_2_3", "label": "Diapositives 2-3 — Contexte et enjeux", "type": "textarea", "placeholder": "Messages clés des diapositives de contexte/problématique", "required": True},
       {"key": "slide_4_6", "label": "Diapositives 4-6 — Corps / Données / Analyse", "type": "textarea", "placeholder": "Messages clés des diapositives centrales avec les données/résultats", "required": True},
       {"key": "slide_7_8", "label": "Diapositives 7-8 — Conclusion et appel à l'action", "type": "textarea", "placeholder": "Message de conclusion et ce que vous demandez à l'audience de faire/décider", "required": True},
     ]},
    {"session_id": s3, "sort_order": 2,
     "title": "Exercice 2 — Transformer une diapositive chargée",
     "description": "Améliorez visuellement une diapositive trop dense selon les principes du storytelling visuel.",
     "type": "practical",
     "instructions": "Prenez une diapositive existante de votre organisation qui contient trop de texte ou qui est peu visuelle. Appliquez les principes de design appris (règle 6×6, hiérarchie visuelle, espaces blancs) pour la transformer.",
     "fields": [
       {"key": "original_slide_desc", "label": "Décrivez la diapositive originale (problèmes identifiés)", "type": "textarea", "placeholder": "Ex: Slide contenant 15 lignes de texte, police taille 10, aucune hiérarchie visuelle, pas d'image...", "required": True},
       {"key": "changes_made", "label": "Quels changements avez-vous apportés ?", "type": "textarea", "placeholder": "Ex: Réduit à 6 points clés, augmenté la police à 24pt, ajouté un graphique, utilisé une image pertinente, réduit la couleur à 2 tons...", "required": True},
       {"key": "visual_principle_applied", "label": "Quel principe de design visuel avez-vous le plus appliqué ?", "type": "select", "options": ["Règle des 6×6 (simplification du texte)", "Hiérarchie visuelle (tailles différentes)", "Contraste et couleurs", "Espace blanc (aération)", "Alignement et grille"], "required": True},
       {"key": "result_assessment", "label": "Comment évaluez-vous le résultat final ?", "type": "textarea", "placeholder": "La diapositive est-elle plus claire ? Plus percutante ? Qu'est-ce que vous amélioreriez encore ?", "required": True},
     ]},
    {"session_id": s3, "sort_order": 3,
     "title": "Exercice 3 — Présentation de 3 minutes avec chronomètre",
     "description": "Pratiquez une présentation courte et percutante sur un sujet de votre choix.",
     "type": "reflection",
     "instructions": "Préparez une présentation de 3 minutes exactement (3-4 diapositives maximum) sur un sujet professionnel. L'objectif est de maîtriser la concision et l'impact. Présentez à un collègue ou enregistrez-vous.",
     "fields": [
       {"key": "topic_3min", "label": "Sujet choisi pour la présentation de 3 minutes", "type": "text", "placeholder": "Ex: Les 3 priorités de sécurité pour notre site, L'impact de l'IA sur notre productivité, Notre projet phare du trimestre", "required": True},
       {"key": "key_message", "label": "Le message principal unique que l'audience doit retenir", "type": "text", "placeholder": "En une phrase : quel est LE message clé que vous voulez communiquer ?", "required": True},
       {"key": "timing_feedback", "label": "Comment s'est passée la gestion du temps ?", "type": "select", "options": ["Trop court — moins de 2 minutes", "Parfait — entre 2:30 et 3:30", "Trop long — plus de 4 minutes", "Je n'ai pas encore essayé"], "required": True},
       {"key": "presentation_learning", "label": "Que retenez-vous de cet exercice sur votre style de présentation ?", "type": "textarea", "placeholder": "Points forts identifiés, axes d'amélioration, conseils que vous vous donneriez...", "required": True},
     ]},
]

# Session 4 — Excel Avancé
exercises += [
    {"session_id": s4, "sort_order": 1,
     "title": "Exercice 1 — Formules avancées sur données minières",
     "description": "Appliquez RECHERCHEV, NB.SI.ENS et SOMMEPROD sur un jeu de données de production.",
     "type": "practical",
     "instructions": "Créez un tableau Excel avec 20 lignes de données fictives de production minière (colonnes : Date, Site, Minerai, Quantité_kg, Coût_USD, Opérateur). Ensuite, créez un tableau de synthèse en utilisant les formules demandées.",
     "fields": [
       {"key": "recherchev_formula", "label": "Formule RECHERCHEV utilisée et son objectif", "type": "textarea", "placeholder": "Copiez votre formule RECHERCHEV et expliquez ce qu'elle fait dans votre tableau...", "required": True},
       {"key": "nbsi_formula", "label": "Formule NB.SI.ENS ou SOMME.SI.ENS utilisée", "type": "textarea", "placeholder": "Ex: =SOMME.SI.ENS(D:D;B:B;\"Site A\";C:C;\"Or\") — pour additionner la quantité d'or du Site A", "required": True},
       {"key": "sommeprod_formula", "label": "Formule SOMMEPROD utilisée", "type": "textarea", "placeholder": "Copiez votre formule SOMMEPROD et décrivez son calcul...", "required": True},
       {"key": "formula_challenge", "label": "Quelle formule a été la plus difficile et comment avez-vous trouvé la solution ?", "type": "textarea", "placeholder": "Décrivez le problème rencontré et la solution trouvée (aide en ligne, aide d'un collègue, essais-erreurs)...", "required": True},
     ]},
    {"session_id": s4, "sort_order": 2,
     "title": "Exercice 2 — Tableau Croisé Dynamique de production",
     "description": "Créez un TCD complet pour analyser des données de production minière.",
     "type": "practical",
     "instructions": "En utilisant le tableau de données de l'exercice 1 (ou créez-en un nouveau avec 50 lignes), créez un Tableau Croisé Dynamique complet avec les caractéristiques demandées.",
     "fields": [
       {"key": "tcd_rows_columns", "label": "Champs en lignes et en colonnes de votre TCD", "type": "text", "placeholder": "Ex: Lignes = Site, Colonnes = Minerai, Valeurs = Somme Quantité_kg + Somme Coût_USD", "required": True},
       {"key": "tcd_insights", "label": "3 insights que le TCD vous a révélés", "type": "textarea", "placeholder": "Ex: Le Site B produit 40% de plus que Site A en or, les coûts du cuivre sont 2x plus élevés en octobre...", "required": True},
       {"key": "tcd_filter_used", "label": "Avez-vous utilisé des filtres ou segments ? Comment ?", "type": "textarea", "placeholder": "Décrivez les filtres appliqués et comment ils ont aidé votre analyse...", "required": True},
       {"key": "tcd_practical_value", "label": "Comment ce type d'analyse serait-il utile dans votre travail réel ?", "type": "textarea", "placeholder": "Dans quel contexte de votre organisation utiliseriez-vous un TCD similaire ?", "required": True},
     ]},
    {"session_id": s4, "sort_order": 3,
     "title": "Exercice 3 — Enregistrer et utiliser une macro simple",
     "description": "Automatisez une tâche répétitive avec l'enregistreur de macros Excel.",
     "type": "practical",
     "instructions": "Identifiez une séquence d'actions que vous répétez régulièrement dans Excel (mise en forme, copier-coller, nettoyage de données...). Enregistrez cette séquence comme une macro et testez-la.",
     "fields": [
       {"key": "macro_task", "label": "Quelle tâche répétitive avez-vous automatisée ?", "type": "text", "placeholder": "Ex: Mettre en gras les totaux, appliquer une mise en forme de tableau, ajouter en-tête et pied de page...", "required": True},
       {"key": "macro_steps", "label": "Décrivez les étapes de votre macro (séquence enregistrée)", "type": "textarea", "placeholder": "Listez les actions que vous avez enregistrées dans la macro (3-10 actions)...", "required": True},
       {"key": "macro_shortcut", "label": "Quel raccourci clavier avez-vous assigné à votre macro ?", "type": "text", "placeholder": "Ex: Ctrl+Maj+F pour 'Mise en forme rapport'", "required": False},
       {"key": "automation_potential", "label": "Estimation du temps économisé par semaine grâce à cette macro", "type": "text", "placeholder": "Ex: Environ 20 minutes par semaine si utilisée quotidiennement", "required": False},
     ]},
]

# Session 5 — Dashboards
exercises += [
    {"session_id": s5, "sort_order": 1,
     "title": "Exercice 1 — Concevoir un tableau de bord de suivi organisationnel",
     "description": "Planifiez et construisez le tableau de bord de votre organisation.",
     "type": "practical",
     "instructions": "Choisissez un département ou un processus de votre organisation. Identifiez 5 KPIs essentiels, collectez ou créez des données fictives réalistes, et construisez un dashboard dans Excel.",
     "fields": [
       {"key": "dashboard_department", "label": "Département / processus suivi par le dashboard", "type": "text", "placeholder": "Ex: Suivi de production mine, Performance RH, Conformité réglementaire, Projets de terrain...", "required": True},
       {"key": "kpis_list", "label": "Liste des 5 KPIs retenus avec leur définition", "type": "textarea", "placeholder": "KPI 1: Volume de production (kg/jour) — Source: système de pesée quotidien\nKPI 2: Coût unitaire (USD/kg) — Source: comptabilité mensuelle\n...", "required": True},
       {"key": "dashboard_design", "label": "Décrivez la structure visuelle de votre dashboard", "type": "textarea", "placeholder": "Ex: Ligne 1 — 4 indicateurs synthèse avec mise en forme conditionnelle. Ligne 2 — graphique en courbe de l'évolution mensuelle. Ligne 3 — TCD par site avec segment...", "required": True},
       {"key": "data_refresh_process", "label": "Comment les données seront-elles mises à jour ?", "type": "select", "options": ["Saisie manuelle hebdomadaire", "Import CSV automatique via Power Query", "Connexion directe à une base de données", "Données statiques (démonstration uniquement)"], "required": True},
     ]},
    {"session_id": s5, "sort_order": 2,
     "title": "Exercice 2 — Nettoyage de données avec Power Query",
     "description": "Utilisez Power Query pour importer et nettoyer un jeu de données brutes.",
     "type": "practical",
     "instructions": "Téléchargez ou créez un fichier CSV avec des données brutes comportant des incohérences (majuscules inconsistantes, cellules vides, doublons, formats mixtes). Utilisez Power Query pour les nettoyer.",
     "fields": [
       {"key": "data_issues_found", "label": "Problèmes de qualité de données identifiés dans votre fichier brut", "type": "textarea", "placeholder": "Ex: Noms de sites avec orthographes variables (site A, Site A, SITE-A), 15 valeurs manquantes, format de date US vs FR, 3 doublons...", "required": True},
       {"key": "pq_transformations", "label": "Transformations Power Query appliquées", "type": "textarea", "placeholder": "Ex: Renommer colonnes, supprimer doublons, remplacer valeurs nulles, standardiser les majuscules, convertir le format de date...", "required": True},
       {"key": "pq_before_after", "label": "Nombre de lignes avant et après nettoyage", "type": "text", "placeholder": "Ex: 523 lignes avant → 487 lignes après (36 doublons supprimés)", "required": False},
       {"key": "pq_time_vs_manual", "label": "Comparaison avec le nettoyage manuel : temps estimé des deux méthodes", "type": "textarea", "placeholder": "Avec Power Query : 15 minutes (reproductible en 1 clic). Manuel : estimé 2-3 heures pour chaque nouveau fichier...", "required": False},
     ]},
    {"session_id": s5, "sort_order": 3,
     "title": "Exercice 3 — Dashboard interactif avec segments et chronologie",
     "description": "Rendez votre dashboard interactif grâce aux segments et à la chronologie Excel.",
     "type": "practical",
     "instructions": "Reprenez le dashboard de l'exercice 1. Ajoutez des segments interactifs et une chronologie pour permettre aux utilisateurs de filtrer les données sans toucher aux formules.",
     "fields": [
       {"key": "slicers_added", "label": "Quels segments avez-vous ajoutés ? Sur quels champs ?", "type": "textarea", "placeholder": "Ex: Segment 'Site' avec 4 boutons (Site A, B, C, D) + Segment 'Type de minerai' avec 3 boutons + Chronologie sur le champ Date...", "required": True},
       {"key": "slicers_connection", "label": "Comment avez-vous connecté les segments à plusieurs TCD/graphiques ?", "type": "textarea", "placeholder": "Décrivez les étapes : clic droit > Connexion de rapport > coché les TCD concernés...", "required": True},
       {"key": "user_experience", "label": "Testez votre dashboard avec un collègue — quel retour avez-vous obtenu ?", "type": "textarea", "placeholder": "Le dashboard est-il intuitif ? Qu'est-ce que le collègue a trouvé difficile à comprendre ? Que faut-il améliorer ?", "required": False},
       {"key": "final_dashboard_assessment", "label": "Auto-évaluation finale : votre dashboard est-il prêt pour la direction ?", "type": "select", "options": ["Oui, prêt pour présentation à la direction", "Presque — quelques ajustements nécessaires", "En cours de développement", "Besoin d'aide supplémentaire"], "required": True},
     ]},
]

# Session 6 — Intégration
exercises += [
    {"session_id": s6, "sort_order": 1,
     "title": "Exercice 1 — Projet intégrateur personnel",
     "description": "Développez un livrable professionnel complet en intégrant toutes les compétences acquises.",
     "type": "practical",
     "instructions": "C'est le projet central de clôture. Choisissez un besoin réel de votre organisation et créez un livrable qui combine : (1) Rapport Word professionnel + (2) Présentation PowerPoint + (3) Dashboard Excel + (4) IA pour l'assistance à la rédaction.",
     "fields": [
       {"key": "project_title", "label": "Titre de votre projet intégrateur", "type": "text", "placeholder": "Ex: Tableau de bord de suivi de la production aurifère — Mine de Rubaya, T4 2026", "required": True},
       {"key": "project_description", "label": "Description du besoin organisationnel adressé", "type": "textarea", "placeholder": "Décrivez le problème ou le besoin de votre organisation auquel votre projet répond...", "required": True},
       {"key": "word_component", "label": "Composante Word — description de votre rapport", "type": "textarea", "placeholder": "Nombre de pages, structure (sections, table des matières), styles appliqués, éléments intégrés...", "required": True},
       {"key": "ppt_component", "label": "Composante PowerPoint — description de votre présentation", "type": "textarea", "placeholder": "Nombre de diapositives, structure narrative, types de visuels utilisés...", "required": True},
       {"key": "excel_component", "label": "Composante Excel — description de votre dashboard/analyse", "type": "textarea", "placeholder": "KPIs suivis, types de graphiques, formules utilisées, niveau d'interactivité...", "required": True},
       {"key": "ai_usage", "label": "Comment avez-vous utilisé l'IA générative dans ce projet ?", "type": "textarea", "placeholder": "Quels aspects de la rédaction/analyse ont été assistés par l'IA ? Comment avez-vous vérifié les résultats ?", "required": True},
     ]},
    {"session_id": s6, "sort_order": 2,
     "title": "Exercice 2 — Rétrospective d'apprentissage",
     "description": "Réfléchissez à votre parcours de formation MADINI et planifiez vos prochaines étapes.",
     "type": "reflection",
     "instructions": "Prenez le temps de faire le point sur votre parcours. Cette rétrospective vous aidera à ancrer les apprentissages et à planifier leur application.",
     "fields": [
       {"key": "top_3_skills", "label": "Les 3 compétences les plus précieuses acquises dans ce programme", "type": "textarea", "placeholder": "Ex: 1. Maîtrise des tableaux croisés dynamiques Excel\n2. Utilisation de ChatGPT pour la rédaction\n3. Conception de présentations visuelles percutantes", "required": True},
       {"key": "immediate_application", "label": "Quelle compétence allez-vous appliquer cette semaine dans votre travail ?", "type": "textarea", "placeholder": "Soyez précis : quelle tâche concrète ? Quand ? Comment mesurerez-vous le résultat ?", "required": True},
       {"key": "peers_to_train", "label": "Qui dans votre organisation pourrait bénéficier de ces compétences et comment allez-vous les partager ?", "type": "textarea", "placeholder": "Ex: Former mes 2 assistants sur Excel de base lors d'une session informelle mensuelle...", "required": True},
       {"key": "program_feedback", "label": "Votre retour sur le programme MADINI (points forts et suggestions d'amélioration)", "type": "textarea", "placeholder": "Votre avis honnête aide à améliorer les futures éditions du programme...", "required": True},
     ]},
    {"session_id": s6, "sort_order": 3,
     "title": "Exercice 3 — Plan d'action numérique à 90 jours",
     "description": "Définissez un plan concret pour maintenir et développer vos compétences numériques.",
     "type": "reflection",
     "instructions": "Un plan d'action écrit augmente de 60% les chances de mise en œuvre. Définissez des actions concrètes et mesurables pour les 90 prochains jours.",
     "fields": [
       {"key": "action_30_days", "label": "Actions des 30 premiers jours (ce mois)", "type": "textarea", "placeholder": "Ex: Créer le premier dashboard de suivi pour la direction, former 1 collègue à RECHERCHEV, utiliser ChatGPT pour 3 rapports...", "required": True},
       {"key": "action_60_days", "label": "Actions des jours 31 à 60", "type": "textarea", "placeholder": "Ex: Automatiser le rapport mensuel avec macro Excel, développer un modèle Word pour tous les rapports de terrain...", "required": True},
       {"key": "action_90_days", "label": "Actions des jours 61 à 90", "type": "textarea", "placeholder": "Ex: Présenter le dashboard à la direction lors du comité trimestriel, compléter une formation complémentaire en ligne...", "required": True},
       {"key": "success_metrics", "label": "Comment mesurerez-vous votre progrès à 90 jours ?", "type": "textarea", "placeholder": "Ex: Temps de préparation des rapports réduit de 50%, dashboard opérationnel et utilisé par la direction, 2 collègues formés...", "required": True},
     ]},
]

post("learning_exercises", exercises)

# ══════════════════════════════════════════════
#  SESSION SECTIONS  (5 per session)
# ══════════════════════════════════════════════
print("\n── Session sections ──")

sections = []

sections += [
    # Session 0
    {"session_id": s0, "sort_order": 1, "title": "Bienvenue dans le programme MADINI", "duration_min": 15,
     "content": "Présentation du programme, des partenaires (International Alert RDC, BEST RDC), des objectifs et du calendrier de formation. Tour de table des participants et présentation du formateur."},
    {"session_id": s0, "sort_order": 2, "title": "Contexte de la transformation numérique en RDC", "duration_min": 20,
     "content": "Panorama de la situation numérique dans le secteur extractif congolais. Enjeux de gouvernance, traçabilité et conformité (ITIE). Opportunités de la digitalisation pour les acteurs du secteur."},
    {"session_id": s0, "sort_order": 3, "title": "Introduction aux outils : aperçu de Microsoft 365 et de l'IA", "duration_min": 20,
     "content": "Tour d'horizon de Microsoft 365 (Word, Excel, PowerPoint, Teams, OneDrive). Première introduction aux outils d'IA générative : ChatGPT, Microsoft Copilot. Démonstration live."},
    {"session_id": s0, "sort_order": 4, "title": "Diagnostic participatif des compétences", "duration_min": 25,
     "content": "Auto-évaluation collective des niveaux actuels sur les outils numériques. Identification des besoins prioritaires par groupe. Construction d'une carte des compétences collectives."},
    {"session_id": s0, "sort_order": 5, "title": "Objectifs personnels et pacte d'engagement", "duration_min": 15,
     "content": "Chaque participant définit ses 3 objectifs personnels pour la formation. Discussion en binômes. Signature symbolique d'un pacte d'engagement à la pratique quotidienne."},

    # Session 1 — IA
    {"session_id": s1, "sort_order": 1, "title": "Comprendre l'IA Générative — Principes fondamentaux", "duration_min": 25,
     "content": "Qu'est-ce que l'IA générative ? Comment fonctionnent les LLMs (Grands Modèles de Langage) ? Différence entre IA classique et IA générative. Les principaux outils : ChatGPT, Claude, Copilot, Gemini."},
    {"session_id": s1, "sort_order": 2, "title": "L'art du Prompt Engineering", "duration_min": 30,
     "content": "Structure d'un prompt efficace : RÔLE + CONTEXTE + TÂCHE + FORMAT. Techniques avancées : few-shot prompting, chaîne de pensée (chain-of-thought), prompts systèmes. Exercices pratiques sur cas réels."},
    {"session_id": s1, "sort_order": 3, "title": "Microsoft Copilot dans Office 365", "duration_min": 25,
     "content": "Copilot dans Word : rédiger, reformuler, résumer. Copilot dans Excel : analyser des données, créer des formules. Copilot dans PowerPoint : générer des présentations. Copilot dans Teams : résumer les réunions."},
    {"session_id": s1, "sort_order": 4, "title": "Applications pratiques dans le secteur extractif", "duration_min": 30,
     "content": "Cas d'usage concrets : rédaction de rapports de conformité ITIE, synthèse de documents techniques en anglais, analyse de données de production, préparation de communications stakeholders."},
    {"session_id": s1, "sort_order": 5, "title": "Éthique, risques et bonnes pratiques de l'IA", "duration_min": 20,
     "content": "Les limites de l'IA : hallucinations, biais, confidentialité. Règles d'utilisation responsable. Ne jamais partager de données confidentielles. Vérification systématique des faits importants."},

    # Session 2 — Word
    {"session_id": s2, "sort_order": 1, "title": "Maîtrise des Styles et de la mise en forme avancée", "duration_min": 30,
     "content": "Styles prédéfinis vs. styles personnalisés. Création d'une charte typographique cohérente. Mise en forme automatique via le volet Styles. Table des matières automatique. Numérotation hiérarchique."},
    {"session_id": s2, "sort_order": 2, "title": "Modèles professionnels et documents types", "duration_min": 25,
     "content": "Créer et utiliser des modèles (.dotx). En-têtes et pieds de page avec logo et numérotation. Propriétés du document et métadonnées. Sections et mises en page multiples dans le même document."},
    {"session_id": s2, "sort_order": 3, "title": "Publipostage — Fusion et personnalisation en masse", "duration_min": 30,
     "content": "Le publipostage de A à Z : préparer la source de données Excel, connecter à Word, insérer les champs de fusion, aperçu, personnaliser avec règles conditionnelles, générer tous les documents. Cas pratique : convocations personnalisées."},
    {"session_id": s2, "sort_order": 4, "title": "Collaboration et révision de documents", "duration_min": 25,
     "content": "Suivi des modifications : activer, réviser, accepter/rejeter. Commentaires et discussions. Co-rédaction en temps réel via OneDrive. Comparaison de versions. Protection sélective du document."},
    {"session_id": s2, "sort_order": 5, "title": "Accessibilité et publication professionnelle", "duration_min": 20,
     "content": "Export PDF haute qualité. Vérificateur d'accessibilité. Création de formulaires Word. Signature numérique. Envoi par email depuis Word. Bonnes pratiques de nommage et d'archivage des documents."},

    # Session 3 — PowerPoint
    {"session_id": s3, "sort_order": 1, "title": "Masque des diapositives et charte graphique", "duration_min": 30,
     "content": "Le masque de diapositives : comprendre la hiérarchie. Créer une charte graphique cohérente : couleurs, polices, logo en filigrane. Disposition des espaces. Créer des mises en page personnalisées réutilisables."},
    {"session_id": s3, "sort_order": 2, "title": "Storytelling visuel et structure narrative", "duration_min": 25,
     "content": "La structure narrative en 3 actes pour une présentation professionnelle : Contexte/Problème → Analyse → Solution/Recommandation → Appel à l'action. La règle du message unique par diapositive. Concevoir pour l'audience, pas pour soi."},
    {"session_id": s3, "sort_order": 3, "title": "Données visuelles — Graphiques et infographies", "duration_min": 30,
     "content": "Choisir le bon type de graphique. Lier les graphiques à Excel pour des mises à jour automatiques. Créer des infographies avec SmartArt et les formes. Iconographie et pictogrammes. Transformer des tableaux de données en visuels percutants."},
    {"session_id": s3, "sort_order": 4, "title": "Animations professionnelles et transitions", "duration_min": 20,
     "content": "Animations subtiles pour guider l'attention (apparition progressive, zoom ciblé). Transitions cohérentes entre diapositives. Le minutage et le mode présentateur. Présentations interactives avec liens internes. Mode kiosque."},
    {"session_id": s3, "sort_order": 5, "title": "Présenter avec impact — Conseils de prise de parole", "duration_min": 25,
     "content": "Techniques de communication non-verbale pour accompagner une présentation. Gérer le stress et les questions difficiles. Utiliser le mode présentateur (notes, chronomètre, aperçu). Enregistrer sa présentation avec narration."},

    # Session 4 — Excel
    {"session_id": s4, "sort_order": 1, "title": "Formules avancées — RECHERCHEV, INDEX/EQUIV, SOMMEPROD", "duration_min": 35,
     "content": "RECHERCHEV : syntaxe, paramètres, cas d'usage et limites. Remplacement par INDEX+EQUIV pour des recherches bidirectionnelles. SOMMEPROD pour des calculs multi-critères puissants. NB.SI.ENS et SOMME.SI.ENS pour l'analyse conditionnelle."},
    {"session_id": s4, "sort_order": 2, "title": "Tableaux Croisés Dynamiques — Analyse interactive", "duration_min": 35,
     "content": "Créer un TCD de zéro. Champs calculés. Regroupements (par date, par plage). Filtres et segments. TCD avec graphiques croisés dynamiques. Actualisation des données. Bonnes pratiques pour des TCD maintenables."},
    {"session_id": s4, "sort_order": 3, "title": "Validation des données et protection", "duration_min": 20,
     "content": "Listes déroulantes : statiques et dynamiques. Validation par plage, longueur, dates. Messages de saisie et alertes d'erreur. Protection de cellules sélectives. Verrouillage de feuilles et classeurs. Formulaires de saisie professionnels."},
    {"session_id": s4, "sort_order": 4, "title": "Introduction aux macros VBA", "duration_min": 30,
     "content": "L'enregistreur de macros : créer, modifier, exécuter. Accéder à l'éditeur VBA. Lire et adapter un code VBA simple. Boutons déclencheurs de macros. Automatiser des rapports récurrents. Gestion des erreurs basique."},
    {"session_id": s4, "sort_order": 5, "title": "Analyse de scénarios et prévisions", "duration_min": 20,
     "content": "Le Gestionnaire de scénarios (What-if analysis). Tables de données à une et deux variables. La valeur cible (Goal Seek). Prévisions avec la fonction PREVISION.ETS. Applications dans le suivi budgétaire et la planification de production."},

    # Session 5 — Dashboards
    {"session_id": s5, "sort_order": 1, "title": "Concevoir un tableau de bord efficace", "duration_min": 25,
     "content": "Principes de design d'un dashboard : simplicité, hiérarchie visuelle, couleurs sémantiques. Identification des KPIs avec les parties prenantes. Structurer l'espace du dashboard. Exemples de dashboards du secteur extractif africain."},
    {"session_id": s5, "sort_order": 2, "title": "Power Query — Importer et transformer les données", "duration_min": 35,
     "content": "Se connecter à des sources multiples (Excel, CSV, Web, bases de données). Transformer : renommer, filtrer, pivoter, fusionner des tables. L'éditeur de requêtes. Actualisation automatique. Partager des requêtes entre classeurs."},
    {"session_id": s5, "sort_order": 3, "title": "Graphiques dynamiques et visualisation avancée", "duration_min": 30,
     "content": "Sparklines (mini-graphiques dans les cellules). Graphiques combinés. Graphiques en cascade (waterfall). Mise en forme conditionnelle avancée (barres, icônes, échelles de couleur). Créer des indicateurs KPI visuels (thermomètre, jauge)."},
    {"session_id": s5, "sort_order": 4, "title": "Interactivité — Segments, chronologie et contrôles", "duration_min": 30,
     "content": "Segments : créer, styler, connecter à plusieurs TCD. Chronologie pour filtrer par période. Listes déroulantes de navigation. Boutons de formulaire. Créer une expérience utilisateur fluide sans programmation."},
    {"session_id": s5, "sort_order": 5, "title": "Automatisation et partage du dashboard", "duration_min": 20,
     "content": "Actualisation automatique à l'ouverture. Protéger la structure tout en permettant les filtres. Exporter et partager le dashboard (PDF, OneDrive, Teams). Créer une documentation utilisateur simple. Maintenance et évolution du dashboard."},

    # Session 6 — Intégration
    {"session_id": s6, "sort_order": 1, "title": "Présentation du projet intégrateur", "duration_min": 20,
     "content": "Description du projet de clôture : un livrable professionnel complet pour votre organisation. Critères d'évaluation. Formation des groupes de travail. Choix des sujets par participant. Planning de réalisation."},
    {"session_id": s6, "sort_order": 2, "title": "Intégration IA + Word + PowerPoint", "duration_min": 35,
     "content": "Atelier pratique : utiliser l'IA pour structurer le rapport Word, créer la présentation PowerPoint avec le masque de slides, insérer les visuels de données. Techniques de finition professionnelle."},
    {"session_id": s6, "sort_order": 3, "title": "Finalisation du dashboard Excel", "duration_min": 35,
     "content": "Atelier : finaliser le dashboard Excel avec données réelles ou réalistes. Vérifier la cohérence, les formules, les graphiques. Tester l'interactivité. Préparer la narration autour du dashboard."},
    {"session_id": s6, "sort_order": 4, "title": "Présentations des projets — Soutenances", "duration_min": 40,
     "content": "Chaque participant (ou groupe) présente son projet intégrateur en 5 minutes. Questions et retours du formateur et des pairs. Évaluation collective selon la grille de critères. Partage des bonnes pratiques identifiées."},
    {"session_id": s6, "sort_order": 5, "title": "Évaluation finale, certificats et perspectives", "duration_min": 20,
     "content": "Quiz d'évaluation finale. Résultats collectifs et individuels. Remise symbolique des attestations de participation. Ressources pour continuer l'apprentissage (Microsoft Learn, plateformes en ligne). Plan d'action à 90 jours. Clôture officielle du programme."},
]

post("learning_session_sections", sections)

print("\n✅ All MADINI content seeded successfully.")
print(f"   • {len(quiz)} quiz questions")
print(f"   • {len(exercises)} exercises")
print(f"   • {len(sections)} session sections")
