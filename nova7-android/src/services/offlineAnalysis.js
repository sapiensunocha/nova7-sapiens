// Offline Analysis Engine
// Generates real geological intelligence from the bundled DRC database.
// Produces data in the same JSON shapes that ResultScreen renders.

import {
  findNearbyOccurrences,
  getGeologicalProvince,
  getMineralsByFrequency,
  haversineKm,
} from './drcGeologyDB';
import { findNearestZone } from './drcOfflineData';

// ── Main dispatch ─────────────────────────────────────────────────────────────

export function analyzeOffline(lat, lng, engineId, params = {}) {
  const occurrences = findNearbyOccurrences(lat, lng, 300);
  const province    = getGeologicalProvince(lat, lng);
  const nearestZone = findNearestZone(lat, lng, 600);

  switch (engineId) {
    case 'MINING':   return miningAnalysis(lat, lng, occurrences, province, nearestZone, params);
    case 'JORC':     return jorcAnalysis(lat, lng, occurrences, province, nearestZone, params);
    case 'DISASTER': return disasterAnalysis(lat, lng, province, params);
    case 'OPERATIONS': return operationsAnalysis(lat, lng, occurrences, province);
    case 'GREEN':    return greenAnalysis(lat, lng, province);
    case 'STRATEGIC': return strategicAnalysis(lat, lng, occurrences, province, nearestZone);
    case 'INFRASTRUCTURE': return infrastructureAnalysis(lat, lng, province);
    case 'CADASTRE': return cadastreAnalysis(lat, lng, occurrences, province);
    case 'STOCKPILE': return stockpileAnalysis(lat, lng, occurrences, province);
    case 'EARTH':    return earthIntelligence(lat, lng, occurrences, province);
    default:         return genericAnalysis(lat, lng, occurrences, province, engineId);
  }
}

// ── Mining Intelligence ───────────────────────────────────────────────────────

function miningAnalysis(lat, lng, occurrences, province, nearestZone, params) {
  const targetMineral = params.mineral || 'gold';
  const relevant = occurrences.filter(o => o.mineral === targetMineral || o.mineral.includes(targetMineral.split('_')[0]));
  const all50km   = occurrences.filter(o => o.distanceKm <= 50);
  const all100km  = occurrences.filter(o => o.distanceKm <= 100);

  const mineralFreq = getMineralsByFrequency(occurrences.slice(0, 20));
  const top3Minerals = mineralFreq.slice(0, 3).map(m => m.mineral).join(', ');

  const confidence = relevant.length === 0 ? 'Low (Aucun gisement connu à 300km)'
    : relevant[0].distanceKm < 20 ? 'Élevée (>80%)'
    : relevant[0].distanceKm < 50 ? 'Modérée (55-70%)'
    : relevant[0].distanceKm < 100 ? 'Faible-Modérée (30-50%)'
    : 'Faible (<30%)';

  const nearestRelevant = relevant[0];
  const analogueNote = nearestRelevant
    ? `Gisement analogue le plus proche: ${nearestRelevant.name} (${nearestRelevant.distanceKm}km) — Type: ${nearestRelevant.type}`
    : `Aucun gisement de ${targetMineral} répertorié dans un rayon de 300km.`;

  // Estimate based on province primary minerals
  const provinceSupports = province.primary_minerals.includes(targetMineral);
  const geologyScore = provinceSupports ? 'Favorable' : 'Non favorable pour ce minéral';

  const execSummary = buildMiningExecutiveSummary(lat, lng, targetMineral, province, relevant, nearestZone);

  return {
    _offline: true,
    _offline_engine: 'Nova7 Local Intelligence',
    executive_summary: execSummary,
    analysis: {
      Indicators: {
        'Mineral Cible': targetMineral.toUpperCase(),
        'Confiance Géologique': confidence,
        'Province Géologique': province.name,
        'Géologie Favorable': geologyScore,
        'Gisements à 50km': all50km.length,
        'Gisements à 100km': all100km.length,
        'Minéraux Dominants Zone': top3Minerals || 'Non déterminé',
      },
      Depth_Estimate: relevant[0] ? {
        'Type de Dépôt Analogue': nearestRelevant.type,
        'Grade Estimé (Analogue)': nearestRelevant.grade,
        'Gisement Référence': nearestRelevant.name,
        'Distance au Référence': `${nearestRelevant.distanceKm} km`,
        'Province': nearestRelevant.province,
      } : { 'Évaluation': 'Données insuffisantes — exploration initiale requise' },
      Operational_Details: {
        'Roche Hôte': province.rock,
        'Type Minéralisation': province.mineralization,
        'Potentiel Provincial': province.potential,
        'Gisements Actifs Proches': relevant.filter(o => o.active && o.distanceKm <= 150).map(o => `${o.name} (${o.distanceKm}km)`).join(', ') || 'Aucun actif répertorié',
        'Analogue Géologique': analogueNote,
      },
    },
    _note: 'Analyse basée sur la base de données géologique locale DRC. Confirmez avec une analyse satellite en ligne.',
    _data_source: 'USGS MRDS · BGS World Mineral Statistics · Données publiques',
  };
}

// ── JORC Report (Offline) ─────────────────────────────────────────────────────

function jorcAnalysis(lat, lng, occurrences, province, nearestZone, params) {
  const targetMineral = params.mineral || 'gold';
  const relevant = occurrences.filter(o => o.mineral === targetMineral).slice(0, 5);

  const jorcCategory = relevant.length > 0 && relevant[0].distanceKm < 30
    ? 'Ressource Inférée (JORC 2012 §27)'
    : 'Cible d\'Exploration (JORC 2012 §17)';

  const markdownReport = `
# Rapport JORC Hors Ligne — ${targetMineral.toUpperCase()}
## Coordonnées: ${lat.toFixed(4)}°N, ${lng.toFixed(4)}°E
## Généré par Nova7 Local Intelligence Engine

### 1. Province Géologique
**Formation:** ${province.rock}
**Minéralisation:** ${province.mineralization}
**Potentiel:** ${province.potential}

### 2. Classification JORC 2012
**Catégorie:** ${jorcCategory}
${relevant.length > 0
  ? `**Justification:** Présence de gisements de ${targetMineral} connus dans un rayon de ${relevant[0].distanceKm}km (${relevant[0].name}), indiquant un contexte géologique favorable.`
  : `**Justification:** Absence de gisements répertoriés à 200km. Classification Cible d'Exploration uniquement.`
}

### 3. Données de Référence Régionale
${relevant.slice(0, 3).map(o =>
  `- **${o.name}** (${o.distanceKm}km) — Grade: ${o.grade} — Type: ${o.type} — Actif: ${o.active ? 'Oui' : 'Non'}`
).join('\n') || '- Aucune donnée de référence disponible dans la base de données locale'}

### 4. Lithologie et Contrôles Structuraux
${province.rock}

### 5. Travaux Recommandés (Phase 1 — Exploration)
- Cartographie géologique de surface (1:10 000)
- Échantillonnage géochimique de sols (maille 200m × 50m)
- Levé géophysique IP/résistivité
- Tranchées de reconnaissance si anomalie confirmée

### 6. Avertissement JORC
*Ce rapport préliminaire est généré hors ligne à partir de la base de données géologique publique DRC. Il ne remplace pas un rapport JORC complet préparé par une Personne Compétente (CP) avec exploration terrain et données de forage.*

### 7. Statut
**Mode:** Hors Ligne — Données Géologiques Locales
**Source:** USGS MRDS · BGS · Données Publiques
**Validité:** Préliminaire — À confirmer avec analyse satellite Nova7
`;

  return {
    _offline: true,
    jorc_markdown: markdownReport,
    status: `JORC Hors Ligne — ${jorcCategory}`,
  };
}

// ── Disaster Risk (Offline) ───────────────────────────────────────────────────

function disasterAnalysis(lat, lng, province, params) {
  const disasterType = params.type || 'Flood';

  // Known high-risk zones from geography
  const isVolcanicZone = province.id === 'nord_kivu_volcanic';
  const isRiftZone     = province.id === 'tanganyika_rift' || province.id === 'kivu_rift';
  const isLowland      = province.id === 'congo_basin';

  let riskLevel = 'Modéré';
  let description = '';

  if (disasterType === 'Flood' || disasterType === 'Inondation') {
    riskLevel = isLowland ? 'Élevé' : isRiftZone ? 'Modéré-Élevé' : 'Modéré';
    description = `Risque d'inondation pour ${province.name}. ${isLowland ? 'Zone de bassin sédimentaire — faible relief, drainage lent.' : 'Relief modéré — ruissellement saisonnier.'}`;
  } else if (disasterType === 'Earthquake' || disasterType === 'Tremblement de terre') {
    riskLevel = isRiftZone || isVolcanicZone ? 'Élevé' : 'Faible-Modéré';
    description = `Activité sismique — ${isRiftZone ? 'Zone de rift actif (Rift Albertin). Sismicité fréquente.' : 'Zone tectoniquement stable.'}`;
  } else if (disasterType === 'Volcanic' || disasterType === 'Volcanique') {
    riskLevel = isVolcanicZone ? 'Très Élevé' : 'Nul-Faible';
    description = isVolcanicZone ? 'Zone volcanique active — Nyiragongo/Nyamulagira à proximité. Risque éruptif confirmé.' : 'Hors zone volcanique DRC.';
  } else if (disasterType === 'Landslide' || disasterType === 'Glissement de terrain') {
    riskLevel = isRiftZone || isVolcanicZone ? 'Élevé' : 'Modéré';
    description = `Risque de glissement — ${isRiftZone ? 'Topographie de rift escarpée. Précipitations intenses.' : 'Relief modéré.'}`;
  } else {
    riskLevel = 'Modéré';
    description = `Évaluation de risque ${disasterType} pour ${province.name}.`;
  }

  return {
    _offline: true,
    event_metadata: {
      'Type Catastrophe': disasterType,
      'Niveau de Risque': riskLevel,
      'Province': province.name,
      'Géologie': province.rock.split(';')[0],
      'Mode': 'Hors Ligne — Données Locales',
    },
    aid_tracking: {
      'Évaluation': description,
      'Zone Géologique': province.name,
      'Potentiel de Risque': province.potential,
    },
    infrastructure: {
      'Contexte Géologique': province.rock,
      'Minéralisation Zone': province.mineralization,
      'Recommandation': 'Confirmez avec une analyse satellite en temps réel pour une évaluation complète des dommages et des besoins humanitaires.',
    },
    _note: 'Évaluation hors ligne basée sur géologie et contexte régional. Les données en temps réel (images satellites, impact humanitaire) nécessitent une connexion internet.',
  };
}

// ── Operations Report (Offline) ───────────────────────────────────────────────

function operationsAnalysis(lat, lng, occurrences, province) {
  const active = occurrences.filter(o => o.active && o.distanceKm <= 200);

  return {
    _offline: true,
    ai_summary: `Analyse opérationnelle hors ligne pour ${province.name}.\n\nGéologie: ${province.rock}\n\nMinéralisation: ${province.mineralization}\n\nPotentiel: ${province.potential}\n\nMines actives dans la région: ${active.length > 0 ? active.slice(0,3).map(o => `${o.name} (${o.distanceKm}km)`).join(', ') : 'Aucune répertoriée dans la base locale'}\n\nNote: Le rapport complet (état des routes de transport, intégrité thermique des actifs, audit poussière) nécessite l'analyse satellite en ligne.`,
    geo_feature: province.name,
    dataPoints: [
      `Mines actives à 200km: ${active.length}`,
      `Minéraux principaux: ${province.primary_minerals.join(', ') || 'Non déterminé'}`,
      `Roche hôte dominante: ${province.rock.split('—')[0]}`,
      `Mode: Analyse hors ligne locale`,
    ],
  };
}

// ── Environmental Intelligence (Offline) ─────────────────────────────────────

function greenAnalysis(lat, lng, province) {
  const isBasin = province.id === 'congo_basin';
  return {
    _offline: true,
    ai_summary: `Rapport environnemental hors ligne — ${province.name}.\n\n${isBasin ? 'Zone de bassin du Congo: couverture forestière dense, haute biodiversité, sols hydromorphes.' : 'Zone de savane/forêt miombo ou montagne selon localisation précise.'}\n\nNote: L'analyse complète (NDVI, qualité eau, toxicité sols) requiert les données satellites Google Earth Engine — connexion internet nécessaire.`,
    geo_feature: province.rock,
    dataPoints: [
      `Province: ${province.name}`,
      `Minéralisation potentielle: ${province.mineralization.split(';')[0]}`,
      `Note mode hors ligne: Indices NDVI/NDWI non disponibles`,
    ],
  };
}

// ── Strategic Intelligence (Offline) ─────────────────────────────────────────

function strategicAnalysis(lat, lng, occurrences, province, nearestZone) {
  const active = occurrences.filter(o => o.active);
  const highGrade = occurrences.filter(o => o.grade?.toLowerCase().includes('high') || o.grade?.toLowerCase().includes('very'));

  return {
    _offline: true,
    ai_summary: `Intelligence stratégique hors ligne — ${province.name}.\n\nPotentiel provincial: ${province.potential}\n\nMinéraux stratégiques identifiés: ${province.primary_minerals.join(', ') || 'À déterminer'}\n\nGisements à fort potentiel à 200km: ${highGrade.length}\nOperations actives dans la zone: ${active.length}\n\nNote: Le score ESG Alpha, le modèle ROI et le brief comité d'investissement complets nécessitent l'analyse satellite en ligne.`,
    geo_feature: province.name,
    dataPoints: [
      `Potentiel géologique: ${province.potential}`,
      `Gisements haute teneur locaux: ${highGrade.slice(0,3).map(o=>`${o.name} (${o.distanceKm}km)`).join(', ') || 'Aucun à 200km'}`,
      `Mines actives voisines: ${active.length}`,
      nearestZone ? `Zone pré-chargée la plus proche: ${nearestZone.zone.name} (${nearestZone.distanceKm}km)` : 'Aucune zone pré-chargée à 600km',
    ],
  };
}

// ── Infrastructure Risk (Offline) ─────────────────────────────────────────────

function infrastructureAnalysis(lat, lng, province) {
  return {
    _offline: true,
    ai_summary: `Analyse infrastructure hors ligne — ${province.name}.\n\nContexte géologique: ${province.rock}\n\nRisques géotechniques: Voir évaluation catastrophe naturelle associée.\n\nNote: L'analyse complète (stabilité des pentes, drainage hydrogéologique, toxicité chimique) nécessite les données satellites et le modèle numérique de terrain — connexion internet requise.`,
    geo_feature: province.name,
    dataPoints: [
      `Province géologique: ${province.name}`,
      `Roche dominante: ${province.rock.split('—')[0]}`,
      `Mode: Hors ligne — estimation préliminaire uniquement`,
    ],
  };
}

// ── Mining Cadastre (Offline) ─────────────────────────────────────────────────

function cadastreAnalysis(lat, lng, occurrences, province) {
  const nearby = occurrences.filter(o => o.distanceKm <= 100);
  const activeNearby = nearby.filter(o => o.active);

  const status = activeNearby.length > 0
    ? `Zones actives proches (${activeNearby.length} opérations à 100km) — Vérification cadastre requise en ligne`
    : nearby.length > 0
    ? `Gisements historiques proches — Statut des concessions indéterminé hors ligne`
    : 'Zone peu documentée — Aucun gisement répertorié à 100km';

  return {
    _offline: true,
    ai_summary: `Analyse cadastre minière hors ligne.\n\nStatut: ${status}\n\nOpérations actives à 100km: ${activeNearby.map(o => o.name).join(', ') || 'Aucune répertoriée'}\n\nGisements historiques à 100km: ${nearby.filter(o=>!o.active).length}\n\nNote: Le statut exact des concessions (disponible, accordé, restreint) nécessite la base de données cadastrale en ligne du SAEMAPE/DGM.`,
    geo_feature: province.name,
    dataPoints: [
      `Opérations actives voisines: ${activeNearby.length}`,
      `Gisements totaux à 100km: ${nearby.length}`,
      `Minéraux présents: ${[...new Set(nearby.map(o=>o.mineral))].join(', ') || 'Non déterminé'}`,
      'Pour le statut cadastral officiel: connectez-vous à internet',
    ],
  };
}

// ── Stockpile Monitor (Offline) ───────────────────────────────────────────────

function stockpileAnalysis(lat, lng, occurrences, province) {
  return {
    _offline: true,
    ai_summary: `Surveillance stockpile hors ligne — ${province.name}.\n\nLa détection de stockpiles, l'estimation de volume et la valeur des commodités nécessitent les images satellites Sentinel-2 — connexion internet requise.\n\nContexte géologique local: ${province.mineralization}\nMines actives pouvant avoir des stockpiles à 200km: ${occurrences.filter(o=>o.active&&o.distanceKm<=200).length}`,
    geo_feature: province.name,
    dataPoints: [
      `Mode: Hors ligne — données satellite non disponibles`,
      `Mines actives à 200km: ${occurrences.filter(o=>o.active&&o.distanceKm<=200).length}`,
      `Reconnectez-vous pour l'analyse stockpile complète`,
    ],
  };
}

// ── Earth Intelligence (Offline) ─────────────────────────────────────────────

function earthIntelligence(lat, lng, occurrences, province) {
  const mineralFreq = getMineralsByFrequency(occurrences.slice(0, 30));
  return {
    _offline: true,
    ai_summary: `Intelligence terrestre hors ligne pour ${province.name}.\n\nFormation géologique: ${province.rock}\n\nMinéralisation: ${province.mineralization}\n\nPotentiel global: ${province.potential}\n\nMinéraux documentés dans la zone: ${mineralFreq.slice(0,5).map(m=>`${m.mineral} (${m.count} gisements)`).join(', ') || 'Non documenté'}\n\nNote: L'analyse omni-secteur complète (NDVI, élévation, pente, radar SAR) requiert Google Earth Engine — internet nécessaire.`,
    geo_feature: province.name,
    dataPoints: mineralFreq.slice(0, 8).map(m => `${m.mineral}: ${m.count} gisements répertoriés à 300km`),
  };
}

// ── Generic Fallback ──────────────────────────────────────────────────────────

function genericAnalysis(lat, lng, occurrences, province, engineId) {
  return {
    _offline: true,
    ai_summary: `Analyse ${engineId} hors ligne — ${province.name}.\n\nCe moteur nécessite une connexion internet pour l'analyse complète.\n\nContexte géologique local: ${province.rock}\nPotentiel provincial: ${province.potential}`,
    geo_feature: province.name,
    dataPoints: [`Reconnectez-vous pour l'analyse ${engineId} complète.`],
  };
}

// ── Executive Summary Builder ─────────────────────────────────────────────────

function buildMiningExecutiveSummary(lat, lng, mineral, province, relevant, nearestZone) {
  const nearest = relevant[0];
  const inPrimaryZone = province.primary_minerals.includes(mineral);

  let summary = `📍 ${lat.toFixed(4)}°N, ${lng.toFixed(4)}°E — Province: ${province.name}\n\n`;

  if (nearest && nearest.distanceKm < 50) {
    summary += `✅ POTENTIEL ÉLEVÉ: Localisation à ${nearest.distanceKm}km du gisement ${nearest.name} (${nearest.grade}). La géologie locale (${province.rock.split('—')[0]}) est cohérente avec la minéralisation de type ${nearest.type}. `;
    summary += `Exploration ciblée fortement recommandée.\n\n`;
  } else if (nearest && nearest.distanceKm < 150) {
    summary += `⚠️ POTENTIEL MODÉRÉ: Gisement de ${mineral} le plus proche à ${nearest.distanceKm}km (${nearest.name}). La province géologique (${province.name}) ${inPrimaryZone ? 'supporte' : 'ne supporte pas directement'} ce type de minéralisation. `;
    summary += `Travaux de reconnaissance géochimique recommandés.\n\n`;
  } else {
    summary += `🔍 ZONE SOUS-DOCUMENTÉE: Aucun gisement de ${mineral} répertorié à 150km. ${inPrimaryZone ? 'La province géologique est favorable — zone à explorer.' : 'Géologie peu favorable pour ce minéral dans cette province.'}\n\n`;
  }

  summary += `Formation: ${province.rock.split(';')[0]}\nMinéralisation dominante: ${province.mineralization}\n\n`;

  if (nearestZone) {
    summary += `📌 Zone pré-chargée la plus proche: ${nearestZone.zone.name} (${nearestZone.distanceKm}km) — ${nearestZone.zone.minerals.join(', ')}\n\n`;
  }

  summary += `⚡ Mode hors ligne — Données: USGS MRDS, BGS. Confirmez avec l'analyse satellite Nova7 en ligne.`;
  return summary;
}
