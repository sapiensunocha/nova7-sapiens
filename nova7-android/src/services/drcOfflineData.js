// Pre-bundled DRC mining zone data — available offline
// These represent the most important mining regions in the DRC
// Based on public geological surveys and mining cadastre data

export const DRC_ZONES = [
  {
    id: 'kibali',
    name: 'Kibali Gold Mine',
    region: 'Haut-Uélé, NE DRC',
    lat: 3.0833,
    lng: 29.55,
    minerals: ['gold'],
    icon: '⛏️',
    color: '#F59E0B',
    preview: {
      mineral: 'Gold',
      confidence: 'Very High (92%)',
      depth_estimate: '120–400m',
      context: 'Kibali is one of Africa\'s largest gold mines. Archean greenstone belt terrain with abundant quartz-gold veins. Historical production exceeds 2Moz/year.',
      recommendation: 'High-priority target. Established production zone. JORC-compliant resource confirmed.',
      risk_level: 'Low operational risk',
    },
  },
  {
    id: 'kamoa',
    name: 'Kamoa-Kakula',
    region: 'Lualaba, SW DRC',
    lat: -10.75,
    lng: 25.85,
    minerals: ['copper'],
    icon: '🪨',
    color: '#F97316',
    preview: {
      mineral: 'Copper',
      confidence: 'Very High (96%)',
      depth_estimate: '200–600m',
      context: 'World-class copper discovery. Rated one of the largest undeveloped copper deposits globally. Measured resources exceed 45Mt Cu.',
      recommendation: 'Exceptional target. Tier-1 asset quality. Infrastructure in place.',
      risk_level: 'Moderate (logistics)',
    },
  },
  {
    id: 'tenke',
    name: 'Tenke Fungurume',
    region: 'Lualaba, DRC',
    lat: -10.6,
    lng: 26.1,
    minerals: ['copper', 'cobalt'],
    icon: '🔋',
    color: '#6366F1',
    preview: {
      mineral: 'Copper-Cobalt',
      confidence: 'Very High (94%)',
      depth_estimate: '50–250m',
      context: 'Major copper-cobalt operation in the Central African Copperbelt. Supergene enrichment zone with high-grade near-surface mineralization.',
      recommendation: 'Strategic battery-metals target. High cobalt content valuable for EV supply chain.',
      risk_level: 'Low-moderate',
    },
  },
  {
    id: 'manono',
    name: 'Manono Lithium',
    region: 'Tanganyika Province, DRC',
    lat: -7.3,
    lng: 27.41,
    minerals: ['lithium', 'tin'],
    icon: '⚡',
    color: '#10B981',
    preview: {
      mineral: 'Lithium (Spodumene)',
      confidence: 'High (88%)',
      depth_estimate: '0–80m (open pit)',
      context: 'One of the world\'s largest hard-rock lithium deposits. Manono pegmatite field. Also contains tin (cassiterite) and tantalum.',
      recommendation: 'Top-tier lithium target. Critical mineral for energy transition. Shallow, amenable to open-pit mining.',
      risk_level: 'Moderate (infrastructure)',
    },
  },
  {
    id: 'kolwezi',
    name: 'Kolwezi Cobalt Belt',
    region: 'Lualaba Province, DRC',
    lat: -10.72,
    lng: 25.47,
    minerals: ['cobalt', 'copper'],
    icon: '🌐',
    color: '#A78BFA',
    preview: {
      mineral: 'Cobalt-Copper',
      confidence: 'Very High (91%)',
      depth_estimate: '30–300m',
      context: 'DRC produces ~70% of world\'s cobalt. Kolwezi sits in heart of the Copperbelt with numerous active mines (Mutanda, KCC, etc.).',
      recommendation: 'Critical mineral zone. Multiple active producers. High demand from battery manufacturers.',
      risk_level: 'Moderate',
    },
  },
  {
    id: 'ituri',
    name: 'Ituri Gold Corridor',
    region: 'Ituri Province, NE DRC',
    lat: 1.85,
    lng: 30.08,
    minerals: ['gold'],
    icon: '✨',
    color: '#FCD34D',
    preview: {
      mineral: 'Gold (Artisanal + Industrial)',
      confidence: 'High (85%)',
      depth_estimate: '0–200m',
      context: 'Historically rich gold corridor extending from Mongbwalu. Archean basement rocks with orogenic gold deposits.',
      recommendation: 'Good exploration target. Active artisanal mining confirms presence. Scout for industrial-scale potential.',
      risk_level: 'Higher (security context)',
    },
  },
  {
    id: 'bisie',
    name: 'Bisie Tin Mine',
    region: 'North Kivu, DRC',
    lat: -1.07,
    lng: 27.43,
    minerals: ['tin', 'tungsten'],
    icon: '🔩',
    color: '#9CA3AF',
    preview: {
      mineral: 'Tin (Cassiterite)',
      confidence: 'High (87%)',
      depth_estimate: '0–150m',
      context: 'One of DRC\'s most significant tin deposits. Alphamin Resources operates here. High-grade cassiterite within granitic breccia.',
      recommendation: 'Viable tin target. Proven resource. 3T minerals compliance critical in this region.',
      risk_level: 'Moderate (logistics, compliance)',
    },
  },
  {
    id: 'lualaba_cathode',
    name: 'Lualaba Copper Refinery Corridor',
    region: 'Lualaba Province, DRC',
    lat: -10.73,
    lng: 25.47,
    minerals: ['cathode', 'copper'],
    icon: '🔷',
    color: '#0EA5E9',
    preview: {
      mineral: 'Copper Cathode (LME Grade A, 99.99% Cu)',
      confidence: 'High (88%)',
      depth_estimate: '50–400m (electrowinning SX-EW processing)',
      context: 'Lualaba province hosts multiple SX-EW (solvent extraction–electrowinning) copper cathode facilities. Ore is leached on-site and electrowon into 99.99% copper cathode plates — the standard LME Grade A form traded globally. Key producers include Chemaf, Boss Mining, and COMMUS. The corridor is fed by oxide copper ore from the Katangan Copperbelt.',
      recommendation: 'Cathode target requires assessment of oxide ore body and proximity to SX-EW infrastructure. Higher margin than concentrates due to no smelting cost. LME-compliant cathode commands premium over blister copper.',
      risk_level: 'Low–Moderate',
    },
  },
  {
    id: 'katanga_copper',
    name: 'Katanga Copperbelt',
    region: 'Haut-Katanga, DRC',
    lat: -11.66,
    lng: 27.48,
    minerals: ['copper', 'cobalt'],
    icon: '⚙️',
    color: '#F59E0B',
    preview: {
      mineral: 'Copper-Cobalt',
      confidence: 'Very High (93%)',
      depth_estimate: '100–800m',
      context: 'Classic Katangan Copperbelt stratigraphy. Roan Group sedimentary copper mineralization with supergene cobalt enrichment.',
      recommendation: 'Established mining province. Excellent infrastructure. Multiple JORC-compliant resources in proximity.',
      risk_level: 'Low',
    },
  },
];

export function getNearestZone(lat, lng, maxDistanceKm = 500) {
  let nearest = null;
  let minDist = Infinity;

  for (const zone of DRC_ZONES) {
    const d = haversineKm(lat, lng, zone.lat, zone.lng);
    if (d < minDist) {
      minDist = d;
      nearest = zone;
    }
  }

  return minDist <= maxDistanceKm ? { zone: nearest, distanceKm: Math.round(minDist) } : null;
}

function haversineKm(lat1, lon1, lat2, lon2) {
  const R = 6371;
  const dLat = deg2rad(lat2 - lat1);
  const dLon = deg2rad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(deg2rad(lat1)) * Math.cos(deg2rad(lat2)) *
    Math.sin(dLon / 2) * Math.sin(dLon / 2);
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function deg2rad(deg) { return deg * (Math.PI / 180); }
