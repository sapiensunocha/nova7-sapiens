// DRC Geological Database — bundled for offline use
// Sources: USGS MRDS, BGS World Mineral Statistics, public concession data
// ~90 mineral occurrence points covering all DRC mining provinces

export const MINERAL_OCCURRENCES = [
  // ─── GOLD DEPOSITS ─────────────────────────────────────────────────────────
  { id:'k001', name:'Kibali Mine', lat:3.0833, lng:29.55, mineral:'gold', grade:'High', type:'Lode (Orogenic)', province:'Haut-Uélé', active:true },
  { id:'k002', name:'Mongbwalu (AGK)', lat:2.0, lng:30.05, mineral:'gold', grade:'High', type:'Lode', province:'Ituri', active:true },
  { id:'k003', name:'Moto Goldfields', lat:2.85, lng:28.33, mineral:'gold', grade:'Medium', type:'Alluvial + Lode', province:'Haut-Uélé', active:false },
  { id:'k004', name:'Kilo Goldfields', lat:1.8, lng:30.2, mineral:'gold', grade:'High', type:'Lode', province:'Ituri', active:false },
  { id:'k005', name:'Bunia Gold Zone', lat:1.56, lng:30.25, mineral:'gold', grade:'Medium', type:'Alluvial', province:'Ituri', active:false },
  { id:'k006', name:'Lugushwa', lat:-2.4, lng:28.0, mineral:'gold', grade:'Medium', type:'Lode', province:'Maniema', active:false },
  { id:'k007', name:'Twangiza (Banro)', lat:-2.97, lng:28.0, mineral:'gold', grade:'Medium', type:'Lode', province:'Sud-Kivu', active:true },
  { id:'k008', name:'Namoya (Banro)', lat:-3.35, lng:27.5, mineral:'gold', grade:'Medium', type:'Lode', province:'Maniema', active:true },
  { id:'k009', name:'Luhwindja', lat:-2.7, lng:28.55, mineral:'gold', grade:'Low-Medium', type:'Alluvial + Lode', province:'Sud-Kivu', active:false },
  { id:'k010', name:'Kamituga Gold', lat:-3.05, lng:27.9, mineral:'gold', grade:'Medium', type:'Alluvial', province:'Sud-Kivu', active:false },
  { id:'k011', name:'Madubu Gold', lat:2.2, lng:30.3, mineral:'gold', grade:'Low', type:'Alluvial', province:'Ituri', active:false },
  { id:'k012', name:'Durba (Agbarabo)', lat:3.3, lng:29.2, mineral:'gold', grade:'Medium', type:'Lode', province:'Haut-Uélé', active:false },
  { id:'k013', name:'Kasisi Gold', lat:-4.2, lng:27.6, mineral:'gold', grade:'Low', type:'Alluvial', province:'Maniema', active:false },
  { id:'k014', name:'Fizi Gold Belt', lat:-4.3, lng:29.0, mineral:'gold', grade:'Low-Medium', type:'Alluvial', province:'Sud-Kivu', active:false },
  { id:'k015', name:'Watsa Area Gold', lat:3.04, lng:29.53, mineral:'gold', grade:'Medium', type:'Lode', province:'Haut-Uélé', active:false },

  // ─── COPPER DEPOSITS ───────────────────────────────────────────────────────
  { id:'c001', name:'Kamoa-Kakula (Ivanhoe)', lat:-10.75, lng:25.85, mineral:'copper', grade:'Very High (6.8% Cu)', type:'Stratiform (SEDEX)', province:'Lualaba', active:true },
  { id:'c002', name:'Tenke Fungurume (CMOC)', lat:-10.6, lng:26.1, mineral:'copper', grade:'High (3.5% Cu)', type:'Stratiform', province:'Lualaba', active:true },
  { id:'c003', name:'KCC Katanga (Glencore)', lat:-10.72, lng:25.48, mineral:'copper', grade:'High', type:'Stratiform', province:'Haut-Katanga', active:true },
  { id:'c004', name:'Sicomines (KCM)', lat:-10.9, lng:26.3, mineral:'copper', grade:'High', type:'Stratiform', province:'Lualaba', active:true },
  { id:'c005', name:'Mutanda (Glencore)', lat:-10.83, lng:25.4, mineral:'copper', grade:'High (2.5% Cu)', type:'Supergene', province:'Lualaba', active:true },
  { id:'c006', name:'Kinsevere (MMG)', lat:-10.87, lng:27.17, mineral:'copper', grade:'High', type:'Oxide supergene', province:'Haut-Katanga', active:true },
  { id:'c007', name:'Lupoto Copper', lat:-10.4, lng:25.6, mineral:'copper', grade:'Medium', type:'Stratiform', province:'Lualaba', active:false },
  { id:'c008', name:'Etoile Mine', lat:-11.43, lng:27.47, mineral:'copper', grade:'Medium', type:'Stratiform', province:'Haut-Katanga', active:false },
  { id:'c009', name:'Kipushi (Ivanhoe)', lat:-11.77, lng:27.25, mineral:'copper', grade:'Very High (35.7% Zn, Cu)', type:'Lode (VMS)', province:'Haut-Katanga', active:true },
  { id:'c010', name:'Dikulushi', lat:-10.08, lng:28.5, mineral:'copper', grade:'High', type:'Stratiform', province:'Haut-Katanga', active:false },
  { id:'c011', name:'Ruashi (Jinchuan)', lat:-11.55, lng:27.58, mineral:'copper', grade:'Medium-High', type:'Oxide', province:'Haut-Katanga', active:true },
  { id:'c012', name:'Frontier Mine', lat:-10.22, lng:28.93, mineral:'copper', grade:'High', type:'Stratiform', province:'Haut-Katanga', active:false },

  // ─── COPPER CATHODE FACILITIES (SX-EW electrowinning — LME Grade A 99.99% Cu) ──────────────
  { id:'ca01', name:'Chemaf SX-EW Plant (Usoke)', lat:-10.73, lng:25.47, mineral:'cathode', grade:'LME Grade A (99.99% Cu)', type:'SX-EW Electrowinning', province:'Lualaba', active:true },
  { id:'ca02', name:'Tenke Fungurume Cathode', lat:-10.6, lng:26.1, mineral:'cathode', grade:'LME Grade A (99.99% Cu)', type:'SX-EW Electrowinning', province:'Lualaba', active:true },
  { id:'ca03', name:'Kinsevere Cathode (MMG)', lat:-10.87, lng:27.17, mineral:'cathode', grade:'LME Grade A (99.99% Cu)', type:'SX-EW Electrowinning', province:'Haut-Katanga', active:true },
  { id:'ca04', name:'Boss Mining Cathode', lat:-10.45, lng:25.55, mineral:'cathode', grade:'LME Grade A (99.99% Cu)', type:'SX-EW Electrowinning', province:'Lualaba', active:true },
  { id:'ca05', name:'Ruashi Cathode (Jinchuan)', lat:-11.55, lng:27.58, mineral:'cathode', grade:'LME Grade A (99.99% Cu)', type:'SX-EW Electrowinning', province:'Haut-Katanga', active:true },

  // ─── COBALT DEPOSITS ───────────────────────────────────────────────────────
  { id:'co01', name:'Mukondo (CTT)', lat:-10.55, lng:25.87, mineral:'cobalt', grade:'Very High (1.5% Co)', type:'Supergene', province:'Lualaba', active:true },
  { id:'co02', name:'Bou Azzer Style Cobalt', lat:-10.62, lng:26.4, mineral:'cobalt', grade:'High', type:'Supergene', province:'Lualaba', active:false },
  { id:'co03', name:'Kasombo Cobalt', lat:-10.9, lng:25.7, mineral:'cobalt', grade:'Medium', type:'Supergene + Stratiform', province:'Lualaba', active:false },
  { id:'co04', name:'Tilwezembe Cobalt', lat:-10.95, lng:25.83, mineral:'cobalt', grade:'High', type:'Residual Supergene', province:'Lualaba', active:false },
  { id:'co05', name:'Kamoto Cobalt', lat:-10.68, lng:25.51, mineral:'cobalt', grade:'High', type:'Stratiform', province:'Lualaba', active:true },

  // ─── TIN / CASSITERITE DEPOSITS ────────────────────────────────────────────
  { id:'t001', name:'Bisie (Alphamin)', lat:-1.07, lng:27.43, mineral:'tin', grade:'Very High (4.5% Sn)', type:'Granitic breccia', province:'Nord-Kivu', active:true },
  { id:'t002', name:'Numbi Tin', lat:-2.25, lng:28.7, mineral:'tin', grade:'Medium', type:'Pegmatite/Alluvial', province:'Sud-Kivu', active:false },
  { id:'t003', name:'Nzibira Cassiterite', lat:-2.43, lng:28.48, mineral:'tin', grade:'Medium', type:'Alluvial', province:'Sud-Kivu', active:false },
  { id:'t004', name:'Mwenga Tin', lat:-3.08, lng:28.4, mineral:'tin', grade:'Low-Medium', type:'Alluvial', province:'Sud-Kivu', active:false },
  { id:'t005', name:'Kailo Cassiterite', lat:-2.8, lng:26.9, mineral:'tin', grade:'Low', type:'Alluvial', province:'Maniema', active:false },
  { id:'t006', name:'Kalima Tin Zone', lat:-2.57, lng:26.4, mineral:'tin', grade:'Medium', type:'Pegmatite', province:'Maniema', active:false },
  { id:'t007', name:'Punia Tin', lat:-1.5, lng:26.6, mineral:'tin', grade:'Low', type:'Alluvial', province:'Maniema', active:false },
  { id:'t008', name:'Manono Tin', lat:-7.3, lng:27.41, mineral:'tin', grade:'Medium', type:'Pegmatite (LCT)', province:'Tanganyika', active:true },
  { id:'t009', name:'Mpama/Bisie North', lat:-1.0, lng:27.4, mineral:'tin', grade:'High', type:'Granitic breccia', province:'Nord-Kivu', active:true },

  // ─── LITHIUM / TANTALUM (3T) ───────────────────────────────────────────────
  { id:'l001', name:'Manono Lithium (AVZ)', lat:-7.27, lng:27.4, mineral:'lithium', grade:'Very High (1.65% Li2O)', type:'Spodumene Pegmatite (LCT)', province:'Tanganyika', active:false },
  { id:'l002', name:'Kitotolo Lithium', lat:-7.55, lng:27.3, mineral:'lithium', grade:'High', type:'Pegmatite', province:'Tanganyika', active:false },
  { id:'l003', name:'Walikale Coltan', lat:-1.38, lng:28.04, mineral:'coltan', grade:'Medium', type:'Alluvial pegmatite', province:'Nord-Kivu', active:false },
  { id:'l004', name:'Rubaya Coltan', lat:-1.63, lng:29.4, mineral:'coltan', grade:'Medium', type:'Primary + Alluvial', province:'Nord-Kivu', active:false },
  { id:'l005', name:'Masisi Coltan', lat:-1.4, lng:28.8, mineral:'coltan', grade:'Medium', type:'Alluvial', province:'Nord-Kivu', active:false },

  // ─── DIAMONDS ─────────────────────────────────────────────────────────────
  { id:'d001', name:'Mbuji-Mayi (Kasai)', lat:-6.14, lng:23.59, mineral:'diamond', grade:'Very High (kimberlite)', type:'Kimberlite pipe', province:'Kasaï Oriental', active:true },
  { id:'d002', name:'Tshikapa (Forminière)', lat:-5.04, lng:20.79, mineral:'diamond', grade:'High', type:'Alluvial kimberlite', province:'Kasaï', active:true },
  { id:'d003', name:'Luebo Diamond Zone', lat:-5.36, lng:21.42, mineral:'diamond', grade:'Medium', type:'Alluvial', province:'Kasaï', active:false },
  { id:'d004', name:'Ilebo Alluvial Diamond', lat:-4.32, lng:20.59, mineral:'diamond', grade:'Medium', type:'Alluvial', province:'Kasaï', active:false },
  { id:'d005', name:'Banalia Diamond', lat:1.38, lng:26.45, mineral:'diamond', grade:'Low-Medium', type:'Alluvial', province:'Tshopo', active:false },

  // ─── IRON ORE ─────────────────────────────────────────────────────────────
  { id:'i001', name:'Kasindi Iron (Pic Margherita)', lat:0.36, lng:29.87, mineral:'iron', grade:'High (BIF)', type:'BIF (Precambrian)', province:'Nord-Kivu', active:false },
  { id:'i002', name:'Kisenge Manganese', lat:-8.0, lng:24.13, mineral:'manganese', grade:'High', type:'Sedimentary', province:'Lualaba', active:false },
  { id:'i003', name:'Manica Iron Zone', lat:-10.4, lng:26.0, mineral:'iron', grade:'Medium', type:'BIF', province:'Lualaba', active:false },

  // ─── ZINC / LEAD ──────────────────────────────────────────────────────────
  { id:'z001', name:'Kipushi Zinc', lat:-11.77, lng:27.25, mineral:'zinc', grade:'Very High (35.7% Zn)', type:'Lode (VMS)', province:'Haut-Katanga', active:true },
  { id:'z002', name:'Kabwe-type Zone', lat:-11.0, lng:27.8, mineral:'zinc', grade:'Medium', type:'Carbonate-hosted', province:'Haut-Katanga', active:false },

  // ─── URANIUM ──────────────────────────────────────────────────────────────
  { id:'u001', name:'Shinkolobwe (historic)', lat:-10.93, lng:26.55, mineral:'uranium', grade:'Very High (historic)', type:'Vein (Hydrothermal)', province:'Haut-Katanga', active:false },
  { id:'u002', name:'Kasolo Uranium', lat:-10.5, lng:26.2, mineral:'uranium', grade:'Low-Medium', type:'Vein', province:'Lualaba', active:false },

  // ─── RARE EARTHS / NIOBIUM ────────────────────────────────────────────────
  { id:'r001', name:'Lueshe Niobium', lat:-1.37, lng:29.18, mineral:'niobium', grade:'High', type:'Carbonatite', province:'Nord-Kivu', active:false },
  { id:'r002', name:'Gakara-type REE prospect', lat:2.5, lng:29.0, mineral:'rare_earths', grade:'Low', type:'Vein', province:'Haut-Uélé', active:false },

  // ─── COAL / ENERGY ────────────────────────────────────────────────────────
  { id:'e001', name:'Lukuga Coal (Albertville)', lat:-5.93, lng:29.12, mineral:'coal', grade:'Medium (thermal)', type:'Sedimentary', province:'Tanganyika', active:false },
  { id:'e002', name:'Lowa River Coal', lat:-0.6, lng:26.6, mineral:'coal', grade:'Low', type:'Sedimentary', province:'Maniema', active:false },
];

// ─── DRC Geological Provinces ─────────────────────────────────────────────────

export const GEOLOGICAL_PROVINCES = [
  {
    id: 'copperbelt',
    name: 'Central African Copperbelt',
    bounds: { minLat:-12.5, maxLat:-9.0, minLng:24.5, maxLng:29.5 },
    rock: 'Katangan Supergroup sedimentary sequences (Roan, Nguba, Kundelungu groups)',
    mineralization: 'Stratiform copper-cobalt in reduced shales and dolomites',
    primary_minerals: ['copper', 'cathode', 'cobalt', 'zinc', 'uranium'],
    potential: 'Exceptional — world-class copper-cobalt province with major SX-EW cathode output',
  },
  {
    id: 'kivu_rift',
    name: 'Kivu–Maniema Metallogenic Belt',
    bounds: { minLat:-5.5, maxLat:2.5, minLng:26.5, maxLng:30.5 },
    rock: 'Kibaran mobile belt — granites, pegmatites, greenschist metamorphics',
    mineralization: 'Tin-tantalum pegmatites; orogenic gold veins; alluvial cassiterite',
    primary_minerals: ['tin', 'coltan', 'gold', 'tungsten'],
    potential: 'High — major 3T minerals (tin, tantalum, tungsten) province',
  },
  {
    id: 'kibali',
    name: 'Kibali–Kilo Goldfield',
    bounds: { minLat:0.5, maxLat:4.0, minLng:28.0, maxLng:31.0 },
    rock: 'Archean greenstone belt — BIF, mafic volcanics, cherts',
    mineralization: 'Orogenic gold in quartz veins and BIF contacts',
    primary_minerals: ['gold', 'iron'],
    potential: 'Very High — proven tier-1 gold province (Kibali: >2Moz/yr)',
  },
  {
    id: 'kasai_diamond',
    name: 'Kasaï Craton (Diamond Province)',
    bounds: { minLat:-8.0, maxLat:-3.5, minLng:18.5, maxLng:25.0 },
    rock: 'Archean craton — Kasai block gneisses, Proterozoic cover',
    mineralization: 'Kimberlite pipes and alluvial diamonds',
    primary_minerals: ['diamond'],
    potential: 'High — major alluvial and primary diamond producer',
  },
  {
    id: 'manono_pegmatite',
    name: 'Manono–Kitotolo Pegmatite Field',
    bounds: { minLat:-8.5, maxLat:-5.5, minLng:26.0, maxLng:29.0 },
    rock: 'Kibaran LCT (lithium-cesium-tantalum) granite pegmatites',
    mineralization: 'Spodumene lithium; cassiterite; tantalite',
    primary_minerals: ['lithium', 'tin', 'coltan'],
    potential: 'Very High — world-class lithium deposit (Manono: >400Mt resource)',
  },
  {
    id: 'ituri',
    name: 'Ituri–Uélé Goldfield',
    bounds: { minLat:-0.5, maxLat:4.5, minLng:25.0, maxLng:30.5 },
    rock: 'Archean basement with Proterozoic cover; greenstone belts',
    mineralization: 'Orogenic gold; alluvial gold',
    primary_minerals: ['gold'],
    potential: 'High — active artisanal + industrial gold production',
  },
  {
    id: 'tanganyika_rift',
    name: 'Tanganyika Rift Zone',
    bounds: { minLat:-8.5, maxLat:-4.0, minLng:28.5, maxLng:31.5 },
    rock: 'Rift basin sediments; Kibaran metamorphics',
    mineralization: 'Coal seams; minor gold and base metals',
    primary_minerals: ['coal', 'gold'],
    potential: 'Moderate — coal basin; exploration stage gold',
  },
  {
    id: 'congo_basin',
    name: 'Congo Basin (Sedimentary Cover)',
    bounds: { minLat:-5.0, maxLat:4.0, minLng:16.0, maxLng:26.0 },
    rock: 'Thick Cenozoic-Mesozoic sedimentary basin; laterite cover',
    mineralization: 'Limited mineral endowment; possible oil/gas; laterite iron',
    primary_minerals: ['iron'],
    potential: 'Low-Moderate — largely unexplored; basin cover limits access',
  },
  {
    id: 'nord_kivu_volcanic',
    name: 'North Kivu Volcanic Province',
    bounds: { minLat:-2.5, maxLat:1.5, minLng:27.5, maxLng:30.5 },
    rock: 'Cenozoic volcanics (Nyiragongo, Nyamulagira); Kibaran basement',
    mineralization: 'Cassiterite, gold in Kibaran basement beneath volcanics',
    primary_minerals: ['tin', 'gold', 'coltan', 'niobium'],
    potential: 'High — 3T minerals belt; active volcanic hazard overlay',
  },
  {
    id: 'haut_katanga',
    name: 'Haut-Katanga / Southern Copperbelt Extension',
    bounds: { minLat:-13.0, maxLat:-10.5, minLng:26.5, maxLng:29.0 },
    rock: 'Katangan Supergroup; Precambrian basement',
    mineralization: 'Copper-cobalt; zinc; uranium veins',
    primary_minerals: ['copper', 'cobalt', 'zinc', 'uranium'],
    potential: 'Very High — established mining province; Lubumbashi hub',
  },
];

// ─── Helper functions ─────────────────────────────────────────────────────────

export function haversineKm(lat1, lon1, lat2, lon2) {
  const R = 6371;
  const dLat = (lat2 - lat1) * Math.PI / 180;
  const dLon = (lon2 - lon1) * Math.PI / 180;
  const a = Math.sin(dLat/2)**2 + Math.cos(lat1*Math.PI/180)*Math.cos(lat2*Math.PI/180)*Math.sin(dLon/2)**2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
}

export function findNearbyOccurrences(lat, lng, radiusKm = 200) {
  return MINERAL_OCCURRENCES
    .map(o => ({ ...o, distanceKm: Math.round(haversineKm(lat, lng, o.lat, o.lng)) }))
    .filter(o => o.distanceKm <= radiusKm)
    .sort((a, b) => a.distanceKm - b.distanceKm);
}

export function getGeologicalProvince(lat, lng) {
  for (const p of GEOLOGICAL_PROVINCES) {
    if (lat >= p.bounds.minLat && lat <= p.bounds.maxLat && lng >= p.bounds.minLng && lng <= p.bounds.maxLng) {
      return p;
    }
  }
  // Default — outside known provinces
  return {
    id: 'unknown',
    name: 'Région géologique non cartographiée',
    rock: 'Données géologiques locales limitées',
    mineralization: 'Inconnu — exploration requise',
    primary_minerals: [],
    potential: 'Non évalué — zone de moindre couverture',
  };
}

export function getMineralsByFrequency(occurrences) {
  const counts = {};
  occurrences.forEach(o => { counts[o.mineral] = (counts[o.mineral] || 0) + 1; });
  return Object.entries(counts).sort((a,b) => b[1]-a[1]).map(([m,c]) => ({ mineral: m, count: c }));
}
