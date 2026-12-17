import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import AppSidebar from '../components/AppSidebar';
import {
  Map, Layers, Download, Search, Filter, ChevronRight,
  Satellite, Mountain, Droplets, Wind, Zap, Globe,
  BarChart2, Shield, Leaf, Flame, Clock, CheckCircle,
} from 'lucide-react';

const MAP_CATALOGUE = [
  // ── Prospectivity & Mineralisation ─────────────────────────────
  { id: 'M01', name: 'Gold Prospectivity', category: 'Mineralisation', desc: 'MCDA-weighted composite of Fe-oxide, silicification, structural complexity and depth. Primary prospecting output.', icon: '⛏️', tier: 1, available: true },
  { id: 'M02', name: 'Iron Oxide Index', category: 'Mineralisation', desc: 'Sentinel-2 B4/B2 ratio. Ferric iron proxy for hydrothermal gossanic alteration.', icon: '🔴', tier: 1, available: true },
  { id: 'M03', name: 'Silicification Index', category: 'Mineralisation', desc: 'SWIR band ratio (B11/B12). Silica-rich zone indicator, correlates with quartz veining.', icon: '🔵', tier: 1, available: true },
  { id: 'M04', name: 'OH-mineral Alteration', category: 'Mineralisation', desc: 'ASTER TIR hydroxyl-bearing mineral index. Maps propylitic and argillic alteration halos.', icon: '🟤', tier: 1, available: true },
  { id: 'M05', name: 'Copper Porphyry Prospectivity', category: 'Mineralisation', desc: 'Composite index for porphyry Cu-Au systems: calc-alkaline alteration + circular anomaly detection.', icon: '🟠', tier: 2, available: true },
  { id: 'M06', name: 'Epithermal Gold Prospectivity', category: 'Mineralisation', desc: 'High-sulphidation and low-sulphidation epithermal indicators. Alunite + silica + structural corridors.', icon: '✨', tier: 2, available: true },
  { id: 'M07', name: 'Iron Formation (BIF) Index', category: 'Mineralisation', desc: 'Magnetite-rich BIF detection via TIR emissivity anomaly. Relevant for iron ore and gold-BIF systems.', icon: '🧲', tier: 2, available: true },
  { id: 'M08', name: 'Kimberlite Proxy Map', category: 'Mineralisation', desc: 'Circular anomaly detection + mafic TIR + structural intersection index. Kimberlite emplacement screen.', icon: '💎', tier: 3, available: true },
  { id: 'M09', name: 'Heavy Mineral Sand Potential', category: 'Mineralisation', desc: 'Coastal/fluvial drainage convergence, slope analysis, and sediment proxies for HMS concentration.', icon: '🏖️', tier: 3, available: true },
  { id: 'M10', name: 'REE Carbonatite Proxy', category: 'Mineralisation', desc: 'Alkaline intrusive signatures: circular TIR anomaly + carbonate alteration + mafic host rock.', icon: '🌋', tier: 3, available: true },

  // ── Structural & Geological ────────────────────────────────────
  { id: 'M11', name: 'Structural Complexity', category: 'Structural', desc: 'Sentinel-1 SAR backscatter variance. Fault/fold density and intersection index from radar texture.', icon: '🗺️', tier: 1, available: true },
  { id: 'M12', name: 'Lineament Map', category: 'Structural', desc: 'Automatic lineament extraction from SRTM hillshade + SAR. Major fault traces and structural corridors.', icon: '📐', tier: 1, available: true },
  { id: 'M13', name: 'Structural Intersection Density', category: 'Structural', desc: 'Heatmap of fault/fold intersection points. High density zones are primary dilation targets.', icon: '✚', tier: 1, available: true },
  { id: 'M14', name: 'Fold Axis Map', category: 'Structural', desc: 'Radar + DEM combined analysis to map fold hinge zones and axial planes.', icon: '〰️', tier: 2, available: true },
  { id: 'M15', name: 'Geological Contact Map', category: 'Structural', desc: 'Spectral discontinuity analysis to infer lithological contacts and intrusive boundaries.', icon: '🧩', tier: 2, available: true },
  { id: 'M16', name: 'Mafic / Ultramafic Index', category: 'Structural', desc: 'ASTER TIR emissivity index distinguishing mafic from felsic rocks. Host rock classification.', icon: '⚫', tier: 2, available: true },

  // ── Terrain & Topography ───────────────────────────────────────
  { id: 'M17', name: 'Topographic Wetness Index (TWI)', category: 'Terrain', desc: 'MERIT Hydro DEM-derived TWI. Drainage convergence relevant to placer and secondary enrichment.', icon: '💧', tier: 1, available: true },
  { id: 'M18', name: 'Slope Map', category: 'Terrain', desc: 'SRTM/MERIT DEM slope in degrees. Terrain suitability for access, drilling, and infrastructure.', icon: '📊', tier: 1, available: true },
  { id: 'M19', name: 'Aspect Map', category: 'Terrain', desc: 'DEM-derived aspect (compass facing). Useful for solar exposure, moisture, and surface flow modelling.', icon: '🧭', tier: 1, available: true },
  { id: 'M20', name: 'Elevation Model (DEM)', category: 'Terrain', desc: 'MERIT Hydro 90m DEM with hydrologically corrected voids. Colour-coded elevation with 50m contours.', icon: '🏔️', tier: 1, available: true },
  { id: 'M21', name: 'Drainage Network Map', category: 'Terrain', desc: 'Stream order, flow accumulation, and drainage basin boundaries from MERIT Hydro.', icon: '🌊', tier: 1, available: true },
  { id: 'M22', name: 'Terrain Ruggedness Index', category: 'Terrain', desc: 'DEM-based ruggedness. Identifies structurally disrupted zones and topographic anomalies.', icon: '⛰️', tier: 2, available: true },
  { id: 'M23', name: 'Flood Susceptibility Map', category: 'Terrain', desc: 'TWI + slope + drainage order composite. Infrastructure risk assessment for field operations.', icon: '🌧️', tier: 2, available: true },

  // ── Land Cover & Environment ───────────────────────────────────
  { id: 'M24', name: 'Land Cover Classification', category: 'Environment', desc: 'ESA WorldCover 2021 — 11-class map: forest, grassland, cropland, bare, urban, water, etc.', icon: '🌍', tier: 1, available: true },
  { id: 'M25', name: 'Vegetation Density (NDVI)', category: 'Environment', desc: 'Sentinel-2 Normalised Difference Vegetation Index. Vegetation screening for spectral signal quality.', icon: '🌿', tier: 1, available: true },
  { id: 'M26', name: 'Bare Ground / Exposure Map', category: 'Environment', desc: 'Bare soil/rock fraction index. High values = better spectral mineral signal quality.', icon: '🏜️', tier: 1, available: true },
  { id: 'M27', name: 'Carbon Density Map', category: 'Environment', desc: 'Above-ground biomass and carbon stock estimate from Sentinel-2 + WorldCover. tCO₂/ha.', icon: '🌳', tier: 2, available: true },
  { id: 'M28', name: 'Deforestation Change Map', category: 'Environment', desc: 'Multi-year NDVI trend analysis. Detects forest loss since 2017 at 10m resolution.', icon: '🪵', tier: 2, available: true },
  { id: 'M29', name: 'Water Body Map', category: 'Environment', desc: 'MNDWI-derived permanent and seasonal water bodies. Excludes known water from mineral analysis.', icon: '💦', tier: 2, available: true },

  // ── Infrastructure & Access ────────────────────────────────────
  { id: 'M30', name: 'Infrastructure Access Map', category: 'Infrastructure', desc: 'Road network density, settlement proximity, and terrain accessibility score for field campaign planning.', icon: '🛣️', tier: 2, available: true },
  { id: 'M31', name: 'Drill Site Suitability', category: 'Infrastructure', desc: 'Composite: slope < 15°, drainage avoidance, access within 2km, land cover class. Ranks drill pad candidates.', icon: '🔩', tier: 3, available: true },
  { id: 'M32', name: 'Helipad / LZ Suitability', category: 'Infrastructure', desc: 'Flat (< 5°) bare ground zones ≥ 400 m² within concession. Landing zone candidates for air access.', icon: '🚁', tier: 3, available: true },
  { id: 'M33', name: 'Settlement Buffer Map', category: 'Infrastructure', desc: 'Villages and settlements with 1km / 5km / 10km buffer zones. Social licence proximity assessment.', icon: '🏘️', tier: 2, available: true },

  // ── Multi-temporal & Change Detection ─────────────────────────
  { id: 'M34', name: 'SAR Backscatter Change', category: 'Change Detection', desc: 'Sentinel-1 coherence change map. Detects surface disturbance, mining activity, and infrastructure construction.', icon: '📡', tier: 2, available: true },
  { id: 'M35', name: 'NDVI Trend (5-year)', category: 'Change Detection', desc: 'Long-term vegetation trend from 2019–2024 Sentinel-2 annual composites. Detects degradation or recovery.', icon: '📈', tier: 2, available: true },
  { id: 'M36', name: 'Artisanal Mining Activity Map', category: 'Change Detection', desc: 'SAR backscatter anomaly + bare ground increase. Detects historical and active ASM presence.', icon: '⚒️', tier: 3, available: true },

  // ── Composite & Deliverable Maps ──────────────────────────────
  { id: 'M37', name: 'Multi-commodity Prospectivity', category: 'Composite', desc: 'Simultaneous prospectivity scoring for all applicable commodities at the given location. Colour-coded by commodity.', icon: '🎯', tier: 1, available: true },
  { id: 'M38', name: 'Confidence & Quality Map', category: 'Composite', desc: 'Per-pixel confidence score accounting for cloud cover, vegetation density, and data age.', icon: '✅', tier: 1, available: true },
  { id: 'M39', name: 'Depth Estimate Map', category: 'Composite', desc: 'Estimated mineralisation depth in metres across the concession. Derived from spectral index depth model.', icon: '📏', tier: 2, available: true },
  { id: 'M40', name: 'Investment Readiness Score Map', category: 'Composite', desc: 'Composite: confidence × access × environmental × social licence. Colour-coded investability across the concession.', icon: '💰', tier: 3, available: true },
];

const CATEGORIES = ['All', ...Array.from(new Set(MAP_CATALOGUE.map(m => m.category)))];
const TIER_LABEL = { 1: 'Full', 2: 'Standard', 3: 'Proxy' };
const TIER_COLOR = { 1: '#10B981', 2: '#3B82F6', 3: '#F59E0B' };

export default function MapCatalogue() {
  const [search, setSearch] = useState('');
  const [cat, setCat] = useState('All');

  const filtered = MAP_CATALOGUE.filter(m => {
    const matchCat = cat === 'All' || m.category === cat;
    const matchQ = !search || m.name.toLowerCase().includes(search.toLowerCase()) || m.desc.toLowerCase().includes(search.toLowerCase()) || m.id.toLowerCase().includes(search.toLowerCase());
    return matchCat && matchQ;
  });

  const stats = {
    total: MAP_CATALOGUE.length,
    tier1: MAP_CATALOGUE.filter(m => m.tier === 1).length,
    tier2: MAP_CATALOGUE.filter(m => m.tier === 2).length,
    tier3: MAP_CATALOGUE.filter(m => m.tier === 3).length,
  };

  return (
    <div className="min-h-screen bg-[#080f1a] text-white flex">
      <AppSidebar />
      <main className="flex-1 overflow-y-auto">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-8">

          {/* Header */}
          <div className="mb-8">
            <div className="flex items-center gap-2 text-xs text-white/40 mb-4">
              <Link to="/map" className="hover:text-white transition-colors">Map</Link>
              <ChevronRight size={12} />
              <span>Professional Map Catalogue</span>
            </div>
            <div className="flex items-start justify-between gap-4 flex-wrap">
              <div>
                <h1 className="text-3xl font-bold mb-2">Professional Map Catalogue</h1>
                <p className="text-white/50 text-sm max-w-xl">
                  {MAP_CATALOGUE.length} standardised map types — M01 through M40 — generated from satellite data for any location on Earth.
                  Each map is export-ready as georeferenced PNG or PDF.
                </p>
              </div>
              <Link
                to="/map"
                className="inline-flex items-center gap-2 bg-blue-600 hover:bg-blue-500 text-white font-semibold px-5 py-2.5 rounded-xl text-sm transition-colors flex-shrink-0"
              >
                <Map size={15} /> Generate Maps
              </Link>
            </div>
          </div>

          {/* Stats */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-8">
            {[
              { label: 'Total map types', value: stats.total, color: '#fff' },
              { label: 'Full support (T1)', value: stats.tier1, color: TIER_COLOR[1] },
              { label: 'Standard (T2)', value: stats.tier2, color: TIER_COLOR[2] },
              { label: 'Proxy (T3)', value: stats.tier3, color: TIER_COLOR[3] },
            ].map(s => (
              <div key={s.label} className="bg-white/4 border border-white/8 rounded-xl p-4 text-center">
                <div className="text-2xl font-bold mb-1" style={{ color: s.color }}>{s.value}</div>
                <div className="text-xs text-white/40">{s.label}</div>
              </div>
            ))}
          </div>

          {/* Search + filter */}
          <div className="flex flex-wrap gap-3 mb-6">
            <div className="relative flex-1 min-w-48">
              <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-white/30" />
              <input
                type="text"
                placeholder="Search maps..."
                value={search}
                onChange={e => setSearch(e.target.value)}
                className="w-full bg-white/5 border border-white/10 rounded-xl pl-9 pr-4 py-2.5 text-sm text-white placeholder-white/30 outline-none focus:border-blue-500/50 transition-colors"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              {CATEGORIES.map(c => (
                <button
                  key={c}
                  onClick={() => setCat(c)}
                  className={`px-3 py-2 rounded-xl text-xs font-semibold border transition-colors ${cat === c ? 'bg-white/10 border-white/30 text-white' : 'border-white/8 text-white/40 hover:text-white hover:border-white/20'}`}
                >
                  {c}
                </button>
              ))}
            </div>
          </div>

          {/* Map grid */}
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
            {filtered.map(m => (
              <div
                key={m.id}
                className="group bg-white/3 border border-white/8 rounded-xl p-5 hover:border-white/20 hover:bg-white/5 transition-all"
              >
                <div className="flex items-start justify-between mb-3">
                  <div className="flex items-center gap-2">
                    <span className="text-xl">{m.icon}</span>
                    <div>
                      <span className="text-xs font-mono text-white/30">{m.id}</span>
                      <div className="font-semibold text-sm leading-tight">{m.name}</div>
                    </div>
                  </div>
                  <div className="flex flex-col items-end gap-1 flex-shrink-0 ml-2">
                    <span
                      className="text-xs font-semibold px-2 py-0.5 rounded-full border"
                      style={{ color: TIER_COLOR[m.tier], borderColor: `${TIER_COLOR[m.tier]}40`, background: `${TIER_COLOR[m.tier]}15` }}
                    >
                      {TIER_LABEL[m.tier]}
                    </span>
                    <span className="text-xs text-white/25 text-right">{m.category}</span>
                  </div>
                </div>
                <p className="text-xs text-white/50 leading-relaxed mb-4">{m.desc}</p>
                <Link
                  to="/map"
                  className="inline-flex items-center gap-1.5 text-xs text-blue-400 hover:text-blue-300 font-semibold group-hover:underline transition-colors"
                >
                  Generate <ChevronRight size={12} />
                </Link>
              </div>
            ))}
          </div>

          {filtered.length === 0 && (
            <div className="text-center py-16 text-white/30">
              <Map size={40} className="mx-auto mb-3 opacity-30" />
              <div>No maps match your search.</div>
            </div>
          )}

          {/* Legend */}
          <div className="mt-10 bg-white/3 border border-white/8 rounded-xl p-5">
            <div className="text-xs font-semibold text-white/40 uppercase tracking-widest mb-3">Support Tiers</div>
            <div className="grid sm:grid-cols-3 gap-4 text-sm">
              {[
                { tier: 1, label: 'Full Support', desc: 'Direct spectral detection from Sentinel-2/ASTER/SAR. High confidence.' },
                { tier: 2, label: 'Standard', desc: 'Computed from multiple indices and terrain models. Good confidence.' },
                { tier: 3, label: 'Proxy Detection', desc: 'Indirect indicators and geological context. Field follow-up required.' },
              ].map(t => (
                <div key={t.tier} className="flex gap-3">
                  <div className="w-3 h-3 rounded-full flex-shrink-0 mt-1" style={{ background: TIER_COLOR[t.tier] }} />
                  <div>
                    <div className="font-semibold text-xs mb-0.5" style={{ color: TIER_COLOR[t.tier] }}>{t.label}</div>
                    <div className="text-xs text-white/40">{t.desc}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
