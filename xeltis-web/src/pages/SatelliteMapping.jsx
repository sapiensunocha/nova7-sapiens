import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import SEO from '../components/SEO';
import { Satellite, Zap, BarChart2, Globe, ArrowRight, Database, ChevronDown, Shield } from 'lucide-react';

const INDICATORS = [
  { code: 'Fe-ox', name: 'Iron Oxide Index', desc: 'Gossanic alteration proxy. Sentinel-2 B4/B2 ratio detects ferric iron characteristic of hydrothermal systems.', commodity: 'Gold, Copper' },
  { code: 'Sil', name: 'Silicification Index', desc: 'Silicification and quartz vein proxy. SWIR band ratio reveals silica-rich zones associated with vein systems.', commodity: 'Gold, Tin, REE' },
  { code: 'SAR', name: 'Structural Complexity', desc: 'Sentinel-1 C-band SAR backscatter variance. Fault/fold density index from radar texture analysis.', commodity: 'All mineralisation' },
  { code: 'OHyd', name: 'OH-bearing Minerals', desc: 'ASTER TIR detects hydroxyl-bearing clay minerals characteristic of propylitic and argillic alteration zones.', commodity: 'Porphyry Cu-Au, Epithermal' },
  { code: 'Veg', name: 'Vegetation Attenuation', desc: 'WorldCover + NDVI. Dense vegetation suppresses spectral mineral signal. Applied as confidence modifier.', commodity: 'All (tropical correction)' },
  { code: 'TWI', name: 'Topographic Wetness Index', desc: 'MERIT Hydro DEM-derived TWI. Drainage convergence indicator relevant to placer and secondary enrichment.', commodity: 'Gold (placer), REE' },
];

const DATASETS = [
  { name: 'Sentinel-2 MSI', bands: '13 spectral bands (443–2190nm)', res: '10m (VIS), 20m (SWIR)', source: 'ESA/Copernicus' },
  { name: 'Sentinel-1 SAR', bands: 'C-band (5.6cm), VV+VH polarisation', res: '10m', source: 'ESA/Copernicus' },
  { name: 'Landsat 8/9 OLI', bands: '11 bands (443–1380nm + TIR)', res: '30m', source: 'USGS/NASA' },
  { name: 'ASTER L2', bands: '14 bands (520nm–11.65μm)', res: '15–90m', source: 'NASA/METI' },
  { name: 'SRTM DEM', bands: 'Elevation, slope, aspect', res: '30m', source: 'NASA/NGA' },
  { name: 'MERIT Hydro', bands: 'TWI, flow accumulation, drainage', res: '90m', source: 'Yamazaki Lab' },
  { name: 'WorldCover 2021', bands: '11-class land cover', res: '10m', source: 'ESA' },
];

const SCHEMA = {
  '@context': 'https://schema.org',
  '@type': 'TechArticle',
  headline: 'Satellite Mineral Mapping — How NOVA7 Uses Remote Sensing for Mineral Prospectivity',
  description: 'Technical overview of satellite remote sensing for mineral exploration. Sentinel-2, SAR, ASTER, and DEM datasets. 14 spectral indicators computed via MCDA for prospectivity scoring.',
  author: { '@type': 'Organization', name: 'Xeltis International Ltd' },
  url: 'https://app.xeltis.org/satellite-mapping',
};

function NavBar() {
  const [open, setOpen] = useState(false);
  return (
    <nav className="fixed top-0 left-0 right-0 z-50 bg-nova7-navy border-b border-nova7-gold/20 backdrop-blur-sm">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex items-center justify-between h-16">
        <Link to="/" className="flex items-center gap-2">
          <img src="/xeltis-logo.png" alt="XELTIS NOVA7" className="h-8" style={{ filter: 'brightness(0) invert(1)' }} />
        </Link>
        <div className="hidden md:flex items-center gap-6 text-nova7-offwhite text-sm">
          <Link to="/methodology" className="hover:text-nova7-gold transition-colors">Methodology</Link>
          <Link to="/mineral-exploration" className="hover:text-nova7-gold transition-colors">Mineral Exploration</Link>
          <Link to="/jorc-reporting" className="hover:text-nova7-gold transition-colors">JORC Reports</Link>
          <Link to="/pricing" className="hover:text-nova7-gold transition-colors">Pricing</Link>
        </div>
        <div className="hidden md:flex items-center gap-3">
          <Link to="/login" className="text-nova7-offwhite text-sm hover:text-nova7-gold transition-colors px-3 py-1.5">Log in</Link>
          <Link to="/register" className="bg-nova7-gold text-nova7-navy font-semibold text-sm px-4 py-2 rounded-lg hover:brightness-110 transition-all">
            Map a Prospect
          </Link>
        </div>
        <button className="md:hidden text-nova7-offwhite" onClick={() => setOpen(!open)} aria-label="Toggle menu">
          <ChevronDown className={`w-5 h-5 transition-transform ${open ? 'rotate-180' : ''}`} />
        </button>
      </div>
      {open && (
        <div className="md:hidden bg-nova7-navy border-t border-nova7-gold/20 px-4 pb-4 space-y-3 text-nova7-offwhite text-sm">
          <Link to="/methodology" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Methodology</Link>
          <Link to="/mineral-exploration" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Mineral Exploration</Link>
          <Link to="/jorc-reporting" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>JORC Reports</Link>
          <Link to="/pricing" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Pricing</Link>
          <Link to="/login" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Log in</Link>
          <Link to="/register" className="block w-full text-center bg-nova7-gold text-nova7-navy font-semibold px-4 py-2 rounded-lg" onClick={() => setOpen(false)}>
            Map a Prospect
          </Link>
        </div>
      )}
    </nav>
  );
}

export default function SatelliteMapping() {
  return (
    <div className="bg-nova7-navy text-nova7-offwhite font-sans">
      <SEO
        title="Satellite Mineral Mapping — Remote Sensing for Mineral Prospectivity"
        description="NOVA7 uses Sentinel-2, SAR, ASTER, and MERIT Hydro satellite data to compute 14 spectral mineral indicators via MCDA. Iron oxide, silicification, structural complexity and more. Global coverage. Free trial."
        canonical="/satellite-mapping"
      />
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(SCHEMA) }} />
      <NavBar />

      {/* Hero */}
      <section className="relative min-h-[80vh] flex flex-col items-center justify-center text-center px-4 pt-24 pb-20 overflow-hidden">
        <div className="absolute inset-0 pointer-events-none" style={{
          background: `radial-gradient(ellipse 80% 60% at 50% 10%, rgba(0,230,180,0.12) 0%, transparent 70%),
                       radial-gradient(ellipse 60% 40% at 80% 80%, rgba(58,123,213,0.08) 0%, transparent 60%)`,
        }} />
        <div className="absolute inset-0 pointer-events-none opacity-5" style={{
          backgroundImage: `linear-gradient(rgba(255,255,255,0.3) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,0.3) 1px, transparent 1px)`,
          backgroundSize: '60px 60px',
        }} />
        <div className="relative z-10 max-w-4xl mx-auto">
          <div className="inline-flex items-center gap-2 bg-nova7-teal/10 border border-nova7-teal/30 text-nova7-teal text-xs font-semibold uppercase tracking-widest px-4 py-1.5 rounded-full mb-8">
            <Satellite className="w-3.5 h-3.5" /> Satellite Remote Sensing for Geology
          </div>
          <h1 className="font-heading text-4xl sm:text-5xl lg:text-6xl font-bold leading-tight mb-6">
            Satellite Mineral Mapping<br />
            <span className="text-nova7-gold">14 Spectral Indicators, Global Coverage</span>
          </h1>
          <p className="text-lg sm:text-xl text-nova7-offwhite/80 max-w-2xl mx-auto mb-10 leading-relaxed">
            NOVA7 combines seven satellite datasets and 14 spectral mineral indicators to produce
            prospectivity maps for any location on Earth. Sentinel-2 multispectral, SAR, ASTER thermal,
            and terrain analysis — computed automatically in under 60 seconds.
          </p>
          <div className="flex flex-col sm:flex-row gap-4 justify-center">
            <Link to="/register" className="inline-flex items-center justify-center gap-2 bg-nova7-gold text-nova7-navy font-bold text-base px-8 py-3.5 rounded-xl hover:brightness-110 transition-all shadow-lg shadow-nova7-gold/20">
              Map Your Prospect <ArrowRight className="w-4 h-4" />
            </Link>
            <Link to="/methodology" className="inline-flex items-center justify-center gap-2 border border-nova7-offwhite/30 text-nova7-offwhite font-semibold text-base px-8 py-3.5 rounded-xl hover:border-nova7-teal hover:text-nova7-teal transition-all">
              Full Methodology
            </Link>
          </div>
          <div className="mt-14 grid grid-cols-2 sm:grid-cols-4 gap-6 max-w-2xl mx-auto">
            {[
              { value: '7', label: 'Satellite datasets' },
              { value: '14', label: 'Spectral indicators' },
              { value: '<60s', label: 'Per scan' },
              { value: 'Global', label: 'Coverage' },
            ].map(({ value, label }) => (
              <div key={label} className="text-center">
                <div className="text-nova7-gold font-heading font-bold text-2xl">{value}</div>
                <div className="text-nova7-offwhite/60 text-xs mt-1">{label}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* What is satellite mapping */}
      <section className="border-y border-nova7-offwhite/8 bg-nova7-navy/60 py-20 px-4">
        <div className="max-w-4xl mx-auto">
          <span className="inline-block text-nova7-teal text-xs font-semibold uppercase tracking-widest mb-3">Science</span>
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-8">What is Satellite Mineral Mapping?</h2>
          <div className="text-nova7-offwhite/80 space-y-5 leading-relaxed text-lg">
            <p>
              <strong className="text-nova7-gold">Satellite mineral mapping</strong> (also called remote sensing geology or
              spectral geology) uses multispectral and hyperspectral satellite imagery to identify rock types, alteration
              zones, and structural features associated with mineral deposits — all from orbit, before a geologist
              sets foot in the field.
            </p>
            <p>
              Different minerals reflect and absorb solar radiation at different wavelengths. Iron oxide in gossans
              has a distinctive signature in visible-to-SWIR wavelengths. Clay minerals from hydrothermal alteration
              absorb strongly at 2200nm. SAR radar reveals structural complexity — faults and folds that control
              mineralising fluid pathways.
            </p>
            <p>
              NOVA7 automates this analysis using Google Earth Engine to query the full Sentinel-2, Sentinel-1 SAR,
              Landsat, ASTER, and terrain archives. The result is a <strong className="text-nova7-gold">prospectivity score</strong>{' '}
              combining 14 indicators via Multi-Criteria Decision Analysis (MCDA) — computed in under 60 seconds for
              any location on Earth.
            </p>
          </div>
        </div>
      </section>

      {/* Datasets table */}
      <section className="max-w-6xl mx-auto px-4 py-20">
        <div className="text-center mb-14">
          <span className="inline-block text-nova7-teal text-xs font-semibold uppercase tracking-widest mb-3">Data Sources</span>
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-3">Satellite Datasets</h2>
          <p className="text-nova7-offwhite/60">Seven archives queried via Google Earth Engine in every NOVA7 scan.</p>
        </div>
        <div className="overflow-x-auto rounded-2xl border border-nova7-offwhite/10">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-nova7-offwhite/10 bg-white/3">
                <th className="text-left py-4 px-5 text-nova7-offwhite/60 font-semibold">Dataset</th>
                <th className="text-left py-4 px-5 text-nova7-offwhite/60 font-semibold">Bands / Channels</th>
                <th className="text-left py-4 px-5 text-nova7-offwhite/60 font-semibold">Resolution</th>
                <th className="text-left py-4 px-5 text-nova7-offwhite/60 font-semibold">Source</th>
              </tr>
            </thead>
            <tbody>
              {DATASETS.map(({ name, bands, res, source }, i) => (
                <tr key={name} className={`border-b border-nova7-offwhite/5 hover:bg-white/3 transition-colors ${i === DATASETS.length - 1 ? 'border-b-0' : ''}`}>
                  <td className="py-4 px-5 font-semibold text-nova7-offwhite">{name}</td>
                  <td className="py-4 px-5 text-nova7-offwhite/70">{bands}</td>
                  <td className="py-4 px-5 text-nova7-offwhite/70">{res}</td>
                  <td className="py-4 px-5 text-nova7-offwhite/50">{source}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Indicators */}
      <section className="border-y border-nova7-offwhite/8 bg-nova7-navy/60 py-20 px-4">
        <div className="max-w-6xl mx-auto">
          <div className="text-center mb-14">
            <span className="inline-block text-nova7-teal text-xs font-semibold uppercase tracking-widest mb-3">Indicators</span>
            <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-3">Spectral Mineral Indicators</h2>
            <p className="text-nova7-offwhite/60">Six of the 14 key indicators computed by NOVA7.</p>
          </div>
          <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-5">
            {INDICATORS.map(({ code, name, desc, commodity }) => (
              <div key={code} className="bg-nova7-navy border border-nova7-offwhite/10 rounded-2xl p-5 hover:border-nova7-gold/30 transition-colors">
                <div className="flex items-center gap-2 mb-3">
                  <span className="bg-nova7-gold/10 text-nova7-gold text-xs font-heading font-black px-2 py-1 rounded-lg">{code}</span>
                  <h3 className="font-heading font-bold text-nova7-offwhite text-sm">{name}</h3>
                </div>
                <p className="text-nova7-offwhite/60 text-xs leading-relaxed mb-3">{desc}</p>
                <div className="text-xs text-nova7-offwhite/30 border-t border-nova7-offwhite/5 pt-2">Target: {commodity}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* MCDA */}
      <section className="max-w-4xl mx-auto px-4 py-20">
        <div className="flex items-center gap-3 mb-6">
          <BarChart2 className="text-nova7-gold" size={28} />
          <span className="inline-block text-nova7-teal text-xs font-semibold uppercase tracking-widest">Analysis</span>
        </div>
        <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-8">Multi-Criteria Decision Analysis (MCDA)</h2>
        <div className="text-nova7-offwhite/80 space-y-5 leading-relaxed text-lg">
          <p>
            Raw spectral indices tell part of the story. Iron oxide without structural control is less significant
            than iron oxide at a fault intersection. MCDA combines all 14 indicators with
            <strong className="text-nova7-gold"> commodity-specific weights</strong> to produce a single prospectivity score.
          </p>
          <p>
            Weights are calibrated against a training database of known mineral deposits and barren control locations
            across Africa and globally. The model is an ensemble of logistic regression, random forest, and gradient
            boosting classifiers.
          </p>
          <p>
            The final output is a <strong className="text-nova7-gold">confidence score (0–100%)</strong> plus a deposit type
            label (e.g., "Orogenic Gold", "Porphyry Cu-Au", "Greenstone Volcanogenic"). The confidence score represents
            the probability that the spectral signature is consistent with a known mineral deposit.
          </p>
        </div>
        <div className="mt-8 bg-nova7-gold/10 border border-nova7-gold/30 rounded-2xl p-6">
          <div className="flex items-start gap-3">
            <span className="bg-nova7-gold text-nova7-navy text-xs font-heading font-black px-2 py-1 rounded-lg shrink-0">E0</span>
            <p className="text-nova7-gold/90 text-sm leading-relaxed">
              All NOVA7 outputs are <strong>E0 — Satellite Screening Only</strong>. This is an independent, reproducible,
              low-cost first-pass. It is not a substitute for geophysics (E1), geochemistry (E2), field sampling (E3),
              or drilling (E4). It identifies which areas are worth investigating further.
            </p>
          </div>
        </div>
      </section>

      {/* Global coverage */}
      <section className="border-y border-nova7-offwhite/8 bg-nova7-navy/60 py-16 px-4">
        <div className="max-w-4xl mx-auto text-center">
          <Globe className="text-nova7-gold mx-auto mb-4" size={40} />
          <span className="inline-block text-nova7-teal text-xs font-semibold uppercase tracking-widest mb-3">Reach</span>
          <h2 className="font-heading text-3xl font-bold text-nova7-offwhite mb-4">Global Coverage</h2>
          <p className="text-nova7-offwhite/60 max-w-2xl mx-auto leading-relaxed mb-10">
            Sentinel-2 and Sentinel-1 SAR cover all land surfaces on Earth with 5–10 day revisit frequency.
            NOVA7 is optimised for Sub-Saharan Africa but works anywhere with satellite coverage.
          </p>
          <div className="flex flex-wrap gap-3 justify-center">
            {['DRC', 'Zambia', 'Zimbabwe', 'South Africa', 'Tanzania', 'Kenya', 'Ethiopia', 'Ghana', 'Guinea', 'Mozambique', 'Botswana', 'Global'].map(r => (
              <span key={r} className="bg-white/5 border border-nova7-offwhite/10 text-nova7-offwhite text-sm px-4 py-2 rounded-full hover:border-nova7-gold/40 transition-colors">
                {r}
              </span>
            ))}
          </div>
        </div>
      </section>

      {/* CTA */}
      <section className="bg-nova7-gold/10 border-y border-nova7-gold/20 py-16 px-4">
        <div className="max-w-2xl mx-auto text-center">
          <h2 className="font-heading text-3xl font-bold text-nova7-offwhite mb-4">Map Your First Mineral Prospect</h2>
          <p className="text-nova7-offwhite/60 mb-8">Free tier includes 10 satellite scans per month. Enter any coordinates and get spectral mineral indicators in 60 seconds.</p>
          <Link to="/register" className="inline-flex items-center gap-2 bg-nova7-gold text-nova7-navy font-bold px-8 py-3.5 rounded-xl hover:brightness-110 transition-all shadow-lg shadow-nova7-gold/20 text-base">
            Start Free <ArrowRight size={18} />
          </Link>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-nova7-offwhite/8 py-10 px-4 text-center text-nova7-offwhite/40 text-sm">
        <div className="mb-5">
          <img src="/xeltis-logo.png" alt="XELTIS NOVA7" className="h-7 mx-auto" style={{ filter: 'brightness(0) invert(1)', opacity: 0.5 }} />
        </div>
        <div className="flex flex-wrap gap-6 justify-center mb-6">
          <Link to="/methodology" className="hover:text-nova7-gold transition-colors">Methodology</Link>
          <Link to="/mineral-exploration" className="hover:text-nova7-gold transition-colors">Mineral Exploration</Link>
          <Link to="/jorc-reporting" className="hover:text-nova7-gold transition-colors">JORC Reporting</Link>
          <Link to="/pricing" className="hover:text-nova7-gold transition-colors">Pricing</Link>
          <Link to="/privacy-policy" className="hover:text-nova7-gold transition-colors">Privacy Policy</Link>
        </div>
        <p>© 2026 Xeltis International Ltd · NOVA7 Mineral Intelligence Platform</p>
      </footer>
    </div>
  );
}
