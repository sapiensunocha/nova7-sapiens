import React from 'react';
import { Link } from 'react-router-dom';
import SEO from '../components/SEO';
import { Satellite, Zap, BarChart2, Globe, ArrowRight, Database } from 'lucide-react';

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
  keywords: 'satellite mineral mapping, remote sensing geology, Sentinel-2 mineral exploration, SAR geology, spectral geology, prospectivity mapping, MCDA mineral exploration',
};

export default function SatelliteMapping() {
  return (
    <>
      <SEO
        title="Satellite Mineral Mapping — Remote Sensing for Mineral Prospectivity"
        description="NOVA7 uses Sentinel-2, SAR, ASTER, and MERIT Hydro satellite data to compute 14 spectral mineral indicators via MCDA. Iron oxide, silicification, structural complexity and more. Global coverage. Free trial."
        canonical="/satellite-mapping"
      />
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(SCHEMA) }} />

      <div className="min-h-screen bg-[#060D1A] text-white">

        {/* Nav */}
        <nav className="border-b border-white/10 px-6 py-4 flex items-center justify-between">
          <Link to="/" className="flex items-center gap-2">
            <img src="/xeltis-logo.png" alt="XELTIS NOVA7" className="h-8" style={{ filter: 'brightness(0) invert(1)' }} />
          </Link>
          <div className="flex items-center gap-4">
            <Link to="/methodology" className="text-sm text-gray-400 hover:text-white transition-colors">Methodology</Link>
            <Link to="/pricing" className="text-sm text-gray-400 hover:text-white transition-colors">Pricing</Link>
            <Link to="/register" className="bg-[#F5C842] text-black text-sm font-bold px-4 py-2 rounded-full hover:bg-yellow-300 transition-colors">Try Free</Link>
          </div>
        </nav>

        {/* Hero */}
        <section className="max-w-5xl mx-auto px-6 py-20 text-center">
          <div className="inline-flex items-center gap-2 bg-[#F5C842]/10 border border-[#F5C842]/30 text-[#F5C842] px-4 py-1.5 rounded-full text-sm font-semibold mb-6">
            <Satellite size={14} /> Satellite Remote Sensing for Geology
          </div>
          <h1 className="text-5xl font-black mb-6 leading-tight">
            Satellite Mineral Mapping<br />
            <span className="text-[#F5C842]">14 Spectral Indicators, Global Coverage</span>
          </h1>
          <p className="text-xl text-gray-300 max-w-3xl mx-auto mb-10 leading-relaxed">
            NOVA7 combines seven satellite datasets and 14 spectral mineral indicators to produce
            prospectivity maps for any location on Earth. Sentinel-2 multispectral, SAR, ASTER thermal,
            and terrain analysis — all computed automatically in under 60 seconds.
          </p>
          <div className="flex flex-col sm:flex-row gap-4 justify-center">
            <Link to="/register" className="bg-[#F5C842] text-black font-bold px-8 py-4 rounded-full text-lg hover:bg-yellow-300 transition-colors flex items-center justify-center gap-2">
              Map Your Prospect <ArrowRight size={18} />
            </Link>
            <Link to="/methodology" className="border border-white/20 text-white font-semibold px-8 py-4 rounded-full text-lg hover:border-white/40 transition-colors">
              Full Methodology
            </Link>
          </div>
          <p className="text-gray-500 text-sm mt-4">Google Earth Engine · 7 datasets · 14 indicators · E0 evidence class</p>
        </section>

        {/* What is satellite mineral mapping */}
        <section className="bg-white/3 border-y border-white/10 py-16">
          <div className="max-w-4xl mx-auto px-6">
            <h2 className="text-3xl font-bold mb-6 text-center">What is Satellite Mineral Mapping?</h2>
            <div className="text-gray-300 space-y-4 leading-relaxed text-lg">
              <p>
                <strong className="text-white">Satellite mineral mapping</strong> (also called remote sensing geology or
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
                Landsat, ASTER, and terrain archives. The result is a <strong className="text-white">prospectivity score</strong>
                combining 14 indicators via Multi-Criteria Decision Analysis (MCDA) — computed in under 60 seconds for
                any location on Earth.
              </p>
            </div>
          </div>
        </section>

        {/* Datasets */}
        <section className="max-w-5xl mx-auto px-6 py-20">
          <h2 className="text-3xl font-bold mb-4 text-center">Satellite Datasets</h2>
          <p className="text-gray-400 text-center mb-12">Seven archives queried via Google Earth Engine in every NOVA7 scan.</p>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-white/10 text-gray-400">
                  <th className="text-left py-3 pr-4">Dataset</th>
                  <th className="text-left py-3 pr-4">Bands / Channels</th>
                  <th className="text-left py-3 pr-4">Resolution</th>
                  <th className="text-left py-3">Source</th>
                </tr>
              </thead>
              <tbody>
                {DATASETS.map(({ name, bands, res, source }) => (
                  <tr key={name} className="border-b border-white/5 hover:bg-white/3 transition-colors">
                    <td className="py-3 pr-4 font-semibold text-white">{name}</td>
                    <td className="py-3 pr-4 text-gray-300">{bands}</td>
                    <td className="py-3 pr-4 text-gray-300">{res}</td>
                    <td className="py-3 text-gray-400">{source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Indicators */}
        <section className="bg-white/3 border-y border-white/10 py-16">
          <div className="max-w-5xl mx-auto px-6">
            <h2 className="text-3xl font-bold mb-4 text-center">Spectral Mineral Indicators</h2>
            <p className="text-gray-400 text-center mb-12">Six of the 14 key indicators computed by NOVA7.</p>
            <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-5">
              {INDICATORS.map(({ code, name, desc, commodity }) => (
                <div key={code} className="bg-[#060D1A] border border-white/10 rounded-2xl p-5 hover:border-[#F5C842]/30 transition-colors">
                  <div className="flex items-center gap-2 mb-3">
                    <span className="bg-[#F5C842]/10 text-[#F5C842] text-xs font-black px-2 py-1 rounded-lg">{code}</span>
                    <h3 className="font-bold text-white text-sm">{name}</h3>
                  </div>
                  <p className="text-gray-400 text-xs leading-relaxed mb-3">{desc}</p>
                  <div className="text-xs text-gray-600 border-t border-white/5 pt-2">Target: {commodity}</div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* MCDA explanation */}
        <section className="max-w-4xl mx-auto px-6 py-20">
          <div className="flex items-center gap-3 mb-6">
            <BarChart2 className="text-[#F5C842]" size={28} />
            <h2 className="text-3xl font-bold">Multi-Criteria Decision Analysis (MCDA)</h2>
          </div>
          <div className="text-gray-300 space-y-4 leading-relaxed text-lg">
            <p>
              Raw spectral indices tell part of the story. Iron oxide without structural control is less significant
              than iron oxide at a fault intersection. MCDA combines all 14 indicators with
              <strong className="text-white"> commodity-specific weights</strong> to produce a single prospectivity score.
            </p>
            <p>
              Weights are calibrated against a training database of known mineral deposits and barren control locations
              across Africa and globally. The model is an ensemble of logistic regression, random forest, and gradient
              boosting classifiers.
            </p>
            <p>
              The final output is a <strong className="text-white">confidence score (0–100%)</strong> plus a deposit type
              label (e.g., "Orogenic Gold", "Porphyry Cu-Au", "Greenstone Volcanogenic"). The confidence score represents
              the probability that the spectral signature is consistent with a known mineral deposit — not a guarantee
              of mineralisation.
            </p>
          </div>
          <div className="mt-8 bg-[#F5C842]/10 border border-[#F5C842]/30 rounded-2xl p-6">
            <div className="flex items-start gap-3">
              <span className="bg-[#F5C842] text-black text-xs font-black px-2 py-1 rounded-lg shrink-0">E0</span>
              <p className="text-yellow-200 text-sm leading-relaxed">
                All NOVA7 outputs are <strong>E0 — Satellite Screening Only</strong>. This is an independent, reproducible,
                low-cost first-pass. It is not a substitute for geophysics (E1), geochemistry (E2), field sampling (E3),
                or drilling (E4). It identifies which areas are worth investigating further.
              </p>
            </div>
          </div>
        </section>

        {/* Global coverage */}
        <section className="bg-white/3 border-y border-white/10 py-16">
          <div className="max-w-4xl mx-auto px-6 text-center">
            <Globe className="text-[#F5C842] mx-auto mb-4" size={40} />
            <h2 className="text-3xl font-bold mb-4">Global Coverage</h2>
            <p className="text-gray-400 max-w-2xl mx-auto leading-relaxed mb-8">
              Sentinel-2 and Sentinel-1 SAR cover all land surfaces on Earth with 5–10 day revisit frequency.
              NOVA7 is optimised for Sub-Saharan Africa but works anywhere with satellite coverage — South America,
              Central Asia, Southeast Asia, Australia, the Arctic.
            </p>
            <div className="flex flex-wrap gap-3 justify-center">
              {['DRC', 'Zambia', 'Zimbabwe', 'South Africa', 'Tanzania', 'Kenya', 'Ethiopia', 'Ghana', 'Guinea', 'Mozambique', 'Botswana', 'Global'].map(r => (
                <span key={r} className="bg-white/5 border border-white/10 text-white text-sm px-4 py-2 rounded-full">{r}</span>
              ))}
            </div>
          </div>
        </section>

        {/* CTA */}
        <section className="bg-[#F5C842]/10 border-y border-[#F5C842]/20 py-16">
          <div className="max-w-2xl mx-auto px-6 text-center">
            <h2 className="text-3xl font-bold mb-4">Map Your First Mineral Prospect</h2>
            <p className="text-gray-400 mb-8">
              Free tier includes 10 satellite scans per month. Enter any coordinates and get spectral mineral indicators in 60 seconds.
            </p>
            <Link to="/register" className="bg-[#F5C842] text-black font-bold px-8 py-4 rounded-full text-lg hover:bg-yellow-300 transition-colors inline-flex items-center gap-2">
              Start Free <ArrowRight size={18} />
            </Link>
          </div>
        </section>

        {/* Footer */}
        <footer className="border-t border-white/10 py-8 px-6 text-center text-gray-500 text-sm">
          <div className="flex flex-wrap gap-6 justify-center mb-4">
            <Link to="/methodology" className="hover:text-white transition-colors">Methodology</Link>
            <Link to="/mineral-exploration" className="hover:text-white transition-colors">Mineral Exploration Software</Link>
            <Link to="/jorc-reporting" className="hover:text-white transition-colors">JORC Reporting</Link>
            <Link to="/pricing" className="hover:text-white transition-colors">Pricing</Link>
            <Link to="/privacy-policy" className="hover:text-white transition-colors">Privacy Policy</Link>
          </div>
          <p>© 2026 Xeltis International Ltd · NOVA7 Mineral Intelligence Platform</p>
        </footer>
      </div>
    </>
  );
}
