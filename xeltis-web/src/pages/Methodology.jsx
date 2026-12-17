import React from 'react';
import SEO from '../components/SEO';

// Evidence class data
const EVIDENCE_CLASSES = [
  { code: 'E0', name: 'Satellite Only', description: 'Spectral indices, SAR, DEM, ML screening from orbit. All NOVA7 outputs are E0.' },
  { code: 'E1', name: 'Geophysics', description: 'Airborne magnetics, gravity, EM surveys. Ground-based geophysical campaigns.' },
  { code: 'E2', name: 'Geochemistry', description: 'Soil sampling, stream sediment, rock chip assays.' },
  { code: 'E3', name: 'Field Sampling', description: 'Trench sampling, channel samples, hand specimens with laboratory analysis.' },
  { code: 'E4', name: 'Drilling', description: 'RC and diamond drill core with certified laboratory assays.' },
  { code: 'E5', name: 'Resource Estimate', description: 'QP/CP-verified Mineral Resource Estimate compliant with JORC/NI43-101/PERC.' },
];

// Spectral indicators table data
const INDICATORS = [
  { name: 'Iron Oxide Index', source: 'Sentinel-2', description: 'Band ratio detecting Fe³⁺ absorption — proxy for hydrothermal alteration halos.' },
  { name: 'Hydroxyl Index', source: 'Sentinel-2', description: 'SWIR absorption for clay/hydroxyl minerals (kaolinite, alunite, sericite).' },
  { name: 'Silica Index', source: 'Sentinel-2 / ASTER', description: 'Silicification and quartz vein proxies from SWIR reflectance.' },
  { name: 'SAR Structure Index', source: 'Sentinel-1', description: 'C-band radar backscatter structural complexity — lineament and fault proxy.' },
  { name: 'Thermal Anomaly', source: 'ASTER TIR', description: 'Surface kinetic temperature anomaly relative to local background.' },
  { name: 'NDVI Anomaly', source: 'Sentinel-2', description: 'Vegetation stress relative to regional baseline — potential geobotanical indicator.' },
  { name: 'Lineament Density', source: 'SRTM DEM', description: 'Structural lineament density from DEM hillshade — fault/shear zone proxy.' },
  { name: 'TWI', source: 'MERIT Hydro / SRTM', description: 'Topographic Wetness Index — soil moisture and groundwater accumulation proxy.' },
  { name: 'Curvature', source: 'SRTM DEM', description: 'Surface curvature (plan + profile) for erosional and depositional landform classification.' },
  { name: 'Slope', source: 'SRTM DEM', description: 'Terrain slope in degrees — controls erosion, soil depth, accessibility.' },
  { name: 'Elevation', source: 'SRTM DEM', description: 'Absolute elevation above sea level (metres).' },
  { name: 'WorldCover Class', source: 'ESA WorldCover v200', description: 'Land cover class (forest, grassland, bare ground, etc.) — context for spectral correction.' },
  { name: 'Aspect (N–S component)', source: 'SRTM DEM', description: 'Solar aspect northness — corrects for illumination bias in spectral indices.' },
  { name: 'WorldCover Confidence', source: 'ESA WorldCover v200', description: 'Per-pixel land cover classification confidence — used as spectral reliability weight.' },
];

// Reporting frameworks
const FRAMEWORKS = [
  {
    name: 'JORC 2012',
    jurisdiction: 'Australia / International',
    description: 'Joint Ore Reserves Committee code. The standard for Australian Securities Exchange (ASX) listed companies and widely accepted internationally. Requires a Competent Person for all public reporting.',
  },
  {
    name: 'NI 43-101',
    jurisdiction: 'Canada (TSX / TSXV)',
    description: 'National Instrument 43-101 — Standards of Disclosure for Mineral Projects. Mandatory for Canadian exchange listings. Requires a Qualified Person (QP) signature on all technical reports.',
  },
  {
    name: 'XELTIS STANDARD',
    jurisdiction: 'Proprietary — 90 chapters',
    description: 'NOVA7\'s own 90-chapter reporting framework combining E0–E5 evidence classes, AM0–AM5 asset maturity classification, SHA-256 evidence chain and responsible-mining indicators. Not a substitute for JORC or NI43-101 for capital markets.',
  },
];

export default function Methodology() {
  return (
    <>
      <SEO
        title="Scientific Methodology — Satellite Mineral Intelligence | NOVA7 by XELTIS"
        description="NOVA7 scientific methodology: 14 spectral indicators from Google Earth Engine (Sentinel-2, Sentinel-1, Landsat, SRTM), MCDA multi-criteria scoring, ML models and E0–E5 evidence classification. Open, transparent, and peer-reviewable."
        canonical="/methodology"
        keywords="NOVA7 methodology, mineral intelligence methodology, satellite spectral analysis, Sentinel-2 mineral indices, Fe-oxide spectral index, hydroxyl clay mineral index, silicification index geology, SAR structural analysis, MCDA multi-criteria decision analysis mining, machine learning mineral prospectivity, E0 evidence class, E1 geophysics, E2 geochemistry, mineral resource evidence classification, Google Earth Engine methodology, earth observation mineral science, remote sensing geology methodology, mineral prospectivity science, spectral geology bands, SRTM terrain analysis mining, WorldCover land classification, Terrain Wetness Index geology, XELTIS scientific method, mineral exploration transparency, responsible mineral intelligence"
      />

      <div className="min-h-screen bg-[#060D1A] text-white font-sans">

        {/* Hero */}
        <div className="max-w-4xl mx-auto px-6 pt-20 pb-12">
          <p className="text-amber-400 text-xs font-black uppercase tracking-[0.3em] mb-3">Scientific Transparency</p>
          <h1 className="text-4xl md:text-5xl font-black text-white mb-4">NOVA7 Methodology</h1>
          <p className="text-gray-400 text-lg max-w-2xl">
            How satellite data, spectral analysis and machine learning combine to screen mineral prospectivity at Evidence Class E0.
          </p>
          <div className="mt-6 inline-flex items-center gap-2 bg-amber-400/10 border border-amber-400/30 rounded-full px-4 py-2 text-amber-400 text-sm font-bold">
            E0 — Satellite Screening Only
          </div>
        </div>

        <div className="max-w-4xl mx-auto px-6 pb-24 space-y-20">

          {/* 1. Overview */}
          <section id="overview">
            <h2 className="text-2xl font-black text-white mb-4 border-b border-white/10 pb-3">1. Overview</h2>
            <p className="text-gray-300 leading-relaxed mb-4">
              NOVA7 is a satellite-based mineral prospectivity screening platform. It analyses publicly available
              Earth observation datasets via Google Earth Engine (GEE) to compute spectral, structural and
              topographic indicators associated with geological mineralisation potential.
            </p>
            <p className="text-gray-300 leading-relaxed mb-4">
              All NOVA7 outputs are classified as <strong className="text-white">Evidence Class E0</strong> — satellite remote sensing only.
              E0 is a first-pass screening layer. It identifies areas warranting further investigation.
              It is <strong className="text-amber-400">not a substitute</strong> for Qualified Person (QP) or Competent Person (CP)
              verified technical reports, ground truthing, geochemistry, or drilling.
            </p>
            <p className="text-gray-300 leading-relaxed">
              Every NOVA7 report output is clearly labelled with its evidence class, timestamp, coordinate
              provenance and a SHA-256 hash of the input parameters. This creates an auditable evidence chain
              — it is <em>not</em> a distributed blockchain.
            </p>
          </section>

          {/* 2. Data Sources */}
          <section id="data-sources">
            <h2 className="text-2xl font-black text-white mb-4 border-b border-white/10 pb-3">2. Data Sources</h2>
            <p className="text-gray-400 mb-6 text-sm">All datasets accessed via Google Earth Engine. All are publicly available unless noted.</p>
            <div className="grid gap-4">
              {[
                { name: 'Sentinel-2 SR', spec: '10–60 m, MSI multispectral', note: 'Surface Reflectance, 2-year composite window, cloud-masked' },
                { name: 'Sentinel-1 SAR', spec: 'C-band, 10 m GRD', note: 'VV/VH backscatter, ascending + descending orbits averaged' },
                { name: 'SRTM DEM', spec: '30 m resolution', note: 'NASA Shuttle Radar Topography Mission v3 — slope, aspect, curvature, lineaments' },
                { name: 'ASTER TIR', spec: '90 m, thermal infrared', note: 'Surface temperature and emissivity — thermal anomaly detection' },
                { name: 'MERIT Hydro v1.0', spec: '90 m', note: 'Multi-Error-Removed Improved-Terrain DEM for TWI calculation' },
                { name: 'ESA WorldCover v200', spec: '10 m land cover', note: 'ESA Copernicus 2020 global land cover — 11 classes, used for spectral context and confidence weighting' },
              ].map(d => (
                <div key={d.name} className="bg-white/4 border border-white/8 rounded-xl p-4">
                  <div className="flex items-start justify-between gap-4">
                    <div>
                      <p className="text-white font-bold">{d.name}</p>
                      <p className="text-gray-400 text-sm">{d.note}</p>
                    </div>
                    <span className="text-xs text-amber-400 font-mono bg-amber-400/10 px-2 py-1 rounded whitespace-nowrap shrink-0">{d.spec}</span>
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* 3. Spectral Indicators */}
          <section id="spectral-indicators">
            <h2 className="text-2xl font-black text-white mb-4 border-b border-white/10 pb-3">3. Spectral Indicators</h2>
            <p className="text-gray-400 mb-6 text-sm">
              Feature schema v2.1 — 24 features used in the ML model. The table below shows the 14 primary indicators
              reported to end users.
            </p>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-white/10 text-left">
                    <th className="text-gray-400 font-semibold pb-3 pr-6">Indicator</th>
                    <th className="text-gray-400 font-semibold pb-3 pr-6">Source</th>
                    <th className="text-gray-400 font-semibold pb-3">Description</th>
                  </tr>
                </thead>
                <tbody>
                  {INDICATORS.map((ind, i) => (
                    <tr key={ind.name} className={`border-b border-white/5 ${i % 2 === 0 ? '' : 'bg-white/[0.02]'}`}>
                      <td className="text-white font-medium py-3 pr-6 whitespace-nowrap">{ind.name}</td>
                      <td className="text-amber-400 py-3 pr-6 whitespace-nowrap text-xs font-mono">{ind.source}</td>
                      <td className="text-gray-400 py-3">{ind.description}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* 4. ML Model */}
          <section id="ml-model">
            <h2 className="text-2xl font-black text-white mb-4 border-b border-white/10 pb-3">4. Machine Learning Model</h2>
            <div className="grid md:grid-cols-2 gap-6 mb-6">
              {[
                { label: 'Model name', value: 'PILOT_E0' },
                { label: 'Algorithm', value: 'Logistic Regression (L2 regularised)' },
                { label: 'Feature schema', value: 'v2.1 — 24 features' },
                { label: 'Validation method', value: 'LOCO-CV (Leave-One-Cluster-Out geographic holdout)' },
                { label: 'Training locations', value: '758 labelled locations (extraction in progress)' },
                { label: 'Current calibration ROC-AUC', value: '~0.63 (LR, PILOT_E0 — pending full calibration)' },
              ].map(item => (
                <div key={item.label} className="bg-white/4 border border-white/8 rounded-xl p-4">
                  <p className="text-gray-400 text-xs uppercase tracking-wider mb-1">{item.label}</p>
                  <p className="text-white font-semibold">{item.value}</p>
                </div>
              ))}
            </div>
            <div className="bg-amber-400/8 border border-amber-400/20 rounded-xl p-5">
              <p className="text-amber-300 font-bold mb-2">Honest calibration status</p>
              <p className="text-gray-300 text-sm leading-relaxed">
                PILOT_E0 is a logistic regression model trained on a growing labelled dataset using geographic holdout
                cross-validation (LOCO-CV) to prevent spatial leakage. The current ROC-AUC of ~0.63 reflects real
                out-of-region performance on a heterogeneous global training set. An earlier internal estimate of 0.91
                was invalidated — it was affected by spatial autocorrelation bias. The 0.63 figure is the honest baseline.
                Calibration is ongoing; commodity-specific models (Priority 5) are blocked pending completion of the
                758-location extraction.
              </p>
            </div>
          </section>

          {/* 5. Evidence Classes */}
          <section id="evidence-classes">
            <h2 className="text-2xl font-black text-white mb-4 border-b border-white/10 pb-3">5. Evidence Classes</h2>
            <p className="text-gray-400 mb-6 text-sm">
              The XELTIS evidence classification system maps to the exploration maturity continuum from first-pass
              satellite screening through to certified resource estimation.
            </p>
            <div className="grid gap-3">
              {EVIDENCE_CLASSES.map(ec => (
                <div key={ec.code} className={`flex gap-4 items-start p-4 rounded-xl border ${
                  ec.code === 'E0'
                    ? 'bg-amber-400/8 border-amber-400/30'
                    : 'bg-white/[0.02] border-white/8'
                }`}>
                  <span className={`text-sm font-black font-mono px-3 py-1 rounded-lg shrink-0 ${
                    ec.code === 'E0'
                      ? 'bg-amber-400/20 text-amber-400'
                      : 'bg-white/8 text-gray-400'
                  }`}>{ec.code}</span>
                  <div>
                    <p className="text-white font-bold">{ec.name}</p>
                    <p className="text-gray-400 text-sm">{ec.description}</p>
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* 6. Reporting Frameworks */}
          <section id="reporting-frameworks">
            <h2 className="text-2xl font-black text-white mb-4 border-b border-white/10 pb-3">6. Reporting Frameworks</h2>
            <div className="grid gap-4">
              {FRAMEWORKS.map(fw => (
                <div key={fw.name} className="bg-white/4 border border-white/8 rounded-xl p-5">
                  <div className="flex items-start justify-between gap-4 mb-2">
                    <h3 className="text-white font-black text-lg">{fw.name}</h3>
                    <span className="text-xs text-gray-400 bg-white/8 px-3 py-1 rounded-full shrink-0">{fw.jurisdiction}</span>
                  </div>
                  <p className="text-gray-400 text-sm leading-relaxed">{fw.description}</p>
                </div>
              ))}
            </div>
          </section>

          {/* 7. Limitations */}
          <section id="limitations">
            <h2 className="text-2xl font-black text-white mb-4 border-b border-white/10 pb-3">7. Known Limitations</h2>
            <ul className="space-y-3">
              {[
                'Satellite data captures only the surface and near-surface. NOVA7 cannot detect buried mineralisation below significant overburden.',
                'Dense tropical forest canopy attenuates surface spectral signals. False positive rates are higher in closed-canopy forest environments. Confidence penalties are applied but results in these areas should be treated with extra caution.',
                'Agricultural and urban land cover introduces spectral noise. Results in heavily cultivated or urbanised areas are less reliable.',
                'PILOT_E0 is a screening model, not a resource estimation tool. ROC-AUC ~0.63 means the model is moderately better than random at predicting known deposit locations — it is a triage tool.',
                'No drill data, geochemical data or ground-truth field observations are incorporated into any E0 output.',
                'All confidence scores are probabilistic indicators, not certainty values. A 90% confidence score does not mean a 90% probability of finding a minable deposit.',
                'NOVA7 outputs do not constitute a Mineral Resource or Ore Reserve under any recognised reporting code.',
              ].map((lim, i) => (
                <li key={i} className="flex gap-3 text-sm text-gray-300 bg-white/[0.02] border border-white/5 rounded-lg p-4">
                  <span className="text-red-400 font-black shrink-0 mt-0.5">!</span>
                  {lim}
                </li>
              ))}
            </ul>
          </section>

          {/* 8. Scientific Integrity */}
          <section id="scientific-integrity">
            <h2 className="text-2xl font-black text-white mb-4 border-b border-white/10 pb-3">8. Scientific Integrity</h2>
            <div className="space-y-4">
              <div className="bg-white/4 border border-white/8 rounded-xl p-5">
                <h3 className="text-white font-bold mb-2">SHA-256 Evidence Chain</h3>
                <p className="text-gray-400 text-sm leading-relaxed">
                  Every NOVA7 report embeds a SHA-256 hash of the scan parameters (coordinates, date, GEE collection
                  version, feature values). This creates a tamper-evident record linking a specific output to its exact
                  inputs. It is an evidence chain — it is <strong className="text-white">not a distributed blockchain</strong> and
                  does not involve cryptocurrency or distributed ledger technology.
                </p>
              </div>
              <div className="bg-white/4 border border-white/8 rounded-xl p-5">
                <h3 className="text-white font-bold mb-2">Evidence Class Labelling</h3>
                <p className="text-gray-400 text-sm leading-relaxed">
                  All outputs are clearly labelled with their evidence class (E0 for all current NOVA7 reports).
                  Users are required to acknowledge the preliminary nature of E0 screening before accessing reports.
                  NOVA7 does not use language implying resource confirmation, economic viability, or regulatory compliance.
                </p>
              </div>
              <div className="bg-white/4 border border-white/8 rounded-xl p-5">
                <h3 className="text-white font-bold mb-2">Open Calibration</h3>
                <p className="text-gray-400 text-sm leading-relaxed">
                  NOVA7 publishes its current model ROC-AUC and calibration status publicly on this page and in its
                  scientific progress reports. When the model performs poorly, we say so. Scientific credibility
                  requires honest uncertainty quantification, not marketing precision.
                </p>
              </div>
            </div>
          </section>

        </div>
      </div>
    </>
  );
}
