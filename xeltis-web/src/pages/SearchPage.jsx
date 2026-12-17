import React, { useState, useMemo, useEffect, useRef } from 'react';
import { Link, useSearchParams, useNavigate } from 'react-router-dom';
import { Search, ArrowRight, Tag } from 'lucide-react';
import EnterpriseNav from '../components/enterprise/EnterpriseNav';

// ─── Content Index ────────────────────────────────────────────────────────────
// ~40 entries covering all major pages. Each entry has a type used for grouping.
// Types: Product | Industry | Capability | Company | Resources

const CONTENT_INDEX = [
  // ── Company ────────────────────────────────────────────────────────────────
  {
    title: 'Home — XELTIS Mineral Intelligence',
    url: '/',
    type: 'Company',
    body: 'XELTIS delivers satellite-powered mineral intelligence for exploration professionals, investors and governments. NOVA7 platform, JORC/NI 43-101 reporting, geospatial AI.',
    tags: ['xeltis', 'home', 'mineral intelligence', 'nova7', 'exploration'],
  },
  {
    title: 'About XELTIS',
    url: '/about',
    type: 'Company',
    body: 'Our mission, team and values. XELTIS is built on scientific rigour and open-evidence principles. We support responsible mineral development and transparent reporting worldwide.',
    tags: ['about', 'team', 'mission', 'values', 'company'],
  },
  {
    title: 'Request a Demo',
    url: '/demo',
    type: 'Company',
    body: 'Book a live demonstration of the NOVA7 platform. See satellite scanning, JORC reporting and digital twins in action with your own area of interest.',
    tags: ['demo', 'book', 'contact', 'sales', 'trial'],
  },
  {
    title: 'Events & Conferences',
    url: '/events',
    type: 'Company',
    body: 'XELTIS presence at mining, geoscience and investment conferences. Find us at PDAC, AME Roundup, Mining Indaba and regional exhibitions.',
    tags: ['events', 'conferences', 'pdac', 'mining indaba', 'ame'],
  },
  {
    title: 'News & Updates',
    url: '/news',
    type: 'Company',
    body: 'Latest XELTIS platform releases, scientific updates, partnership announcements and industry commentary.',
    tags: ['news', 'press', 'releases', 'updates', 'announcements'],
  },
  {
    title: 'Scientific Methodology',
    url: '/methodology',
    type: 'Company',
    body: 'How NOVA7 works: spectral indices (iron oxide, hydroxyl, silica), SAR structure, TWI, WorldCover, evidence classification E0–E5, MCDA fusion and ML validation.',
    tags: ['methodology', 'science', 'spectral', 'mcda', 'machine learning', 'evidence', 'e0', 'e5'],
  },
  {
    title: 'Pricing',
    url: '/pricing',
    type: 'Company',
    body: 'XELTIS subscription plans for individual explorers, professional teams and enterprise institutions. Flexible tiers with JORC/NI 43-101 reporting included.',
    tags: ['pricing', 'plans', 'subscription', 'cost', 'enterprise'],
  },
  {
    title: 'Customer Stories & Impact',
    url: '/stories',
    type: 'Company',
    body: 'Real outcomes from XELTIS deployments. Case studies covering exploration efficiency, investment due diligence, governance transparency and responsible minerals programmes.',
    tags: ['stories', 'case studies', 'impact', 'customers', 'madini', 'international alert'],
  },
  {
    title: 'NOVA7 Platform Overview',
    url: '/nova7',
    type: 'Product',
    body: 'The integrated mineral intelligence platform. Connects satellite data, AI analysis, field observations and professional reporting in a single workflow.',
    tags: ['nova7', 'platform', 'overview', 'satellite', 'ai', 'integrated'],
  },

  // ── Capabilities ───────────────────────────────────────────────────────────
  {
    title: 'Mineral Exploration',
    url: '/mineral-exploration',
    type: 'Capability',
    body: 'AI-powered mineral prospectivity screening. Satellite-derived spectral indices, structural analysis, ML models and MCDA scoring for any location globally.',
    tags: ['mineral exploration', 'prospectivity', 'spectral', 'satellite scan', 'gold', 'copper'],
  },
  {
    title: 'JORC Reporting',
    url: '/jorc-reporting',
    type: 'Capability',
    body: 'Generate JORC 2012-structured reports from satellite scan data. Iron, silica, hydroxyl indices feeding compliant documentation with evidence classification.',
    tags: ['jorc', 'reporting', 'jorc 2012', 'asx', 'australia', 'competent person'],
  },
  {
    title: 'Satellite Mapping',
    url: '/satellite-mapping',
    type: 'Capability',
    body: 'Earth observation mapping with Sentinel-2, Sentinel-1 SAR, ASTER TIR and SRTM DEM data. Near real-time analysis of any terrain globally.',
    tags: ['satellite', 'mapping', 'sentinel', 'sar', 'aster', 'earth observation', 'remote sensing'],
  },
  {
    title: 'XELTIS STANDARD',
    url: '/xeltis-standard',
    type: 'Capability',
    body: '90-chapter flagship assessment report. Evidence classes E0–E5, asset maturity AM0–AM5. PDF and DOCX export. The most comprehensive mineral intelligence report available.',
    tags: ['xeltis standard', '90-chapter', 'evidence', 'e0', 'e5', 'asset maturity', 'pdf', 'docx'],
  },
  {
    title: 'XELTIS GeoAI',
    url: '/geo-ai',
    type: 'Capability',
    body: 'Geospatial intelligence and analytics engine. Spatial data fusion, pattern recognition, terrain analysis and anomaly detection across multi-source Earth observation.',
    tags: ['geoai', 'geospatial', 'ai', 'spatial analysis', 'anomaly detection', 'pattern recognition'],
  },
  {
    title: 'XELTIS AI',
    url: '/xeltis-ai',
    type: 'Capability',
    body: 'AI-powered mineral resources analysis. Machine learning models trained on geological deposits for commodity-specific prospectivity assessment.',
    tags: ['xeltis ai', 'ai', 'machine learning', 'ml', 'deposit', 'commodity'],
  },
  {
    title: 'NI 43-101 Reporting',
    url: '/ni43101',
    type: 'Capability',
    body: 'Generate NI 43-101 compliant technical reports for Canadian securities regulators. Qualified Person requirements, ECI confidence documentation, spectral evidence.',
    tags: ['ni 43-101', 'ni43101', 'canada', 'tsx', 'qualified person', 'sedar', 'reporting'],
  },
  {
    title: 'Field Intelligence',
    url: '/field',
    type: 'Capability',
    body: 'Field data collection, observation logging and integration with satellite baseline data. Connect ground-truth observations to E1–E3 evidence records.',
    tags: ['field', 'field intelligence', 'ground truth', 'observation', 'logging', 'e1', 'e2', 'e3'],
  },
  {
    title: 'Digital Twin Visualisation',
    url: '/twin',
    type: 'Capability',
    body: '3D spatial data integration connecting geological, geophysical and operational information. Visualise subsurface models alongside surface satellite data.',
    tags: ['digital twin', '3d', 'visualisation', 'subsurface', 'spatial', 'geological model'],
  },
  {
    title: 'Evidence Chain',
    url: '/chain',
    type: 'Capability',
    body: 'Traceable evidence management linking satellite analysis, field observations, lab data and reporting milestones. Audit-ready evidence chain for professional review.',
    tags: ['evidence chain', 'traceability', 'audit', 'chain of custody', 'documentation'],
  },
  {
    title: 'Devices & Instruments',
    url: '/devices',
    type: 'Capability',
    body: 'Integration with field instruments and IoT sensors. Connect spectral analysers, XRF guns, geophysical instruments and environmental sensors to the NOVA7 platform.',
    tags: ['devices', 'instruments', 'iot', 'xrf', 'sensors', 'integration', 'field'],
  },
  {
    title: 'Stockpile Monitoring',
    url: '/stockpile',
    type: 'Capability',
    body: 'Satellite-based stockpile volume estimation and grade monitoring. Track commodity stockpiles at mine sites using repeat-pass radar and optical imagery.',
    tags: ['stockpile', 'volume', 'monitoring', 'grade', 'mine site', 'inventory'],
  },
  {
    title: 'Land Intelligence',
    url: '/land-intel',
    type: 'Capability',
    body: 'Land status analysis combining tenure records, environmental constraints, community land use and satellite change detection for exploration target prioritisation.',
    tags: ['land intelligence', 'tenure', 'land use', 'environmental', 'community', 'land status'],
  },

  // ── Industries ─────────────────────────────────────────────────────────────
  {
    title: 'Mining Industry Intelligence',
    url: '/industries/mining',
    type: 'Industry',
    body: 'XELTIS for mining companies. Early-stage prospectivity screening, operational monitoring, stockpile management and compliant reporting for ASX, TSX and international listings.',
    tags: ['mining', 'mine', 'operator', 'asx', 'tsx', 'operation', 'screening'],
  },
  {
    title: 'Investment & Due Diligence',
    url: '/industries/investment',
    type: 'Industry',
    body: 'Independent mineral asset intelligence for fund managers, private equity and royalty streamers. XELTIS STANDARD due diligence reports with evidence-class documentation.',
    tags: ['investment', 'due diligence', 'fund', 'private equity', 'royalty', 'asset assessment'],
  },
  {
    title: 'Government & Regulatory',
    url: '/industries/government',
    type: 'Industry',
    body: 'National geological surveys, mining ministries and regulators. Country-scale prospectivity mapping, licence oversight and transparent mineral cadastre intelligence.',
    tags: ['government', 'regulatory', 'ministry', 'geological survey', 'cadastre', 'licence'],
  },
  {
    title: 'Environmental Assessment',
    url: '/industries/environment',
    type: 'Industry',
    body: 'Environmental baseline mapping, vegetation stress monitoring, land cover change detection and mine closure assessment using satellite time-series analysis.',
    tags: ['environment', 'environmental', 'baseline', 'vegetation', 'land cover', 'closure', 'esg'],
  },
  {
    title: 'Academic Research',
    url: '/industries/research',
    type: 'Industry',
    body: 'University and research institute access to NOVA7 platform data. Mineral deposit studies, spectral geology research, ML benchmarking and geoscience education.',
    tags: ['research', 'academic', 'university', 'geology', 'geoscience', 'education', 'benchmark'],
  },
  {
    title: 'Critical Minerals',
    url: '/industries/critical-minerals',
    type: 'Industry',
    body: 'Accelerate discovery of battery metals, rare earths and technology minerals. XELTIS supports lithium, cobalt, nickel, REE and graphite prospectivity workflows.',
    tags: ['critical minerals', 'battery metals', 'lithium', 'cobalt', 'nickel', 'rare earths', 'ree', 'graphite'],
  },
  {
    title: 'Artisanal & Small-Scale Mining (ASM)',
    url: '/industries/asm',
    type: 'Industry',
    body: 'Supporting ASM formalisation, traceability and responsible sourcing programmes. MADINI partnership, community reporting tools and conflict-sensitive design.',
    tags: ['asm', 'artisanal', 'small-scale', 'formalisation', 'traceability', 'madini', 'community'],
  },
  {
    title: 'Mineral Processing',
    url: '/industries/processing',
    type: 'Industry',
    body: 'Feed grade intelligence, ore characterisation and stockpile monitoring for processing plants. Integrate satellite and field data into operational workflows.',
    tags: ['processing', 'plant', 'feed grade', 'ore', 'processing intelligence'],
  },
  {
    title: 'Development Finance',
    url: '/industries/development',
    type: 'Industry',
    body: 'Development banks, IFC, donor agencies and multilateral lenders. Transparent mineral asset intelligence for project finance, E&S standards and country-level reporting.',
    tags: ['development finance', 'ifc', 'world bank', 'donor', 'project finance', 'e&s'],
  },
  {
    title: 'Responsible Sourcing',
    url: '/industries/responsible-sourcing',
    type: 'Industry',
    body: 'Supply chain due diligence for downstream manufacturers and retailers. EITI-aligned mineral sourcing intelligence, conflict mineral screening and ESG documentation.',
    tags: ['responsible sourcing', 'supply chain', 'eiti', 'conflict minerals', 'esg', 'downstream'],
  },
  {
    title: 'Energy & Green Transition',
    url: '/industries/energy',
    type: 'Industry',
    body: 'Mineral intelligence supporting the energy transition. Identify and assess deposits critical for solar, wind, EVs and grid storage in a rapidly evolving commodity landscape.',
    tags: ['energy', 'green transition', 'ev', 'solar', 'wind', 'grid', 'battery'],
  },
  {
    title: 'Investment Due Diligence Services',
    url: '/industries/due-diligence',
    type: 'Industry',
    body: 'Full-stack investment due diligence workflow. XELTIS STANDARD evidence documentation, independent technical review and satellite verification for asset transactions.',
    tags: ['due diligence', 'investment', 'transaction', 'independent review', 'technical'],
  },
  {
    title: 'Commodities Intelligence',
    url: '/industries/commodities',
    type: 'Industry',
    body: 'Commodity-specific assessment workflows covering gold, copper, iron ore, bauxite, manganese, chromite and industrial minerals with tailored spectral and geological proxies.',
    tags: ['commodities', 'gold', 'copper', 'iron ore', 'bauxite', 'manganese', 'chromite', 'minerals'],
  },

  // ── Resources / Product pages ──────────────────────────────────────────────
  {
    title: 'XELTIS Marketplace',
    url: '/marketplace',
    type: 'Resources',
    body: 'Browse and trade mineral intelligence products, scan packages, report templates and third-party geoscience services on the XELTIS Marketplace.',
    tags: ['marketplace', 'trade', 'products', 'scan packages', 'templates', 'services'],
  },
  {
    title: 'Training & Learning',
    url: '/training',
    type: 'Resources',
    body: 'Professional development courses covering JORC reporting, satellite geology, ML in exploration and responsible minerals. Video, assessments and certification.',
    tags: ['training', 'learning', 'courses', 'jorc', 'certification', 'video', 'professional development'],
  },
  {
    title: 'Community',
    url: '/community',
    type: 'Resources',
    body: 'The XELTIS professional community. Connect with exploration geologists, analysts, investors and responsible mining practitioners. Forums, groups and project sharing.',
    tags: ['community', 'forum', 'network', 'connect', 'groups', 'practitioners'],
  },
  {
    title: 'Investment Intelligence Portal',
    url: '/investment',
    type: 'Resources',
    body: 'Dedicated portal for mineral investment screening. Pipeline analytics, market intelligence and XELTIS STANDARD reports aligned to investor due diligence workflows.',
    tags: ['investment portal', 'screening', 'pipeline', 'market intelligence', 'analytics'],
  },
];

// ─── Helpers ──────────────────────────────────────────────────────────────────

const TYPE_ORDER = ['Product', 'Capability', 'Industry', 'Company', 'Resources'];

const TYPE_COLORS = {
  Product:    'bg-nova7-gold/15 text-yellow-700',
  Capability: 'bg-corp-blue/10 text-corp-blue-700',
  Industry:   'bg-emerald-50 text-emerald-700',
  Company:    'bg-purple-50 text-purple-700',
  Resources:  'bg-gray-100 text-corp-muted',
};

function runSearch(query) {
  if (!query || !query.trim()) return [];
  const words = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
  return CONTENT_INDEX.filter(({ title, body, tags }) => {
    const haystack = `${title} ${body} ${tags.join(' ')}`.toLowerCase();
    return words.every(w => haystack.includes(w));
  });
}

function groupResults(results) {
  const groups = {};
  TYPE_ORDER.forEach(t => { groups[t] = []; });
  results.forEach(r => {
    if (groups[r.type]) groups[r.type].push(r);
    else groups['Resources'].push(r);
  });
  return groups;
}

const POPULAR = [
  'Mining Intelligence',
  'JORC Report',
  'Satellite Mapping',
  'Critical Minerals',
  'Investment Due Diligence',
  'Field Intelligence',
  'Digital Twins',
  'XELTIS STANDARD',
];

// ─── Components ───────────────────────────────────────────────────────────────

function ResultCard({ item }) {
  const badgeClass = TYPE_COLORS[item.type] || 'bg-gray-100 text-corp-muted';
  const excerpt = item.body.length > 140 ? item.body.slice(0, 140).trimEnd() + '…' : item.body;
  return (
    <div className="bg-white border border-corp-border rounded-xl p-5 hover:shadow-md transition-shadow group">
      <div className="flex items-start gap-3">
        <div className="flex-1 min-w-0">
          <span className={`inline-block text-[10px] font-bold uppercase tracking-widest px-2 py-0.5 rounded-full mb-2 ${badgeClass}`}>
            {item.type}
          </span>
          <Link
            to={item.url}
            className="block font-heading font-black text-lg text-corp-text hover:text-corp-blue-700 transition-colors leading-snug mb-1 group-hover:underline underline-offset-2"
          >
            {item.title}
          </Link>
          <p className="text-sm text-corp-sub leading-relaxed mb-2">{excerpt}</p>
          <span className="text-xs text-corp-muted font-mono">{item.url}</span>
        </div>
        <ArrowRight className="w-4 h-4 text-corp-muted mt-1 flex-shrink-0 group-hover:text-corp-blue-700 transition-colors" />
      </div>
    </div>
  );
}

// ─── Page ─────────────────────────────────────────────────────────────────────

export default function SearchPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const initialQ = searchParams.get('q') || '';
  const [inputValue, setInputValue] = useState(initialQ);
  const inputRef = useRef(null);

  // Re-sync input when URL param changes (e.g. back/forward)
  useEffect(() => {
    setInputValue(searchParams.get('q') || '');
  }, [searchParams]);

  // Auto-focus search input on mount
  useEffect(() => {
    if (inputRef.current) inputRef.current.focus();
  }, []);

  const results = useMemo(() => runSearch(initialQ), [initialQ]);
  const grouped = useMemo(() => groupResults(results), [results]);
  const hasQuery = !!initialQ.trim();
  const totalCount = results.length;

  function handleSubmit(e) {
    e.preventDefault();
    const q = inputValue.trim();
    if (q) navigate(`/search?q=${encodeURIComponent(q)}`);
    else navigate('/search');
  }

  function handleChip(chip) {
    navigate(`/search?q=${encodeURIComponent(chip)}`);
  }

  return (
    <div className="bg-corp-off min-h-screen font-body text-corp-text">
      {/* Fixed nav */}
      <div className="fixed top-0 left-0 right-0 z-40">
        <EnterpriseNav />
      </div>
      <div className="h-[72px]" aria-hidden="true" />

      {/* ── Hero ──────────────────────────────────────────────────────────── */}
      <section className="bg-corp-navy py-16 px-6" aria-labelledby="search-hero-h">
        <div className="max-w-editorial mx-auto">
          <span className="inline-block text-xs font-semibold uppercase tracking-widest text-nova7-gold mb-3">
            Site Search
          </span>
          <h1
            id="search-hero-h"
            className="font-heading font-black text-4xl md:text-5xl text-white mb-8 leading-none"
          >
            Search XELTIS
          </h1>

          <form
            onSubmit={handleSubmit}
            className="flex gap-3 max-w-2xl"
            role="search"
            aria-label="XELTIS site search"
          >
            <div className="relative flex-1">
              <Search
                className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-white/40 pointer-events-none"
                aria-hidden="true"
              />
              <input
                ref={inputRef}
                type="search"
                name="q"
                value={inputValue}
                onChange={e => setInputValue(e.target.value)}
                placeholder="Search pages, capabilities, industries…"
                aria-label="Search query"
                className="w-full pl-12 pr-4 py-3.5 rounded-xl bg-white/10 border border-white/20 text-white placeholder-white/40 focus:outline-none focus:ring-2 focus:ring-nova7-gold focus:border-transparent text-base"
              />
            </div>
            <button
              type="submit"
              className="px-6 py-3.5 bg-nova7-gold text-corp-navy font-bold rounded-xl hover:brightness-110 transition-all flex-shrink-0"
            >
              Search
            </button>
          </form>

          {hasQuery && (
            <p className="mt-4 text-white/50 text-sm" aria-live="polite" aria-atomic="true">
              {totalCount === 0
                ? `No results for "${initialQ}"`
                : `${totalCount} result${totalCount !== 1 ? 's' : ''} for "${initialQ}"`}
            </p>
          )}
        </div>
      </section>

      {/* ── Main content ──────────────────────────────────────────────────── */}
      <main className="max-w-editorial mx-auto px-6 py-12">

        {/* ── No query: popular searches ──────────────────────────────────── */}
        {!hasQuery && (
          <section aria-labelledby="popular-h">
            <h2
              id="popular-h"
              className="font-heading font-black text-xl text-corp-text mb-5"
            >
              Popular searches
            </h2>
            <div className="flex flex-wrap gap-3">
              {POPULAR.map(chip => (
                <button
                  key={chip}
                  onClick={() => handleChip(chip)}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-full border border-corp-border bg-white text-corp-sub text-sm font-medium hover:border-corp-blue hover:text-corp-blue-700 transition-colors"
                >
                  <Tag className="w-3.5 h-3.5" aria-hidden="true" />
                  {chip}
                </button>
              ))}
            </div>

            <div className="mt-16 grid grid-cols-1 md:grid-cols-3 gap-6">
              {[
                { label: 'Capabilities', desc: 'Explore NOVA7 tools and AI engines', href: '/nova7' },
                { label: 'Industries', desc: 'Solutions by sector and use case', href: '/industries/mining' },
                { label: 'Methodology', desc: 'How our science works', href: '/methodology' },
              ].map(({ label, desc, href }) => (
                <Link
                  key={href}
                  to={href}
                  className="group bg-white border border-corp-border rounded-xl p-6 hover:shadow-md transition-shadow"
                >
                  <span className="block font-heading font-black text-lg text-corp-text group-hover:text-corp-blue-700 transition-colors mb-1">
                    {label}
                  </span>
                  <span className="text-sm text-corp-muted">{desc}</span>
                </Link>
              ))}
            </div>
          </section>
        )}

        {/* ── Query with no results ───────────────────────────────────────── */}
        {hasQuery && totalCount === 0 && (
          <section className="text-center py-16" aria-labelledby="no-results-h">
            <Search className="w-12 h-12 text-corp-muted mx-auto mb-4" aria-hidden="true" />
            <h2 id="no-results-h" className="font-heading font-black text-2xl text-corp-text mb-3">
              No results found
            </h2>
            <p className="text-corp-sub mb-8 max-w-md mx-auto">
              Try different keywords or browse by category below. You can also use shorter or more general terms.
            </p>
            <div className="flex flex-wrap gap-3 justify-center">
              {POPULAR.slice(0, 5).map(chip => (
                <button
                  key={chip}
                  onClick={() => handleChip(chip)}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-full border border-corp-border bg-white text-corp-sub text-sm hover:border-corp-blue hover:text-corp-blue-700 transition-colors"
                >
                  {chip}
                </button>
              ))}
            </div>
          </section>
        )}

        {/* ── Results grouped by type ─────────────────────────────────────── */}
        {hasQuery && totalCount > 0 && (
          <div className="space-y-10">
            {TYPE_ORDER.map(type => {
              const group = grouped[type];
              if (!group || group.length === 0) return null;
              return (
                <section key={type} aria-labelledby={`group-${type}-h`}>
                  <h2
                    id={`group-${type}-h`}
                    className="font-heading font-black text-lg text-corp-text mb-4 pb-2 border-b border-corp-border flex items-center gap-3"
                  >
                    {type}
                    <span className="text-xs font-normal text-corp-muted">
                      {group.length} result{group.length !== 1 ? 's' : ''}
                    </span>
                  </h2>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    {group.map(item => (
                      <ResultCard key={item.url} item={item} />
                    ))}
                  </div>
                </section>
              );
            })}
          </div>
        )}
      </main>

      {/* ── Footer CTA ────────────────────────────────────────────────────── */}
      <section className="bg-corp-navy mt-16 py-14 px-6" aria-labelledby="search-cta-h">
        <div className="max-w-editorial mx-auto text-center">
          <h2
            id="search-cta-h"
            className="font-heading font-black text-2xl text-white mb-3"
          >
            Can't find what you need?
          </h2>
          <p className="text-white/60 mb-6">
            Talk to our team and we'll point you in the right direction.
          </p>
          <Link
            to="/demo"
            className="inline-flex items-center gap-2 px-7 py-3.5 bg-nova7-gold text-corp-navy font-bold rounded-lg hover:brightness-110 transition-all"
          >
            Request a Demo <ArrowRight className="w-4 h-4" />
          </Link>
        </div>
      </section>
    </div>
  );
}
