import React, { useState, useEffect, useRef } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight, ChevronRight, Globe2, Layers, Brain, Satellite,
  BarChart3, Shield, Users, Building2, Leaf, FlaskConical,
  MapPin, Cpu, Database, FileText, TrendingUp, Award,
  Play, ExternalLink, ChevronDown, Twitter, Linkedin, Youtube,
  Mail, Phone, Search, Menu, X, Mountain
} from 'lucide-react';
import EnterpriseNav from '../components/enterprise/EnterpriseNav';
import SEO from '../components/SEO';

// ─── Visual constants ─────────────────────────────────────────────────────────
// All Unsplash images are licensed under the Unsplash License (free commercial use).
// Source: unsplash.com · Usage: illustrative industry scenes
const IMG = {
  // Hero — Earth city-lights at night from orbit (keep — best hero possible)
  hero:        'https://images.unsplash.com/photo-1446776653964-20c1d3a81b06?w=1920&q=80&fit=crop&crop=center&fm=webp',
  // Industry tabs — every tab shows a different XELTIS capability
  mining:      '/platform-screenshots/platform-stockpile.png',          // live iron ore satellite scan + AI grade overlay
  geology:     '/platform-screenshots/platform-twin.png',               // 3D block model (unused tab but kept)
  aerial:      '/platform-screenshots/platform-standard-pillars.png',   // 20 assessment pillars — science & rigor section
  field:       '/platform-screenshots/platform-devices.png',            // device dashboard (unused tab but kept)
  investment:  'https://images.unsplash.com/photo-1611974789855-9c2a0a7236a3?w=1200&q=80&fit=crop',  // financial markets
  government:  '/platform-screenshots/platform-chain.png',              // evidence chain — governance & traceability
  environment: '/platform-screenshots/platform-agriculture.png',        // agriculture intelligence
  research:    '/platform-screenshots/platform-xeltisai.png',           // XELTIS AI research assistant
  // Platform & company cards — each shows a different product
  nova7:       '/platform-screenshots/platform-stockpile.png',          // flagship: live satellite scan
  standard:    '/platform-screenshots/platform-standard-pillars.png',   // XELTIS STANDARD — 20 pillars grid
  corporate:   '/platform-screenshots/platform-defense.png',            // SOVEREIGN DEFENSE — shows platform breadth
  // Insights — three completely different platform views
  insight1:    '/xeltis-team-2.jpeg',                                   // Sapiens at VR/tech demo — visual hook
  insight2:    '/platform-screenshots/platform-rockscanner.png',        // Live Spectrometer — rock scanning
  insight3:    '/platform-screenshots/platform-xeltisai.png',           // XELTIS AI — field + AI article
};

// ─── Announcement ─────────────────────────────────────────────────────────────
const ANNOUNCEMENT = {
  text: 'Limited offer — 14 days FREE access to XELTIS AI mineral intelligence.',
  href: '/register',
  cta: 'Start free trial',
};

// ─── Industries ────────────────────────────────────────────────────────────────
const INDUSTRIES = [
  {
    id: 'mining',
    label: 'Mining & Exploration',
    icon: Layers,
    image: IMG.mining,
    headline: 'Make better-informed exploration decisions.',
    body: 'Connect satellite intelligence, geological information and field observations to identify prospective areas, prioritise investigations and manage mineral assessment workflows across any geography.',
    links: [
      { label: 'Mineral Assessment', href: '/mineral-exploration' },
      { label: 'NOVA7 Platform',     href: '/nova7' },
      { label: 'XELTIS STANDARD',   href: '/xeltis-standard' },
    ],
    cta: 'Explore Mining Solutions',
    ctaHref: '/mineral-exploration',
  },
  {
    id: 'investment',
    label: 'Investment & Finance',
    icon: TrendingUp,
    image: IMG.investment,
    headline: 'Sharper mineral asset intelligence for investment decisions.',
    body: 'Assess mineral asset exposure, understand geological context and support due diligence workflows with integrated natural resources intelligence — from initial screening through to structured assessment.',
    links: [
      { label: 'Investment Intelligence', href: '/investment' },
      { label: 'Marketplace',             href: '/marketplace' },
    ],
    cta: 'Discover Investment Solutions',
    ctaHref: '/investment',
  },
  {
    id: 'government',
    label: 'Government & Institutions',
    icon: Building2,
    image: IMG.government,
    headline: 'Support responsible natural resources governance.',
    body: 'Provide institutional stakeholders with accessible mineral intelligence, environmental assessment support and responsible development frameworks that connect science with policy and decision-making.',
    links: [
      { label: 'XELTIS STANDARD',      href: '/xeltis-standard' },
      { label: 'Scientific Methodology', href: '/methodology' },
    ],
    cta: 'Discuss Institutional Applications',
    ctaHref: '/contact',
  },
  {
    id: 'environment',
    label: 'Environment & Sustainability',
    icon: Leaf,
    image: IMG.environment,
    headline: 'Integrate environmental intelligence into mineral workflows.',
    body: 'Assess land cover, environmental context and social risk alongside geological prospectivity. Connect environmental intelligence with mineral assessment through the XELTIS STANDARD framework.',
    links: [
      { label: 'Satellite Mapping', href: '/satellite-mapping' },
      { label: 'Carbon & Climate',  href: '/carbon' },
    ],
    cta: 'Explore Environmental Solutions',
    ctaHref: '/satellite-mapping',
  },
  {
    id: 'research',
    label: 'Research & Education',
    icon: FlaskConical,
    image: IMG.research,
    headline: 'Advance natural resources science with integrated tools.',
    body: 'Access satellite intelligence, geospatial analysis and mineral assessment workflows for research, fieldwork support and capacity development in natural resources management and exploration science.',
    links: [
      { label: 'Scientific Methodology', href: '/methodology' },
      { label: 'Training & Academy',     href: '/training' },
    ],
    cta: 'Explore Research Applications',
    ctaHref: '/methodology',
  },
];

// ─── Technology ecosystem ──────────────────────────────────────────────────────
const ECOSYSTEM = [
  { icon: Satellite,  title: 'Mineral Intelligence',      body: 'Satellite and geological information supporting preliminary mineral assessment across global geographies.',                          href: '/mineral-exploration', accent: '#00E6B4' },
  { icon: Brain,      title: 'Artificial Intelligence',   body: 'AI-assisted analysis, information synthesis and professional workflows for natural resources assessment.',                          href: '/xeltis-ai',           accent: '#3A7BD5' },
  { icon: Globe2,     title: 'Geospatial Intelligence',   body: 'Spatial analysis, geographic information and Earth observation data for resource understanding.',                                   href: '/satellite-mapping',   accent: '#00E6B4' },
  { icon: MapPin,     title: 'Field Intelligence',         body: 'Collection and management of field observations, connected instruments and site data.',                                           href: '/field',               accent: '#F5C842' },
  { icon: Cpu,        title: 'Digital Twins',              body: 'Spatial data integration and 3D visualisation connecting available geological and operational information.',                       href: '/twin',                accent: '#3A7BD5' },
  { icon: Shield,     title: 'Evidence & Reporting',       body: 'Structured information, evidence management and professional reporting support for mineral assessment.',                           href: '/chain',               accent: '#F5C842' },
  { icon: Leaf,       title: 'Responsible Development',    body: 'Environmental, social, governance, traceability and risk capabilities within the XELTIS STANDARD.',                              href: '/xeltis-standard',     accent: '#00E6B4' },
  { icon: TrendingUp, title: 'Investment Intelligence',    body: 'Commodity intelligence, mineral asset screening and investment-oriented assessment workflows.',                                   href: '/marketplace',         accent: '#3A7BD5' },
];

// ─── Insights ─────────────────────────────────────────────────────────────────
const INSIGHTS = [
  {
    featured: true,
    category: 'Technology',
    title: 'How satellite intelligence supports the first stage of mineral exploration.',
    summary: 'Remote sensing data provides valuable geological proxies that can prioritise exploration targets — when properly interpreted alongside field evidence and professional judgement.',
    image: IMG.insight1,
    href: '/methodology',
    date: '2026-12-10',
  },
  {
    category: 'Science',
    title: 'Understanding critical mineral supply chains through geospatial intelligence.',
    summary: 'Integrating Earth observation with supply chain analysis reveals new dimensions of mineral exposure and risk.',
    image: IMG.insight2,
    href: '/satellite-mapping',
    date: '2026-12-05',
  },
  {
    category: 'Responsibility',
    title: 'The relationship between field evidence and satellite-based screening.',
    summary: 'Remote sensing is a starting point, not a conclusion. Understanding the distinction is essential for responsible mineral intelligence.',
    image: IMG.insight3,
    href: '/methodology',
    date: '2026-11-28',
  },
];

// ─── Footer columns ────────────────────────────────────────────────────────────
const FOOTER_COLS = [
  {
    heading: 'Products',
    links: [
      { name: 'NOVA7',           href: '/nova7' },
      { name: 'XELTIS STANDARD', href: '/xeltis-standard' },
      { name: 'XELTIS AI',       href: '/xeltis-ai' },
      { name: 'GeoAI',           href: '/geo-ai' },
      { name: 'Marketplace',     href: '/marketplace' },
      { name: 'Pricing',         href: '/pricing' },
    ],
  },
  {
    heading: 'Capabilities',
    links: [
      { name: 'Mineral Intelligence',  href: '/mineral-exploration' },
      { name: 'Satellite Mapping',     href: '/satellite-mapping' },
      { name: 'Field Intelligence',    href: '/field' },
      { name: 'Digital Twins',         href: '/twin' },
      { name: 'Evidence Chain',        href: '/chain' },
      { name: 'JORC Reporting',        href: '/jorc-reporting' },
    ],
  },
  {
    heading: 'Industries',
    links: [
      { name: 'Mining & Exploration', href: '/industries/mining' },
      { name: 'Investment & Finance', href: '/industries/investment' },
      { name: 'Government & Institutions', href: '/industries/government' },
      { name: 'Environmental Management', href: '/industries/environment' },
      { name: 'Research & Education', href: '/industries/research' },
    ],
  },
  {
    heading: 'Resources',
    links: [
      { name: 'Customer Stories',       href: '/stories' },
      { name: 'Scientific Methodology', href: '/methodology' },
      { name: 'Events & Training',      href: '/events' },
      { name: 'Community',              href: '/community' },
      { name: 'Marketplace',            href: '/marketplace' },
    ],
  },
  {
    heading: 'Company',
    links: [
      { name: 'About XELTIS',           href: '/about' },
      { name: 'Newsroom',               href: '/news' },
      { name: 'Impact & Stories',       href: '/stories' },
      { name: 'Careers',                href: '/careers' },
      { name: 'Become a Representative', href: '/representative/apply' },
      { name: 'Contact',                href: '/contact' },
    ],
  },
];

// ─── Helpers ───────────────────────────────────────────────────────────────────
function SectionLabel({ children, light = false }) {
  return (
    <span className={`inline-block text-xs font-semibold uppercase tracking-widest mb-3 ${light ? 'text-nova7-gold' : 'text-corp-blue-700'}`}>
      {children}
    </span>
  );
}

function Tag({ children, color = 'blue' }) {
  const styles = {
    blue: 'bg-corp-blue/90 text-white',
    teal: 'bg-nova7-teal/90 text-corp-navy',
    gold: 'bg-nova7-gold/90 text-corp-navy',
  };
  return (
    <span className={`inline-block text-[10px] font-bold uppercase tracking-widest px-2.5 py-1 rounded-full ${styles[color] || styles.blue}`}>
      {children}
    </span>
  );
}

// ─── Animated counter (triggers once when visible) ───────────────────────────
function ImpactCounter({ target, prefix = '', suffix = '' }) {
  const [count, setCount] = useState(0);
  const ref = useRef(null);
  const started = useRef(false);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const observer = new IntersectionObserver(([entry]) => {
      if (entry.isIntersecting && !started.current) {
        started.current = true;
        const steps = 60;
        const increment = target / steps;
        let current = 0;
        const timer = setInterval(() => {
          current = Math.min(current + increment, target);
          setCount(Math.floor(current));
          if (current >= target) clearInterval(timer);
        }, 1800 / steps);
      }
    }, { threshold: 0.4 });
    observer.observe(el);
    return () => observer.disconnect();
  }, [target]);

  return <span ref={ref}>{prefix}{count.toLocaleString()}{suffix}</span>;
}

// ─── Main component ────────────────────────────────────────────────────────────
export default function LandingPage() {
  const [activeIndustry, setActiveIndustry] = useState(0);

  return (
    <div className="bg-white text-corp-text font-body" id="main-content">
      <SEO
        canonical="/"
        title="NOVA7 — AI Mineral Intelligence Platform"
        description="Satellite AI mineral screening for geologists and mining investors. JORC 2012 and NI 43-101 reports in 60 seconds. Google Earth Engine spectral analysis. Active in 12+ countries."
        keywords="NOVA7, XELTIS, mineral exploration AI, satellite mineral screening, JORC 2012 report, NI 43-101 generator, Africa mining technology, mineral prospectivity AI, spectral band analysis, Fe-oxide mapping, SAR subsurface modelling, Google Earth Engine, mineral intelligence platform, Sapiens Ndatabaye, XELTIS International"
        ogImage="/platform-screenshots/platform-map.png"
      />

      {/* ── FIXED NAV ──────────────────────────────────────────────────────── */}
      <div className="fixed top-0 left-0 right-0 z-40">
        <EnterpriseNav announcement={ANNOUNCEMENT} />
      </div>
      <div className="h-[72px]" aria-hidden="true" />

      {/* ── HERO ─────────────────────────────────────────────────────────────── */}
      <section
        className="relative overflow-hidden bg-corp-navy"
        style={{ minHeight: '640px' }}
        aria-label="Corporate hero"
      >
        <div className="absolute inset-0">
          <img
            src={IMG.hero}
            srcSet="https://images.unsplash.com/photo-1446776653964-20c1d3a81b06?w=640&q=75&fit=crop&crop=center&fm=webp 640w, https://images.unsplash.com/photo-1446776653964-20c1d3a81b06?w=1024&q=80&fit=crop&crop=center&fm=webp 1024w, https://images.unsplash.com/photo-1446776653964-20c1d3a81b06?w=1920&q=80&fit=crop&crop=center&fm=webp 1920w"
            sizes="100vw"
            alt="Aerial view of natural mineral landscape"
            width="1920"
            height="857"
            className="w-full h-full object-cover object-center"
            loading="eager"
            fetchPriority="high"
          />
          <div className="absolute inset-0 bg-gradient-to-r from-corp-navy/92 via-corp-navy/72 to-corp-navy/25" />
        </div>

        <div className="relative max-w-editorial mx-auto px-6 py-28 flex flex-col justify-center min-h-[640px]">
          <div className="max-w-2xl">
            <SectionLabel light>Natural Resources Intelligence &amp; Technology</SectionLabel>
            <h1 className="font-heading font-black text-display text-white mt-1 mb-6 leading-none">
              See Beyond the Surface.
            </h1>
            <p className="text-xl text-white/85 leading-relaxed mb-9 max-w-xl">
              XELTIS combines artificial intelligence, geospatial intelligence and scientific data
              to transform how natural resources are discovered, assessed, monitored and managed.
            </p>
            <div className="flex flex-wrap gap-4">
              <Link
                to="/nova7"
                className="inline-flex items-center gap-2 px-8 py-4 bg-nova7-gold text-corp-navy font-bold rounded-lg hover:brightness-110 transition-all text-base shadow-lg"
              >
                Explore Our Technology <ArrowRight className="w-4 h-4" />
              </Link>
              <Link
                to="/demo"
                className="inline-flex items-center gap-2 px-8 py-4 border border-white/35 text-white font-semibold rounded-lg hover:bg-white/10 transition-all text-base"
              >
                Request a Demo
              </Link>
            </div>

            {/* Free trial badge */}
            <div className="mt-8">
              <Link
                to="/register"
                className="inline-flex items-center gap-3 bg-nova7-gold/10 border border-nova7-gold/30 rounded-xl px-5 py-3 hover:bg-nova7-gold/15 transition-all group"
              >
                <span className="text-nova7-gold font-black text-base font-heading uppercase tracking-wide">14 Days Free</span>
                <span className="text-white/40 text-xs">·</span>
                <span className="text-white/60 text-sm">No credit card required</span>
                <ArrowRight className="w-3.5 h-3.5 text-nova7-gold group-hover:translate-x-0.5 transition-transform" />
              </Link>
            </div>

            <div className="flex flex-wrap items-center gap-8 mt-10 pt-10 border-t border-white/15">
              {[
                { n: 'Discover',  label: 'Mineral prospectivity' },
                { n: 'Assess',    label: 'JORC · NI 43-101 · XELTIS STANDARD' },
                { n: 'Monitor',   label: 'Operational & environmental' },
                { n: 'Verify',    label: 'Evidence chain · Traceability' },
              ].map(({ n, label }) => (
                <div key={label}>
                  <div className="font-heading font-black text-xl text-nova7-gold">{n}</div>
                  <div className="text-xs text-white/70 mt-0.5">{label}</div>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="absolute bottom-6 left-1/2 -translate-x-1/2 animate-bounce opacity-50">
          <ChevronDown className="w-5 h-5 text-white" />
        </div>
      </section>

      {/* ── DISCOVER XELTIS ──────────────────────────────────────────────────── */}
      <section className="bg-corp-off py-20 px-6" aria-labelledby="discover-h">
        <div className="max-w-editorial mx-auto">
          <div className="text-center mb-12">
            <SectionLabel>Discover XELTIS</SectionLabel>
            <h2 id="discover-h" className="font-heading font-black text-h1 text-corp-navy max-w-2xl mx-auto">
              An integrated vision for natural resources intelligence.
            </h2>
            <p className="text-corp-sub text-lg mt-4 max-w-reading mx-auto leading-relaxed">
              XELTIS develops integrated technologies connecting mineral intelligence, geospatial analysis,
              artificial intelligence and responsible natural resources development.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {[
              {
                image: IMG.nova7,
                tag: 'Flagship Platform', tagColor: 'blue',
                headline: 'Integrated mineral intelligence.',
                body: 'Integrated intelligence platform for mineral exploration, geological analysis, asset assessment, operational monitoring and investment decision-making.',
                cta: 'Explore NOVA7', href: '/nova7',
              },
              {
                image: IMG.standard,
                tag: 'Assessment Framework', tagColor: 'teal',
                headline: 'Evidence. Assessment. Governance.',
                body: 'Evidence management, technical assessment, risk analysis, traceability and responsible resource governance — in one structured framework.',
                cta: 'Discover XELTIS STANDARD', href: '/xeltis-standard',
              },
              {
                image: IMG.corporate,
                tag: 'Company', tagColor: 'gold',
                headline: 'Technology with a broader purpose.',
                body: 'XELTIS combines AI, geospatial intelligence and scientific data to transform how natural resources are discovered, assessed, monitored and managed.',
                cta: 'About XELTIS', href: '/about',
              },
            ].map((panel) => (
              <Link
                key={panel.cta}
                to={panel.href}
                className="group block bg-white rounded-2xl overflow-hidden border border-corp-border hover:shadow-xl transition-all duration-300 hover:-translate-y-1"
              >
                <div className="relative h-52 overflow-hidden bg-corp-navy">
                  <img
                    src={panel.image}
                    alt={panel.headline}
                    className="w-full h-full object-cover group-hover:scale-105 transition-transform duration-500"
                    loading="lazy"
                  />
                  <div className="absolute inset-0 bg-gradient-to-t from-corp-navy/60 to-transparent" />
                  <div className="absolute top-4 left-4">
                    <Tag color={panel.tagColor}>{panel.tag}</Tag>
                  </div>
                </div>
                <div className="p-6">
                  <h3 className="font-heading font-bold text-xl text-corp-navy mb-2 group-hover:text-corp-blue transition-colors">{panel.headline}</h3>
                  <p className="text-corp-sub text-sm leading-relaxed mb-4">{panel.body}</p>
                  <span className="inline-flex items-center gap-1.5 text-corp-blue-700 text-sm font-semibold group-hover:gap-2.5 transition-all">
                    {panel.cta} <ArrowRight className="w-4 h-4" />
                  </span>
                </div>
              </Link>
            ))}
          </div>
        </div>
      </section>

      {/* ── INDUSTRIES ───────────────────────────────────────────────────────── */}
      <section className="bg-white py-20 px-6" aria-labelledby="industries-h">
        <div className="max-w-editorial mx-auto">
          <div className="mb-10">
            <SectionLabel>Industries & Applications</SectionLabel>
            <h2 id="industries-h" className="font-heading font-black text-h1 text-corp-navy max-w-xl">
              Intelligence across the natural resources value chain.
            </h2>
          </div>

          <div className="flex flex-wrap gap-2 mb-8" role="tablist" aria-label="Industries">
            {INDUSTRIES.map((ind, i) => {
              const Icon = ind.icon;
              return (
                <button
                  key={ind.id}
                  role="tab"
                  aria-selected={activeIndustry === i}
                  aria-controls={`industry-panel-${ind.id}`}
                  onClick={() => setActiveIndustry(i)}
                  className={`flex items-center gap-2 px-4 py-2.5 rounded-full text-sm font-medium transition-all border
                    ${activeIndustry === i
                      ? 'bg-corp-navy text-white border-corp-navy'
                      : 'border-corp-border text-corp-sub hover:border-corp-navy/40 hover:text-corp-navy bg-white'
                    }`}
                >
                  <Icon className="w-3.5 h-3.5 flex-shrink-0" />
                  {ind.label}
                </button>
              );
            })}
          </div>

          {INDUSTRIES.map((ind, i) => i === activeIndustry && (
            <div
              key={ind.id}
              id={`industry-panel-${ind.id}`}
              role="tabpanel"
              className="grid grid-cols-1 lg:grid-cols-5 gap-0 rounded-2xl overflow-hidden border border-corp-border shadow-lg"
            >
              <div className="lg:col-span-3 relative h-64 lg:h-auto bg-corp-navy overflow-hidden">
                <img
                  src={ind.image}
                  alt={`${ind.label} — illustrative industry scene`}
                  className="w-full h-full object-cover"
                  loading="lazy"
                />
                <div className="absolute inset-0 bg-gradient-to-t from-corp-navy/50 to-transparent" />
                <div className="absolute bottom-6 left-6">
                  <span className="bg-nova7-gold text-corp-navy text-xs font-bold px-3 py-1.5 rounded-full uppercase tracking-wide">
                    {ind.label}
                  </span>
                </div>
              </div>
              <div className="lg:col-span-2 p-8 lg:p-10 flex flex-col justify-center bg-white">
                <h3 className="font-heading font-black text-h2 text-corp-navy mb-4 leading-tight">
                  {ind.headline}
                </h3>
                <p className="text-corp-sub leading-relaxed mb-6 text-base">{ind.body}</p>
                <ul className="space-y-2 mb-7">
                  {ind.links.map(link => (
                    <li key={link.label}>
                      <Link to={link.href} className="flex items-center gap-2 text-sm font-medium text-corp-blue-700 hover:underline">
                        <ChevronRight className="w-3.5 h-3.5 flex-shrink-0" /> {link.label}
                      </Link>
                    </li>
                  ))}
                </ul>
                <Link
                  to={ind.ctaHref}
                  className="self-start inline-flex items-center gap-2 px-6 py-3 bg-corp-navy text-white text-sm font-semibold rounded-lg hover:bg-corp-navy-800 transition-colors"
                >
                  {ind.cta} <ArrowRight className="w-4 h-4" />
                </Link>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* ── NOVA7 SHOWCASE (dark section) ────────────────────────────────────── */}
      <section className="bg-corp-navy py-20 px-6" aria-labelledby="nova7-h">
        <div className="max-w-editorial mx-auto grid grid-cols-1 lg:grid-cols-2 gap-12 items-center">
          <div>
            <SectionLabel light>NOVA7 Platform</SectionLabel>
            <h2 id="nova7-h" className="font-heading font-black text-h1 text-white mb-5 leading-tight">
              One integrated platform. A deeper understanding of mineral assets.
            </h2>
            <p className="text-white/70 leading-relaxed mb-8 text-lg">
              NOVA7 connects mineral prospectivity analysis, geospatial intelligence, field data management,
              digital twins and professional reporting — in a single cohesive platform for natural resources professionals.
            </p>

            <div className="space-y-5 mb-9">
              {[
                { icon: Satellite, label: 'Discover & Assess',    desc: 'Satellite intelligence and geological analysis to identify and assess mineral prospectivity.' },
                { icon: Brain,     label: 'Analyse & Understand',  desc: 'AI-assisted information synthesis across spectral, geophysical and field observations.' },
                { icon: Shield,    label: 'Report & Evidence',     desc: 'Structured assessment records, evidence management and professional reporting support.' },
              ].map(({ icon: Icon, label, desc }) => (
                <div key={label} className="flex gap-4">
                  <div className="flex-shrink-0 w-10 h-10 rounded-lg bg-nova7-gold/10 flex items-center justify-center">
                    <Icon className="w-5 h-5 text-nova7-gold" />
                  </div>
                  <div>
                    <div className="text-white font-semibold text-sm mb-0.5">{label}</div>
                    <div className="text-white/55 text-sm leading-relaxed">{desc}</div>
                  </div>
                </div>
              ))}
            </div>

            <div className="flex flex-wrap gap-3">
              <Link to="/nova7" className="inline-flex items-center gap-2 px-6 py-3 bg-nova7-gold text-corp-navy font-bold rounded-lg hover:brightness-110 transition-all text-sm">
                Explore NOVA7 <ArrowRight className="w-4 h-4" />
              </Link>
              <Link to="/demo" className="inline-flex items-center gap-2 px-6 py-3 border border-white/30 text-white font-semibold rounded-lg hover:bg-white/10 transition-all text-sm">
                Request a Demonstration
              </Link>
            </div>
          </div>

          <div className="relative">
            <div className="rounded-2xl overflow-hidden border border-white/10 shadow-2xl">
              <div className="bg-corp-navy-700 px-4 py-2.5 flex items-center gap-2 border-b border-white/10">
                <div className="w-2.5 h-2.5 rounded-full bg-red-500/70" />
                <div className="w-2.5 h-2.5 rounded-full bg-yellow-500/70" />
                <div className="w-2.5 h-2.5 rounded-full bg-green-500/70" />
                <span className="ml-3 text-xs text-white/60 font-mono">NOVA7 — Mineral Intelligence Platform</span>
              </div>
              <div className="bg-corp-navy-800 p-1">
                <video
                  src="/nova7-platform-demo.mp4"
                  autoPlay
                  muted
                  loop
                  playsInline
                  className="w-full rounded-lg"
                  aria-label="NOVA7 platform demo — mineral intelligence workflow"
                />
              </div>
            </div>
            <div className="absolute -bottom-5 -right-5 bg-nova7-gold rounded-xl p-4 shadow-xl">
              <div className="font-heading font-black text-2xl text-corp-navy leading-none">37+</div>
              <div className="text-xs text-corp-navy/70 mt-0.5 font-medium">Intelligence<br/>Engines</div>
            </div>
          </div>
        </div>
      </section>

      {/* ── TECHNOLOGY ECOSYSTEM ─────────────────────────────────────────────── */}
      <section className="bg-corp-warm py-20 px-6" aria-labelledby="ecosystem-h">
        <div className="max-w-editorial mx-auto">
          <div className="text-center mb-14">
            <SectionLabel>Technology Ecosystem</SectionLabel>
            <h2 id="ecosystem-h" className="font-heading font-black text-h1 text-corp-navy max-w-2xl mx-auto">
              Connected capabilities for natural resources intelligence.
            </h2>
            <p className="text-corp-sub mt-4 max-w-reading mx-auto text-lg leading-relaxed">
              An integrated suite of capabilities designed to support mineral assessment,
              geospatial analysis and responsible natural resources development.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
            {ECOSYSTEM.map(({ icon: Icon, title, body, href, accent }) => (
              <Link
                key={title}
                to={href}
                className="group bg-white rounded-xl p-6 border border-corp-border hover:border-corp-blue/30 hover:shadow-md transition-all"
              >
                <div className="w-10 h-10 rounded-lg bg-corp-off flex items-center justify-center mb-4 group-hover:scale-110 transition-transform" style={{ color: accent }}>
                  <Icon className="w-5 h-5" />
                </div>
                <h3 className="font-heading font-bold text-base text-corp-navy mb-2">{title}</h3>
                <p className="text-corp-muted text-sm leading-relaxed">{body}</p>
                <span className="mt-4 inline-flex items-center gap-1 text-xs font-semibold opacity-0 group-hover:opacity-100 transition-opacity" style={{ color: accent }}>
                  Learn more <ArrowRight className="w-3 h-3" />
                </span>
              </Link>
            ))}
          </div>
        </div>
      </section>

      {/* ── SCIENCE & RESPONSIBILITY ──────────────────────────────────────────── */}
      <section className="bg-white py-20 px-6" aria-labelledby="science-h">
        <div className="max-w-editorial mx-auto grid grid-cols-1 lg:grid-cols-2 gap-12 items-center">
          <div className="relative rounded-2xl overflow-hidden h-80 lg:h-[420px] bg-corp-off order-2 lg:order-1">
            <img
              src={IMG.aerial}
              alt="Earth observation — satellite view of natural landscape illustrating geospatial intelligence"
              className="w-full h-full object-cover"
              loading="lazy"
            />
            <div className="absolute inset-0 bg-gradient-to-t from-corp-navy/60 to-transparent" />
            <div className="absolute bottom-6 left-6 right-6">
              <div className="bg-white/95 rounded-xl p-4 backdrop-blur-sm border border-corp-border shadow-sm">
                <p className="text-xs text-corp-sub leading-relaxed">
                  <strong className="text-corp-navy font-semibold">Scientific transparency:</strong>{' '}
                  Satellite-based screening supports preliminary assessment. It does not replace
                  field investigation, drilling evidence or professional resource estimation.
                </p>
                <Link to="/methodology" className="text-xs text-corp-blue-700 font-semibold mt-2 inline-block hover:underline">
                  Read the full methodology →
                </Link>
              </div>
            </div>
          </div>

          <div className="order-1 lg:order-2">
            <SectionLabel>Science & Responsibility</SectionLabel>
            <h2 id="science-h" className="font-heading font-black text-h1 text-corp-navy mb-5">
              Science that advances natural resources intelligence.
            </h2>
            <p className="text-corp-sub leading-relaxed mb-6 text-lg">
              XELTIS is committed to scientific rigour, evidence integrity and responsible technology.
              Our methodology is openly documented. Our limitations are clearly stated. Our evidence
              framework is designed to support professional decision-making, not replace it.
            </p>

            <div className="grid grid-cols-2 gap-3 mb-8">
              {[
                { label: 'Scientific Methodology',   href: '/methodology' },
                { label: 'Evidence Classifications', href: '/methodology' },
                { label: 'Model Validation',          href: '/methodology' },
                { label: 'Responsible Technology',    href: '/xeltis-standard' },
                { label: 'XELTIS STANDARD',           href: '/xeltis-standard' },
                { label: 'Data Sources',              href: '/satellite-mapping' },
              ].map(link => (
                <Link
                  key={link.label}
                  to={link.href}
                  className="flex items-center gap-2 text-sm font-medium text-corp-sub hover:text-corp-blue transition-colors group"
                >
                  <ChevronRight className="w-3.5 h-3.5 text-corp-blue group-hover:translate-x-0.5 transition-transform flex-shrink-0" />
                  {link.label}
                </Link>
              ))}
            </div>

            <Link
              to="/methodology"
              className="inline-flex items-center gap-2 px-6 py-3 border-2 border-corp-navy text-corp-navy font-semibold rounded-lg hover:bg-corp-navy hover:text-white transition-colors text-sm"
            >
              Read Our Scientific Methodology <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </div>
      </section>

      {/* ── INSIGHTS ─────────────────────────────────────────────────────────── */}
      <section className="bg-corp-off py-20 px-6" aria-labelledby="insights-h">
        <div className="max-w-editorial mx-auto">
          <div className="flex items-end justify-between mb-10 flex-wrap gap-4">
            <div>
              <SectionLabel>Insights & Research</SectionLabel>
              <h2 id="insights-h" className="font-heading font-black text-h1 text-corp-navy">
                Shaping the future of natural resources intelligence.
              </h2>
            </div>
            <Link to="/methodology" className="text-sm font-semibold text-corp-blue-700 hover:underline flex items-center gap-1 whitespace-nowrap flex-shrink-0">
              All insights <ArrowRight className="w-4 h-4" />
            </Link>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {INSIGHTS.filter(a => a.featured).map(article => (
              <Link
                key={article.title}
                to={article.href}
                className="lg:col-span-2 group block bg-white rounded-2xl overflow-hidden border border-corp-border hover:shadow-xl transition-all"
              >
                <div className="relative h-72 overflow-hidden bg-corp-navy">
                  <img src={article.image} alt={article.title} className="w-full h-full object-cover group-hover:scale-105 transition-transform duration-500" loading="lazy" />
                  <div className="absolute inset-0 bg-gradient-to-t from-corp-navy/70 to-transparent" />
                  <div className="absolute top-4 left-4"><Tag color="blue">{article.category}</Tag></div>
                </div>
                <div className="p-7">
                  <h3 className="font-heading font-bold text-xl text-corp-navy mb-3 leading-snug group-hover:text-corp-blue transition-colors">{article.title}</h3>
                  <p className="text-corp-sub text-sm leading-relaxed mb-4">{article.summary}</p>
                  <span className="text-xs text-corp-muted">{new Date(article.date).toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' })}</span>
                </div>
              </Link>
            ))}

            <div className="flex flex-col gap-6">
              {INSIGHTS.filter(a => !a.featured).map(article => (
                <Link
                  key={article.title}
                  to={article.href}
                  className="group block bg-white rounded-2xl overflow-hidden border border-corp-border hover:shadow-xl transition-all flex-1"
                >
                  <div className="relative h-36 overflow-hidden bg-corp-navy">
                    <img src={article.image} alt={article.title} className="w-full h-full object-cover group-hover:scale-105 transition-transform duration-500" loading="lazy" />
                    <div className="absolute inset-0 bg-gradient-to-t from-corp-navy/60 to-transparent" />
                    <div className="absolute top-3 left-3"><Tag color="teal">{article.category}</Tag></div>
                  </div>
                  <div className="p-5">
                    <h3 className="font-heading font-bold text-sm text-corp-navy mb-2 leading-snug group-hover:text-corp-blue transition-colors">{article.title}</h3>
                    <span className="text-xs text-corp-muted">{new Date(article.date).toLocaleDateString('en-US', { year: 'numeric', month: 'long' })}</span>
                  </div>
                </Link>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* ── IMPACT STRIP ─────────────────────────────────────────────────────── */}
      <section className="relative bg-[#030B1A] border-y border-nova7-gold/20 overflow-hidden" aria-labelledby="impact-strip-h">
        {/* sci-fi grid */}
        <div className="absolute inset-0 pointer-events-none" aria-hidden="true" style={{
          backgroundImage: 'linear-gradient(to right,rgba(245,200,66,0.06) 1px,transparent 1px),linear-gradient(to bottom,rgba(245,200,66,0.06) 1px,transparent 1px)',
          backgroundSize: '56px 56px',
        }} />
        {/* glow */}
        <div className="absolute left-0 top-0 bottom-0 w-96 pointer-events-none" aria-hidden="true" style={{background:'radial-gradient(ellipse at left center,rgba(245,200,66,0.12) 0%,transparent 70%)'}} />
        <div className="relative z-10 max-w-editorial mx-auto px-6 py-10">
          <div className="flex flex-col lg:flex-row items-center justify-between gap-8">
            <div>
              <span className="text-[10px] font-bold uppercase tracking-[0.2em] text-nova7-gold/70 mb-2 block">Verified Impact — XELTIS</span>
              <h2 id="impact-strip-h" className="font-heading font-black text-h1 text-white mb-2 leading-tight">
                <ImpactCounter target={756} prefix="$" suffix="K+" />{' '}
                <span className="text-nova7-gold">delivered</span> in contracts.
              </h2>
              <div className="flex flex-wrap gap-x-6 gap-y-1 text-sm text-white/50 mt-1">
                <span><span className="text-white/80 font-semibold">12+</span> countries active</span>
                <span><span className="text-white/80 font-semibold">28</span> professionals certified</span>
                <span><span className="text-white/80 font-semibold">100%</span> client recommendation rate</span>
                <span><span className="text-white/80 font-semibold">Mining Indaba 2026</span> Top 10 Champion</span>
              </div>
            </div>
            <Link
              to="/stories"
              className="flex-shrink-0 inline-flex items-center gap-2 px-7 py-4 bg-nova7-gold text-corp-navy font-bold rounded-lg hover:brightness-110 transition-all text-sm whitespace-nowrap shadow-lg shadow-nova7-gold/20"
            >
              View our impact <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </div>
      </section>

      {/* ── WHO WE SERVE ──────────────────────────────────────────────────────── */}
      <section className="bg-white py-20 px-6" aria-labelledby="serve-h">
        <div className="max-w-editorial mx-auto">
          <div className="text-center mb-12">
            <SectionLabel>Our Clients</SectionLabel>
            <h2 id="serve-h" className="font-heading font-black text-h1 text-corp-navy">
              Who we serve. What we solve.
            </h2>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-6 mb-14">
            {[
              {
                profile: 'Exploration Geologists',
                problem: 'Months of desk research to identify drill targets',
                solution: 'NOVA7 delivers satellite spectral analysis and SAR depth modelling in under 60 seconds — from any location on Earth.',
                stat: '85% less screening time',
                img: '/platform-screenshots/platform-map.png',
              },
              {
                profile: 'Mining Investors & Funds',
                problem: 'No standardised pre-investment mineral evidence framework',
                solution: 'XELTIS STANDARD provides E0–E5 evidence classification and AM0–AM5 asset maturity scoring for consistent due diligence.',
                stat: 'JORC + NI 43-101 ready',
                img: '/platform-screenshots/platform-dashboard.png',
              },
              {
                profile: 'Government & Regulators',
                problem: 'Lack of traceable, auditable mineral supply chain data',
                solution: 'NOVA7 field intelligence and evidence chain tools give regulators verified, blockchain-anchored assessment records.',
                stat: 'SHA-256 anchored reports',
                img: '/platform-screenshots/platform-chain.png',
              },
              {
                profile: 'NGOs & Development Orgs',
                problem: 'No accessible mineral intelligence for responsible development work',
                solution: 'XELTIS supports organisations like International Alert with satellite-based assessments for conflict-mineral monitoring and community protection.',
                stat: 'Supporting 20,000+ livelihoods',
                img: '/platform-screenshots/platform-field.png',
              },
              {
                profile: 'Junior Mining Companies',
                problem: 'High cost of traditional geophysical surveys and report generation',
                solution: 'Full JORC 2012 or NI 43-101 AI-assisted report from orbit — delivered in 48 hours at a fraction of traditional cost.',
                stat: '$756K in contracts delivered',
                img: '/platform-screenshots/platform-jorc-form.png',
              },
              {
                profile: 'Training Institutions',
                problem: 'Geoscience professionals without access to modern remote sensing tools',
                solution: 'XELTIS Madini programme has certified 28 mining professionals across Sub-Saharan Africa with hands-on NOVA7 training.',
                stat: '28 certified professionals',
                img: '/platform-screenshots/platform-standard-pillars.png',
              },
            ].map(({ profile, problem, solution, stat, img }) => (
              <div key={profile} className="rounded-2xl border border-corp-border overflow-hidden flex flex-col">
                <div className="h-36 overflow-hidden">
                  <img src={img} alt="" role="presentation" className="w-full h-full object-cover" loading="lazy" />
                </div>
                <div className="p-6 flex flex-col flex-1">
                  <div className="text-xs font-bold uppercase tracking-widest text-corp-blue-700 mb-2">{profile}</div>
                  <p className="text-xs text-corp-muted mb-3 leading-relaxed"><span className="font-semibold text-corp-navy">Challenge: </span>{problem}</p>
                  <p className="text-sm text-corp-sub leading-relaxed flex-1">{solution}</p>
                  <div className="mt-4 inline-block bg-corp-navy text-nova7-gold text-xs font-bold px-3 py-1.5 rounded-full">{stat}</div>
                </div>
              </div>
            ))}
          </div>

          {/* Request services + one-pager */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-corp-navy rounded-2xl p-8">
              <div className="text-xs font-bold uppercase tracking-widest text-nova7-gold mb-3">Request a Service</div>
              <h3 className="font-heading font-bold text-xl text-white mb-3">Get a scan, report or demonstration.</h3>
              <p className="text-white/60 text-sm mb-6 leading-relaxed">
                JORC report, NI 43-101 assessment, satellite scan, enterprise licence or training programme — contact us directly.
              </p>
              <a href="mailto:sapiens@xeltis.org" className="inline-flex items-center gap-2 px-6 py-3 bg-nova7-gold text-corp-navy font-bold rounded-lg hover:brightness-110 transition-all text-sm">
                sapiens@xeltis.org <ArrowRight className="w-4 h-4" />
              </a>
            </div>
            <div className="bg-corp-off rounded-2xl p-8 border border-corp-border flex flex-col justify-between">
              <div>
                <div className="text-xs font-bold uppercase tracking-widest text-corp-blue-700 mb-3">Company Overview</div>
                <h3 className="font-heading font-bold text-xl text-corp-navy mb-3">Download our Corporate One-Pager</h3>
                <p className="text-corp-muted text-sm mb-6 leading-relaxed">
                  Platform capabilities, partnership model, impact figures and contact details — one page.
                </p>
              </div>
              <a href="/xeltis-corporate-onepager.pdf" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-2 px-6 py-3 bg-corp-navy text-white font-bold rounded-lg hover:bg-corp-navy/90 transition-all text-sm w-fit">
                <FileText className="w-4 h-4" /> Download PDF
              </a>
            </div>
          </div>
        </div>
      </section>

      {/* ── ENTERPRISE ENGAGEMENT ────────────────────────────────────────────── */}
      <section className="bg-corp-navy py-20 px-6" aria-labelledby="engage-h">
        <div className="max-w-editorial mx-auto">
          <div className="text-center mb-12">
            <SectionLabel light>Get Started</SectionLabel>
            <h2 id="engage-h" className="font-heading font-black text-h1 text-white max-w-2xl mx-auto">
              Build the future of natural resources with XELTIS.
            </h2>
            <p className="text-white/75 mt-4 max-w-reading mx-auto text-lg">
              Whether you are a mineral explorer, investor, government institution or technology partner,
              there is a pathway to begin working with XELTIS.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-5">
            {[
              {
                icon: Users,       audience: 'Professionals',
                desc: 'Explore available NOVA7 capabilities and begin your first mineral assessment.',
                cta: 'Register Free', href: '/register',
                border: 'border-white/10 hover:border-nova7-gold/40',
              },
              {
                icon: Building2,   audience: 'Mining Companies',
                desc: 'Discover enterprise intelligence, assessment workflows and technology services.',
                cta: 'Request Enterprise Access', href: '/demo',
                border: 'border-nova7-gold/30 hover:border-nova7-gold bg-nova7-gold/5',
              },
              {
                icon: Globe2,      audience: 'Governments & Institutions',
                desc: 'Discuss institutional applications, capacity development and responsible natural resources intelligence.',
                cta: 'Discuss a Partnership', href: '/contact',
                border: 'border-white/10 hover:border-nova7-teal/40',
              },
              {
                icon: FlaskConical, audience: 'Research Organisations',
                desc: 'Explore scientific collaboration, methodology engagement and technology integration.',
                cta: 'Contact XELTIS', href: '/contact',
                border: 'border-white/10 hover:border-nova7-blue/40',
              },
            ].map(({ icon: Icon, audience, desc, cta, href, border }) => (
              <div key={audience} className={`rounded-xl p-7 flex flex-col bg-white/5 border ${border} transition-all`}>
                <Icon className="w-6 h-6 text-nova7-gold mb-4" />
                <h3 className="font-heading font-bold text-lg text-white mb-3">{audience}</h3>
                <p className="text-white/70 text-sm leading-relaxed flex-1 mb-5">{desc}</p>
                <Link to={href} className="inline-flex items-center gap-1.5 text-sm font-semibold text-nova7-gold hover:gap-2.5 transition-all">
                  {cta} <ArrowRight className="w-4 h-4" />
                </Link>
              </div>
            ))}
          </div>

          {/* Representative CTA strip */}
          <div className="mt-8 rounded-xl border border-nova7-gold/20 bg-white/5 px-8 py-5 flex flex-col md:flex-row items-center justify-between gap-4">
            <div className="flex items-center gap-4">
              <div className="w-10 h-10 rounded-full bg-nova7-gold/15 flex items-center justify-center flex-shrink-0">
                <Users className="w-5 h-5 text-nova7-gold" />
              </div>
              <div>
                <p className="text-white font-semibold text-sm">Are you a sales professional?</p>
                <p className="text-white/60 text-xs mt-0.5">Apply to become an authorised Xeltis Sales Representative and grow your business in the mineral intelligence sector.</p>
              </div>
            </div>
            <Link to="/representative/apply"
              className="flex-shrink-0 inline-flex items-center gap-2 px-5 py-2.5 bg-nova7-gold text-corp-navy font-bold text-sm rounded-lg hover:brightness-110 transition-all whitespace-nowrap">
              Become a Representative <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </div>
      </section>

      {/* ── FOOTER ───────────────────────────────────────────────────────────── */}
      <footer className="bg-corp-navy border-t border-white/10" aria-label="Site footer">
        <div className="max-w-editorial mx-auto px-6 pt-16 pb-10">
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-8 mb-12">

            <div className="col-span-2 md:col-span-3 lg:col-span-1">
              <Link to="/" aria-label="XELTIS home">
                <img src="/xeltis-logo.png" alt="XELTIS" className="h-10 w-auto mb-5" style={{ filter: 'brightness(0) invert(1)', opacity: 0.95 }} />
              </Link>
              <p className="text-white/60 text-sm leading-relaxed mb-5">
                Natural resources intelligence and technology for a changing world.
              </p>
              <div className="flex gap-2.5">
                {[
                  { Icon: Linkedin, href: '#', label: 'LinkedIn' },
                  { Icon: Twitter,  href: '#', label: 'X (Twitter)' },
                  { Icon: Youtube,  href: '#', label: 'YouTube' },
                ].map(({ Icon, href, label }) => (
                  <a key={label} href={href} target="_blank" rel="noopener noreferrer" aria-label={label}
                    className="w-8 h-8 rounded flex items-center justify-center bg-white/10 text-white/60 hover:text-white hover:bg-white/25 transition-colors">
                    <Icon className="w-3.5 h-3.5" />
                  </a>
                ))}
              </div>
            </div>

            {FOOTER_COLS.map((col) => (
              <div key={col.heading}>
                <h3 className="text-xs font-semibold uppercase tracking-widest text-white/55 mb-4">{col.heading}</h3>
                <ul className="space-y-2.5">
                  {col.links.map(link => (
                    <li key={link.name}>
                      <Link to={link.href} className="text-sm text-white/70 hover:text-white transition-colors">
                        {link.name}
                      </Link>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>

          <div className="border-t border-white/10 pt-8 pb-4">
            <a href="mailto:info@xeltis.org" className="inline-flex items-center gap-2 text-sm text-white/40 hover:text-white transition-colors">
              <Mail className="w-4 h-4" /> info@xeltis.org
            </a>
          </div>

          <div className="border-t border-white/10 pt-6 flex flex-wrap items-center justify-between gap-4">
            <p className="text-xs text-white/50">
              © {new Date().getFullYear()} XELTIS. All rights reserved.
            </p>
            <div className="flex flex-wrap gap-5">
              {[
                { name: 'Privacy Policy', href: '/privacy-policy' },
                { name: 'Terms of Use',   href: '/terms-of-service' },
                { name: 'Legal',          href: '/legal' },
                { name: 'Founder',        href: '/founder' },
                { name: 'Data Deletion',  href: '/user-data-deletion' },
                { name: 'Methodology',    href: '/methodology' },
              ].map(link => (
                <Link key={link.name} to={link.href} className="text-xs text-white/50 hover:text-white/80 transition-colors">
                  {link.name}
                </Link>
              ))}
            </div>
          </div>
        </div>
      </footer>

      {/* Structured data */}
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify({
        '@context': 'https://schema.org',
        '@type': 'Organization',
        'name': 'XELTIS International Ltd',
        'alternateName': 'XELTIS',
        'description': 'Natural resources intelligence and technology company developing integrated mineral intelligence, geospatial analysis and AI-powered assessment workflows.',
        'url': 'https://xeltis.org',
        'logo': 'https://xeltis.org/xeltis-logo.png',
        'sameAs': ['https://app.xeltis.org'],
        'contactPoint': { '@type': 'ContactPoint', 'email': 'info@xeltis.org', 'contactType': 'General Enquiries' },
        'foundingDate': '2024',
        'founder': { '@type': 'Person', 'name': 'Sapiens Ndatabaye', 'url': 'https://xeltis.org/founder' },
        'knowsAbout': ['Mineral Exploration', 'Natural Resources Intelligence', 'Geospatial Technology', 'Artificial Intelligence', 'Mining Technology', 'JORC Compliance', 'NI 43-101', 'Google Earth Engine', 'Satellite Remote Sensing'],
      }) }} />
    </div>
  );
}
