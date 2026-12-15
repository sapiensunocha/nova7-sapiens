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

// ─── Visual constants ─────────────────────────────────────────────────────────
// All Unsplash images are licensed under the Unsplash License (free commercial use).
// Source: unsplash.com · Usage: illustrative industry scenes
const IMG = {
  hero:        'https://images.unsplash.com/photo-1446776653964-20c1d3a81b06?w=1920&q=85&fit=crop&crop=center',
  mining:      'https://images.unsplash.com/photo-1565688534245-05d6b5be184a?w=1200&q=80&fit=crop',
  geology:     'https://images.unsplash.com/photo-1563720223185-11003d516935?w=1200&q=80&fit=crop',
  aerial:      'https://images.unsplash.com/photo-1446776653964-20c1d3a81b06?w=1200&q=80&fit=crop',
  field:       'https://images.unsplash.com/photo-1455849318743-b2233052fcff?w=1200&q=80&fit=crop',
  investment:  'https://images.unsplash.com/photo-1611974789855-9c2a0a7236a3?w=1200&q=80&fit=crop',
  government:  'https://images.unsplash.com/photo-1486325212027-8081e485255e?w=1200&q=80&fit=crop',
  environment: 'https://images.unsplash.com/photo-1500534314209-a25ddb2bd429?w=1200&q=80&fit=crop',
  research:    'https://images.unsplash.com/photo-1530026186672-2cd00ffc50fe?w=1200&q=80&fit=crop',
  nova7:       '/deck-assets/img_17.png',
  standard:    '/deck-assets/img_03.jpg',
  corporate:   '/deck-assets/img_07.jpg',
  insight1:    'https://images.unsplash.com/photo-1518709779341-56cf4535e94a?w=800&q=80&fit=crop',
  insight2:    'https://images.unsplash.com/photo-1536098561742-ca998e48cbcc?w=600&q=80&fit=crop',
  insight3:    'https://images.unsplash.com/photo-1508193638397-1c4234db14d8?w=600&q=80&fit=crop',
};

// ─── Announcement ─────────────────────────────────────────────────────────────
const ANNOUNCEMENT = {
  text: 'XELTIS is advancing mineral intelligence technology for critical minerals assessment.',
  href: '/about',
  cta: 'Learn about our mission',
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
      { name: 'About XELTIS',       href: '/about' },
      { name: 'Newsroom',           href: '/news' },
      { name: 'Impact & Stories',   href: '/stories' },
      { name: 'Careers',            href: '/careers' },
      { name: 'Contact',            href: '/contact' },
    ],
  },
];

// ─── Helpers ───────────────────────────────────────────────────────────────────
function SectionLabel({ children, light = false }) {
  return (
    <span className={`inline-block text-xs font-semibold uppercase tracking-widest mb-3 ${light ? 'text-nova7-gold' : 'text-corp-blue'}`}>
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

// ─── Main component ────────────────────────────────────────────────────────────
export default function LandingPage() {
  const [activeIndustry, setActiveIndustry] = useState(0);

  return (
    <div className="bg-white text-corp-text font-body" id="main-content">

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
            alt="Aerial view of natural mineral landscape"
            className="w-full h-full object-cover object-center"
            loading="eager"
            fetchPriority="high"
          />
          <div className="absolute inset-0 bg-gradient-to-r from-corp-navy/92 via-corp-navy/72 to-corp-navy/25" />
        </div>

        <div className="relative max-w-editorial mx-auto px-6 py-28 flex flex-col justify-center min-h-[640px]">
          <div className="max-w-2xl">
            <SectionLabel light>Natural Resources Intelligence</SectionLabel>
            <h1 className="font-heading font-black text-display text-white mt-1 mb-6 leading-none">
              Natural resources intelligence for a changing world.
            </h1>
            <p className="text-xl text-white/85 leading-relaxed mb-9 max-w-xl">
              Discover, understand and manage mineral resources through artificial intelligence,
              geospatial technology and integrated natural resources intelligence.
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

            <div className="flex flex-wrap items-center gap-8 mt-12 pt-10 border-t border-white/15">
              {[
                { n: '37+',    label: 'Intelligence engines' },
                { n: 'E0–E5', label: 'Evidence classification framework' },
                { n: 'Global', label: 'Earth observation coverage' },
              ].map(({ n, label }) => (
                <div key={label}>
                  <div className="font-heading font-black text-2xl text-nova7-gold">{n}</div>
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
                body: 'Discover the technology connecting exploration intelligence, spatial analysis, assessment workflows and natural resources information in one professional platform.',
                cta: 'Explore NOVA7', href: '/nova7',
              },
              {
                image: IMG.standard,
                tag: 'Assessment Framework', tagColor: 'teal',
                headline: 'A comprehensive approach to mineral assessment.',
                body: 'Explore the XELTIS framework connecting scientific evidence, responsible development, risk management and human prosperity.',
                cta: 'Discover XELTIS STANDARD', href: '/xeltis-standard',
              },
              {
                image: IMG.corporate,
                tag: 'Company', tagColor: 'gold',
                headline: 'Technology with a broader purpose.',
                body: 'Learn about the company advancing natural resources intelligence through science, innovation and responsible technology development.',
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
                  <span className="inline-flex items-center gap-1.5 text-corp-blue text-sm font-semibold group-hover:gap-2.5 transition-all">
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
                      <Link to={link.href} className="flex items-center gap-2 text-sm font-medium text-corp-blue hover:underline">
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
                <span className="ml-3 text-xs text-white/35 font-mono">NOVA7 — Mineral Intelligence Platform</span>
              </div>
              <div className="bg-corp-navy-800 p-1">
                <img
                  src={IMG.nova7}
                  alt="NOVA7 mineral intelligence platform interface — illustrative screenshot"
                  className="w-full rounded-lg"
                  loading="lazy"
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
                <Link to="/methodology" className="text-xs text-corp-blue font-semibold mt-2 inline-block hover:underline">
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
            <Link to="/methodology" className="text-sm font-semibold text-corp-blue hover:underline flex items-center gap-1 whitespace-nowrap flex-shrink-0">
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

      {/* ── CUSTOMER STORIES ─────────────────────────────────────────────────── */}
      <section className="bg-white py-20 px-6" aria-labelledby="stories-h">
        <div className="max-w-editorial mx-auto">
          <div className="flex items-end justify-between mb-10 flex-wrap gap-4">
            <div>
              <SectionLabel>Impact & Case Studies</SectionLabel>
              <h2 id="stories-h" className="font-heading font-black text-h1 text-corp-navy">
                Real outcomes. Documented evidence.
              </h2>
            </div>
            <Link to="/stories" className="text-sm font-semibold text-corp-blue hover:underline flex items-center gap-1 whitespace-nowrap flex-shrink-0">
              All case studies <ArrowRight className="w-4 h-4" />
            </Link>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Featured: International Alert */}
            <div className="lg:col-span-2 bg-corp-off rounded-2xl border border-corp-border p-8 flex flex-col justify-between">
              <div>
                <div className="flex items-center gap-3 mb-5">
                  <span className="text-xs font-semibold uppercase tracking-widest bg-corp-navy text-white px-3 py-1 rounded-full">Featured</span>
                  <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue">Peacebuilding & Responsible Minerals</span>
                </div>
                <h3 className="font-heading font-black text-2xl text-corp-navy mb-3 leading-snug">
                  Programme MADINI KWA AMANI NA MAENDELEO
                </h3>
                <p className="text-corp-sub leading-relaxed mb-4">
                  International Alert partnered with XELTIS to deploy real-time mineral intelligence tools in support of the MADINI (Minerals for Peace and Development) programme — a conflict-sensitive initiative engaging artisanal mining communities through multi-stakeholder governance and structured data monitoring.
                </p>
                <div className="flex flex-wrap gap-2 mb-6">
                  {['Conflict-Sensitive Design', 'Real-time Dashboard', '6 Working Groups', 'Community Engagement', 'Evidence-Based'].map(tag => (
                    <span key={tag} className="text-xs font-medium text-corp-sub border border-corp-border rounded-full px-3 py-1">{tag}</span>
                  ))}
                </div>
                <div className="bg-amber-50 border border-amber-200 rounded-xl px-4 py-3 text-xs text-amber-800 leading-relaxed mb-5">
                  Formal evaluation underway. Outcome statistics subject to partner publication approval.
                </div>
              </div>
              <div className="flex items-center justify-between pt-4 border-t border-corp-border">
                <span className="text-sm font-semibold text-corp-navy">International Alert × XELTIS</span>
                <Link to="/stories" className="inline-flex items-center gap-1.5 text-sm font-semibold text-corp-blue hover:underline">
                  Read case study <ArrowRight className="w-4 h-4" />
                </Link>
              </div>
            </div>

            {/* Stats column */}
            <div className="flex flex-col gap-5">
              {[
                { stat: '60+', label: 'Locations assessed', sub: 'Across 12+ countries using NOVA7' },
                { stat: '< 60s', label: 'Per satellite scan', sub: 'Average Sentinel-2 processing time' },
                { stat: 'E0–E5', label: 'Evidence classes', sub: 'XELTIS STANDARD framework' },
                { stat: 'JORC + NI 43-101', label: 'Report standards', sub: 'Supported reporting workflows' },
              ].map(({ stat, label, sub }) => (
                <div key={label} className="bg-corp-off rounded-xl border border-corp-border p-5">
                  <div className="font-heading font-black text-2xl text-corp-navy mb-1">{stat}</div>
                  <div className="text-sm font-semibold text-corp-navy">{label}</div>
                  <div className="text-xs text-corp-muted mt-1">{sub}</div>
                </div>
              ))}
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
        'name': 'XELTIS',
        'description': 'Natural resources intelligence and technology company developing integrated mineral intelligence, geospatial analysis and AI-powered assessment workflows.',
        'url': 'https://app.xeltis.org',
        'logo': 'https://app.xeltis.org/xeltis-logo.png',
        'contactPoint': { '@type': 'ContactPoint', 'email': 'info@xeltis.org', 'contactType': 'General Enquiries' },
        'knowsAbout': ['Mineral Exploration', 'Natural Resources Intelligence', 'Geospatial Technology', 'Artificial Intelligence', 'Mining Technology'],
      }) }} />
    </div>
  );
}
