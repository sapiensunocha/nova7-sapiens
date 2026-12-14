import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import SEO from '../components/SEO';
import {
  MapPin, Satellite, FileText, Cpu, Shield, ShoppingBag,
  Leaf, TrendingUp, Users, Briefcase, FlaskConical, Building2,
  ChevronDown, ChevronRight, Star, ArrowRight, Download,
  Lock, Globe, Zap, Database, BarChart2, Award
} from 'lucide-react';

// ─── Design tokens (mirrors CSS vars) ──────────────────────────────────────
const C = {
  navy:     '#060D1A',
  gold:     '#F5C842',
  teal:     '#00E6B4',
  blue:     '#3A7BD5',
  offwhite: '#E8EAF6',
};

// ─── Data ───────────────────────────────────────────────────────────────────

const HOW_IT_WORKS = [
  {
    step: '01',
    icon: <MapPin className="w-8 h-8" />,
    title: 'Pick a location',
    desc: 'Drop a pin or draw a polygon anywhere on the interactive map — from a single GPS coordinate to a 50 km² concession boundary.',
  },
  {
    step: '02',
    icon: <Satellite className="w-8 h-8" />,
    title: 'Run satellite + AI scan',
    desc: 'The NOVA7 engine queries Sentinel-2, SAR, and Landsat archives. Our MCDA model scores spectral indicators in under 60 seconds.',
  },
  {
    step: '03',
    icon: <FileText className="w-8 h-8" />,
    title: 'Get a JORC / NI 43-101 report',
    desc: 'Download a structured PDF report aligned to international reporting standards — ready for investors, regulators, and due diligence.',
  },
];

const CAPABILITIES = [
  {
    icon: <Satellite className="w-6 h-6" />,
    title: 'Satellite Prospectivity Mapping',
    desc: 'Multi-spectral + SAR fusion across global archive data. Iron oxide, silicification, and structural indicators computed automatically.',
    color: C.blue,
  },
  {
    icon: <FileText className="w-6 h-6" />,
    title: 'AI Report Generation',
    desc: 'JORC 2012 and NI 43-101 compliant reports generated in minutes, not months. E0–E5 evidence chain included.',
    color: C.gold,
  },
  {
    icon: <MapPin className="w-6 h-6" />,
    title: 'Field Intelligence & GPS',
    desc: 'Sync field observations, rock samples, and GPS tracks directly into the evidence chain. Mobile-ready.',
    color: C.teal,
  },
  {
    icon: <Cpu className="w-6 h-6" />,
    title: 'Digital Twin 3D',
    desc: 'Interactive 3D subsurface model built from scan data, satellite DEM, and field observations.',
    color: C.blue,
  },
  {
    icon: <Lock className="w-6 h-6" />,
    title: 'Evidence Chain (SHA-256)',
    desc: 'Every scan result is cryptographically hashed and timestamped. Immutable audit trail from raw data to published report.',
    color: C.gold,
  },
  {
    icon: <ShoppingBag className="w-6 h-6" />,
    title: 'Commodity Marketplace',
    desc: 'List concessions, samples, and project stakes. Connect with vetted buyers and investors worldwide.',
    color: C.teal,
  },
  {
    icon: <Leaf className="w-6 h-6" />,
    title: 'ESG & Responsible Mining',
    desc: 'WorldCover land-use classification, carbon footprint estimates, and community impact scoring built in.',
    color: C.blue,
  },
  {
    icon: <TrendingUp className="w-6 h-6" />,
    title: 'Financial Analysis (IRR/NPV)',
    desc: 'Preliminary economic indicators — tonnage, grade, commodity price sensitivity — computed from scan data.',
    color: C.gold,
  },
];

const COMMODITIES = [
  'Gold', 'Copper', 'Cobalt', 'Lithium', 'Iron', 'Manganese',
  'Uranium', 'Diamonds', 'Zinc', 'Lead', 'Nickel', 'Chromite',
  'Rare Earths', 'Bauxite', 'Platinum', 'Palladium',
];

const EVIDENCE_CLASSES = [
  { code: 'E0', label: 'Satellite screening', note: 'Remote sensing only — indicates potential, not deposit' },
  { code: 'E1', label: 'Geophysical survey', note: 'Airborne magnetics, gravity, EM' },
  { code: 'E2', label: 'Geochemical sampling', note: 'Stream sediment, soil, rock chip' },
  { code: 'E3', label: 'Drilling intercepts', note: 'Core and RC drilling assays' },
  { code: 'E4', label: 'Resource estimate', note: 'JORC/NI 43-101 Inferred Resource' },
  { code: 'E5', label: 'Feasibility study', note: 'PFS or BFS with economic evaluation' },
];

const FRAMEWORKS = [
  {
    name: 'XELTIS STANDARD',
    badge: 'Flagship',
    chapters: 90,
    desc: 'The most comprehensive E0 screening framework available. 90 chapters covering geology, geochemistry, ESG, economics, and evidence chain.',
    icon: <Award className="w-7 h-7" />,
    color: C.gold,
  },
  {
    name: 'JORC 2012',
    badge: 'AUS/ASX',
    chapters: null,
    desc: 'Joint Ore Reserves Committee standard, mandatory for Australian-listed companies. NOVA7 populates JORC Table 1 from scan data.',
    icon: <FileText className="w-7 h-7" />,
    color: C.teal,
  },
  {
    name: 'NI 43-101',
    badge: 'TSX/CSE',
    chapters: null,
    desc: 'Canadian National Instrument for mineral disclosure. XELTIS populates the technical report template with satellite-derived data.',
    icon: <FileText className="w-7 h-7" />,
    color: C.blue,
  },
];

const WHO_IT_SERVES = [
  { icon: <Briefcase className="w-6 h-6" />, label: 'Junior Miners' },
  { icon: <Globe className="w-6 h-6" />, label: 'Concession Owners' },
  { icon: <TrendingUp className="w-6 h-6" />, label: 'Investors' },
  { icon: <FlaskConical className="w-6 h-6" />, label: 'Geologists' },
  { icon: <MapPin className="w-6 h-6" />, label: 'Field Teams' },
  { icon: <Building2 className="w-6 h-6" />, label: 'Government & Institutions' },
];

// ─── Sub-components ─────────────────────────────────────────────────────────

function NavBar() {
  const [open, setOpen] = useState(false);
  return (
    <nav className="fixed top-0 left-0 right-0 z-50 bg-nova7-navy border-b border-nova7-gold/20 backdrop-blur-sm">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex items-center justify-between h-16">
        <Link to="/" className="flex items-center gap-2 font-heading font-bold text-xl text-nova7-gold tracking-wide">
          <Satellite className="w-5 h-5 text-nova7-teal" />
          XELTIS
        </Link>
        {/* Desktop nav */}
        <div className="hidden md:flex items-center gap-6 text-nova7-offwhite text-sm">
          <a href="#features" className="hover:text-nova7-gold transition-colors">Features</a>
          <a href="#science" className="hover:text-nova7-gold transition-colors">Science</a>
          <a href="#pricing" className="hover:text-nova7-gold transition-colors">Pricing</a>
          <Link to="/pricing" className="hover:text-nova7-gold transition-colors">Plans</Link>
          <Link to="/marketplace" className="hover:text-nova7-gold transition-colors">Marketplace</Link>
        </div>
        <div className="hidden md:flex items-center gap-3">
          <Link to="/login" className="text-nova7-offwhite text-sm hover:text-nova7-gold transition-colors px-3 py-1.5">
            Log in
          </Link>
          <Link
            to="/register"
            className="bg-nova7-gold text-nova7-navy font-semibold text-sm px-4 py-2 rounded-lg hover:brightness-110 transition-all"
          >
            Get started free
          </Link>
        </div>
        {/* Mobile hamburger */}
        <button
          className="md:hidden text-nova7-offwhite"
          onClick={() => setOpen(!open)}
          aria-label="Toggle menu"
        >
          <ChevronDown className={`w-5 h-5 transition-transform ${open ? 'rotate-180' : ''}`} />
        </button>
      </div>
      {/* Mobile menu */}
      {open && (
        <div className="md:hidden bg-nova7-navy border-t border-nova7-gold/20 px-4 pb-4 space-y-3 text-nova7-offwhite text-sm">
          <a href="#features" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Features</a>
          <a href="#science" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Science</a>
          <a href="#pricing" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Pricing</a>
          <Link to="/login" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Log in</Link>
          <Link
            to="/register"
            className="block w-full text-center bg-nova7-gold text-nova7-navy font-semibold px-4 py-2 rounded-lg"
            onClick={() => setOpen(false)}
          >
            Get started free
          </Link>
        </div>
      )}
    </nav>
  );
}

function SectionLabel({ children }) {
  return (
    <span className="inline-block text-nova7-teal text-xs font-semibold uppercase tracking-widest mb-3">
      {children}
    </span>
  );
}

function GoldDivider() {
  return <div className="w-16 h-1 bg-nova7-gold rounded-full mx-auto my-6" />;
}

// ─── Main Page ───────────────────────────────────────────────────────────────

export default function LandingPage() {
  return (
    <div className="bg-nova7-navy text-nova7-offwhite font-sans">
      <SEO
        title="NOVA7 — AI Mineral Intelligence Platform | XELTIS"
        description="Screen any mineral prospect in 60 seconds using satellite AI. JORC 2012 and NI 43-101 compliant reports, field intelligence, and ESG compliance tools for geologists and mining investors."
        canonical="/"
      />
      <NavBar />

      {/* ── 1. HERO ── */}
      <section className="relative min-h-screen flex flex-col items-center justify-center text-center px-4 pt-24 pb-20 overflow-hidden">
        {/* Background gradient */}
        <div
          className="absolute inset-0 pointer-events-none"
          style={{
            background: `radial-gradient(ellipse 80% 60% at 50% 10%, rgba(58,123,213,0.18) 0%, transparent 70%),
                         radial-gradient(ellipse 60% 40% at 80% 80%, rgba(0,230,180,0.08) 0%, transparent 60%)`,
          }}
        />
        {/* Subtle grid lines */}
        <div
          className="absolute inset-0 pointer-events-none opacity-5"
          style={{
            backgroundImage: `linear-gradient(rgba(255,255,255,0.3) 1px, transparent 1px),
                              linear-gradient(90deg, rgba(255,255,255,0.3) 1px, transparent 1px)`,
            backgroundSize: '60px 60px',
          }}
        />

        <div className="relative z-10 max-w-4xl mx-auto">
          <div className="inline-flex items-center gap-2 bg-nova7-blue/20 border border-nova7-blue/40 text-nova7-blue text-xs font-semibold uppercase tracking-widest px-4 py-1.5 rounded-full mb-8">
            <Satellite className="w-3.5 h-3.5" />
            AI-Powered Mineral Intelligence
          </div>

          <h1 className="font-heading text-4xl sm:text-5xl lg:text-6xl font-bold leading-tight mb-6">
            Screen Any Mineral Prospect{' '}
            <span className="text-nova7-gold">in 60 Seconds</span>
          </h1>

          <p className="text-lg sm:text-xl text-nova7-offwhite/80 max-w-2xl mx-auto mb-10 leading-relaxed">
            NOVA7 combines satellite remote sensing, multi-spectral AI analysis, and international reporting standards
            (JORC&nbsp;2012 &amp; NI&nbsp;43-101) into a single platform — from prospect screening to investor-ready reports.
          </p>

          <div className="flex flex-col sm:flex-row gap-4 justify-center">
            <Link
              to="/register"
              className="inline-flex items-center justify-center gap-2 bg-nova7-gold text-nova7-navy font-bold text-base px-8 py-3.5 rounded-xl hover:brightness-110 transition-all shadow-lg shadow-nova7-gold/20"
            >
              Start Free Assessment
              <ArrowRight className="w-4 h-4" />
            </Link>
            <a
              href="#features"
              className="inline-flex items-center justify-center gap-2 border border-nova7-offwhite/30 text-nova7-offwhite font-semibold text-base px-8 py-3.5 rounded-xl hover:border-nova7-teal hover:text-nova7-teal transition-all"
            >
              Explore NOVA7
              <ChevronDown className="w-4 h-4" />
            </a>
          </div>

          {/* Quick stat row */}
          <div className="mt-16 grid grid-cols-2 sm:grid-cols-4 gap-6 max-w-2xl mx-auto">
            {[
              { value: '<60s',  label: 'Scan time' },
              { value: '14+',   label: 'Commodities' },
              { value: 'E0–E5', label: 'Evidence classes' },
              { value: 'JORC',  label: 'NI 43-101 ready' },
            ].map(({ value, label }) => (
              <div key={label} className="text-center">
                <div className="text-nova7-gold font-heading font-bold text-2xl">{value}</div>
                <div className="text-nova7-offwhite/60 text-xs mt-1">{label}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── TRUST BAR ── */}
      <div className="border-y border-nova7-offwhite/8 bg-nova7-navy/60 py-5 px-4">
        <div className="max-w-5xl mx-auto">
          <p className="text-nova7-offwhite/40 text-xs text-center uppercase tracking-widest mb-4 font-semibold">
            Built on real satellite data — no simulations
          </p>
          <div className="flex flex-wrap items-center justify-center gap-6 sm:gap-10">
            {[
              { label: 'Google Earth Engine', sub: 'Cloud processing' },
              { label: 'ESA Sentinel-2', sub: 'Multispectral 10m' },
              { label: 'ESA Sentinel-1 SAR', sub: 'Structural analysis' },
              { label: 'SRTM/MERIT DEM', sub: 'Topographic features' },
              { label: 'ASTER TIR', sub: 'Thermal anomaly' },
              { label: 'ESA WorldCover', sub: 'Land classification' },
            ].map(({ label, sub }) => (
              <div key={label} className="text-center">
                <div className="text-nova7-offwhite/70 font-semibold text-sm">{label}</div>
                <div className="text-nova7-offwhite/35 text-xs mt-0.5">{sub}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* ── 2. HOW IT WORKS ── */}
      <section className="bg-nova7-navy/80 py-24 px-4 border-t border-nova7-gold/10">
        <div className="max-w-6xl mx-auto text-center">
          <SectionLabel>How it works</SectionLabel>
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-4">
            Three steps to a bankable report
          </h2>
          <GoldDivider />

          <div className="mt-12 grid grid-cols-1 md:grid-cols-3 gap-8">
            {HOW_IT_WORKS.map(({ step, icon, title, desc }) => (
              <div
                key={step}
                className="relative bg-nova7-navy border border-nova7-offwhite/10 rounded-2xl p-8 text-left hover:border-nova7-gold/40 transition-colors"
              >
                <div className="text-nova7-gold/20 font-heading font-bold text-7xl absolute top-4 right-6 leading-none select-none">
                  {step}
                </div>
                <div className="bg-nova7-blue/15 text-nova7-blue rounded-xl w-14 h-14 flex items-center justify-center mb-5">
                  {icon}
                </div>
                <h3 className="font-heading font-bold text-xl text-nova7-offwhite mb-3">{title}</h3>
                <p className="text-nova7-offwhite/60 text-sm leading-relaxed">{desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── 3. KEY CAPABILITIES ── */}
      <section id="features" className="py-24 px-4 border-t border-nova7-gold/10">
        <div className="max-w-6xl mx-auto text-center">
          <SectionLabel>Platform capabilities</SectionLabel>
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-4">
            Everything a mineral project needs
          </h2>
          <GoldDivider />

          <div className="mt-12 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
            {CAPABILITIES.map(({ icon, title, desc, color }) => (
              <div
                key={title}
                className="bg-nova7-navy border border-nova7-offwhite/10 rounded-2xl p-6 text-left hover:border-nova7-gold/30 transition-colors group"
              >
                <div
                  className="w-12 h-12 rounded-xl flex items-center justify-center mb-4 transition-transform group-hover:scale-110"
                  style={{ background: `${color}18`, color }}
                >
                  {icon}
                </div>
                <h3 className="font-heading font-bold text-base text-nova7-offwhite mb-2">{title}</h3>
                <p className="text-nova7-offwhite/55 text-xs leading-relaxed">{desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── 4. COMMODITIES ── */}
      <section className="py-20 px-4 border-t border-nova7-gold/10 bg-nova7-navy/60">
        <div className="max-w-5xl mx-auto text-center">
          <SectionLabel>Supported commodities</SectionLabel>
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-4">
            From gold to rare earths
          </h2>
          <GoldDivider />

          <div className="mt-10 flex flex-wrap justify-center gap-3">
            {COMMODITIES.map((c) => (
              <span
                key={c}
                className="bg-nova7-offwhite/5 border border-nova7-offwhite/15 text-nova7-offwhite/80 text-sm px-4 py-2 rounded-full hover:border-nova7-gold/50 hover:text-nova7-gold transition-colors cursor-default"
              >
                {c}
              </span>
            ))}
            <span className="bg-nova7-gold/10 border border-nova7-gold/30 text-nova7-gold text-sm px-4 py-2 rounded-full">
              + more coming
            </span>
          </div>
        </div>
      </section>

      {/* ── 5. SCIENTIFIC METHODOLOGY ── */}
      <section id="science" className="py-24 px-4 border-t border-nova7-gold/10">
        <div className="max-w-5xl mx-auto">
          <div className="text-center mb-12">
            <SectionLabel>Scientific methodology</SectionLabel>
            <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-4">
              Honest science — no hype
            </h2>
            <GoldDivider />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-10 items-start">
            {/* Left: narrative */}
            <div className="space-y-5 text-nova7-offwhite/75 text-sm leading-relaxed">
              <p>
                NOVA7 E0 screening uses multi-spectral satellite data (Sentinel-2, Landsat) and SAR (Sentinel-1)
                to compute mineral-proxy indices — iron-oxide absorption, clay-mineral reflectance,
                silicification intensity, and topographic wetness. These are combined via a calibrated
                Multi-Criteria Decision Analysis (MCDA) model.
              </p>
              <p>
                <strong className="text-nova7-gold">What E0 is:</strong> An independent, reproducible, low-cost
                screening layer. It identifies areas worth investigating further.
              </p>
              <p>
                <strong className="text-nova7-gold">What E0 is not:</strong> A deposit discovery or a drilling
                recommendation. All E0 results carry an evidence class qualifier and must be followed by
                E1–E3 field work before any resource can be estimated.
              </p>
              <p>
                <strong className="text-nova7-gold">ML model status:</strong> An ensemble classifier (PILOT_E0)
                is under active calibration. Current ROC-AUC is being improved through additional ground-truth
                labelling. We publish calibration metrics openly on the{' '}
                <Link to="/methodology" className="text-nova7-teal hover:underline">methodology page</Link>.
              </p>
            </div>

            {/* Right: evidence class table */}
            <div className="bg-nova7-navy border border-nova7-offwhite/10 rounded-2xl overflow-hidden">
              <div className="bg-nova7-blue/15 px-5 py-3 border-b border-nova7-offwhite/10">
                <span className="text-nova7-blue font-semibold text-sm">Evidence Classes E0–E5</span>
              </div>
              <div className="divide-y divide-nova7-offwhite/5">
                {EVIDENCE_CLASSES.map(({ code, label, note }) => (
                  <div key={code} className="flex items-start gap-4 px-5 py-3">
                    <span
                      className="shrink-0 font-heading font-bold text-sm w-10 text-center rounded-md py-1"
                      style={{
                        background: code === 'E0' ? `${C.gold}22` : `${C.blue}18`,
                        color: code === 'E0' ? C.gold : C.teal,
                      }}
                    >
                      {code}
                    </span>
                    <div>
                      <div className="text-nova7-offwhite text-sm font-medium">{label}</div>
                      <div className="text-nova7-offwhite/50 text-xs mt-0.5">{note}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* ── 6. REPORTING FRAMEWORKS ── */}
      <section className="py-24 px-4 border-t border-nova7-gold/10 bg-nova7-navy/60">
        <div className="max-w-5xl mx-auto text-center">
          <SectionLabel>Reporting frameworks</SectionLabel>
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-4">
            Standards your investors recognise
          </h2>
          <GoldDivider />

          <div className="mt-12 grid grid-cols-1 md:grid-cols-3 gap-6">
            {FRAMEWORKS.map(({ name, badge, chapters, desc, icon, color }) => (
              <div
                key={name}
                className="bg-nova7-navy border border-nova7-offwhite/10 rounded-2xl p-7 text-left hover:border-nova7-gold/30 transition-colors"
              >
                <div className="flex items-start justify-between mb-4">
                  <div
                    className="w-12 h-12 rounded-xl flex items-center justify-center"
                    style={{ background: `${color}18`, color }}
                  >
                    {icon}
                  </div>
                  <span
                    className="text-xs font-semibold uppercase tracking-wide px-2.5 py-1 rounded-full"
                    style={{ background: `${color}18`, color }}
                  >
                    {badge}
                  </span>
                </div>
                <h3 className="font-heading font-bold text-lg text-nova7-offwhite mb-1">{name}</h3>
                {chapters && (
                  <div className="text-nova7-offwhite/40 text-xs mb-3">{chapters} chapters</div>
                )}
                <p className="text-nova7-offwhite/60 text-sm leading-relaxed">{desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── 7. WHO IT SERVES ── */}
      <section className="py-24 px-4 border-t border-nova7-gold/10">
        <div className="max-w-5xl mx-auto text-center">
          <SectionLabel>Who it serves</SectionLabel>
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-4">
            Built for the entire minerals value chain
          </h2>
          <GoldDivider />

          <div className="mt-12 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-5">
            {WHO_IT_SERVES.map(({ icon, label }) => (
              <div
                key={label}
                className="flex flex-col items-center gap-3 bg-nova7-navy border border-nova7-offwhite/10 rounded-2xl px-4 py-6 hover:border-nova7-teal/40 transition-colors"
              >
                <div className="bg-nova7-teal/10 text-nova7-teal w-12 h-12 rounded-full flex items-center justify-center">
                  {icon}
                </div>
                <span className="text-nova7-offwhite/80 text-xs font-medium text-center leading-tight">{label}</span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── 8. PRICING PREVIEW ── */}
      <section id="pricing" className="py-24 px-4 border-t border-nova7-gold/10 bg-nova7-navy/60">
        <div className="max-w-3xl mx-auto text-center">
          <SectionLabel>Pricing</SectionLabel>
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-4">
            Transparent pricing, no hidden costs
          </h2>
          <GoldDivider />

          <p className="text-nova7-offwhite/70 text-base leading-relaxed mb-8">
            Plans start from <span className="text-nova7-gold font-bold">$2</span> for a basic single-point scan —
            no subscription required. Full JORC / NI&nbsp;43-101 reports, enterprise bulk credits, and API access
            available on higher tiers.
          </p>

          <Link
            to="/pricing"
            className="inline-flex items-center gap-2 bg-nova7-teal text-nova7-navy font-bold px-8 py-3.5 rounded-xl hover:brightness-110 transition-all shadow-lg shadow-nova7-teal/20"
          >
            See all plans
            <ChevronRight className="w-4 h-4" />
          </Link>
        </div>
      </section>

      {/* ── 9. CTA SECTION ── */}
      <section className="py-24 px-4 border-t border-nova7-gold/10">
        <div className="max-w-4xl mx-auto text-center">
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-4">
            Ready to screen your first prospect?
          </h2>
          <p className="text-nova7-offwhite/60 text-base mb-10 max-w-xl mx-auto">
            Sign up in under 2 minutes. No credit card required for free assessment scans.
          </p>

          <div className="flex flex-col sm:flex-row gap-4 justify-center flex-wrap">
            <Link
              to="/register"
              className="inline-flex items-center justify-center gap-2 bg-nova7-gold text-nova7-navy font-bold px-8 py-3.5 rounded-xl hover:brightness-110 transition-all"
            >
              Create Account
              <ArrowRight className="w-4 h-4" />
            </Link>

            <a
              href="mailto:contact@xeltis.org"
              className="inline-flex items-center justify-center gap-2 border border-nova7-blue/50 text-nova7-blue font-semibold px-8 py-3.5 rounded-xl hover:border-nova7-blue hover:bg-nova7-blue/10 transition-all"
            >
              <Briefcase className="w-4 h-4" />
              Request Enterprise Access
            </a>

            {/* Android app — shown; verify Play Store URL before going live */}
            <a
              href="https://play.google.com/store/apps/details?id=org.xeltis.app"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center justify-center gap-2 border border-nova7-offwhite/20 text-nova7-offwhite/70 font-semibold px-8 py-3.5 rounded-xl hover:border-nova7-teal/50 hover:text-nova7-teal transition-all"
            >
              <Download className="w-4 h-4" />
              Download Android App
            </a>
          </div>
        </div>
      </section>

      {/* ── 10. FOOTER ── */}
      <footer className="border-t border-nova7-gold/10 bg-nova7-navy py-12 px-4">
        <div className="max-w-6xl mx-auto">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-10 mb-10">
            {/* Brand */}
            <div>
              <div className="flex items-center gap-2 font-heading font-bold text-xl text-nova7-gold mb-3">
                <Satellite className="w-5 h-5 text-nova7-teal" />
                XELTIS
              </div>
              <p className="text-nova7-offwhite/50 text-sm leading-relaxed">
                AI-powered mineral intelligence platform. E0 satellite screening to investor-ready reports.
              </p>
            </div>

            {/* Platform */}
            <div>
              <h4 className="font-heading font-semibold text-nova7-offwhite text-sm mb-4 uppercase tracking-wide">Platform</h4>
              <ul className="space-y-2 text-nova7-offwhite/55 text-sm">
                <li><Link to="/register" className="hover:text-nova7-gold transition-colors">Get started</Link></li>
                <li><Link to="/pricing" className="hover:text-nova7-gold transition-colors">Pricing</Link></li>
                <li><Link to="/marketplace" className="hover:text-nova7-gold transition-colors">Marketplace</Link></li>
                <li><Link to="/methodology" className="hover:text-nova7-gold transition-colors">Methodology</Link></li>
              </ul>
            </div>

            {/* Legal */}
            <div>
              <h4 className="font-heading font-semibold text-nova7-offwhite text-sm mb-4 uppercase tracking-wide">Legal</h4>
              <ul className="space-y-2 text-nova7-offwhite/55 text-sm">
                <li><Link to="/privacy-policy" className="hover:text-nova7-gold transition-colors">Privacy Policy</Link></li>
                <li><Link to="/terms-of-service" className="hover:text-nova7-gold transition-colors">Terms of Service</Link></li>
                <li><Link to="/user-data-deletion" className="hover:text-nova7-gold transition-colors">Data Deletion</Link></li>
              </ul>
            </div>

            {/* Contact */}
            <div>
              <h4 className="font-heading font-semibold text-nova7-offwhite text-sm mb-4 uppercase tracking-wide">Contact</h4>
              <ul className="space-y-2 text-nova7-offwhite/55 text-sm">
                <li>
                  <a href="mailto:contact@xeltis.org" className="hover:text-nova7-gold transition-colors">
                    contact@xeltis.org
                  </a>
                </li>
                <li>
                  <a href="mailto:support@xeltis.org" className="hover:text-nova7-gold transition-colors">
                    support@xeltis.org
                  </a>
                </li>
              </ul>
            </div>
          </div>

          <div className="border-t border-nova7-offwhite/10 pt-6 space-y-3">
            <div className="flex flex-col sm:flex-row items-center justify-between gap-4 text-nova7-offwhite/40 text-xs">
              <span>© {new Date().getFullYear()} XELTIS International. All rights reserved.</span>
              <span>NOVA7 v2.4.0 · ML Model: PILOT_E0 (calibration in progress)</span>
            </div>
            <p className="text-nova7-offwhite/30 text-xs text-center max-w-3xl mx-auto leading-relaxed">
              All outputs are E0 satellite screening and should not be used as the sole basis for investment, drilling, or operational decisions.
              Qualified Person field verification is required before resource estimation under JORC 2012 or NI 43-101.
            </p>
          </div>
        </div>
      </footer>
    </div>
  );
}
