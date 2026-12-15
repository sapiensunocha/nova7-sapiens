import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import SEO from '../components/SEO';
import {
  Satellite, FileText, Zap, MapPin, BarChart2, Brain,
  ArrowRight, CheckCircle, ChevronDown, Shield, Database, Globe,
} from 'lucide-react';

const SCHEMA = {
  '@context': 'https://schema.org',
  '@type': 'SoftwareApplication',
  name: 'NOVA7 Mineral Exploration Software',
  applicationCategory: 'BusinessApplication',
  operatingSystem: 'Web',
  url: 'https://app.xeltis.org/mineral-exploration',
  description: 'AI-powered mineral exploration software. Satellite prospectivity mapping, JORC/NI43-101 report generation, and geological AI for geologists and mining investors.',
  offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD', availability: 'https://schema.org/InStock' },
  publisher: { '@type': 'Organization', name: 'Xeltis International Ltd', url: 'https://app.xeltis.org' },
};

const FEATURES = [
  {
    icon: Satellite, color: 'text-nova7-blue',
    title: 'Satellite Prospectivity Mapping',
    desc: 'Query Sentinel-2, Sentinel-1 SAR, Landsat, ASTER, and SRTM DEM in a single scan. 14 spectral mineral indicators scored automatically via MCDA.',
  },
  {
    icon: FileText, color: 'text-nova7-gold',
    title: 'JORC 2012 & NI 43-101 Reports',
    desc: 'AI-generated exploration reports aligned to international reporting codes. E0 satellite evidence class, ready for investor and regulatory review.',
  },
  {
    icon: Brain, color: 'text-nova7-teal',
    title: 'GeoAI Geological Assistant',
    desc: 'Ask questions about any location on Earth. Get mineralogy, structural geology context, and deposit model suggestions from an AI trained on geoscience literature.',
  },
  {
    icon: BarChart2, color: 'text-nova7-blue',
    title: 'Multi-Criteria Decision Analysis',
    desc: 'MCDA combines iron oxide, silicification, SAR complexity, vegetation indices, and hydrothermal alteration into a single prospectivity score.',
  },
  {
    icon: MapPin, color: 'text-nova7-gold',
    title: 'Field Intelligence Integration',
    desc: 'Synchronise GPS field observations, rock chip assays, and soil geochemistry with satellite E0 data. Build an evidence chain from E0 to E4.',
  },
  {
    icon: Zap, color: 'text-nova7-teal',
    title: '60-Second Screening',
    desc: 'From coordinates to mineral prospectivity score in under 60 seconds. Single point or polygon analysis up to 50 km² concession boundary.',
  },
];

const COMMODITIES = [
  'Gold', 'Copper', 'Cobalt', 'Lithium', 'Coltan', 'Iron',
  'Zinc', 'Nickel', 'Platinum', 'Diamond', 'Uranium', 'Manganese',
  'Chromite', 'Bauxite', 'Rare Earth Elements', 'Tin',
];

const EVIDENCE = [
  { code: 'E0', label: 'Satellite Screening', desc: 'All NOVA7 outputs. Independent, reproducible, global coverage.', active: true },
  { code: 'E1', label: 'Geophysics', desc: 'Airborne magnetics, gravity, EM surveys.' },
  { code: 'E2', label: 'Geochemistry', desc: 'Soil sampling, stream sediment, rock chip assays.' },
  { code: 'E3', label: 'Field Sampling', desc: 'Trench samples, channel samples, hand specimens.' },
  { code: 'E4', label: 'Drilling', desc: 'RC and diamond drill core with certified lab assays.' },
  { code: 'E5', label: 'Resource Estimate', desc: 'QP-verified JORC/NI 43-101 Mineral Resource Estimate.' },
];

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
          <Link to="/jorc-reporting" className="hover:text-nova7-gold transition-colors">JORC Reports</Link>
          <Link to="/satellite-mapping" className="hover:text-nova7-gold transition-colors">Satellite Mapping</Link>
          <Link to="/pricing" className="hover:text-nova7-gold transition-colors">Pricing</Link>
        </div>
        <div className="hidden md:flex items-center gap-3">
          <Link to="/login" className="text-nova7-offwhite text-sm hover:text-nova7-gold transition-colors px-3 py-1.5">Log in</Link>
          <Link to="/register" className="bg-nova7-gold text-nova7-navy font-semibold text-sm px-4 py-2 rounded-lg hover:brightness-110 transition-all">
            Start Free
          </Link>
        </div>
        <button className="md:hidden text-nova7-offwhite" onClick={() => setOpen(!open)} aria-label="Toggle menu">
          <ChevronDown className={`w-5 h-5 transition-transform ${open ? 'rotate-180' : ''}`} />
        </button>
      </div>
      {open && (
        <div className="md:hidden bg-nova7-navy border-t border-nova7-gold/20 px-4 pb-4 space-y-3 text-nova7-offwhite text-sm">
          <Link to="/methodology" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Methodology</Link>
          <Link to="/jorc-reporting" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>JORC Reports</Link>
          <Link to="/satellite-mapping" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Satellite Mapping</Link>
          <Link to="/pricing" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Pricing</Link>
          <Link to="/login" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Log in</Link>
          <Link to="/register" className="block w-full text-center bg-nova7-gold text-nova7-navy font-semibold px-4 py-2 rounded-lg" onClick={() => setOpen(false)}>
            Start Free
          </Link>
        </div>
      )}
    </nav>
  );
}

export default function MineralExploration() {
  return (
    <div className="bg-nova7-navy text-nova7-offwhite font-sans">
      <SEO
        title="Mineral Exploration Software — AI Satellite Prospectivity Mapping"
        description="NOVA7 is mineral exploration software that screens any prospect via satellite in 60 seconds. Iron oxide, silicification, SAR structural indicators. JORC 2012 and NI 43-101 AI reports. 16+ commodities. Free to try."
        canonical="/mineral-exploration"
      />
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(SCHEMA) }} />
      <NavBar />

      {/* Hero */}
      <section className="relative min-h-[80vh] flex flex-col items-center justify-center text-center px-4 pt-24 pb-20 overflow-hidden">
        <div className="absolute inset-0 pointer-events-none" style={{
          background: `radial-gradient(ellipse 80% 60% at 50% 10%, rgba(58,123,213,0.18) 0%, transparent 70%),
                       radial-gradient(ellipse 60% 40% at 80% 80%, rgba(0,230,180,0.08) 0%, transparent 60%)`,
        }} />
        <div className="absolute inset-0 pointer-events-none opacity-5" style={{
          backgroundImage: `linear-gradient(rgba(255,255,255,0.3) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,0.3) 1px, transparent 1px)`,
          backgroundSize: '60px 60px',
        }} />
        <div className="relative z-10 max-w-4xl mx-auto">
          <div className="inline-flex items-center gap-2 bg-nova7-blue/20 border border-nova7-blue/40 text-nova7-blue text-xs font-semibold uppercase tracking-widest px-4 py-1.5 rounded-full mb-8">
            <Satellite className="w-3.5 h-3.5" /> AI Mineral Exploration Software
          </div>
          <h1 className="font-heading text-4xl sm:text-5xl lg:text-6xl font-bold leading-tight mb-6">
            Screen Any Mineral Prospect<br />
            <span className="text-nova7-gold">From Orbit in 60 Seconds</span>
          </h1>
          <p className="text-lg sm:text-xl text-nova7-offwhite/80 max-w-2xl mx-auto mb-10 leading-relaxed">
            NOVA7 is mineral exploration software powered by satellite remote sensing and machine learning.
            Geologists and mining companies use it to identify high-priority targets, generate JORC and NI 43-101
            reports, and reduce field campaign costs by 70%.
          </p>
          <div className="flex flex-col sm:flex-row gap-4 justify-center">
            <Link to="/register" className="inline-flex items-center justify-center gap-2 bg-nova7-gold text-nova7-navy font-bold text-base px-8 py-3.5 rounded-xl hover:brightness-110 transition-all shadow-lg shadow-nova7-gold/20">
              Start Free Assessment <ArrowRight className="w-4 h-4" />
            </Link>
            <Link to="/methodology" className="inline-flex items-center justify-center gap-2 border border-nova7-offwhite/30 text-nova7-offwhite font-semibold text-base px-8 py-3.5 rounded-xl hover:border-nova7-teal hover:text-nova7-teal transition-all">
              Read Methodology
            </Link>
          </div>
          <div className="mt-14 grid grid-cols-2 sm:grid-cols-4 gap-6 max-w-2xl mx-auto">
            {[
              { value: '<60s', label: 'Scan time' },
              { value: '14+', label: 'Spectral indicators' },
              { value: 'E0–E5', label: 'Evidence classes' },
              { value: '16+', label: 'Commodities' },
            ].map(({ value, label }) => (
              <div key={label} className="text-center">
                <div className="text-nova7-gold font-heading font-bold text-2xl">{value}</div>
                <div className="text-nova7-offwhite/60 text-xs mt-1">{label}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* What is mineral exploration software */}
      <section className="border-y border-nova7-offwhite/8 bg-nova7-navy/60 py-20 px-4">
        <div className="max-w-4xl mx-auto">
          <span className="inline-block text-nova7-teal text-xs font-semibold uppercase tracking-widest mb-3">Foundation</span>
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-8">What is Mineral Exploration Software?</h2>
          <div className="text-nova7-offwhite/80 space-y-5 leading-relaxed text-lg">
            <p>
              Mineral exploration software helps geologists, mining companies, and investors identify, evaluate,
              and report on mineral deposits. Traditional exploration requires months of field work, costly geophysical
              surveys, and laboratory assays before any conclusion can be drawn.
            </p>
            <p>
              Modern AI-powered mineral exploration software like NOVA7 adds a critical first stage:{' '}
              <strong className="text-nova7-gold">E0 satellite screening</strong>.
              By querying satellite archives (Sentinel-2, SAR, Landsat, ASTER), the platform computes spectral mineral
              indicators in seconds, letting geologists prioritise which areas deserve ground investigation.
            </p>
            <p>
              NOVA7 is not a substitute for field work — it is an evidence layer that makes field work more efficient.
              All outputs are explicitly labelled E0 (satellite only) and feed into the evidence chain:{' '}
              <strong className="text-nova7-offwhite">E0 → E1 geophysics → E2 geochemistry → E3 field sampling → E4 drilling → E5 resource estimate</strong>.
            </p>
          </div>
        </div>
      </section>

      {/* Features */}
      <section className="max-w-6xl mx-auto px-4 py-20">
        <div className="text-center mb-14">
          <span className="inline-block text-nova7-teal text-xs font-semibold uppercase tracking-widest mb-3">Platform</span>
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-3">Platform Capabilities</h2>
          <p className="text-nova7-offwhite/60 max-w-xl mx-auto">Everything a modern mineral exploration workflow needs.</p>
        </div>
        <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-6">
          {FEATURES.map(({ icon: Icon, color, title, desc }) => (
            <div key={title} className="bg-white/4 border border-nova7-offwhite/10 rounded-2xl p-6 hover:border-nova7-gold/30 transition-colors">
              <Icon className={`${color} mb-4`} size={24} />
              <h3 className="font-heading font-bold text-nova7-offwhite mb-2 text-lg">{title}</h3>
              <p className="text-nova7-offwhite/60 text-sm leading-relaxed">{desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Commodities */}
      <section className="border-y border-nova7-offwhite/8 bg-nova7-navy/60 py-16 px-4">
        <div className="max-w-4xl mx-auto text-center">
          <span className="inline-block text-nova7-teal text-xs font-semibold uppercase tracking-widest mb-3">Coverage</span>
          <h2 className="font-heading text-3xl font-bold text-nova7-offwhite mb-3">16+ Commodities Supported</h2>
          <p className="text-nova7-offwhite/60 mb-10">NOVA7 optimises spectral indicator weights per target commodity.</p>
          <div className="flex flex-wrap gap-3 justify-center">
            {COMMODITIES.map(c => (
              <span key={c} className="bg-white/5 border border-nova7-offwhite/10 text-nova7-offwhite text-sm px-4 py-2 rounded-full hover:border-nova7-gold/40 transition-colors">
                {c}
              </span>
            ))}
          </div>
        </div>
      </section>

      {/* Evidence framework */}
      <section className="max-w-4xl mx-auto px-4 py-20">
        <div className="text-center mb-10">
          <span className="inline-block text-nova7-teal text-xs font-semibold uppercase tracking-widest mb-3">Science</span>
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-3">The Evidence Framework</h2>
          <p className="text-nova7-offwhite/60">NOVA7 sits at E0 — the starting point of any rigorous exploration programme.</p>
        </div>
        <div className="space-y-3">
          {EVIDENCE.map(({ code, label, desc, active }) => (
            <div key={code} className={`flex items-start gap-4 p-4 rounded-xl border transition-colors ${active ? 'bg-nova7-gold/10 border-nova7-gold/40' : 'bg-white/3 border-nova7-offwhite/10'}`}>
              <span className={`font-heading font-black text-sm px-2 py-1 rounded-lg shrink-0 ${active ? 'bg-nova7-gold text-nova7-navy' : 'bg-white/10 text-nova7-offwhite/50'}`}>{code}</span>
              <div>
                <p className={`font-semibold text-sm ${active ? 'text-nova7-gold' : 'text-nova7-offwhite'}`}>{label}</p>
                <p className="text-nova7-offwhite/50 text-sm mt-0.5">{desc}</p>
              </div>
              {active && <CheckCircle size={16} className="text-nova7-gold ml-auto shrink-0 mt-0.5" />}
            </div>
          ))}
        </div>
      </section>

      {/* CTA */}
      <section className="bg-nova7-gold/10 border-y border-nova7-gold/20 py-16 px-4">
        <div className="max-w-2xl mx-auto text-center">
          <h2 className="font-heading text-3xl font-bold text-nova7-offwhite mb-4">Start Screening Mineral Prospects Today</h2>
          <p className="text-nova7-offwhite/60 mb-8">Free tier includes 10 satellite scans per month. No credit card required.</p>
          <Link to="/register" className="inline-flex items-center gap-2 bg-nova7-gold text-nova7-navy font-bold px-8 py-3.5 rounded-xl hover:brightness-110 transition-all shadow-lg shadow-nova7-gold/20 text-base">
            Create Free Account <ArrowRight size={18} />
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
          <Link to="/jorc-reporting" className="hover:text-nova7-gold transition-colors">JORC Reporting</Link>
          <Link to="/satellite-mapping" className="hover:text-nova7-gold transition-colors">Satellite Mapping</Link>
          <Link to="/pricing" className="hover:text-nova7-gold transition-colors">Pricing</Link>
          <Link to="/privacy-policy" className="hover:text-nova7-gold transition-colors">Privacy Policy</Link>
        </div>
        <p>© 2026 Xeltis International Ltd · NOVA7 Mineral Intelligence Platform</p>
      </footer>
    </div>
  );
}
