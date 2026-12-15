import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import SEO from '../components/SEO';
import { FileText, Zap, ArrowRight, Download, Satellite, Brain, ChevronDown, Shield, CheckCircle } from 'lucide-react';

const SECTIONS = [
  { num: '1', title: 'Sampling Techniques & Data', desc: 'Nature and quality of sampling, sample collection methodology, logging procedures, sub-sampling techniques and sample preparation.' },
  { num: '2', title: 'Reporting of Exploration Results', desc: 'Mineral occurrence and results reporting, data aggregation, reconciliation with published information and reporting standards.' },
  { num: '3', title: 'Estimation & Reporting of Mineral Resources', desc: 'Database integrity, site visits, geological interpretation, estimation methodology and resource classification criteria.' },
];

const FAQ = [
  {
    q: 'What is a JORC report?',
    a: 'A JORC report is an exploration or resource report produced in compliance with the Joint Ore Reserves Committee Code (JORC Code 2012). It is the reporting standard used in Australia, South Africa, and throughout Africa for disclosing mineral exploration results and resource estimates to investors and regulators.',
  },
  {
    q: 'Can AI generate a JORC compliant report?',
    a: 'AI tools like NOVA7 can generate JORC-structured draft reports from real satellite data. These drafts are E0 evidence class — satellite screening only. A Qualified Person (QP) or Competent Person (CP) must review, sign, and take responsibility for any JORC report before it is used for public disclosure or investment decisions.',
  },
  {
    q: 'What data does NOVA7 use to generate JORC reports?',
    a: 'NOVA7 uses Google Earth Engine satellite archives: Sentinel-2 multispectral imagery, Sentinel-1 SAR, Landsat 8/9, ASTER thermal, SRTM DEM, MERIT Hydro, and WorldCover land cover. 14 spectral indicators are computed and combined via MCDA to produce the exploration results reported in Section 1.',
  },
  {
    q: 'What is the E0 evidence class?',
    a: 'E0 means the exploration evidence is based solely on satellite remote sensing — no field work, no drilling. E0 is the first layer in the evidence chain (E0 → E1 → E2 → E3 → E4 → E5). NOVA7 outputs are always clearly labelled E0 and must be followed by field-verified evidence before formal resource classification.',
  },
  {
    q: 'How long does NOVA7 take to generate a JORC report?',
    a: 'Under 60 seconds for a single point scan, under 2 minutes for a polygon scan covering up to 50 km². The AI report generation (Sections 1–3) adds another 30–60 seconds after the scan completes.',
  },
];

const SCHEMA = {
  '@context': 'https://schema.org',
  '@type': 'FAQPage',
  mainEntity: FAQ.map(({ q, a }) => ({
    '@type': 'Question',
    name: q,
    acceptedAnswer: { '@type': 'Answer', text: a },
  })),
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
          <Link to="/satellite-mapping" className="hover:text-nova7-gold transition-colors">Satellite Mapping</Link>
          <Link to="/pricing" className="hover:text-nova7-gold transition-colors">Pricing</Link>
        </div>
        <div className="hidden md:flex items-center gap-3">
          <Link to="/login" className="text-nova7-offwhite text-sm hover:text-nova7-gold transition-colors px-3 py-1.5">Log in</Link>
          <Link to="/register" className="bg-nova7-gold text-nova7-navy font-semibold text-sm px-4 py-2 rounded-lg hover:brightness-110 transition-all">
            Try Free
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
          <Link to="/satellite-mapping" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Satellite Mapping</Link>
          <Link to="/pricing" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Pricing</Link>
          <Link to="/login" className="block py-2 hover:text-nova7-gold" onClick={() => setOpen(false)}>Log in</Link>
          <Link to="/register" className="block w-full text-center bg-nova7-gold text-nova7-navy font-semibold px-4 py-2 rounded-lg" onClick={() => setOpen(false)}>
            Try Free
          </Link>
        </div>
      )}
    </nav>
  );
}

export default function JORCReporting() {
  return (
    <div className="bg-nova7-navy text-nova7-offwhite font-sans">
      <SEO
        title="JORC Report Generator — AI JORC 2012 Exploration Reports from Satellite Data"
        description="Generate JORC 2012 compliant exploration reports from real satellite data using NOVA7. Sections 1–3 auto-populated from Google Earth Engine. E0 evidence class. Under 60 seconds. Free trial available."
        canonical="/jorc-reporting"
      />
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(SCHEMA) }} />
      <NavBar />

      {/* Hero */}
      <section className="relative min-h-[80vh] flex flex-col items-center justify-center text-center px-4 pt-24 pb-20 overflow-hidden">
        <div className="absolute inset-0 pointer-events-none" style={{
          background: `radial-gradient(ellipse 80% 60% at 50% 10%, rgba(245,200,66,0.1) 0%, transparent 70%),
                       radial-gradient(ellipse 60% 40% at 20% 80%, rgba(58,123,213,0.08) 0%, transparent 60%)`,
        }} />
        <div className="absolute inset-0 pointer-events-none opacity-5" style={{
          backgroundImage: `linear-gradient(rgba(255,255,255,0.3) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,0.3) 1px, transparent 1px)`,
          backgroundSize: '60px 60px',
        }} />
        <div className="relative z-10 max-w-4xl mx-auto">
          <div className="inline-flex items-center gap-2 bg-nova7-gold/10 border border-nova7-gold/30 text-nova7-gold text-xs font-semibold uppercase tracking-widest px-4 py-1.5 rounded-full mb-8">
            <FileText className="w-3.5 h-3.5" /> JORC 2012 AI Report Generator
          </div>
          <h1 className="font-heading text-4xl sm:text-5xl lg:text-6xl font-bold leading-tight mb-6">
            JORC Reports from Satellite Data<br />
            <span className="text-nova7-gold">Generated in Under 60 Seconds</span>
          </h1>
          <p className="text-lg sm:text-xl text-nova7-offwhite/80 max-w-2xl mx-auto mb-10 leading-relaxed">
            NOVA7 generates JORC 2012 structured exploration reports directly from Google Earth Engine satellite data.
            Sections 1–3 are auto-populated with real spectral mineral indicators, evidence class disclosure,
            and AI geological interpretation.
          </p>
          <div className="flex flex-col sm:flex-row gap-4 justify-center">
            <Link to="/register" className="inline-flex items-center justify-center gap-2 bg-nova7-gold text-nova7-navy font-bold text-base px-8 py-3.5 rounded-xl hover:brightness-110 transition-all shadow-lg shadow-nova7-gold/20">
              Generate JORC Report <ArrowRight className="w-4 h-4" />
            </Link>
            <Link to="/methodology" className="inline-flex items-center justify-center gap-2 border border-nova7-offwhite/30 text-nova7-offwhite font-semibold text-base px-8 py-3.5 rounded-xl hover:border-nova7-teal hover:text-nova7-teal transition-all">
              Read Methodology
            </Link>
          </div>
          <p className="text-nova7-offwhite/40 text-sm mt-6">E0 evidence class · Sections 1–3 · Google Earth Engine · PDF export</p>
        </div>
      </section>

      {/* What is JORC */}
      <section className="border-y border-nova7-offwhite/8 bg-nova7-navy/60 py-20 px-4">
        <div className="max-w-4xl mx-auto">
          <span className="inline-block text-nova7-teal text-xs font-semibold uppercase tracking-widest mb-3">Standard</span>
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-8">What is the JORC Code?</h2>
          <div className="text-nova7-offwhite/80 space-y-5 leading-relaxed text-lg">
            <p>
              The <strong className="text-nova7-gold">JORC Code (2012 edition)</strong> — the Joint Ore Reserves Committee Code —
              is the international standard for public reporting of exploration results, mineral resources, and ore reserves.
              It is published by the Australasian Joint Ore Reserves Committee and adopted by the Australian Securities Exchange
              (ASX), the Johannesburg Stock Exchange (JSE), and mining regulatory bodies across Africa.
            </p>
            <p>
              JORC-compliant reporting requires a <strong className="text-nova7-offwhite">Competent Person (CP)</strong> to sign off on
              all disclosed results. The code covers three sections:
              (1) sampling techniques and data quality,
              (2) reporting of exploration results,
              and (3) estimation and reporting of mineral resources.
            </p>
            <p>
              NOVA7 automates the data collection, spectral analysis, and report structuring for JORC Sections 1–3.
              All reports are labelled <strong className="text-nova7-gold">E0 — satellite screening only</strong>.
              A registered CP must review and sign before public disclosure.
            </p>
          </div>
        </div>
      </section>

      {/* Sections */}
      <section className="max-w-6xl mx-auto px-4 py-20">
        <div className="text-center mb-14">
          <span className="inline-block text-nova7-teal text-xs font-semibold uppercase tracking-widest mb-3">Coverage</span>
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite mb-3">JORC Sections Auto-Populated by NOVA7</h2>
          <p className="text-nova7-offwhite/60">Real satellite data, not templates.</p>
        </div>
        <div className="grid md:grid-cols-3 gap-6">
          {SECTIONS.map(({ num, title, desc }) => (
            <div key={num} className="bg-white/4 border border-nova7-offwhite/10 rounded-2xl p-7 hover:border-nova7-gold/30 transition-colors">
              <div className="font-heading text-nova7-gold font-black text-5xl mb-5">{num}</div>
              <h3 className="font-heading font-bold text-nova7-offwhite mb-3 text-lg">{title}</h3>
              <p className="text-nova7-offwhite/60 text-sm leading-relaxed">{desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* How it works */}
      <section className="border-y border-nova7-offwhite/8 bg-nova7-navy/60 py-20 px-4">
        <div className="max-w-4xl mx-auto">
          <div className="text-center mb-12">
            <span className="inline-block text-nova7-teal text-xs font-semibold uppercase tracking-widest mb-3">Process</span>
            <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite">How NOVA7 Generates a JORC Report</h2>
          </div>
          <div className="space-y-6">
            {[
              { icon: Satellite, step: '01', title: 'Satellite scan', desc: 'Enter coordinates or draw a polygon. NOVA7 queries Google Earth Engine — Sentinel-2, SAR, ASTER, DEM archives in a single call.' },
              { icon: Zap, step: '02', title: 'MCDA analysis', desc: '14 spectral indicators computed: iron oxide, silicification, SAR complexity, vegetation attenuation, hydrothermal alteration, TWI, WorldCover. MCDA produces a confidence score.' },
              { icon: Brain, step: '03', title: 'AI report generation', desc: 'Claude AI uses the spectral results to draft JORC Sections 1–3. Geological context, evidence class, and CP review requirements are explicitly disclosed.' },
              { icon: Download, step: '04', title: 'PDF export', desc: 'Download the structured JORC report as PDF. Send to your Competent Person for review before any investor or regulatory disclosure.' },
            ].map(({ icon: Icon, step, title, desc }, i, arr) => (
              <div key={step} className="flex items-start gap-5">
                <div className="flex flex-col items-center shrink-0">
                  <div className="w-10 h-10 rounded-full bg-nova7-gold flex items-center justify-center text-nova7-navy font-heading font-black text-sm">{step}</div>
                  {i < arr.length - 1 && <div className="w-px h-10 bg-nova7-gold/30 mt-1" />}
                </div>
                <div className="pb-2">
                  <div className="flex items-center gap-2 mb-1">
                    <Icon className="text-nova7-gold" size={16} />
                    <p className="font-heading font-bold text-nova7-offwhite">{title}</p>
                  </div>
                  <p className="text-nova7-offwhite/60 text-sm leading-relaxed">{desc}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* FAQ */}
      <section className="max-w-4xl mx-auto px-4 py-20">
        <div className="text-center mb-12">
          <span className="inline-block text-nova7-teal text-xs font-semibold uppercase tracking-widest mb-3">FAQ</span>
          <h2 className="font-heading text-3xl sm:text-4xl font-bold text-nova7-offwhite">Frequently Asked Questions</h2>
        </div>
        <div className="space-y-5">
          {FAQ.map(({ q, a }) => (
            <div key={q} className="bg-white/4 border border-nova7-offwhite/10 rounded-2xl p-6 hover:border-nova7-gold/20 transition-colors">
              <h3 className="font-heading font-bold text-nova7-offwhite mb-3">{q}</h3>
              <p className="text-nova7-offwhite/60 text-sm leading-relaxed">{a}</p>
            </div>
          ))}
        </div>
      </section>

      {/* CTA */}
      <section className="bg-nova7-gold/10 border-y border-nova7-gold/20 py-16 px-4">
        <div className="max-w-2xl mx-auto text-center">
          <h2 className="font-heading text-3xl font-bold text-nova7-offwhite mb-4">Generate Your First JORC Report Free</h2>
          <p className="text-nova7-offwhite/60 mb-8">Free tier includes 10 satellite scans per month. E0 JORC reports included. No credit card required.</p>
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
          <Link to="/mineral-exploration" className="hover:text-nova7-gold transition-colors">Mineral Exploration</Link>
          <Link to="/satellite-mapping" className="hover:text-nova7-gold transition-colors">Satellite Mapping</Link>
          <Link to="/pricing" className="hover:text-nova7-gold transition-colors">Pricing</Link>
          <Link to="/privacy-policy" className="hover:text-nova7-gold transition-colors">Privacy Policy</Link>
        </div>
        <p>© 2026 Xeltis International Ltd · NOVA7 Mineral Intelligence Platform</p>
      </footer>
    </div>
  );
}
