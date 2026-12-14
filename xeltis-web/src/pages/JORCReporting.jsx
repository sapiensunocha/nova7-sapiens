import React from 'react';
import { Link } from 'react-router-dom';
import SEO from '../components/SEO';
import { FileText, Zap, CheckCircle, ArrowRight, Download, Satellite, Brain } from 'lucide-react';

const SECTIONS = [
  { num: '1', title: 'Sampling Techniques & Data', desc: 'Nature and quality of sampling, sample collection methodology, logging procedures, sub-sampling techniques.' },
  { num: '2', title: 'Reporting of Exploration Results', desc: 'Mineral occurrence and results reporting, data aggregation, reconciliation with published information.' },
  { num: '3', title: 'Estimation & Reporting of Mineral Resources', desc: 'Database integrity, site visits, geological interpretation, estimation methodology, resource classification.' },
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

export default function JORCReporting() {
  return (
    <>
      <SEO
        title="JORC Report Generator — AI JORC 2012 Exploration Reports from Satellite Data"
        description="Generate JORC 2012 compliant exploration reports from real satellite data using NOVA7. Sections 1–3 auto-populated from Google Earth Engine. E0 evidence class. Under 60 seconds. Free trial available."
        canonical="/jorc-reporting"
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
            <FileText size={14} /> JORC 2012 AI Report Generator
          </div>
          <h1 className="text-5xl font-black mb-6 leading-tight">
            JORC Reports from Satellite Data<br />
            <span className="text-[#F5C842]">Generated in Under 60 Seconds</span>
          </h1>
          <p className="text-xl text-gray-300 max-w-3xl mx-auto mb-10 leading-relaxed">
            NOVA7 generates JORC 2012 structured exploration reports directly from Google Earth Engine satellite data.
            Sections 1–3 are auto-populated with real spectral mineral indicators, evidence class disclosure,
            and AI geological interpretation. Free to try.
          </p>
          <div className="flex flex-col sm:flex-row gap-4 justify-center">
            <Link to="/register" className="bg-[#F5C842] text-black font-bold px-8 py-4 rounded-full text-lg hover:bg-yellow-300 transition-colors flex items-center justify-center gap-2">
              Generate JORC Report <ArrowRight size={18} />
            </Link>
            <Link to="/methodology" className="border border-white/20 text-white font-semibold px-8 py-4 rounded-full text-lg hover:border-white/40 transition-colors">
              Read Methodology
            </Link>
          </div>
          <p className="text-gray-500 text-sm mt-4">E0 evidence class · Sections 1–3 · Google Earth Engine data · PDF export</p>
        </section>

        {/* What is JORC */}
        <section className="bg-white/3 border-y border-white/10 py-16">
          <div className="max-w-4xl mx-auto px-6">
            <h2 className="text-3xl font-bold mb-6 text-center">What is the JORC Code?</h2>
            <div className="text-gray-300 space-y-4 leading-relaxed text-lg">
              <p>
                The <strong className="text-white">JORC Code (2012 edition)</strong> — the Joint Ore Reserves Committee Code —
                is the international standard for public reporting of exploration results, mineral resources, and ore reserves.
                It is published by the Australasian Joint Ore Reserves Committee and adopted by the Australian Securities Exchange
                (ASX), the Johannesburg Stock Exchange (JSE), and mining regulatory bodies across Africa.
              </p>
              <p>
                JORC-compliant reporting requires a <strong className="text-white">Competent Person (CP)</strong> to sign off on
                all disclosed results. The code covers three sections:
                (1) sampling techniques and data quality,
                (2) reporting of exploration results,
                and (3) estimation and reporting of mineral resources.
              </p>
              <p>
                NOVA7 automates the data collection, spectral analysis, and report structuring for JORC Sections 1–3.
                All reports are labelled <strong className="text-white">E0 — satellite screening only</strong>.
                A registered CP must review and sign before public disclosure.
              </p>
            </div>
          </div>
        </section>

        {/* Sections covered */}
        <section className="max-w-5xl mx-auto px-6 py-20">
          <h2 className="text-3xl font-bold mb-4 text-center">JORC Sections Auto-Populated by NOVA7</h2>
          <p className="text-gray-400 text-center mb-12">Real data, not templates.</p>
          <div className="grid md:grid-cols-3 gap-6">
            {SECTIONS.map(({ num, title, desc }) => (
              <div key={num} className="bg-white/5 border border-white/10 rounded-2xl p-6 hover:border-[#F5C842]/30 transition-colors">
                <div className="text-[#F5C842] font-black text-4xl mb-4">{num}</div>
                <h3 className="font-bold text-white mb-2 text-lg">{title}</h3>
                <p className="text-gray-400 text-sm leading-relaxed">{desc}</p>
              </div>
            ))}
          </div>
        </section>

        {/* How it works */}
        <section className="bg-white/3 border-y border-white/10 py-16">
          <div className="max-w-4xl mx-auto px-6">
            <h2 className="text-3xl font-bold mb-10 text-center">How NOVA7 Generates a JORC Report</h2>
            <div className="space-y-6">
              {[
                { icon: Satellite, step: '1', title: 'Satellite scan', desc: 'Enter coordinates or draw a polygon. NOVA7 queries Google Earth Engine — Sentinel-2, SAR, ASTER, DEM archives.' },
                { icon: Zap, step: '2', title: 'MCDA analysis', desc: '14 spectral indicators computed: iron oxide, silicification, SAR complexity, vegetation attenuation, hydrothermal alteration, TWI, WorldCover. MCDA produces a confidence score.' },
                { icon: Brain, step: '3', title: 'AI report generation', desc: 'Claude AI uses the spectral results to draft JORC Sections 1–3. Geological context, evidence class, and CP review requirements are explicitly disclosed.' },
                { icon: Download, step: '4', title: 'PDF export', desc: 'Download the structured JORC report as PDF. Send to your Competent Person for review before any investor or regulatory disclosure.' },
              ].map(({ icon: Icon, step, title, desc }) => (
                <div key={step} className="flex items-start gap-5">
                  <div className="flex flex-col items-center shrink-0">
                    <div className="w-10 h-10 rounded-full bg-[#F5C842] flex items-center justify-center text-black font-black">{step}</div>
                    {step !== '4' && <div className="w-px h-10 bg-[#F5C842]/30 mt-1" />}
                  </div>
                  <div className="pb-2">
                    <div className="flex items-center gap-2 mb-1">
                      <Icon className="text-[#F5C842]" size={16} />
                      <p className="font-bold text-white">{title}</p>
                    </div>
                    <p className="text-gray-400 text-sm leading-relaxed">{desc}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* FAQ */}
        <section className="max-w-4xl mx-auto px-6 py-20">
          <h2 className="text-3xl font-bold mb-10 text-center">Frequently Asked Questions</h2>
          <div className="space-y-6">
            {FAQ.map(({ q, a }) => (
              <div key={q} className="bg-white/5 border border-white/10 rounded-2xl p-6">
                <h3 className="font-bold text-white mb-3">{q}</h3>
                <p className="text-gray-400 text-sm leading-relaxed">{a}</p>
              </div>
            ))}
          </div>
        </section>

        {/* CTA */}
        <section className="bg-[#F5C842]/10 border-y border-[#F5C842]/20 py-16">
          <div className="max-w-2xl mx-auto px-6 text-center">
            <h2 className="text-3xl font-bold mb-4">Generate Your First JORC Report Free</h2>
            <p className="text-gray-400 mb-8">Free tier includes 10 satellite scans per month. E0 JORC reports included. No credit card required.</p>
            <Link to="/register" className="bg-[#F5C842] text-black font-bold px-8 py-4 rounded-full text-lg hover:bg-yellow-300 transition-colors inline-flex items-center gap-2">
              Create Free Account <ArrowRight size={18} />
            </Link>
          </div>
        </section>

        {/* Footer */}
        <footer className="border-t border-white/10 py-8 px-6 text-center text-gray-500 text-sm">
          <div className="flex flex-wrap gap-6 justify-center mb-4">
            <Link to="/methodology" className="hover:text-white transition-colors">Methodology</Link>
            <Link to="/mineral-exploration" className="hover:text-white transition-colors">Mineral Exploration Software</Link>
            <Link to="/satellite-mapping" className="hover:text-white transition-colors">Satellite Mapping</Link>
            <Link to="/pricing" className="hover:text-white transition-colors">Pricing</Link>
            <Link to="/privacy-policy" className="hover:text-white transition-colors">Privacy Policy</Link>
          </div>
          <p>© 2026 Xeltis International Ltd · NOVA7 Mineral Intelligence Platform</p>
        </footer>
      </div>
    </>
  );
}
