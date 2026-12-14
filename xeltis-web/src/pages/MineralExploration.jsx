import React from 'react';
import { Link } from 'react-router-dom';
import SEO from '../components/SEO';
import { Satellite, FileText, Zap, MapPin, BarChart2, Brain, ArrowRight, CheckCircle } from 'lucide-react';

const FEATURES = [
  {
    icon: Satellite,
    title: 'Satellite Prospectivity Mapping',
    desc: 'Query Sentinel-2, Sentinel-1 SAR, Landsat, ASTER, and SRTM DEM in a single API call. 14 spectral mineral indicators scored automatically via MCDA.',
  },
  {
    icon: FileText,
    title: 'JORC 2012 & NI 43-101 Reports',
    desc: 'AI-generated exploration reports aligned to international reporting codes. E0 satellite evidence class, ready for investor and regulatory review.',
  },
  {
    icon: Brain,
    title: 'GeoAI Geological Assistant',
    desc: 'Ask questions about any location on Earth. Get mineralogy, structural geology context, and deposit model suggestions from an AI trained on geoscience literature.',
  },
  {
    icon: BarChart2,
    title: 'Multi-Criteria Decision Analysis',
    desc: 'MCDA combines iron oxide, silicification, SAR complexity, vegetation indices, and hydrothermal alteration into a single prospectivity score with confidence rating.',
  },
  {
    icon: MapPin,
    title: 'Field Intelligence Integration',
    desc: 'Synchronise GPS field observations, rock chip assays, and soil geochemistry with satellite E0 data. Build an evidence chain from E0 to E4.',
  },
  {
    icon: Zap,
    title: '60-Second Screening',
    desc: 'From coordinates to mineral prospectivity score in under 60 seconds. Single point or polygon analysis. 50 km² concession boundary support.',
  },
];

const COMMODITIES = [
  'Gold', 'Copper', 'Cobalt', 'Lithium', 'Coltan', 'Iron',
  'Zinc', 'Nickel', 'Platinum', 'Diamond', 'Uranium', 'Manganese',
  'Chromite', 'Bauxite', 'Rare Earth Elements', 'Tin',
];

const SCHEMA = {
  '@context': 'https://schema.org',
  '@type': 'SoftwareApplication',
  name: 'NOVA7 Mineral Exploration Software',
  applicationCategory: 'BusinessApplication',
  operatingSystem: 'Web',
  url: 'https://app.xeltis.org/mineral-exploration',
  description: 'AI-powered mineral exploration software. Satellite prospectivity mapping, JORC/NI43-101 report generation, and geological AI for geologists and mining investors.',
  offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD', availability: 'https://schema.org/InStock' },
  featureList: 'Satellite mineral mapping, JORC report generation, NI 43-101 reports, MCDA prospectivity scoring, GeoAI geological assistant, field intelligence',
  publisher: { '@type': 'Organization', name: 'Xeltis International Ltd', url: 'https://app.xeltis.org' },
};

export default function MineralExploration() {
  return (
    <>
      <SEO
        title="Mineral Exploration Software — AI Satellite Prospectivity Mapping"
        description="NOVA7 is mineral exploration software that screens any prospect via satellite in 60 seconds. Iron oxide, silicification, SAR structural indicators. JORC 2012 and NI 43-101 AI reports. 16+ commodities. Free to try."
        canonical="/mineral-exploration"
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
            <Satellite size={14} /> AI Mineral Exploration Software
          </div>
          <h1 className="text-5xl font-black mb-6 leading-tight">
            Screen Any Mineral Prospect<br />
            <span className="text-[#F5C842]">From Orbit in 60 Seconds</span>
          </h1>
          <p className="text-xl text-gray-300 max-w-3xl mx-auto mb-10 leading-relaxed">
            NOVA7 is mineral exploration software powered by satellite remote sensing and machine learning.
            Geologists and mining companies use it to identify high-priority targets, generate JORC and NI 43-101
            exploration reports, and reduce field campaign costs by 70%.
          </p>
          <div className="flex flex-col sm:flex-row gap-4 justify-center">
            <Link to="/register" className="bg-[#F5C842] text-black font-bold px-8 py-4 rounded-full text-lg hover:bg-yellow-300 transition-colors flex items-center justify-center gap-2">
              Start Free <ArrowRight size={18} />
            </Link>
            <Link to="/methodology" className="border border-white/20 text-white font-semibold px-8 py-4 rounded-full text-lg hover:border-white/40 transition-colors">
              Read Methodology
            </Link>
          </div>
          <p className="text-gray-500 text-sm mt-4">No credit card required · E0 evidence class · 14 spectral indicators</p>
        </section>

        {/* What is mineral exploration software */}
        <section className="bg-white/3 border-y border-white/10 py-16">
          <div className="max-w-4xl mx-auto px-6">
            <h2 className="text-3xl font-bold mb-6 text-center">What is Mineral Exploration Software?</h2>
            <div className="text-gray-300 space-y-4 leading-relaxed text-lg">
              <p>
                Mineral exploration software helps geologists, mining companies, and investors identify, evaluate,
                and report on mineral deposits. Traditional exploration requires months of field work, costly geophysical
                surveys, and laboratory assays before any conclusion can be drawn.
              </p>
              <p>
                Modern AI-powered mineral exploration software like NOVA7 adds a critical first stage: <strong className="text-white">E0 satellite screening</strong>.
                By querying satellite archives (Sentinel-2, SAR, Landsat, ASTER), the platform computes spectral mineral
                indicators in seconds, letting geologists prioritise which areas deserve ground investigation.
              </p>
              <p>
                NOVA7 is not a substitute for field work — it is an evidence layer that makes field work more efficient.
                All outputs are explicitly labelled E0 (satellite only) and feed into the evidence chain: E0 → E1 geophysics
                → E2 geochemistry → E3 field sampling → E4 drilling → E5 resource estimate.
              </p>
            </div>
          </div>
        </section>

        {/* Features */}
        <section className="max-w-5xl mx-auto px-6 py-20">
          <h2 className="text-3xl font-bold mb-4 text-center">Platform Capabilities</h2>
          <p className="text-gray-400 text-center mb-12">Everything a modern mineral exploration workflow needs.</p>
          <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-6">
            {FEATURES.map(({ icon: Icon, title, desc }) => (
              <div key={title} className="bg-white/5 border border-white/10 rounded-2xl p-6 hover:border-[#F5C842]/30 transition-colors">
                <Icon className="text-[#F5C842] mb-4" size={24} />
                <h3 className="font-bold text-white mb-2">{title}</h3>
                <p className="text-gray-400 text-sm leading-relaxed">{desc}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Commodities */}
        <section className="bg-white/3 border-y border-white/10 py-16">
          <div className="max-w-4xl mx-auto px-6 text-center">
            <h2 className="text-3xl font-bold mb-4">16+ Commodities Supported</h2>
            <p className="text-gray-400 mb-8">NOVA7 optimises spectral indicator weights per target commodity.</p>
            <div className="flex flex-wrap gap-3 justify-center">
              {COMMODITIES.map(c => (
                <span key={c} className="bg-white/5 border border-white/10 text-white text-sm px-4 py-2 rounded-full">{c}</span>
              ))}
            </div>
          </div>
        </section>

        {/* Evidence framework */}
        <section className="max-w-4xl mx-auto px-6 py-20">
          <h2 className="text-3xl font-bold mb-6 text-center">The Evidence Framework</h2>
          <p className="text-gray-400 text-center mb-10">NOVA7 sits at E0 — the starting point of any rigorous exploration programme.</p>
          <div className="space-y-3">
            {[
              { code: 'E0', label: 'Satellite Screening', desc: 'All NOVA7 outputs. Independent, reproducible, global coverage.', active: true },
              { code: 'E1', label: 'Geophysics', desc: 'Airborne magnetics, gravity, EM surveys.' },
              { code: 'E2', label: 'Geochemistry', desc: 'Soil sampling, stream sediment, rock chip assays.' },
              { code: 'E3', label: 'Field Sampling', desc: 'Trench samples, channel samples, hand specimens.' },
              { code: 'E4', label: 'Drilling', desc: 'RC and diamond drill core with certified lab assays.' },
              { code: 'E5', label: 'Resource Estimate', desc: 'QP-verified JORC/NI 43-101 Mineral Resource Estimate.' },
            ].map(({ code, label, desc, active }) => (
              <div key={code} className={`flex items-start gap-4 p-4 rounded-xl border ${active ? 'bg-[#F5C842]/10 border-[#F5C842]/40' : 'bg-white/3 border-white/10'}`}>
                <span className={`font-black text-sm px-2 py-1 rounded-lg shrink-0 ${active ? 'bg-[#F5C842] text-black' : 'bg-white/10 text-gray-400'}`}>{code}</span>
                <div>
                  <p className={`font-semibold text-sm ${active ? 'text-[#F5C842]' : 'text-white'}`}>{label}</p>
                  <p className="text-gray-400 text-sm mt-0.5">{desc}</p>
                </div>
                {active && <CheckCircle size={16} className="text-[#F5C842] ml-auto shrink-0 mt-0.5" />}
              </div>
            ))}
          </div>
        </section>

        {/* CTA */}
        <section className="bg-[#F5C842]/10 border-y border-[#F5C842]/20 py-16">
          <div className="max-w-2xl mx-auto px-6 text-center">
            <h2 className="text-3xl font-bold mb-4">Start Screening Mineral Prospects Today</h2>
            <p className="text-gray-400 mb-8">Free tier includes 10 satellite scans per month. No credit card required.</p>
            <Link to="/register" className="bg-[#F5C842] text-black font-bold px-8 py-4 rounded-full text-lg hover:bg-yellow-300 transition-colors inline-flex items-center gap-2">
              Create Free Account <ArrowRight size={18} />
            </Link>
          </div>
        </section>

        {/* Footer */}
        <footer className="border-t border-white/10 py-8 px-6 text-center text-gray-500 text-sm">
          <div className="flex flex-wrap gap-6 justify-center mb-4">
            <Link to="/methodology" className="hover:text-white transition-colors">Methodology</Link>
            <Link to="/jorc-reporting" className="hover:text-white transition-colors">JORC Reporting</Link>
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
