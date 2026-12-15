import React from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, ChevronRight, Satellite, Brain, Shield, MapPin, Cpu, TrendingUp, FileText, Globe2 } from 'lucide-react';
import EnterpriseNav from '../../components/enterprise/EnterpriseNav';

const CAPABILITIES = [
  { icon: Satellite, title: 'Mineral Prospectivity',      desc: 'Satellite-derived spectral indices and geological proxies for preliminary mineral assessment across any geography.' },
  { icon: Brain,     title: 'AI-Assisted Analysis',        desc: 'Machine learning models supporting information synthesis across spectral, geological and field data sources.' },
  { icon: Globe2,    title: 'Geospatial Intelligence',     desc: 'Multi-source Earth observation and spatial analysis for natural resources understanding.' },
  { icon: MapPin,    title: 'Field Intelligence',          desc: 'Collection, management and integration of field observations and instrument data.' },
  { icon: Cpu,       title: 'Digital Twin Visualisation',  desc: 'Three-dimensional spatial data integration connecting geological and operational information.' },
  { icon: Shield,    title: 'Evidence Management',         desc: 'Structured assessment records with traceable evidence supporting professional reporting.' },
  { icon: FileText,  title: 'Reporting Workflows',         desc: 'Structured reporting tools supporting JORC, NI 43-101 documentation and professional review.' },
  { icon: TrendingUp,title: 'Investment Intelligence',     desc: 'Commodity screening, mineral asset assessment and investment-oriented workflows.' },
];

export default function Nova7Page() {
  return (
    <div className="bg-white font-body text-corp-text">
      <div className="fixed top-0 left-0 right-0 z-40">
        <EnterpriseNav />
      </div>
      <div className="h-[72px]" aria-hidden="true" />

      {/* Hero */}
      <section className="bg-corp-navy py-24 px-6" aria-labelledby="nova7-hero-h">
        <div className="max-w-editorial mx-auto grid grid-cols-1 lg:grid-cols-2 gap-12 items-center">
          <div>
            <span className="inline-block text-xs font-semibold uppercase tracking-widest text-nova7-gold mb-3">Flagship Platform</span>
            <h1 id="nova7-hero-h" className="font-heading font-black text-display text-white mb-6 leading-none">NOVA7</h1>
            <p className="text-xl text-white/70 leading-relaxed mb-8">
              The integrated mineral intelligence platform connecting exploration data, geospatial analysis,
              field observations and professional assessment workflows.
            </p>
            <div className="flex flex-wrap gap-4">
              <Link to="/register" className="inline-flex items-center gap-2 px-7 py-3.5 bg-nova7-gold text-corp-navy font-bold rounded-lg hover:brightness-110 transition-all">
                Start Exploring <ArrowRight className="w-4 h-4" />
              </Link>
              <Link to="/demo" className="inline-flex items-center gap-2 px-7 py-3.5 border border-white/30 text-white font-semibold rounded-lg hover:bg-white/10 transition-all">
                Request a Demo
              </Link>
            </div>
          </div>
          <div className="rounded-2xl overflow-hidden border border-white/10 shadow-2xl bg-corp-navy-800">
            <div className="bg-corp-navy-700 px-4 py-2.5 flex items-center gap-2 border-b border-white/10">
              <div className="w-2.5 h-2.5 rounded-full bg-red-500/70" />
              <div className="w-2.5 h-2.5 rounded-full bg-yellow-500/70" />
              <div className="w-2.5 h-2.5 rounded-full bg-green-500/70" />
              <span className="ml-3 text-xs text-white/35 font-mono">NOVA7 Platform</span>
            </div>
            <img src="/deck-assets/img_01.png" alt="NOVA7 platform interface" className="w-full" loading="lazy" />
          </div>
        </div>
      </section>

      {/* Scientific qualification */}
      <div className="bg-corp-blue/8 border-y border-corp-blue/20 px-6 py-4">
        <div className="max-w-editorial mx-auto">
          <p className="text-sm text-corp-sub text-center leading-relaxed">
            <strong className="text-corp-navy">Important:</strong> Satellite-based mineral assessment provides preliminary prospectivity indicators only.
            Results support exploration decision-making and do not constitute resource estimation, reserve certification or regulatory compliance.
            Field investigation and professional review remain necessary.{' '}
            <Link to="/methodology" className="text-corp-blue font-semibold hover:underline">Read the full methodology →</Link>
          </p>
        </div>
      </div>

      {/* Capabilities grid */}
      <section className="py-20 px-6 bg-corp-off" aria-labelledby="capabilities-h">
        <div className="max-w-editorial mx-auto">
          <div className="text-center mb-12">
            <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue mb-3 block">Platform Capabilities</span>
            <h2 id="capabilities-h" className="font-heading font-black text-h1 text-corp-navy">
              Verified platform capabilities.
            </h2>
            <p className="text-corp-sub mt-3 max-w-reading mx-auto text-lg">
              NOVA7 provides an integrated set of capabilities across the mineral intelligence workflow.
            </p>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
            {CAPABILITIES.map(({ icon: Icon, title, desc }) => (
              <div key={title} className="bg-white rounded-xl p-6 border border-corp-border">
                <div className="w-10 h-10 rounded-lg bg-corp-navy/5 flex items-center justify-center mb-4">
                  <Icon className="w-5 h-5 text-corp-blue" />
                </div>
                <h3 className="font-heading font-bold text-base text-corp-navy mb-2">{title}</h3>
                <p className="text-corp-muted text-sm leading-relaxed">{desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* CTA */}
      <section className="bg-corp-navy py-16 px-6 text-center">
        <div className="max-w-reading mx-auto">
          <h2 className="font-heading font-black text-h1 text-white mb-4">Begin your first assessment.</h2>
          <p className="text-white/60 text-lg mb-8">Register to access NOVA7 capabilities. No obligation, no commitment required.</p>
          <div className="flex flex-wrap gap-4 justify-center">
            <Link to="/register" className="inline-flex items-center gap-2 px-8 py-4 bg-nova7-gold text-corp-navy font-bold rounded-lg hover:brightness-110 transition-all">
              Register Free <ArrowRight className="w-4 h-4" />
            </Link>
            <Link to="/pricing" className="inline-flex items-center gap-2 px-8 py-4 border border-white/30 text-white font-semibold rounded-lg hover:bg-white/10 transition-all">
              View Pricing
            </Link>
          </div>
        </div>
      </section>

      {/* Footer link */}
      <div className="bg-corp-off border-t border-corp-border px-6 py-6 text-center">
        <Link to="/" className="text-sm text-corp-muted hover:text-corp-blue transition-colors">← Back to XELTIS</Link>
      </div>
    </div>
  );
}
