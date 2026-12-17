import React from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, Globe2, Leaf, FlaskConical, Shield, Users, Award } from 'lucide-react';
import EnterpriseNav from '../../components/enterprise/EnterpriseNav';
import SEO from '../../components/SEO';

const PILLARS = [
  { icon: FlaskConical, title: 'Scientific Rigour',        desc: 'We document our methodology openly, state our limitations clearly and subject our models to ongoing validation.' },
  { icon: Shield,       title: 'Evidence Integrity',       desc: 'Every assessment record is structured, traceable and supported by documented evidence within the XELTIS STANDARD.' },
  { icon: Leaf,         title: 'Responsible Development',  desc: 'We integrate environmental, social, governance and human rights considerations throughout our assessment frameworks.' },
  { icon: Globe2,       title: 'Global Accessibility',     desc: 'Natural resources intelligence should be accessible to professionals, institutions and communities everywhere.' },
  { icon: Users,        title: 'Human Prosperity',         desc: 'Technology designed to advance equitable, responsible and transparent natural resources development.' },
  { icon: Award,        title: 'Technology Excellence',    desc: 'We build integrated, reliable and professionally relevant tools grounded in earth science and engineering.' },
];

export default function AboutPage() {
  return (
    <div className="bg-white font-body text-corp-text">
      <SEO
        canonical="/about"
        title="About XELTIS"
        description="XELTIS International Ltd develops natural resources intelligence technology for responsible mineral exploration, development and governance."
      />
      <div className="fixed top-0 left-0 right-0 z-40">
        <EnterpriseNav />
      </div>
      <div className="h-[72px]" aria-hidden="true" />

      {/* Hero */}
      <section className="bg-corp-navy py-24 px-6" aria-labelledby="about-hero-h">
        <div className="max-w-editorial mx-auto max-w-reading">
          <span className="inline-block text-xs font-semibold uppercase tracking-widest text-nova7-gold mb-4">About XELTIS</span>
          <h1 id="about-hero-h" className="font-heading font-black text-display text-white mb-6 leading-none">
            Technology with a broader purpose.
          </h1>
          <p className="text-xl text-white/70 leading-relaxed">
            XELTIS develops integrated natural resources intelligence technology connecting mineral assessment,
            geospatial analysis, artificial intelligence and responsible development — for professionals,
            institutions and communities worldwide.
          </p>
        </div>
      </section>

      {/* Mission */}
      <section className="py-20 px-6 bg-corp-off" aria-labelledby="mission-h">
        <div className="max-w-editorial mx-auto grid grid-cols-1 lg:grid-cols-2 gap-12 items-center">
          <div>
            <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3 block">Mission & Vision</span>
            <h2 id="mission-h" className="font-heading font-black text-h1 text-corp-navy mb-5">
              Advancing natural resources intelligence for a changing world.
            </h2>
            <p className="text-corp-sub leading-relaxed text-lg mb-6">
              XELTIS was established to address a fundamental gap: the need for integrated, scientifically
              rigorous and accessible natural resources intelligence that connects technological capability
              with responsible development outcomes.
            </p>
            <p className="text-corp-sub leading-relaxed mb-6">
              Our mission is to develop and deploy technology that makes mineral resources information
              more accessible, more accurate and more responsibly applied — across exploration, investment,
              governance and sustainable development.
            </p>
            <Link to="/methodology" className="inline-flex items-center gap-2 text-sm font-semibold text-corp-blue-700 hover:underline">
              Read our scientific approach <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
          <div className="rounded-2xl overflow-hidden h-80 bg-corp-navy">
            <img
              src="https://images.unsplash.com/photo-1446776653964-20c1d3a81b06?w=800&q=80&fit=crop"
              alt="Earth observation — illustrative satellite imagery"
              className="w-full h-full object-cover opacity-80"
              loading="lazy"
            />
          </div>
        </div>
      </section>

      {/* Pillars */}
      <section className="py-20 px-6 bg-white" aria-labelledby="pillars-h">
        <div className="max-w-editorial mx-auto">
          <div className="text-center mb-12">
            <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3 block">Principles</span>
            <h2 id="pillars-h" className="font-heading font-black text-h1 text-corp-navy">
              What guides our work.
            </h2>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-6">
            {PILLARS.map(({ icon: Icon, title, desc }) => (
              <div key={title} className="bg-corp-off rounded-xl p-7 border border-corp-border">
                <div className="w-10 h-10 rounded-lg bg-corp-navy/5 flex items-center justify-center mb-4">
                  <Icon className="w-5 h-5 text-corp-blue-700" />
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
          <h2 className="font-heading font-black text-h1 text-white mb-4">Partner with XELTIS.</h2>
          <p className="text-white/60 text-lg mb-8">
            We welcome enquiries from professionals, organisations, government institutions and research partners
            interested in natural resources intelligence and technology.
          </p>
          <div className="flex flex-wrap gap-4 justify-center">
            <Link to="/demo" className="inline-flex items-center gap-2 px-8 py-4 bg-nova7-gold text-corp-navy font-bold rounded-lg hover:brightness-110 transition-all">
              Request a Demonstration <ArrowRight className="w-4 h-4" />
            </Link>
            <Link to="/contact" className="inline-flex items-center gap-2 px-8 py-4 border border-white/30 text-white font-semibold rounded-lg hover:bg-white/10 transition-all">
              Contact XELTIS
            </Link>
          </div>
        </div>
      </section>

      <div className="bg-corp-off border-t border-corp-border px-6 py-6 text-center">
        <Link to="/" className="text-sm text-corp-muted hover:text-corp-blue-700 transition-colors">← Back to XELTIS</Link>
      </div>
    </div>
  );
}
