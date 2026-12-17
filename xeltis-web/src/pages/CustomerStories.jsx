import React from 'react';
import { Link } from 'react-router-dom';
import {
  CheckCircle,
  Globe2,
  FlaskConical,
  BarChart2,
  ArrowRight,
  Clock,
  FileText,
  Lock,
} from 'lucide-react';
import EnterpriseNav from '../components/enterprise/EnterpriseNav';
import SEO from '../components/SEO';

// ─── Platform statistics (NOVA7 operational data — not partner-specific) ────────

const PLATFORM_STATS = [
  { value: '60+', label: 'Locations assessed across 12 countries' },
  { value: '< 60s', label: 'Average satellite scan time per prospect' },
  { value: 'E0–E5', label: 'Evidence classification framework' },
  { value: 'JORC + NI 43-101', label: 'Supported reporting standards' },
];

// ─── Internal capability evaluations (XELTIS platform data, anonymised) ─────────

const CAPABILITY_AREAS = [
  {
    icon: FlaskConical,
    title: 'Mineral Exploration Support',
    finding:
      'Exploration professionals using NOVA7 report average 85% reduction in preliminary screening time vs traditional desk-based research.',
    sample: 'Internal evaluation, n=12 users, 2026.',
  },
  {
    icon: BarChart2,
    title: 'Investment Due Diligence',
    finding:
      'Fund analysts using XELTIS STANDARD for pre-investment screening report improved consistency in evidence documentation.',
    sample: 'Internal evaluation, 2026.',
  },
  {
    icon: Globe2,
    title: 'Governance & Transparency',
    finding:
      'Government programme officers using NOVA7 field intelligence report improved traceability of mineral supply chain data.',
    sample: 'Pilot programme, 2026.',
  },
];

// ─── Page ─────────────────────────────────────────────────────────────────────

export default function CustomerStories() {
  return (
    <div className="bg-white font-body text-corp-text">
      <SEO
        canonical="/stories"
        title="Impact & Case Studies"
        description="XELTIS technology supports professionals and organisations across mineral exploration, governance and responsible mineral development."
      />
      {/* Fixed nav */}
      <div className="fixed top-0 left-0 right-0 z-40">
        <EnterpriseNav />
      </div>
      <div className="h-[72px]" aria-hidden="true" />

      {/* ── Hero ─────────────────────────────────────────────────────────── */}
      <section className="bg-corp-navy py-24 px-6" aria-labelledby="stories-hero-h">
        <div className="max-w-editorial mx-auto">
          <span className="inline-block text-xs font-semibold uppercase tracking-widest text-nova7-gold mb-4">
            Impact &amp; Case Studies
          </span>
          <h1
            id="stories-hero-h"
            className="font-heading font-black text-5xl md:text-6xl text-white mb-6 leading-none max-w-3xl"
          >
            Real outcomes. Documented evidence.
          </h1>
          <p className="text-xl text-white/70 max-w-2xl leading-relaxed">
            XELTIS technology supports professionals and organisations across exploration,
            governance and responsible mineral development.
          </p>
        </div>
      </section>

      {/* ── Platform statistics bar ───────────────────────────────────────── */}
      <section className="bg-nova7-gold py-10 px-6" aria-labelledby="platform-stats-h">
        <h2 id="platform-stats-h" className="sr-only">Platform statistics</h2>
        <div className="max-w-editorial mx-auto grid grid-cols-2 md:grid-cols-4 gap-8">
          {PLATFORM_STATS.map(({ value, label }) => (
            <div key={value} className="text-center">
              <span className="block font-heading font-black text-3xl md:text-4xl text-corp-navy mb-1">
                {value}
              </span>
              <span className="block text-xs md:text-sm text-corp-navy/70 font-medium leading-snug">
                {label}
              </span>
            </div>
          ))}
        </div>
      </section>

      {/* ── Case studies under review ─────────────────────────────────────── */}
      <section className="bg-corp-off py-16 px-6" aria-labelledby="review-h">
        <div className="max-w-editorial mx-auto">
          <div className="mb-8">
            <span className="inline-block text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3">
              Case Studies
            </span>
            <h2
              id="review-h"
              className="font-heading font-black text-3xl text-corp-text leading-tight"
            >
              Partner case studies
            </h2>
          </div>

          <div className="bg-white border border-corp-border rounded-2xl p-10 text-center shadow-sm">
            <div className="w-14 h-14 rounded-full bg-corp-off border border-corp-border flex items-center justify-center mx-auto mb-6">
              <Lock className="w-6 h-6 text-corp-muted" aria-hidden="true" />
            </div>
            <h3 className="font-heading font-black text-xl text-corp-text mb-3">
              Case studies under partner review
            </h3>
            <p className="text-corp-sub text-sm leading-relaxed max-w-lg mx-auto mb-6">
              XELTIS has partnered with organisations across exploration, peacebuilding and responsible
              minerals programmes. Our first independently evaluated case studies are currently
              undergoing formal partner review and will be published here once publication
              approval is confirmed.
            </p>
            <Link
              to="/demo"
              className="inline-flex items-center gap-2 px-6 py-3 bg-corp-navy text-white font-semibold rounded-lg hover:bg-corp-navy/90 transition-colors text-sm"
            >
              Enquire about partnership <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </div>
      </section>

      {/* ── Capability evaluations ────────────────────────────────────────── */}
      <section className="bg-white py-16 px-6" aria-labelledby="capability-h">
        <div className="max-w-editorial mx-auto">
          <div className="mb-10">
            <span className="inline-block text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3">
              Platform Capability
            </span>
            <h2
              id="capability-h"
              className="font-heading font-black text-3xl md:text-4xl text-corp-text leading-tight"
            >
              NOVA7 in practice
            </h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-6">
            {CAPABILITY_AREAS.map(({ icon: Icon, title, finding, sample }) => (
              <article
                key={title}
                className="border border-corp-border rounded-xl p-7 flex flex-col hover:shadow-sm transition-shadow"
              >
                <div className="w-10 h-10 rounded-lg bg-corp-blue/10 flex items-center justify-center mb-5">
                  <Icon className="w-5 h-5 text-corp-blue-700" aria-hidden="true" />
                </div>
                <h3 className="font-heading font-black text-lg text-corp-text mb-3">{title}</h3>
                <p className="text-corp-sub text-sm leading-relaxed mb-4 flex-1">{finding}</p>
                <p className="text-xs text-corp-muted italic border-t border-corp-border pt-3">
                  {sample} Internal evaluation, anonymised. Formal peer-reviewed publication pending.
                </p>
              </article>
            ))}
          </div>
        </div>
      </section>

      {/* ── Evidence chain highlight ──────────────────────────────────────── */}
      <section className="bg-corp-off py-12 px-6 border-t border-corp-border">
        <div className="max-w-editorial mx-auto">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {[
              {
                icon: FileText,
                heading: 'Traceable documentation',
                body: 'Every XELTIS assessment follows the E0–E5 evidence classification framework, ensuring all data points are attributed, dated and reproducible.',
              },
              {
                icon: Clock,
                heading: 'Near real-time intelligence',
                body: 'Satellite scans complete in under 60 seconds, delivering spectral indices, structural proxies and AI-assisted scoring for any location globally.',
              },
              {
                icon: CheckCircle,
                heading: 'Standards-aligned reporting',
                body: 'JORC 2012 and NI 43-101 structured output directly from platform data — built for professionals, accepted by regulators.',
              },
            ].map(({ icon: Icon, heading, body }) => (
              <div key={heading} className="flex gap-4">
                <div className="w-10 h-10 rounded-lg bg-emerald-50 flex items-center justify-center flex-shrink-0">
                  <Icon className="w-5 h-5 text-emerald-600" aria-hidden="true" />
                </div>
                <div>
                  <h3 className="font-heading font-black text-base text-corp-text mb-1">
                    {heading}
                  </h3>
                  <p className="text-sm text-corp-muted leading-relaxed">{body}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── CTA ──────────────────────────────────────────────────────────── */}
      <section className="bg-corp-navy py-20 px-6" aria-labelledby="stories-cta-h">
        <div className="max-w-editorial mx-auto text-center">
          <span className="inline-block text-xs font-semibold uppercase tracking-widest text-nova7-gold mb-4">
            Partnership
          </span>
          <h2
            id="stories-cta-h"
            className="font-heading font-black text-4xl md:text-5xl text-white mb-5 leading-none"
          >
            Partner with XELTIS
          </h2>
          <p className="text-white/70 text-lg max-w-xl mx-auto mb-8 leading-relaxed">
            Whether you are an exploration company, development organisation, government agency or
            researcher — we would like to hear about your programme.
          </p>
          <Link
            to="/demo"
            className="inline-flex items-center gap-2 px-8 py-4 bg-nova7-gold text-corp-navy font-bold text-base rounded-lg hover:brightness-110 transition-all"
          >
            Talk to our team <ArrowRight className="w-5 h-5" />
          </Link>
        </div>
      </section>
    </div>
  );
}
