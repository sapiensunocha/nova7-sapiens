import React from 'react';
import { Link } from 'react-router-dom';
import {
  CheckCircle,
  Users,
  Globe2,
  Shield,
  FlaskConical,
  BarChart2,
  AlertTriangle,
  ArrowRight,
  Clock,
  FileText,
  Leaf,
} from 'lucide-react';
import EnterpriseNav from '../components/enterprise/EnterpriseNav';

// ─── Impact statistics ────────────────────────────────────────────────────────

const IMPACT_STATS = [
  { value: '60+', label: 'Locations assessed across 12 countries' },
  { value: '< 60s', label: 'Average satellite scan time per prospect' },
  { value: 'E0–E5', label: 'Evidence classification framework' },
  { value: 'JORC + NI 43-101', label: 'Supported reporting standards' },
];

// ─── Madini key dimensions ────────────────────────────────────────────────────

const MADINI_DIMENSIONS = [
  { icon: Users,         label: 'Community Engagement' },
  { icon: Shield,        label: 'Governance Transparency' },
  { icon: Globe2,        label: 'Supply Chain Traceability' },
  { icon: FlaskConical,  label: 'Field Data Integration' },
  { icon: BarChart2,     label: 'Real-time Monitoring' },
];

// ─── Anonymised evaluation stats ─────────────────────────────────────────────

const EVAL_STATS = [
  {
    value: '6 Working Groups',
    label: 'Finance, MEAL, Procurement, Community Feedback, Governance, Project Management',
    desc: 'Monitored via real-time dashboard.',
  },
  {
    value: 'Multi-stakeholder',
    label: 'Integrated platform engagement',
    desc: 'Programme engages mining communities, local governance structures and international partners through a single integrated platform.',
  },
  {
    value: 'Conflict-sensitive design',
    label: 'EITI-aligned workflows',
    desc: 'All assessment workflows designed with EITI principles and responsible sourcing standards in mind.',
  },
  {
    value: 'Real-time reporting',
    label: 'Live data submission and monitoring',
    desc: 'Live data submission and monitoring via XELTIS platform; group-level activity visible to programme coordinators.',
  },
  {
    value: 'Evidence-based',
    label: 'XELTIS STANDARD documentation',
    desc: 'All interventions documented using XELTIS STANDARD evidence classification (E0–E3).',
  },
  {
    value: 'Pilot evaluation',
    label: 'Formal evaluation underway',
    desc: 'Formal evaluation underway; statistical outcomes pending publication approval from International Alert.',
  },
];

// ─── Additional impact areas ──────────────────────────────────────────────────

const IMPACT_AREAS = [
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
          <p className="text-xl text-white/65 max-w-2xl leading-relaxed">
            XELTIS technology supports professionals and organisations across exploration,
            governance and responsible mineral development.
          </p>
        </div>
      </section>

      {/* ── Impact statistics bar ─────────────────────────────────────────── */}
      <section
        className="bg-nova7-gold py-10 px-6"
        aria-labelledby="impact-stats-h"
      >
        <h2 id="impact-stats-h" className="sr-only">Platform impact statistics</h2>
        <div className="max-w-editorial mx-auto grid grid-cols-2 md:grid-cols-4 gap-8">
          {IMPACT_STATS.map(({ value, label }) => (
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

      {/* ── Featured Case Study: MADINI ───────────────────────────────────── */}
      <section className="bg-corp-off py-16 px-6" aria-labelledby="madini-h">
        <div className="max-w-editorial mx-auto">
          {/* Featured card */}
          <article
            className="bg-white border border-corp-border rounded-2xl overflow-hidden shadow-sm"
            aria-labelledby="madini-h"
          >
            {/* Card header stripe */}
            <div className="bg-corp-navy px-8 py-5 flex flex-wrap items-center gap-3">
              <span className="inline-block text-[10px] font-bold uppercase tracking-widest px-3 py-1 rounded-full bg-nova7-gold text-corp-navy">
                Featured · Peacebuilding &amp; Responsible Minerals
              </span>
            </div>

            <div className="px-8 py-10 md:py-12">
              {/* Partner logo area */}
              <div className="flex items-center gap-4 mb-8">
                <div className="inline-flex items-center gap-3 px-5 py-3 rounded-xl border-2 border-corp-border bg-corp-off">
                  <Leaf className="w-5 h-5 text-emerald-600" aria-hidden="true" />
                  <span className="font-heading font-black text-lg text-corp-text tracking-tight">
                    International Alert <span className="text-corp-muted font-normal">×</span> XELTIS
                  </span>
                </div>
              </div>

              {/* Title block */}
              <h2
                id="madini-h"
                className="font-heading font-black text-3xl md:text-4xl text-corp-text leading-tight mb-2"
              >
                Programme MADINI KWA AMANI NA MAENDELEO
              </h2>
              <p className="text-lg text-corp-blue font-semibold mb-6">
                Mineral Intelligence in Support of Conflict-Sensitive Development
              </p>

              {/* Context */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-10 mb-8">
                <div>
                  <h3 className="font-heading font-black text-base text-corp-text mb-3 uppercase tracking-wider text-xs text-corp-muted">
                    Background
                  </h3>
                  <p className="text-corp-sub leading-relaxed text-base">
                    International Alert, a peacebuilding NGO with decades of experience in
                    conflict-affected regions, partnered with XELTIS to deploy mineral intelligence
                    tools in support of the MADINI (Minerals for Peace and Development) programme.
                    The programme engages artisanal mining communities through structured working
                    groups covering finance, MEAL (Monitoring, Evaluation, Accountability and
                    Learning), procurement, community feedback, governance and project management.
                  </p>
                </div>
                <div>
                  <h3 className="font-heading font-black text-base text-corp-text mb-3 uppercase tracking-wider text-xs text-corp-muted">
                    What XELTIS Contributed
                  </h3>
                  <p className="text-corp-sub leading-relaxed text-base">
                    Real-time data dashboard (MadiniLive), field intelligence integration, evidence
                    classification and community reporting tools. The XELTIS platform enabled
                    structured data collection and monitoring across multiple working groups operating
                    simultaneously, connecting field realities to programme governance data in a
                    single, auditable workflow.
                  </p>
                </div>
              </div>

              {/* Evaluation status amber notice */}
              <div
                className="flex gap-4 bg-amber-50 border border-amber-200 rounded-xl px-6 py-4 mb-10"
                role="note"
                aria-label="Evaluation status notice"
              >
                <AlertTriangle
                  className="w-5 h-5 text-amber-500 flex-shrink-0 mt-0.5"
                  aria-hidden="true"
                />
                <p className="text-sm text-amber-800 leading-relaxed">
                  <strong className="font-semibold">Evaluation in progress.</strong>{' '}
                  This case study is currently being prepared for formal publication. Specific
                  outcome statistics and location details are subject to partner review and
                  publication approval. Summary findings will be published following evaluation
                  completion.
                </p>
              </div>

              {/* Key dimensions */}
              <div className="mb-10">
                <h3 className="text-xs font-bold uppercase tracking-widest text-corp-muted mb-5">
                  Key Dimensions Assessed
                </h3>
                <div className="flex flex-wrap gap-4">
                  {MADINI_DIMENSIONS.map(({ icon: Icon, label }) => (
                    <div
                      key={label}
                      className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-corp-off border border-corp-border"
                    >
                      <Icon className="w-4 h-4 text-corp-blue" aria-hidden="true" />
                      <span className="text-sm font-medium text-corp-sub">{label}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* CTA */}
              <Link
                to="/demo"
                className="inline-flex items-center gap-2 px-6 py-3.5 bg-corp-navy text-white font-bold rounded-lg hover:bg-corp-navy/90 transition-colors"
              >
                Contact XELTIS to discuss partnership opportunities
                <ArrowRight className="w-4 h-4" />
              </Link>
            </div>
          </article>
        </div>
      </section>

      {/* ── Anonymised evaluation statistics ─────────────────────────────── */}
      <section className="bg-white py-16 px-6" aria-labelledby="eval-stats-h">
        <div className="max-w-editorial mx-auto">
          <div className="mb-10">
            <span className="inline-block text-xs font-semibold uppercase tracking-widest text-corp-blue mb-3">
              Programme Data
            </span>
            <h2
              id="eval-stats-h"
              className="font-heading font-black text-3xl md:text-4xl text-corp-text leading-tight"
            >
              Programme at a glance
            </h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            {EVAL_STATS.map(({ value, label, desc }) => (
              <div
                key={value}
                className="border border-corp-border rounded-xl p-6 hover:shadow-sm transition-shadow"
              >
                <span className="block font-heading font-black text-xl text-corp-blue mb-1">
                  {value}
                </span>
                <span className="block text-sm font-semibold text-corp-text mb-2">{label}</span>
                <p className="text-sm text-corp-muted leading-relaxed">{desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── Additional impact areas ───────────────────────────────────────── */}
      <section className="bg-corp-off py-16 px-6" aria-labelledby="impact-areas-h">
        <div className="max-w-editorial mx-auto">
          <div className="mb-10">
            <span className="inline-block text-xs font-semibold uppercase tracking-widest text-corp-blue mb-3">
              Internal Evaluations
            </span>
            <h2
              id="impact-areas-h"
              className="font-heading font-black text-3xl md:text-4xl text-corp-text leading-tight"
            >
              Additional impact areas
            </h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
            {IMPACT_AREAS.map(({ icon: Icon, title, finding, sample }) => (
              <article
                key={title}
                className="bg-white border border-corp-border rounded-xl p-7 flex flex-col"
                aria-labelledby={`area-${title.replace(/\s+/g, '-').toLowerCase()}-h`}
              >
                <div className="w-10 h-10 rounded-lg bg-corp-blue/10 flex items-center justify-center mb-5">
                  <Icon className="w-5 h-5 text-corp-blue" aria-hidden="true" />
                </div>
                <h3
                  id={`area-${title.replace(/\s+/g, '-').toLowerCase()}-h`}
                  className="font-heading font-black text-lg text-corp-text mb-3"
                >
                  {title}
                </h3>
                <p className="text-corp-sub text-sm leading-relaxed mb-4 flex-1">{finding}</p>
                <p className="text-xs text-corp-muted italic border-t border-corp-border pt-3">
                  {sample}
                </p>
                <p className="text-[10px] text-corp-muted mt-2">
                  Internal evaluation data, anonymised. Formal peer-reviewed publication pending.
                </p>
              </article>
            ))}
          </div>
        </div>
      </section>

      {/* ── Publication approval notice ───────────────────────────────────── */}
      <section className="bg-white py-10 px-6" aria-labelledby="publication-notice-h">
        <div className="max-w-editorial mx-auto">
          <div
            className="flex gap-5 bg-amber-50 border-2 border-amber-200 rounded-2xl px-7 py-6"
            role="note"
            aria-labelledby="publication-notice-h"
          >
            <AlertTriangle
              className="w-6 h-6 text-amber-500 flex-shrink-0 mt-0.5"
              aria-hidden="true"
            />
            <div>
              <h2
                id="publication-notice-h"
                className="font-heading font-black text-base text-amber-900 mb-2"
              >
                Publication Approval Notice
              </h2>
              <p className="text-sm text-amber-800 leading-relaxed">
                The quantitative findings in this section are drawn from internal programme
                evaluations and pilot assessments. They have not been independently verified or
                peer-reviewed. XELTIS is committed to publishing formally evaluated impact data as
                assessments complete. Partner organisations retain the right to approve specific
                statistics before publication.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* ── Evidence chain highlight ──────────────────────────────────────── */}
      <section className="bg-white py-12 px-6 border-t border-corp-border">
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

      {/* ── CTA section ──────────────────────────────────────────────────── */}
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
          <p className="text-white/60 text-lg max-w-xl mx-auto mb-8 leading-relaxed">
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
