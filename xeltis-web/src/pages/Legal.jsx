import React from 'react';
import { Link } from 'react-router-dom';
import { FileText, Shield, Lock, ExternalLink, ArrowRight, Download } from 'lucide-react';
import EnterpriseNav from '../components/enterprise/EnterpriseNav';
import SEO from '../components/SEO';

const DOCS = [
  {
    icon: FileText,
    title: 'Terms of Service',
    desc: 'The agreement governing use of the NOVA7 platform and XELTIS services — including permitted use, limitations, data handling, and subscription conditions.',
    link: '/terms-of-service',
    label: 'Read Terms',
  },
  {
    icon: Shield,
    title: 'Privacy Policy',
    desc: 'How XELTIS collects, processes, stores and protects your personal data in compliance with GDPR and applicable data protection regulations.',
    link: '/privacy-policy',
    label: 'Read Privacy Policy',
  },
  {
    icon: Lock,
    title: 'Data Deletion Request',
    desc: 'Request the deletion of your XELTIS account and all associated personal data under your right to erasure.',
    link: '/delete-account',
    label: 'Request Deletion',
  },
];

const COMPANY = [
  { label: 'Registered name', value: 'XELTIS Ltd' },
  { label: 'Jurisdiction', value: 'England & Wales, United Kingdom' },
  { label: 'Registered with', value: 'Companies House (UK)' },
  { label: 'Company status', value: 'Under restoration — Companies House' },
  { label: 'Platform', value: 'app.xeltis.org' },
  { label: 'Main website', value: 'xeltis.org' },
  { label: 'General contact', value: 'sapiens@xeltis.org' },
  { label: 'Legal enquiries', value: 'legal@xeltis.org' },
];

export default function Legal() {
  return (
    <div className="bg-white font-body text-corp-text">
      <SEO
        canonical="/legal"
        title="Legal & Compliance"
        description="XELTIS International Ltd legal documents — Terms of Service, Privacy Policy, data deletion rights, and company registration information."
      />
      <div className="fixed top-0 left-0 right-0 z-40">
        <EnterpriseNav />
      </div>
      <div className="h-[72px]" aria-hidden="true" />

      {/* Hero */}
      <section className="bg-corp-navy py-20 px-6" aria-labelledby="legal-hero-h">
        <div className="max-w-editorial mx-auto max-w-reading">
          <span className="inline-block text-xs font-semibold uppercase tracking-widest text-nova7-gold mb-4">Legal</span>
          <h1 id="legal-hero-h" className="font-heading font-black text-display text-white mb-6 leading-none">
            Legal &amp;<br /><span className="text-nova7-gold">Compliance</span>
          </h1>
          <p className="text-xl text-white/70 leading-relaxed">
            XELTIS operates transparently. All governing documents, data policies and company information are available here.
          </p>
        </div>
      </section>

      {/* Documents */}
      <section className="py-20 px-6 bg-corp-off" aria-labelledby="docs-h">
        <div className="max-w-editorial mx-auto">
          <h2 id="docs-h" className="font-heading font-black text-h1 text-corp-navy mb-10">Documents</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-6">
            {DOCS.map(({ icon: Icon, title, desc, link, label }) => (
              <div key={title} className="bg-white rounded-xl p-7 border border-corp-border flex flex-col">
                <div className="w-10 h-10 rounded-lg bg-corp-navy/5 flex items-center justify-center mb-4">
                  <Icon className="w-5 h-5 text-corp-blue-700" />
                </div>
                <h3 className="font-heading font-bold text-base text-corp-navy mb-2">{title}</h3>
                <p className="text-corp-muted text-sm leading-relaxed mb-5 flex-1">{desc}</p>
                <Link
                  to={link}
                  className="inline-flex items-center gap-2 text-sm font-semibold text-corp-blue-700 hover:underline"
                >
                  {label} <ArrowRight className="w-3.5 h-3.5" />
                </Link>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Company info */}
      <section className="py-20 px-6 bg-white" aria-labelledby="company-h">
        <div className="max-w-editorial mx-auto grid grid-cols-1 lg:grid-cols-2 gap-16">
          <div>
            <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3 block">Company Information</span>
            <h2 id="company-h" className="font-heading font-black text-h1 text-corp-navy mb-8">
              About the company.
            </h2>
            <div className="space-y-4">
              {COMPANY.map(({ label, value }) => (
                <div key={label} className="flex flex-col sm:flex-row gap-1 sm:gap-4 py-3 border-b border-corp-border">
                  <span className="text-xs font-semibold uppercase tracking-widest text-corp-muted w-48 flex-shrink-0">{label}</span>
                  <span className="text-sm text-corp-text">{value}</span>
                </div>
              ))}
            </div>
          </div>
          <div>
            <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3 block">Compliance</span>
            <h2 className="font-heading font-black text-h1 text-corp-navy mb-6">
              Our commitments.
            </h2>
            <div className="space-y-5 text-corp-sub leading-relaxed">
              <p>
                XELTIS processes personal data in accordance with the UK General Data Protection Regulation (UK GDPR) and the Data Protection Act 2018. Where applicable, we also comply with the EU GDPR for data subjects located in European Economic Area countries.
              </p>
              <p>
                All NOVA7 platform assessments are generated from public satellite data sources (Sentinel-2, Sentinel-1, Landsat, SRTM) and do not involve collection of personal location data beyond the coordinates submitted by the user during a scan session.
              </p>
              <p>
                JORC 2012 and NI 43-101 outputs generated by NOVA7 are AI-assisted assessments and must be reviewed by a Qualified Person (QP / CP) before use in formal regulatory submissions. XELTIS is not a reporting entity under JORC or NI 43-101.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Corporate One-Pager */}
      <section className="py-16 px-6 bg-corp-off border-t border-corp-border">
        <div className="max-w-editorial mx-auto flex flex-col sm:flex-row items-center justify-between gap-8">
          <div>
            <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-2 block">Company Overview</span>
            <h2 className="font-heading font-bold text-h2 text-corp-navy mb-2">XELTIS Corporate One-Pager</h2>
            <p className="text-corp-muted text-sm">Download our company overview document — platform capabilities, partnerships, impact figures and contact details.</p>
          </div>
          <a
            href="/xeltis-corporate-onepager.pdf"
            target="_blank"
            rel="noopener noreferrer"
            className="flex-shrink-0 inline-flex items-center gap-2 px-7 py-4 bg-corp-navy text-white font-bold rounded-lg hover:bg-corp-navy/90 transition-all"
          >
            <Download className="w-4 h-4" /> Download PDF
          </a>
        </div>
      </section>

      {/* Contact */}
      <section className="bg-corp-navy py-16 px-6 text-center">
        <div className="max-w-reading mx-auto">
          <h2 className="font-heading font-black text-h1 text-white mb-4">Legal enquiries.</h2>
          <p className="text-white/60 text-lg mb-8">
            For compliance questions, data subject rights requests, or legal correspondence.
          </p>
          <div className="flex flex-wrap gap-4 justify-center">
            <a href="mailto:legal@xeltis.org" className="inline-flex items-center gap-2 px-8 py-4 bg-nova7-gold text-corp-navy font-bold rounded-lg hover:brightness-110 transition-all">
              legal@xeltis.org <ExternalLink className="w-4 h-4" />
            </a>
            <a href="mailto:sapiens@xeltis.org" className="inline-flex items-center gap-2 px-8 py-4 border border-white/30 text-white font-semibold rounded-lg hover:bg-white/10 transition-all">
              sapiens@xeltis.org
            </a>
          </div>
        </div>
      </section>

      <div className="bg-corp-off border-t border-corp-border px-6 py-6 text-center">
        <Link to="/" className="text-sm text-corp-muted hover:text-corp-blue-700 transition-colors">← Back to XELTIS</Link>
      </div>
    </div>
  );
}
