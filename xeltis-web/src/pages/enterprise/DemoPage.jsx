import React, { useState, useRef } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, CheckCircle, Building2, Globe2, Users, FlaskConical } from 'lucide-react';
import EnterpriseNav from '../../components/enterprise/EnterpriseNav';
import SEO from '../../components/SEO';

const API = import.meta.env.VITE_API_BASE || '';

const AUDIENCE = [
  { id: 'professional',  icon: Users,        label: 'Individual Professional' },
  { id: 'company',       icon: Building2,    label: 'Mining / Exploration Company' },
  { id: 'government',    icon: Globe2,       label: 'Government / Institution' },
  { id: 'research',      icon: FlaskConical, label: 'Research Organisation' },
];

const INTERESTS = [
  'NOVA7 Platform Overview',
  'Mineral Prospectivity Assessment',
  'XELTIS STANDARD',
  'JORC / NI 43-101 Reporting Support',
  'Field Intelligence',
  'Digital Twins',
  'Investment Intelligence',
  'Enterprise / API Access',
  'Training & Capacity Development',
  'Partnership Enquiry',
];

export default function DemoPage() {
  const [submitted, setSubmitted] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [form, setForm] = useState({
    name: '', org: '', role: '', email: '', country: '', audience: '', interests: [], message: '',
  });
  const submitRef = useRef(false);

  const handleInterest = (interest) => {
    setForm(f => ({
      ...f,
      interests: f.interests.includes(interest)
        ? f.interests.filter(i => i !== interest)
        : [...f.interests, interest],
    }));
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (submitRef.current) return;
    submitRef.current = true;
    setSubmitting(true);

    // Primary: server-side submission — inserts into DB and sends Resend emails
    let serverOk = false;
    try {
      const res = await fetch(`${API}/api/enquiry`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: form.name,
          organisation: form.org,
          role: form.role,
          email: form.email,
          country: form.country,
          audience_type: form.audience,
          interests: form.interests,
          message: form.message,
          source: 'demo-page',
        }),
      });
      serverOk = res.ok;
    } catch (_) {
      // fallback continues
    }

    // Secondary mailto fallback — only open if server call failed
    if (!serverOk) {
      const mailtoBody = encodeURIComponent(
        `Demo Request\n\nName: ${form.name}\nOrganisation: ${form.org}\nRole: ${form.role}\nEmail: ${form.email}\nCountry: ${form.country}\nAudience: ${form.audience}\nInterests: ${form.interests.join(', ')}\nMessage: ${form.message}`
      );
      window.open(`mailto:info@xeltis.org?subject=Demo+Request+-+${encodeURIComponent(form.org)}&body=${mailtoBody}`, '_blank');
    }

    setSubmitting(false);
    setSubmitted(true);
  };

  return (
    <div className="bg-white font-body text-corp-text">
      <SEO
        canonical="/demo"
        title="Request a Demo"
        description="Talk to the XELTIS team about NOVA7 mineral intelligence platform. Schedule a demonstration for your exploration, investment or governance programme."
      />
      <div className="fixed top-0 left-0 right-0 z-40">
        <EnterpriseNav />
      </div>
      <div className="h-[72px]" aria-hidden="true" />

      <section className="bg-corp-navy py-16 px-6">
        <div className="max-w-editorial mx-auto text-center">
          <span className="text-xs font-semibold uppercase tracking-widest text-nova7-gold mb-4 block">Get Started</span>
          <h1 className="font-heading font-black text-display text-white mb-4 leading-none">Request a Demonstration</h1>
          <p className="text-xl text-white/70 max-w-reading mx-auto">
            Speak with a XELTIS specialist about your natural resources intelligence requirements.
          </p>
        </div>
      </section>

      <section className="py-16 px-6 bg-corp-off">
        <div className="max-w-2xl mx-auto">
          {submitted ? (
            <div className="bg-white rounded-2xl border border-corp-border p-10 text-center shadow-lg">
              <div className="w-14 h-14 rounded-full bg-green-100 flex items-center justify-center mx-auto mb-5">
                <CheckCircle className="w-7 h-7 text-green-600" />
              </div>
              <h2 className="font-heading font-black text-h2 text-corp-navy mb-3">Thank you for your enquiry.</h2>
              <p className="text-corp-sub leading-relaxed mb-6">
                We have received your demonstration request. A XELTIS specialist will be in touch within
                two business days to discuss your requirements.
              </p>
              <Link to="/" className="inline-flex items-center gap-2 text-sm font-semibold text-corp-blue-700 hover:underline">
                Return to XELTIS <ArrowRight className="w-4 h-4" />
              </Link>
            </div>
          ) : (
            <div className="bg-white rounded-2xl border border-corp-border p-8 shadow-lg">
              <form onSubmit={handleSubmit} noValidate className="space-y-6">

                {/* Audience */}
                <div>
                  <label className="block text-sm font-semibold text-corp-navy mb-3">I represent</label>
                  <div className="grid grid-cols-2 gap-3">
                    {AUDIENCE.map(({ id, icon: Icon, label }) => (
                      <button
                        key={id}
                        type="button"
                        onClick={() => setForm(f => ({ ...f, audience: id }))}
                        className={`flex items-center gap-2.5 p-3.5 rounded-xl border text-sm font-medium transition-all text-left
                          ${form.audience === id
                            ? 'border-corp-blue bg-corp-blue/5 text-corp-navy'
                            : 'border-corp-border text-corp-sub hover:border-corp-blue/40'
                          }`}
                      >
                        <Icon className="w-4 h-4 flex-shrink-0 text-corp-blue-700" />
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Basic fields */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
                  {[
                    { id: 'name',    label: 'Full name',          type: 'text',  required: true },
                    { id: 'org',     label: 'Organisation',        type: 'text',  required: true },
                    { id: 'role',    label: 'Professional role',   type: 'text',  required: false },
                    { id: 'country', label: 'Country',             type: 'text',  required: true },
                  ].map(({ id, label, type, required }) => (
                    <div key={id}>
                      <label htmlFor={`demo-${id}`} className="block text-sm font-medium text-corp-navy mb-1.5">
                        {label} {required && <span className="text-red-500">*</span>}
                      </label>
                      <input
                        id={`demo-${id}`}
                        type={type}
                        required={required}
                        value={form[id]}
                        onChange={e => setForm(f => ({ ...f, [id]: e.target.value }))}
                        className="w-full px-4 py-2.5 border border-corp-border rounded-lg text-sm focus:outline-none focus:ring-2 focus:ring-corp-blue/30 focus:border-corp-blue transition-colors"
                      />
                    </div>
                  ))}
                </div>

                <div>
                  <label htmlFor="demo-email" className="block text-sm font-medium text-corp-navy mb-1.5">
                    Business email address <span className="text-red-500">*</span>
                  </label>
                  <input
                    id="demo-email"
                    type="email"
                    required
                    value={form.email}
                    onChange={e => setForm(f => ({ ...f, email: e.target.value }))}
                    className="w-full px-4 py-2.5 border border-corp-border rounded-lg text-sm focus:outline-none focus:ring-2 focus:ring-corp-blue/30 focus:border-corp-blue transition-colors"
                  />
                </div>

                {/* Interests */}
                <div>
                  <label className="block text-sm font-semibold text-corp-navy mb-3">Areas of interest</label>
                  <div className="flex flex-wrap gap-2">
                    {INTERESTS.map(interest => (
                      <button
                        key={interest}
                        type="button"
                        onClick={() => handleInterest(interest)}
                        className={`px-3.5 py-1.5 rounded-full text-xs font-medium transition-all border
                          ${form.interests.includes(interest)
                            ? 'bg-corp-navy text-white border-corp-navy'
                            : 'border-corp-border text-corp-sub hover:border-corp-blue/40 hover:text-corp-navy'
                          }`}
                      >
                        {interest}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Message */}
                <div>
                  <label htmlFor="demo-message" className="block text-sm font-medium text-corp-navy mb-1.5">
                    Project requirements or questions
                  </label>
                  <textarea
                    id="demo-message"
                    rows={4}
                    value={form.message}
                    onChange={e => setForm(f => ({ ...f, message: e.target.value }))}
                    placeholder="Describe your natural resources intelligence requirements…"
                    className="w-full px-4 py-2.5 border border-corp-border rounded-lg text-sm resize-none focus:outline-none focus:ring-2 focus:ring-corp-blue/30 focus:border-corp-blue transition-colors"
                  />
                </div>

                {/* Privacy */}
                <p className="text-xs text-corp-muted leading-relaxed">
                  By submitting this form you agree to XELTIS processing your information to respond to your enquiry.
                  View our <Link to="/privacy-policy" className="text-corp-blue-700 hover:underline">Privacy Policy</Link>.
                </p>

                <button
                  type="submit"
                  disabled={submitting}
                  className="w-full py-3.5 bg-corp-navy text-white font-bold rounded-lg hover:bg-corp-navy-800 transition-colors flex items-center justify-center gap-2 disabled:opacity-60 disabled:cursor-not-allowed"
                >
                  {submitting ? 'Submitting…' : <><span>Submit Demonstration Request</span><ArrowRight className="w-4 h-4" /></>}
                </button>
              </form>
            </div>
          )}
        </div>
      </section>

      <div className="bg-corp-off border-t border-corp-border px-6 py-6 text-center">
        <Link to="/" className="text-sm text-corp-muted hover:text-corp-blue-700 transition-colors">← Back to XELTIS</Link>
      </div>
    </div>
  );
}
