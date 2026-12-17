import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, Calendar, MapPin, Monitor, Users, ExternalLink, Info } from 'lucide-react';
import EnterpriseNav from '../../components/enterprise/EnterpriseNav';
import SEO from '../../components/SEO';

// ─── XELTIS confirmed / hosted events ────────────────────────────────────────
const XELTIS_EVENTS = [
  {
    title: 'Introduction to NOVA7: Mineral Intelligence Platform',
    type: 'Online Webinar',
    location: 'Online (Zoom)',
    period: 'Q1 2027',
    registration: 'Free',
    desc: 'An introductory session covering the NOVA7 platform — satellite prospectivity assessment, evidence class framework, and report generation. Open to geologists, analysts, and natural resources professionals.',
    registrationHref: '/demo',
    icon: Monitor,
  },
  {
    title: 'XELTIS STANDARD Framework Workshop',
    type: 'Online Workshop',
    location: 'Online',
    period: 'Q2 2027',
    registration: 'Professional registration',
    desc: 'A structured workshop on the 90-chapter XELTIS STANDARD framework — evidence classification (E0–E5), asset maturity (AM0–AM5), and responsible mineral assessment methodology.',
    registrationHref: '/demo',
    icon: Monitor,
  },
  {
    title: 'Natural Resources Intelligence Training',
    type: 'Online (Ongoing)',
    location: 'Online — /training',
    period: 'Available now',
    registration: 'Platform access required',
    desc: 'Ongoing self-paced training modules covering satellite mineral assessment, MCDA methodology, field intelligence integration, and JORC/NI 43-101 reporting principles.',
    registrationHref: '/training',
    icon: Users,
  },
];

// ─── Industry events of interest (not confirmed participation) ────────────────
const INDUSTRY_EVENTS = [
  {
    title: 'SME MineXchange 2027',
    location: 'Phoenix, AZ',
    period: 'February 2027',
    desc: 'The Society for Mining, Metallurgy and Exploration (SME) annual conference — one of the largest mining industry events in the United States. XELTIS is monitoring participation opportunities.',
    externalHref: 'https://www.smenet.org/minexchange',
    icon: MapPin,
  },
  {
    title: 'Critical Minerals Forum 2027',
    location: 'Washington DC area',
    period: '2027',
    desc: 'Government and industry forum focused on critical minerals strategy, supply chain resilience, and responsible mineral development. Relevant to XELTIS\'s work with government and institutional clients.',
    externalHref: null,
    icon: MapPin,
  },
  {
    title: 'AUSA Annual Meeting 2027',
    location: 'Washington DC',
    period: 'October 2027',
    desc: 'The Association of the United States Army annual meeting — a major defense and technology forum in the DC area. Relevant to XELTIS\'s defense and critical minerals intelligence capabilities.',
    externalHref: 'https://www.ausa.org',
    icon: MapPin,
  },
];

export default function EventsPage() {
  const [email, setEmail] = useState('');
  const [subscribed, setSubscribed] = useState(false);

  const handleSubscribe = (e) => {
    e.preventDefault();
    if (email) {
      setSubscribed(true);
    }
  };

  return (
    <div className="bg-white font-body text-corp-text">
      <SEO
        canonical="/events"
        title="Events & Webinars"
        description="XELTIS events, webinars and conferences on mineral intelligence, responsible exploration and natural resources technology."
      />
      <div className="fixed top-0 left-0 right-0 z-40">
        <EnterpriseNav />
      </div>
      <div className="h-[72px]" aria-hidden="true" />

      {/* Hero */}
      <section className="bg-corp-navy py-20 px-6">
        <div className="max-w-editorial mx-auto">
          <span className="text-xs font-semibold uppercase tracking-widest text-nova7-gold mb-4 block">Events & Engagement</span>
          <h1 className="font-heading font-black text-display text-white mb-5 leading-none max-w-3xl">
            Events, Training and Industry Engagement
          </h1>
          <p className="text-xl text-white/70 max-w-2xl leading-relaxed">
            XELTIS engages the natural resources intelligence community through training, webinars, and
            industry events — primarily across Washington DC, Virginia, Maryland, New York, and the broader
            United States.
          </p>
        </div>
      </section>

      {/* Geographic note */}
      <section className="bg-corp-blue/8 border-b border-corp-blue/15 px-6 py-4">
        <div className="max-w-editorial mx-auto flex items-start gap-3">
          <Info className="w-4 h-4 text-corp-blue-700 shrink-0 mt-0.5" />
          <p className="text-sm text-corp-navy">
            <strong>US Focus:</strong> XELTIS's 2027–2028 events strategy is focused on Washington DC,
            Northern Virginia, Maryland, New York, and other US locations. International events are listed
            only when XELTIS has confirmed participation.
          </p>
        </div>
      </section>

      {/* XELTIS Events */}
      <section className="py-20 px-6 bg-white">
        <div className="max-w-editorial mx-auto">
          <div className="mb-12">
            <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3 block">XELTIS Events</span>
            <h2 className="font-heading font-black text-h2 text-corp-navy mb-3">
              Confirmed XELTIS Events and Training
            </h2>
            <p className="text-corp-sub max-w-2xl">
              The following events are hosted or confirmed by XELTIS. Registration details are provided for each.
            </p>
          </div>

          <div className="space-y-6">
            {XELTIS_EVENTS.map(({ title, type, location, period, registration, desc, registrationHref, icon: Icon }) => (
              <div key={title} className="bg-white border border-corp-border rounded-2xl p-7 shadow-sm hover:shadow-md transition-shadow">
                <div className="flex flex-col sm:flex-row sm:items-start gap-5">
                  <div className="w-14 h-14 rounded-xl bg-corp-blue/10 flex items-center justify-center shrink-0">
                    <Icon className="w-6 h-6 text-corp-blue-700" />
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex flex-wrap gap-2 mb-3">
                      <span className="text-xs font-semibold bg-corp-blue/10 text-corp-blue-700 px-2.5 py-1 rounded-full">{type}</span>
                      <span className="text-xs font-semibold bg-corp-navy/8 text-corp-navy px-2.5 py-1 rounded-full flex items-center gap-1">
                        <Calendar className="w-3 h-3" /> {period}
                      </span>
                      <span className="text-xs font-semibold bg-corp-navy/8 text-corp-navy px-2.5 py-1 rounded-full flex items-center gap-1">
                        <MapPin className="w-3 h-3" /> {location}
                      </span>
                    </div>
                    <h3 className="font-heading font-bold text-corp-navy text-xl mb-2">{title}</h3>
                    <p className="text-corp-sub text-sm leading-relaxed mb-4">{desc}</p>
                    <div className="flex flex-col sm:flex-row sm:items-center gap-3">
                      <Link
                        to={registrationHref}
                        className="inline-flex items-center gap-2 bg-corp-navy text-white font-semibold text-sm px-5 py-2.5 rounded-lg hover:bg-corp-navy/90 transition-colors"
                      >
                        Register Interest <ArrowRight className="w-3.5 h-3.5" />
                      </Link>
                      <span className="text-xs text-corp-muted">{registration}</span>
                    </div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Industry events of interest */}
      <section className="py-20 px-6 bg-corp-off">
        <div className="max-w-editorial mx-auto">
          <div className="mb-4">
            <div className="inline-flex items-center gap-2 bg-amber-50 border border-amber-200 text-amber-800 text-xs font-semibold px-3 py-1.5 rounded-full mb-6">
              <Info className="w-3.5 h-3.5" />
              Industry Events — XELTIS monitoring participation
            </div>
            <h2 className="font-heading font-black text-h2 text-corp-navy mb-3">
              Industry Events of Interest
            </h2>
            <p className="text-corp-sub max-w-2xl mb-2">
              The following are established industry events that XELTIS is monitoring for potential participation.
              XELTIS has <strong>not confirmed speaking slots, sponsorships, or attendance</strong> at these events.
            </p>
          </div>

          <div className="grid md:grid-cols-3 gap-6 mt-8">
            {INDUSTRY_EVENTS.map(({ title, location, period, desc, externalHref, icon: Icon }) => (
              <div key={title} className="bg-white border border-corp-border rounded-2xl p-6 shadow-sm">
                <div className="flex items-center gap-2 mb-4">
                  <span className="text-xs font-semibold bg-amber-50 text-amber-700 border border-amber-200 px-2.5 py-1 rounded-full">
                    Industry event
                  </span>
                </div>
                <h3 className="font-heading font-bold text-corp-navy text-lg mb-2">{title}</h3>
                <div className="flex flex-wrap gap-3 mb-3 text-xs text-corp-muted">
                  <span className="flex items-center gap-1"><MapPin className="w-3 h-3" /> {location}</span>
                  <span className="flex items-center gap-1"><Calendar className="w-3 h-3" /> {period}</span>
                </div>
                <p className="text-corp-sub text-sm leading-relaxed mb-4">{desc}</p>
                {externalHref && (
                  <a
                    href={externalHref}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 text-corp-blue-700 text-xs font-semibold hover:underline"
                  >
                    Event website <ExternalLink className="w-3 h-3" />
                  </a>
                )}
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Stay informed — subscription CTA */}
      <section className="py-20 px-6 bg-corp-navy">
        <div className="max-w-editorial mx-auto">
          <div className="max-w-xl">
            <span className="text-xs font-semibold uppercase tracking-widest text-nova7-gold mb-4 block">Stay Informed</span>
            <h2 className="font-heading font-black text-h2 text-white mb-4">
              Be the first to know about XELTIS events
            </h2>
            <p className="text-white/70 leading-relaxed mb-8">
              Register your interest to receive updates on XELTIS events, training sessions, and industry engagements.
              We will contact you when new sessions are confirmed.
            </p>

            {subscribed ? (
              <div className="bg-white/10 border border-white/20 rounded-xl p-6">
                <p className="text-white font-semibold mb-1">Thank you for your interest.</p>
                <p className="text-white/70 text-sm">
                  We will be in touch when new events are confirmed. You can also{' '}
                  <Link to="/demo" className="text-nova7-gold hover:underline">contact us directly</Link>{' '}
                  to discuss your requirements.
                </p>
              </div>
            ) : (
              <form onSubmit={handleSubscribe} className="flex flex-col sm:flex-row gap-3">
                <input
                  type="email"
                  required
                  value={email}
                  onChange={e => setEmail(e.target.value)}
                  placeholder="Your business email address"
                  className="flex-1 px-4 py-3 rounded-lg bg-white/10 border border-white/20 text-white placeholder-white/40 text-sm focus:outline-none focus:ring-2 focus:ring-nova7-gold/40 focus:border-nova7-gold/40"
                />
                <button
                  type="submit"
                  className="inline-flex items-center justify-center gap-2 bg-nova7-gold text-corp-navy font-bold px-6 py-3 rounded-lg hover:brightness-110 transition-all shrink-0"
                >
                  Notify me <ArrowRight className="w-4 h-4" />
                </button>
              </form>
            )}

            <p className="text-white/40 text-xs mt-4">
              Or <Link to="/demo" className="text-white/60 hover:text-white underline">contact us directly</Link> to discuss event collaboration or speaking opportunities.
            </p>
          </div>
        </div>
      </section>

      <div className="bg-corp-off border-t border-corp-border px-6 py-6 text-center">
        <Link to="/" className="text-sm text-corp-muted hover:text-corp-blue-700 transition-colors">← Back to XELTIS</Link>
      </div>
    </div>
  );
}
