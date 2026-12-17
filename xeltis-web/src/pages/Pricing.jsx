import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { Helmet } from 'react-helmet-async';
import SEO from '../components/SEO';

const CONTACT_EMAIL = 'mailto:sapiens@xeltis.org?subject=Enterprise%20Enquiry';

const PRICE_IDS = {
  scout:          'price_1UfH1yDV4GGUfngR1ROeBTVf',
  explorer:       'price_1UfH1zDV4GGUfngRkW1YV1Tn',
  junior_miner:   'price_1UfH20DV4GGUfngRoArkUqoF',
  basic_scan:     'price_1UfH21DV4GGUfngRk2kRYkE9',
  ni43101:        'price_1UfH21DV4GGUfngRGj4UMevd',
  jorc:           'price_1UfH22DV4GGUfngR6PBTw80d',
  dual_standard:  'price_1UfH23DV4GGUfngRuAMG0vx4',
  polygon_small:  'price_1UfH23DV4GGUfngRqsFU7mqk',
  polygon_medium: 'price_1UfH24DV4GGUfngRKThggQWB',
  polygon_large:  'price_1UfH25DV4GGUfngRwunUXwZv',
  ground_truth_lite:     'price_1UfH26DV4GGUfngRnPSEDgm4',
  ground_truth_standard: 'price_1UfH26DV4GGUfngRoHUcmxMf',
};

// ── Badge ──────────────────────────────────────────────────────────────────────
function Badge({ label, color = 'gold' }) {
  const cls =
    color === 'gold'
      ? 'bg-amber-400/20 text-amber-400 border border-amber-400/40'
      : 'bg-emerald-400/20 text-emerald-400 border border-emerald-400/40';
  return (
    <span className={`text-[10px] font-black uppercase tracking-widest px-2 py-0.5 rounded-full ${cls}`}>
      {label}
    </span>
  );
}

// ── Section heading ────────────────────────────────────────────────────────────
function SectionHeading({ eyebrow, title, subtitle }) {
  return (
    <div className="text-center mb-10">
      {eyebrow && (
        <p className="text-amber-400 text-xs font-black uppercase tracking-[0.2em] mb-2">{eyebrow}</p>
      )}
      <h2 className="text-3xl md:text-4xl font-black text-white mb-3">{title}</h2>
      {subtitle && <p className="text-gray-400 text-base max-w-2xl mx-auto">{subtitle}</p>}
    </div>
  );
}

// ── Glass card ─────────────────────────────────────────────────────────────────
function GlassCard({ children, highlighted = false, className = '' }) {
  return (
    <div
      className={`
        relative rounded-2xl p-6 flex flex-col
        bg-white/[0.04] border backdrop-blur-md
        transition-all duration-200
        ${highlighted
          ? 'border-amber-400/50 shadow-[0_0_30px_rgba(245,158,11,0.15)]'
          : 'border-white/10 hover:border-white/20'}
        ${className}
      `}
    >
      {children}
    </div>
  );
}

// ── Pay-as-you-go row ──────────────────────────────────────────────────────────
function PaygRow({ label, price, note }) {
  return (
    <div className="flex items-center justify-between py-3 border-b border-white/5 last:border-0">
      <div>
        <p className="text-white text-sm font-semibold">{label}</p>
        {note && <p className="text-white/60 text-xs mt-0.5">{note}</p>}
      </div>
      <div className="text-right ml-4 shrink-0">
        {price === 'Contact us' ? (
          <a
            href={CONTACT_EMAIL}
            className="text-amber-400 text-sm font-bold hover:underline"
          >
            Contact us
          </a>
        ) : (
          <span className="text-amber-400 font-black text-base">{price}</span>
        )}
      </div>
    </div>
  );
}

// ── Subscription card ──────────────────────────────────────────────────────────
function SubCard({ name, price, priceNote, features, badge, cta, ctaHref, highlighted, onCheckout }) {
  return (
    <GlassCard highlighted={highlighted} className="h-full">
      {/* Badge */}
      {badge && (
        <div className="absolute -top-3 left-1/2 -translate-x-1/2">
          <Badge label={badge} color={badge === 'Best Value' ? 'emerald' : 'gold'} />
        </div>
      )}

      <div className="mb-5">
        <p className="text-gray-400 text-xs font-black uppercase tracking-widest mb-1">{name}</p>
        {price === 'Contact' ? (
          <p className="text-2xl font-black text-white">Custom</p>
        ) : (
          <div className="flex items-end gap-1">
            <span className="text-3xl font-black text-white">{price}</span>
            <span className="text-gray-400 text-sm mb-1">/mo</span>
          </div>
        )}
        {priceNote && <p className="text-gray-600 text-xs mt-1">{priceNote}</p>}
      </div>

      <ul className="space-y-2 flex-1 mb-6">
        {features.map((f, i) => (
          <li key={i} className="flex gap-2 text-sm text-gray-300">
            <span className="text-amber-400 mt-0.5 shrink-0">+</span>
            <span>{f}</span>
          </li>
        ))}
      </ul>

      {ctaHref ? (
        <a
          href={ctaHref}
          className={`block text-center py-2.5 rounded-xl text-sm font-bold transition-all ${
            highlighted
              ? 'bg-amber-400 text-black hover:bg-amber-300'
              : 'bg-white/10 text-white border border-white/20 hover:bg-white/15'
          }`}
        >
          {cta}
        </a>
      ) : (
        <button
          onClick={onCheckout}
          className={`w-full py-2.5 rounded-xl text-sm font-bold transition-all ${
            highlighted
              ? 'bg-amber-400 text-black hover:bg-amber-300'
              : 'bg-white/10 text-white border border-white/20 hover:bg-white/15'
          }`}
        >
          {cta}
        </button>
      )}
    </GlassCard>
  );
}

// ── Ground Truth card ──────────────────────────────────────────────────────────
function GroundTruthCard({ tier, price, features, isContact = false, onCheckout }) {
  return (
    <div className="relative rounded-2xl overflow-hidden">
      {/* Metallic border effect */}
      <div className="absolute inset-0 rounded-2xl bg-gradient-to-br from-amber-400/20 via-transparent to-amber-600/10 pointer-events-none" />
      <div className="relative bg-[#0d1428]/90 border border-amber-400/30 rounded-2xl p-6 backdrop-blur-md h-full flex flex-col">
        <p className="text-amber-400 text-xs font-black uppercase tracking-[0.2em] mb-1">
          Ground Truth
        </p>
        <h3 className="text-white text-xl font-black mb-1">{tier}</h3>
        <p className="text-2xl font-black text-amber-400 mb-4">
          {isContact ? (
            <a href={CONTACT_EMAIL} className="hover:underline">
              Contact us
            </a>
          ) : (
            price
          )}
        </p>

        <ul className="space-y-2 flex-1 mb-6">
          {features.map((f, i) => (
            <li key={i} className="flex gap-2 text-sm text-gray-300">
              <span className="text-amber-500 mt-0.5 shrink-0">-</span>
              <span>{f}</span>
            </li>
          ))}
        </ul>

        {isContact ? (
          <a
            href={CONTACT_EMAIL}
            className="block text-center py-2.5 rounded-xl text-sm font-bold bg-amber-400/10 text-amber-400 border border-amber-400/40 hover:bg-amber-400/20 transition-all"
          >
            Contact sapiens@xeltis.org
          </a>
        ) : (
          <button
            onClick={onCheckout}
            className="w-full text-center py-2.5 rounded-xl text-sm font-bold bg-amber-400 text-black hover:bg-amber-300 transition-all"
          >
            Request Program
          </button>
        )}
      </div>
    </div>
  );
}

// ── Pay-as-you-go checkout row ──────────────────────────────────────────────────
function PaygBuyRow({ label, price, note, priceId, onCheckout }) {
  return (
    <div className="flex items-center justify-between py-3 border-b border-white/5 last:border-0">
      <div>
        <p className="text-white text-sm font-semibold">{label}</p>
        {note && <p className="text-white/60 text-xs mt-0.5">{note}</p>}
      </div>
      <div className="text-right ml-4 shrink-0 flex flex-col items-end gap-1">
        {price === 'Contact us' ? (
          <a href={CONTACT_EMAIL} className="text-amber-400 text-sm font-bold hover:underline">
            Contact us
          </a>
        ) : (
          <>
            <span className="text-amber-400 font-black text-base">{price}</span>
            {priceId && (
              <button
                onClick={() => onCheckout(priceId)}
                className="text-xs font-bold bg-amber-400/10 text-amber-400 border border-amber-400/30 px-3 py-1 rounded-lg hover:bg-amber-400/20 transition-all"
              >
                Buy now
              </button>
            )}
          </>
        )}
      </div>
    </div>
  );
}

// ── Main component ─────────────────────────────────────────────────────────────
export default function Pricing() {
  const navigate = useNavigate();
  const [session, setSession] = useState(null);

  useEffect(() => {
    const supabase = window.supabaseClient;
    if (supabase) {
      supabase.auth.getSession().then(({ data }) => setSession(data.session));
      const { data: listener } = supabase.auth.onAuthStateChange((_e, s) => setSession(s));
      return () => listener.subscription.unsubscribe();
    }
  }, []);

  const handleCheckout = async (priceId) => {
    if (!session?.user?.email) {
      navigate('/register');
      return;
    }
    try {
      const API = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';
      const res = await fetch(`${API}/api/payments/create-checkout`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ price_id: priceId, user_email: session.user.email }),
      });
      const data = await res.json();
      if (data.url) window.location.href = data.url;
      else throw new Error(data.error || 'Checkout failed');
    } catch (err) {
      console.error('Checkout error:', err);
      alert('Unable to start checkout. Please try again.');
    }
  };

  return (
    <>
      <SEO
        title="Pricing — JORC Reports, NI 43-101 & Mineral AI Scans"
        description="JORC 2012 report from $39. NI 43-101 report from $39. AI satellite mineral scan from $2. Subscription plans: Scout $65/mo, Explorer $199/mo, Junior Miner $499/mo."
        canonical="/pricing"
      />
      <Helmet>
        <script type="application/ld+json">{JSON.stringify({
          "@context": "https://schema.org",
          "@type": "FAQPage",
          "mainEntity": [
            {"@type": "Question", "name": "What is NOVA7?", "acceptedAnswer": {"@type": "Answer", "text": "NOVA7 is an AI-powered mineral intelligence platform that screens mineral prospects using satellite data and generates JORC and NI43-101 reports in seconds."}},
            {"@type": "Question", "name": "What is included in a basic scan?", "acceptedAnswer": {"@type": "Answer", "text": "A basic scan analyses 14 satellite-derived indicators including iron oxide, silica, SAR structure, thermal anomaly and topographic features for a single coordinate."}},
            {"@type": "Question", "name": "Can I cancel my subscription?", "acceptedAnswer": {"@type": "Answer", "text": "Yes, you can cancel your subscription at any time from your account settings. Your access continues until the end of the billing period."}},
            {"@type": "Question", "name": "Is NOVA7 a replacement for a Qualified Person report?", "acceptedAnswer": {"@type": "Answer", "text": "No. NOVA7 provides E0 satellite screening only. All outputs are clearly labelled as preliminary and do not replace field-verified, Qualified Person approved technical reports."}}
          ]
        })}</script>
      </Helmet>
    <div className="min-h-screen bg-[#0a0f1e] text-white">
      {/* ── Hero ── */}
      <div className="relative overflow-hidden">
        {/* Background glow */}
        <div className="absolute inset-0 pointer-events-none">
          <div className="absolute top-0 left-1/2 -translate-x-1/2 w-[800px] h-[400px] bg-amber-400/5 rounded-full blur-[120px]" />
        </div>

        <div className="relative z-10 max-w-6xl mx-auto px-4 pt-20 pb-16 text-center">
          <p className="text-amber-400 text-xs font-black uppercase tracking-[0.3em] mb-3">
            Transparent Pricing
          </p>
          <h1 className="text-4xl md:text-6xl font-black text-white mb-4 leading-tight">
            Scan the Earth.
            <br />
            <span className="text-amber-400">Pay for what you use.</span>
          </h1>
          <p className="text-gray-400 text-lg max-w-2xl mx-auto">
            From a single scan to full field programs — Xeltis scales with your exploration program.
          </p>
        </div>
      </div>

      <div className="max-w-6xl mx-auto px-4 pb-24 space-y-24">

        {/* ── SECTION 1: Pay-As-You-Go ── */}
        <section>
          <SectionHeading
            eyebrow="No subscription required"
            title="Pay-As-You-Go"
            subtitle="Buy individual scans and reports when you need them. No commitment."
          />

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* Single point scans */}
            <GlassCard>
              <p className="text-amber-400 text-xs font-black uppercase tracking-widest mb-4">
                Single-Point Scans
              </p>
              <PaygBuyRow
                label="Basic Scan"
                price="$2"
                note="Confidence score + spectral indicators — no PDF report"
                priceId={PRICE_IDS.basic_scan}
                onCheckout={handleCheckout}
              />
              <PaygBuyRow
                label="NI 43-101 or JORC Report"
                price="$99"
                note="Full signed-format PDF report for a single point"
                priceId={PRICE_IDS.ni43101}
                onCheckout={handleCheckout}
              />
              <PaygBuyRow
                label="Dual Standard Report"
                price="$150"
                note="Both NI 43-101 and JORC in one purchase"
                priceId={PRICE_IDS.dual_standard}
                onCheckout={handleCheckout}
              />
            </GlassCard>

            {/* Polygon scans */}
            <GlassCard>
              <p className="text-amber-400 text-xs font-black uppercase tracking-widest mb-4">
                Polygon Area Scans
              </p>
              <PaygBuyRow
                label="Small Polygon"
                price="$79"
                note="Up to 25 km²"
                priceId={PRICE_IDS.polygon_small}
                onCheckout={handleCheckout}
              />
              <PaygBuyRow
                label="Medium Polygon"
                price="$199"
                note="25 – 100 km²"
                priceId={PRICE_IDS.polygon_medium}
                onCheckout={handleCheckout}
              />
              <PaygBuyRow
                label="Large Polygon"
                price="$499"
                note="100 – 500 km²"
                priceId={PRICE_IDS.polygon_large}
                onCheckout={handleCheckout}
              />
              <PaygBuyRow
                label="Regional Polygon"
                price="Contact us"
                note="500 km² and above"
                onCheckout={handleCheckout}
              />
            </GlassCard>
          </div>
        </section>

        {/* ── SECTION 2: Monthly Subscriptions ── */}
        <section>
          <SectionHeading
            eyebrow="Monthly Plans"
            title="Subscriptions"
            subtitle="Commit to a plan and unlock lower per-scan costs, overage rates, and exclusive features."
          />

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
            <SubCard
              name="Scout"
              price="$65"
              badge="Popular"
              highlighted={false}
              features={[
                'Live world prospect map',
                'Alerts on new high-confidence discoveries',
                'Quick good/bad deal scan tool',
              ]}
              cta="Get Started"
              onCheckout={() => handleCheckout(PRICE_IDS.scout)}
            />

            <SubCard
              name="Explorer"
              price="$199"
              highlighted={false}
              features={[
                '100 basic scans included',
                '5 full reports included',
                '$1.50/scan overage',
                '$79/report overage',
              ]}
              cta="Get Started"
              onCheckout={() => handleCheckout(PRICE_IDS.explorer)}
            />

            <SubCard
              name="Junior Miner"
              price="$499"
              badge="Best Value"
              highlighted={true}
              features={[
                'Unlimited basic scans',
                '15 full reports included',
                '$69/report overage',
                'Priority processing',
              ]}
              cta="Subscribe"
              onCheckout={() => handleCheckout(PRICE_IDS.junior_miner)}
            />

            <SubCard
              name="Enterprise"
              price="Contact"
              highlighted={false}
              features={[
                'Custom scan and report volume',
                'Full API access',
                'White-label output',
                'Dedicated account manager',
              ]}
              cta="Contact Sales"
              ctaHref={CONTACT_EMAIL}
            />
          </div>
        </section>

        {/* ── SECTION 3: Ground Truth ── */}
        <section>
          {/* Premium header treatment */}
          <div className="relative rounded-3xl overflow-hidden mb-10">
            <div className="absolute inset-0 bg-gradient-to-r from-amber-900/30 via-[#0d1428] to-amber-900/10" />
            <div className="absolute inset-0 border border-amber-400/20 rounded-3xl pointer-events-none" />
            <div className="relative z-10 p-8 md:p-12 text-center">
              <p className="text-amber-400 text-xs font-black uppercase tracking-[0.3em] mb-2">
                Physical Field Programs
              </p>
              <h2 className="text-3xl md:text-4xl font-black text-white mb-3">
                XELTIS GROUND TRUTH
                <span className="text-amber-400 align-super text-sm ml-1 font-black">TM</span>
              </h2>
              <p className="text-gray-400 text-base max-w-2xl mx-auto mb-4">
                When satellite intelligence is not enough — our teams go on the ground. Drone surveys,
                surface sampling, RC drilling, independent laboratory analysis, and QP-signed reports
                delivered as a complete bankable package.
              </p>
              <div className="inline-flex items-center gap-2 bg-amber-400/10 border border-amber-400/30 rounded-xl px-4 py-2">
                <span className="text-amber-400 text-xs font-black uppercase tracking-wider">
                  Priority Scheduling Deposit:
                </span>
                <span className="text-white text-sm font-bold">
                  $5,000 — applied toward your program cost
                </span>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <GroundTruthCard
              tier="Lite"
              price="$42,000"
              features={[
                'Drone survey of target area',
                '20 surface samples collected',
                'Full laboratory assays',
                'Signed JORC or NI 43-101 report',
                'No drilling — surface only',
              ]}
              onCheckout={() => handleCheckout(PRICE_IDS.ground_truth_lite)}
            />
            <GroundTruthCard
              tier="Standard"
              price="$145,000"
              features={[
                'Drone survey',
                '50 surface samples',
                'RC drilling program (100 – 200 m)',
                'Full laboratory suite',
                'Dual signed JORC + NI 43-101 report',
              ]}
              onCheckout={() => handleCheckout(PRICE_IDS.ground_truth_standard)}
            />
            <GroundTruthCard
              tier="Full"
              price="Contact us"
              isContact={true}
              features={[
                'Complete drill program (design to completion)',
                'Drone + photogrammetry survey',
                'Full multi-element lab suite',
                'QP site visit and sign-off',
                'Dual JORC + NI 43-101 report',
              ]}
            />
          </div>

          <p className="text-center text-white/60 text-sm mt-6">
            All Ground Truth programs require a{' '}
            <span className="text-amber-400 font-bold">$5,000 priority scheduling deposit</span>{' '}
            applied toward your final program cost.
          </p>
        </section>

        {/* ── FAQ / CTA strip ── */}
        <section>
          <div className="rounded-2xl bg-white/[0.03] border border-white/10 p-8 md:p-12 text-center backdrop-blur-md">
            <h3 className="text-2xl font-black text-white mb-3">Not sure which plan fits?</h3>
            <p className="text-gray-400 mb-6 max-w-xl mx-auto">
              Our team works with early-stage explorers, junior miners, and institutional funds. We can
              structure a custom package around your program scope and budget.
            </p>
            <a
              href={CONTACT_EMAIL}
              className="inline-block bg-amber-400 text-black font-black px-8 py-3 rounded-xl hover:bg-amber-300 transition-all text-sm uppercase tracking-wider"
            >
              Talk to Sapiens
            </a>
          </div>
        </section>

      </div>
    </div>
    </>
  );
}
