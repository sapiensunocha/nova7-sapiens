import React from 'react';

const CONTACT_EMAIL = 'mailto:sapiens@xeltis.org';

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
        {note && <p className="text-gray-500 text-xs mt-0.5">{note}</p>}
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
function SubCard({ name, price, priceNote, features, badge, cta, ctaHref, highlighted }) {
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
        {priceNote && <p className="text-gray-500 text-xs mt-1">{priceNote}</p>}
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
function GroundTruthCard({ tier, price, features, isContact = false }) {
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
          <a
            href={CONTACT_EMAIL}
            className="block text-center py-2.5 rounded-xl text-sm font-bold bg-amber-400 text-black hover:bg-amber-300 transition-all"
          >
            Request Program
          </a>
        )}
      </div>
    </div>
  );
}

// ── Main component ─────────────────────────────────────────────────────────────
export default function Pricing() {
  return (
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
              <PaygRow
                label="Basic Scan"
                price="$2"
                note="Confidence score + spectral indicators — no PDF report"
              />
              <PaygRow
                label="NI 43-101 or JORC Report"
                price="$99"
                note="Full signed-format PDF report for a single point"
              />
              <PaygRow
                label="Dual Standard Report"
                price="$150"
                note="Both NI 43-101 and JORC in one purchase"
              />
            </GlassCard>

            {/* Polygon scans */}
            <GlassCard>
              <p className="text-amber-400 text-xs font-black uppercase tracking-widest mb-4">
                Polygon Area Scans
              </p>
              <PaygRow
                label="Small Polygon"
                price="$79"
                note="Up to 25 km²"
              />
              <PaygRow
                label="Medium Polygon"
                price="$199"
                note="25 – 100 km²"
              />
              <PaygRow
                label="Large Polygon"
                price="$499"
                note="100 – 500 km²"
              />
              <PaygRow
                label="Regional Polygon"
                price="Contact us"
                note="500 km² and above"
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

          <p className="text-center text-gray-500 text-sm mt-6">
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
  );
}
