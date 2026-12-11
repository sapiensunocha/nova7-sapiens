import React, { useEffect, useState, useRef } from 'react';
import { useNavigate } from 'react-router-dom';

const GOLD = '#E8B800';
const DARK = '#0a0a0f';

const G = ({ children, style = {} }) => (
  <div style={{
    background: 'rgba(255,255,255,0.045)',
    border: '1px solid rgba(255,255,255,0.09)',
    backdropFilter: 'blur(14px)',
    borderRadius: 20,
    ...style
  }}>{children}</div>
);

const LOCATIONS = [
  { name: 'London HQ', country: 'United Kingdom', role: 'Headquarters', x: 48.5, y: 22, color: GOLD },
  { name: 'Imbera Gold — 6 Concessions', country: 'Ghana', role: 'Earth Intelligence Services', x: 46, y: 50, color: '#34D399' },
  { name: 'Permata Bhumi Haerya', country: 'Indonesia', role: 'Strategic Partnership', x: 76, y: 54, color: '#38BDF8' },
  { name: 'Ludwig Quarry', country: 'USA (Maine)', role: 'Advisory Services', x: 20, y: 28, color: '#F472B6' },
  { name: 'MADINI Training', country: 'DRC / Congo', role: 'Capacity Building', x: 52, y: 55, color: '#A78BFA' },
  { name: 'Mapunda Quarry', country: 'Angola', role: 'JSC — Earth Intelligence', x: 50.5, y: 60, color: '#FB923C' },
  { name: 'Tumelo Mothapo', country: 'South Africa', role: 'Strategic Partnership', x: 52, y: 67, color: '#60A5FA' },
];

const DEALS = [
  { client: 'Permata Bhumi Haerya', country: '🇮🇩 Indonesia', type: 'Strategic Partnership MOU', value: '$600,000', color: '#38BDF8' },
  { client: 'Ludwig Quarry', country: '🇺🇸 USA', type: 'Advisory Services', value: '$75,000', color: '#F472B6' },
  { client: 'Mahir Eskender', country: '🌍 International', type: 'Strategic Investment', value: '$68,000', color: '#A78BFA' },
  { client: 'Imbera Gold Corp', country: '🇬🇭 Ghana', type: 'Earth Intelligence Services', value: '$9,000', color: '#34D399' },
  { client: 'International Alert', country: '🇨🇩 DRC', type: 'Training & Capacity Building', value: '$4,200', color: '#FB923C' },
];

const CONCESSIONS = [
  { name: 'Akoko',  resource: '17.6 Mt', life: '19 yrs', annualRev: '$170.4M', npv: '—' },
  { name: 'Apiate', resource: '9.2 Mt',  life: '10 yrs', annualRev: '$170.4M', npv: '—' },
  { name: 'Bepo',   resource: '7.1 Mt',  life: '8 yrs',  annualRev: '$170.4M', npv: '—' },
  { name: 'Bogosu', resource: '12.4 Mt', life: '14 yrs', annualRev: '$170.4M', npv: '—' },
  { name: 'Densu',  resource: '~6.4 Mt', life: '7 yrs',  annualRev: '$170.4M', npv: '$369M' },
  { name: 'Dwaben', resource: '0.1–0.5 Mt', life: 'TBD', annualRev: '—',       npv: '—' },
];

export default function Home() {
  const navigate = useNavigate();
  const [tooltip, setTooltip] = useState(null);

  return (
    <div style={{ background: DARK, minHeight: '100vh', color: '#fff', fontFamily: 'system-ui,sans-serif' }}>

      {/* NAV */}
      <nav style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '20px 48px', borderBottom: '1px solid rgba(255,255,255,0.07)', position: 'sticky', top: 0, zIndex: 100, background: 'rgba(10,10,15,0.92)', backdropFilter: 'blur(20px)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <img src="/xeltis-logo.png" alt="Xeltis" style={{ height: 34, filter: 'brightness(0) invert(1)' }} onError={e => e.target.style.display = 'none'} />
          <span style={{ color: GOLD, fontWeight: 900, fontSize: 22, letterSpacing: 3 }}>XELTIS</span>
        </div>
        <div style={{ display: 'flex', gap: 12 }}>
          <button onClick={() => navigate('/survey')} style={{ padding: '8px 20px', borderRadius: 10, border: '1px solid rgba(255,255,255,0.15)', background: 'transparent', color: '#ccc', cursor: 'pointer', fontSize: 14 }}>Survey</button>
          <button onClick={() => navigate('/login')} style={{ padding: '8px 24px', borderRadius: 10, border: 'none', background: GOLD, color: '#000', fontWeight: 700, cursor: 'pointer', fontSize: 14 }}>Open Platform →</button>
        </div>
      </nav>

      {/* HERO */}
      <section style={{ textAlign: 'center', padding: '100px 48px 60px', position: 'relative', overflow: 'hidden' }}>
        <div style={{ position: 'absolute', top: '20%', left: '15%', width: 500, height: 500, background: `${GOLD}15`, borderRadius: '50%', filter: 'blur(120px)', pointerEvents: 'none' }} />
        <div style={{ position: 'absolute', bottom: '10%', right: '15%', width: 400, height: 400, background: '#38BDF815', borderRadius: '50%', filter: 'blur(100px)', pointerEvents: 'none' }} />
        <div style={{ position: 'relative', zIndex: 1 }}>
          <div style={{ display: 'inline-block', background: `${GOLD}20`, border: `1px solid ${GOLD}44`, borderRadius: 30, padding: '6px 20px', marginBottom: 24, fontSize: 13, color: GOLD, fontWeight: 600, letterSpacing: 1 }}>
            AI-Driven Mineral Intelligence · 2026
          </div>
          <h1 style={{ fontSize: 'clamp(36px,6vw,80px)', fontWeight: 900, lineHeight: 1.1, margin: '0 0 24px', letterSpacing: -1 }}>
            Earth Intelligence<br />
            <span style={{ color: GOLD }}>for the World's</span> Minerals
          </h1>
          <p style={{ fontSize: 18, color: '#aaa', maxWidth: 620, margin: '0 auto 40px', lineHeight: 1.7 }}>
            Xeltis deploys AI, satellite imagery and machine learning to deliver JORC &amp; NI 43-101 compliant mineral intelligence across 7 countries — transforming raw exploration data into investment-grade technical reports.
          </p>
          <div style={{ display: 'flex', gap: 16, justifyContent: 'center', flexWrap: 'wrap' }}>
            <button onClick={() => navigate('/login')} style={{ padding: '14px 36px', borderRadius: 12, border: 'none', background: GOLD, color: '#000', fontWeight: 800, fontSize: 16, cursor: 'pointer' }}>Access Platform</button>
            <button onClick={() => navigate('/training')} style={{ padding: '14px 36px', borderRadius: 12, border: '1px solid rgba(255,255,255,0.2)', background: 'transparent', color: '#fff', fontWeight: 600, fontSize: 16, cursor: 'pointer' }}>Training Hub</button>
          </div>
        </div>
      </section>

      {/* KEY STATS */}
      <section style={{ padding: '0 48px 60px' }}>
        <G style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(150px,1fr))', overflow: 'hidden' }}>
          {[
            { label: 'Deal Value', value: '$756K', sub: 'contracted' },
            { label: 'Mineral Resources', value: '$1.19B+', sub: 'mapped (Densu NPV)' },
            { label: 'Reports Delivered', value: '12', sub: '6 JORC + 6 NI43-101' },
            { label: 'Countries Active', value: '7', sub: '4 continents' },
            { label: 'Professionals Trained', value: '28', sub: 'MADINI 2026' },
            { label: 'Recommend Xeltis', value: '100%', sub: 'of all respondents' },
          ].map((s, i, arr) => (
            <div key={i} style={{ padding: '28px 20px', textAlign: 'center', borderRight: i < arr.length - 1 ? '1px solid rgba(255,255,255,0.07)' : 'none' }}>
              <div style={{ fontSize: 'clamp(20px,2.5vw,30px)', fontWeight: 900, color: GOLD }}>{s.value}</div>
              <div style={{ fontSize: 13, fontWeight: 700, color: '#fff', marginTop: 4 }}>{s.label}</div>
              <div style={{ fontSize: 11, color: '#555', marginTop: 2 }}>{s.sub}</div>
            </div>
          ))}
        </G>
      </section>

      {/* GLOBAL MAP */}
      <section style={{ padding: '0 48px 60px' }}>
        <h2 style={{ fontSize: 32, fontWeight: 800, marginBottom: 8, textAlign: 'center' }}>Global Presence</h2>
        <p style={{ color: '#888', textAlign: 'center', marginBottom: 32, fontSize: 15 }}>Active across 7 countries on 4 continents</p>
        <G style={{ padding: 32 }}>
          <div style={{ position: 'relative', width: '100%', paddingBottom: '48%', borderRadius: 14, background: 'rgba(255,255,255,0.025)', overflow: 'hidden' }}>
            {/* Continent blobs */}
            <svg viewBox="0 0 1000 480" style={{ position: 'absolute', inset: 0, width: '100%', height: '100%', opacity: 0.12 }}>
              <ellipse cx="170" cy="200" rx="135" ry="115" fill="#888" />
              <ellipse cx="230" cy="360" rx="72" ry="88" fill="#888" />
              <ellipse cx="490" cy="168" rx="52" ry="47" fill="#888" />
              <ellipse cx="500" cy="300" rx="82" ry="102" fill="#888" />
              <ellipse cx="700" cy="195" rx="175" ry="112" fill="#888" />
              <ellipse cx="790" cy="375" rx="72" ry="52" fill="#888" />
            </svg>
            {/* Dots */}
            {LOCATIONS.map((loc, i) => (
              <div key={i}
                style={{ position: 'absolute', left: `${loc.x}%`, top: `${loc.y}%`, transform: 'translate(-50%,-50%)', zIndex: 10, cursor: 'pointer' }}
                onMouseEnter={() => setTooltip(i)}
                onMouseLeave={() => setTooltip(null)}
              >
                <div style={{ position: 'absolute', top: '50%', left: '50%', transform: 'translate(-50%,-50%)', width: 28, height: 28, borderRadius: '50%', background: `${loc.color}33`, animation: 'mapPulse 2s infinite' }} />
                <div style={{ width: 12, height: 12, borderRadius: '50%', background: loc.color, border: '2px solid #000', boxShadow: `0 0 10px ${loc.color}` }} />
                {tooltip === i && (
                  <div style={{ position: 'absolute', bottom: '150%', left: '50%', transform: 'translateX(-50%)', background: '#12121e', border: `1px solid ${loc.color}55`, borderRadius: 10, padding: '10px 14px', whiteSpace: 'nowrap', zIndex: 999, boxShadow: `0 4px 20px ${loc.color}33` }}>
                    <div style={{ fontSize: 13, fontWeight: 700, color: loc.color }}>{loc.country}</div>
                    <div style={{ fontSize: 12, color: '#ccc', marginTop: 2 }}>{loc.name}</div>
                    <div style={{ fontSize: 11, color: '#777', marginTop: 1 }}>{loc.role}</div>
                  </div>
                )}
              </div>
            ))}
          </div>
          {/* Legend */}
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16, marginTop: 24, justifyContent: 'center' }}>
            {LOCATIONS.map((loc, i) => (
              <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <div style={{ width: 10, height: 10, borderRadius: '50%', background: loc.color, flexShrink: 0 }} />
                <span style={{ fontSize: 13, color: '#bbb' }}><strong style={{ color: '#fff' }}>{loc.country}</strong> — {loc.role}</span>
              </div>
            ))}
          </div>
        </G>
      </section>

      {/* DEALS */}
      <section style={{ padding: '0 48px 60px' }}>
        <h2 style={{ fontSize: 32, fontWeight: 800, marginBottom: 8, textAlign: 'center' }}>Deals &amp; Contracts</h2>
        <p style={{ color: '#888', textAlign: 'center', marginBottom: 32, fontSize: 15 }}>Total contracted value: <strong style={{ color: GOLD }}>$756,200</strong></p>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(260px,1fr))', gap: 20 }}>
          {DEALS.map((d, i) => (
            <G key={i} style={{ padding: 24 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 14 }}>
                <div style={{ width: 42, height: 42, borderRadius: 12, background: `${d.color}20`, display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 22 }}>{d.country.split(' ')[0]}</div>
                <div style={{ background: `${d.color}20`, border: `1px solid ${d.color}44`, borderRadius: 20, padding: '4px 12px', fontSize: 13, fontWeight: 700, color: d.color }}>{d.value}</div>
              </div>
              <div style={{ fontSize: 16, fontWeight: 700, marginBottom: 4 }}>{d.client}</div>
              <div style={{ fontSize: 12, color: '#777', marginBottom: 8 }}>{d.country}</div>
              <div style={{ fontSize: 13, color: d.color, fontWeight: 600 }}>{d.type}</div>
            </G>
          ))}
          <G style={{ padding: 24, background: `${GOLD}0d`, border: `1px solid ${GOLD}33` }}>
            <div style={{ fontSize: 12, color: '#777', marginBottom: 10, fontWeight: 600, textTransform: 'uppercase', letterSpacing: 1 }}>Total Portfolio</div>
            <div style={{ fontSize: 44, fontWeight: 900, color: GOLD, lineHeight: 1 }}>$756,200</div>
            <div style={{ fontSize: 13, color: '#777', marginTop: 10 }}>5 active deals · 7 countries</div>
          </G>
        </div>
      </section>

      {/* MINERAL VALUES */}
      <section style={{ padding: '0 48px 60px' }}>
        <h2 style={{ fontSize: 32, fontWeight: 800, marginBottom: 8, textAlign: 'center' }}>Mineral Resources Mapped</h2>
        <p style={{ color: '#888', textAlign: 'center', marginBottom: 6, fontSize: 15 }}>6 Ghana gold concessions · Imbera Gold Corp · JORC &amp; NI 43-101</p>
        <p style={{ color: '#555', textAlign: 'center', marginBottom: 32, fontSize: 13 }}>Model: 2,500 tpd CIL · 2.00 g/t · 88% recovery · USD 3,300/oz (July 2026)</p>
        <G style={{ overflow: 'hidden', marginBottom: 20 }}>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr 1.3fr 1fr', padding: '14px 24px', borderBottom: '1px solid rgba(255,255,255,0.07)', background: 'rgba(255,255,255,0.03)' }}>
            {['Concession', 'Resource', 'Mine Life', 'Annual Revenue', 'NPV (8%)'].map((h, i) => (
              <div key={i} style={{ fontSize: 11, fontWeight: 700, color: '#555', textTransform: 'uppercase', letterSpacing: 1 }}>{h}</div>
            ))}
          </div>
          {CONCESSIONS.map((c, i) => (
            <div key={i} style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr 1.3fr 1fr', padding: '16px 24px', borderBottom: i < CONCESSIONS.length - 1 ? '1px solid rgba(255,255,255,0.05)' : 'none', background: i % 2 ? 'rgba(255,255,255,0.015)' : 'transparent' }}>
              <div style={{ fontWeight: 700 }}>{c.name}</div>
              <div style={{ color: '#aaa' }}>{c.resource}</div>
              <div style={{ color: '#aaa' }}>{c.life}</div>
              <div style={{ color: c.annualRev !== '—' ? '#34D399' : '#444', fontWeight: c.annualRev !== '—' ? 700 : 400 }}>{c.annualRev}</div>
              <div style={{ color: c.npv !== '—' ? GOLD : '#444', fontWeight: c.npv !== '—' ? 800 : 400 }}>{c.npv}</div>
            </div>
          ))}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr 1.3fr 1fr', padding: '20px 24px', background: `${GOLD}0d`, borderTop: `1px solid ${GOLD}33` }}>
            <div style={{ fontWeight: 800, color: GOLD }}>6 Total</div>
            <div style={{ color: '#aaa' }}>~52.7 Mt</div>
            <div style={{ color: '#aaa' }}>avg 11+ yrs</div>
            <div style={{ fontWeight: 800, color: '#34D399' }}>$170.4M / yr each</div>
            <div style={{ fontWeight: 800, color: GOLD }}>$369M+ Densu</div>
          </div>
        </G>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(200px,1fr))', gap: 20 }}>
          {[
            { label: 'Total Project Revenue', value: '$1.19B+', sub: 'Densu — 7-year life', color: GOLD },
            { label: 'Annual Revenue / Site', value: '$170.4M', sub: 'at $3,300/oz', color: '#34D399' },
            { label: 'Annual Net Cash Flow', value: '$86.2M', sub: 'per concession after OPEX', color: '#38BDF8' },
            { label: 'Combined Resources', value: '52.7 Mt', sub: 'gold across 6 sites', color: '#F472B6' },
          ].map((s, i) => (
            <G key={i} style={{ padding: 24, textAlign: 'center', border: `1px solid ${s.color}22` }}>
              <div style={{ fontSize: 30, fontWeight: 900, color: s.color }}>{s.value}</div>
              <div style={{ fontSize: 14, fontWeight: 700, marginTop: 6 }}>{s.label}</div>
              <div style={{ fontSize: 12, color: '#666', marginTop: 4 }}>{s.sub}</div>
            </G>
          ))}
        </div>
      </section>

      {/* TRAINING OUTCOMES */}
      <section style={{ padding: '0 48px 60px' }}>
        <h2 style={{ fontSize: 32, fontWeight: 800, marginBottom: 8, textAlign: 'center' }}>Training Outcomes</h2>
        <p style={{ color: '#888', textAlign: 'center', marginBottom: 32, fontSize: 15 }}>
          MADINI 2026 · <strong style={{ color: '#fff' }}>International Alert</strong> · Democratic Republic of Congo
        </p>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(290px,1fr))', gap: 24 }}>

          <G style={{ padding: 28 }}>
            <div style={{ fontSize: 15, fontWeight: 700, marginBottom: 20, color: GOLD }}>Service Quality Ratings</div>
            {[
              { label: 'Would Recommend Xeltis', pct: 100, color: '#34D399' },
              { label: 'Technical Expertise', pct: 86, color: GOLD },
              { label: 'Availability & Responsiveness', pct: 84, color: '#38BDF8' },
              { label: 'Content Relevance', pct: 80, color: '#A78BFA' },
              { label: 'Overall Satisfaction', pct: 76, color: '#FB923C' },
            ].map((m, i) => (
              <div key={i} style={{ marginBottom: 16 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                  <span style={{ fontSize: 13, color: '#bbb' }}>{m.label}</span>
                  <span style={{ fontSize: 13, fontWeight: 700, color: m.color }}>{m.pct}%</span>
                </div>
                <div style={{ height: 6, background: 'rgba(255,255,255,0.08)', borderRadius: 3 }}>
                  <div style={{ height: '100%', width: `${m.pct}%`, background: m.color, borderRadius: 3 }} />
                </div>
              </div>
            ))}
          </G>

          <G style={{ padding: 28 }}>
            <div style={{ fontSize: 15, fontWeight: 700, marginBottom: 20, color: GOLD }}>Program Impact</div>
            {[
              { icon: '👥', label: 'Professionals Trained', value: '28', sub: 'DRC mining sector' },
              { icon: '📜', label: 'Certificates Issued', value: '28', sub: 'XELTIS-LEARN certified' },
              { icon: '🔄', label: 'Already Applied Skills', value: '67%', sub: 'using tools in their work' },
              { icon: '⭐', label: 'Satisfaction Score', value: '3.8 / 5', sub: 'average across all criteria' },
              { icon: '🤝', label: 'Programme Partner', value: 'International Alert', sub: 'peacebuilding & DRC operations' },
            ].map((o, i) => (
              <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 14, marginBottom: 18 }}>
                <div style={{ fontSize: 24, width: 36, flexShrink: 0 }}>{o.icon}</div>
                <div>
                  <div style={{ fontSize: 17, fontWeight: 800 }}>{o.value}</div>
                  <div style={{ fontSize: 12, color: '#777' }}>{o.label} · {o.sub}</div>
                </div>
              </div>
            ))}
          </G>

          <G style={{ padding: 28 }}>
            <div style={{ fontSize: 15, fontWeight: 700, marginBottom: 20, color: GOLD }}>Knowledge Level Shift</div>
            <div style={{ marginBottom: 20 }}>
              <div style={{ fontSize: 11, color: '#555', marginBottom: 10, textTransform: 'uppercase', letterSpacing: 1 }}>Before Training</div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                {['Faible', 'Moyen', 'Moyen', 'Moyen', 'Moyen', 'Excellent'].map((l, i) => (
                  <div key={i} style={{ padding: '4px 12px', borderRadius: 20, background: l === 'Faible' ? '#F4717122' : l === 'Moyen' ? '#FB923C22' : '#34D39922', fontSize: 12, color: l === 'Faible' ? '#F47171' : l === 'Moyen' ? '#FB923C' : '#34D399' }}>{l}</div>
                ))}
              </div>
            </div>
            <div style={{ width: '100%', height: 1, background: 'rgba(255,255,255,0.07)', margin: '20px 0' }} />
            <div style={{ marginBottom: 20 }}>
              <div style={{ fontSize: 11, color: '#555', marginBottom: 10, textTransform: 'uppercase', letterSpacing: 1 }}>After Training</div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                {['Bon', 'Bon', 'Bon', 'Bon', 'Bon', 'Excellent'].map((l, i) => (
                  <div key={i} style={{ padding: '4px 12px', borderRadius: 20, background: l === 'Excellent' ? `${GOLD}22` : '#34D39922', fontSize: 12, fontWeight: 700, color: l === 'Excellent' ? GOLD : '#34D399' }}>{l}</div>
                ))}
              </div>
            </div>
            <div style={{ padding: 18, background: '#34D39910', border: '1px solid #34D39933', borderRadius: 14 }}>
              <div style={{ fontSize: 36, fontWeight: 900, color: '#34D399' }}>100%</div>
              <div style={{ fontSize: 13, color: '#888', marginTop: 6 }}>of participants would recommend Xeltis training to their peers</div>
            </div>
          </G>
        </div>
      </section>

      {/* 2026 HIGHLIGHTS */}
      <section style={{ padding: '0 48px 60px' }}>
        <h2 style={{ fontSize: 32, fontWeight: 800, marginBottom: 8, textAlign: 'center' }}>2026 Achievements</h2>
        <p style={{ color: '#888', textAlign: 'center', marginBottom: 32, fontSize: 15 }}>A year of delivery across 4 continents</p>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(220px,1fr))', gap: 20 }}>
          {[
            { icon: '📄', title: '12 Technical Reports', sub: '6 JORC + 6 NI 43-101\nImbera Gold Corp, Ghana', color: GOLD },
            { icon: '🎓', title: '28 Professionals Trained', sub: 'MADINI 2026 programme\nDRC, with International Alert', color: '#34D399' },
            { icon: '📱', title: 'App on Google Play', sub: 'Xeltis mobile app\npublished 2026', color: '#38BDF8' },
            { icon: '🌐', title: 'Training Platform Live', sub: 'app.xeltis.org/training\nFull certification system', color: '#A78BFA' },
            { icon: '🤝', title: '5 Active Deals', sub: '$756,200 contracted\nacross 7 countries', color: '#FB923C' },
            { icon: '⛏️', title: '$1.19B+ Mapped', sub: 'Mineral resources identified\nusing AI & satellite data', color: '#F472B6' },
          ].map((h, i) => (
            <G key={i} style={{ padding: 24, border: `1px solid ${h.color}20` }}>
              <div style={{ fontSize: 36, marginBottom: 12 }}>{h.icon}</div>
              <div style={{ fontSize: 16, fontWeight: 800, color: h.color, marginBottom: 8 }}>{h.title}</div>
              <div style={{ fontSize: 13, color: '#666', lineHeight: 1.65, whiteSpace: 'pre-line' }}>{h.sub}</div>
            </G>
          ))}
        </div>
      </section>

      {/* CTA */}
      <section style={{ padding: '20px 48px 100px', textAlign: 'center' }}>
        <G style={{ padding: '64px 48px', maxWidth: 700, margin: '0 auto', position: 'relative', overflow: 'hidden' }}>
          <div style={{ position: 'absolute', top: '50%', left: '50%', transform: 'translate(-50%,-50%)', width: 400, height: 400, background: `${GOLD}0a`, borderRadius: '50%', filter: 'blur(80px)', pointerEvents: 'none' }} />
          <div style={{ position: 'relative', zIndex: 1 }}>
            <div style={{ fontSize: 34, fontWeight: 900, marginBottom: 16 }}>Ready to explore your minerals?</div>
            <p style={{ color: '#888', fontSize: 16, marginBottom: 32, lineHeight: 1.6 }}>Access AI-powered mineral intelligence, JORC & NI 43-101 reports, and real-time exploration data.</p>
            <button onClick={() => navigate('/login')} style={{ padding: '16px 48px', borderRadius: 14, border: 'none', background: GOLD, color: '#000', fontWeight: 800, fontSize: 18, cursor: 'pointer' }}>
              Get Started →
            </button>
          </div>
        </G>
      </section>

      {/* FOOTER */}
      <footer style={{ borderTop: '1px solid rgba(255,255,255,0.07)', padding: '32px 48px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 16 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <span style={{ color: GOLD, fontWeight: 900, fontSize: 18, letterSpacing: 2 }}>XELTIS</span>
          <span style={{ color: '#333', fontSize: 13 }}>· Company No. 16249466 · London, United Kingdom</span>
        </div>
        <div style={{ display: 'flex', gap: 24 }}>
          {[['Privacy Policy', '/privacy-policy'], ['Terms', '/terms-of-service'], ['Training', '/training'], ['Survey', '/survey']].map(([label, path]) => (
            <span key={label} onClick={() => navigate(path)} style={{ color: '#555', fontSize: 13, cursor: 'pointer' }}>{label}</span>
          ))}
        </div>
        <div style={{ color: '#333', fontSize: 12 }}>© 2026 Xeltis Ltd. All rights reserved.</div>
      </footer>

      <style>{`
        @keyframes mapPulse {
          0%   { transform: translate(-50%,-50%) scale(1); opacity: 0.7; }
          70%  { transform: translate(-50%,-50%) scale(2.8); opacity: 0; }
          100% { transform: translate(-50%,-50%) scale(1); opacity: 0; }
        }
      `}</style>
    </div>
  );
}
