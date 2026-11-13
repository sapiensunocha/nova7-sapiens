import React from 'react';
import SlideWrapper from './SlideWrapper';

const CONTACTS = [
  {
    icon: 'fa-envelope',
    title: 'Email',
    value: 'sndatabaye@worlddisastercenter.org',
    sub: 'Direct line to Sapiens Ndatabaye, CEO'
  },
  {
    icon: 'fa-globe',
    title: 'Platform URL',
    value: 'xeltis-frontend-382117221028.us-central1.run.app',
    sub: 'Live demo available — no account required'
  },
  {
    icon: 'fa-gem',
    title: 'Active Deal',
    value: 'Ludwig Quarry — $75,000 success fee',
    sub: 'Asset sale advisory in progress · 2026'
  },
  {
    icon: 'fa-calendar-alt',
    title: 'Schedule a Demonstration',
    value: 'Book a 30-minute live scan session',
    sub: 'We scan any location of your choice in real time'
  }
];

export default function Slide20Contact({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s20"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '500px', height: '500px', background: '#FFC107', top: '-150px', right: '-100px', animationDuration: '10s' },
        { width: '300px', height: '300px', background: '#0066ff', bottom: '-100px', left: '200px', animationDuration: '7s', animationDelay: '-3s' }
      ]}
    >
      <div className="eyebrow fade-up d1">Get Started</div>
      <h2 className="fade-up d2">
        Let&apos;s Build the Future of<br />
        <span className="gold">Mineral Intelligence Together</span>
      </h2>
      <p className="fade-up d3" style={{ marginBottom: '20px', maxWidth: '600px' }}>
        Xeltis is actively seeking strategic partners, early-stage investors, and pilot clients in the mining and exploration sector.
      </p>

      <div className="grid2 fade-up d4" style={{ marginBottom: '24px' }}>
        {CONTACTS.map((c, i) => (
          <div className="contact-card" key={i}>
            <div className="contact-icon"><i className={`fas ${c.icon}`} /></div>
            <div>
              <h3 style={{ fontSize: '14px', marginBottom: '4px' }}>{c.title}</h3>
              <p style={{ fontSize: '13px', color: '#FFC107', fontWeight: 600, marginBottom: '2px' }}>{c.value}</p>
              <p style={{ fontSize: '11px' }}>{c.sub}</p>
            </div>
          </div>
        ))}
      </div>

      {/* Big brand sign-off */}
      <div className="fade-up d5" style={{ textAlign: 'center' }}>
        <div style={{
          fontFamily: 'Inter, sans-serif', fontSize: 'clamp(28px,3.5vw,48px)',
          fontWeight: 900, color: '#FFC107', letterSpacing: '-0.02em', lineHeight: 1
        }}>
          Xeltis Intelligence
        </div>
        <div style={{ fontSize: '14px', color: '#888', marginTop: '8px', letterSpacing: '0.15em', textTransform: 'uppercase' }}>
          AI-Powered Mineral Exploration at Satellite Scale
        </div>
        <div style={{ marginTop: '12px', fontSize: '11px', color: 'rgba(255,193,7,0.4)', letterSpacing: '0.1em' }}>
          Proprietary &amp; Confidential · 2026
        </div>
      </div>
    </SlideWrapper>
  );
}
