import React from 'react';
import SlideWrapper from './SlideWrapper';

const STEPS = [
  { num: 1, color: '#FFC107', label: 'Coordinates', sub: 'Point or polygon input' },
  { num: 2, color: '#38BDF8', label: 'Satellite Ingestion', sub: 'Multi-source data cube' },
  { num: 3, color: '#C084FC', label: 'Spectral Analysis', sub: 'Band index computation' },
  { num: 4, color: '#34D399', label: 'AI / MCDA Scoring', sub: 'Confidence % output' },
  { num: 5, color: '#FBBF24', label: 'Depth & Tonnage', sub: 'SAR-derived model' },
  { num: 6, color: '#F87171', label: 'Report Generation', sub: 'JORC & NI 43-101' },
  { num: 7, color: '#4ADE80', label: 'PDF + Blockchain', sub: 'SHA-256 anchored' }
];

export default function Slide17HowItWorks({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s17"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '400px', height: '400px', background: '#FFC107', top: '-120px', right: '-80px', animationDuration: '11s' },
        { width: '250px', height: '250px', background: '#38BDF8', bottom: '-80px', left: '100px', animationDuration: '8s', animationDelay: '-3s' }
      ]}
    >
      <div className="eyebrow fade-up d1">Process</div>
      <h2 className="fade-up d2">
        From Coordinates to Compliant Report<br />
        <span className="gold">in 7 Steps</span>
      </h2>

      {/* 3-row step diagram */}
      <div className="card fade-up d3" style={{ padding: '24px 20px', marginTop: '8px' }}>
        {/* Row 1: step labels */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(7, 1fr)', gap: '8px', marginBottom: '8px' }}>
          {STEPS.map((s, i) => (
            <div key={i} style={{ textAlign: 'center', fontSize: '10px', fontWeight: 800, color: s.color, letterSpacing: '0.08em', textTransform: 'uppercase' }}>
              Step {s.num}
            </div>
          ))}
        </div>

        {/* Row 2: circles + connecting line */}
        <div style={{ position: 'relative', display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '8px 0', marginBottom: '8px' }}>
          {/* Rainbow connecting line */}
          <div style={{
            position: 'absolute',
            top: '50%',
            left: 'calc(100% / 14)',
            right: 'calc(100% / 14)',
            height: '3px',
            background: 'linear-gradient(to right, #FFC107, #38BDF8, #C084FC, #34D399, #FBBF24, #F87171, #4ADE80)',
            transform: 'translateY(-50%)',
            zIndex: 0
          }} />
          {STEPS.map((s, i) => (
            <div key={i} style={{
              width: '44px', height: '44px', borderRadius: '50%',
              background: '#000', border: `3px solid ${s.color}`,
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              fontFamily: 'Inter, sans-serif', fontSize: '14px', fontWeight: 900, color: s.color,
              position: 'relative', zIndex: 2, flexShrink: 0,
              boxShadow: `0 0 12px ${s.color}44`
            }}>
              {s.num}
            </div>
          ))}
        </div>

        {/* Row 3: step names */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(7, 1fr)', gap: '8px' }}>
          {STEPS.map((s, i) => (
            <div key={i} style={{ textAlign: 'center' }}>
              <div style={{ fontSize: '11px', color: '#fff', fontWeight: 700, marginBottom: '2px' }}>{s.label}</div>
              <div style={{ fontSize: '10px', color: '#888' }}>{s.sub}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Bottom note */}
      <p className="fade-up d4" style={{ marginTop: '12px', fontSize: '13px', textAlign: 'center', color: '#888' }}>
        Every step is automated, auditable, and delivered within <span className="gold" style={{ fontWeight: 800 }}>48 hours</span> — from any browser, anywhere in the world.
      </p>
    </SlideWrapper>
  );
}
