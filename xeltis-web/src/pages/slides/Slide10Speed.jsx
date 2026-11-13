import React from 'react';
import SlideWrapper from './SlideWrapper';

const COMPARISON = [
  { step: 'Site Selection & Access', trad: '8 weeks', xlt: '< 1 hour', saved: '99%' },
  { step: 'Geophysical Survey', trad: '3–6 months', xlt: 'Automated', saved: '100%' },
  { step: 'Geochemical Sampling', trad: '2–4 months', xlt: 'Automated', saved: '100%' },
  { step: 'Data Compilation', trad: '4–8 weeks', xlt: '< 10 min', saved: '98%' },
  { step: 'Report Writing', trad: '4–12 weeks', xlt: 'Automated', saved: '100%' },
  { step: 'Total Timeline', trad: '12–24 months', xlt: '< 48 hours', saved: '73%+ cost' },
];

export default function Slide10Speed({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s10"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '400px', height: '400px', background: '#FFC107', top: '-120px', right: '-100px', animationDuration: '10s' },
        { width: '250px', height: '250px', background: '#34D399', bottom: '-80px', left: '100px', animationDuration: '8s', animationDelay: '-3s' }
      ]}
    >
      {/* Top row: title + 3 stat pills */}
      <div className="fade-up d1" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '20px' }}>
        <div>
          <div className="eyebrow">Step 8 of 9 · Speed Advantage</div>
          <h2 style={{ fontSize: 'clamp(22px,2.6vw,36px)', marginBottom: 0 }}>
            From Scan to Report<br /><span className="gold">in Under 48 Hours</span>
          </h2>
        </div>
        <div style={{ display: 'flex', gap: '16px', flexShrink: 0 }}>
          {[
            { num: '12–24mo', label: 'Traditional timeline' },
            { num: '< 48h', label: 'Xeltis delivery' },
            { num: '73%', label: 'Cost saved' }
          ].map((s, i) => (
            <div key={i} style={{ textAlign: 'center', background: 'rgba(255,193,7,0.08)', border: '1px solid rgba(255,193,7,0.25)', borderRadius: '12px', padding: '12px 18px', minWidth: '100px' }}>
              <div style={{ fontFamily: 'Inter, sans-serif', fontSize: '20px', fontWeight: 900, color: i === 0 ? 'rgba(255,100,100,0.8)' : '#FFC107' }}>{s.num}</div>
              <div style={{ fontSize: '10px', color: '#888', marginTop: '4px' }}>{s.label}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Comparison table */}
      <div className="fade-up d3" style={{ overflow: 'auto', maxHeight: '480px' }}>
        <table>
          <thead>
            <tr>
              <th>Exploration Step</th>
              <th>Traditional Method</th>
              <th style={{ color: '#FFC107' }}>Xeltis Intelligence</th>
              <th>Time Saved</th>
            </tr>
          </thead>
          <tbody>
            {COMPARISON.map((row, i) => (
              <tr key={i} style={i === COMPARISON.length - 1 ? { background: 'rgba(255,193,7,0.05)' } : {}}>
                <td style={{ color: i === COMPARISON.length - 1 ? '#fff' : '#888', fontWeight: i === COMPARISON.length - 1 ? 700 : 400 }}>{row.step}</td>
                <td style={{ color: 'rgba(255,100,100,0.7)' }}>{row.trad}</td>
                <td style={{ color: '#FFC107', fontWeight: 700 }}>{row.xlt}</td>
                <td style={{ color: '#34D399' }}>{row.saved}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </SlideWrapper>
  );
}
