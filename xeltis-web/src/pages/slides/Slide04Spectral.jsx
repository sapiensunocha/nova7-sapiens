import React from 'react';
import SlideWrapper from './SlideWrapper';

const INDICES = [
  { color: '#EF4444', label: 'Fe-Oxide Index', formula: '(B4−B2)/(B4+B2)', desc: 'Iron-oxide abundance — primary gold & copper indicator' },
  { color: '#FFC107', label: 'Clay Mineral Index', formula: 'B6 / B7', desc: 'Hydrothermal clay alteration mapping' },
  { color: '#8B5CF6', label: 'Silicification Index', formula: 'SWIR-2 band ratio', desc: 'Silica flooding — classic gold mineralization proxy' },
  { color: '#10B981', label: 'Carbonate Index', formula: 'B11 / B12', desc: 'Carbonate presence — skarn and limestone-hosted deposits' }
];

export default function Slide04Spectral({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s04"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '360px', height: '360px', background: '#8B5CF6', top: '-100px', right: '-80px', animationDuration: '10s' },
        { width: '220px', height: '220px', background: '#EF4444', bottom: '-60px', left: '80px', animationDuration: '9s', animationDelay: '-2s' }
      ]}
    >
      <div style={{ position: 'absolute', top: 0, left: 0, right: 0, bottom: '50px', display: 'flex', flexDirection: 'row', alignItems: 'center', padding: '50px 55px 50px 110px', gap: '44px', zIndex: 5 }}>
        {/* Left text */}
        <div style={{ flex: '0 0 46%', minWidth: 0, display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
          <div className="eyebrow fade-up d1">Step 2 of 9 · Spectral Processing</div>
          <h2 className="fade-up d2" style={{ fontSize: 'clamp(22px,2.6vw,36px)', marginBottom: '12px' }}>
            Spectral Band<br /><span className="gold">Analysis</span>
          </h2>
          <p className="fade-up d3" style={{ marginBottom: '16px' }}>
            Four mineral indices computed from raw band ratios pinpoint alteration zones with precision.
          </p>
          <div className="fade-up d4" style={{ display: 'flex', flexDirection: 'column', gap: '9px' }}>
            {INDICES.map((item, i) => (
              <div key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', background: 'rgba(255,255,255,0.03)', border: '1px solid rgba(255,193,7,0.15)', borderRadius: '8px', padding: '10px 14px' }}>
                <div style={{ width: '8px', height: '8px', borderRadius: '50%', background: item.color, flexShrink: 0, marginTop: '4px' }} />
                <div>
                  <div style={{ fontSize: '13px', color: '#fff', fontWeight: 700 }}>{item.label} <span style={{ color: item.color, fontFamily: 'monospace', fontSize: '11px' }}>{item.formula}</span></div>
                  <div style={{ fontSize: '11px', color: '#888' }}>{item.desc}</div>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Right photo */}
        <div style={{ flex: 1 }}>
          <div style={{ fontSize: '10px', color: '#FFC107', fontWeight: 800, letterSpacing: '0.15em', textTransform: 'uppercase', marginBottom: '4px' }}>Spectral Analysis</div>
          <div style={{ borderRadius: '12px', overflow: 'hidden', border: '1px solid rgba(255,193,7,0.2)' }}>
            <img src="/platform-screenshots/platform-twin.png" alt="NOVA7 3D block model — spectral analysis result showing grade zones" style={{ width: '100%', height: '280px', objectFit: 'cover', display: 'block' }} />
            <div style={{ padding: '10px 14px', background: 'rgba(255,255,255,0.03)', fontSize: '11px', color: '#888' }}>
              False-colour composite showing Fe-oxide anomaly (red) over target area
            </div>
          </div>
        </div>
      </div>
    </SlideWrapper>
  );
}
