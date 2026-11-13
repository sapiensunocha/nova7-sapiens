import React from 'react';
import SlideWrapper from './SlideWrapper';

export default function Slide11Global({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s11"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '360px', height: '360px', background: '#4ADE80', top: '-100px', right: '-80px', animationDuration: '10s' },
        { width: '220px', height: '220px', background: '#FFC107', bottom: '-60px', left: '80px', animationDuration: '9s', animationDelay: '-2s' }
      ]}
    >
      <div style={{ position: 'absolute', top: 0, left: 0, right: 0, bottom: '50px', display: 'flex', flexDirection: 'row', alignItems: 'center', padding: '50px 55px 50px 110px', gap: '44px', zIndex: 5 }}>
        {/* Left text */}
        <div style={{ flex: '0 0 46%', minWidth: 0, display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
          <div className="eyebrow fade-up d1">Step 9 of 9 · Global Reach</div>
          <h2 className="fade-up d2" style={{ fontSize: 'clamp(22px,2.6vw,36px)', marginBottom: '12px' }}>
            Global Satellite<br /><span className="gold">Coverage</span>
          </h2>
          <p className="fade-up d3" style={{ marginBottom: '16px' }}>
            Xeltis satellite coverage spans every continent, every mineral jurisdiction — no field access, no permits, no logistics delays.
          </p>
          <div className="fade-up d4" style={{ display: 'flex', flexDirection: 'column', gap: '9px' }}>
            {[
              { color: '#4ADE80', label: '190+ countries covered', sub: 'Full global satellite data availability' },
              { color: '#FFC107', label: 'No field access required', sub: 'Remote-first exploration — scan from any browser' },
              { color: '#38BDF8', label: '5-day satellite revisit cycle', sub: 'Fresh data every 5 days via Sentinel-2 constellation' }
            ].map((item, i) => (
              <div key={i} style={{ display: 'flex', alignItems: 'center', gap: '10px', background: 'rgba(255,255,255,0.03)', border: '1px solid rgba(255,193,7,0.15)', borderRadius: '8px', padding: '10px 14px' }}>
                <div style={{ width: '8px', height: '8px', borderRadius: '50%', background: item.color, flexShrink: 0 }} />
                <div>
                  <div style={{ fontSize: '13px', color: '#fff', fontWeight: 700 }}>{item.label}</div>
                  <div style={{ fontSize: '11px', color: '#888' }}>{item.sub}</div>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Right — globe coverage animation */}
        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
          <div className="cov-wrap" style={{ width: '260px', height: '260px', position: 'relative' }}>
            {[80, 140, 200, 260].map((size, i) => (
              <div
                key={i}
                className="cov-circle"
                style={{
                  width: `${size}px`,
                  height: `${size}px`,
                  marginLeft: `-${size / 2}px`,
                  marginTop: `-${size / 2}px`,
                  animationDelay: `${i * 0.5}s`
                }}
              />
            ))}
            <div style={{ position: 'absolute', top: '50%', left: '50%', transform: 'translate(-50%,-50%)', textAlign: 'center' }}>
              <div style={{ fontFamily: 'Inter, sans-serif', fontSize: '36px', fontWeight: 900, color: '#FFC107' }}>190+</div>
              <div style={{ fontSize: '11px', color: '#888' }}>Countries</div>
            </div>
          </div>
          <div style={{ marginTop: '20px', display: 'flex', gap: '24px' }}>
            {[
              { n: '5d', l: 'Revisit cycle' },
              { n: '10m', l: 'Resolution' },
              { n: '24/7', l: 'Availability' }
            ].map((s, i) => (
              <div key={i} className="stat">
                <div className="num" style={{ fontSize: '24px' }}>{s.n}</div>
                <div className="lbl">{s.l}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </SlideWrapper>
  );
}
