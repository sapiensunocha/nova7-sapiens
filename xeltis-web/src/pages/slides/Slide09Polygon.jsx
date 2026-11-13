import React from 'react';
import SlideWrapper from './SlideWrapper';

export default function Slide09Polygon({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s09"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '360px', height: '360px', background: '#FFC107', top: '-100px', right: '-80px', animationDuration: '10s' },
        { width: '220px', height: '220px', background: '#38BDF8', bottom: '-60px', left: '80px', animationDuration: '9s', animationDelay: '-2s' }
      ]}
    >
      <div style={{ position: 'absolute', top: 0, left: 0, right: 0, bottom: '50px', display: 'flex', flexDirection: 'row', alignItems: 'center', padding: '50px 55px 50px 110px', gap: '44px', zIndex: 5 }}>
        {/* Left text */}
        <div style={{ flex: '0 0 46%', minWidth: 0, display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
          <div className="eyebrow fade-up d1">Step 7 of 9 · Area Scanning</div>
          <h2 className="fade-up d2" style={{ fontSize: 'clamp(22px,2.6vw,36px)', marginBottom: '12px' }}>
            Multi-Point<br /><span className="gold">Polygon Scanning</span>
          </h2>
          <p className="fade-up d3" style={{ marginBottom: '16px' }}>
            Scan entire tenement areas or exploration blocks in one operation. Xeltis aggregates spectral data across the full polygon perimeter and interior.
          </p>
          <div className="fade-up d4" style={{ display: 'flex', flexDirection: 'column', gap: '9px' }}>
            {[
              { color: '#FFC107', label: 'Point or polygon input', sub: 'Single coordinate or multi-vertex boundary' },
              { color: '#38BDF8', label: 'Full area spectral aggregation', sub: 'Min · max · mean across the entire target zone' },
              { color: '#4ADE80', label: '190+ countries covered', sub: 'No field access required — global satellite coverage' }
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

        {/* Right — map animation */}
        <div style={{ flex: 1 }}>
          <div style={{ fontSize: '10px', color: '#FFC107', fontWeight: 800, letterSpacing: '0.15em', textTransform: 'uppercase', marginBottom: '4px' }}>Smart Grid Map</div>
          <div style={{ borderRadius: '12px', overflow: 'hidden', border: '1px solid rgba(255,193,7,0.2)', background: 'rgba(0,100,200,0.06)', minHeight: '280px', display: 'flex', alignItems: 'center', justifyContent: 'center', position: 'relative' }}>
            {/* Animated map pins */}
            <div className="map-wrap" style={{ width: '100%', height: '280px', position: 'relative', background: 'rgba(0,100,200,0.06)' }}>
              {[
                { top: '30%', left: '20%', delay: '0s' },
                { top: '50%', left: '45%', delay: '0.3s' },
                { top: '25%', left: '65%', delay: '0.6s' },
                { top: '65%', left: '30%', delay: '0.9s' },
                { top: '70%', left: '70%', delay: '1.2s' },
                { top: '45%', left: '80%', delay: '1.5s' }
              ].map((pin, i) => (
                <div key={i} className="map-pin" style={{ top: pin.top, left: pin.left, animationDelay: pin.delay }}>
                  <i className="fas fa-map-marker-alt" />
                </div>
              ))}
              {/* Polygon overlay */}
              <svg style={{ position: 'absolute', inset: 0, width: '100%', height: '100%' }}>
                <polygon
                  points="20%,30% 65%,25% 80%,45% 70%,70% 30%,65% 20%,50%"
                  fill="rgba(255,193,7,0.05)"
                  stroke="rgba(255,193,7,0.4)"
                  strokeWidth="1.5"
                  strokeDasharray="6,3"
                />
              </svg>
            </div>
          </div>
          <div style={{ padding: '10px 14px', fontSize: '11px', color: '#888' }}>
            Polygon scan — full tenement area spectral aggregation
          </div>
        </div>
      </div>
    </SlideWrapper>
  );
}
