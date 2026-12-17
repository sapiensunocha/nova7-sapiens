import React from 'react';
import SlideWrapper from './SlideWrapper';

export default function Slide03Satellite({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s03"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '360px', height: '360px', background: '#FFC107', top: '-100px', right: '-80px', animationDuration: '10s' },
        { width: '220px', height: '220px', background: '#0066ff', bottom: '-60px', left: '80px', animationDuration: '9s', animationDelay: '-4s' }
      ]}
    >
      <div style={{ position: 'absolute', top: 0, left: 0, right: 0, bottom: '50px', display: 'flex', flexDirection: 'row', alignItems: 'center', padding: '50px 55px 50px 110px', gap: '44px', zIndex: 5 }}>
        {/* Left text column */}
        <div style={{ flex: '0 0 46%', minWidth: 0, display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
          <div className="eyebrow fade-up d1">Step 1 of 9 · Data Acquisition</div>
          <h2 className="fade-up d2" style={{ fontSize: 'clamp(22px,2.6vw,36px)', marginBottom: '12px' }}>
            Satellite Data<br /><span className="gold">Acquisition</span>
          </h2>
          <p className="fade-up d3" style={{ marginBottom: '16px' }}>
            Xeltis ingests multi-source satellite imagery for every scan — no ground equipment required.
          </p>
          <div className="fade-up d4" style={{ display: 'flex', flexDirection: 'column', gap: '9px' }}>
            {[
              { color: '#FFC107', label: 'Sentinel-2', sub: '13 bands · 10 m · 5-day revisit' },
              { color: '#38BDF8', label: 'Landsat-8 OLI/TIRS', sub: '30 m optical + thermal' },
              { color: '#C084FC', label: 'SAR Backscatter', sub: 'Cloud-penetrating synthetic aperture radar' }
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

        {/* Right photo */}
        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: '8px' }}>
          <div style={{ fontSize: '10px', color: '#FFC107', fontWeight: 800, letterSpacing: '0.15em', textTransform: 'uppercase', marginBottom: '4px' }}>Satellite Imagery</div>
          <div style={{ borderRadius: '12px', overflow: 'hidden', border: '1px solid rgba(255,193,7,0.2)' }}>
            <img src="/platform-screenshots/platform-stockpile.png" alt="NOVA7 live satellite scan — real iron ore mine AI grade analysis" style={{ width: '100%', height: '280px', objectFit: 'cover', display: 'block' }} />
            <div style={{ padding: '10px 14px', background: 'rgba(255,255,255,0.03)', fontSize: '11px', color: '#888' }}>
              Multi-source satellite data cube — Sentinel-2 · Landsat-8 · SAR
            </div>
          </div>
        </div>
      </div>
    </SlideWrapper>
  );
}
