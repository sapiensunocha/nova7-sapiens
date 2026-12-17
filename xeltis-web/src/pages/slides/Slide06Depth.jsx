import React from 'react';
import SlideWrapper from './SlideWrapper';

export default function Slide06Depth({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s06"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '360px', height: '360px', background: '#34D399', top: '-100px', right: '-80px', animationDuration: '10s' },
        { width: '220px', height: '220px', background: '#FFC107', bottom: '-60px', left: '80px', animationDuration: '9s', animationDelay: '-2s' }
      ]}
    >
      <div style={{ position: 'absolute', top: 0, left: 0, right: 0, bottom: '50px', display: 'flex', flexDirection: 'row', alignItems: 'center', padding: '50px 55px 50px 110px', gap: '44px', zIndex: 5 }}>
        {/* Left text */}
        <div style={{ flex: '0 0 46%', minWidth: 0, display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
          <div className="eyebrow fade-up d1">Step 4 of 9 · Subsurface Modelling</div>
          <h2 className="fade-up d2" style={{ fontSize: 'clamp(22px,2.6vw,36px)', marginBottom: '12px' }}>
            Depth & Tonnage<br /><span className="gold">Modelling</span>
          </h2>
          <p className="fade-up d3" style={{ marginBottom: '16px' }}>
            SAR backscatter penetrates surface cover to estimate mineralisation depth and indicative resource tonnage — no drilling required.
          </p>
          <div className="fade-up d4" style={{ display: 'flex', flexDirection: 'column', gap: '9px' }}>
            {[
              { color: '#34D399', label: 'SAR-derived depth range', sub: 'Synthetic aperture radar backscatter penetration' },
              { color: '#FFC107', label: 'Indicative tonnage estimate', sub: 'Not drill-confirmed — JORC Table 1 compliant' },
              { color: '#F87171', label: 'Deposit type assignment', sub: 'Porphyry · skarn · VMS · sediment-hosted · placer' }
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
        <div style={{ flex: 1 }}>
          <div style={{ fontSize: '10px', color: '#FFC107', fontWeight: 800, letterSpacing: '0.15em', textTransform: 'uppercase', marginBottom: '4px' }}>SAR Depth Model</div>
          <div style={{ borderRadius: '12px', overflow: 'hidden', border: '1px solid rgba(255,193,7,0.2)' }}>
            <img src="/platform-screenshots/platform-rockscanner.png" alt="NOVA7 Rock Scanner — live spectrometer input and geological sample analysis" style={{ width: '100%', height: '280px', objectFit: 'cover', display: 'block' }} />
            <div style={{ padding: '10px 14px', background: 'rgba(255,255,255,0.03)', fontSize: '11px', color: '#888' }}>
              SAR-derived depth cross-section with indicative resource envelope
            </div>
          </div>
        </div>
      </div>
    </SlideWrapper>
  );
}
