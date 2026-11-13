import React from 'react';
import SlideWrapper from './SlideWrapper';

export default function Slide01Cover({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s01"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '500px', height: '500px', background: '#FFC107', top: '-150px', right: '-100px', animationDuration: '10s' },
        { width: '300px', height: '300px', background: '#0066ff', bottom: '-100px', left: '200px', animationDuration: '7s', animationDelay: '-3s' }
      ]}
    >
      {/* Earth Globe */}
      <div className="earth-wrap">
        <div className="globe">
          <div className="globe-grid" />
          <div className="globe-shine" />
        </div>
        <div className="orbit orbit1">
          <div className="sat" style={{ position: 'absolute', top: '-4px', left: '50%' }} />
        </div>
        <div className="orbit orbit2">
          <div className="sat" style={{ position: 'absolute', bottom: '-4px', right: '20%' }} />
        </div>
        <div className="orbit orbit3">
          <div className="sat" style={{ position: 'absolute', top: '20%', right: '-4px' }} />
        </div>
      </div>

      {/* Left content */}
      <div style={{ maxWidth: '55%' }}>
        <div className="eyebrow fade-up d1">Confidential Investor Presentation · 2026</div>
        <h1 className="fade-up d2" style={{ marginBottom: '16px' }}>
          AI-Powered<br />
          <span className="gold">Mineral Exploration</span><br />
          at Satellite Scale
        </h1>
        <p className="fade-up d3" style={{ fontSize: '17px', maxWidth: '480px', marginBottom: '28px' }}>
          Xeltis Intelligence transforms raw satellite data into JORC- and NI 43-101-compliant
          mineral reports in hours — not years.
        </p>
        <div className="fade-up d4" style={{ display: 'flex', gap: '40px' }}>
          <div className="stat">
            <div className="num">48h</div>
            <div className="lbl">Report delivery</div>
          </div>
          <div className="stat">
            <div className="num">73%</div>
            <div className="lbl">Cost reduction vs. traditional</div>
          </div>
          <div className="stat">
            <div className="num">190+</div>
            <div className="lbl">Countries covered</div>
          </div>
        </div>
      </div>
    </SlideWrapper>
  );
}
