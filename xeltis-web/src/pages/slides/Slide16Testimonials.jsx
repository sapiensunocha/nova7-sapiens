import React from 'react';
import SlideWrapper from './SlideWrapper';

const TESTIMONIALS = [
  {
    text: 'The Ludwig Quarry scan gave us a credible baseline for our asset sale — something we could not get from traditional methods at this stage of the process.',
    name: 'Barbara Ludwig',
    role: 'Owner, Ludwig Quarry'
  },
  {
    text: 'Xeltis removes the biggest bottleneck in early-stage exploration — the 12-month wait before you even know if a site is worth drilling.',
    name: 'Mining Indaba Delegate',
    role: 'Africa Mining Summit 2026'
  },
  {
    text: 'The integration with ArcGIS means our existing GIS teams can consume Xeltis outputs immediately — zero learning curve.',
    name: 'GIS Integration Partner',
    role: 'ArcGIS / Esri'
  }
];

export default function Slide16Testimonials({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s16"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '400px', height: '400px', background: '#FFC107', top: '-120px', right: '-80px', animationDuration: '11s' },
        { width: '250px', height: '250px', background: '#C084FC', bottom: '-80px', left: '100px', animationDuration: '8s', animationDelay: '-3s' }
      ]}
    >
      <div className="eyebrow fade-up d1">Social Proof</div>
      <h2 className="fade-up d2">
        What Our Clients <span className="gold">Are Saying</span>
      </h2>

      <div className="grid3 fade-up d3" style={{ marginBottom: '24px' }}>
        {TESTIMONIALS.map((t, i) => (
          <div className="test-card" key={i}>
            <div className="test-quote">&ldquo;</div>
            <p className="test-text">{t.text}</p>
            <div className="test-name">{t.name}</div>
            <div className="test-role">{t.role}</div>
          </div>
        ))}
      </div>

      {/* Stats row */}
      <div className="fade-up d4" style={{ display: 'flex', gap: '40px', justifyContent: 'center' }}>
        {[
          { num: '48h', lbl: 'Report delivery' },
          { num: '73%', lbl: 'Cost reduction' },
          { num: '190+', lbl: 'Countries' },
          { num: '$75K', lbl: 'Active deal value' }
        ].map((s, i) => (
          <div className="stat" key={i}>
            <div className="num">{s.num}</div>
            <div className="lbl">{s.lbl}</div>
          </div>
        ))}
      </div>
    </SlideWrapper>
  );
}
