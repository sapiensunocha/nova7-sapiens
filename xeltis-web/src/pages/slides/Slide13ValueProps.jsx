import React from 'react';
import SlideWrapper from './SlideWrapper';

const VALUE_PROPS = [
  { icon: 'fa-bolt', title: 'Speed', desc: 'From coordinates to compliant report in under 48 hours — 300× faster than traditional methods.' },
  { icon: 'fa-coins', title: 'Cost Efficiency', desc: '73% cost reduction versus traditional ground exploration programs — from $500K to $99.' },
  { icon: 'fa-shield-alt', title: 'Regulatory Compliance', desc: 'JORC (2012) and NI 43-101 reports generated automatically with real ECI values from actual scans.' },
  { icon: 'fa-globe', title: 'Global Reach', desc: '190+ countries covered. No field access, no permits, no logistics — scan any location from your browser.' },
  { icon: 'fa-cogs', title: 'Proprietary AI', desc: 'Patented MCDA engine fuses 1,000+ spectral, structural and geophysical criteria into one auditable score.' },
  { icon: 'fa-handshake', title: 'Proven Partnerships', desc: 'IFB, Smart Africa, ArcGIS/Esri, GIZ — with active client deals including Ludwig Quarry ($75K).' }
];

export default function Slide13ValueProps({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s13"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '400px', height: '400px', background: '#FFC107', top: '-120px', right: '-80px', animationDuration: '11s' },
        { width: '250px', height: '250px', background: '#34D399', bottom: '-80px', left: '100px', animationDuration: '8s', animationDelay: '-3s' }
      ]}
    >
      <div className="eyebrow fade-up d1">Value Proposition</div>
      <h2 className="fade-up d2">
        Six Reasons to Choose <span className="gold">Xeltis</span>
      </h2>
      <div className="grid3 fade-up d3">
        {VALUE_PROPS.map((v, i) => (
          <div className="card" key={i}>
            <div className="picon"><i className={`fas ${v.icon}`} /></div>
            <h3>{v.title}</h3>
            <p style={{ fontSize: '13px' }}>{v.desc}</p>
          </div>
        ))}
      </div>
    </SlideWrapper>
  );
}
