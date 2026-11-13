import React from 'react';
import SlideWrapper from './SlideWrapper';

const PILLARS = [
  {
    icon: 'fa-satellite',
    title: 'Multi-Source Satellite Ingestion',
    desc: 'Sentinel-2 (13 bands, 10 m), Landsat-8 OLI/TIRS, SAR backscatter fused into a single analysis-ready cube.'
  },
  {
    icon: 'fa-wave-square',
    title: 'Spectral Index Engine',
    desc: 'Iron-oxide, clay, silicification and carbonate indices computed from band ratios across the full spectral range.'
  },
  {
    icon: 'fa-brain',
    title: 'AI / MCDA Confidence Scoring',
    desc: 'Multi-Criteria Decision Analysis fuses spectral, structural and depth signals into a single Confidence % score.'
  },
  {
    icon: 'fa-layer-group',
    title: 'Depth & Tonnage Modelling',
    desc: 'Radar backscatter processed to estimate depth (m) and indicative tonnes — auditable, not invented.'
  },
  {
    icon: 'fa-file-contract',
    title: 'Regulatory Report Generation',
    desc: 'Automated JORC (2012) and NI 43-101 report templates with ECI values derived from actual scan data.'
  },
  {
    icon: 'fa-map-marked-alt',
    title: 'Smart Grid Map Interface',
    desc: 'Web-based GIS interface — scan any point or polygon, overlay results, export PDF — from any browser.'
  }
];

export default function Slide02Platform({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s02"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '400px', height: '400px', background: '#FFC107', top: '-120px', right: '-80px', animationDuration: '11s' },
        { width: '250px', height: '250px', background: '#0066ff', bottom: '-80px', left: '100px', animationDuration: '8s', animationDelay: '-2s' }
      ]}
    >
      <div className="eyebrow fade-up d1">Platform Overview</div>
      <h2 className="fade-up d2">
        Six Pillars of the <span className="gold">Xeltis Platform</span>
      </h2>
      <p className="fade-up d3" style={{ marginBottom: '4px' }}>
        A vertically integrated pipeline from space to report — no field trips, no delays.
      </p>
      <div className="platform-grid fade-up d4">
        {PILLARS.map((p, i) => (
          <div className="platform-card" key={i}>
            <div className="picon"><i className={`fas ${p.icon}`} /></div>
            <h3>{p.title}</h3>
            <p style={{ fontSize: '13px' }}>{p.desc}</p>
          </div>
        ))}
      </div>
    </SlideWrapper>
  );
}
