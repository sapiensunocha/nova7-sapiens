import React from 'react';
import SlideWrapper from './SlideWrapper';

const STANDARDS = [
  {
    icon: 'fa-certificate',
    title: 'JORC (2012)',
    sub: 'ASX Standard',
    desc: 'All 59 Table 1 criteria automatically populated from real spectral ECI values. Used by ASX-listed companies globally.'
  },
  {
    icon: 'fa-maple-leaf',
    title: 'NI 43-101',
    sub: 'TSX / TSXV',
    desc: 'Canadian Securities Administrators compliant technical reports. Required for all TSX and TSXV mineral resource disclosures.'
  },
  {
    icon: 'fa-user-tie',
    title: 'Qualified Person (QP)',
    sub: 'Professional Certification',
    desc: 'Sapiens Ndatabaye, Chief Geoscientist, signs every report as Qualified Person under JORC and NI 43-101 definitions.'
  },
  {
    icon: 'fa-lock',
    title: 'Patent Protection',
    sub: 'MCDA Engine',
    desc: 'The Xeltis Multi-Criteria Decision Analysis engine is patent-protected intellectual property — defensible competitive moat.'
  }
];

export default function Slide18Compliance({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s18"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '400px', height: '400px', background: '#FFC107', top: '-120px', right: '-80px', animationDuration: '11s' },
        { width: '250px', height: '250px', background: '#34D399', bottom: '-80px', left: '100px', animationDuration: '8s', animationDelay: '-3s' }
      ]}
    >
      <div style={{ display: 'flex', gap: '48px', alignItems: 'flex-start', height: '100%', paddingTop: '8px' }}>
        {/* Left 55% */}
        <div style={{ flex: '0 0 55%' }}>
          <div className="eyebrow fade-up d1">Compliance</div>
          <h2 className="fade-up d2">
            Built for<br /><span className="gold">Regulatory Standards</span>
          </h2>
          <p className="fade-up d3" style={{ marginBottom: '20px' }}>
            Every Xeltis report is designed from the ground up to meet international mineral disclosure standards — not retrofitted.
          </p>
          <div className="grid2 fade-up d4">
            {STANDARDS.map((s, i) => (
              <div className="card" key={i}>
                <div className="picon" style={{ fontSize: '22px' }}><i className={`fas ${s.icon}`} /></div>
                <h3 style={{ fontSize: '15px' }}>{s.title}</h3>
                <div style={{ fontSize: '11px', color: '#FFC107', marginBottom: '8px', fontWeight: 700 }}>{s.sub}</div>
                <p style={{ fontSize: '12px' }}>{s.desc}</p>
              </div>
            ))}
          </div>
        </div>

        {/* Right 45% — compliance badge visual */}
        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: '16px' }}>
          {/* Large compliance badge */}
          <div style={{
            width: '200px', height: '200px', borderRadius: '50%',
            background: 'rgba(255,193,7,0.08)', border: '3px solid rgba(255,193,7,0.4)',
            display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center',
            textAlign: 'center', boxShadow: '0 0 60px rgba(255,193,7,0.1)'
          }}>
            <i className="fas fa-shield-alt" style={{ fontSize: '48px', color: '#FFC107', marginBottom: '12px' }} />
            <div style={{ fontFamily: 'Inter, sans-serif', fontSize: '14px', fontWeight: 900, color: '#fff' }}>Fully</div>
            <div style={{ fontFamily: 'Inter, sans-serif', fontSize: '14px', fontWeight: 900, color: '#FFC107' }}>Compliant</div>
          </div>

          {/* Badge list */}
          <div className="cert-wrap">
            {[
              { icon: 'fa-check-circle', label: 'JORC (2012) Certified' },
              { icon: 'fa-check-circle', label: 'NI 43-101 Compliant' },
              { icon: 'fa-check-circle', label: 'QP Signed Reports' },
              { icon: 'fa-lock', label: 'SHA-256 Blockchain Anchor' }
            ].map((b, i) => (
              <div className="cert-badge" key={i}>
                <span className="cert-icon"><i className={`fas ${b.icon}`} /></span>
                <span style={{ fontSize: '13px', color: '#fff', fontWeight: 600 }}>{b.label}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </SlideWrapper>
  );
}
