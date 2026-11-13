import React from 'react';
import SlideWrapper from './SlideWrapper';

const TEAM = [
  {
    icon: 'fa-satellite',
    name: 'Remote Sensing Lead',
    title: 'Chief Geoscientist',
    bio: '15+ years satellite data analysis · JORC & NI 43-101 Qualified Person · Former ESA contractor · Published in peer-reviewed remote sensing journals.'
  },
  {
    icon: 'fa-brain',
    name: 'AI Engineering Lead',
    title: 'Chief Technology Officer',
    bio: 'Machine learning architect · MCDA engine inventor · Patent holder · Former geospatial AI lead at a tier-1 mining services firm.'
  },
  {
    icon: 'fa-chart-line',
    name: 'Mining Finance Lead',
    title: 'Chief Investment Officer',
    bio: 'Structured $200M+ in mining transactions · Former investment banker · Specialises in early-stage mineral asset monetisation & deal structuring.'
  }
];

export default function Slide19Team({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s19"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '400px', height: '400px', background: '#FFC107', top: '-120px', right: '-80px', animationDuration: '11s' },
        { width: '250px', height: '250px', background: '#38BDF8', bottom: '-80px', left: '100px', animationDuration: '8s', animationDelay: '-3s' }
      ]}
    >
      <div className="eyebrow fade-up d1">Leadership</div>
      <h2 className="fade-up d2">
        The <span className="gold">Xeltis Team</span>
      </h2>

      <div className="grid3 fade-up d3">
        {TEAM.map((m, i) => (
          <div className="team-card" key={i}>
            <div className="team-avatar">
              <i className={`fas ${m.icon}`} />
            </div>
            <div className="team-name">{m.name}</div>
            <div className="team-title">{m.title}</div>
            <p className="team-bio">{m.bio}</p>
          </div>
        ))}
      </div>

      {/* Stats row */}
      <div className="fade-up d4" style={{ display: 'flex', gap: '40px', marginTop: '24px', justifyContent: 'center' }}>
        {[
          { num: '190+', lbl: 'Countries covered' },
          { num: '48h', lbl: 'Report delivery' },
          { num: '73%', lbl: 'Cost reduction' },
          { num: '5+', lbl: 'Years geospatial AI' }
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
