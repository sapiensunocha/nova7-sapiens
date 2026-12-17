import React from 'react';
import SlideWrapper from './SlideWrapper';

const PARTNER_DETAILS = [
  {
    img: '/partner-logos/ifb_logo.png',
    name: 'IFB',
    desc: 'International Finance & Banking partner — structuring investment flows for early-stage mineral assets across Sub-Saharan Africa.'
  },
  {
    img: '/partner-logos/smart_africa_logo2.png',
    name: 'Smart Africa Alliance',
    desc: 'Pan-African digital transformation body — Xeltis is an endorsed solution for satellite-based mineral intelligence across 55 member states.'
  },
  {
    img: '/partner-logos/arcgis_logo.png',
    name: 'ArcGIS / Esri',
    desc: 'GIS integration partner — Xeltis scan outputs are natively consumable in ArcGIS Pro and ArcGIS Online with zero learning curve.'
  }
];

export default function Slide15Partners({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s15"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '400px', height: '400px', background: '#FFC107', top: '-120px', right: '-80px', animationDuration: '11s' },
        { width: '250px', height: '250px', background: '#38BDF8', bottom: '-80px', left: '100px', animationDuration: '8s', animationDelay: '-3s' }
      ]}
    >
      <div className="eyebrow fade-up d1">Ecosystem</div>
      <h2 className="fade-up d2">
        Partners &amp; <span className="gold">Clients</span>
      </h2>

      {/* Partner logos row 1 */}
      <div className="partner-row fade-up d3">
        {[
          { src: '/partner-logos/ifb_logo.png',           alt: 'IFB',           w: 80 },
          { src: '/partner-logos/smart_africa_logo2.png', alt: 'Smart Africa',   w: 110 },
          { src: '/partner-logos/arcgis_logo.png',        alt: 'ArcGIS / Esri', w: 100 },
          { src: '/partner-logos/giz_logo.png',           alt: 'GIZ',           w: 60 },
          { src: '/partner-logos/un_spider_logo.png',     alt: 'UN-SPIDER',     w: 80 },
          { src: '/partner-logos/sfcg_logo.png',          alt: 'SFCG',          w: 80 }
        ].map((p, i) => (
          <img
            key={i}
            src={p.src}
            alt={p.alt}
            className="partner-logo"
            style={{ width: `${p.w}px` }}
            onError={e => { e.target.style.display = 'none'; }}
          />
        ))}
      </div>

      {/* Partner logos row 2 */}
      <div className="partner-row fade-up d4" style={{ marginTop: '12px' }}>
        {[
          { src: '/partner-logos/gravtech_logo.png',    alt: 'Gravtech',     w: 100 },
          { src: '/partner-logos/imbera_gold_logo.png', alt: 'Imbera Gold',  w: 90 }
        ].map((p, i) => (
          <img
            key={i}
            src={p.src}
            alt={p.alt}
            className="partner-logo"
            style={{ width: `${p.w}px` }}
            onError={e => { e.target.style.display = 'none'; }}
          />
        ))}
      </div>

      {/* Partner detail cards */}
      <div className="grid3 fade-up d5" style={{ marginTop: '20px' }}>
        {PARTNER_DETAILS.map((p, i) => (
          <div className="card" key={i}>
            <img src={p.img} alt={p.name} style={{ height: '32px', marginBottom: '10px', objectFit: 'contain' }} onError={e => { e.target.style.display = 'none'; }} />
            <h3 style={{ fontSize: '14px' }}>{p.name}</h3>
            <p style={{ fontSize: '12px' }}>{p.desc}</p>
          </div>
        ))}
      </div>

      {/* Stats */}
      <div style={{ display: 'flex', gap: '40px', marginTop: '16px' }} className="fade-up d6">
        {[
          { num: '190+', lbl: 'Countries' },
          { num: '6+', lbl: 'Partners' },
          { num: '3', lbl: 'Active Deals' }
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
