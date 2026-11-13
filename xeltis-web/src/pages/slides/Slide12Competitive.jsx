import React from 'react';
import SlideWrapper from './SlideWrapper';

const Check = () => <span className="check">&#10003;</span>;
const Cross = () => <span className="cross">&#10007;</span>;

const ROWS = [
  { feature: 'Time to report', trad: '12–24 months', gis: '3–6 months', xlt: '< 48 hours' },
  { feature: 'Cost per location', trad: '$50K–$500K', gis: '$5K–$50K', xlt: 'From $99' },
  { feature: 'Field visits required', trad: <Check />, gis: <Check />, xlt: <Cross /> },
  { feature: 'JORC (2012) report', trad: <Check />, gis: <Cross />, xlt: <Check /> },
  { feature: 'NI 43-101 report', trad: <Check />, gis: <Cross />, xlt: <Check /> },
  { feature: 'Multi-source satellite fusion', trad: <Cross />, gis: 'Partial', xlt: <Check /> },
  { feature: 'MCDA confidence score', trad: <Cross />, gis: <Cross />, xlt: <Check /> },
  { feature: 'Depth / tonnage estimate', trad: <Check />, gis: <Cross />, xlt: <Check /> },
  { feature: 'Global coverage', trad: 'Limited', gis: <Check />, xlt: <Check /> },
  { feature: 'Browser-based', trad: <Cross />, gis: 'Desktop only', xlt: <Check /> },
];

export default function Slide12Competitive({ isActive, isPrev }) {
  return (
    <SlideWrapper
      id="s12"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '400px', height: '400px', background: '#FFC107', top: '-120px', right: '-100px', animationDuration: '11s' },
        { width: '250px', height: '250px', background: '#0066ff', bottom: '-80px', left: '100px', animationDuration: '8s', animationDelay: '-2s' }
      ]}
    >
      <div className="eyebrow fade-up d1">Competitive Landscape</div>
      <h2 className="fade-up d2">
        How Xeltis Compares<br /><span className="gold">to the Alternatives</span>
      </h2>

      <div className="fade-up d3" style={{ overflow: 'auto', maxHeight: '550px' }}>
        <table>
          <thead>
            <tr>
              <th style={{ width: '30%' }}>Capability</th>
              <th>Traditional Exploration</th>
              <th>GIS-Only Platforms</th>
              <th style={{ color: '#FFC107' }}>Xeltis Intelligence</th>
            </tr>
          </thead>
          <tbody>
            {ROWS.map((row, i) => (
              <tr key={i}>
                <td className="td-hl">{row.feature}</td>
                <td>{row.trad}</td>
                <td>{row.gis}</td>
                <td style={{ color: '#FFC107', fontWeight: 600 }}>{row.xlt}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </SlideWrapper>
  );
}
