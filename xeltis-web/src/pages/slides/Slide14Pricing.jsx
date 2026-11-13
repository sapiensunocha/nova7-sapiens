import React, { useState, useMemo } from 'react';
import SlideWrapper from './SlideWrapper';

const TIERS = [
  { label: 'Starter', price: 99 },
  { label: 'Professional', price: 199 },
  { label: 'Enterprise', price: 299 }
];
const AREAS = [
  { label: 'Small', mult: 1 },
  { label: 'Medium', mult: 1.3 },
  { label: 'Large', mult: 1.8 }
];
const VOLUMES = [
  { label: '1 scan', min: 1, max: 1, disc: 0 },
  { label: '5–9 scans', min: 5, max: 9, disc: 0.1 },
  { label: '10–24 scans', min: 10, max: 24, disc: 0.2 },
  { label: '25+ scans', min: 25, max: 99, disc: 0.3 }
];

export default function Slide14Pricing({ isActive, isPrev }) {
  const [tierIdx, setTierIdx] = useState(1);
  const [areaIdx, setAreaIdx] = useState(0);
  const [volIdx, setVolIdx] = useState(0);
  const [numScans, setNumScans] = useState(1);

  const price = useMemo(() => {
    const base = TIERS[tierIdx].price;
    const areaMult = AREAS[areaIdx].mult;
    const disc = VOLUMES[volIdx].disc;
    const unit = base * areaMult * (1 - disc);
    return Math.round(unit * numScans);
  }, [tierIdx, areaIdx, volIdx, numScans]);

  const unitPrice = useMemo(() => {
    const base = TIERS[tierIdx].price;
    const areaMult = AREAS[areaIdx].mult;
    const disc = VOLUMES[volIdx].disc;
    return Math.round(base * areaMult * (1 - disc));
  }, [tierIdx, areaIdx, volIdx]);

  const savings = useMemo(() => {
    const fullUnit = TIERS[tierIdx].price * AREAS[areaIdx].mult;
    const disc = VOLUMES[volIdx].disc;
    return disc > 0 ? Math.round(fullUnit * disc * numScans) : 0;
  }, [tierIdx, areaIdx, volIdx, numScans]);

  return (
    <SlideWrapper
      id="s14"
      isActive={isActive}
      isPrev={isPrev}
      orbs={[
        { width: '400px', height: '400px', background: '#FFC107', top: '-120px', right: '-80px', animationDuration: '11s' },
        { width: '250px', height: '250px', background: '#8B5CF6', bottom: '-80px', left: '100px', animationDuration: '8s', animationDelay: '-3s' }
      ]}
    >
      <div className="eyebrow fade-up d1">Pricing</div>
      <h2 className="fade-up d2">
        Transparent, Scalable <span className="gold">Pricing Simulator</span>
      </h2>

      <div className="sim-wrap fade-up d3">
        {/* Controls */}
        <div className="sim-controls">
          {/* Plan Tier */}
          <div>
            <span className="sim-label">Plan Tier</span>
            <div className="btn-group">
              {TIERS.map((t, i) => (
                <button
                  key={i}
                  className={`btn-opt${tierIdx === i ? ' sel' : ''}`}
                  onClick={() => setTierIdx(i)}
                >
                  {t.label} ${t.price}
                </button>
              ))}
            </div>
          </div>

          {/* Area Size */}
          <div>
            <span className="sim-label">Area Size</span>
            <div className="btn-group">
              {AREAS.map((a, i) => (
                <button
                  key={i}
                  className={`btn-opt${areaIdx === i ? ' sel' : ''}`}
                  onClick={() => setAreaIdx(i)}
                >
                  {a.label}{i > 0 ? ` (+${Math.round((a.mult - 1) * 100)}%)` : ''}
                </button>
              ))}
            </div>
          </div>

          {/* Volume Discount */}
          <div>
            <span className="sim-label">Volume Discount</span>
            <div className="btn-group">
              {VOLUMES.map((v, i) => (
                <button
                  key={i}
                  className={`btn-opt${volIdx === i ? ' sel' : ''}`}
                  onClick={() => { setVolIdx(i); setNumScans(v.min); }}
                >
                  {v.label}{v.disc > 0 ? ` (−${Math.round(v.disc * 100)}%)` : ''}
                </button>
              ))}
            </div>
          </div>

          {/* Scan slider */}
          <div>
            <span className="sim-label">Number of Scans: <strong style={{ color: '#FFC107' }}>{numScans}</strong></span>
            <input
              type="range"
              className="sim-slider"
              min={VOLUMES[volIdx].min}
              max={VOLUMES[volIdx].max}
              value={numScans}
              onChange={e => setNumScans(Number(e.target.value))}
            />
          </div>
        </div>

        {/* Result */}
        <div className="sim-result">
          <div style={{ fontSize: '12px', color: '#888', marginBottom: '8px', textTransform: 'uppercase', letterSpacing: '0.15em' }}>
            Total Price
          </div>
          <div className="price-big">${price.toLocaleString()}</div>
          <div className="price-sub">${unitPrice} / scan × {numScans} scan{numScans !== 1 ? 's' : ''}</div>
          {savings > 0 && (
            <div className="savings-line">
              You save <strong style={{ color: '#FFC107' }}>${savings.toLocaleString()}</strong> with volume discount
            </div>
          )}
          <div style={{ marginTop: '20px', padding: '10px 16px', background: 'rgba(255,255,255,0.03)', borderRadius: '8px', fontSize: '12px', color: '#888', textAlign: 'center' }}>
            {TIERS[tierIdx].label} · {AREAS[areaIdx].label} area · {VOLUMES[volIdx].label}
          </div>
        </div>
      </div>
    </SlideWrapper>
  );
}
