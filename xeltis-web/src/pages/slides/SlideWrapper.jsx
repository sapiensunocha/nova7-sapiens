import React from 'react';

/**
 * Shared wrapper for all slides.
 * Handles dotgrid, orbs, logo, gold bars (via CSS ::before/::after), and footer label.
 *
 * Props:
 *   id        - slide element id (e.g. "s01")
 *   orbs      - array of style objects for each orb div
 *   justify   - flex justifyContent value (default "center")
 *   isActive  - boolean — adds "active" class
 *   isPrev    - boolean — adds "prev" class
 *   children  - slide content
 */
export default function SlideWrapper({ id, orbs = [], justify = 'center', isActive, isPrev, children }) {
  const classes = ['slide', isActive ? 'active' : '', isPrev ? 'prev' : '']
    .filter(Boolean)
    .join(' ');

  const style = justify !== 'center' ? { justifyContent: justify } : {};

  return (
    <div className={classes} id={id} style={style}>
      <div className="dotgrid" />
      {orbs.map((orbStyle, i) => (
        <div key={i} className="orb" style={orbStyle} />
      ))}
      <img
        className="slide-logo"
        src="/xeltis-logo.png"
        alt="Xeltis"
        onError={e => { e.target.src = '/deck-assets/img_01.png'; }}
      />
      {children}
      <div className="footer-label">Xeltis Intelligence · Proprietary &amp; Confidential</div>
    </div>
  );
}
