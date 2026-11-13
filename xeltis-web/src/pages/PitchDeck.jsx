import React, { useState, useEffect, useCallback } from 'react';
import '../styles/pitchdeck.css';
import * as Slides from './slides';

const SLIDES = [
  Slides.Slide01Cover,
  Slides.Slide02Platform,
  Slides.Slide03Satellite,
  Slides.Slide04Spectral,
  Slides.Slide05AI,
  Slides.Slide06Depth,
  Slides.Slide07JORC,
  Slides.Slide08NI43101,
  Slides.Slide09Polygon,
  Slides.Slide10Speed,
  Slides.Slide11Global,
  Slides.Slide12Competitive,
  Slides.Slide13ValueProps,
  Slides.Slide14Pricing,
  Slides.Slide15Partners,
  Slides.Slide16Testimonials,
  Slides.Slide17HowItWorks,
  Slides.Slide18Compliance,
  Slides.Slide19Team,
  Slides.Slide20Contact,
];

const LANGS = ['en', 'fr', 'es'];

export default function PitchDeck() {
  const [current, setCurrent] = useState(0);
  const [lang, setLang] = useState('en');
  const total = SLIDES.length;

  const go = useCallback((dir) => {
    setCurrent(prev => Math.max(0, Math.min(total - 1, prev + dir)));
  }, [total]);

  const goTo = useCallback((idx) => {
    setCurrent(Math.max(0, Math.min(total - 1, idx)));
  }, [total]);

  // Lock body scroll while deck is mounted, restore on unmount
  useEffect(() => {
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => { document.body.style.overflow = prev; };
  }, []);

  // Keyboard navigation
  useEffect(() => {
    const handler = (e) => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowDown') go(1);
      if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') go(-1);
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [go]);

  // Touch / swipe navigation
  useEffect(() => {
    let startX = 0;
    const onStart = (e) => { startX = e.touches[0].clientX; };
    const onEnd = (e) => {
      const dx = e.changedTouches[0].clientX - startX;
      if (Math.abs(dx) > 50) go(dx < 0 ? 1 : -1);
    };
    window.addEventListener('touchstart', onStart, { passive: true });
    window.addEventListener('touchend', onEnd, { passive: true });
    return () => {
      window.removeEventListener('touchstart', onStart);
      window.removeEventListener('touchend', onEnd);
    };
  }, [go]);

  // Viewport scaling for mobile / smaller screens
  useEffect(() => {
    const deck = document.getElementById('deck');
    const fit = () => {
      if (!deck) return;
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      if (vw >= 1440 && vh >= 810) {
        deck.style.cssText = '';
        return;
      }
      const scale = Math.min(vw / 1440, vh / 810);
      deck.style.width = '1440px';
      deck.style.height = '810px';
      deck.style.position = 'fixed';
      deck.style.top = Math.round((vh - 810 * scale) / 2) + 'px';
      deck.style.left = Math.round((vw - 1440 * scale) / 2) + 'px';
      deck.style.transform = `scale(${scale})`;
      deck.style.transformOrigin = 'top left';
      document.body.style.background = '#000';
    };
    fit();
    window.addEventListener('resize', fit);
    window.addEventListener('orientationchange', () => setTimeout(fit, 300));
    return () => window.removeEventListener('resize', fit);
  }, []);

  return (
    <>
      {/* Language switcher */}
      <div id="xlt-lang">
        {LANGS.map(l => (
          <button
            key={l}
            id={`xlt-btn-${l}`}
            onClick={() => setLang(l)}
            className={lang === l ? 'active' : ''}
          >
            {l.toUpperCase()}
          </button>
        ))}
      </div>

      {/* Slide counter */}
      <div id="counter">
        {String(current + 1).padStart(2, '0')} / {String(total).padStart(2, '0')}
      </div>

      {/* Rotate hint for portrait mobile */}
      <div id="xlt-rotate-hint">
        <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="#FFC107" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
          <rect x="5" y="2" width="14" height="20" rx="2" />
          <path d="M12 18h.01" />
        </svg>
        <p style={{ fontSize: '18px', fontWeight: 800, color: '#FFC107', marginBottom: '8px' }}>Rotate for Best View</p>
        <p>Turn your phone to <strong style={{ color: '#fff' }}>landscape</strong> for the full presentation experience.</p>
        <button onClick={() => { const el = document.getElementById('xlt-rotate-hint'); if (el) el.style.display = 'none'; }}>
          Continue Anyway
        </button>
      </div>

      {/* Deck container */}
      <div id="deck">
        {SLIDES.map((SlideComponent, idx) => (
          <SlideComponent
            key={idx}
            isActive={idx === current}
            isPrev={idx < current}
            lang={lang}
          />
        ))}
      </div>

      {/* Navigation */}
      <div id="nav">
        <button className="nav-btn" onClick={() => go(-1)} disabled={current === 0}>
          &#8592;
        </button>
        <div className="dots">
          {SLIDES.map((_, idx) => (
            <div
              key={idx}
              className={`dot${idx === current ? ' on' : ''}`}
              onClick={() => goTo(idx)}
              title={`Slide ${idx + 1}`}
            />
          ))}
        </div>
        <button className="nav-btn" onClick={() => go(1)} disabled={current === total - 1}>
          &#8594;
        </button>
      </div>
    </>
  );
}
