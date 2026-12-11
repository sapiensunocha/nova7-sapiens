import React, { useState, useEffect, useRef, useCallback } from 'react';
import { supabase } from '../lib/supabase';

const PRIMARY = '#009EDB';
const DARK    = '#0D1F2D';
const MID     = '#475569';
const LIGHT   = '#94A3B8';
const BG      = '#F1F5F9';
const SURFACE = '#FFFFFF';
const BORDER  = '#E2E8F0';
const GOLD    = '#F59E0B';

// 14 distinct photos — one per question
const Q_META = [
  // 1. Acquis de la formation
  { color:'#0369a1', photo:'photo-1434030216411-0b793f4b4173', label:'Niveau avant / après',      section:'Acquis de la formation' },
  { color:'#0369a1', photo:'photo-1498050108023-c5249f4df085', label:'Domaines renforcés',         section:'Acquis de la formation' },
  { color:'#0369a1', photo:'photo-1486312338219-ce68d2c6f44d', label:'Application des acquis',     section:'Acquis de la formation' },
  // 2. Évaluation de la formation
  { color:'#6d28d9', photo:'photo-1552664730-d307ca884978',    label:'Qualité de la formation',    section:'Évaluation de la formation' },
  // 3. Évaluation du formateur
  { color:'#b45309', photo:'photo-1531482615713-2afd69097998', label:'Prestations du formateur',   section:'Évaluation du formateur' },
  { color:'#b45309', photo:'photo-1521737711867-e3b97375f902', label:'Recommandation formateur',   section:'Évaluation du formateur' },
  // 4. Impact et satisfaction
  { color:'#047857', photo:'photo-1455390582262-044cdead277a', label:'Satisfaction globale',       section:'Impact et satisfaction' },
  { color:'#047857', photo:'photo-1522202176988-66273c2fd55f', label:"Pistes d'amélioration",     section:'Impact et satisfaction' },
  // 5. XELTIS — optional
  { color:'#4f46e5', photo:'photo-1512941937669-90a1b58e7e9c', label:'Application XELTIS',         section:'Évaluation XELTIS ✦ Facultatif' },
  { color:'#4f46e5', photo:'photo-1551288049-bebda4e38f71',    label:'Usage de XELTIS',             section:'Évaluation XELTIS ✦ Facultatif' },
  { color:'#4f46e5', photo:'photo-1518770660439-4636190af475', label:'Ressources recherchées',     section:'Évaluation XELTIS ✦ Facultatif' },
  { color:'#4f46e5', photo:'photo-1451187580459-43490279c0fa', label:'Expérience XELTIS',          section:'Évaluation XELTIS ✦ Facultatif' },
  { color:'#4f46e5', photo:'photo-1543269865-cbf427effbad',    label:'Suite avec XELTIS',          section:'Évaluation XELTIS ✦ Facultatif' },
  { color:'#4f46e5', photo:'photo-1484417894907-623942c8ee29', label:'Améliorations XELTIS',       section:'Évaluation XELTIS ✦ Facultatif' },
];

const img = id => `https://images.unsplash.com/${id}?w=900&h=1200&fit=crop&auto=format&q=80`;

function useIsMobile() {
  const [m, setM] = useState(() => window.innerWidth < 768);
  useEffect(() => {
    const h = () => setM(window.innerWidth < 768);
    window.addEventListener('resize', h);
    return () => window.removeEventListener('resize', h);
  }, []);
  return m;
}

/* ── Before / After ──────────────────────────────────────── */
const SCALE_COLORS = ['#ef4444','#f97316','#eab308','#84cc16','#22c55e'];
const SCALE_SHORT  = ['Très faible','Faible','Moyen','Bon','Excellent'];

function BeforeAfterQuestion({ question, answer, onAnswer, isMobile }) {
  const scale = question.scale || SCALE_SHORT;
  const val   = answer || { before: null, after: null };
  const sz    = isMobile ? 44 : 54;

  const Row = ({ label, field }) => (
    <div style={{ marginBottom: 24 }}>
      <div style={{ fontSize: 11, fontWeight: 800, color: MID, textTransform: 'uppercase',
        letterSpacing: '0.14em', marginBottom: 14 }}>
        {label}
      </div>
      <div style={{ display: 'flex', gap: isMobile ? 8 : 14, justifyContent: 'flex-start' }}>
        {scale.map((opt, i) => {
          const sel  = val[field] === opt;
          const col  = SCALE_COLORS[i];
          return (
            <div key={opt} style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 7, cursor: 'pointer' }}
              onClick={() => onAnswer({ ...val, [field]: opt })}>
              <div style={{
                width: sz, height: sz, borderRadius: '50%',
                border: `3px solid ${sel ? col : BORDER}`,
                background: sel ? col : SURFACE,
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                boxShadow: sel ? `0 0 0 4px ${col}30, 0 4px 12px ${col}40` : 'none',
                transition: 'all 0.18s', flexShrink: 0,
              }}>
                {sel
                  ? <span style={{ color: '#fff', fontSize: isMobile ? 18 : 22, fontWeight: 900 }}>✓</span>
                  : <span style={{ width: isMobile ? 16 : 20, height: isMobile ? 16 : 20, borderRadius: '50%', background: `${col}30`, display: 'block' }} />
                }
              </div>
              <span style={{ fontSize: isMobile ? 10 : 11, fontWeight: sel ? 700 : 400,
                color: sel ? col : LIGHT, textAlign: 'center', lineHeight: 1.3,
                maxWidth: sz, wordBreak: 'break-word' }}>
                {opt}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );

  return (
    <div>
      <Row label="Avant la formation" field="before" />
      <div style={{ height: 1, background: BORDER, marginBottom: 24 }} />
      <Row label="Après la formation" field="after" />
    </div>
  );
}

/* ── Rating Grid ─────────────────────────────────────────── */
function RatingGridQuestion({ question, answer, onAnswer, color, isMobile }) {
  const items = question.items || [];
  const val   = answer || {};
  const set   = (item, n) => onAnswer({ ...val, [item]: n });
  const sz    = isMobile ? 42 : 50;

  return (
    <div>
      {/* Column header */}
      <div style={{ display: 'flex', alignItems: 'center', marginBottom: 10 }}>
        <div style={{ flex: 1 }} />
        <div style={{ display: 'flex', gap: isMobile ? 7 : 12, flexShrink: 0 }}>
          {SCALE_COLORS.map((col, i) => (
            <div key={i} style={{ width: sz, textAlign: 'center', fontSize: 11, fontWeight: 800, color: col }}>
              {i + 1}
            </div>
          ))}
        </div>
      </div>

      {items.map((item, ri) => (
        <div key={item} style={{ display: 'flex', alignItems: 'center',
          padding: '12px 0', borderTop: `1px solid ${BORDER}` }}>
          <div style={{ flex: 1, fontSize: isMobile ? 12 : 13, color: DARK, lineHeight: 1.4, paddingRight: 10 }}>{item}</div>
          <div style={{ display: 'flex', gap: isMobile ? 7 : 12, flexShrink: 0 }}>
            {SCALE_COLORS.map((col, i) => {
              const n   = i + 1;
              const sel = val[item] === n;
              return (
                <div key={n} onClick={() => set(item, n)}
                  style={{
                    width: sz, height: sz, borderRadius: '50%', cursor: 'pointer', flexShrink: 0,
                    border: `2.5px solid ${sel ? col : BORDER}`,
                    background: sel ? col : SURFACE,
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    boxShadow: sel ? `0 0 0 3px ${col}30, 0 2px 10px ${col}50` : 'none',
                    transition: 'all 0.15s',
                    fontSize: sel ? (isMobile ? 16 : 20) : (isMobile ? 13 : 14),
                    fontWeight: 800,
                    color: sel ? '#fff' : `${col}99`,
                  }}>
                  {sel ? '✓' : n}
                </div>
              );
            })}
          </div>
        </div>
      ))}

      <div style={{ borderTop: `1px solid ${BORDER}`, paddingTop: 10, display: 'flex', justifyContent: 'space-between' }}>
        <span style={{ fontSize: 11, fontWeight: 600, color: SCALE_COLORS[0] }}>1 — Insuffisant</span>
        <span style={{ fontSize: 11, fontWeight: 600, color: SCALE_COLORS[4] }}>5 — Excellent</span>
      </div>
    </div>
  );
}

/* ── Star Rating ─────────────────────────────────────────── */
function StarRating({ value, onChange, color }) {
  const [hov, setHov] = useState(0);
  const labels  = ['', 'Insuffisant', 'Passable', 'Bien', 'Très bien', 'Excellent'];
  const starCol = ['', '#ef4444', '#f97316', '#eab308', '#84cc16', '#22c55e'];
  const active  = hov || value || 0;
  return (
    <div>
      <div style={{ display: 'flex', gap: 10, marginBottom: 14 }}>
        {[1,2,3,4,5].map(n => (
          <button key={n} onClick={() => onChange(n)}
            onMouseEnter={() => setHov(n)} onMouseLeave={() => setHov(0)}
            style={{ background: 'none', border: 'none', cursor: 'pointer', padding: 0, lineHeight: 1,
              fontSize: 54,
              color: active >= n ? starCol[n] : BORDER,
              transform: (hov === n || (value === n && !hov)) ? 'scale(1.25)' : 'scale(1)',
              filter: active >= n ? `drop-shadow(0 2px 6px ${starCol[n]}60)` : 'none',
              transition: 'color 0.12s, transform 0.12s, filter 0.12s' }}>★</button>
        ))}
      </div>
      <div style={{ display: 'flex', gap: 10 }}>
        {[1,2,3,4,5].map(n => (
          <div key={n} style={{ flex: 1, textAlign: 'center', fontSize: 10, fontWeight: active === n ? 800 : 400,
            color: active >= n ? starCol[n] : LIGHT, transition: 'color 0.12s' }}>
            {labels[n]}
          </div>
        ))}
      </div>
      {value > 0 && (
        <div style={{ marginTop: 16, display: 'inline-flex', alignItems: 'center', gap: 8,
          background: `${starCol[value]}15`, border: `1.5px solid ${starCol[value]}50`,
          borderRadius: 24, padding: '7px 20px' }}>
          <span style={{ fontSize: 20 }}>{'★'.repeat(value)}</span>
          <span style={{ fontSize: 14, fontWeight: 800, color: starCol[value] }}>{labels[value]}</span>
        </div>
      )}
    </div>
  );
}

/* ── Inline Live Chart ──────────────────────────────────── */
function InlineChart({ question, liveData, myAnswer, color }) {
  const dbList = liveData?.answers_list || [];
  // Always include the current user's (unsubmitted) answer so first person sees results
  const myEntry = myAnswer != null ? { [question.id]: myAnswer } : null;
  const list    = myEntry ? [...dbList, myEntry] : dbList;
  const answered = list.filter(r => r[question.id] != null).length;

  const Bar = ({ label, count, isMine, maxCount }) => {
    const pct = answered ? Math.round((count / answered) * 100) : 0;
    const w   = maxCount ? (count / maxCount) * 100 : 0;
    return (
      <div style={{ marginBottom: 10 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 3 }}>
          <span style={{ fontSize: 13, flex: 1, color: isMine ? color : DARK, fontWeight: isMine ? 700 : 400, lineHeight: 1.3 }}>{label}</span>
          <span style={{ fontSize: 13, fontWeight: 800, color: isMine ? color : MID, minWidth: 32, textAlign: 'right' }}>{pct}%</span>
          {isMine && <span style={{ fontSize: 10, fontWeight: 800, color: '#fff', background: color, borderRadius: 4, padding: '2px 7px', flexShrink: 0 }}>vous</span>}
        </div>
        <div style={{ height: 10, background: BORDER, borderRadius: 6, overflow: 'hidden' }}>
          <div style={{ height: '100%', width: `${w}%`, borderRadius: 6,
            background: isMine ? `linear-gradient(to right, ${color}, ${color}bb)` : `${color}45`,
            transition: 'width 0.9s cubic-bezier(.4,0,.2,1)' }} />
        </div>
        <div style={{ fontSize: 10, color: LIGHT, marginTop: 2 }}>{count} réponse{count !== 1 ? 's' : ''}</div>
      </div>
    );
  };

  const renderChart = () => {
    if (question.type === 'stars') {
      const agg = {}; list.forEach(r => { const a = r[question.id]; if (a != null) agg[a] = (agg[a]||0)+1; });
      const max = Math.max(...Object.values(agg), 1);
      return [5,4,3,2,1].map(n => <Bar key={n} label={'★'.repeat(n)} count={agg[n]||0} isMine={myAnswer===n} maxCount={max} />);
    }
    if (question.type === 'radio') {
      const agg = {}; list.forEach(r => { const a = r[question.id]; if (a != null) agg[a] = (agg[a]||0)+1; });
      const max = Math.max(...Object.values(agg), 1);
      return (question.options||[]).map(opt => <Bar key={opt} label={opt} count={agg[opt]||0} isMine={myAnswer===opt} maxCount={max} />);
    }
    if (question.type === 'checkboxes') {
      const agg = {};
      list.forEach(r => { const a = r[question.id]; if (Array.isArray(a)) a.forEach(o => { agg[o] = (agg[o]||0)+1; }); });
      const max = Math.max(...Object.values(agg), 1);
      return [...(question.options||[])].sort((a,b) => (agg[b]||0)-(agg[a]||0))
        .map(opt => <Bar key={opt} label={opt} count={agg[opt]||0} isMine={Array.isArray(myAnswer)&&myAnswer.includes(opt)} maxCount={max} />);
    }
    if (question.type === 'before_after') {
      const scale = question.scale || SCALE_SHORT;
      const bAgg = {}, aAgg = {};
      list.forEach(r => {
        const a = r[question.id];
        if (a && typeof a === 'object') {
          if (a.before) bAgg[a.before] = (bAgg[a.before]||0)+1;
          if (a.after)  aAgg[a.after]  = (aAgg[a.after]||0)+1;
        }
      });
      const maxB = Math.max(...scale.map(s => bAgg[s]||0), 1);
      const maxA = Math.max(...scale.map(s => aAgg[s]||0), 1);
      return (
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 20 }}>
          <div>
            <div style={{ fontSize: 10, fontWeight: 800, color: MID, textTransform: 'uppercase', letterSpacing: '0.1em', marginBottom: 10 }}>Avant</div>
            {scale.map(opt => <Bar key={`b-${opt}`} label={opt} count={bAgg[opt]||0} isMine={myAnswer?.before===opt} maxCount={maxB} />)}
          </div>
          <div>
            <div style={{ fontSize: 10, fontWeight: 800, color, textTransform: 'uppercase', letterSpacing: '0.1em', marginBottom: 10 }}>Après</div>
            {scale.map(opt => <Bar key={`a-${opt}`} label={opt} count={aAgg[opt]||0} isMine={myAnswer?.after===opt} maxCount={maxA} />)}
          </div>
        </div>
      );
    }
    if (question.type === 'rating_grid') {
      return (question.items||[]).map(item => {
        const ratings  = list.map(r => r[question.id]?.[item]).filter(Boolean);
        const avg      = ratings.length ? ratings.reduce((s,v) => s+v, 0) / ratings.length : 0;
        const myRating = myAnswer?.[item];
        const bc       = avg >= 4 ? '#22c55e' : avg >= 3 ? '#eab308' : avg > 0 ? '#f97316' : BORDER;
        return (
          <div key={item} style={{ marginBottom: 12 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 13, marginBottom: 4 }}>
              <span style={{ color: DARK, flex: 1 }}>
                {item}{myRating != null && <span style={{ color, fontWeight: 700, fontSize: 11 }}> · vous: {myRating}/5</span>}
              </span>
              <span style={{ fontWeight: 800, color: bc, minWidth: 48, textAlign: 'right' }}>{avg ? `${avg.toFixed(1)}/5` : '—'}</span>
            </div>
            <div style={{ height: 10, background: BORDER, borderRadius: 6, overflow: 'hidden' }}>
              <div style={{ height: '100%', width: `${(avg/5)*100}%`, background: bc, borderRadius: 6, transition: 'width 0.9s cubic-bezier(.4,0,.2,1)' }} />
            </div>
          </div>
        );
      });
    }
    if (question.type === 'textarea') {
      const comments = list.map(r => r[question.id]).filter(Boolean);
      if (!comments.length) return <p style={{ color: LIGHT, fontSize: 12 }}>Pas encore de commentaires.</p>;
      return comments.slice(-3).map((c, i) => (
        <div key={i} style={{ padding: '8px 12px', background: '#fff', borderRadius: 8, border: `1px solid ${BORDER}`,
          fontSize: 12, color: DARK, lineHeight: 1.5, marginBottom: 8, fontStyle: 'italic' }}>
          "{String(c).slice(0, 120)}"
        </div>
      ));
    }
    return null;
  };

  return (
    <div style={{ marginTop: 24, padding: '16px 18px', background: BG, borderRadius: 12, border: `1px solid ${BORDER}` }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 14 }}>
        <span style={{ width: 8, height: 8, borderRadius: '50%', background: color, display: 'inline-block', flexShrink: 0 }} />
        <span style={{ fontSize: 11, fontWeight: 800, color, textTransform: 'uppercase', letterSpacing: '0.12em' }}>Résultats en direct</span>
        <span style={{ marginLeft: 'auto', fontSize: 11, fontWeight: 600, color: MID }}>{answered} participant{answered !== 1 ? 's' : ''}</span>
      </div>
      {answered === 0
        ? <p style={{ fontSize: 12, color: LIGHT }}>Vous êtes le premier à répondre — les résultats s'afficheront ici.</p>
        : renderChart()
      }
    </div>
  );
}

/* ── Certificate ─────────────────────────────────────────── */
function MadiniCertificate({ fullName, certNumber, issuedAt }) {
  const certRef = useRef();
  const [downloading, setDownloading] = useState(false);
  const date    = new Date(issuedAt).toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' });

  const download = async () => {
    if (!certRef.current || downloading) return;
    setDownloading(true);
    try {
      const html2canvas = (await import('html2canvas')).default;
      const { jsPDF }   = await import('jspdf');

      const el = certRef.current;
      const canvas = await html2canvas(el, {
        scale: 3,
        useCORS: true,
        allowTaint: true,
        backgroundColor: '#ffffff',
        logging: false,
        /* pin the layout to exactly what's on screen — prevents flex rewrap */
        width:       el.offsetWidth,
        height:      el.offsetHeight,
        windowWidth: el.offsetWidth,
        scrollX: 0,
        scrollY: 0,
      });

      const imgData  = canvas.toDataURL('image/png');
      const pxW      = canvas.width;
      const pxH      = canvas.height;
      const pdfW     = 297;                        // A4 landscape mm
      const pdfH     = Math.round(pxH / pxW * pdfW);
      const pdf      = new jsPDF({ orientation: 'landscape', unit: 'mm', format: [pdfW, pdfH] });
      pdf.addImage(imgData, 'PNG', 0, 0, pdfW, pdfH);
      pdf.save(`Certificat-XELTIS-${(fullName || 'participant').replace(/\s+/g, '-')}.pdf`);
    } finally {
      setDownloading(false);
    }
  };

  /* ── colour tokens just for the certificate ── */
  const C = { navy: '#0D1F2D', gold: '#E8B800', mid: '#555', light: '#888', border: '#dde1e7' };

  const MODULES = [
    'Cadrage & Diagnostic',
    'IA Générative & Productivité',
    'Microsoft Word Avancé',
    'Microsoft PowerPoint',
    'Microsoft Excel Avancé',
    'Tableaux de Bord Excel',
    'Cas Pratique & Évaluation',
  ];

  /* XELTIS-LEARN cert number (strip MADINI-YYYY- prefix if present) */
  const displayCert = (certNumber || '').replace(/^MADINI-\d{4}-/, 'XELTIS-LEARN-');

  /* Scalloped gear badge — 28 teeth alternating outer r=52 / inner r=46 */
  const gearPts = Array.from({ length: 28 }, (_, i) => {
    const aO = (2 * Math.PI * i / 28) - Math.PI / 2;
    const aI = (2 * Math.PI * (i + 0.5) / 28) - Math.PI / 2;
    return [
      `${(55 + 54 * Math.cos(aO)).toFixed(2)},${(55 + 54 * Math.sin(aO)).toFixed(2)}`,
      `${(55 + 49 * Math.cos(aI)).toFixed(2)},${(55 + 49 * Math.sin(aI)).toFixed(2)}`,
    ];
  }).flat().join(' ');

  const CERT_W = 940;
  const screenW = typeof window !== 'undefined' ? window.innerWidth : CERT_W;
  const scale = screenW < CERT_W ? (screenW - 16) / CERT_W : 1;

  return (
    <div style={{ minHeight: '100vh', background: '#cdd5de',
      display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', padding: '28px 8px' }}>

      {/* Action bar */}
      <div style={{ width: '100%', maxWidth: CERT_W, display: 'flex',
        justifyContent: 'space-between', alignItems: 'center', marginBottom: 18, padding: '0 4px' }}>
        <button onClick={() => window.location.reload()}
          style={{ fontSize: 13, color: '#444', background: 'none', border: 'none', cursor: 'pointer' }}>
          ← Retour
        </button>
        <button onClick={download} disabled={downloading}
          style={{ background: C.navy, color: '#fff', fontWeight: 700, fontSize: 13,
            padding: '9px 22px', borderRadius: 7, border: 'none',
            cursor: downloading ? 'wait' : 'pointer', opacity: downloading ? 0.7 : 1 }}>
          {downloading ? 'Génération…' : '⬇ Télécharger PDF'}
        </button>
      </div>

      {/* Scale wrapper for mobile */}
      <div style={{
        width: scale < 1 ? CERT_W * scale : '100%',
        maxWidth: CERT_W,
        transformOrigin: 'top left',
        transform: scale < 1 ? `scale(${scale})` : 'none',
        marginBottom: scale < 1 ? `${-(CERT_W * (1 - scale) * 0.5)}px` : 0,
      }}>

      {/* ── CERTIFICATE CARD (A4 landscape ratio ~1.41:1) ── */}
      <div ref={certRef} style={{
        width: '100%', maxWidth: 940,
        background: '#fff',
        boxShadow: '0 6px 36px rgba(0,0,0,0.22)',
        display: 'flex', flexDirection: 'column',
        fontFamily: "'Segoe UI', Arial, sans-serif",
      }}>

        {/* ── TOP BAND — dark navy, both logos visible ── */}
        <div style={{
          background: C.navy,
          padding: '0 52px',
          height: 88,
          display: 'flex', alignItems: 'center', justifyContent: 'space-between',
          flexShrink: 0,
        }}>
          {/* XELTIS — white text shows perfectly on dark */}
          <img src="/xeltis-logo.png" alt="Xeltis"
            style={{ height: 62, objectFit: 'contain', objectPosition: 'left center' }}
            onError={e => e.target.style.display = 'none'} />

          {/* Centre label */}
          <div style={{ textAlign: 'center' }}>
            <div style={{ fontSize: 15, fontWeight: 700, color: '#fff',
              textTransform: 'uppercase', letterSpacing: '0.22em', marginBottom: 7 }}>
              Certificat de Participation
            </div>
            <div style={{ width: 60, height: 2, background: C.gold, margin: '0 auto' }} />
          </div>

          {/* International Alert — white pill so its native gold/dark colors show */}
          <div style={{
            background: '#fff', borderRadius: 8, padding: '6px 12px',
            display: 'flex', alignItems: 'center', height: 56, boxSizing: 'border-box',
          }}>
            <img src="/international-alert-logo.svg" alt="International Alert"
              style={{ height: 40, width: 'auto', objectFit: 'contain' }}
              onError={e => e.target.style.display = 'none'} />
          </div>
        </div>

        {/* ── GOLD LINE ── */}
        <div style={{ height: 3, background: `linear-gradient(to right, ${C.gold}, #fbbf24, ${C.gold})`, flexShrink: 0 }} />

        {/* ── BODY ── */}
        <div style={{
          padding: '40px 72px 32px',
          display: 'flex', flexDirection: 'column', alignItems: 'center', textAlign: 'center',
          flex: 1,
        }}>

          {/* Presented to */}
          <p style={{ fontSize: 11, fontWeight: 600, color: C.light,
            textTransform: 'uppercase', letterSpacing: '0.18em', margin: '0 0 14px' }}>
            Ce certificat est décerné à
          </p>

          {/* Recipient name — large serif, the hero element */}
          <h1 style={{
            fontSize: 46, fontWeight: 300, color: '#111',
            fontFamily: 'Georgia, "Times New Roman", serif',
            letterSpacing: '0.01em', lineHeight: 1.15,
            margin: '0 0 10px',
          }}>
            {fullName || 'Participant(e)'}
          </h1>

          {/* Thin gradient underline — explicit rgba avoids html2canvas transparent bug */}
          <div style={{
            width: 220, height: 1,
            background: `linear-gradient(to right, rgba(13,31,45,0), rgba(13,31,45,1), rgba(13,31,45,0))`,
            margin: '0 auto 22px',
          }} />

          {/* Formation info */}
          <p style={{ fontSize: 14, color: C.mid, margin: '0 0 4px', lineHeight: 1.5 }}>
            pour avoir complété avec succès la formation
          </p>
          <h2 style={{ fontSize: 20, fontWeight: 700, color: '#111', margin: '0 0 8px', lineHeight: 1.3 }}>
            Intelligence Artificielle &amp; Outils Numériques Avancés
          </h2>
          <p style={{ fontSize: 12, color: C.light, margin: '0 0 22px', lineHeight: 1.6 }}>
            {date}&nbsp;&nbsp;·&nbsp;&nbsp;Organisée par <strong style={{ color: C.mid }}>International Alert</strong> — Projet Madini, RDC
            &nbsp;&nbsp;·&nbsp;&nbsp;7 sessions&nbsp;&nbsp;·&nbsp;&nbsp;16h45 de formation
          </p>

          {/* Skills pills */}
          <p style={{ fontSize: 11, fontWeight: 600, color: C.mid,
            textTransform: 'uppercase', letterSpacing: '0.1em', margin: '0 0 10px' }}>
            Compétences couvertes
          </p>
          {/* Fixed 4+3 rows — never reflows regardless of viewport */}
          <div style={{ textAlign: 'center', marginBottom: 28 }}>
            {[MODULES.slice(0, 4), MODULES.slice(4)].map((row, ri) => (
              <div key={ri} style={{ marginBottom: ri === 0 ? 6 : 0 }}>
                {row.map(m => (
                  <span key={m} style={{
                    display: 'inline-block',
                    border: `1px solid ${C.navy}`, borderRadius: 20,
                    padding: '4px 13px', fontSize: 12, color: C.navy, fontWeight: 500,
                    margin: '0 4px',
                  }}>
                    {m}
                  </span>
                ))}
              </div>
            ))}
          </div>

          {/* ── FOOTER ROW ── */}
          <div style={{
            width: '100%', borderTop: `1px solid ${C.border}`, paddingTop: 20, marginTop: 4,
            display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end',
          }}>

            {/* Signature block */}
            <div style={{ textAlign: 'left', minWidth: 200 }}>
              <img src="/sapiens-signature.png" alt="Signature"
                style={{ height: 64, maxWidth: 220, objectFit: 'contain',
                  objectPosition: 'left', display: 'block', marginBottom: 2 }} />
              <div style={{ width: 200, height: 1, background: '#bbb', marginBottom: 5 }} />
              <div style={{ fontSize: 12, fontWeight: 700, color: '#111' }}>
                Dr. Sapiens Ndatabaye Kanyunyi
              </div>
              <div style={{ fontSize: 10, color: C.light, marginTop: 2 }}>
                Formateur &nbsp;·&nbsp; CEO XELTIS
              </div>
            </div>

            {/* Cert ID — centred */}
            <div style={{ textAlign: 'center', color: C.light, fontSize: 10, lineHeight: 1.6 }}>
              <div style={{ textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 2 }}>Certificat XELTIS Learning</div>
              <div style={{ fontFamily: 'monospace', fontSize: 11, color: C.mid, fontWeight: 600 }}>{displayCert}</div>
              <div style={{ marginTop: 5 }}>
                <span style={{ color: C.navy, fontWeight: 600 }}>Vérifier : </span>
                <span>app.xeltis.org/verify</span>
              </div>
            </div>

            {/* Official badge — scalloped gear style (LinkedIn/PMP) */}
            <div style={{ flexShrink: 0 }}>
              <svg width="118" height="118" viewBox="0 0 110 110" xmlns="http://www.w3.org/2000/svg">
                <defs>
                  {/* Inner ring arcs — r=32, well inside the r=37 gold ring (5px clearance) */}
                  <path id="gTop" d="M 23,55 A 32,32 0 0,1 87,55"/>
                  <path id="gBot" d="M 23,55 A 32,32 0 0,0 87,55"/>
                  {/* Outer band arcs — r=43, centred in band r=40–49 (visual centre r=44.5) */}
                  <path id="gOutTop" d="M 12,55 A 43,43 0 0,1 98,55"/>
                  <path id="gOutBot" d="M 12,55 A 43,43 0 0,0 98,55"/>
                </defs>

                {/* Scalloped gear outline */}
                <polygon points={gearPts} fill={C.navy}/>
                <polygon points={gearPts} fill="none" stroke={C.gold} strokeWidth="1.2"/>

                {/* Inner double gold rings */}
                <circle cx="55" cy="55" r="39" fill="none" stroke={C.gold} strokeWidth="2"/>
                <circle cx="55" cy="55" r="37" fill="none" stroke={C.gold} strokeWidth="0.7"/>

{/* INNER ARC TEXT — all English, no repeats */}
                <text fontFamily="Arial,sans-serif" fontWeight="800" fontSize="5" fill={C.gold} letterSpacing="0.8">
                  <textPath href="#gTop" startOffset="35%">TRAINING</textPath>
                </text>
                <text fontFamily="Arial,sans-serif" fontWeight="700" fontSize="5" fill={C.gold} letterSpacing="0.8">
                  <textPath href="#gBot" startOffset="31%">COMPLETION</textPath>
                </text>

                {/* CENTER — "CERTIFICATE" replaces "XELTIS" */}
                <text x="55" y="51" textAnchor="middle" fontFamily="Arial,sans-serif"
                  fontWeight="900" fontSize="8.5" fill={C.gold} letterSpacing="0.5">CERTIFICATE</text>
                <text x="55" y="63" textAnchor="middle" fontSize="11" fill={C.gold}>✦</text>
                <text x="55" y="72" textAnchor="middle" fontFamily="Arial,sans-serif"
                  fontWeight="600" fontSize="5.5" fill="rgba(232,184,0,0.65)" letterSpacing="3">2026</text>
              </svg>
            </div>
          </div>
        </div>
      </div>
      </div>{/* end scale wrapper */}
    </div>
  );
}

/* ── Question Slide ─────────────────────────────────────── */
function QuestionSlide({ question, idx, total, answer, onAnswer, onNext, onBack, isLast, submitting, color, photo, label, section, liveData, isMobile }) {
  const toggleCb = opt => {
    const cur = answer || [];
    onAnswer(cur.includes(opt) ? cur.filter(x => x !== opt) : [...cur, opt]);
  };

  const isAnswered = (() => {
    if (!question.required) return true;
    if (question.type === 'checkboxes')   return Array.isArray(answer) && answer.length > 0;
    if (question.type === 'before_after') return answer?.before != null && answer?.after != null;
    if (question.type === 'rating_grid')  return (question.items||[]).every(item => answer?.[item] != null);
    return answer !== undefined && answer !== '' && answer !== null;
  })();

  const pct = Math.round(((idx + 1) / total) * 100);

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: isMobile ? 'column' : 'row', background: SURFACE }}>

      {/* Photo panel */}
      <div style={{ width: isMobile ? '100%' : '40%', height: isMobile ? 200 : '100vh',
        position: isMobile ? 'relative' : 'sticky', top: 0, flexShrink: 0, overflow: 'hidden' }}>
        <img src={img(photo)} alt="" style={{ width: '100%', height: '100%', objectFit: 'cover', display: 'block' }} />
        <div style={{ position: 'absolute', inset: 0, background: 'linear-gradient(to top, rgba(0,0,0,0.80) 0%, rgba(0,0,0,0.05) 60%)',
          display: 'flex', flexDirection: 'column', justifyContent: 'flex-end', padding: isMobile ? '12px 16px' : '28px 30px' }}>
          <div style={{ display: 'flex', gap: 3, marginBottom: 8 }}>
            {Array.from({ length: total }).map((_, i) => (
              <div key={i} style={{ height: 3, flex: 1, borderRadius: 2,
                background: i <= idx ? '#fff' : 'rgba(255,255,255,0.28)', transition: 'background 0.3s' }} />
            ))}
          </div>
          <span style={{ fontSize: 10, fontWeight: 800, color: 'rgba(255,255,255,0.55)', textTransform: 'uppercase', letterSpacing: '0.15em', marginBottom: 3 }}>
            {idx+1} / {total}
          </span>
          {!isMobile && (
            <>
              <span style={{ fontSize: 10, fontWeight: 700, color, textTransform: 'uppercase', letterSpacing: '0.1em', marginBottom: 2 }}>{section}</span>
              <span style={{ fontSize: 14, fontWeight: 700, color: '#fff' }}>{label}</span>
            </>
          )}
        </div>
      </div>

      {/* Right panel */}
      <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflowY: 'auto' }}>

        {/* Top bar */}
        <div style={{ padding: isMobile ? '11px 16px' : '12px 40px', display: 'flex', alignItems: 'center',
          justifyContent: 'space-between', borderBottom: `1px solid ${BORDER}`, background: SURFACE, flexShrink: 0 }}>
          <img src="/xeltis-logo.png" alt="Xeltis" style={{ height: 28 }} onError={e => e.target.style.display='none'} />
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <div style={{ width: isMobile ? 90 : 130, height: 5, background: BG, borderRadius: 3, overflow: 'hidden' }}>
              <div style={{ height: '100%', width: `${pct}%`, background: color, borderRadius: 3, transition: 'width 0.4s ease' }} />
            </div>
            <span style={{ fontSize: 11, fontWeight: 700, color: MID }}>{pct}%</span>
          </div>
        </div>

        {/* Body */}
        <div style={{ flex: 1, padding: isMobile ? '20px 16px' : '28px 48px', overflowY: 'auto' }}>
          <span style={{ fontSize: 11, fontWeight: 700, color, textTransform: 'uppercase', letterSpacing: '0.15em', marginBottom: 10, display: 'block' }}>
            {section} · {question.required ? 'Requis' : 'Facultatif'}
          </span>
          <h2 style={{ fontSize: isMobile ? 17 : 21, fontWeight: 800, color: DARK, lineHeight: 1.4, marginBottom: 22 }}>
            {question.question}
          </h2>

          {/* Google Play prompt — appears only after selecting "Non" */}
          {question.play_store_link && answer === 'Non' && (
            <div style={{ margin: '16px 0 24px', borderRadius: 16, overflow: 'hidden',
              border: `2px solid ${PRIMARY}`, boxShadow: `0 4px 24px ${PRIMARY}30` }}>
              {/* Header band */}
              <div style={{ background: `linear-gradient(135deg, ${PRIMARY}, #0074b7)`, padding: '14px 20px',
                display: 'flex', alignItems: 'center', gap: 12 }}>
                <span style={{ fontSize: 22 }}>📲</span>
                <div>
                  <div style={{ fontSize: 13, fontWeight: 900, color: '#fff', letterSpacing: '-0.01em' }}>
                    Téléchargez XELTIS maintenant
                  </div>
                  <div style={{ fontSize: 11, color: 'rgba(255,255,255,0.75)', marginTop: 2 }}>
                    Gratuit · Disponible sur Android
                  </div>
                </div>
              </div>
              {/* Body */}
              <div style={{ background: '#f0f7ff', padding: '16px 20px' }}>
                <p style={{ fontSize: 13, color: DARK, lineHeight: 1.6, margin: '0 0 16px' }}>
                  Vous pouvez identifier le potentiel minier de tout endroit en moins d'une minute
                  avec XELTIS.
                </p>
                <a href="https://play.google.com/store/apps/details?id=org.xeltis.app&pcampaignid=web_share"
                  target="_blank" rel="noopener noreferrer"
                  style={{ display: 'inline-flex', alignItems: 'center', gap: 14, background: '#0d0d0d', color: '#fff',
                    padding: '12px 20px', borderRadius: 12, textDecoration: 'none',
                    boxShadow: '0 2px 12px rgba(0,0,0,0.25)' }}>
                  <svg width="24" height="24" viewBox="0 0 24 24" fill="none">
                    <path d="M3.18 23.76c.3.17.65.2.98.08L14.93 12 3.18.16A1.1 1.1 0 002.4 1.2v21.6c0 .38.3.78.78.96z" fill="#EA4335"/>
                    <path d="M19.1 8.1l-2.78-1.6L14.93 12l1.39 3.5 2.78-1.6A2.2 2.2 0 0021 12a2.2 2.2 0 00-1.9-3.9z" fill="#FBBC04"/>
                    <path d="M3.18.16l11.75 11.84L16.32 9.5 4.74.1a1.1 1.1 0 00-1.56.06z" fill="#4285F4"/>
                    <path d="M3.18 23.76a1.1 1.1 0 001.56.08l11.58-9.4-1.39-2.44L3.18 23.76z" fill="#34A853"/>
                  </svg>
                  <div>
                    <div style={{ fontSize: 10, color: 'rgba(255,255,255,0.55)', letterSpacing: '0.05em', marginBottom: 2 }}>Télécharger sur</div>
                    <div style={{ fontSize: 15, fontWeight: 800, letterSpacing: '-0.01em' }}>Google Play</div>
                  </div>
                </a>
                <p style={{ fontSize: 11, color: MID, marginTop: 12, marginBottom: 0 }}>
                  Après le téléchargement, revenez ici et changez votre réponse si nécessaire.
                </p>
              </div>
            </div>
          )}

          {question.type === 'stars'        && <StarRating value={answer} onChange={onAnswer} color={color} />}
          {question.type === 'before_after'  && <BeforeAfterQuestion question={question} answer={answer} onAnswer={onAnswer} color={color} isMobile={isMobile} />}
          {question.type === 'rating_grid'   && <RatingGridQuestion  question={question} answer={answer} onAnswer={onAnswer} color={color} isMobile={isMobile} />}

          {question.type === 'radio' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {(question.options||[]).map((opt, oi) => {
                const sel = answer === opt;
                return (
                  <button key={opt} onClick={() => onAnswer(opt)}
                    style={{ textAlign: 'left', fontSize: 14, padding: '14px 18px', borderRadius: 12,
                      border: `2px solid ${sel ? color : BORDER}`,
                      background: sel ? `${color}10` : SURFACE,
                      cursor: 'pointer', transition: 'all 0.15s',
                      display: 'flex', alignItems: 'center', gap: 14,
                      boxShadow: sel ? `0 2px 16px ${color}25` : 'none' }}>
                    <span style={{
                      width: 30, height: 30, borderRadius: '50%', flexShrink: 0,
                      border: `2px solid ${sel ? color : BORDER}`,
                      background: sel ? color : BG,
                      display: 'flex', alignItems: 'center', justifyContent: 'center',
                      fontSize: 12, fontWeight: 800,
                      color: sel ? '#fff' : MID,
                      transition: 'all 0.15s',
                      boxShadow: sel ? `0 0 0 3px ${color}25` : 'none',
                    }}>
                      {sel ? '✓' : String.fromCharCode(65 + oi)}
                    </span>
                    <span style={{ flex: 1, fontWeight: sel ? 700 : 400, color: sel ? color : DARK, lineHeight: 1.4 }}>{opt}</span>
                  </button>
                );
              })}
            </div>
          )}

          {question.type === 'checkboxes' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {(question.options||[]).map((opt, oi) => {
                const sel = (answer||[]).includes(opt);
                return (
                  <button key={opt} onClick={() => toggleCb(opt)}
                    style={{ textAlign: 'left', fontSize: 14, padding: '14px 18px', borderRadius: 12,
                      border: `2px solid ${sel ? color : BORDER}`,
                      background: sel ? `${color}10` : SURFACE,
                      cursor: 'pointer', transition: 'all 0.15s',
                      display: 'flex', alignItems: 'center', gap: 14,
                      boxShadow: sel ? `0 2px 16px ${color}25` : 'none' }}>
                    <span style={{
                      width: 26, height: 26, borderRadius: 7, flexShrink: 0,
                      border: `2px solid ${sel ? color : BORDER}`,
                      background: sel ? color : BG,
                      display: 'flex', alignItems: 'center', justifyContent: 'center',
                      fontSize: 14, fontWeight: 900,
                      color: sel ? '#fff' : MID,
                      transition: 'all 0.15s',
                      boxShadow: sel ? `0 0 0 3px ${color}25` : 'none',
                    }}>
                      {sel ? '✓' : ''}
                    </span>
                    <span style={{ flex: 1, fontWeight: sel ? 600 : 400, color: sel ? color : DARK, lineHeight: 1.4 }}>{opt}</span>
                  </button>
                );
              })}
            </div>
          )}

          {question.type === 'textarea' && (
            <textarea rows={4} placeholder="Votre réponse (facultatif)..." value={answer||''}
              onChange={e => onAnswer(e.target.value)}
              style={{ width: '100%', padding: '13px 16px', borderRadius: 10, background: BG, border: `2px solid ${BORDER}`,
                color: DARK, fontSize: 14, resize: 'vertical', outline: 'none', fontFamily: 'inherit', boxSizing: 'border-box' }}
              onFocus={e => e.target.style.borderColor = color}
              onBlur={e => e.target.style.borderColor = BORDER}
            />
          )}

          {liveData && <InlineChart question={question} liveData={liveData} myAnswer={answer} color={color} />}
        </div>

        {/* Nav */}
        <div style={{ padding: isMobile ? '12px 16px' : '18px 48px', display: 'flex', gap: 12,
          borderTop: `1px solid ${BORDER}`, background: SURFACE, flexShrink: 0 }}>
          {idx > 0 && (
            <button onClick={onBack}
              style={{ padding: '12px 20px', borderRadius: 8, fontWeight: 600, fontSize: 14,
                border: `1px solid ${BORDER}`, background: SURFACE, color: MID, cursor: 'pointer' }}>
              ← Retour
            </button>
          )}
          <button disabled={!isAnswered || submitting} onClick={onNext}
            style={{ flex: 1, padding: '14px', borderRadius: 8, fontWeight: 800, fontSize: 14, border: 'none',
              background: isAnswered ? color : BORDER, color: isAnswered ? '#fff' : LIGHT,
              cursor: isAnswered ? 'pointer' : 'not-allowed', transition: 'all 0.15s' }}>
            {submitting ? 'Chargement…' : isLast ? 'Soumettre & Activer mon certificat' : 'Suivant →'}
          </button>
        </div>
      </div>
    </div>
  );
}

/* ══ MAIN PAGE ════════════════════════════════════════════ */
export default function SurveyPublic() {
  const isMobile = useIsMobile();

  const [email,    setEmail]    = useState('');
  const [step,     setStep]     = useState('email');
  const [qIdx,     setQIdx]     = useState(0);
  const [loading,  setLoading]  = useState(false);
  const [error,    setError]    = useState('');
  const [userData, setUserData] = useState(null);
  const [answers,  setAnswers]  = useState({});
  const [certData, setCertData] = useState(null);
  const [liveData, setLiveData] = useState(null);

  const questions = userData?.survey?.questions || [];
  const q         = questions[qIdx];
  const meta      = Q_META[qIdx] || Q_META[Q_META.length - 1];

  // If Q9 answer is "Non", skip Q10–Q14 and treat Q9 as the last question
  const xeltisSkipped = q?.id === 'q9' && answers['q9'] === 'Non';
  const isLast        = qIdx === questions.length - 1 || xeltisSkipped;

  /* email lookup */
  const handleEmailSubmit = async e => {
    e.preventDefault();
    setLoading(true); setError('');
    const { data, error: err } = await supabase.rpc('get_survey_status_by_email', { p_email: email.trim() });
    setLoading(false);
    if (err || !data)                     { setError('Une erreur est survenue. Réessayez.'); return; }
    if (data.error === 'email_not_found') { setError('E-mail introuvable. Vérifiez votre saisie ou contactez le formateur.'); return; }
    setUserData(data);
    if (data.has_filled_survey && data.certificate) { setCertData(data.certificate); setStep('cert'); }
    else { setQIdx(0); setAnswers({}); setStep('question'); }
  };

  /* fetch live results */
  const fetchLive = useCallback(async (surveyId) => {
    const { data, error: err } = await supabase.rpc('get_survey_live_results', { p_survey_id: surveyId });
    if (!err) setLiveData(data || { total: 0, answers_list: [] });
  }, []);

  /* auto-fetch live whenever the current answer changes */
  useEffect(() => {
    if (!userData?.survey?.id || !q?.id) return;
    if (answers[q.id] == null) return;
    fetchLive(userData.survey.id);
  }, [qIdx, answers, userData?.survey?.id]);

  /* next / submit */
  const handleNext = async () => {
    setLoading(true);
    const shouldSubmit = qIdx === questions.length - 1 || xeltisSkipped;
    if (shouldSubmit) {
      const { data, error: err } = await supabase.rpc('submit_survey_by_email', {
        p_email:     email.trim(),
        p_survey_id: userData.survey.id,
        p_answers:   answers,
      });
      if (err || !data || data.error) { setLoading(false); setError('Erreur lors de la soumission. Réessayez.'); return; }
      setCertData({ cert_number: data.cert_number, issued_at: data.issued_at });
      setLoading(false);
      setStep('cert');
      return;
    }
    setLoading(false);
    setQIdx(i => i + 1);
  };

  /* ══ SCREENS ══ */

  if (step === 'cert' && certData)
    return <MadiniCertificate fullName={userData?.full_name || ''} certNumber={certData.cert_number} issuedAt={certData.issued_at} />;

  if (step === 'question' && q)
    return (
      <>
        {error && (
          <div style={{ position: 'fixed', top: 16, left: '50%', transform: 'translateX(-50%)', zIndex: 200,
            background: '#FEF2F2', border: '1px solid #FECACA', color: '#DC2626', padding: '10px 20px',
            borderRadius: 8, fontSize: 13, boxShadow: '0 4px 16px rgba(0,0,0,0.12)', whiteSpace: 'nowrap' }}>
            {error}
            <button onClick={() => setError('')} style={{ marginLeft: 12, background: 'none', border: 'none', cursor: 'pointer', color: '#DC2626', fontWeight: 700 }}>✕</button>
          </div>
        )}
        <QuestionSlide key={qIdx} question={q} idx={qIdx} total={questions.length}
          answer={answers[q.id]} onAnswer={val => setAnswers(p => ({ ...p, [q.id]: val }))}
          onNext={handleNext} onBack={() => { setQIdx(i => i-1); setStep('question'); }}
          isLast={isLast} submitting={loading} liveData={liveData}
          color={meta.color} photo={meta.photo} label={meta.label} section={meta.section} isMobile={isMobile} />
      </>
    );

  /* ══ EMAIL ENTRY — full-page centered ══ */
  return (
    <div style={{ minHeight: '100vh', background: 'linear-gradient(135deg, #071a2e 0%, #0d2137 50%, #071a2e 100%)',
      display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '32px 20px', position: 'relative', overflow: 'hidden' }}>

      {/* decorative rings */}
      {[300, 480, 660].map((s, i) => (
        <div key={i} style={{ position: 'absolute', width: s, height: s, borderRadius: '50%',
          border: `1px solid rgba(0,158,219,${0.07 - i*0.02})`, top: '50%', left: '50%',
          transform: 'translate(-50%,-50%)', pointerEvents: 'none' }} />
      ))}

      {/* single centered card — logo inside */}
      <div style={{ position: 'relative', zIndex: 1, width: '100%', maxWidth: 460,
        background: 'rgba(255,255,255,0.05)', backdropFilter: 'blur(20px)',
        border: '1px solid rgba(255,255,255,0.1)', borderRadius: 20,
        padding: isMobile ? '32px 24px' : '44px 44px', textAlign: 'center' }}>

        {/* Logo centered inside card */}
        <img src="/xeltis-logo.png" alt="Xeltis Intelligence"
          style={{ height: isMobile ? 60 : 76, marginBottom: 14, display: 'block', margin: '0 auto 14px' }} />

        <div style={{ width: 36, height: 2, background: `linear-gradient(to right, transparent, ${GOLD}, transparent)`, margin: '0 auto 16px' }} />

        <div style={{ fontSize: 10, fontWeight: 800, color: 'rgba(0,158,219,0.85)', textTransform: 'uppercase', letterSpacing: '0.28em', marginBottom: 8 }}>
          Programme MADINI 2026
        </div>
        <h1 style={{ fontSize: isMobile ? 20 : 26, fontWeight: 900, color: '#fff', lineHeight: 1.2, marginBottom: 5, letterSpacing: '-0.01em' }}>
          Évaluation Post-Formation
        </h1>
        <p style={{ fontSize: 12, color: 'rgba(255,255,255,0.32)', marginBottom: 24 }}>
          IA & Outils Numériques Avancés · 2 min · Anonyme
        </p>

        {/* Stats */}
        <div style={{ display: 'flex', justifyContent: 'center', gap: 36, marginBottom: 28, paddingBottom: 24,
          borderBottom: '1px solid rgba(255,255,255,0.08)' }}>
          {[['7','Sessions'],['16h45','Formation']].map(([n,l]) => (
            <div key={l} style={{ textAlign: 'center' }}>
              <div style={{ fontSize: isMobile ? 20 : 24, fontWeight: 900, color: GOLD, lineHeight: 1 }}>{n}</div>
              <div style={{ fontSize: 10, color: 'rgba(255,255,255,0.28)', textTransform: 'uppercase', letterSpacing: '0.08em', marginTop: 4 }}>{l}</div>
            </div>
          ))}
        </div>

        {/* Form */}
        <form onSubmit={handleEmailSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14, textAlign: 'left' }}>
          <div>
            <label style={{ display: 'block', fontSize: 11, fontWeight: 700, color: 'rgba(255,255,255,0.4)',
              textTransform: 'uppercase', letterSpacing: '0.1em', marginBottom: 8 }}>
              Adresse e-mail
            </label>
            <input type="email" required value={email}
              onChange={e => { setEmail(e.target.value); setError(''); }}
              placeholder="votre.email@example.com"
              style={{ width: '100%', padding: '13px 16px', borderRadius: 10,
                background: 'rgba(255,255,255,0.08)', border: `1.5px solid ${error ? '#FCA5A5' : 'rgba(255,255,255,0.14)'}`,
                color: '#fff', fontSize: 14, outline: 'none', boxSizing: 'border-box', transition: 'border-color 0.15s' }}
              onFocus={e => e.target.style.borderColor = PRIMARY}
              onBlur={e => e.target.style.borderColor = error ? '#FCA5A5' : 'rgba(255,255,255,0.14)'}
            />
            {error && <p style={{ color: '#FCA5A5', fontSize: 12, marginTop: 6 }}>{error}</p>}
          </div>
          <button type="submit" disabled={loading || !email.trim()}
            style={{ padding: '14px', borderRadius: 10, fontWeight: 800, fontSize: 15, border: 'none',
              background: email.trim() ? `linear-gradient(135deg, ${PRIMARY}, #0074b7)` : 'rgba(255,255,255,0.08)',
              color: email.trim() ? '#fff' : 'rgba(255,255,255,0.3)',
              cursor: email.trim() ? 'pointer' : 'not-allowed',
              boxShadow: email.trim() ? `0 4px 24px ${PRIMARY}55` : 'none', transition: 'all 0.2s' }}>
            {loading ? 'Vérification…' : "Commencer l'évaluation →"}
          </button>
        </form>

        <p style={{ textAlign: 'center', fontSize: 10, color: 'rgba(255,255,255,0.14)', marginTop: 20 }}>
          app.xeltis.org/survey · MADINI 2026
        </p>
      </div>
    </div>
  );
}
