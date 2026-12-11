import React, { useState } from 'react';
import { supabase } from '../lib/supabase';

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

function CertPreview({ result }) {
  const date = new Date(result.issued_at).toLocaleDateString('fr-FR', {
    day: 'numeric', month: 'long', year: 'numeric',
  });

  const gearPts = Array.from({ length: 28 }, (_, i) => {
    const aO = (2 * Math.PI * i / 28) - Math.PI / 2;
    const aI = (2 * Math.PI * (i + 0.5) / 28) - Math.PI / 2;
    return [
      `${(55 + 54 * Math.cos(aO)).toFixed(2)},${(55 + 54 * Math.sin(aO)).toFixed(2)}`,
      `${(55 + 49 * Math.cos(aI)).toFixed(2)},${(55 + 49 * Math.sin(aI)).toFixed(2)}`,
    ];
  }).flat().join(' ');

  return (
    <div style={{
      width: '100%', maxWidth: 940, background: '#fff',
      boxShadow: '0 6px 36px rgba(0,0,0,0.22)',
      display: 'flex', flexDirection: 'column',
      fontFamily: "'Segoe UI', Arial, sans-serif",
    }}>
      {/* Top band */}
      <div style={{ background: C.navy, padding: '0 52px', height: 88,
        display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexShrink: 0 }}>
        <img src="/xeltis-logo.png" alt="Xeltis"
          style={{ height: 62, objectFit: 'contain', objectPosition: 'left center' }}
          onError={e => e.target.style.display = 'none'} />
        <div style={{ textAlign: 'center' }}>
          <div style={{ fontSize: 15, fontWeight: 700, color: '#fff',
            textTransform: 'uppercase', letterSpacing: '0.22em', marginBottom: 7 }}>
            Certificat de Participation
          </div>
          <div style={{ width: 60, height: 2, background: C.gold, margin: '0 auto' }} />
        </div>
        <div style={{ background: '#fff', borderRadius: 8, padding: '6px 12px',
          display: 'flex', alignItems: 'center', height: 56, boxSizing: 'border-box' }}>
          <img src="/international-alert-logo.svg" alt="International Alert"
            style={{ height: 40, width: 'auto', objectFit: 'contain' }}
            onError={e => e.target.style.display = 'none'} />
        </div>
      </div>

      <div style={{ height: 3, background: `linear-gradient(to right, ${C.gold}, #fbbf24, ${C.gold})` }} />

      {/* Body */}
      <div style={{ padding: '40px 72px 32px', display: 'flex', flexDirection: 'column',
        alignItems: 'center', textAlign: 'center', flex: 1 }}>

        <p style={{ fontSize: 11, fontWeight: 600, color: C.light,
          textTransform: 'uppercase', letterSpacing: '0.18em', margin: '0 0 14px' }}>
          Ce certificat est décerné à
        </p>

        <h1 style={{ fontSize: 46, fontWeight: 300, color: '#111',
          fontFamily: 'Georgia, "Times New Roman", serif',
          letterSpacing: '0.01em', lineHeight: 1.15, margin: '0 0 10px' }}>
          {result.full_name || 'Participant(e)'}
        </h1>

        <div style={{ width: 220, height: 1,
          background: `linear-gradient(to right, rgba(13,31,45,0), rgba(13,31,45,1), rgba(13,31,45,0))`,
          margin: '0 auto 22px' }} />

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

        <p style={{ fontSize: 11, fontWeight: 600, color: C.mid,
          textTransform: 'uppercase', letterSpacing: '0.1em', margin: '0 0 10px' }}>
          Compétences couvertes
        </p>
        <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'center', gap: 7, marginBottom: 28 }}>
          {MODULES.map(m => (
            <span key={m} style={{ border: `1px solid ${C.navy}`, borderRadius: 20,
              padding: '4px 13px', fontSize: 12, color: C.navy, fontWeight: 500 }}>
              {m}
            </span>
          ))}
        </div>

        {/* Footer */}
        <div style={{ width: '100%', borderTop: `1px solid ${C.border}`, paddingTop: 20, marginTop: 4,
          display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end' }}>

          <div style={{ textAlign: 'left', minWidth: 200 }}>
            <img src="/sapiens-signature.png" alt="Signature"
              style={{ height: 64, maxWidth: 220, objectFit: 'contain',
                objectPosition: 'left', display: 'block', marginBottom: 2 }} />
            <div style={{ width: 200, height: 1, background: '#bbb', marginBottom: 5 }} />
            <div style={{ fontSize: 12, fontWeight: 700, color: '#111' }}>Dr. Sapiens Ndatabaye Kanyunyi</div>
            <div style={{ fontSize: 10, color: C.light, marginTop: 2 }}>Formateur &nbsp;·&nbsp; CEO XELTIS</div>
          </div>

          <div style={{ textAlign: 'center', color: C.light, fontSize: 10, lineHeight: 1.6 }}>
            <div style={{ textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 2 }}>Certificat XELTIS Learning</div>
            <div style={{ fontFamily: 'monospace', fontSize: 11, color: C.mid, fontWeight: 600 }}>
              {(result.cert_number || '').replace(/^MADINI-\d{4}-/, 'XELTIS-LEARN-')}
            </div>
            <div style={{ marginTop: 5, color: '#2ecc71', fontWeight: 700 }}>✓ Certif. vérifié</div>
          </div>

          <div style={{ flexShrink: 0 }}>
            <svg width="118" height="118" viewBox="0 0 110 110" xmlns="http://www.w3.org/2000/svg">
              <defs>
                <path id="vTop"    d="M 23,55 A 32,32 0 0,1 87,55"/>
                <path id="vBot"    d="M 23,55 A 32,32 0 0,0 87,55"/>
                <path id="vOutTop" d="M 12,55 A 43,43 0 0,1 98,55"/>
                <path id="vOutBot" d="M 12,55 A 43,43 0 0,0 98,55"/>
              </defs>
              <polygon points={gearPts} fill={C.navy}/>
              <polygon points={gearPts} fill="none" stroke={C.gold} strokeWidth="1.2"/>
              <circle cx="55" cy="55" r="39" fill="none" stroke={C.gold} strokeWidth="2"/>
              <circle cx="55" cy="55" r="37" fill="none" stroke={C.gold} strokeWidth="0.7"/>
              <text fontFamily="Arial,sans-serif" fontWeight="800" fontSize="5" fill={C.gold} letterSpacing="0.8">
                <textPath href="#vTop" startOffset="35%">TRAINING</textPath>
              </text>
              <text fontFamily="Arial,sans-serif" fontWeight="700" fontSize="5" fill={C.gold} letterSpacing="0.8">
                <textPath href="#vBot" startOffset="31%">COMPLETION</textPath>
              </text>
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
  );
}

export default function Verify() {
  const [input, setInput]   = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [notFound, setNotFound] = useState(false);

  const lookup = async (e) => {
    e.preventDefault();
    const raw = input.trim();
    if (!raw) return;

    /* accept both XELTIS-LEARN-XXXXXX and MADINI-2026-XXXXXX */
    const normalised = raw.replace(/^XELTIS-LEARN-/, 'MADINI-2026-');

    setLoading(true);
    setResult(null);
    setNotFound(false);

    const { data, error } = await supabase.rpc('verify_certificate', { p_cert_number: normalised });

    setLoading(false);

    if (error || !data || data.length === 0) {
      setNotFound(true);
    } else {
      setResult(data[0]);
    }
  };

  return (
    <div style={{ minHeight: '100vh', background: '#cdd5de',
      display: 'flex', flexDirection: 'column', alignItems: 'center',
      justifyContent: 'flex-start', padding: '48px 16px' }}>

      {/* Header */}
      <div style={{ width: '100%', maxWidth: 940, marginBottom: 36, textAlign: 'center' }}>
        <img src="/xeltis-logo.png" alt="Xeltis"
          style={{ height: 48, objectFit: 'contain', marginBottom: 20 }}
          onError={e => e.target.style.display = 'none'} />
        <h1 style={{ fontSize: 26, fontWeight: 700, color: C.navy, margin: '0 0 8px' }}>
          Vérification de Certificat
        </h1>
        <p style={{ fontSize: 14, color: C.mid, margin: 0 }}>
          Entrez le numéro de certificat XELTIS Learning pour vérifier son authenticité.
        </p>
      </div>

      {/* Search box */}
      <form onSubmit={lookup} style={{ width: '100%', maxWidth: 520, marginBottom: 36,
        display: 'flex', gap: 10 }}>
        <input
          value={input}
          onChange={e => { setInput(e.target.value); setNotFound(false); setResult(null); }}
          placeholder="Ex: XELTIS-LEARN-242157 ou MADINI-2026-242157"
          style={{ flex: 1, padding: '12px 16px', fontSize: 14, border: `1.5px solid ${C.border}`,
            borderRadius: 8, outline: 'none', fontFamily: 'monospace' }}
        />
        <button type="submit" disabled={loading}
          style={{ background: C.navy, color: '#fff', fontWeight: 700, fontSize: 14,
            padding: '12px 24px', borderRadius: 8, border: 'none', cursor: 'pointer',
            opacity: loading ? 0.6 : 1 }}>
          {loading ? '…' : 'Vérifier'}
        </button>
      </form>

      {/* Not found */}
      {notFound && (
        <div style={{ background: '#fef2f2', border: '1px solid #fecaca', color: '#dc2626',
          padding: '14px 24px', borderRadius: 8, marginBottom: 28, fontSize: 14 }}>
          Aucun certificat trouvé avec ce numéro. Vérifiez le numéro et réessayez.
        </div>
      )}

      {/* Certificate preview */}
      {result && <CertPreview result={result} />}
    </div>
  );
}
