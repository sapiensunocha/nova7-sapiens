import React, { useState, useRef } from 'react';
import { supabase } from '../lib/supabase';

/* ── Design tokens (matches WDC / International Alert palette) ── */
const PRIMARY   = '#009EDB';   // International Alert blue (same as WDC)
const ALERT_RED = '#CC0000';   // International Alert red
const DARK      = '#0D1F2D';   // primary text
const MID       = '#475569';   // secondary text
const LIGHT     = '#94A3B8';   // tertiary / labels
const BG        = '#F8FAFC';   // page bg
const SURFACE   = '#FFFFFF';   // card bg
const BORDER    = '#E2E8F0';   // card border
const GOLD      = '#F59E0B';   // star gold

/* ═══════════════════════════════════════
   CERTIFICATE  (white, WDC-style)
═══════════════════════════════════════ */
function MadiniCertificate({ fullName, certNumber, issuedAt }) {
  const ref = useRef();
  const dateStr = new Date(issuedAt).toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' });

  const handlePrint = () => {
    const content = ref.current.innerHTML;
    const win = window.open('', '_blank');
    win.document.write(`
      <html><head><title>Certificat MADINI 2026</title>
      <style>
        * { margin:0; padding:0; box-sizing:border-box; }
        body { font-family: 'Georgia', serif; background:#fff; }
        .cert { width:860px; margin:40px auto; padding:50px; border:6px solid ${PRIMARY}; position:relative; }
        .cert-inner { border:2px solid ${PRIMARY}; padding:50px; min-height:560px; display:flex; flex-direction:column; align-items:center; justify-content:center; gap:18px; text-align:center; }
        .corner { position:absolute; width:36px; height:36px; border-color:${PRIMARY}; border-style:solid; }
        .tl { top:10px; left:10px; border-width:3px 0 0 3px; }
        .tr { top:10px; right:10px; border-width:3px 3px 0 0; }
        .bl { bottom:10px; left:10px; border-width:0 0 3px 3px; }
        .br { bottom:10px; right:10px; border-width:0 3px 3px 0; }
        .badge { display:inline-block; background:${PRIMARY}; color:#fff; font-size:10px; font-weight:700; letter-spacing:2.5px; text-transform:uppercase; padding:5px 18px; margin-bottom:14px; }
        h1 { font-size:34px; color:${DARK}; font-weight:normal; letter-spacing:2px; }
        .certify { font-size:13px; color:${MID}; margin:6px 0; }
        .name { font-size:30px; color:${PRIMARY}; font-style:italic; font-weight:bold; border-bottom:2px solid ${PRIMARY}; padding-bottom:5px; margin:6px 0; min-width:280px; }
        .program { font-size:16px; font-weight:bold; color:${DARK}; margin:4px 0; }
        .sub { font-size:13px; color:${MID}; }
        .footer { display:flex; justify-content:space-between; align-items:flex-end; width:100%; margin-top:32px; padding-top:18px; border-top:1px solid ${BORDER}; }
        .sig-mono { font-size:32px; font-weight:900; font-style:italic; color:${PRIMARY}; font-family:Georgia,serif; border-bottom:2px solid ${PRIMARY}; padding-bottom:3px; margin-bottom:3px; display:inline-block; min-width:70px; }
        .sig-name { font-size:12px; color:${DARK}; font-weight:bold; }
        .sig-role { font-size:10px; color:${MID}; letter-spacing:1px; text-transform:uppercase; }
        .date-val { font-size:13px; color:${DARK}; font-weight:bold; }
        .date-lbl { font-size:10px; color:${MID}; text-transform:uppercase; letter-spacing:1px; }
        .alert-logo { font-size:13px; font-weight:900; color:${ALERT_RED}; letter-spacing:0.04em; }
        .verify { font-size:9px; color:${LIGHT}; margin-top:12px; letter-spacing:0.4px; }
      </style></head><body>${content}</body></html>`);
    win.document.close(); win.focus(); win.print(); win.close();
  };

  return (
    <div style={{ minHeight:'100vh', background:BG, display:'flex', flexDirection:'column', alignItems:'center', justifyContent:'center', padding:24 }}>

      {/* Action bar */}
      <div style={{ width:'100%', maxWidth:860, display:'flex', justifyContent:'space-between', alignItems:'center', marginBottom:16 }}>
        <button onClick={() => window.location.reload()}
          style={{ fontSize:13, color:MID, background:'none', border:'none', cursor:'pointer', display:'flex', alignItems:'center', gap:6 }}>
          ← Retour
        </button>
        <button onClick={handlePrint}
          style={{ background:PRIMARY, color:'#fff', fontWeight:700, fontSize:13, padding:'9px 22px', borderRadius:6, border:'none', cursor:'pointer', display:'flex', alignItems:'center', gap:8 }}>
          🖨 Imprimer / Enregistrer PDF
        </button>
      </div>

      {/* Certificate */}
      <div ref={ref} style={{ width:'100%', maxWidth:860 }}>
        <div style={{ position:'relative', border:`6px solid ${PRIMARY}`, padding:4, background:'#fff' }}>
          {/* corners */}
          {[['top:12px','left:12px','border-top:3px solid '+PRIMARY+';border-left:3px solid '+PRIMARY],
            ['top:12px','right:12px','border-top:3px solid '+PRIMARY+';border-right:3px solid '+PRIMARY],
            ['bottom:12px','left:12px','border-bottom:3px solid '+PRIMARY+';border-left:3px solid '+PRIMARY],
            ['bottom:12px','right:12px','border-bottom:3px solid '+PRIMARY+';border-right:3px solid '+PRIMARY],
          ].map(([pos1, pos2], i) => (
            <span key={i} style={{ position:'absolute', width:36, height:36, ...Object.fromEntries([pos1,pos2].map(p => p.split(':').map((v,j) => j===0?v.trim():'').filter(Boolean))) }}
              className={`corner ${['tl','tr','bl','br'][i]}`} />
          ))}

          <div style={{ border:`2px solid ${PRIMARY}`, padding:'48px 56px', display:'flex', flexDirection:'column', alignItems:'center', textAlign:'center', gap:14, position:'relative' }}>

            {/* Corners (inline) */}
            <span style={{ position:'absolute', top:10, left:10, width:32, height:32, borderTop:`3px solid ${PRIMARY}`, borderLeft:`3px solid ${PRIMARY}` }} />
            <span style={{ position:'absolute', top:10, right:10, width:32, height:32, borderTop:`3px solid ${PRIMARY}`, borderRight:`3px solid ${PRIMARY}` }} />
            <span style={{ position:'absolute', bottom:10, left:10, width:32, height:32, borderBottom:`3px solid ${PRIMARY}`, borderLeft:`3px solid ${PRIMARY}` }} />
            <span style={{ position:'absolute', bottom:10, right:10, width:32, height:32, borderBottom:`3px solid ${PRIMARY}`, borderRight:`3px solid ${PRIMARY}` }} />

            {/* Logos */}
            <div style={{ display:'flex', alignItems:'center', gap:24, marginBottom:4 }}>
              <div style={{ fontSize:14, fontWeight:900, color:ALERT_RED, letterSpacing:'0.04em', lineHeight:1.3 }}>
                international<br/>alert
              </div>
              <div style={{ width:1, height:36, background:BORDER }} />
              <div style={{ fontSize:11, fontWeight:700, color:LIGHT, textTransform:'uppercase', letterSpacing:'0.15em' }}>
                Projet Madini RDC
              </div>
            </div>

            <span style={{ display:'inline-block', background:PRIMARY, color:'#fff', fontSize:10, fontWeight:700, letterSpacing:'2.5px', textTransform:'uppercase', padding:'5px 18px', marginBottom:4 }}>
              Certificat de Participation
            </span>

            <h1 style={{ fontSize:32, color:DARK, fontWeight:'normal', letterSpacing:2, fontFamily:'Georgia,serif' }}>
              Certificat d'Achèvement
            </h1>

            <p style={{ fontSize:13, color:MID }}>Ce certificat est décerné à</p>

            <p style={{ fontSize:28, color:PRIMARY, fontStyle:'italic', fontWeight:'bold', borderBottom:`2px solid ${PRIMARY}`, paddingBottom:5, minWidth:280 }}>
              {fullName}
            </p>

            <p style={{ fontSize:13, color:MID }}>pour avoir complété avec succès le programme de formation numérique</p>

            <p style={{ fontSize:18, fontWeight:'bold', color:DARK }}>MADINI 2026 — Formation Numérique & IA</p>
            <p style={{ fontSize:13, color:MID }}>7 sessions · 39 participants · 16h45 de formation live</p>

            {/* Footer */}
            <div style={{ width:'100%', marginTop:24, paddingTop:20, borderTop:`1px solid ${BORDER}`, display:'flex', justifyContent:'space-between', alignItems:'flex-end', paddingLeft:16, paddingRight:16 }}>
              <div style={{ textAlign:'center' }}>
                <div style={{ fontSize:30, fontWeight:900, fontStyle:'italic', color:PRIMARY, fontFamily:'Georgia,serif', borderBottom:`2px solid ${PRIMARY}`, paddingBottom:3, marginBottom:3, display:'inline-block', minWidth:60 }}>
                  SNK
                </div>
                <p style={{ fontSize:12, color:DARK, fontWeight:'bold' }}>Dr. Sapiens Ndatabaye Kanyunyi</p>
                <p style={{ fontSize:10, color:MID, textTransform:'uppercase', letterSpacing:1 }}>Formateur & Consultant</p>
              </div>
              <div style={{ textAlign:'center' }}>
                <p style={{ fontSize:13, color:DARK, fontWeight:'bold' }}>{dateStr}</p>
                <p style={{ fontSize:10, color:MID, textTransform:'uppercase', letterSpacing:1, marginTop:2 }}>Date d'émission</p>
              </div>
              <div style={{ textAlign:'center' }}>
                <p style={{ fontSize:13, color:DARK, fontWeight:'bold' }}>{certNumber}</p>
                <p style={{ fontSize:10, color:MID, textTransform:'uppercase', letterSpacing:1, marginTop:2 }}>N° Certificat</p>
              </div>
            </div>

            <p style={{ fontSize:9, color:LIGHT, marginTop:8, letterSpacing:0.5 }}>
              Pour vérification : sapiens@xeltis.org · app.xeltis.org/survey
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ═══════════════════════════════════════
   STAR RATING
═══════════════════════════════════════ */
function StarRating({ value, onChange }) {
  const [hovered, setHovered] = useState(0);
  return (
    <div style={{ display:'flex', gap:6, marginTop:12 }}>
      {[1,2,3,4,5].map(n => (
        <button key={n}
          onClick={() => onChange(n)}
          onMouseEnter={() => setHovered(n)}
          onMouseLeave={() => setHovered(0)}
          style={{ fontSize:28, background:'none', border:'none', cursor:'pointer', color: (hovered||value||0) >= n ? GOLD : BORDER, transition:'color 0.1s, transform 0.1s', transform: hovered===n ? 'scale(1.2)' : 'scale(1)' }}>
          ★
        </button>
      ))}
      {value > 0 && (
        <span style={{ fontSize:12, color:LIGHT, alignSelf:'center', marginLeft:4 }}>
          {['','Insuffisant','Passable','Bien','Très bien','Excellent'][value]}
        </span>
      )}
    </div>
  );
}

/* ═══════════════════════════════════════
   MAIN PAGE
═══════════════════════════════════════ */
export default function SurveyPublic() {
  const [email,    setEmail]    = useState('');
  const [step,     setStep]     = useState('email'); // email | survey | cert
  const [loading,  setLoading]  = useState(false);
  const [error,    setError]    = useState('');
  const [userData, setUserData] = useState(null);
  const [answers,  setAnswers]  = useState({});
  const [certData, setCertData] = useState(null);

  /* ── Look up participant by email ── */
  const handleEmailSubmit = async e => {
    e.preventDefault();
    if (!email.trim()) return;
    setLoading(true); setError('');
    const { data, error: rpcErr } = await supabase.rpc('get_survey_status_by_email', { p_email: email.trim() });
    setLoading(false);
    if (rpcErr || !data)                      { setError('Une erreur est survenue. Réessayez.'); return; }
    if (data.error === 'email_not_found')     { setError('Adresse e-mail introuvable. Vérifiez votre saisie ou contactez le formateur.'); return; }
    setUserData(data);
    if (data.has_filled_survey && data.certificate) { setCertData(data.certificate); setStep('cert'); }
    else setStep('survey');
  };

  const setAnswer      = (qid, val) => setAnswers(p => ({ ...p, [qid]: val }));
  const toggleCheckbox = (qid, opt) => setAnswers(p => {
    const cur = p[qid] || [];
    return { ...p, [qid]: cur.includes(opt) ? cur.filter(x => x !== opt) : [...cur, opt] };
  });

  const questions   = userData?.survey?.questions || [];
  const allRequired = questions.filter(q => q.required).every(q => {
    const a = answers[q.id];
    if (q.type === 'checkboxes') return Array.isArray(a) && a.length > 0;
    return a !== undefined && a !== '';
  });

  /* ── Submit survey ── */
  const handleSubmit = async () => {
    if (!allRequired || !userData) return;
    setLoading(true); setError('');
    const { data, error: rpcErr } = await supabase.rpc('submit_survey_by_email', {
      p_email:     email.trim(),
      p_survey_id: userData.survey.id,
      p_answers:   answers,
    });
    setLoading(false);
    if (rpcErr || !data || data.error) { setError('Erreur lors de la soumission. Réessayez.'); return; }
    setCertData({ cert_number: data.cert_number, issued_at: data.issued_at });
    setStep('cert');
  };

  /* ── Certificate ── */
  if (step === 'cert' && certData) {
    return <MadiniCertificate fullName={userData?.full_name || ''} certNumber={certData.cert_number} issuedAt={certData.issued_at} />;
  }

  /* ── Survey ── */
  if (step === 'survey' && userData) {
    return (
      <div style={{ minHeight:'100vh', background:BG, padding:'32px 16px' }}>
        <div style={{ width:'100%', maxWidth:680, margin:'0 auto' }}>

          {/* Header card */}
          <div style={{ background:SURFACE, border:`1px solid ${BORDER}`, borderRadius:12, overflow:'hidden', marginBottom:24 }}>
            <div style={{ background:PRIMARY, padding:'24px 28px', display:'flex', alignItems:'center', gap:16 }}>
              <span style={{ fontSize:36 }}>📋</span>
              <div>
                <span style={{ fontSize:10, fontWeight:700, letterSpacing:'0.2em', textTransform:'uppercase', color:'rgba(255,255,255,0.7)' }}>
                  Évaluation de fin de programme
                </span>
                <h1 style={{ fontSize:20, fontWeight:800, color:'#fff', marginTop:3 }}>
                  {userData.survey?.title || 'Évaluation Finale — MADINI 2026'}
                </h1>
              </div>
            </div>
            <div style={{ padding:'16px 28px', display:'flex', alignItems:'center', justifyContent:'space-between', flexWrap:'wrap', gap:12 }}>
              <div>
                <p style={{ fontSize:13, color:MID }}>{userData.survey?.description}</p>
              </div>
              <div style={{ display:'flex', alignItems:'center', gap:8, background:'#EFF6FF', border:`1px solid #BFDBFE`, borderRadius:20, padding:'6px 14px' }}>
                <span style={{ fontSize:14 }}>👤</span>
                <span style={{ fontSize:13, fontWeight:700, color:PRIMARY }}>{userData.full_name}</span>
              </div>
            </div>
          </div>

          {/* Questions */}
          <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
            {questions.map((q, i) => (
              <div key={q.id} style={{ background:SURFACE, border:`1px solid ${BORDER}`, borderRadius:10, padding:'18px 22px' }}>
                <p style={{ fontSize:14, fontWeight:600, color:DARK, marginBottom:0 }}>
                  {i+1}. {q.question}
                  {q.required && <span style={{ color:'#EF4444', marginLeft:4 }}>*</span>}
                </p>

                {q.type === 'stars' && <StarRating value={answers[q.id]} onChange={v => setAnswer(q.id, v)} />}

                {q.type === 'radio' && (
                  <div style={{ display:'flex', flexDirection:'column', gap:8, marginTop:12 }}>
                    {(q.options||[]).map(opt => {
                      const sel = answers[q.id] === opt;
                      return (
                        <button key={opt} onClick={() => setAnswer(q.id, opt)}
                          style={{ textAlign:'left', fontSize:13, padding:'10px 16px', borderRadius:8, border:`1px solid ${sel ? PRIMARY : BORDER}`, background: sel ? '#EFF6FF' : SURFACE, color: sel ? PRIMARY : DARK, cursor:'pointer', fontWeight: sel ? 700 : 400, transition:'all 0.12s' }}>
                          {opt}
                        </button>
                      );
                    })}
                  </div>
                )}

                {q.type === 'checkboxes' && (
                  <div style={{ display:'flex', flexDirection:'column', gap:8, marginTop:12 }}>
                    {(q.options||[]).map(opt => {
                      const sel = (answers[q.id]||[]).includes(opt);
                      return (
                        <button key={opt} onClick={() => toggleCheckbox(q.id, opt)}
                          style={{ textAlign:'left', fontSize:13, padding:'10px 16px', borderRadius:8, border:`1px solid ${sel ? PRIMARY : BORDER}`, background: sel ? '#EFF6FF' : SURFACE, color: sel ? PRIMARY : DARK, cursor:'pointer', fontWeight: sel ? 600 : 400, transition:'all 0.12s', display:'flex', alignItems:'center', gap:10 }}>
                          <span style={{ fontSize:16, color: sel ? PRIMARY : LIGHT }}>{sel ? '☑' : '☐'}</span>
                          {opt}
                        </button>
                      );
                    })}
                  </div>
                )}

                {q.type === 'textarea' && (
                  <textarea rows={3} placeholder="Votre réponse (facultatif)..."
                    value={answers[q.id]||''}
                    onChange={e => setAnswer(q.id, e.target.value)}
                    style={{ width:'100%', marginTop:12, padding:'10px 14px', borderRadius:8, background:BG, border:`1px solid ${BORDER}`, color:DARK, fontSize:13, resize:'vertical', outline:'none', boxSizing:'border-box', fontFamily:'inherit' }} />
                )}
              </div>
            ))}
          </div>

          {error && (
            <div style={{ marginTop:16, padding:'10px 16px', borderRadius:8, background:'#FEF2F2', border:'1px solid #FECACA', color:'#DC2626', fontSize:13 }}>
              {error}
            </div>
          )}

          {/* Submit */}
          <button disabled={!allRequired || loading} onClick={handleSubmit}
            style={{ width:'100%', marginTop:20, padding:'15px', borderRadius:8, fontWeight:700, fontSize:14, border:'none', cursor: allRequired ? 'pointer' : 'not-allowed', background: allRequired ? PRIMARY : BORDER, color: allRequired ? '#fff' : LIGHT, transition:'all 0.15s' }}>
            {loading ? 'Envoi en cours...' : '🎓 Soumettre & Activer mon certificat'}
          </button>

          <p style={{ textAlign:'center', fontSize:11, color:LIGHT, marginTop:16 }}>
            Vos réponses sont confidentielles et utilisées uniquement pour améliorer les formations futures.
          </p>
        </div>
      </div>
    );
  }

  /* ── Email entry ── */
  return (
    <div style={{ minHeight:'100vh', background:BG, display:'flex', alignItems:'center', justifyContent:'center', padding:24 }}>
      <div style={{ width:'100%', maxWidth:440 }}>

        {/* Brand header */}
        <div style={{ textAlign:'center', marginBottom:36 }}>
          <div style={{ display:'flex', alignItems:'center', justifyContent:'center', gap:16, marginBottom:20 }}>
            <div style={{ fontSize:16, fontWeight:900, color:ALERT_RED, letterSpacing:'0.04em', lineHeight:1.3 }}>
              international<br/>alert
            </div>
            <div style={{ width:1, height:40, background:BORDER }} />
            <div style={{ fontSize:12, fontWeight:700, color:LIGHT, textTransform:'uppercase', letterSpacing:'0.12em', lineHeight:1.6 }}>
              Projet<br/>Madini RDC
            </div>
          </div>

          <div style={{ width:56, height:3, background:PRIMARY, margin:'0 auto 20px', borderRadius:2 }} />

          <h1 style={{ fontSize:26, fontWeight:800, color:DARK, marginBottom:10 }}>Évaluation Finale</h1>
          <p style={{ fontSize:14, color:MID, lineHeight:1.7, maxWidth:360, margin:'0 auto' }}>
            Entrez votre adresse e-mail de participant pour accéder à l'évaluation et activer votre certificat MADINI 2026.
          </p>
        </div>

        {/* Form card */}
        <div style={{ background:SURFACE, border:`1px solid ${BORDER}`, borderRadius:12, padding:'28px 28px 24px', boxShadow:'0 1px 3px rgba(0,0,0,0.06)' }}>
          <form onSubmit={handleEmailSubmit} style={{ display:'flex', flexDirection:'column', gap:16 }}>
            <div>
              <label style={{ display:'block', fontSize:11, fontWeight:700, color:LIGHT, textTransform:'uppercase', letterSpacing:'0.08em', marginBottom:8 }}>
                Adresse e-mail
              </label>
              <input type="email" required value={email}
                onChange={e => { setEmail(e.target.value); setError(''); }}
                placeholder="votre.email@example.com"
                style={{ width:'100%', padding:'11px 14px', borderRadius:8, background:'#F8FAFC', border:`1px solid ${error ? '#FCA5A5' : BORDER}`, color:DARK, fontSize:14, outline:'none', boxSizing:'border-box', transition:'border-color 0.15s' }}
                onFocus={e => e.target.style.borderColor = PRIMARY}
                onBlur={e => e.target.style.borderColor = error ? '#FCA5A5' : BORDER}
              />
              {error && <p style={{ color:'#DC2626', fontSize:12, marginTop:6 }}>{error}</p>}
            </div>

            <button type="submit" disabled={loading || !email.trim()}
              style={{ padding:'12px', borderRadius:8, fontWeight:700, fontSize:14, border:'none', cursor: email.trim() ? 'pointer' : 'not-allowed', background: email.trim() ? PRIMARY : BORDER, color: email.trim() ? '#fff' : LIGHT, transition:'all 0.15s' }}>
              {loading ? 'Vérification...' : 'Continuer →'}
            </button>
          </form>
        </div>

        <p style={{ textAlign:'center', fontSize:11, color:LIGHT, marginTop:20 }}>
          app.xeltis.org/survey · Programme MADINI 2026
        </p>
      </div>
    </div>
  );
}
