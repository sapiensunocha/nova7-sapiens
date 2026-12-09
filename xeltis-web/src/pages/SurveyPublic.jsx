import React, { useState, useRef } from 'react';
import { supabase } from '../lib/supabase';

/* ── Palette ── */
const PRIMARY   = '#009EDB';
const ALERT_RED = '#CC0000';
const DARK      = '#0D1F2D';
const MID       = '#475569';
const LIGHT     = '#94A3B8';
const BG        = '#F8FAFC';
const SURFACE   = '#FFFFFF';
const BORDER    = '#E2E8F0';
const GOLD      = '#F59E0B';

/* ── Per-question theme: color, illustration emoji, background ── */
const Q_THEMES = [
  { color: '#009EDB', bg: 'linear-gradient(135deg,#0ea5e9,#0369a1)', emoji: '😊', label: 'Satisfaction globale', img: '🎓' },
  { color: '#7C3AED', bg: 'linear-gradient(135deg,#8b5cf6,#6d28d9)', emoji: '👨‍🏫', label: 'Qualité du formateur', img: '🧑‍💻' },
  { color: '#059669', bg: 'linear-gradient(135deg,#10b981,#047857)', emoji: '💻', label: 'La plateforme', img: '📱' },
  { color: '#D97706', bg: 'linear-gradient(135deg,#f59e0b,#b45309)', emoji: '📚', label: 'Les sessions', img: '📖' },
  { color: '#DC2626', bg: 'linear-gradient(135deg,#ef4444,#b91c1c)', emoji: '💼', label: 'Application au travail', img: '🏢' },
  { color: '#0891B2', bg: 'linear-gradient(135deg,#06b6d4,#0e7490)', emoji: '🤝', label: 'Recommandation', img: '👥' },
  { color: '#64748B', bg: 'linear-gradient(135deg,#64748b,#334155)', emoji: '💬', label: 'Commentaires libres', img: '✍️' },
];

/* ═══════════════════════════════════════
   CERTIFICATE (white, WDC-style)
═══════════════════════════════════════ */
function MadiniCertificate({ fullName, certNumber, issuedAt }) {
  const ref = useRef();
  const dateStr = new Date(issuedAt).toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' });

  const handlePrint = () => {
    const content = ref.current.innerHTML;
    const win = window.open('', '_blank');
    win.document.write(`<html><head><title>Certificat MADINI 2026</title>
      <style>
        * { margin:0; padding:0; box-sizing:border-box; }
        body { font-family:'Georgia',serif; background:#fff; }
        .cert { width:860px; margin:40px auto; padding:50px; border:6px solid ${PRIMARY}; position:relative; }
        .cert-inner { border:2px solid ${PRIMARY}; padding:50px; min-height:560px; display:flex; flex-direction:column; align-items:center; justify-content:center; gap:18px; text-align:center; }
        .tl,.tr,.bl,.br { position:absolute; width:36px; height:36px; border-color:${PRIMARY}; border-style:solid; }
        .tl { top:10px; left:10px; border-width:3px 0 0 3px; }
        .tr { top:10px; right:10px; border-width:3px 3px 0 0; }
        .bl { bottom:10px; left:10px; border-width:0 0 3px 3px; }
        .br { bottom:10px; right:10px; border-width:0 3px 3px 0; }
        .badge { background:${PRIMARY}; color:#fff; font-size:10px; font-weight:700; letter-spacing:2.5px; text-transform:uppercase; padding:5px 18px; }
        h1 { font-size:34px; color:${DARK}; font-weight:normal; letter-spacing:2px; }
        .name { font-size:30px; color:${PRIMARY}; font-style:italic; font-weight:bold; border-bottom:2px solid ${PRIMARY}; padding-bottom:5px; min-width:280px; }
        .footer { display:flex; justify-content:space-between; align-items:flex-end; width:100%; margin-top:32px; padding-top:18px; border-top:1px solid ${BORDER}; }
        .sig { font-size:30px; font-weight:900; font-style:italic; color:${PRIMARY}; font-family:Georgia,serif; border-bottom:2px solid ${PRIMARY}; }
        .meta { font-size:9px; color:${LIGHT}; margin-top:10px; }
      </style></head><body>${content}</body></html>`);
    win.document.close(); win.focus(); win.print(); win.close();
  };

  return (
    <div style={{ minHeight:'100vh', background:BG, display:'flex', flexDirection:'column', alignItems:'center', justifyContent:'center', padding:24 }}>
      <div style={{ width:'100%', maxWidth:860, display:'flex', justifyContent:'space-between', marginBottom:16 }}>
        <button onClick={() => window.location.reload()} style={{ fontSize:13, color:MID, background:'none', border:'none', cursor:'pointer' }}>← Retour</button>
        <button onClick={handlePrint} style={{ background:PRIMARY, color:'#fff', fontWeight:700, fontSize:13, padding:'9px 22px', borderRadius:6, border:'none', cursor:'pointer' }}>
          🖨 Imprimer / PDF
        </button>
      </div>

      <div ref={ref} style={{ width:'100%', maxWidth:860 }}>
        <div style={{ position:'relative', border:`6px solid ${PRIMARY}`, padding:4, background:'#fff' }}>
          <div style={{ border:`2px solid ${PRIMARY}`, padding:'48px 56px', display:'flex', flexDirection:'column', alignItems:'center', textAlign:'center', gap:14, position:'relative' }}>
            <span style={{ position:'absolute', top:10, left:10, width:32, height:32, borderTop:`3px solid ${PRIMARY}`, borderLeft:`3px solid ${PRIMARY}` }} />
            <span style={{ position:'absolute', top:10, right:10, width:32, height:32, borderTop:`3px solid ${PRIMARY}`, borderRight:`3px solid ${PRIMARY}` }} />
            <span style={{ position:'absolute', bottom:10, left:10, width:32, height:32, borderBottom:`3px solid ${PRIMARY}`, borderLeft:`3px solid ${PRIMARY}` }} />
            <span style={{ position:'absolute', bottom:10, right:10, width:32, height:32, borderBottom:`3px solid ${PRIMARY}`, borderRight:`3px solid ${PRIMARY}` }} />

            <div style={{ display:'flex', alignItems:'center', gap:20, marginBottom:4 }}>
              <div style={{ fontSize:16, fontWeight:900, color:ALERT_RED, letterSpacing:'0.04em', lineHeight:1.3 }}>international<br/>alert</div>
              <div style={{ width:1, height:36, background:BORDER }} />
              <div style={{ fontSize:11, fontWeight:700, color:LIGHT, textTransform:'uppercase', letterSpacing:'0.15em' }}>Projet Madini RDC</div>
            </div>

            <span style={{ display:'inline-block', background:PRIMARY, color:'#fff', fontSize:10, fontWeight:700, letterSpacing:'2.5px', textTransform:'uppercase', padding:'5px 18px' }}>
              Certificat de Participation
            </span>
            <h1 style={{ fontSize:32, color:DARK, fontWeight:'normal', letterSpacing:2, fontFamily:'Georgia,serif' }}>Certificat d'Achèvement</h1>
            <p style={{ fontSize:13, color:MID }}>Ce certificat est décerné à</p>
            <p style={{ fontSize:28, color:PRIMARY, fontStyle:'italic', fontWeight:'bold', borderBottom:`2px solid ${PRIMARY}`, paddingBottom:5, minWidth:280 }}>{fullName}</p>
            <p style={{ fontSize:13, color:MID }}>pour avoir complété avec succès le programme de formation numérique</p>
            <p style={{ fontSize:18, fontWeight:'bold', color:DARK }}>MADINI 2026 — Formation Numérique & IA</p>
            <p style={{ fontSize:13, color:MID }}>7 sessions · 39 participants · 16h45 de formation live</p>

            <div style={{ width:'100%', marginTop:24, paddingTop:20, borderTop:`1px solid ${BORDER}`, display:'flex', justifyContent:'space-between', alignItems:'flex-end', paddingLeft:16, paddingRight:16 }}>
              <div style={{ textAlign:'center' }}>
                <div style={{ fontSize:30, fontWeight:900, fontStyle:'italic', color:PRIMARY, fontFamily:'Georgia,serif', borderBottom:`2px solid ${PRIMARY}`, paddingBottom:3, marginBottom:3, display:'inline-block', minWidth:60 }}>SNK</div>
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
            <p style={{ fontSize:9, color:LIGHT, marginTop:8 }}>Pour vérification : sapiens@xeltis.org · app.xeltis.org/survey</p>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ═══════════════════════════════════════
   STAR RATING
═══════════════════════════════════════ */
function StarRating({ value, onChange, color }) {
  const [hovered, setHovered] = useState(0);
  const labels = ['', 'Insuffisant', 'Passable', 'Bien', 'Très bien', 'Excellent'];
  return (
    <div>
      <div style={{ display:'flex', gap:10, marginBottom:10 }}>
        {[1,2,3,4,5].map(n => (
          <button key={n} onClick={() => onChange(n)}
            onMouseEnter={() => setHovered(n)} onMouseLeave={() => setHovered(0)}
            style={{ fontSize:40, background:'none', border:'none', cursor:'pointer',
              color: (hovered||value||0) >= n ? GOLD : BORDER,
              transform: hovered === n ? 'scale(1.25)' : 'scale(1)',
              transition: 'color 0.1s, transform 0.12s' }}>
            ★
          </button>
        ))}
      </div>
      {(value > 0) && (
        <div style={{ display:'inline-block', background: color + '15', border:`1px solid ${color}40`, borderRadius:20, padding:'4px 14px' }}>
          <span style={{ fontSize:13, fontWeight:700, color }}>{labels[value]}</span>
        </div>
      )}
    </div>
  );
}

/* ═══════════════════════════════════════
   QUESTION SLIDE (one question at a time)
═══════════════════════════════════════ */
function QuestionSlide({ question, idx, total, answer, onAnswer, onNext, onBack, isLast, submitting, canSubmit, theme }) {
  const isAnswered = (() => {
    if (question.type === 'checkboxes') return Array.isArray(answer) && answer.length > 0;
    if (!question.required) return true;
    return answer !== undefined && answer !== '' && answer !== null;
  })();

  const toggleCb = opt => {
    const cur = answer || [];
    onAnswer(cur.includes(opt) ? cur.filter(x => x !== opt) : [...cur, opt]);
  };

  return (
    <div style={{ minHeight:'100vh', display:'flex', flexDirection:'column', background:BG }}>

      {/* ── Top progress bar ── */}
      <div style={{ height:4, background:BORDER }}>
        <div style={{ height:'100%', background:theme.color, width:`${((idx+1)/total)*100}%`, transition:'width 0.4s ease', borderRadius:2 }} />
      </div>

      {/* ── Step label ── */}
      <div style={{ padding:'14px 24px', display:'flex', alignItems:'center', justifyContent:'space-between', background:SURFACE, borderBottom:`1px solid ${BORDER}` }}>
        <div style={{ display:'flex', alignItems:'center', gap:12 }}>
          <div style={{ fontSize:13, fontWeight:900, color:ALERT_RED, letterSpacing:'0.04em', lineHeight:1.3 }}>international<br/>alert</div>
          <div style={{ width:1, height:28, background:BORDER }} />
          <span style={{ fontSize:12, fontWeight:700, color:LIGHT, textTransform:'uppercase', letterSpacing:'0.1em' }}>MADINI 2026</span>
        </div>
        <span style={{ fontSize:12, fontWeight:600, color:LIGHT }}>{idx + 1} / {total}</span>
      </div>

      {/* ── Main two-column layout ── */}
      <div style={{ flex:1, display:'flex', flexDirection:'row', minHeight:0 }}>

        {/* LEFT — visual panel */}
        <div style={{ width:280, flexShrink:0, background:theme.bg, display:'flex', flexDirection:'column', alignItems:'center', justifyContent:'center', padding:32, position:'relative', overflow:'hidden' }}>
          {/* decorative circles */}
          <div style={{ position:'absolute', top:-40, right:-40, width:140, height:140, borderRadius:'50%', background:'rgba(255,255,255,0.08)' }} />
          <div style={{ position:'absolute', bottom:-30, left:-30, width:100, height:100, borderRadius:'50%', background:'rgba(255,255,255,0.06)' }} />

          <div style={{ fontSize:72, marginBottom:16, filter:'drop-shadow(0 4px 12px rgba(0,0,0,0.2))' }}>{theme.emoji}</div>
          <div style={{ textAlign:'center' }}>
            <div style={{ fontSize:11, fontWeight:800, color:'rgba(255,255,255,0.6)', textTransform:'uppercase', letterSpacing:'0.15em', marginBottom:6 }}>
              Question {idx + 1}
            </div>
            <div style={{ fontSize:14, fontWeight:700, color:'rgba(255,255,255,0.9)', lineHeight:1.4 }}>
              {theme.label}
            </div>
          </div>

          {/* progress dots */}
          <div style={{ position:'absolute', bottom:24, display:'flex', gap:5 }}>
            {Array.from({ length: total }).map((_, i) => (
              <div key={i} style={{ width: i===idx ? 20 : 7, height:7, borderRadius:4, background: i <= idx ? 'rgba(255,255,255,0.9)' : 'rgba(255,255,255,0.3)', transition:'all 0.3s' }} />
            ))}
          </div>
        </div>

        {/* RIGHT — question + answer */}
        <div style={{ flex:1, display:'flex', flexDirection:'column', justifyContent:'center', padding:'40px 48px', maxWidth:600 }}>

          <p style={{ fontSize:11, fontWeight:700, color:theme.color, textTransform:'uppercase', letterSpacing:'0.15em', marginBottom:14 }}>
            {question.required ? 'Requis' : 'Facultatif'}
          </p>

          <h2 style={{ fontSize:22, fontWeight:800, color:DARK, lineHeight:1.4, marginBottom:28 }}>
            {question.question}
          </h2>

          {/* Stars */}
          {question.type === 'stars' && (
            <StarRating value={answer} onChange={onAnswer} color={theme.color} />
          )}

          {/* Radio */}
          {question.type === 'radio' && (
            <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
              {(question.options||[]).map(opt => {
                const sel = answer === opt;
                return (
                  <button key={opt} onClick={() => onAnswer(opt)}
                    style={{ textAlign:'left', fontSize:14, padding:'12px 18px', borderRadius:10,
                      border:`2px solid ${sel ? theme.color : BORDER}`,
                      background: sel ? theme.color + '12' : SURFACE,
                      color: sel ? theme.color : DARK,
                      fontWeight: sel ? 700 : 400, cursor:'pointer',
                      transition:'all 0.15s', display:'flex', alignItems:'center', gap:12 }}>
                    <span style={{ width:20, height:20, borderRadius:'50%', border:`2px solid ${sel ? theme.color : BORDER}`, background: sel ? theme.color : 'transparent', display:'flex', alignItems:'center', justifyContent:'center', flexShrink:0 }}>
                      {sel && <span style={{ width:8, height:8, borderRadius:'50%', background:'#fff', display:'block' }} />}
                    </span>
                    {opt}
                  </button>
                );
              })}
            </div>
          )}

          {/* Checkboxes */}
          {question.type === 'checkboxes' && (
            <div style={{ display:'flex', flexDirection:'column', gap:8 }}>
              {(question.options||[]).map(opt => {
                const sel = (answer||[]).includes(opt);
                return (
                  <button key={opt} onClick={() => toggleCb(opt)}
                    style={{ textAlign:'left', fontSize:14, padding:'10px 16px', borderRadius:10,
                      border:`2px solid ${sel ? theme.color : BORDER}`,
                      background: sel ? theme.color + '12' : SURFACE,
                      color: sel ? theme.color : DARK,
                      fontWeight: sel ? 600 : 400, cursor:'pointer',
                      transition:'all 0.15s', display:'flex', alignItems:'center', gap:12 }}>
                    <span style={{ width:20, height:20, borderRadius:4, border:`2px solid ${sel ? theme.color : BORDER}`, background: sel ? theme.color : 'transparent', display:'flex', alignItems:'center', justifyContent:'center', flexShrink:0 }}>
                      {sel && <span style={{ color:'#fff', fontSize:13, fontWeight:900, lineHeight:1 }}>✓</span>}
                    </span>
                    {opt}
                  </button>
                );
              })}
            </div>
          )}

          {/* Textarea */}
          {question.type === 'textarea' && (
            <textarea rows={4} placeholder="Votre réponse (facultatif)..."
              value={answer||''}
              onChange={e => onAnswer(e.target.value)}
              style={{ width:'100%', padding:'14px 16px', borderRadius:10, background:BG, border:`2px solid ${BORDER}`, color:DARK, fontSize:14, resize:'vertical', outline:'none', fontFamily:'inherit', transition:'border-color 0.15s' }}
              onFocus={e => e.target.style.borderColor = theme.color}
              onBlur={e => e.target.style.borderColor = BORDER}
            />
          )}

          {/* Navigation */}
          <div style={{ display:'flex', gap:12, marginTop:36 }}>
            {idx > 0 && (
              <button onClick={onBack}
                style={{ padding:'12px 24px', borderRadius:8, fontWeight:600, fontSize:14, border:`1px solid ${BORDER}`, background:SURFACE, color:MID, cursor:'pointer' }}>
                ← Précédent
              </button>
            )}
            <button
              disabled={!isAnswered || (isLast && submitting)}
              onClick={isLast ? canSubmit : onNext}
              style={{ flex:1, padding:'14px 24px', borderRadius:8, fontWeight:800, fontSize:14, border:'none',
                background: isAnswered ? theme.color : BORDER,
                color: isAnswered ? '#fff' : LIGHT,
                cursor: isAnswered ? 'pointer' : 'not-allowed',
                transition:'all 0.15s' }}>
              {isLast ? (submitting ? 'Envoi en cours...' : '🎓 Soumettre & Activer mon certificat') : 'Suivant →'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ═══════════════════════════════════════
   MAIN PAGE
═══════════════════════════════════════ */
export default function SurveyPublic() {
  const [email,    setEmail]    = useState('');
  const [step,     setStep]     = useState('email'); // email | survey | cert
  const [qIdx,     setQIdx]     = useState(0);
  const [loading,  setLoading]  = useState(false);
  const [error,    setError]    = useState('');
  const [userData, setUserData] = useState(null);
  const [answers,  setAnswers]  = useState({});
  const [certData, setCertData] = useState(null);

  const handleEmailSubmit = async e => {
    e.preventDefault();
    if (!email.trim()) return;
    setLoading(true); setError('');
    const { data, error: rpcErr } = await supabase.rpc('get_survey_status_by_email', { p_email: email.trim() });
    setLoading(false);
    if (rpcErr || !data)                   { setError('Une erreur est survenue. Réessayez.'); return; }
    if (data.error === 'email_not_found')  { setError('Adresse e-mail introuvable. Vérifiez votre saisie ou contactez le formateur.'); return; }
    setUserData(data);
    if (data.has_filled_survey && data.certificate) { setCertData(data.certificate); setStep('cert'); }
    else { setQIdx(0); setAnswers({}); setStep('survey'); }
  };

  const setAnswer = (qid, val) => setAnswers(p => ({ ...p, [qid]: val }));

  const questions = userData?.survey?.questions || [];
  const q         = questions[qIdx];
  const theme     = Q_THEMES[qIdx] || Q_THEMES[Q_THEMES.length - 1];

  const handleSubmit = async () => {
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

  /* ── Survey: one question at a time ── */
  if (step === 'survey' && userData && q) {
    return (
      <div style={{ position:'relative' }}>
        {error && (
          <div style={{ position:'fixed', top:16, left:'50%', transform:'translateX(-50%)', zIndex:100, background:'#FEF2F2', border:'1px solid #FECACA', color:'#DC2626', padding:'10px 20px', borderRadius:8, fontSize:13, boxShadow:'0 2px 8px rgba(0,0,0,0.1)' }}>
            {error} <button onClick={() => setError('')} style={{ marginLeft:10, background:'none', border:'none', cursor:'pointer', color:'#DC2626', fontWeight:700 }}>✕</button>
          </div>
        )}
        <QuestionSlide
          key={qIdx}
          question={q}
          idx={qIdx}
          total={questions.length}
          answer={answers[q.id]}
          onAnswer={val => setAnswer(q.id, val)}
          onNext={() => setQIdx(i => i + 1)}
          onBack={() => setQIdx(i => i - 1)}
          isLast={qIdx === questions.length - 1}
          submitting={loading}
          canSubmit={handleSubmit}
          theme={theme}
        />
      </div>
    );
  }

  /* ── Email entry ── */
  return (
    <div style={{ minHeight:'100vh', background:BG, display:'flex', alignItems:'center', justifyContent:'center', padding:24 }}>
      <div style={{ width:'100%', maxWidth:440 }}>

        {/* Brand */}
        <div style={{ textAlign:'center', marginBottom:36 }}>
          <div style={{ display:'flex', alignItems:'center', justifyContent:'center', gap:16, marginBottom:20 }}>
            <div style={{ fontSize:16, fontWeight:900, color:ALERT_RED, letterSpacing:'0.04em', lineHeight:1.3 }}>international<br/>alert</div>
            <div style={{ width:1, height:40, background:BORDER }} />
            <div style={{ fontSize:12, fontWeight:700, color:LIGHT, textTransform:'uppercase', letterSpacing:'0.12em', lineHeight:1.6 }}>Projet<br/>Madini RDC</div>
          </div>
          <div style={{ width:56, height:3, background:PRIMARY, margin:'0 auto 20px', borderRadius:2 }} />
          <h1 style={{ fontSize:26, fontWeight:800, color:DARK, marginBottom:10 }}>Évaluation Finale</h1>
          <p style={{ fontSize:14, color:MID, lineHeight:1.7, maxWidth:360, margin:'0 auto' }}>
            Entrez votre adresse e-mail de participant pour accéder à l'évaluation et activer votre certificat MADINI 2026.
          </p>
        </div>

        {/* Form card */}
        <div style={{ background:SURFACE, border:`1px solid ${BORDER}`, borderRadius:12, padding:'28px 28px 24px', boxShadow:'0 1px 4px rgba(0,0,0,0.06)' }}>
          <form onSubmit={handleEmailSubmit} style={{ display:'flex', flexDirection:'column', gap:16 }}>
            <div>
              <label style={{ display:'block', fontSize:11, fontWeight:700, color:LIGHT, textTransform:'uppercase', letterSpacing:'0.08em', marginBottom:8 }}>
                Adresse e-mail
              </label>
              <input type="email" required value={email}
                onChange={e => { setEmail(e.target.value); setError(''); }}
                placeholder="votre.email@example.com"
                style={{ width:'100%', padding:'11px 14px', borderRadius:8, background:BG, border:`1px solid ${error ? '#FCA5A5' : BORDER}`, color:DARK, fontSize:14, outline:'none', boxSizing:'border-box' }}
                onFocus={e => e.target.style.borderColor = PRIMARY}
                onBlur={e => e.target.style.borderColor = BORDER}
              />
              {error && <p style={{ color:'#DC2626', fontSize:12, marginTop:6 }}>{error}</p>}
            </div>
            <button type="submit" disabled={loading || !email.trim()}
              style={{ padding:'13px', borderRadius:8, fontWeight:700, fontSize:14, border:'none',
                background: email.trim() ? PRIMARY : BORDER,
                color: email.trim() ? '#fff' : LIGHT,
                cursor: email.trim() ? 'pointer' : 'not-allowed' }}>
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
