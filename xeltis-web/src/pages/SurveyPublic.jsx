import React, { useState, useEffect, useRef, useCallback } from 'react';
import { supabase } from '../lib/supabase';

/* ─── Palette ─────────────────────────────────────────── */
const PRIMARY   = '#009EDB';
const DARK      = '#0D1F2D';
const MID       = '#475569';
const LIGHT     = '#94A3B8';
const BG        = '#F1F5F9';
const SURFACE   = '#FFFFFF';
const BORDER    = '#E2E8F0';
const GOLD      = '#F59E0B';

/* ─── 7 distinct photos, one per question ─────────────── */
const Q_META = [
  { color:'#0369a1', photo:'photo-1531482615713-2afd69097998', label:'Satisfaction globale' },
  { color:'#6d28d9', photo:'photo-1552664730-d307ca884978',    label:'Qualité du formateur' },
  { color:'#047857', photo:'photo-1498050108023-c5249f4df085', label:'La plateforme' },
  { color:'#b45309', photo:'photo-1434030216411-0b793f4b4173', label:'Les sessions' },
  { color:'#b91c1c', photo:'photo-1486312338219-ce68d2c6f44d', label:'Application au travail' },
  { color:'#0e7490', photo:'photo-1521737711867-e3b97375f902', label:'Recommandation' },
  { color:'#374151', photo:'photo-1455390582262-044cdead277a', label:'Commentaires libres' },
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

/* ══════════════════════════════════════════════════════════
   LIVE RESULTS
══════════════════════════════════════════════════════════ */
function LiveResults({ question, liveData, myAnswer, onContinue, color, isMobile }) {
  const list = liveData?.answers_list || [];

  /* aggregate */
  const agg = {};
  list.forEach(row => {
    const a = row[question.id];
    if (a == null) return;
    if (question.type === 'stars')       { agg[a] = (agg[a] || 0) + 1; }
    else if (question.type === 'radio')  { agg[a] = (agg[a] || 0) + 1; }
    else if (question.type === 'checkboxes' && Array.isArray(a))
      a.forEach(o => { agg[o] = (agg[o] || 0) + 1; });
  });

  const answered = list.filter(r => r[question.id] != null).length;
  const max = Math.max(...Object.values(agg), 1);

  /* ── bar helpers ── */
  const Bar = ({ label, count, isMine }) => {
    const pct = answered ? Math.round((count / answered) * 100) : 0;
    return (
      <div style={{ marginBottom:12 }}>
        <div style={{ display:'flex', justifyContent:'space-between', fontSize:13, marginBottom:5 }}>
          <span style={{ color: isMine ? color : DARK, fontWeight: isMine ? 700 : 400, flex:1, paddingRight:8 }}>{label} {isMine && '← vous'}</span>
          <span style={{ color: isMine ? color : MID, fontWeight:700, minWidth:36, textAlign:'right' }}>{pct}%</span>
        </div>
        <div style={{ height:28, background:BG, borderRadius:6, overflow:'hidden', border: isMine ? `2px solid ${color}` : '2px solid transparent' }}>
          <div style={{ height:'100%', background: isMine ? color : `${color}60`, borderRadius:4,
            width:`${(count/max)*100}%`, transition:'width 1s cubic-bezier(.4,0,.2,1)' }} />
        </div>
        <div style={{ fontSize:11, color:LIGHT, marginTop:3 }}>{count} réponse{count!==1?'s':''}</div>
      </div>
    );
  };

  return (
    <div style={{ padding: isMobile ? '20px 16px' : '32px 44px', flex:1, overflowY:'auto' }}>

      {/* header */}
      <div style={{ display:'flex', alignItems:'center', gap:10, marginBottom:20, flexWrap:'wrap' }}>
        <span style={{ width:10, height:10, borderRadius:'50%', background:color, boxShadow:`0 0 0 4px ${color}30`, flexShrink:0, display:'inline-block' }} />
        <span style={{ fontSize:12, fontWeight:800, color, textTransform:'uppercase', letterSpacing:'0.12em' }}>Résultats en direct</span>
        <span style={{ marginLeft:'auto', background:`${color}15`, border:`1px solid ${color}40`, borderRadius:20, padding:'3px 12px', fontSize:12, fontWeight:700, color }}>
          {answered} réponse{answered!==1?'s':''}
        </span>
      </div>

      <p style={{ fontSize:15, fontWeight:700, color:DARK, lineHeight:1.5, marginBottom:24 }}>{question.question}</p>

      {/* Stars */}
      {question.type === 'stars' && (
        <div>
          {[5,4,3,2,1].map(n => (
            <Bar key={n} label={'★'.repeat(n)} count={agg[n]||0} isMine={myAnswer===n} />
          ))}
        </div>
      )}

      {/* Radio */}
      {question.type === 'radio' && (
        <div>
          {(question.options||[]).map(opt => (
            <Bar key={opt} label={opt} count={agg[opt]||0} isMine={myAnswer===opt} />
          ))}
        </div>
      )}

      {/* Checkboxes */}
      {question.type === 'checkboxes' && (
        <div>
          {[...(question.options||[])].sort((a,b)=>(agg[b]||0)-(agg[a]||0)).map(opt => (
            <Bar key={opt} label={opt} count={agg[opt]||0} isMine={Array.isArray(myAnswer)&&myAnswer.includes(opt)} />
          ))}
        </div>
      )}

      {/* Textarea */}
      {question.type === 'textarea' && (
        <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
          {list.map((r,i) => r[question.id] ? (
            <div key={i} style={{ padding:'10px 14px', background:BG, borderRadius:8, border:`1px solid ${BORDER}`, fontSize:13, color:DARK, lineHeight:1.6 }}>
              "{String(r[question.id]).slice(0,160)}"
            </div>
          ) : null).filter(Boolean).slice(-5)}
          {!answered && <p style={{ color:LIGHT, fontSize:13 }}>Aucun commentaire encore.</p>}
        </div>
      )}

      <button onClick={onContinue}
        style={{ marginTop:28, width:'100%', padding:'14px', borderRadius:8, fontWeight:800, fontSize:14, border:'none', background:color, color:'#fff', cursor:'pointer' }}>
        Continuer →
      </button>
    </div>
  );
}

/* ══════════════════════════════════════════════════════════
   CERTIFICATE
══════════════════════════════════════════════════════════ */
function MadiniCertificate({ fullName, certNumber, issuedAt }) {
  const ref  = useRef();
  const date = new Date(issuedAt).toLocaleDateString('fr-FR', { day:'numeric', month:'long', year:'numeric' });

  const print = () => {
    const win = window.open('', '_blank');
    win.document.write(`<html><head><title>Certificat MADINI 2026</title><style>
      *{margin:0;padding:0;box-sizing:border-box}
      body{font-family:'Georgia',serif;background:#fff}
      .w{width:860px;margin:40px auto;padding:50px;border:6px solid ${PRIMARY};position:relative}
      .i{border:2px solid ${PRIMARY};padding:50px;min-height:540px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:16px;text-align:center;position:relative}
      .c{position:absolute;width:34px;height:34px;border-color:${PRIMARY};border-style:solid}
      .tl{top:10px;left:10px;border-width:3px 0 0 3px}.tr{top:10px;right:10px;border-width:3px 3px 0 0}
      .bl{bottom:10px;left:10px;border-width:0 0 3px 3px}.br{bottom:10px;right:10px;border-width:0 3px 3px 0}
      .badge{background:${PRIMARY};color:#fff;font-size:10px;font-weight:700;letter-spacing:2.5px;text-transform:uppercase;padding:5px 18px;display:inline-block}
      .h1{font-size:32px;color:${DARK};font-weight:normal;letter-spacing:2px;font-family:Georgia,serif}
      .nm{font-size:28px;color:${PRIMARY};font-style:italic;font-weight:bold;border-bottom:2px solid ${PRIMARY};padding-bottom:4px;min-width:260px}
      .prog{font-size:17px;font-weight:bold;color:${DARK}}.sub{font-size:13px;color:${MID}}
      .foot{display:flex;justify-content:space-between;align-items:flex-end;width:100%;margin-top:28px;padding-top:16px;border-top:1px solid ${BORDER};padding:16px 12px 0}
      .sig{font-size:28px;font-weight:900;font-style:italic;color:${PRIMARY};font-family:Georgia,serif;border-bottom:2px solid ${PRIMARY};display:inline-block;min-width:60px}
      .sn{font-size:11px;color:${DARK};font-weight:bold}.sr{font-size:9px;color:${MID};text-transform:uppercase;letter-spacing:1px}
      .mv{font-size:12px;color:${DARK};font-weight:bold}.ml{font-size:9px;color:${MID};text-transform:uppercase;letter-spacing:1px;margin-top:2px}
    </style></head><body>${ref.current.innerHTML}</body></html>`);
    win.document.close(); win.focus(); win.print(); win.close();
  };

  return (
    <div style={{ minHeight:'100vh', background:BG, display:'flex', flexDirection:'column', alignItems:'center', justifyContent:'center', padding:24 }}>
      <div style={{ width:'100%', maxWidth:860, display:'flex', justifyContent:'space-between', marginBottom:16 }}>
        <button onClick={() => window.location.reload()} style={{ fontSize:13, color:MID, background:'none', border:'none', cursor:'pointer' }}>← Retour</button>
        <button onClick={print} style={{ background:PRIMARY, color:'#fff', fontWeight:700, fontSize:13, padding:'9px 22px', borderRadius:6, border:'none', cursor:'pointer' }}>
          🖨 Imprimer / PDF
        </button>
      </div>
      <div ref={ref} style={{ width:'100%', maxWidth:860 }}>
        <div style={{ position:'relative', border:`6px solid ${PRIMARY}`, padding:4, background:'#fff' }}>
          <div style={{ border:`2px solid ${PRIMARY}`, padding:'44px 52px', display:'flex', flexDirection:'column', alignItems:'center', textAlign:'center', gap:14, position:'relative' }}>
            <span style={{ position:'absolute', top:10, left:10,  width:32, height:32, borderTop:`3px solid ${PRIMARY}`, borderLeft:`3px solid ${PRIMARY}` }} />
            <span style={{ position:'absolute', top:10, right:10, width:32, height:32, borderTop:`3px solid ${PRIMARY}`, borderRight:`3px solid ${PRIMARY}` }} />
            <span style={{ position:'absolute', bottom:10, left:10,  width:32, height:32, borderBottom:`3px solid ${PRIMARY}`, borderLeft:`3px solid ${PRIMARY}` }} />
            <span style={{ position:'absolute', bottom:10, right:10, width:32, height:32, borderBottom:`3px solid ${PRIMARY}`, borderRight:`3px solid ${PRIMARY}` }} />

            <div style={{ display:'flex', alignItems:'center', gap:16, marginBottom:4 }}>
              <img src="/xeltis-logo.png" alt="Xeltis" style={{ height:40 }} onError={e=>e.target.style.display='none'} />
              <div style={{ width:1, height:36, background:BORDER }} />
              <div style={{ fontSize:11, fontWeight:700, color:LIGHT, textTransform:'uppercase', letterSpacing:'0.12em' }}>Programme MADINI 2026</div>
            </div>

            <span style={{ display:'inline-block', background:PRIMARY, color:'#fff', fontSize:10, fontWeight:700, letterSpacing:'2.5px', textTransform:'uppercase', padding:'5px 18px' }}>
              Certificat de Participation
            </span>
            <h1 style={{ fontSize:32, color:DARK, fontWeight:'normal', letterSpacing:2, fontFamily:'Georgia,serif' }}>Certificat d'Achèvement</h1>
            <p style={{ fontSize:13, color:MID }}>Ce certificat est décerné à</p>
            <p style={{ fontSize:28, color:PRIMARY, fontStyle:'italic', fontWeight:'bold', borderBottom:`2px solid ${PRIMARY}`, paddingBottom:5, minWidth:280 }}>{fullName}</p>
            <p style={{ fontSize:13, color:MID }}>pour avoir complété avec succès le programme de formation numérique</p>
            <p style={{ fontSize:18, fontWeight:'bold', color:DARK }}>MADINI 2026 — Formation Numérique & IA</p>
            <p style={{ fontSize:13, color:MID }}>7 sessions · 39 participants · 16h45 de formation live · International Alert RDC</p>

            <div style={{ width:'100%', marginTop:20, paddingTop:18, borderTop:`1px solid ${BORDER}`, display:'flex', justifyContent:'space-between', alignItems:'flex-end', paddingLeft:12, paddingRight:12 }}>
              <div style={{ textAlign:'center' }}>
                <div style={{ fontSize:28, fontWeight:900, fontStyle:'italic', color:PRIMARY, fontFamily:'Georgia,serif', borderBottom:`2px solid ${PRIMARY}`, paddingBottom:3, marginBottom:3, display:'inline-block', minWidth:60 }}>SNK</div>
                <p style={{ fontSize:11, color:DARK, fontWeight:'bold' }}>Dr. Sapiens Ndatabaye Kanyunyi</p>
                <p style={{ fontSize:9, color:MID, textTransform:'uppercase', letterSpacing:1 }}>Formateur & Consultant</p>
              </div>
              <div style={{ textAlign:'center' }}>
                <p style={{ fontSize:13, color:DARK, fontWeight:'bold' }}>{date}</p>
                <p style={{ fontSize:9, color:MID, textTransform:'uppercase', letterSpacing:1, marginTop:2 }}>Date d'émission</p>
              </div>
              <div style={{ textAlign:'center' }}>
                <p style={{ fontSize:13, color:DARK, fontWeight:'bold' }}>{certNumber}</p>
                <p style={{ fontSize:9, color:MID, textTransform:'uppercase', letterSpacing:1, marginTop:2 }}>N° Certificat</p>
              </div>
            </div>
            <p style={{ fontSize:9, color:LIGHT, marginTop:4 }}>Pour vérification : sapiens@xeltis.org · app.xeltis.org/survey</p>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ══════════════════════════════════════════════════════════
   STAR RATING
══════════════════════════════════════════════════════════ */
function StarRating({ value, onChange, color }) {
  const [hov, setHov] = useState(0);
  const labels = ['','Insuffisant','Passable','Bien','Très bien','Excellent'];
  return (
    <div>
      <div style={{ display:'flex', gap:8 }}>
        {[1,2,3,4,5].map(n => (
          <button key={n} onClick={() => onChange(n)}
            onMouseEnter={() => setHov(n)} onMouseLeave={() => setHov(0)}
            style={{ fontSize:46, background:'none', border:'none', cursor:'pointer', padding:0, lineHeight:1,
              color: (hov||value||0) >= n ? GOLD : BORDER,
              transform: hov===n ? 'scale(1.2)' : 'scale(1)',
              transition:'color 0.1s, transform 0.12s' }}>★</button>
        ))}
      </div>
      {value > 0 && (
        <div style={{ marginTop:12, display:'inline-block', background:`${color}15`, border:`1px solid ${color}40`, borderRadius:20, padding:'5px 16px' }}>
          <span style={{ fontSize:14, fontWeight:700, color }}>{labels[value]}</span>
        </div>
      )}
    </div>
  );
}

/* ══════════════════════════════════════════════════════════
   QUESTION SLIDE
══════════════════════════════════════════════════════════ */
function QuestionSlide({ question, idx, total, answer, onAnswer, onNext, onBack, isLast, submitting, color, photo, label, isMobile }) {
  const isAnswered = (() => {
    if (!question.required) return true;
    if (question.type === 'checkboxes') return Array.isArray(answer) && answer.length > 0;
    return answer !== undefined && answer !== '' && answer !== null;
  })();

  const toggleCb = opt => {
    const cur = answer || [];
    onAnswer(cur.includes(opt) ? cur.filter(x => x !== opt) : [...cur, opt]);
  };

  const pct = Math.round(((idx + 1) / total) * 100);

  return (
    <div style={{ minHeight:'100vh', display:'flex', flexDirection: isMobile ? 'column' : 'row', background:SURFACE }}>

      {/* ── Photo panel ── */}
      <div style={{ width: isMobile ? '100%' : '42%', height: isMobile ? 220 : '100vh',
        position: isMobile ? 'relative' : 'sticky', top:0, flexShrink:0, overflow:'hidden' }}>
        <img src={img(photo)} alt="" style={{ width:'100%', height:'100%', objectFit:'cover', display:'block' }} />
        <div style={{ position:'absolute', inset:0, background:'linear-gradient(to top, rgba(0,0,0,0.75) 0%, rgba(0,0,0,0.08) 60%)',
          display:'flex', flexDirection:'column', justifyContent:'flex-end', padding: isMobile ? '14px 18px' : '28px 32px' }}>
          {/* progress strips */}
          <div style={{ display:'flex', gap:4, marginBottom:10 }}>
            {Array.from({length:total}).map((_,i) => (
              <div key={i} style={{ height:3, flex:1, borderRadius:2,
                background: i < idx ? '#fff' : i===idx ? '#fff' : 'rgba(255,255,255,0.3)',
                transition:'background 0.3s' }} />
            ))}
          </div>
          <span style={{ fontSize:11, fontWeight:800, color:'rgba(255,255,255,0.65)', textTransform:'uppercase', letterSpacing:'0.15em', marginBottom:4 }}>
            {idx+1} / {total}
          </span>
          {!isMobile && <span style={{ fontSize:16, fontWeight:700, color:'#fff' }}>{label}</span>}
        </div>
      </div>

      {/* ── Right: question + answer ── */}
      <div style={{ flex:1, display:'flex', flexDirection:'column', overflowY:'auto' }}>

        {/* top bar */}
        <div style={{ padding: isMobile ? '12px 16px' : '14px 40px', display:'flex', alignItems:'center', justifyContent:'space-between',
          borderBottom:`1px solid ${BORDER}`, background:SURFACE, flexShrink:0 }}>
          <img src="/xeltis-logo.png" alt="Xeltis" style={{ height:30 }} onError={e=>e.target.style.display='none'} />
          <div style={{ display:'flex', alignItems:'center', gap:8 }}>
            <div style={{ width: isMobile ? 100 : 140, height:5, background:BG, borderRadius:3, overflow:'hidden' }}>
              <div style={{ height:'100%', width:`${pct}%`, background:color, borderRadius:3, transition:'width 0.4s ease' }} />
            </div>
            <span style={{ fontSize:12, fontWeight:700, color:MID }}>{pct}%</span>
          </div>
        </div>

        {/* body */}
        <div style={{ flex:1, padding: isMobile ? '24px 16px' : '40px 48px', display:'flex', flexDirection:'column', justifyContent:'center' }}>
          <span style={{ fontSize:11, fontWeight:700, color, textTransform:'uppercase', letterSpacing:'0.15em', marginBottom:14, display:'block' }}>
            {question.required ? 'Requis' : 'Facultatif'}
          </span>
          <h2 style={{ fontSize: isMobile ? 20 : 24, fontWeight:800, color:DARK, lineHeight:1.4, marginBottom:28 }}>
            {question.question}
          </h2>

          {question.type === 'stars' && <StarRating value={answer} onChange={onAnswer} color={color} />}

          {question.type === 'radio' && (
            <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
              {(question.options||[]).map(opt => {
                const sel = answer === opt;
                return (
                  <button key={opt} onClick={() => onAnswer(opt)}
                    style={{ textAlign:'left', fontSize:14, padding:'13px 18px', borderRadius:10,
                      border:`2px solid ${sel ? color : BORDER}`, background: sel ? `${color}12` : SURFACE,
                      color: sel ? color : DARK, fontWeight: sel ? 700 : 400, cursor:'pointer', transition:'all 0.15s',
                      display:'flex', alignItems:'center', gap:12 }}>
                    <span style={{ width:20, height:20, borderRadius:'50%', border:`2px solid ${sel ? color : BORDER}`,
                      background: sel ? color : 'transparent', display:'flex', alignItems:'center', justifyContent:'center', flexShrink:0 }}>
                      {sel && <span style={{ width:8, height:8, borderRadius:'50%', background:'#fff', display:'block' }} />}
                    </span>
                    {opt}
                  </button>
                );
              })}
            </div>
          )}

          {question.type === 'checkboxes' && (
            <div style={{ display:'flex', flexDirection:'column', gap:8 }}>
              {(question.options||[]).map(opt => {
                const sel = (answer||[]).includes(opt);
                return (
                  <button key={opt} onClick={() => toggleCb(opt)}
                    style={{ textAlign:'left', fontSize:14, padding:'11px 16px', borderRadius:10,
                      border:`2px solid ${sel ? color : BORDER}`, background: sel ? `${color}12` : SURFACE,
                      color: sel ? color : DARK, fontWeight: sel ? 600 : 400, cursor:'pointer', transition:'all 0.15s',
                      display:'flex', alignItems:'center', gap:12 }}>
                    <span style={{ width:20, height:20, borderRadius:4, border:`2px solid ${sel ? color : BORDER}`,
                      background: sel ? color : 'transparent', display:'flex', alignItems:'center', justifyContent:'center', flexShrink:0 }}>
                      {sel && <span style={{ color:'#fff', fontSize:12, fontWeight:900 }}>✓</span>}
                    </span>
                    {opt}
                  </button>
                );
              })}
            </div>
          )}

          {question.type === 'textarea' && (
            <textarea rows={4} placeholder="Votre réponse (facultatif)..." value={answer||''} onChange={e => onAnswer(e.target.value)}
              style={{ width:'100%', padding:'14px 16px', borderRadius:10, background:BG, border:`2px solid ${BORDER}`,
                color:DARK, fontSize:14, resize:'vertical', outline:'none', fontFamily:'inherit', boxSizing:'border-box' }}
              onFocus={e => e.target.style.borderColor = color} onBlur={e => e.target.style.borderColor = BORDER}
            />
          )}
        </div>

        {/* nav */}
        <div style={{ padding: isMobile ? '14px 16px' : '20px 48px', display:'flex', gap:12,
          borderTop:`1px solid ${BORDER}`, background:SURFACE, flexShrink:0 }}>
          {idx > 0 && (
            <button onClick={onBack}
              style={{ padding:'12px 22px', borderRadius:8, fontWeight:600, fontSize:14,
                border:`1px solid ${BORDER}`, background:SURFACE, color:MID, cursor:'pointer' }}>
              ← Retour
            </button>
          )}
          <button disabled={!isAnswered || submitting} onClick={onNext}
            style={{ flex:1, padding:'14px', borderRadius:8, fontWeight:800, fontSize:14, border:'none',
              background: isAnswered ? color : BORDER, color: isAnswered ? '#fff' : LIGHT,
              cursor: isAnswered ? 'pointer' : 'not-allowed', transition:'all 0.15s' }}>
            {submitting ? 'Chargement…' : isLast ? 'Soumettre & Activer mon certificat' : 'Voir les résultats →'}
          </button>
        </div>
      </div>
    </div>
  );
}

/* ══════════════════════════════════════════════════════════
   MAIN PAGE
══════════════════════════════════════════════════════════ */
export default function SurveyPublic() {
  const isMobile = useIsMobile();

  const [email,    setEmail]    = useState('');
  const [step,     setStep]     = useState('email'); // email | question | results | cert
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

  /* ── email lookup ── */
  const handleEmailSubmit = async e => {
    e.preventDefault();
    setLoading(true); setError('');
    const { data, error: err } = await supabase.rpc('get_survey_status_by_email', { p_email: email.trim() });
    setLoading(false);
    if (err || !data)                      { setError('Une erreur est survenue. Réessayez.'); return; }
    if (data.error === 'email_not_found')  { setError('E-mail introuvable. Vérifiez votre saisie ou contactez le formateur.'); return; }
    setUserData(data);
    if (data.has_filled_survey && data.certificate) { setCertData(data.certificate); setStep('cert'); }
    else { setQIdx(0); setAnswers({}); setStep('question'); }
  };

  /* ── fetch live results ── */
  const fetchLive = useCallback(async (surveyId) => {
    const { data, error: err } = await supabase.rpc('get_survey_live_results', { p_survey_id: surveyId });
    if (!err) setLiveData(data || { total: 0, answers_list: [] });
  }, []);

  /* ── "Voir les résultats" / submit ── */
  const handleNext = async () => {
    setLoading(true);
    const isLast = qIdx === questions.length - 1;

    if (isLast) {
      const { data, error: err } = await supabase.rpc('submit_survey_by_email', {
        p_email:     email.trim(),
        p_survey_id: userData.survey.id,
        p_answers:   answers,
      });
      if (err || !data || data.error) { setLoading(false); setError('Erreur lors de la soumission. Réessayez.'); return; }
      setCertData({ cert_number: data.cert_number, issued_at: data.issued_at });
    }

    // always fetch live before showing results
    await fetchLive(userData.survey.id);
    setLoading(false);
    setStep('results');
  };

  /* ── from results → next question or cert ── */
  const handleContinue = () => {
    if (qIdx === questions.length - 1) {
      setStep('cert');
    } else {
      setQIdx(i => i + 1);
      setStep('question');
    }
  };

  /* ══ SCREENS ══════════════════════════════════════════ */

  if (step === 'cert' && certData)
    return <MadiniCertificate fullName={userData?.full_name||''} certNumber={certData.cert_number} issuedAt={certData.issued_at} />;

  if (step === 'results' && liveData !== null && q) {
    return (
      <div style={{ minHeight:'100vh', display:'flex', flexDirection: isMobile ? 'column' : 'row', background:SURFACE }}>
        {/* photo side */}
        <div style={{ width: isMobile ? '100%' : '42%', height: isMobile ? 180 : '100vh',
          position: isMobile ? 'relative' : 'sticky', top:0, flexShrink:0, overflow:'hidden' }}>
          <img src={img(meta.photo)} alt="" style={{ width:'100%', height:'100%', objectFit:'cover' }} />
          <div style={{ position:'absolute', inset:0, background:'linear-gradient(to top, rgba(0,0,0,0.75) 0%, rgba(0,0,0,0.1) 60%)',
            display:'flex', flexDirection:'column', justifyContent:'flex-end', padding: isMobile ? '14px 18px' : '28px 32px' }}>
            <span style={{ fontSize:11, fontWeight:800, color:'rgba(255,255,255,0.7)', textTransform:'uppercase', letterSpacing:'0.15em', marginBottom:4 }}>Résultats en direct</span>
            {!isMobile && <span style={{ fontSize:15, fontWeight:700, color:'#fff' }}>{meta.label}</span>}
          </div>
        </div>
        {/* results side */}
        <div style={{ flex:1, display:'flex', flexDirection:'column', overflowY:'auto' }}>
          <div style={{ padding: isMobile ? '12px 16px' : '14px 40px', display:'flex', alignItems:'center',
            justifyContent:'space-between', borderBottom:`1px solid ${BORDER}`, flexShrink:0 }}>
            <img src="/xeltis-logo.png" alt="Xeltis" style={{ height:30 }} onError={e=>e.target.style.display='none'} />
            <span style={{ fontSize:12, fontWeight:700, color:MID }}>{qIdx+1} / {questions.length}</span>
          </div>
          <LiveResults question={q} liveData={liveData} myAnswer={answers[q.id]}
            onContinue={handleContinue} color={meta.color} isMobile={isMobile} />
        </div>
      </div>
    );
  }

  if (step === 'question' && q)
    return (
      <>
        {error && (
          <div style={{ position:'fixed', top:16, left:'50%', transform:'translateX(-50%)', zIndex:200,
            background:'#FEF2F2', border:'1px solid #FECACA', color:'#DC2626', padding:'10px 20px',
            borderRadius:8, fontSize:13, boxShadow:'0 4px 16px rgba(0,0,0,0.12)', whiteSpace:'nowrap' }}>
            {error} <button onClick={() => setError('')} style={{ marginLeft:12, background:'none', border:'none', cursor:'pointer', color:'#DC2626', fontWeight:700 }}>✕</button>
          </div>
        )}
        <QuestionSlide key={qIdx} question={q} idx={qIdx} total={questions.length}
          answer={answers[q.id]} onAnswer={val => setAnswers(p => ({ ...p, [q.id]: val }))}
          onNext={handleNext} onBack={() => { setQIdx(i => i-1); setStep('question'); }}
          isLast={qIdx === questions.length-1} submitting={loading}
          color={meta.color} photo={meta.photo} label={meta.label} isMobile={isMobile} />
      </>
    );

  /* ══ EMAIL ENTRY — dark, beautiful, Xeltis-branded ══ */
  return (
    <div style={{ minHeight:'100vh', background:'linear-gradient(135deg, #071a2e 0%, #0d2137 50%, #071a2e 100%)',
      display:'flex', flexDirection: isMobile ? 'column' : 'row' }}>

      {/* LEFT — hero panel */}
      <div style={{ flex: isMobile ? 'none' : 1, display:'flex', flexDirection:'column',
        alignItems:'center', justifyContent:'center', padding: isMobile ? '48px 24px 32px' : '60px 56px',
        position:'relative', overflow:'hidden' }}>

        {/* decorative rings */}
        {[220, 340, 460].map((s,i) => (
          <div key={i} style={{ position:'absolute', width:s, height:s, borderRadius:'50%',
            border:`1px solid rgba(0,158,219,${0.08 - i*0.02})`, top:'50%', left:'50%',
            transform:'translate(-50%,-50%)', pointerEvents:'none' }} />
        ))}

        {/* logo — large and visible on dark */}
        <div style={{ position:'relative', zIndex:1, textAlign:'center' }}>
          <img src="/xeltis-logo.png" alt="Xeltis Intelligence" style={{ height: isMobile ? 72 : 96, marginBottom:20 }} />

          <div style={{ width:40, height:2, background:`linear-gradient(to right, transparent, ${GOLD}, transparent)`, margin:'0 auto 24px' }} />

          <div style={{ fontSize:11, fontWeight:800, color:'rgba(0,158,219,0.8)', textTransform:'uppercase', letterSpacing:'0.3em', marginBottom:12 }}>
            Programme MADINI 2026
          </div>

          <h1 style={{ fontSize: isMobile ? 28 : 38, fontWeight:900, color:'#fff', lineHeight:1.2, marginBottom:16, letterSpacing:'-0.02em' }}>
            Évaluation Finale
          </h1>

          <p style={{ fontSize:15, color:'rgba(255,255,255,0.55)', lineHeight:1.7, maxWidth:380, margin:'0 auto',
            display: isMobile ? 'none' : 'block' }}>
            Votre voix compte. Partagez votre expérience et activez votre certificat de participation.
          </p>

          {/* stats */}
          <div style={{ display:'flex', gap: isMobile ? 20 : 32, marginTop:32, justifyContent:'center', flexWrap:'wrap' }}>
            {[['39', 'Participants'], ['7', 'Sessions'], ['16h45', 'De formation']].map(([n,l]) => (
              <div key={l} style={{ textAlign:'center' }}>
                <div style={{ fontSize: isMobile ? 22 : 28, fontWeight:900, color:GOLD, lineHeight:1 }}>{n}</div>
                <div style={{ fontSize:11, color:'rgba(255,255,255,0.4)', textTransform:'uppercase', letterSpacing:'0.1em', marginTop:4 }}>{l}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* RIGHT — form panel */}
      <div style={{ width: isMobile ? '100%' : 420, flexShrink:0, background:'rgba(255,255,255,0.03)',
        backdropFilter:'blur(12px)', borderLeft: isMobile ? 'none' : '1px solid rgba(255,255,255,0.08)',
        display:'flex', alignItems:'center', justifyContent:'center', padding: isMobile ? '0 24px 48px' : '48px 40px' }}>

        <div style={{ width:'100%', maxWidth:360 }}>
          <h2 style={{ fontSize:20, fontWeight:800, color:'#fff', marginBottom:6 }}>Accéder à l'évaluation</h2>
          <p style={{ fontSize:13, color:'rgba(255,255,255,0.45)', marginBottom:28, lineHeight:1.6 }}>
            Entrez l'adresse e-mail utilisée lors de votre inscription au programme.
          </p>

          <form onSubmit={handleEmailSubmit} style={{ display:'flex', flexDirection:'column', gap:14 }}>
            <div>
              <label style={{ display:'block', fontSize:11, fontWeight:700, color:'rgba(255,255,255,0.4)',
                textTransform:'uppercase', letterSpacing:'0.1em', marginBottom:8 }}>
                Adresse e-mail
              </label>
              <input type="email" required value={email}
                onChange={e => { setEmail(e.target.value); setError(''); }}
                placeholder="votre.email@example.com"
                style={{ width:'100%', padding:'13px 16px', borderRadius:10,
                  background:'rgba(255,255,255,0.07)', border:`1.5px solid ${error ? '#FCA5A5' : 'rgba(255,255,255,0.12)'}`,
                  color:'#fff', fontSize:14, outline:'none', boxSizing:'border-box',
                  transition:'border-color 0.15s' }}
                onFocus={e => e.target.style.borderColor = PRIMARY}
                onBlur={e => e.target.style.borderColor = error ? '#FCA5A5' : 'rgba(255,255,255,0.12)'}
              />
              {error && <p style={{ color:'#FCA5A5', fontSize:12, marginTop:6 }}>{error}</p>}
            </div>

            <button type="submit" disabled={loading || !email.trim()}
              style={{ padding:'14px', borderRadius:10, fontWeight:800, fontSize:15, border:'none',
                background: email.trim() ? `linear-gradient(135deg, ${PRIMARY}, #0074b7)` : 'rgba(255,255,255,0.08)',
                color: email.trim() ? '#fff' : 'rgba(255,255,255,0.3)',
                cursor: email.trim() ? 'pointer' : 'not-allowed',
                boxShadow: email.trim() ? `0 4px 20px ${PRIMARY}50` : 'none',
                transition:'all 0.2s' }}>
              {loading ? 'Vérification…' : 'Continuer →'}
            </button>
          </form>

          <p style={{ textAlign:'center', fontSize:11, color:'rgba(255,255,255,0.2)', marginTop:24 }}>
            app.xeltis.org/survey · MADINI 2026
          </p>
        </div>
      </div>
    </div>
  );
}
