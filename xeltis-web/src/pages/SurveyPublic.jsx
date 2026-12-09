import React, { useState, useEffect, useRef, useCallback } from 'react';
import { supabase } from '../lib/supabase';

/* ─── Palette ─────────────────────────────────────────────────── */
const PRIMARY   = '#009EDB';
const ALERT_RED = '#CC0000';
const DARK      = '#0D1F2D';
const MID       = '#475569';
const LIGHT     = '#94A3B8';
const BG        = '#F1F5F9';
const SURFACE   = '#FFFFFF';
const BORDER    = '#E2E8F0';
const GOLD      = '#F59E0B';

/* ─── Per-question real photos (Unsplash CDN) ─────────────────── */
const Q_META = [
  { color:'#0369a1', photo:'photo-1522202176988-66273c2fd55f', label:'Satisfaction globale' },
  { color:'#6d28d9', photo:'photo-1524178232363-1fb2b075b655', label:'Qualité du formateur' },
  { color:'#047857', photo:'photo-1517694712202-14dd9538aa97', label:'La plateforme' },
  { color:'#b45309', photo:'photo-1434030216411-0b793f4b4173', label:'Les sessions' },
  { color:'#b91c1c', photo:'photo-1486312338219-ce68d2c6f44d', label:'Application au travail' },
  { color:'#0e7490', photo:'photo-1522071820081-009f0129c71c', label:'Recommandation' },
  { color:'#334155', photo:'photo-1455390582262-044cdead277a', label:'Commentaires libres' },
];
const photoUrl = id => `https://images.unsplash.com/${id}?w=900&h=1200&fit=crop&auto=format&q=80`;

/* ─── Responsive hook ─────────────────────────────────────────── */
function useIsMobile() {
  const [mobile, setMobile] = useState(() => window.innerWidth < 768);
  useEffect(() => {
    const h = () => setMobile(window.innerWidth < 768);
    window.addEventListener('resize', h);
    return () => window.removeEventListener('resize', h);
  }, []);
  return mobile;
}

/* ─────────────────────────────────────────────────────────────────
   LIVE RESULTS VISUALISATION
───────────────────────────────────────────────────────────────── */
function LiveResults({ question, liveData, onContinue, color, isMobile }) {
  const { total, answers_list } = liveData || { total: 0, answers_list: [] };
  const list = answers_list || [];

  /* aggregate */
  const agg = {};
  list.forEach(row => {
    const ans = row[question.id];
    if (ans === undefined || ans === null) return;
    if (question.type === 'stars') {
      agg[ans] = (agg[ans] || 0) + 1;
    } else if (question.type === 'radio') {
      agg[ans] = (agg[ans] || 0) + 1;
    } else if (question.type === 'checkboxes' && Array.isArray(ans)) {
      ans.forEach(opt => { agg[opt] = (agg[opt] || 0) + 1; });
    }
  });

  const max = Math.max(...Object.values(agg), 1);
  const answered = list.filter(r => r[question.id] !== undefined && r[question.id] !== null).length;

  /* star distribution bars */
  const StarBars = () => (
    <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
      {[5,4,3,2,1].map(n => {
        const count = agg[n] || 0;
        const pct   = answered ? Math.round((count / answered) * 100) : 0;
        return (
          <div key={n} style={{ display:'flex', alignItems:'center', gap:12 }}>
            <span style={{ width:36, fontSize:14, fontWeight:700, color:GOLD, textAlign:'right', flexShrink:0 }}>
              {'★'.repeat(n)}
            </span>
            <div style={{ flex:1, height:28, background:BG, borderRadius:6, overflow:'hidden', position:'relative' }}>
              <div style={{ height:'100%', background: color, width:`${(count/max)*100}%`, borderRadius:6, transition:'width 1s ease', opacity:0.85 }} />
              {count > 0 && (
                <span style={{ position:'absolute', right:8, top:'50%', transform:'translateY(-50%)', fontSize:12, fontWeight:700, color:DARK }}>{pct}%</span>
              )}
            </div>
            <span style={{ width:28, fontSize:12, color:MID, flexShrink:0 }}>{count}</span>
          </div>
        );
      })}
    </div>
  );

  /* option bars (radio / checkbox) */
  const OptionBars = () => {
    const opts = question.options || [];
    const sorted = question.type === 'checkboxes'
      ? [...opts].sort((a,b) => (agg[b]||0) - (agg[a]||0))
      : opts;
    return (
      <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
        {sorted.map(opt => {
          const count = agg[opt] || 0;
          const pct   = answered ? Math.round((count / answered) * 100) : 0;
          return (
            <div key={opt}>
              <div style={{ display:'flex', justifyContent:'space-between', fontSize:13, color:DARK, marginBottom:4, fontWeight: count === max && count > 0 ? 700 : 400 }}>
                <span style={{ flex:1, paddingRight:8 }}>{opt}</span>
                <span style={{ color: count === max && count > 0 ? color : MID }}>{pct}%</span>
              </div>
              <div style={{ height:22, background:BG, borderRadius:6, overflow:'hidden' }}>
                <div style={{ height:'100%', background: count === max && count > 0 ? color : color+'80', width:`${(count/max)*100}%`, borderRadius:6, transition:'width 1s ease' }} />
              </div>
            </div>
          );
        })}
      </div>
    );
  };

  /* textarea: show count + last few comments */
  const TextResults = () => {
    const comments = list.map(r => r[question.id]).filter(Boolean).slice(-4);
    return (
      <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
        {comments.length === 0 ? (
          <p style={{ color:MID, fontSize:14 }}>Aucun commentaire encore.</p>
        ) : comments.map((c, i) => (
          <div key={i} style={{ padding:'10px 14px', background:BG, borderRadius:8, border:`1px solid ${BORDER}`, fontSize:13, color:DARK, lineHeight:1.6 }}>
            "{c.length > 120 ? c.slice(0,120)+'…' : c}"
          </div>
        ))}
      </div>
    );
  };

  return (
    <div style={{ padding: isMobile ? '24px 16px' : '32px 40px', flex:1, overflowY:'auto' }}>
      <div style={{ display:'flex', alignItems:'center', gap:12, marginBottom:20 }}>
        <div style={{ width:12, height:12, borderRadius:'50%', background:color, boxShadow:`0 0 0 4px ${color}30` }} />
        <span style={{ fontSize:12, fontWeight:700, color, textTransform:'uppercase', letterSpacing:'0.12em' }}>
          Résultats en direct
        </span>
        <span style={{ marginLeft:'auto', background:color+'15', border:`1px solid ${color}40`, borderRadius:20, padding:'3px 12px', fontSize:12, fontWeight:700, color }}>
          {answered} réponse{answered !== 1 ? 's' : ''}
        </span>
      </div>

      <h3 style={{ fontSize:16, fontWeight:700, color:DARK, marginBottom:20, lineHeight:1.4 }}>
        {question.question}
      </h3>

      {question.type === 'stars'      && <StarBars />}
      {question.type === 'radio'      && <OptionBars />}
      {question.type === 'checkboxes' && <OptionBars />}
      {question.type === 'textarea'   && <TextResults />}

      <button onClick={onContinue}
        style={{ marginTop:28, width:'100%', padding:'13px', borderRadius:8, fontWeight:700, fontSize:14, border:'none', background:color, color:'#fff', cursor:'pointer' }}>
        Continuer →
      </button>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────────────
   CERTIFICATE
───────────────────────────────────────────────────────────────── */
function MadiniCertificate({ fullName, certNumber, issuedAt }) {
  const ref  = useRef();
  const date = new Date(issuedAt).toLocaleDateString('fr-FR', { day:'numeric', month:'long', year:'numeric' });

  const print = () => {
    const win = window.open('', '_blank');
    win.document.write(`<html><head><title>Certificat MADINI 2026</title><style>
      *{margin:0;padding:0;box-sizing:border-box;}
      body{font-family:'Georgia',serif;background:#fff;}
      .w{width:860px;margin:40px auto;padding:50px;border:6px solid ${PRIMARY};position:relative;}
      .i{border:2px solid ${PRIMARY};padding:50px;min-height:560px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:18px;text-align:center;position:relative;}
      .c{position:absolute;width:34px;height:34px;border-color:${PRIMARY};border-style:solid;}
      .tl{top:10px;left:10px;border-width:3px 0 0 3px}
      .tr{top:10px;right:10px;border-width:3px 3px 0 0}
      .bl{bottom:10px;left:10px;border-width:0 0 3px 3px}
      .br{bottom:10px;right:10px;border-width:0 3px 3px 0}
      .badge{background:${PRIMARY};color:#fff;font-size:10px;font-weight:700;letter-spacing:2.5px;text-transform:uppercase;padding:5px 18px;display:inline-block}
      .h1{font-size:34px;color:${DARK};font-weight:normal;letter-spacing:2px}
      .name{font-size:28px;color:${PRIMARY};font-style:italic;font-weight:bold;border-bottom:2px solid ${PRIMARY};padding-bottom:5px;min-width:260px}
      .prog{font-size:17px;font-weight:bold;color:${DARK}}
      .sub{font-size:13px;color:${MID}}
      .foot{display:flex;justify-content:space-between;align-items:flex-end;width:100%;margin-top:30px;padding-top:18px;border-top:1px solid ${BORDER};padding-left:12px;padding-right:12px}
      .sig{font-size:28px;font-weight:900;font-style:italic;color:${PRIMARY};font-family:Georgia,serif;border-bottom:2px solid ${PRIMARY};display:inline-block}
      .sn{font-size:11px;color:${DARK};font-weight:bold}
      .sr{font-size:9px;color:${MID};text-transform:uppercase;letter-spacing:1px}
      .mv{font-size:12px;color:${DARK};font-weight:bold}
      .ml{font-size:9px;color:${MID};text-transform:uppercase;letter-spacing:1px;margin-top:2px}
      .vrf{font-size:9px;color:${LIGHT};margin-top:10px}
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
          <div style={{ border:`2px solid ${PRIMARY}`, padding:'48px 56px', display:'flex', flexDirection:'column', alignItems:'center', textAlign:'center', gap:14, position:'relative' }}>
            <span style={{ position:'absolute', top:10, left:10,  width:32, height:32, borderTop:`3px solid ${PRIMARY}`, borderLeft:`3px solid ${PRIMARY}` }} />
            <span style={{ position:'absolute', top:10, right:10, width:32, height:32, borderTop:`3px solid ${PRIMARY}`, borderRight:`3px solid ${PRIMARY}` }} />
            <span style={{ position:'absolute', bottom:10, left:10,  width:32, height:32, borderBottom:`3px solid ${PRIMARY}`, borderLeft:`3px solid ${PRIMARY}` }} />
            <span style={{ position:'absolute', bottom:10, right:10, width:32, height:32, borderBottom:`3px solid ${PRIMARY}`, borderRight:`3px solid ${PRIMARY}` }} />

            {/* brand row */}
            <div style={{ display:'flex', alignItems:'center', gap:20, marginBottom:4 }}>
              <img src="/xeltis-logo.png" alt="Xeltis" style={{ height:36, filter:'brightness(0)' }} onError={e=>e.target.style.display='none'} />
              <div style={{ width:1, height:36, background:BORDER }} />
              <div style={{ fontSize:14, fontWeight:900, color:ALERT_RED, letterSpacing:'0.04em', lineHeight:1.3 }}>international<br/>alert</div>
              <div style={{ width:1, height:36, background:BORDER }} />
              <div style={{ fontSize:11, fontWeight:700, color:LIGHT, textTransform:'uppercase', letterSpacing:'0.12em' }}>Projet Madini RDC</div>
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
                <p style={{ fontSize:13, color:DARK, fontWeight:'bold' }}>{date}</p>
                <p style={{ fontSize:10, color:MID, textTransform:'uppercase', letterSpacing:1, marginTop:2 }}>Date d'émission</p>
              </div>
              <div style={{ textAlign:'center' }}>
                <p style={{ fontSize:13, color:DARK, fontWeight:'bold' }}>{certNumber}</p>
                <p style={{ fontSize:10, color:MID, textTransform:'uppercase', letterSpacing:1, marginTop:2 }}>N° Certificat</p>
              </div>
            </div>

            <p style={{ fontSize:9, color:LIGHT, marginTop:6 }}>Pour vérification : sapiens@xeltis.org · app.xeltis.org/survey</p>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────────────
   STAR RATING
───────────────────────────────────────────────────────────────── */
function StarRating({ value, onChange, color }) {
  const [hov, setHov] = useState(0);
  const labels = ['','Insuffisant','Passable','Bien','Très bien','Excellent'];
  return (
    <div>
      <div style={{ display:'flex', gap:8 }}>
        {[1,2,3,4,5].map(n => (
          <button key={n} onClick={() => onChange(n)}
            onMouseEnter={() => setHov(n)} onMouseLeave={() => setHov(0)}
            style={{ fontSize:44, background:'none', border:'none', cursor:'pointer',
              color: (hov||value||0) >= n ? GOLD : BORDER,
              transform: hov===n ? 'scale(1.2)' : 'scale(1)',
              transition:'color 0.1s, transform 0.12s', lineHeight:1 }}>★</button>
        ))}
      </div>
      {value > 0 && (
        <div style={{ marginTop:10, display:'inline-block', background:`${color}15`, border:`1px solid ${color}40`, borderRadius:20, padding:'4px 14px' }}>
          <span style={{ fontSize:14, fontWeight:700, color }}>{labels[value]}</span>
        </div>
      )}
    </div>
  );
}

/* ─────────────────────────────────────────────────────────────────
   QUESTION SLIDE
───────────────────────────────────────────────────────────────── */
function QuestionSlide({ question, idx, total, answer, onAnswer, onNext, onBack, isLast, submitting, color, photo, isMobile }) {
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
      <div style={{
        width: isMobile ? '100%' : '42%',
        height: isMobile ? 220 : '100vh',
        position: isMobile ? 'relative' : 'sticky',
        top: 0,
        flexShrink: 0,
        overflow: 'hidden',
      }}>
        <img
          src={photoUrl(photo)}
          alt=""
          style={{ width:'100%', height:'100%', objectFit:'cover', display:'block' }}
        />
        {/* overlay with question info */}
        <div style={{ position:'absolute', inset:0, background:'linear-gradient(to top, rgba(0,0,0,0.7) 0%, rgba(0,0,0,0.1) 60%)', display:'flex', flexDirection:'column', justifyContent:'flex-end', padding: isMobile ? '16px 20px' : '28px 32px' }}>
          <div style={{ display:'flex', gap:6, marginBottom:8, flexWrap:'wrap' }}>
            {Array.from({length:total}).map((_,i) => (
              <div key={i} style={{ height:4, flex:1, borderRadius:2, background: i <= idx ? '#fff' : 'rgba(255,255,255,0.3)', transition:'background 0.3s' }} />
            ))}
          </div>
          <span style={{ fontSize:11, fontWeight:800, color:'rgba(255,255,255,0.7)', textTransform:'uppercase', letterSpacing:'0.15em', marginBottom:4 }}>
            Question {idx+1} / {total}
          </span>
          {!isMobile && (
            <span style={{ fontSize:16, fontWeight:700, color:'#fff', lineHeight:1.4 }}>
              {Q_META[idx]?.label || ''}
            </span>
          )}
        </div>
      </div>

      {/* ── Question + answer panel ── */}
      <div style={{ flex:1, display:'flex', flexDirection:'column', overflowY:'auto' }}>

        {/* top nav */}
        <div style={{ padding: isMobile ? '12px 16px' : '16px 40px', display:'flex', alignItems:'center', justifyContent:'space-between', borderBottom:`1px solid ${BORDER}`, background:SURFACE, flexShrink:0 }}>
          <img src="/xeltis-logo.png" alt="Xeltis" style={{ height:28 }} onError={e=>e.target.style.display='none'} />
          <div style={{ display:'flex', alignItems:'center', gap:8 }}>
            <div style={{ width: isMobile ? 100 : 140, height:6, background:BG, borderRadius:3, overflow:'hidden' }}>
              <div style={{ height:'100%', width:`${pct}%`, background:color, borderRadius:3, transition:'width 0.4s ease' }} />
            </div>
            <span style={{ fontSize:12, fontWeight:700, color:MID }}>{pct}%</span>
          </div>
        </div>

        {/* question body */}
        <div style={{ flex:1, padding: isMobile ? '24px 16px' : '40px 48px', display:'flex', flexDirection:'column', justifyContent:'center' }}>
          <span style={{ fontSize:11, fontWeight:700, color, textTransform:'uppercase', letterSpacing:'0.15em', marginBottom:14, display:'block' }}>
            {question.required ? 'Requis' : 'Facultatif'}
          </span>

          <h2 style={{ fontSize: isMobile ? 20 : 24, fontWeight:800, color:DARK, lineHeight:1.4, marginBottom:28 }}>
            {question.question}
          </h2>

          {/* Stars */}
          {question.type === 'stars' && <StarRating value={answer} onChange={onAnswer} color={color} />}

          {/* Radio */}
          {question.type === 'radio' && (
            <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
              {(question.options||[]).map(opt => {
                const sel = answer === opt;
                return (
                  <button key={opt} onClick={() => onAnswer(opt)}
                    style={{ textAlign:'left', fontSize:14, padding:'13px 18px', borderRadius:10,
                      border:`2px solid ${sel ? color : BORDER}`,
                      background: sel ? `${color}12` : SURFACE, color: sel ? color : DARK,
                      fontWeight: sel ? 700 : 400, cursor:'pointer', transition:'all 0.15s',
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

          {/* Checkboxes */}
          {question.type === 'checkboxes' && (
            <div style={{ display:'flex', flexDirection:'column', gap:8 }}>
              {(question.options||[]).map(opt => {
                const sel = (answer||[]).includes(opt);
                return (
                  <button key={opt} onClick={() => toggleCb(opt)}
                    style={{ textAlign:'left', fontSize:14, padding:'11px 16px', borderRadius:10,
                      border:`2px solid ${sel ? color : BORDER}`,
                      background: sel ? `${color}12` : SURFACE, color: sel ? color : DARK,
                      fontWeight: sel ? 600 : 400, cursor:'pointer', transition:'all 0.15s',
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

          {/* Textarea */}
          {question.type === 'textarea' && (
            <textarea rows={4} placeholder="Votre réponse (facultatif)..."
              value={answer||''} onChange={e => onAnswer(e.target.value)}
              style={{ width:'100%', padding:'14px 16px', borderRadius:10, background:BG, border:`2px solid ${BORDER}`,
                color:DARK, fontSize:14, resize:'vertical', outline:'none', fontFamily:'inherit', boxSizing:'border-box' }}
              onFocus={e => e.target.style.borderColor = color}
              onBlur={e => e.target.style.borderColor = BORDER}
            />
          )}
        </div>

        {/* navigation */}
        <div style={{ padding: isMobile ? '16px' : '24px 48px', display:'flex', gap:12, borderTop:`1px solid ${BORDER}`, background:SURFACE, flexShrink:0 }}>
          {idx > 0 && (
            <button onClick={onBack}
              style={{ padding:'12px 22px', borderRadius:8, fontWeight:600, fontSize:14, border:`1px solid ${BORDER}`, background:SURFACE, color:MID, cursor:'pointer' }}>
              ← Retour
            </button>
          )}
          <button disabled={!isAnswered || submitting} onClick={onNext}
            style={{ flex:1, padding:'14px', borderRadius:8, fontWeight:800, fontSize:14, border:'none',
              background: isAnswered ? color : BORDER, color: isAnswered ? '#fff' : LIGHT,
              cursor: isAnswered ? 'pointer' : 'not-allowed', transition:'all 0.15s' }}>
            {isLast ? (submitting ? 'Envoi…' : '🎓 Soumettre & Activer mon certificat') : 'Suivant →'}
          </button>
        </div>
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────────────
   MAIN PAGE
───────────────────────────────────────────────────────────────── */
export default function SurveyPublic() {
  const isMobile = useIsMobile();

  const [email,     setEmail]     = useState('');
  const [step,      setStep]      = useState('email'); // email | question | results | cert
  const [qIdx,      setQIdx]      = useState(0);
  const [loading,   setLoading]   = useState(false);
  const [error,     setError]     = useState('');
  const [userData,  setUserData]  = useState(null);
  const [answers,   setAnswers]   = useState({});
  const [certData,  setCertData]  = useState(null);
  const [liveData,  setLiveData]  = useState(null);

  const questions = userData?.survey?.questions || [];
  const q         = questions[qIdx];
  const meta      = Q_META[qIdx] || Q_META[Q_META.length-1];

  /* ── email lookup ── */
  const handleEmailSubmit = async e => {
    e.preventDefault();
    setLoading(true); setError('');
    const { data, error: err } = await supabase.rpc('get_survey_status_by_email', { p_email: email.trim() });
    setLoading(false);
    if (err || !data)                  { setError('Une erreur est survenue. Réessayez.'); return; }
    if (data.error === 'email_not_found') { setError('E-mail introuvable. Vérifiez votre saisie ou contactez le formateur.'); return; }
    setUserData(data);
    if (data.has_filled_survey && data.certificate) { setCertData(data.certificate); setStep('cert'); }
    else { setQIdx(0); setAnswers({}); setStep('question'); }
  };

  /* ── fetch live results for a question ── */
  const fetchLive = useCallback(async (surveyId) => {
    const { data } = await supabase.rpc('get_survey_live_results', { p_survey_id: surveyId });
    setLiveData(data || { total:0, answers_list:[] });
  }, []);

  /* ── next: show results then advance ── */
  const handleNext = async () => {
    const isLast = qIdx === questions.length - 1;
    if (isLast) {
      // submit all answers
      setLoading(true);
      const { data, error: err } = await supabase.rpc('submit_survey_by_email', {
        p_email:     email.trim(),
        p_survey_id: userData.survey.id,
        p_answers:   answers,
      });
      setLoading(false);
      if (err || !data || data.error) { setError('Erreur lors de la soumission. Réessayez.'); return; }
      // show results for last question first
      await fetchLive(userData.survey.id);
      setStep('results');
      // auto-advance to cert after 5s
      setTimeout(() => { setCertData({ cert_number: data.cert_number, issued_at: data.issued_at }); setStep('cert'); }, 5000);
    } else {
      await fetchLive(userData.survey.id);
      setStep('results');
    }
  };

  const handleResultsContinue = () => {
    if (qIdx === questions.length - 1) {
      setStep('cert');
    } else {
      setQIdx(i => i + 1);
      setStep('question');
    }
  };

  /* ─── SCREENS ──────────────────────────────────────────────── */

  /* Certificate */
  if (step === 'cert' && certData) {
    return <MadiniCertificate fullName={userData?.full_name||''} certNumber={certData.cert_number} issuedAt={certData.issued_at} />;
  }

  /* Live results overlay */
  if (step === 'results' && liveData && q) {
    const color = meta.color;
    const photo = meta.photo;
    return (
      <div style={{ minHeight:'100vh', display:'flex', flexDirection: isMobile ? 'column' : 'row', background:SURFACE }}>
        {/* photo side (same as question slide) */}
        <div style={{ width: isMobile ? '100%' : '42%', height: isMobile ? 180 : '100vh', position: isMobile ? 'relative' : 'sticky', top:0, flexShrink:0, overflow:'hidden' }}>
          <img src={photoUrl(photo)} alt="" style={{ width:'100%', height:'100%', objectFit:'cover' }} />
          <div style={{ position:'absolute', inset:0, background:'linear-gradient(to top, rgba(0,0,0,0.75) 0%, rgba(0,0,0,0.1) 60%)', display:'flex', flexDirection:'column', justifyContent:'flex-end', padding: isMobile ? '16px 20px' : '28px 32px' }}>
            <span style={{ fontSize:12, fontWeight:800, color:'rgba(255,255,255,0.8)', textTransform:'uppercase', letterSpacing:'0.15em', marginBottom:4 }}>Résultats en direct</span>
            {!isMobile && <span style={{ fontSize:16, fontWeight:700, color:'#fff' }}>{meta.label}</span>}
          </div>
        </div>

        {/* results side */}
        <div style={{ flex:1, display:'flex', flexDirection:'column', overflowY:'auto' }}>
          <div style={{ padding: isMobile ? '12px 16px' : '16px 40px', display:'flex', alignItems:'center', justifyContent:'space-between', borderBottom:`1px solid ${BORDER}` }}>
            <img src="/xeltis-logo.png" alt="Xeltis" style={{ height:28 }} onError={e=>e.target.style.display='none'} />
            <span style={{ fontSize:12, fontWeight:700, color:MID }}>{qIdx+1} / {questions.length}</span>
          </div>
          <LiveResults question={q} liveData={liveData} onContinue={handleResultsContinue} color={color} isMobile={isMobile} />
        </div>
      </div>
    );
  }

  /* Question slide */
  if (step === 'question' && q) {
    return (
      <>
        {error && (
          <div style={{ position:'fixed', top:16, left:'50%', transform:'translateX(-50%)', zIndex:200, background:'#FEF2F2', border:'1px solid #FECACA', color:'#DC2626', padding:'10px 20px', borderRadius:8, fontSize:13, boxShadow:'0 4px 16px rgba(0,0,0,0.12)', whiteSpace:'nowrap' }}>
            {error}
            <button onClick={() => setError('')} style={{ marginLeft:12, background:'none', border:'none', cursor:'pointer', color:'#DC2626', fontWeight:700 }}>✕</button>
          </div>
        )}
        <QuestionSlide
          key={qIdx}
          question={q}
          idx={qIdx}
          total={questions.length}
          answer={answers[q.id]}
          onAnswer={val => setAnswers(p => ({ ...p, [q.id]: val }))}
          onNext={handleNext}
          onBack={() => { setQIdx(i => i - 1); setStep('question'); }}
          isLast={qIdx === questions.length - 1}
          submitting={loading}
          color={meta.color}
          photo={meta.photo}
          isMobile={isMobile}
        />
      </>
    );
  }

  /* Email entry */
  return (
    <div style={{ minHeight:'100vh', background:BG, display:'flex', alignItems:'center', justifyContent:'center', padding:24 }}>
      <div style={{ width:'100%', maxWidth:420 }}>

        {/* Logo + branding */}
        <div style={{ textAlign:'center', marginBottom:36 }}>
          <img src="/xeltis-logo.png" alt="Xeltis Intelligence" style={{ height:52, marginBottom:16 }} onError={e=>e.target.style.display='none'} />
          <div style={{ display:'flex', alignItems:'center', justifyContent:'center', gap:14, marginBottom:20 }}>
            <div style={{ fontSize:14, fontWeight:900, color:ALERT_RED, letterSpacing:'0.04em', lineHeight:1.3 }}>international<br/>alert</div>
            <div style={{ width:1, height:36, background:BORDER }} />
            <div style={{ fontSize:11, fontWeight:700, color:LIGHT, textTransform:'uppercase', letterSpacing:'0.12em', lineHeight:1.6 }}>Projet<br/>Madini RDC</div>
          </div>
          <div style={{ width:48, height:3, background:PRIMARY, margin:'0 auto 20px', borderRadius:2 }} />
          <h1 style={{ fontSize:26, fontWeight:800, color:DARK, marginBottom:10 }}>Évaluation Finale</h1>
          <p style={{ fontSize:14, color:MID, lineHeight:1.7 }}>
            Entrez votre adresse e-mail de participant pour accéder à l'évaluation et activer votre certificat MADINI 2026.
          </p>
        </div>

        {/* Form */}
        <div style={{ background:SURFACE, border:`1px solid ${BORDER}`, borderRadius:14, padding:'28px', boxShadow:'0 2px 12px rgba(0,0,0,0.06)' }}>
          <form onSubmit={handleEmailSubmit} style={{ display:'flex', flexDirection:'column', gap:14 }}>
            <div>
              <label style={{ display:'block', fontSize:11, fontWeight:700, color:LIGHT, textTransform:'uppercase', letterSpacing:'0.08em', marginBottom:8 }}>
                Adresse e-mail
              </label>
              <input type="email" required value={email}
                onChange={e => { setEmail(e.target.value); setError(''); }}
                placeholder="votre.email@example.com"
                style={{ width:'100%', padding:'12px 14px', borderRadius:8, background:BG, border:`1.5px solid ${error ? '#FCA5A5' : BORDER}`, color:DARK, fontSize:14, outline:'none', boxSizing:'border-box' }}
                onFocus={e => e.target.style.borderColor = PRIMARY}
                onBlur={e => e.target.style.borderColor = BORDER}
              />
              {error && <p style={{ color:'#DC2626', fontSize:12, marginTop:6 }}>{error}</p>}
            </div>
            <button type="submit" disabled={loading || !email.trim()}
              style={{ padding:'13px', borderRadius:8, fontWeight:800, fontSize:15, border:'none',
                background: email.trim() ? PRIMARY : BORDER, color: email.trim() ? '#fff' : LIGHT,
                cursor: email.trim() ? 'pointer' : 'not-allowed', transition:'background 0.15s' }}>
              {loading ? 'Vérification…' : 'Continuer →'}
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
