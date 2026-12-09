import React, { useState } from 'react';
import { supabase } from '../lib/supabase';

const GOLD = '#FFD700';
const DARK = '#0a0e1a';
const CARD = '#0f1420';

/* ── Certificate card (printable) ── */
function MadiniCertificate({ fullName, certNumber, issuedAt }) {
  const dateStr = new Date(issuedAt).toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' });
  return (
    <div style={{ background: DARK, minHeight: '100vh', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', padding: 24 }}>
      <div id="madini-cert" style={{ width: '100%', maxWidth: 760 }}>
        <div style={{ position: 'relative', background: '#000', color: '#fff', padding: 4, border: `3px solid ${GOLD}`, borderRadius: 6 }}>
          <div style={{ position: 'relative', padding: 48, border: `1px solid rgba(255,215,0,0.3)`, margin: 6 }}>
            {[0,1,2,3].map(i => (
              <div key={i} style={{ position:'absolute', top: i<2?0:'auto', bottom: i>=2?0:'auto', left: i%2===0?0:'auto', right: i%2===1?0:'auto', width:28, height:28, display:'flex', alignItems:'center', justifyContent:'center' }}>
                <div style={{ width:20, height:20, border:`2px solid ${GOLD}`, transform:'rotate(45deg)' }} />
              </div>
            ))}

            {/* Logo row */}
            <div style={{ display:'flex', alignItems:'center', justifyContent:'center', gap:16, marginBottom:28 }}>
              <div style={{ flex:1, height:1, background:`linear-gradient(to right, transparent, ${GOLD})` }} />
              <div style={{ width:72, height:72, borderRadius:'50%', border:`3px solid ${GOLD}`, background:'radial-gradient(circle,#1a1200,#000)', display:'flex', alignItems:'center', justifyContent:'center', boxShadow:`0 0 28px rgba(255,215,0,0.3)` }}>
                <img src="/xeltis-logo.png" alt="Xeltis" style={{ height:34, filter:'brightness(0) invert(1)' }} onError={e => { e.target.style.display='none'; }} />
              </div>
              <div style={{ flex:1, height:1, background:`linear-gradient(to left, transparent, ${GOLD})` }} />
            </div>

            {/* Title */}
            <div style={{ textAlign:'center', marginBottom:24 }}>
              <p style={{ fontSize:11, letterSpacing:'0.3em', color:'rgba(255,215,0,0.6)', textTransform:'uppercase', marginBottom:8 }}>International Alert · Projet Madini RDC</p>
              <h1 style={{ fontSize:30, fontWeight:800, letterSpacing:'0.08em', textTransform:'uppercase', color:GOLD, marginBottom:14 }}>Certificat de Participation</h1>
              <div style={{ height:2, background:`linear-gradient(to right,transparent,${GOLD},transparent)`, margin:'0 auto', width:'60%' }} />
            </div>

            {/* Body */}
            <div style={{ textAlign:'center', marginBottom:28 }}>
              <p style={{ color:'#aaa', fontSize:13, marginBottom:14 }}>Ce certificat est décerné à</p>
              <p style={{ fontSize:28, fontStyle:'italic', color:GOLD, marginBottom:14, fontWeight:700 }}>{fullName}</p>
              <p style={{ color:'#aaa', fontSize:13, marginBottom:10 }}>pour avoir complété avec succès</p>
              <p style={{ fontSize:17, fontWeight:700, color:'#fff', marginBottom:6 }}>Programme de Formation Numérique & IA</p>
              <p style={{ fontSize:15, fontWeight:600, color:'rgba(255,215,0,0.7)' }}>MADINI 2026</p>
              <p style={{ color:'#666', fontSize:12, marginTop:6 }}>7 sessions · 39 participants · 16h45 de formation</p>
            </div>

            {/* Meta */}
            <div style={{ display:'flex', justifyContent:'center', gap:40, marginBottom:28, flexWrap:'wrap' }}>
              {[{ label:'Date', value: dateStr }, { label:'N° Certificat', value: certNumber }, { label:'Programme', value:'MADINI 2026' }].map(({ label, value }) => (
                <div key={label} style={{ textAlign:'center' }}>
                  <p style={{ fontSize:10, color:'rgba(255,215,0,0.5)', textTransform:'uppercase', letterSpacing:'0.15em', marginBottom:2 }}>{label}</p>
                  <p style={{ fontSize:12, fontWeight:700, color:GOLD }}>{value}</p>
                </div>
              ))}
            </div>

            <div style={{ height:1, background:'rgba(255,215,0,0.15)', marginBottom:22 }} />

            {/* Signatures */}
            <div style={{ display:'flex', justifyContent:'space-around', flexWrap:'wrap', gap:20 }}>
              {[{ name:'Dr. Sapiens Ndatabaye', role:'Formateur & Consultant' }, { name:'International Alert RDC', role:'Projet Madini' }].map(({ name, role }) => (
                <div key={name} style={{ textAlign:'center' }}>
                  <div style={{ width:140, height:1, background:GOLD, margin:'0 auto 8px' }} />
                  <p style={{ fontSize:13, fontStyle:'italic', color:GOLD }}>{name}</p>
                  <p style={{ fontSize:11, color:'#555' }}>{role}</p>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Buttons */}
        <div style={{ display:'flex', gap:12, marginTop:20, justifyContent:'center', flexWrap:'wrap' }} className="print:hidden">
          <button onClick={() => window.print()}
            style={{ background:GOLD, color:'#000', fontWeight:800, padding:'10px 28px', borderRadius:12, border:'none', cursor:'pointer', fontSize:14 }}>
            ⬇ Télécharger / Imprimer
          </button>
          <button onClick={() => window.location.reload()}
            style={{ background:'transparent', border:'1px solid rgba(255,255,255,0.2)', color:'rgba(255,255,255,0.6)', fontWeight:600, padding:'10px 22px', borderRadius:12, cursor:'pointer', fontSize:14 }}>
            ← Retour
          </button>
        </div>
      </div>
    </div>
  );
}

/* ── Star rating widget ── */
function StarRating({ value, onChange }) {
  return (
    <div style={{ display:'flex', gap:8, marginTop:12 }}>
      {[1,2,3,4,5].map(n => (
        <button key={n} onClick={() => onChange(n)}
          style={{ fontSize:28, background:'none', border:'none', cursor:'pointer', color: (value||0) >= n ? GOLD : 'rgba(255,255,255,0.15)', transition:'transform 0.1s' }}
          onMouseOver={e => e.currentTarget.style.transform='scale(1.2)'}
          onMouseOut={e => e.currentTarget.style.transform='scale(1)'}>
          ★
        </button>
      ))}
    </div>
  );
}

/* ── Main public page ── */
export default function SurveyPublic() {
  const [email,       setEmail]       = useState('');
  const [step,        setStep]        = useState('email'); // email | survey | cert
  const [loading,     setLoading]     = useState(false);
  const [error,       setError]       = useState('');
  const [userData,    setUserData]    = useState(null);   // { user_id, full_name, survey, ... }
  const [answers,     setAnswers]     = useState({});
  const [certData,    setCertData]    = useState(null);   // { cert_number, issued_at }

  const handleEmailSubmit = async e => {
    e.preventDefault();
    if (!email.trim()) return;
    setLoading(true);
    setError('');
    const { data, error: rpcErr } = await supabase.rpc('get_survey_status_by_email', { p_email: email.trim() });
    setLoading(false);
    if (rpcErr || !data) { setError('Une erreur est survenue. Réessayez.'); return; }
    if (data.error === 'email_not_found') { setError('Adresse e-mail introuvable. Vérifiez votre saisie.'); return; }
    setUserData(data);
    if (data.has_filled_survey && data.certificate) {
      setCertData(data.certificate);
      setStep('cert');
    } else {
      setStep('survey');
    }
  };

  const setAnswer = (qid, val) => setAnswers(p => ({ ...p, [qid]: val }));
  const toggleCheckbox = (qid, opt) => setAnswers(p => {
    const cur = p[qid] || [];
    const sel = cur.includes(opt);
    return { ...p, [qid]: sel ? cur.filter(x => x !== opt) : [...cur, opt] };
  });

  const questions = userData?.survey?.questions || [];
  const allRequired = questions.filter(q => q.required).every(q => {
    const a = answers[q.id];
    if (q.type === 'checkboxes') return Array.isArray(a) && a.length > 0;
    return a !== undefined && a !== '';
  });

  const handleSubmit = async () => {
    if (!allRequired || !userData) return;
    setLoading(true);
    setError('');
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

  /* ── Cert screen ── */
  if (step === 'cert' && certData) {
    return <MadiniCertificate fullName={userData?.full_name || ''} certNumber={certData.cert_number} issuedAt={certData.issued_at} />;
  }

  /* ── Survey screen ── */
  if (step === 'survey' && userData) {
    return (
      <div style={{ background: DARK, minHeight:'100vh', display:'flex', flexDirection:'column', alignItems:'center', padding:'32px 16px' }}>
        <div style={{ width:'100%', maxWidth:680 }}>

          {/* Header */}
          <div style={{ textAlign:'center', marginBottom:32 }}>
            <div style={{ fontSize:40, marginBottom:12 }}>📋</div>
            <h1 style={{ fontSize:22, fontWeight:800, color:GOLD, marginBottom:8 }}>
              {userData.survey?.title || 'Évaluation Finale — MADINI 2026'}
            </h1>
            <p style={{ color:'rgba(255,255,255,0.5)', fontSize:14, maxWidth:520, margin:'0 auto' }}>
              {userData.survey?.description}
            </p>
            <div style={{ marginTop:12, padding:'8px 20px', background:'rgba(255,215,0,0.08)', border:`1px solid rgba(255,215,0,0.2)`, borderRadius:30, display:'inline-block' }}>
              <span style={{ color:GOLD, fontWeight:700, fontSize:13 }}>👤 {userData.full_name}</span>
            </div>
          </div>

          {/* Questions */}
          <div style={{ display:'flex', flexDirection:'column', gap:16 }}>
            {questions.map((q, i) => (
              <div key={q.id} style={{ background:CARD, border:'1px solid rgba(255,255,255,0.08)', borderRadius:16, padding:20 }}>
                <p style={{ color:'rgba(255,255,255,0.9)', fontWeight:600, fontSize:14, marginBottom:0 }}>
                  {i+1}. {q.question} {q.required && <span style={{ color:'#f87171' }}>*</span>}
                </p>

                {q.type === 'stars' && <StarRating value={answers[q.id]} onChange={v => setAnswer(q.id, v)} />}

                {q.type === 'radio' && (
                  <div style={{ display:'flex', flexDirection:'column', gap:8, marginTop:12 }}>
                    {(q.options||[]).map(opt => {
                      const sel = answers[q.id] === opt;
                      return (
                        <button key={opt} onClick={() => setAnswer(q.id, opt)}
                          style={{ textAlign:'left', fontSize:13, padding:'10px 16px', borderRadius:10, border:`1px solid ${sel ? '#009EDB' : 'rgba(255,255,255,0.1)'}`, background: sel ? 'rgba(0,158,219,0.15)' : 'rgba(255,255,255,0.03)', color: sel ? '#009EDB' : 'rgba(255,255,255,0.7)', cursor:'pointer', transition:'all 0.15s' }}>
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
                          style={{ textAlign:'left', fontSize:13, padding:'10px 16px', borderRadius:10, border:`1px solid ${sel ? 'rgba(255,215,0,0.4)' : 'rgba(255,255,255,0.1)'}`, background: sel ? 'rgba(255,215,0,0.08)' : 'rgba(255,255,255,0.03)', color: sel ? GOLD : 'rgba(255,255,255,0.7)', cursor:'pointer', transition:'all 0.15s', display:'flex', alignItems:'center', gap:8 }}>
                          <span>{sel ? '☑' : '☐'}</span> {opt}
                        </button>
                      );
                    })}
                  </div>
                )}

                {q.type === 'textarea' && (
                  <textarea rows={3} placeholder="Votre réponse (facultatif)..."
                    value={answers[q.id]||''}
                    onChange={e => setAnswer(q.id, e.target.value)}
                    style={{ width:'100%', marginTop:12, padding:12, borderRadius:10, background:'rgba(255,255,255,0.05)', border:'1px solid rgba(255,255,255,0.1)', color:'rgba(255,255,255,0.8)', fontSize:13, resize:'vertical', outline:'none', boxSizing:'border-box' }} />
                )}
              </div>
            ))}
          </div>

          {error && <p style={{ color:'#f87171', textAlign:'center', marginTop:16, fontSize:13 }}>{error}</p>}

          <button
            disabled={!allRequired || loading}
            onClick={handleSubmit}
            style={{ width:'100%', marginTop:24, padding:'16px', borderRadius:50, fontWeight:800, fontSize:15, border:'none', cursor: allRequired ? 'pointer' : 'not-allowed', background: allRequired ? `linear-gradient(135deg,${GOLD},#F0A500)` : 'rgba(255,255,255,0.08)', color: allRequired ? '#0a0800' : 'rgba(255,255,255,0.3)', transition:'all 0.2s' }}>
            {loading ? 'Envoi en cours...' : '🎓 Soumettre & Activer mon certificat'}
          </button>
        </div>
      </div>
    );
  }

  /* ── Email entry screen ── */
  return (
    <div style={{ background: DARK, minHeight:'100vh', display:'flex', alignItems:'center', justifyContent:'center', padding:24 }}>
      <div style={{ width:'100%', maxWidth:460 }}>

        {/* Header */}
        <div style={{ textAlign:'center', marginBottom:40 }}>
          <div style={{ width:72, height:72, borderRadius:'50%', border:`3px solid ${GOLD}`, background:'radial-gradient(circle,#1a1200,#000)', display:'flex', alignItems:'center', justifyContent:'center', margin:'0 auto 20px', boxShadow:`0 0 32px rgba(255,215,0,0.25)` }}>
            <img src="/xeltis-logo.png" alt="Xeltis" style={{ height:36, filter:'brightness(0) invert(1)' }} onError={e => { e.target.style.display='none'; }} />
          </div>
          <p style={{ fontSize:11, letterSpacing:'0.3em', color:'rgba(255,215,0,0.5)', textTransform:'uppercase', marginBottom:10 }}>International Alert · Projet Madini RDC</p>
          <h1 style={{ fontSize:26, fontWeight:800, color:GOLD, marginBottom:10 }}>Évaluation Finale</h1>
          <p style={{ color:'rgba(255,255,255,0.5)', fontSize:14, lineHeight:1.6 }}>
            Entrez votre adresse e-mail de participant pour accéder à l'évaluation et activer votre certificat MADINI 2026.
          </p>
        </div>

        {/* Form */}
        <form onSubmit={handleEmailSubmit} style={{ display:'flex', flexDirection:'column', gap:16 }}>
          <div>
            <label style={{ display:'block', fontSize:12, fontWeight:700, color:'rgba(255,255,255,0.5)', textTransform:'uppercase', letterSpacing:'0.08em', marginBottom:8 }}>
              Adresse e-mail
            </label>
            <input
              type="email"
              required
              value={email}
              onChange={e => { setEmail(e.target.value); setError(''); }}
              placeholder="votre.email@example.com"
              style={{ width:'100%', padding:'14px 18px', borderRadius:12, background:'rgba(255,255,255,0.05)', border:`1px solid ${error ? '#f87171' : 'rgba(255,255,255,0.12)'}`, color:'#fff', fontSize:15, outline:'none', boxSizing:'border-box' }}
            />
            {error && <p style={{ color:'#f87171', fontSize:13, marginTop:8 }}>{error}</p>}
          </div>

          <button type="submit" disabled={loading || !email.trim()}
            style={{ padding:'15px', borderRadius:50, fontWeight:800, fontSize:15, border:'none', cursor: email.trim() ? 'pointer' : 'not-allowed', background: email.trim() ? `linear-gradient(135deg,${GOLD},#F0A500)` : 'rgba(255,255,255,0.08)', color: email.trim() ? '#0a0800' : 'rgba(255,255,255,0.3)', transition:'all 0.2s', marginTop:4 }}>
            {loading ? 'Vérification...' : 'Continuer →'}
          </button>
        </form>

        <p style={{ textAlign:'center', fontSize:12, color:'rgba(255,255,255,0.25)', marginTop:28 }}>
          app.xeltis.org/survey · Programme MADINI 2026
        </p>
      </div>
    </div>
  );
}
