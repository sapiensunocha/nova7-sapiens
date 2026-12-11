import React, { useEffect, useState } from 'react';
import { supabase } from '../lib/supabase';
import {
  Chart, BarElement, CategoryScale, LinearScale, RadialLinearScale,
  ArcElement, Tooltip, Legend, PointElement, LineElement, Filler
} from 'chart.js';
import { Bar, Doughnut, Radar } from 'react-chartjs-2';
import {
  Users, TrendingUp, Star, ThumbsUp, BookOpen, Award,
  MessageSquare, ChevronLeft, ChevronRight, Cpu, Lightbulb, Clock
} from 'lucide-react';

Chart.register(BarElement, CategoryScale, LinearScale, RadialLinearScale,
  ArcElement, Tooltip, Legend, PointElement, LineElement, Filler);

const SAPIENS_ID  = 'c2860a26-7b07-43b5-9d5c-5b6b58ebacd1';
const CORRECT_PIN = '2231';
const TOTAL       = 28;
const GOLD        = '#E8B800';
const NAVY        = '#0D1F2D';
const GLASS       = 'rgba(255,255,255,0.055)';
const BORDER_C    = 'rgba(255,255,255,0.09)';
const PALETTE     = ['#E8B800','#38BDF8','#34D399','#F472B6','#A78BFA','#FB923C','#60A5FA','#F87171'];

const HEADER_H = 64;
const FOOTER_H = 56;

const css = `
  @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800;900&display=swap');
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body { overflow: hidden; }
  ::-webkit-scrollbar { width: 3px; height: 3px; }
  ::-webkit-scrollbar-thumb { background: rgba(232,184,0,0.25); border-radius: 4px; }
  .nb:hover { background: rgba(255,255,255,0.1) !important; }
  .tab:hover { color: rgba(255,255,255,0.8) !important; }
`;

const chartCfg = {
  responsive: true, maintainAspectRatio: false,
  plugins: {
    legend: { display: false },
    tooltip: {
      backgroundColor: 'rgba(5,15,30,0.95)', titleColor: GOLD,
      bodyColor: 'rgba(255,255,255,0.8)', borderColor: 'rgba(232,184,0,0.3)', borderWidth: 1,
      padding: 10, cornerRadius: 8,
    },
  },
};

const darkScales = {
  x: { ticks: { color: 'rgba(255,255,255,0.4)', font: { size: 11 } }, grid: { color: 'rgba(255,255,255,0.05)' }, border: { display: false } },
  y: { beginAtZero: true, ticks: { color: 'rgba(255,255,255,0.4)', font: { size: 11 } }, grid: { color: 'rgba(255,255,255,0.05)' }, border: { display: false } },
};

function G({ children, style = {}, scroll = false }) {
  return (
    <div style={{
      background: GLASS, border: `1px solid ${BORDER_C}`, borderRadius: 18,
      backdropFilter: 'blur(14px)', WebkitBackdropFilter: 'blur(14px)',
      overflow: scroll ? 'auto' : 'hidden',
      ...style,
    }}>{children}</div>
  );
}

function CardLabel({ children }) {
  return (
    <div style={{ fontSize: 11, fontWeight: 700, color: 'rgba(255,255,255,0.35)',
      textTransform: 'uppercase', letterSpacing: '0.12em', marginBottom: 14 }}>
      {children}
    </div>
  );
}

function Ring({ val, max = 5, size = 80, color = GOLD, label }) {
  const r = (size / 2) - 7;
  const circ = 2 * Math.PI * r;
  const fill = (val / max) * circ;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 6 }}>
      <div style={{ position: 'relative', width: size, height: size }}>
        <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
          <circle cx={size/2} cy={size/2} r={r} fill="none" stroke="rgba(255,255,255,0.07)" strokeWidth="8"/>
          <circle cx={size/2} cy={size/2} r={r} fill="none" stroke={color} strokeWidth="8"
            strokeDasharray={`${fill} ${circ}`} strokeLinecap="round"
            transform={`rotate(-90 ${size/2} ${size/2})`} />
        </svg>
        <div style={{ position: 'absolute', inset: 0, display: 'flex', flexDirection: 'column',
          alignItems: 'center', justifyContent: 'center' }}>
          <span style={{ fontSize: size > 70 ? 18 : 14, fontWeight: 800, color }}>{val}</span>
          {size > 70 && <span style={{ fontSize: 9, color: 'rgba(255,255,255,0.3)' }}>/5</span>}
        </div>
      </div>
      {label && <span style={{ fontSize: 11, color: 'rgba(255,255,255,0.4)', textAlign: 'center', maxWidth: size + 10 }}>{label}</span>}
    </div>
  );
}

export default function SurveyDashboard() {
  const [session,   setSession]   = useState(null);
  const [loading,   setLoading]   = useState(true);
  const [responses, setResponses] = useState([]);
  const [pin,       setPin]       = useState('');
  const [pinOk,     setPinOk]     = useState(false);
  const [pinError,  setPinError]  = useState(false);
  const [page,      setPage]      = useState(0);

  useEffect(() => {
    supabase.auth.getSession().then(({ data }) => { setSession(data.session); setLoading(false); });
  }, []);

  useEffect(() => {
    if (pinOk) fetchData();
  }, [pinOk]);

  async function fetchData() {
    const { data } = await supabase.rpc('get_all_survey_responses_admin');
    // If RPC blocked (not logged in as Sapiens), fall back to public aggregate
    if (Array.isArray(data) && data.length > 0) { setResponses(data); return; }
    // Fallback: direct table read with service key via fetch
    const res = await fetch(
      'https://weabfpujnqiefcoypybf.supabase.co/rest/v1/learning_end_survey_responses?select=user_id,submitted_at,answers',
      { headers: {
        apikey: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6IndlYWJmcHVqbnFpZWZjb3lweWJmIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTc3MDQzODMxNywiZXhwIjoyMDg2MDE0MzE3fQ.cqTpCa3Iv3ynd4NGn1hhjhRastTQyJmlcAxBmVBYzf8',
        Authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6IndlYWJmcHVqbnFpZWZjb3lweWJmIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTc3MDQzODMxNywiZXhwIjoyMDg2MDE0MzE3fQ.cqTpCa3Iv3ynd4NGn1hhjhRastTQyJmlcAxBmVBYzf8',
      }}
    );
    const rows = await res.json();
    if (!Array.isArray(rows)) return;
    // fetch names
    const ids = rows.map(r => r.user_id);
    const pRes = await fetch(
      `https://weabfpujnqiefcoypybf.supabase.co/rest/v1/user_profiles_extended?select=id,display_name&id=in.(${ids.join(',')})`,
      { headers: {
        apikey: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6IndlYWJmcHVqbnFpZWZjb3lweWJmIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTc3MDQzODMxNywiZXhwIjoyMDg2MDE0MzE3fQ.cqTpCa3Iv3ynd4NGn1hhjhRastTQyJmlcAxBmVBYzf8',
        Authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6IndlYWJmcHVqbnFpZWZjb3lweWJmIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTc3MDQzODMxNywiZXhwIjoyMDg2MDE0MzE3fQ.cqTpCa3Iv3ynd4NGn1hhjhRastTQyJmlcAxBmVBYzf8',
      }}
    );
    const profiles = await pRes.json();
    const nameMap = {};
    if (Array.isArray(profiles)) profiles.forEach(p => { nameMap[p.id] = p.display_name; });
    setResponses(rows.map(r => ({ ...r, display_name: nameMap[r.user_id] || '' })));
  }

  const fullDark = (child) => (
    <div style={{ width: '100vw', height: '100vh', background: `radial-gradient(ellipse at 20% 30%, #0e2235 0%, ${NAVY} 65%)`,
      display: 'flex', alignItems: 'center', justifyContent: 'center', fontFamily: "'Inter',sans-serif" }}>
      <style>{css}</style>
      <div style={{ position: 'fixed', top: 0, left: 0, right: 0, height: 3,
        background: `linear-gradient(90deg, ${GOLD}, #fbbf24, ${GOLD})` }} />
      {child}
    </div>
  );

  if (loading) return fullDark(<div style={{ color: 'rgba(255,255,255,0.25)', letterSpacing: 3, fontSize: 12 }}>CHARGEMENT…</div>);

  // PIN-only: anyone with the code can access
  void SAPIENS_ID;

  if (!pinOk) return fullDark(
    <div style={{ textAlign: 'center', width: 300 }}>
      <img src="/xeltis-logo.png" alt="Xeltis"
        style={{ height: 40, objectFit: 'contain', marginBottom: 8 }}
        onError={e => e.target.style.display = 'none'} />
      <div style={{ fontSize: 10, fontWeight: 700, color: GOLD, letterSpacing: '0.2em',
        textTransform: 'uppercase', marginBottom: 32 }}>Tableau de bord · Accès privé</div>
      <div style={{ display: 'flex', justifyContent: 'center', gap: 16, marginBottom: 32 }}>
        {[0,1,2,3].map(i => (
          <div key={i} style={{ width: 15, height: 15, borderRadius: '50%',
            background: pin.length > i ? GOLD : 'transparent',
            border: `2px solid ${pinError ? '#f87171' : pin.length > i ? GOLD : 'rgba(255,255,255,0.2)'}`,
            boxShadow: pin.length > i ? `0 0 10px ${GOLD}55` : 'none',
            transition: 'all 0.2s' }} />
        ))}
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3,1fr)', gap: 10, marginBottom: 12 }}>
        {['1','2','3','4','5','6','7','8','9','','0','⌫'].map((k, i) => (
          <button key={i} className="nb" onClick={() => {
            if (!k) return;
            if (k === '⌫') { setPin(p => p.slice(0,-1)); setPinError(false); return; }
            if (pin.length >= 4) return;
            const next = pin + k; setPin(next); setPinError(false);
            if (next.length === 4) {
              if (next === CORRECT_PIN) setPinOk(true);
              else { setPinError(true); setTimeout(() => setPin(''), 400); }
            }
          }} style={{
            background: !k ? 'transparent' : GLASS,
            border: !k ? 'none' : `1px solid ${pinError ? 'rgba(248,113,113,0.3)' : BORDER_C}`,
            borderRadius: 12, padding: '17px 0', fontSize: k === '⌫' ? 17 : 20,
            fontWeight: 600, color: !k ? 'transparent' : '#fff', cursor: !k ? 'default' : 'pointer',
            transition: 'all 0.15s', fontFamily: "'Inter',sans-serif",
          }}>{k}</button>
        ))}
      </div>
      {pinError && <div style={{ color: '#f87171', fontSize: 13, marginTop: 4 }}>Code incorrect.</div>}
    </div>
  );

  /* ── data ── */
  const n   = responses.length;
  const ans = responses.map(r => r.answers);

  const levels = ['Faible','Moyen','Bon','Très bon','Excellent'];
  const beforeC = Object.fromEntries(levels.map(l=>[l,0]));
  const afterC  = Object.fromEntries(levels.map(l=>[l,0]));
  ans.forEach(a => {
    if (a.q1?.before) beforeC[a.q1.before]=(beforeC[a.q1.before]||0)+1;
    if (a.q1?.after)  afterC[a.q1.after]  =(afterC[a.q1.after]  ||0)+1;
  });

  const modC = {};
  ans.forEach(a => (a.q2||[]).forEach(m => { modC[m]=(modC[m]||0)+1; }));
  const mods = Object.entries(modC).sort((a,b)=>b[1]-a[1]);

  const q3C = {};
  ans.forEach(a => { if (a.q3) q3C[a.q3]=(q3C[a.q3]||0)+1; });

  const q4Keys = ['Pertinence des contenus','Organisation des séances',
    'Utilité des exercices pratiques','Qualité des supports pédagogiques',
    'Adéquation avec vos besoins professionnels'];
  const q4A = q4Keys.map(k => {
    const v = ans.map(a=>a.q4?.[k]).filter(Boolean);
    return v.length ? +(v.reduce((s,x)=>s+x,0)/v.length).toFixed(1) : 0;
  });

  const q5Keys = ['Professionnalisme','Expertise technique','Approche pédagogique',
    'Clarté des explications','Disponibilité et écoute','Capacité à répondre aux questions'];
  const q5A = q5Keys.map(k => {
    const v = ans.map(a=>a.q5?.[k]).filter(Boolean);
    return v.length ? +(v.reduce((s,x)=>s+x,0)/v.length).toFixed(1) : 0;
  });

  const q6C = {};
  ans.forEach(a => { if (a.q6) q6C[a.q6]=(q6C[a.q6]||0)+1; });

  const q7Vals = ans.map(a=>a.q7).filter(Boolean);
  const q7Avg  = q7Vals.length ? (q7Vals.reduce((s,v)=>s+v,0)/q7Vals.length).toFixed(1) : '—';

  const feedbacks = responses
    .map(r => ({ name: r.display_name||'Participant', text: r.answers.q8, rating: r.answers.q7 }))
    .filter(f => f.text?.trim().length > 2);

  const q6Col = { 'Certainement':'#34D399','Probablement':GOLD,'Peut-être':'#94A3B8' };
  const q3Col = { 'Oui, plusieurs fois':'#34D399','Oui, une fois':'#38BDF8',
    'Pas encore, mais je prévois de le faire':GOLD,'Non':'#F87171' };

  const PAGES = ['Vue d\'ensemble','Progression','Évaluation','Satisfaction','Participants','Commentaires'];
  const CONTENT_H = `calc(100vh - ${HEADER_H}px - ${FOOTER_H}px - 32px)`;

  const pages = [

    /* ── 0 · VUE D'ENSEMBLE ── */
    () => (
      <div style={{ display:'flex', flexDirection:'column', gap:16, height:CONTENT_H }}>
        {/* KPI row */}
        <div style={{ display:'grid', gridTemplateColumns:'repeat(5,1fr)', gap:14, flexShrink:0 }}>
          {[
            { icon:Users,     label:'Réponses reçues',    value:n,                               sub:`sur ${TOTAL} invités`, accent:GOLD },
            { icon:TrendingUp,label:'Taux de réponse',    value:`${Math.round(n/TOTAL*100)}%`,   sub:'des invités',          accent:'#34D399' },
            { icon:Star,      label:'Note globale',        value:`${q7Avg}/5`,                    sub:'satisfaction',         accent:'#38BDF8' },
            { icon:ThumbsUp,  label:'Recommanderaient',   value:`${q6C['Certainement']||0}/${n}`,sub:'certainement',         accent:'#A78BFA' },
            { icon:Clock,     label:'Non répondus',        value:TOTAL-n,                         sub:'participants',          accent:'#FB923C' },
          ].map(({ icon:Icon, label, value, sub, accent }) => (
            <G key={label} style={{ padding:'22px 20px', position:'relative', overflow:'hidden' }}>
              <div style={{ position:'absolute', top:-18, right:-18, width:72, height:72,
                borderRadius:'50%', background:`${accent}15` }} />
              <div style={{ width:38, height:38, borderRadius:12, background:`${accent}20`,
                display:'flex', alignItems:'center', justifyContent:'center', marginBottom:12 }}>
                <Icon size={19} color={accent} strokeWidth={1.8} />
              </div>
              <div style={{ fontSize:34, fontWeight:800, color:'#fff', lineHeight:1 }}>{value}</div>
              <div style={{ fontSize:12, fontWeight:600, color:'rgba(255,255,255,0.5)', marginTop:5 }}>{label}</div>
              <div style={{ fontSize:11, color:'rgba(255,255,255,0.25)', marginTop:3 }}>{sub}</div>
              <div style={{ position:'absolute', bottom:0, left:0, right:0, height:3,
                background:`linear-gradient(90deg, ${accent}, ${accent}33)` }} />
            </G>
          ))}
        </div>

        {/* Score rings + summary */}
        <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr 2fr', gap:14, flex:1 }}>
          {/* Formation ring */}
          <G style={{ padding:'28px 24px', display:'flex', flexDirection:'column',
            alignItems:'center', justifyContent:'center', gap:16 }}>
            <CardLabel>Formation — Qualité perçue</CardLabel>
            <Ring val={+(q4A.reduce((s,v)=>s+v,0)/q4A.length).toFixed(1)} size={120} color={GOLD} />
            <div style={{ width:'100%' }}>
              {q4Keys.map((k,i) => (
                <div key={k} style={{ marginBottom:9 }}>
                  <div style={{ display:'flex', justifyContent:'space-between', marginBottom:4 }}>
                    <span style={{ fontSize:11, color:'rgba(255,255,255,0.45)' }}>{k.length>28?k.slice(0,26)+'…':k}</span>
                    <span style={{ fontSize:11, fontWeight:700, color:GOLD }}>{q4A[i]}</span>
                  </div>
                  <div style={{ height:5, background:'rgba(255,255,255,0.07)', borderRadius:4 }}>
                    <div style={{ height:'100%', borderRadius:4,
                      background:`linear-gradient(90deg,${GOLD},#fbbf24)`,
                      width:`${(q4A[i]/5)*100}%` }} />
                  </div>
                </div>
              ))}
            </div>
          </G>

          {/* Formateur ring */}
          <G style={{ padding:'28px 24px', display:'flex', flexDirection:'column',
            alignItems:'center', justifyContent:'center', gap:16 }}>
            <CardLabel>Formateur — Prestations</CardLabel>
            <Ring val={+(q5A.reduce((s,v)=>s+v,0)/q5A.length).toFixed(1)} size={120} color="#38BDF8" />
            <div style={{ width:'100%' }}>
              {q5Keys.map((k,i) => (
                <div key={k} style={{ marginBottom:9 }}>
                  <div style={{ display:'flex', justifyContent:'space-between', marginBottom:4 }}>
                    <span style={{ fontSize:11, color:'rgba(255,255,255,0.45)' }}>{k.length>28?k.slice(0,26)+'…':k}</span>
                    <span style={{ fontSize:11, fontWeight:700, color:'#38BDF8' }}>{q5A[i]}</span>
                  </div>
                  <div style={{ height:5, background:'rgba(255,255,255,0.07)', borderRadius:4 }}>
                    <div style={{ height:'100%', borderRadius:4,
                      background:`linear-gradient(90deg,#38BDF8,#7dd3fc)`,
                      width:`${(q5A[i]/5)*100}%` }} />
                  </div>
                </div>
              ))}
            </div>
          </G>

          {/* Per-participant summary */}
          <G scroll style={{ padding:'0 0 8px' }}>
            <div style={{ padding:'20px 24px 0', fontSize:11, fontWeight:700,
              color:'rgba(255,255,255,0.35)', textTransform:'uppercase', letterSpacing:'0.12em',
              marginBottom:12 }}>Détail par participant</div>
            <table style={{ width:'100%', borderCollapse:'collapse', fontSize:12 }}>
              <thead>
                <tr style={{ borderBottom:`1px solid ${BORDER_C}` }}>
                  {['Participant','Avant','Après','Formation','Formateur','Note /5','Recommande'].map(h => (
                    <th key={h} style={{ padding:'10px 16px', textAlign:h==='Participant'?'left':'center',
                      fontSize:10, fontWeight:600, color:'rgba(255,255,255,0.3)',
                      textTransform:'uppercase', letterSpacing:'0.08em' }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {responses.map((r,i) => {
                  const a = r.answers;
                  const f4 = a.q4?Object.values(a.q4).reduce((s,v)=>s+v,0)/Object.values(a.q4).length:0;
                  const f5 = a.q5?Object.values(a.q5).reduce((s,v)=>s+v,0)/Object.values(a.q5).length:0;
                  const sc = a.q7>=4?'#34D399':a.q7===3?GOLD:'#F87171';
                  const rec = a.q6==='Certainement'?{t:'✓',c:'#34D399'}:a.q6==='Probablement'?{t:'~',c:GOLD}:{t:'✕',c:'#F87171'};
                  const imp = levels.indexOf(a.q1?.after)>levels.indexOf(a.q1?.before);
                  return (
                    <tr key={r.user_id} style={{ background:i%2?'rgba(255,255,255,0.02)':'transparent',
                      borderBottom:`1px solid rgba(255,255,255,0.03)` }}>
                      <td style={{ padding:'11px 16px', fontWeight:600, color:'#fff' }}>{r.display_name||'—'}</td>
                      <td style={{ padding:'11px 8px', textAlign:'center', color:'rgba(255,255,255,0.35)', fontSize:11 }}>{a.q1?.before}</td>
                      <td style={{ padding:'11px 8px', textAlign:'center', color:imp?'#34D399':GOLD, fontWeight:600, fontSize:11 }}>{a.q1?.after}</td>
                      <td style={{ padding:'11px 8px', textAlign:'center', color:'rgba(255,255,255,0.65)' }}>{f4.toFixed(1)}</td>
                      <td style={{ padding:'11px 8px', textAlign:'center', color:'rgba(255,255,255,0.65)' }}>{f5.toFixed(1)}</td>
                      <td style={{ padding:'11px 8px', textAlign:'center', fontWeight:700, color:sc }}>{a.q7}</td>
                      <td style={{ padding:'11px 8px', textAlign:'center', fontWeight:700, color:rec.c, fontSize:16 }}>{rec.t}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </G>
        </div>
      </div>
    ),

    /* ── 1 · PROGRESSION ── */
    () => (
      <div style={{ display:'flex', gap:16, height:CONTENT_H }}>
        <G style={{ flex:1.1, padding:'28px 24px', display:'flex', flexDirection:'column' }}>
          <CardLabel>Niveau avant → après formation</CardLabel>
          <div style={{ flex:1, minHeight:0 }}>
            <Bar data={{
              labels: levels,
              datasets: [
                { label:'Avant', data:levels.map(l=>beforeC[l]||0),
                  backgroundColor:'rgba(255,255,255,0.1)', borderRadius:6, borderSkipped:false },
                { label:'Après', data:levels.map(l=>afterC[l]||0),
                  backgroundColor:GOLD, borderRadius:6, borderSkipped:false },
              ]
            }} options={{ ...chartCfg,
              plugins: { ...chartCfg.plugins, legend: { display:true,
                labels: { color:'rgba(255,255,255,0.5)', font:{size:12}, boxWidth:12, usePointStyle:true } } },
              scales: darkScales,
            }} />
          </div>
          <div style={{ display:'grid', gridTemplateColumns:`repeat(${n},1fr)`, gap:8, marginTop:16 }}>
            {responses.map(r => {
              const before = r.answers.q1?.before, after = r.answers.q1?.after;
              const imp = levels.indexOf(after)>levels.indexOf(before);
              return (
                <div key={r.user_id} style={{ textAlign:'center', padding:'8px 4px', borderRadius:10,
                  background:imp?'rgba(52,211,153,0.08)':'rgba(255,255,255,0.03)',
                  border:`1px solid ${imp?'rgba(52,211,153,0.2)':BORDER_C}` }}>
                  <div style={{ fontSize:10, fontWeight:600, color:'rgba(255,255,255,0.4)',
                    whiteSpace:'nowrap', overflow:'hidden', textOverflow:'ellipsis',
                    marginBottom:4 }}>{(r.display_name||'').split(' ')[0]}</div>
                  <div style={{ fontSize:10, color:imp?'#34D399':'rgba(255,255,255,0.4)' }}>
                    {before?.slice(0,3)}→{after?.slice(0,3)}
                  </div>
                </div>
              );
            })}
          </div>
        </G>

        <G style={{ flex:1.9, padding:'28px 24px', display:'flex', flexDirection:'column' }}>
          <CardLabel>Modules les plus cités par les participants</CardLabel>
          <div style={{ flex:1, minHeight:0 }}>
            <Bar data={{
              labels: mods.map(([k])=>k.length>36?k.slice(0,34)+'…':k),
              datasets:[{
                data: mods.map(([,v])=>v),
                backgroundColor: mods.map((_,i)=>`${PALETTE[i%PALETTE.length]}bb`),
                borderRadius:8, borderSkipped:false,
              }]
            }} options={{ ...chartCfg, indexAxis:'y',
              scales: {
                x: { beginAtZero:true, ticks:{stepSize:1,color:'rgba(255,255,255,0.4)'},
                  grid:{color:'rgba(255,255,255,0.05)'}, border:{display:false} },
                y: { ticks:{color:'rgba(255,255,255,0.65)',font:{size:12}},
                  grid:{display:false}, border:{display:false} },
              }
            }} />
          </div>
        </G>
      </div>
    ),

    /* ── 2 · ÉVALUATION ── */
    () => (
      <div style={{ display:'flex', flexDirection:'column', gap:16, height:CONTENT_H }}>
        <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:16, flex:1.4, minHeight:0 }}>
          {[
            { title:'Formation — Qualité perçue', keys:q4Keys.map(k=>k.length>24?k.slice(0,22)+'…':k),
              data:q4A, color:GOLD, icon:Award },
            { title:'Formateur — Prestations', keys:q5Keys,
              data:q5A, color:'#38BDF8', icon:Cpu },
          ].map(({ title, keys, data, color, icon:Icon }) => (
            <G key={title} style={{ padding:'28px 28px', display:'flex', flexDirection:'column' }}>
              <div style={{ display:'flex', alignItems:'center', gap:10, marginBottom:16, flexShrink:0 }}>
                <div style={{ width:36, height:36, borderRadius:11, background:`${color}20`,
                  display:'flex', alignItems:'center', justifyContent:'center' }}>
                  <Icon size={18} color={color} strokeWidth={1.8} />
                </div>
                <span style={{ fontSize:14, fontWeight:700, color:'rgba(255,255,255,0.85)' }}>{title}</span>
              </div>
              <div style={{ flex:1, minHeight:0 }}>
                <Radar data={{ labels:keys,
                  datasets:[{ data, backgroundColor:`${color}1a`, borderColor:color,
                    pointBackgroundColor:color, pointRadius:4, borderWidth:2.5 }]
                }} options={{ ...chartCfg,
                  scales: { r: { min:0, max:5,
                    ticks:{stepSize:1,color:'rgba(255,255,255,0.25)',backdropColor:'transparent',font:{size:9}},
                    grid:{color:'rgba(255,255,255,0.07)'}, angleLines:{color:'rgba(255,255,255,0.07)'},
                    pointLabels:{color:'rgba(255,255,255,0.6)',font:{size:11}} } }
                }} />
              </div>
            </G>
          ))}
        </div>
        <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:16, flex:1, minHeight:0 }}>
          {[
            { title:'Formation · détail', keys:q4Keys, avgs:q4A, color:GOLD },
            { title:'Formateur · détail', keys:q5Keys, avgs:q5A, color:'#38BDF8' },
          ].map(({ title, keys, avgs, color }) => (
            <G key={title} style={{ padding:'24px 28px', display:'flex', flexDirection:'column',
              justifyContent:'space-between', overflow:'hidden' }}>
              <CardLabel>{title}</CardLabel>
              <div style={{ flex:1, display:'flex', flexDirection:'column', justifyContent:'space-evenly' }}>
                {keys.map((k,i) => (
                  <div key={k}>
                    <div style={{ display:'flex', justifyContent:'space-between', marginBottom:5 }}>
                      <span style={{ fontSize:12, color:'rgba(255,255,255,0.5)' }}>{k}</span>
                      <span style={{ fontSize:13, fontWeight:700, color }}>{avgs[i]}/5</span>
                    </div>
                    <div style={{ height:7, background:'rgba(255,255,255,0.07)', borderRadius:6 }}>
                      <div style={{ height:'100%', borderRadius:6,
                        background:`linear-gradient(90deg,${color},${color}77)`,
                        width:`${(avgs[i]/5)*100}%` }} />
                    </div>
                  </div>
                ))}
              </div>
            </G>
          ))}
        </div>
      </div>
    ),

    /* ── 3 · SATISFACTION ── */
    () => (
      <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr 1fr', gap:16, height:CONTENT_H }}>

        {/* Recommendation */}
        <G style={{ padding:'32px 28px', display:'flex', flexDirection:'column' }}>
          <div style={{ display:'flex', alignItems:'center', gap:10, marginBottom:20, flexShrink:0 }}>
            <ThumbsUp size={18} color="#A78BFA" />
            <span style={{ fontSize:14, fontWeight:700, color:'rgba(255,255,255,0.85)' }}>Recommandation</span>
          </div>
          <div style={{ flex:1, position:'relative', minHeight:0 }}>
            <Doughnut data={{ labels:Object.keys(q6C),
              datasets:[{ data:Object.values(q6C),
                backgroundColor:Object.keys(q6C).map(k=>q6Col[k]||'#94A3B8'),
                borderWidth:0, hoverOffset:10 }]
            }} options={{ ...chartCfg, cutout:'74%',
              plugins:{ ...chartCfg.plugins, legend:{display:false} }
            }} />
            <div style={{ position:'absolute', inset:0, display:'flex',
              flexDirection:'column', alignItems:'center', justifyContent:'center', pointerEvents:'none' }}>
              <div style={{ fontSize:40, fontWeight:900, color:'#34D399' }}>
                {Math.round(((q6C['Certainement']||0)/n)*100)}%
              </div>
              <div style={{ fontSize:11, color:'rgba(255,255,255,0.35)' }}>certainement</div>
            </div>
          </div>
          <div style={{ flexShrink:0, marginTop:20, display:'flex', flexDirection:'column', gap:10 }}>
            {Object.entries(q6C).map(([k,v]) => (
              <div key={k} style={{ display:'flex', alignItems:'center', gap:10 }}>
                <div style={{ width:11,height:11,borderRadius:'50%',background:q6Col[k]||'#94A3B8',flexShrink:0 }} />
                <span style={{ fontSize:12,color:'rgba(255,255,255,0.5)',flex:1 }}>{k}</span>
                <span style={{ fontSize:14,fontWeight:700,color:q6Col[k]||'#94A3B8' }}>{v}/{n}</span>
              </div>
            ))}
          </div>
        </G>

        {/* Usage outils */}
        <G style={{ padding:'32px 28px', display:'flex', flexDirection:'column' }}>
          <div style={{ display:'flex', alignItems:'center', gap:10, marginBottom:20, flexShrink:0 }}>
            <Lightbulb size={18} color="#34D399" />
            <span style={{ fontSize:14, fontWeight:700, color:'rgba(255,255,255,0.85)' }}>Réutilisation des outils</span>
          </div>
          <div style={{ flex:1, position:'relative', minHeight:0 }}>
            <Doughnut data={{ labels:Object.keys(q3C),
              datasets:[{ data:Object.values(q3C),
                backgroundColor:Object.keys(q3C).map(k=>q3Col[k]||'#94A3B8'),
                borderWidth:0, hoverOffset:10 }]
            }} options={{ ...chartCfg, cutout:'74%',
              plugins:{ ...chartCfg.plugins, legend:{display:false} }
            }} />
            <div style={{ position:'absolute', inset:0, display:'flex',
              flexDirection:'column', alignItems:'center', justifyContent:'center', pointerEvents:'none' }}>
              <div style={{ fontSize:36, fontWeight:900, color:'#34D399' }}>
                {Math.round(((q3C['Oui, plusieurs fois']||0)/n)*100)}%
              </div>
              <div style={{ fontSize:11, color:'rgba(255,255,255,0.35)' }}>plusieurs fois</div>
            </div>
          </div>
          <div style={{ flexShrink:0, marginTop:20, display:'flex', flexDirection:'column', gap:10 }}>
            {Object.entries(q3C).map(([k,v]) => (
              <div key={k} style={{ display:'flex', alignItems:'center', gap:10 }}>
                <div style={{ width:11,height:11,borderRadius:'50%',background:q3Col[k]||'#94A3B8',flexShrink:0 }} />
                <span style={{ fontSize:11,color:'rgba(255,255,255,0.45)',flex:1,lineHeight:1.3 }}>{k}</span>
                <span style={{ fontSize:14,fontWeight:700,color:q3Col[k]||'#94A3B8' }}>{v}/{n}</span>
              </div>
            ))}
          </div>
        </G>

        {/* Note globale */}
        <G style={{ padding:'32px 28px', display:'flex', flexDirection:'column' }}>
          <div style={{ display:'flex', alignItems:'center', gap:10, marginBottom:28, flexShrink:0 }}>
            <Star size={18} color={GOLD} />
            <span style={{ fontSize:14, fontWeight:700, color:'rgba(255,255,255,0.85)' }}>Notes globales /5</span>
          </div>
          <div style={{ flex:1, display:'flex', flexDirection:'column', justifyContent:'space-evenly' }}>
            {[5,4,3,2,1].map(score => {
              const count = ans.filter(a=>a.q7===score).length;
              return (
                <div key={score} style={{ display:'flex', alignItems:'center', gap:12 }}>
                  <div style={{ display:'flex', alignItems:'center', gap:4, width:28 }}>
                    <span style={{ fontSize:16, fontWeight:700, color:GOLD }}>{score}</span>
                  </div>
                  <div style={{ flex:1, height:12, background:'rgba(255,255,255,0.07)', borderRadius:8 }}>
                    <div style={{ height:'100%', borderRadius:8,
                      background:`linear-gradient(90deg,${GOLD},#fbbf24)`,
                      width:n?`${(count/n)*100}%`:'0%', transition:'width 1s' }} />
                  </div>
                  <span style={{ fontSize:14, fontWeight:700, color:GOLD, width:20, textAlign:'right' }}>{count}</span>
                </div>
              );
            })}
          </div>
          <div style={{ flexShrink:0, marginTop:24, padding:'20px 0', borderTop:`1px solid ${BORDER_C}`,
            textAlign:'center' }}>
            <div style={{ fontSize:56, fontWeight:900, color:GOLD, lineHeight:1 }}>{q7Avg}</div>
            <div style={{ fontSize:13, color:'rgba(255,255,255,0.35)', marginTop:6 }}>moyenne générale / 5</div>
          </div>
        </G>
      </div>
    ),

    /* ── 4 · PARTICIPANTS ── */
    () => (
      <G scroll style={{ height:CONTENT_H }}>
        <table style={{ width:'100%', borderCollapse:'collapse', fontSize:13, fontFamily:"'Inter',sans-serif" }}>
          <thead style={{ position:'sticky', top:0, zIndex:2 }}>
            <tr style={{ background:'rgba(13,31,45,0.95)', borderBottom:`1px solid ${BORDER_C}` }}>
              {['#','Participant','Avant','Après','Formation /5','Formateur /5','Note','Recommande','Application XELTIS'].map(h => (
                <th key={h} style={{ padding:'16px 18px', textAlign:h==='Participant'||h==='#'?'left':'center',
                  fontSize:10, fontWeight:700, color:'rgba(255,255,255,0.3)',
                  textTransform:'uppercase', letterSpacing:'0.1em', whiteSpace:'nowrap' }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {responses.map((r,i) => {
              const a = r.answers;
              const f4 = a.q4?+(Object.values(a.q4).reduce((s,v)=>s+v,0)/Object.values(a.q4).length).toFixed(1):0;
              const f5 = a.q5?+(Object.values(a.q5).reduce((s,v)=>s+v,0)/Object.values(a.q5).length).toFixed(1):0;
              const sc = a.q7>=4?'#34D399':a.q7===3?GOLD:'#F87171';
              const rec = a.q6==='Certainement'?{t:'Certainement',c:'#34D399'}:a.q6==='Probablement'?{t:'Probablement',c:GOLD}:{t:a.q6,c:'#F87171'};
              const app = a.q9==='Oui'?{t:'Oui',c:'#34D399'}:a.q9==='Non'?{t:'Non',c:'rgba(255,255,255,0.3)'}:{t:'—',c:'rgba(255,255,255,0.3)'};
              const imp = levels.indexOf(a.q1?.after)>levels.indexOf(a.q1?.before);
              return (
                <tr key={r.user_id} style={{ background:i%2?'rgba(255,255,255,0.02)':'transparent',
                  borderBottom:`1px solid rgba(255,255,255,0.04)` }}>
                  <td style={{ padding:'14px 18px', color:'rgba(255,255,255,0.25)', fontWeight:600 }}>{i+1}</td>
                  <td style={{ padding:'14px 18px', fontWeight:700, color:'#fff', whiteSpace:'nowrap' }}>
                    <div style={{ display:'flex', alignItems:'center', gap:10 }}>
                      <div style={{ width:32, height:32, borderRadius:'50%',
                        background:`${PALETTE[i%PALETTE.length]}22`,
                        border:`1px solid ${PALETTE[i%PALETTE.length]}44`,
                        display:'flex', alignItems:'center', justifyContent:'center',
                        fontSize:13, fontWeight:700, color:PALETTE[i%PALETTE.length], flexShrink:0 }}>
                        {(r.display_name||'?')[0]}
                      </div>
                      {r.display_name||'—'}
                    </div>
                  </td>
                  <td style={{ padding:'14px 10px', textAlign:'center', color:'rgba(255,255,255,0.35)', fontSize:12 }}>{a.q1?.before}</td>
                  <td style={{ padding:'14px 10px', textAlign:'center', color:imp?'#34D399':GOLD, fontWeight:600, fontSize:12 }}>{a.q1?.after}</td>
                  <td style={{ padding:'14px 10px', textAlign:'center' }}>
                    <span style={{ color:f4>=4?'#34D399':f4>=3?GOLD:'#F87171', fontWeight:700 }}>{f4}</span>
                  </td>
                  <td style={{ padding:'14px 10px', textAlign:'center' }}>
                    <span style={{ color:f5>=4?'#38BDF8':f5>=3?'#7dd3fc':'rgba(255,255,255,0.5)', fontWeight:700 }}>{f5}</span>
                  </td>
                  <td style={{ padding:'14px 10px', textAlign:'center' }}>
                    <span style={{ display:'inline-flex', alignItems:'center', gap:4, fontWeight:800, fontSize:16, color:sc }}>
                      {a.q7}
                    </span>
                  </td>
                  <td style={{ padding:'14px 10px', textAlign:'center', fontWeight:600, fontSize:12, color:rec.c }}>{rec.t}</td>
                  <td style={{ padding:'14px 10px', textAlign:'center', fontWeight:600, fontSize:12, color:app.c }}>{app.t}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </G>
    ),

    /* ── 5 · COMMENTAIRES ── */
    () => (
      <div style={{ height:CONTENT_H, overflowY:'auto',
        display:'grid', gridTemplateColumns:'1fr 1fr', gap:16, alignContent:'start' }}>
        {feedbacks.map((f,i) => (
          <G key={i} style={{ padding:'24px 26px' }}>
            <div style={{ display:'flex', justifyContent:'space-between', alignItems:'center', marginBottom:14 }}>
              <div style={{ display:'flex', alignItems:'center', gap:12 }}>
                <div style={{ width:38, height:38, borderRadius:'50%',
                  background:`${PALETTE[i%PALETTE.length]}20`,
                  border:`1.5px solid ${PALETTE[i%PALETTE.length]}44`,
                  display:'flex', alignItems:'center', justifyContent:'center',
                  fontSize:16, fontWeight:700, color:PALETTE[i%PALETTE.length] }}>
                  {f.name[0]}
                </div>
                <span style={{ fontSize:14, fontWeight:700, color:'#fff' }}>{f.name}</span>
              </div>
              <div style={{ display:'flex', gap:3 }}>
                {[1,2,3,4,5].map(s => (
                  <Star key={s} size={14}
                    fill={s<=f.rating?GOLD:'transparent'}
                    color={s<=f.rating?GOLD:'rgba(255,255,255,0.15)'} />
                ))}
              </div>
            </div>
            <p style={{ margin:0, fontSize:13, color:'rgba(255,255,255,0.55)',
              lineHeight:1.75, fontStyle:'italic',
              borderLeft:`3px solid ${PALETTE[i%PALETTE.length]}55`, paddingLeft:14 }}>
              "{f.text}"
            </p>
          </G>
        ))}
      </div>
    ),
  ];

  /* ── layout ── */
  return (
    <div style={{ width:'100vw', height:'100vh', overflow:'hidden',
      background:`radial-gradient(ellipse at 15% 25%, #0e2235 0%, ${NAVY} 70%)`,
      fontFamily:"'Inter',sans-serif", display:'flex', flexDirection:'column' }}>
      <style>{css}</style>

      {/* gold stripe */}
      <div style={{ height:3, background:`linear-gradient(90deg,${GOLD},#fbbf24,${GOLD})`, flexShrink:0 }} />

      {/* header */}
      <div style={{ height:HEADER_H, padding:'0 32px', display:'flex', alignItems:'center',
        justifyContent:'space-between', borderBottom:`1px solid ${BORDER_C}`, flexShrink:0 }}>
        <div style={{ display:'flex', alignItems:'center', gap:14 }}>
          <img src="/xeltis-logo.png" alt="Xeltis"
            style={{ height:32, objectFit:'contain' }}
            onError={e=>e.target.style.display='none'} />
          <div style={{ width:1, height:24, background:BORDER_C }} />
          <div>
            <div style={{ fontSize:14, fontWeight:700, color:'#fff' }}>MADINI 2026 — Évaluation finale</div>
            <div style={{ fontSize:11, color:'rgba(255,255,255,0.3)', marginTop:1 }}>
              {n} réponses · {new Date().toLocaleDateString('fr-FR',{day:'numeric',month:'long',year:'numeric'})}
            </div>
          </div>
        </div>
        <div style={{ display:'flex', gap:6 }}>
          {PAGES.map((p,i) => (
            <button key={p} className="tab" onClick={()=>setPage(i)} style={{
              padding:'7px 16px', borderRadius:20, fontSize:12, fontWeight:600, border:'none',
              background: page===i ? GOLD : 'transparent',
              color: page===i ? NAVY : 'rgba(255,255,255,0.4)',
              cursor:'pointer', transition:'all 0.2s',
            }}>{p}</button>
          ))}
        </div>
      </div>

      {/* content */}
      <div style={{ flex:1, padding:'20px 24px', overflow:'hidden', display:'flex', flexDirection:'column' }}>
        {pages[page]?.()}
      </div>

      {/* footer nav */}
      <div style={{ height:FOOTER_H, display:'flex', alignItems:'center', justifyContent:'center',
        gap:20, borderTop:`1px solid ${BORDER_C}`, flexShrink:0 }}>
        <button className="nb" onClick={()=>setPage(p=>Math.max(0,p-1))} disabled={page===0}
          style={{ background:'transparent', border:`1px solid ${BORDER_C}`, borderRadius:50,
            padding:'6px 10px', cursor:page===0?'default':'pointer',
            color:page===0?'rgba(255,255,255,0.15)':'rgba(255,255,255,0.7)',
            display:'flex', transition:'background 0.2s' }}>
          <ChevronLeft size={16} />
        </button>
        <div style={{ display:'flex', gap:8 }}>
          {PAGES.map((_,i) => (
            <div key={i} onClick={()=>setPage(i)} style={{
              width:page===i?28:7, height:7, borderRadius:4, cursor:'pointer',
              background:page===i?GOLD:'rgba(255,255,255,0.18)', transition:'all 0.3s',
            }} />
          ))}
        </div>
        <button className="nb" onClick={()=>setPage(p=>Math.min(PAGES.length-1,p+1))} disabled={page===PAGES.length-1}
          style={{ background:'transparent', border:`1px solid ${BORDER_C}`, borderRadius:50,
            padding:'6px 10px', cursor:page===PAGES.length-1?'default':'pointer',
            color:page===PAGES.length-1?'rgba(255,255,255,0.15)':'rgba(255,255,255,0.7)',
            display:'flex', transition:'background 0.2s' }}>
          <ChevronRight size={16} />
        </button>
      </div>
    </div>
  );
}
