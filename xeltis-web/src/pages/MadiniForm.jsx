import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Loader2, ChevronRight, Users, Brain, FileText, Target, BarChart3, Layers, Radio } from 'lucide-react';

const GROUPS = [
  { id: 1, name: 'Groupe 1 — Finance et Conformité',                    short: 'Finance & Conformité',      icon: '💰', color: '#3B82F6', bg: 'rgba(59,130,246,0.15)', border: 'rgba(59,130,246,0.4)' },
  { id: 2, name: 'Groupe 2 — Suivi, Évaluation, Redevabilité (MEAL)',   short: 'MEAL',                       icon: '📊', color: '#10B981', bg: 'rgba(16,185,129,0.15)', border: 'rgba(16,185,129,0.4)' },
  { id: 3, name: 'Groupe 3 — Achats et Logistique',                     short: 'Achats & Logistique',        icon: '🚚', color: '#F59E0B', bg: 'rgba(245,158,11,0.15)',  border: 'rgba(245,158,11,0.4)'  },
  { id: 4, name: 'Groupe 4 — Retours et Plaintes Communautaires',       short: 'Retours Communautaires',     icon: '🤝', color: '#8B5CF6', bg: 'rgba(139,92,246,0.15)', border: 'rgba(139,92,246,0.4)'  },
  { id: 5, name: 'Groupe 5 — Gouvernance et Éthique',                   short: 'Gouvernance & Éthique',      icon: '⚖️', color: '#06B6D4', bg: 'rgba(6,182,212,0.15)',   border: 'rgba(6,182,212,0.4)'   },
  { id: 6, name: 'Groupe 6 — Gestion de Projet',                        short: 'Gestion de Projet',          icon: '🎯', color: '#EF4444', bg: 'rgba(239,68,68,0.15)',   border: 'rgba(239,68,68,0.4)'   },
];

const DIFFICULTIES = [
  'Elle prend beaucoup de temps.',
  'Elle nécessite de traiter beaucoup de documents.',
  'Elle demande des vérifications répétitives.',
  'Elle comporte des risques d\'erreur.',
  'Les informations sont dispersées.',
  'Elle nécessite beaucoup de rédaction.',
];
const FUNCTIONALITIES = [
  'Rédiger des rapports et documents.',
  'Analyser des fichiers Excel.',
  'Résumer des documents.',
  'Vérifier des informations.',
  'Identifier des erreurs ou incohérences.',
  'Préparer des tableaux de suivi.',
  'Répondre à des questions sur des procédures.',
  'Classer et organiser des informations.',
  'Produire des recommandations.',
];
const DOC_TYPES = ['Fichiers Excel','Documents Word','Documents PDF','Rapports de projet','Procédures et politiques internes','Formulaires et questionnaires','Bases de données'];
const RESULTS   = ['Gagner du temps','Réduire les erreurs','Améliorer la qualité des rapports','Faciliter l\'analyse des données','Améliorer le suivi des activités','Accélérer la prise de décision'];

function MultiCheck({ options, selected, onChange, color }) {
  return (
    <div className="space-y-2">
      {options.map(opt => {
        const checked = selected.includes(opt);
        return (
          <label key={opt} className="flex items-start gap-3 cursor-pointer group">
            <div
              onClick={() => onChange(checked ? selected.filter(x => x !== opt) : [...selected, opt])}
              style={{
                width: 20, height: 20, borderRadius: 5, flexShrink: 0, marginTop: 2,
                border: `2px solid ${checked ? color : 'rgba(255,255,255,0.2)'}`,
                background: checked ? color : 'transparent',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                transition: 'all 0.15s',
              }}
            >
              {checked && <svg width="11" height="8" viewBox="0 0 11 8" fill="none"><path d="M1 4L4 7L10 1" stroke="white" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/></svg>}
            </div>
            <span className="text-sm text-gray-300 group-hover:text-white transition-colors leading-snug">{opt}</span>
          </label>
        );
      })}
    </div>
  );
}

function Radio1({ options, selected, onChange, color }) {
  return (
    <div className="space-y-2">
      {options.map(opt => {
        const checked = selected === opt;
        return (
          <label key={opt} className="flex items-center gap-3 cursor-pointer group">
            <div
              onClick={() => onChange(opt)}
              style={{
                width: 20, height: 20, borderRadius: '50%', flexShrink: 0,
                border: `2px solid ${checked ? color : 'rgba(255,255,255,0.2)'}`,
                background: 'transparent',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                transition: 'all 0.15s',
              }}
            >
              {checked && <div style={{ width: 10, height: 10, borderRadius: '50%', background: color }} />}
            </div>
            <span className="text-sm text-gray-300 group-hover:text-white transition-colors">{opt}</span>
          </label>
        );
      })}
    </div>
  );
}

// ── PITCH SLIDE ────────────────────────────────────────────────────────────────
function PitchSlide({ data, group, onEdit }) {
  const navigate = useNavigate();
  return (
    <div className="min-h-screen flex flex-col" style={{ background: '#06091a' }}>
      {/* Header bar */}
      <div className="flex items-center justify-between px-6 py-3 border-b" style={{ background: 'rgba(255,255,255,0.03)', borderColor: 'rgba(255,255,255,0.08)' }}>
        <div className="flex items-center gap-3">
          <span className="text-2xl">{group.icon}</span>
          <div>
            <p className="text-xs font-bold tracking-widest uppercase" style={{ color: group.color }}>MADINI KWA AMANI · XELTIS</p>
            <p className="text-white font-bold text-sm">{group.short}</p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <button onClick={() => navigate('/madini/live')} className="flex items-center gap-2 px-4 py-2 rounded-full text-xs font-bold" style={{ background: 'rgba(255,255,255,0.08)', color: '#9CA3AF' }}>
            <Radio size={12} /> Tableau en direct
          </button>
          <button onClick={onEdit} className="px-4 py-2 rounded-full text-xs font-bold" style={{ background: group.bg, color: group.color, border: `1px solid ${group.border}` }}>
            Modifier
          </button>
        </div>
      </div>

      {/* Main slide */}
      <div className="flex-1 flex items-center justify-center p-6">
        <div className="w-full max-w-4xl">
          {/* Pitch card */}
          <div className="rounded-3xl overflow-hidden" style={{ background: 'rgba(255,255,255,0.04)', border: `1px solid ${group.border}`, boxShadow: `0 0 60px ${group.bg}, 0 20px 60px rgba(0,0,0,0.5)` }}>
            {/* Top band */}
            <div className="px-8 py-6 flex items-center justify-between" style={{ background: `linear-gradient(135deg, ${group.bg}, rgba(0,0,0,0))`, borderBottom: `1px solid ${group.border}` }}>
              <div>
                <p className="text-xs font-bold tracking-widest uppercase mb-1" style={{ color: group.color }}>Projet d'Assistant IA · {group.short}</p>
                <h1 className="text-3xl md:text-4xl font-black text-white leading-tight">
                  {data.assistant_name || 'Assistant IA MADINI'}
                </h1>
                {data.assistant_vision && (
                  <p className="mt-2 text-base text-gray-300 italic max-w-xl">
                    "{data.assistant_vision}"
                  </p>
                )}
              </div>
              <div className="text-6xl hidden md:block">{group.icon}</div>
            </div>

            {/* 4-quadrant grid */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-px" style={{ background: 'rgba(255,255,255,0.06)' }}>
              {/* Q1: Problem */}
              <div className="p-6" style={{ background: '#06091a' }}>
                <div className="flex items-center gap-2 mb-3">
                  <div className="w-7 h-7 rounded-lg flex items-center justify-center" style={{ background: group.bg }}>
                    <Target size={14} style={{ color: group.color }} />
                  </div>
                  <span className="text-xs font-bold tracking-widest uppercase" style={{ color: group.color }}>Le Problème</span>
                </div>
                <p className="text-white font-semibold text-sm leading-relaxed mb-2">{data.main_task || '—'}</p>
                {data.task_difficulties?.length > 0 && (
                  <ul className="space-y-1">
                    {data.task_difficulties.slice(0,3).map(d => (
                      <li key={d} className="text-xs text-gray-400 flex items-start gap-1.5">
                        <span style={{ color: group.color }}>▸</span> {d}
                      </li>
                    ))}
                  </ul>
                )}
                {data.time_spent && (
                  <div className="mt-3 inline-flex items-center gap-1.5 px-2 py-1 rounded-full text-xs font-bold" style={{ background: group.bg, color: group.color }}>
                    ⏱ {data.time_spent}
                  </div>
                )}
              </div>

              {/* Q2: What AI does */}
              <div className="p-6" style={{ background: '#06091a' }}>
                <div className="flex items-center gap-2 mb-3">
                  <div className="w-7 h-7 rounded-lg flex items-center justify-center" style={{ background: group.bg }}>
                    <Brain size={14} style={{ color: group.color }} />
                  </div>
                  <span className="text-xs font-bold tracking-widest uppercase" style={{ color: group.color }}>Ce que l'IA fera</span>
                </div>
                {data.specific_task && (
                  <p className="text-white text-sm leading-relaxed mb-3 italic">"{data.specific_task}"</p>
                )}
                {data.functionalities?.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {data.functionalities.slice(0,4).map(f => (
                      <span key={f} className="px-2 py-0.5 rounded-full text-xs font-semibold" style={{ background: group.bg, color: group.color, border: `1px solid ${group.border}` }}>
                        {f.replace('.', '').split(' ').slice(0,4).join(' ')}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              {/* Q3: Documents + access */}
              <div className="p-6" style={{ background: '#06091a' }}>
                <div className="flex items-center gap-2 mb-3">
                  <div className="w-7 h-7 rounded-lg flex items-center justify-center" style={{ background: group.bg }}>
                    <FileText size={14} style={{ color: group.color }} />
                  </div>
                  <span className="text-xs font-bold tracking-widest uppercase" style={{ color: group.color }}>Sources de données</span>
                </div>
                {data.document_types?.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 mb-3">
                    {data.document_types.map(d => (
                      <span key={d} className="px-2 py-0.5 rounded-full text-xs" style={{ background: 'rgba(255,255,255,0.07)', color: '#D1D5DB', border: '1px solid rgba(255,255,255,0.1)' }}>{d}</span>
                    ))}
                  </div>
                )}
                {data.access_level && (
                  <p className="text-xs text-gray-400">
                    <span className="font-bold text-gray-300">Accès :</span> {data.access_level}
                  </p>
                )}
                {data.has_confidential && (
                  <p className="text-xs text-gray-400 mt-1">
                    <span className="font-bold text-gray-300">Données conf. :</span> {data.has_confidential}
                  </p>
                )}
              </div>

              {/* Q4: Results */}
              <div className="p-6" style={{ background: '#06091a' }}>
                <div className="flex items-center gap-2 mb-3">
                  <div className="w-7 h-7 rounded-lg flex items-center justify-center" style={{ background: group.bg }}>
                    <BarChart3 size={14} style={{ color: group.color }} />
                  </div>
                  <span className="text-xs font-bold tracking-widest uppercase" style={{ color: group.color }}>Résultats attendus</span>
                </div>
                {data.expected_results?.length > 0 && (
                  <ul className="space-y-1 mb-3">
                    {data.expected_results.slice(0,4).map(r => (
                      <li key={r} className="text-xs text-gray-300 flex items-center gap-1.5">
                        <span style={{ color: group.color }}>✓</span> {r}
                      </li>
                    ))}
                  </ul>
                )}
                {data.time_saved && (
                  <div className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl font-bold text-sm" style={{ background: group.bg, color: group.color, border: `1px solid ${group.border}` }}>
                    🕐 Économie : {data.time_saved}
                  </div>
                )}
                {data.success_criteria && (
                  <p className="mt-2 text-xs text-gray-400 italic">"{data.success_criteria}"</p>
                )}
              </div>
            </div>

            {/* Footer */}
            <div className="px-8 py-4 flex items-center justify-between" style={{ borderTop: `1px solid ${group.border}`, background: 'rgba(255,255,255,0.02)' }}>
              <div className="flex items-center gap-2">
                <Users size={14} className="text-gray-500" />
                <span className="text-xs text-gray-400">
                  {data.group_leader && <span className="font-semibold text-gray-300">{data.group_leader}</span>}
                  {data.participant_count && <span className="text-gray-500"> · {data.participant_count} participants</span>}
                </span>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-xs text-gray-500">International Alert × XELTIS · MADINI 2026</span>
              </div>
            </div>
          </div>

          {/* Pitch guide */}
          <div className="mt-6 grid grid-cols-5 gap-3">
            {['Quel problème ?','Quelle tâche IA ?','Quels documents ?','Quel résultat ?','Comment mesurer ?'].map((q, i) => (
              <div key={i} className="rounded-xl p-3 text-center" style={{ background: 'rgba(255,255,255,0.04)', border: '1px solid rgba(255,255,255,0.07)' }}>
                <div className="text-lg font-black mb-1" style={{ color: group.color }}>{i + 1}</div>
                <p className="text-xs text-gray-400 leading-tight">{q}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

// ── MAIN FORM COMPONENT ───────────────────────────────────────────────────────
export default function MadiniForm() {
  const [view, setView]       = useState('form'); // 'form' | 'pitch'
  const [loading, setLoading] = useState(false);
  const [error, setError]     = useState('');
  const [submitted, setSubmitted] = useState(null); // saved data

  const [form, setForm] = useState({
    group_id: null,
    group_leader: '',
    participant_count: '',
    main_task: '',
    task_difficulties: [],
    time_spent: '',
    assistant_name: '',
    functionalities: [],
    specific_task: '',
    document_types: [],
    has_confidential: '',
    access_level: '',
    expected_results: [],
    time_saved: '',
    success_criteria: '',
    importance: '',
    has_example: '',
    assistant_vision: '',
  });

  const set = (key, val) => setForm(f => ({ ...f, [key]: val }));
  const group = GROUPS.find(g => g.id === form.group_id);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!form.group_id) { setError('Veuillez sélectionner votre groupe.'); return; }
    if (!form.group_leader) { setError('Veuillez indiquer le responsable du groupe.'); return; }
    setError('');
    setLoading(true);
    const supabase = window.supabaseClient;
    const payload = {
      ...form,
      group_name: group.name,
      participant_count: form.participant_count ? parseInt(form.participant_count) : null,
    };
    const { data, error: err } = await supabase
      .from('madini_ai_design_forms')
      .upsert(payload, { onConflict: 'group_id' })
      .select()
      .single();
    setLoading(false);
    if (err) { setError('Erreur: ' + err.message); return; }
    setSubmitted(data);
    setView('pitch');
    window.scrollTo(0, 0);
  };

  if (view === 'pitch' && submitted) {
    return <PitchSlide data={submitted} group={group} onEdit={() => setView('form')} />;
  }

  const inp = "w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:border-transparent transition-all text-sm";
  const sectionStyle = { background: 'rgba(255,255,255,0.03)', border: '1px solid rgba(255,255,255,0.08)', borderRadius: 20, padding: '28px 32px', marginBottom: 20 };
  const sectionTitle = { fontSize: 11, fontWeight: 700, letterSpacing: '0.15em', textTransform: 'uppercase', marginBottom: 20, display: 'flex', alignItems: 'center', gap: 8 };

  return (
    <div className="min-h-screen" style={{ background: 'linear-gradient(135deg, #060d1f 0%, #0a1628 60%, #060e1e 100%)' }}>
      {/* Header */}
      <div className="sticky top-0 z-20 px-6 py-4 flex items-center justify-between" style={{ background: 'rgba(6,9,26,0.92)', backdropFilter: 'blur(20px)', borderBottom: '1px solid rgba(255,255,255,0.08)' }}>
        <div className="flex items-center gap-3">
          <img src="/xeltis-logo.png" alt="Xeltis" style={{ height: 32, filter: 'brightness(0) invert(1)' }} />
          <div>
            <p className="text-xs font-bold tracking-widest uppercase" style={{ color: '#009EDB' }}>International Alert × XELTIS</p>
            <p className="text-white font-black text-sm">MADINI KWA AMANI NA MAENDELEO</p>
          </div>
        </div>
        <a href="/madini/live" className="flex items-center gap-2 px-4 py-2 rounded-full text-xs font-bold" style={{ background: 'rgba(0,158,219,0.12)', color: '#009EDB', border: '1px solid rgba(0,158,219,0.3)' }}>
          <Radio size={12} /> Tableau en direct
        </a>
      </div>

      <div className="max-w-2xl mx-auto px-4 py-10">
        {/* Title */}
        <div className="text-center mb-10">
          <div className="inline-flex items-center gap-2 px-4 py-1.5 rounded-full mb-4 text-xs font-bold tracking-widest uppercase" style={{ background: 'rgba(0,158,219,0.1)', color: '#009EDB', border: '1px solid rgba(0,158,219,0.25)' }}>
            <Brain size={12} /> Conception d'Assistant IA
          </div>
          <h1 className="text-3xl font-black text-white mb-2">Formulaire de Conception</h1>
          <p className="text-gray-400 text-sm">Durée : 20 minutes · Une réponse par groupe</p>
        </div>

        <form onSubmit={handleSubmit}>
          {/* SECTION 1 — GROUP */}
          <div style={sectionStyle}>
            <p style={{ ...sectionTitle, color: '#009EDB' }}><Layers size={14} /> Section 1 — Identification du groupe</p>

            <p className="text-sm font-semibold text-gray-200 mb-4">1. Sélectionnez votre groupe <span className="text-red-400">*</span></p>
            <div className="grid grid-cols-2 gap-3 mb-6">
              {GROUPS.map(g => (
                <button key={g.id} type="button" onClick={() => set('group_id', g.id)}
                  style={{
                    padding: '14px 16px', borderRadius: 14, textAlign: 'left',
                    border: `2px solid ${form.group_id === g.id ? g.color : 'rgba(255,255,255,0.1)'}`,
                    background: form.group_id === g.id ? g.bg : 'rgba(255,255,255,0.03)',
                    transition: 'all 0.15s',
                  }}>
                  <span className="text-xl block mb-1">{g.icon}</span>
                  <span className="text-xs font-bold" style={{ color: form.group_id === g.id ? g.color : '#9CA3AF' }}>{g.short}</span>
                </button>
              ))}
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div>
                <label className="text-xs font-semibold text-gray-300 block mb-1">2. Responsable du groupe <span className="text-red-400">*</span></label>
                <input type="text" value={form.group_leader} onChange={e => set('group_leader', e.target.value)} placeholder="Nom complet" className={inp} style={{ '--tw-ring-color': group?.color }} required />
              </div>
              <div>
                <label className="text-xs font-semibold text-gray-300 block mb-1">3. Nombre de participants</label>
                <input type="number" min="1" max="20" value={form.participant_count} onChange={e => set('participant_count', e.target.value)} placeholder="Ex : 7" className={inp} />
              </div>
            </div>
          </div>

          {/* SECTION 2 — PROBLEM */}
          <div style={sectionStyle}>
            <p style={{ ...sectionTitle, color: '#10B981' }}><Target size={14} /> Section 2 — Identification du problème</p>

            <div className="mb-5">
              <label className="text-xs font-semibold text-gray-300 block mb-1">4. Quelle tâche vous prend le plus de temps ?</label>
              <textarea value={form.main_task} onChange={e => set('main_task', e.target.value)} rows={3} placeholder="Ex : Préparer des rapports mensuels, vérifier des documents financiers…" className={inp + ' resize-none'} />
            </div>

            <div className="mb-5">
              <label className="text-xs font-semibold text-gray-300 block mb-3">5. Pourquoi cette tâche est-elle difficile ?</label>
              <MultiCheck options={DIFFICULTIES} selected={form.task_difficulties} onChange={v => set('task_difficulties', v)} color={group?.color || '#009EDB'} />
            </div>

            <div>
              <label className="text-xs font-semibold text-gray-300 block mb-3">6. Temps consacré à cette tâche :</label>
              <Radio1
                options={['Moins d\'une heure par semaine','1 à 3 heures par semaine','4 à 8 heures par semaine','Plus de 8 heures par semaine']}
                selected={form.time_spent} onChange={v => set('time_spent', v)} color={group?.color || '#009EDB'} />
            </div>
          </div>

          {/* SECTION 3 — AI ASSISTANT */}
          <div style={sectionStyle}>
            <p style={{ ...sectionTitle, color: '#F59E0B' }}><Brain size={14} /> Section 3 — Votre assistant IA</p>

            <div className="mb-5">
              <label className="text-xs font-semibold text-gray-300 block mb-1">7. Nom de votre assistant IA</label>
              <input type="text" value={form.assistant_name} onChange={e => set('assistant_name', e.target.value)} placeholder="Ex : Assistant Finance MADINI, Assistant MEAL…" className={inp} />
            </div>

            <div className="mb-5">
              <label className="text-xs font-semibold text-gray-300 block mb-3">8. Cochez les 3 fonctionnalités les plus importantes</label>
              <MultiCheck options={FUNCTIONALITIES} selected={form.functionalities} onChange={v => set('functionalities', v)} color={group?.color || '#009EDB'} />
            </div>

            <div>
              <label className="text-xs font-semibold text-gray-300 block mb-1">9. Décrivez une tâche précise que l'assistant devra réaliser</label>
              <textarea value={form.specific_task} onChange={e => set('specific_task', e.target.value)} rows={3} placeholder="Ex : À partir d'un tableau Excel, l'assistant identifie les écarts budgétaires et prépare un résumé financier." className={inp + ' resize-none'} />
            </div>
          </div>

          {/* SECTION 4 — DOCUMENTS */}
          <div style={sectionStyle}>
            <p style={{ ...sectionTitle, color: '#8B5CF6' }}><FileText size={14} /> Section 4 — Informations et documents</p>

            <div className="mb-5">
              <label className="text-xs font-semibold text-gray-300 block mb-3">10. Documents que l'assistant devra utiliser</label>
              <MultiCheck options={DOC_TYPES} selected={form.document_types} onChange={v => set('document_types', v)} color={group?.color || '#009EDB'} />
            </div>

            <div className="mb-5">
              <label className="text-xs font-semibold text-gray-300 block mb-3">11. Ces documents contiennent-ils des informations confidentielles ?</label>
              <Radio1 options={['Oui','Non','Je ne sais pas']} selected={form.has_confidential} onChange={v => set('has_confidential', v)} color={group?.color || '#009EDB'} />
            </div>

            <div>
              <label className="text-xs font-semibold text-gray-300 block mb-3">12. Qui sera autorisé à utiliser cet assistant ?</label>
              <Radio1
                options={['Notre groupe uniquement','Toute l\'équipe du projet MADINI','Plusieurs départements']}
                selected={form.access_level} onChange={v => set('access_level', v)} color={group?.color || '#009EDB'} />
            </div>
          </div>

          {/* SECTION 5 — RESULTS */}
          <div style={sectionStyle}>
            <p style={{ ...sectionTitle, color: '#06B6D4' }}><BarChart3 size={14} /> Section 5 — Résultats attendus</p>

            <div className="mb-5">
              <label className="text-xs font-semibold text-gray-300 block mb-3">13. Résultat concret souhaité</label>
              <MultiCheck options={RESULTS} selected={form.expected_results} onChange={v => set('expected_results', v)} color={group?.color || '#009EDB'} />
            </div>

            <div className="mb-5">
              <label className="text-xs font-semibold text-gray-300 block mb-3">14. Temps que vous souhaitez économiser :</label>
              <Radio1 options={['1 à 2 heures par semaine','3 à 5 heures par semaine','6 à 10 heures par semaine','Plus de 10 heures par semaine']} selected={form.time_saved} onChange={v => set('time_saved', v)} color={group?.color || '#009EDB'} />
            </div>

            <div>
              <label className="text-xs font-semibold text-gray-300 block mb-1">15. Comment saurez-vous que l'assistant fonctionne ?</label>
              <textarea value={form.success_criteria} onChange={e => set('success_criteria', e.target.value)} rows={2} placeholder="Ex : Il produit un rapport exploitable en moins de 10 minutes, avec des chiffres vérifiables." className={inp + ' resize-none'} />
            </div>
          </div>

          {/* SECTION 6 — PRIORITY */}
          <div style={sectionStyle}>
            <p style={{ ...sectionTitle, color: '#EF4444' }}><ChevronRight size={14} /> Section 6 — Priorité et mise en œuvre</p>

            <div className="mb-5">
              <label className="text-xs font-semibold text-gray-300 block mb-3">16. Importance de cet assistant pour votre travail :</label>
              <Radio1 options={['Très importante','Importante','Moyennement importante','Peu importante']} selected={form.importance} onChange={v => set('importance', v)} color={group?.color || '#009EDB'} />
            </div>

            <div className="mb-5">
              <label className="text-xs font-semibold text-gray-300 block mb-3">17. Disposez-vous d'un exemple de document ou de tâche pour tester l'assistant ?</label>
              <Radio1 options={['Oui','Non','Nous pouvons en préparer un']} selected={form.has_example} onChange={v => set('has_example', v)} color={group?.color || '#009EDB'} />
            </div>

            <div>
              <label className="text-xs font-semibold text-gray-300 block mb-1">18. En une phrase, décrivez votre assistant idéal</label>
              <textarea value={form.assistant_vision} onChange={e => set('assistant_vision', e.target.value)} rows={2} placeholder="Notre assistant IA devra … afin de …" className={inp + ' resize-none'} />
            </div>
          </div>

          {error && <div className="mb-4 p-4 rounded-xl text-sm font-semibold text-red-400 text-center" style={{ background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)' }}>{error}</div>}

          <button type="submit" disabled={loading}
            style={{
              width: '100%', padding: '18px', borderRadius: 16, fontWeight: 800, fontSize: 16,
              background: group ? `linear-gradient(135deg, ${group.color}, ${group.color}cc)` : 'linear-gradient(135deg, #009EDB, #0080B8)',
              color: 'white', cursor: loading ? 'not-allowed' : 'pointer', opacity: loading ? 0.7 : 1,
              boxShadow: group ? `0 8px 32px ${group.bg}` : '0 8px 32px rgba(0,158,219,0.3)',
              display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 10,
              transition: 'all 0.2s',
            }}>
            {loading ? <Loader2 className="animate-spin" size={20} /> : <Brain size={20} />}
            {loading ? 'Génération de la présentation…' : 'Soumettre et générer ma présentation IA'}
          </button>
        </form>

        <p className="text-center text-xs text-gray-600 mt-6">
          International Alert × XELTIS · Programme MADINI KWA AMANI NA MAENDELEO · 2026
        </p>
      </div>
    </div>
  );
}
