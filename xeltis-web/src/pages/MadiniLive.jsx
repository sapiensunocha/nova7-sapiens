import React, { useState, useEffect } from 'react';
import { Radio, Users, Brain, Clock, ExternalLink } from 'lucide-react';

const GROUPS = [
  { id: 1, short: 'Finance & Conformité',      icon: '💰', color: '#3B82F6', bg: 'rgba(59,130,246,0.12)',  border: 'rgba(59,130,246,0.3)'  },
  { id: 2, short: 'MEAL',                       icon: '📊', color: '#10B981', bg: 'rgba(16,185,129,0.12)',  border: 'rgba(16,185,129,0.3)'  },
  { id: 3, short: 'Achats & Logistique',        icon: '🚚', color: '#F59E0B', bg: 'rgba(245,158,11,0.12)', border: 'rgba(245,158,11,0.3)'  },
  { id: 4, short: 'Retours Communautaires',     icon: '🤝', color: '#8B5CF6', bg: 'rgba(139,92,246,0.12)', border: 'rgba(139,92,246,0.3)'  },
  { id: 5, short: 'Gouvernance & Éthique',      icon: '⚖️', color: '#06B6D4', bg: 'rgba(6,182,212,0.12)',  border: 'rgba(6,182,212,0.3)'   },
  { id: 6, short: 'Gestion de Projet',          icon: '🎯', color: '#EF4444', bg: 'rgba(239,68,68,0.12)',  border: 'rgba(239,68,68,0.3)'   },
];

export default function MadiniLive() {
  const [submissions, setSubmissions] = useState({});
  const [pulse, setPulse] = useState(null); // group_id that just updated

  useEffect(() => {
    const supabase = window.supabaseClient;
    if (!supabase) return;

    // Initial load
    supabase.from('madini_ai_design_forms').select('*').then(({ data }) => {
      if (data) {
        const map = {};
        data.forEach(d => { map[d.group_id] = d; });
        setSubmissions(map);
      }
    });

    // Real-time subscription
    const channel = supabase
      .channel('madini-live')
      .on('postgres_changes', { event: '*', schema: 'public', table: 'madini_ai_design_forms' }, payload => {
        const row = payload.new;
        setSubmissions(prev => ({ ...prev, [row.group_id]: row }));
        setPulse(row.group_id);
        setTimeout(() => setPulse(null), 2000);
      })
      .subscribe();

    return () => { supabase.removeChannel(channel); };
  }, []);

  const total = Object.keys(submissions).length;

  return (
    <div className="min-h-screen" style={{ background: 'linear-gradient(135deg, #060d1f 0%, #0a1628 60%, #060e1e 100%)' }}>
      {/* Header */}
      <div className="px-6 py-4 flex items-center justify-between" style={{ background: 'rgba(6,9,26,0.92)', backdropFilter: 'blur(20px)', borderBottom: '1px solid rgba(255,255,255,0.08)' }}>
        <div className="flex items-center gap-3">
          <img src="/xeltis-logo.png" alt="Xeltis" style={{ height: 32, filter: 'brightness(0) invert(1)' }} />
          <div>
            <p className="text-xs font-bold tracking-widest uppercase" style={{ color: '#009EDB' }}>International Alert × XELTIS</p>
            <p className="text-white font-black text-sm">MADINI — Tableau en direct</p>
          </div>
        </div>
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-green-400 animate-pulse" />
            <span className="text-xs font-bold text-green-400">EN DIRECT</span>
          </div>
          <div className="text-xs font-bold px-3 py-1.5 rounded-full" style={{ background: 'rgba(0,158,219,0.1)', color: '#009EDB', border: '1px solid rgba(0,158,219,0.25)' }}>
            {total} / 6 groupes
          </div>
          <a href="/madini" className="flex items-center gap-1.5 text-xs font-bold px-3 py-1.5 rounded-full" style={{ background: 'rgba(255,255,255,0.07)', color: '#9CA3AF' }}>
            <ExternalLink size={11} /> Formulaire
          </a>
        </div>
      </div>

      <div className="max-w-6xl mx-auto px-4 py-8">
        {/* Title */}
        <div className="text-center mb-8">
          <h1 className="text-2xl font-black text-white mb-1">Conception d'Assistants IA · MADINI 2026</h1>
          <p className="text-gray-400 text-sm">Les soumissions apparaissent en temps réel à mesure que les groupes complètent le formulaire.</p>
        </div>

        {/* Progress bar */}
        <div className="mb-8 p-4 rounded-2xl" style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid rgba(255,255,255,0.08)' }}>
          <div className="flex justify-between text-xs text-gray-400 mb-2">
            <span className="font-semibold">Progression globale</span>
            <span className="font-bold text-white">{total} / 6</span>
          </div>
          <div className="h-2 rounded-full overflow-hidden" style={{ background: 'rgba(255,255,255,0.08)' }}>
            <div className="h-full rounded-full transition-all duration-700" style={{ width: `${(total / 6) * 100}%`, background: 'linear-gradient(90deg, #009EDB, #10B981)' }} />
          </div>
          <div className="flex gap-2 mt-3 flex-wrap">
            {GROUPS.map(g => (
              <span key={g.id} className="flex items-center gap-1.5 px-2 py-1 rounded-full text-xs font-semibold transition-all duration-500"
                style={{
                  background: submissions[g.id] ? g.bg : 'rgba(255,255,255,0.04)',
                  color: submissions[g.id] ? g.color : '#6B7280',
                  border: `1px solid ${submissions[g.id] ? g.border : 'rgba(255,255,255,0.08)'}`,
                }}>
                {g.icon} {g.short}
              </span>
            ))}
          </div>
        </div>

        {/* Grid of group cards */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
          {GROUPS.map(g => {
            const data = submissions[g.id];
            const isPulsing = pulse === g.id;
            return (
              <div key={g.id}
                style={{
                  borderRadius: 20,
                  border: `2px solid ${data ? g.border : 'rgba(255,255,255,0.07)'}`,
                  background: data ? g.bg : 'rgba(255,255,255,0.02)',
                  transition: 'all 0.4s',
                  boxShadow: isPulsing ? `0 0 40px ${g.bg}, 0 0 80px ${g.bg}` : data ? `0 4px 24px ${g.bg}` : 'none',
                  overflow: 'hidden',
                }}>
                {/* Card header */}
                <div className="px-5 py-4 flex items-center justify-between" style={{ borderBottom: `1px solid ${data ? g.border : 'rgba(255,255,255,0.05)'}` }}>
                  <div className="flex items-center gap-3">
                    <span className="text-2xl">{g.icon}</span>
                    <div>
                      <p className="text-xs font-bold tracking-wider uppercase" style={{ color: data ? g.color : '#6B7280' }}>Groupe {g.id}</p>
                      <p className="text-sm font-bold" style={{ color: data ? '#fff' : '#6B7280' }}>{g.short}</p>
                    </div>
                  </div>
                  {data ? (
                    <span className="w-2.5 h-2.5 rounded-full" style={{ background: g.color, boxShadow: `0 0 8px ${g.color}` }} />
                  ) : (
                    <span className="text-xs text-gray-600 font-semibold italic">En attente…</span>
                  )}
                </div>

                {/* Card body */}
                {data ? (
                  <div className="px-5 py-4 space-y-3">
                    {data.assistant_name && (
                      <div>
                        <p className="text-xs font-bold tracking-widest uppercase mb-0.5" style={{ color: g.color }}>Assistant IA</p>
                        <p className="text-white font-black text-base">{data.assistant_name}</p>
                      </div>
                    )}
                    {data.main_task && (
                      <div>
                        <p className="text-xs font-bold tracking-widest uppercase mb-0.5" style={{ color: g.color }}>Problème</p>
                        <p className="text-gray-300 text-xs leading-relaxed line-clamp-2">{data.main_task}</p>
                      </div>
                    )}
                    {data.functionalities?.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {data.functionalities.slice(0, 3).map(f => (
                          <span key={f} className="px-2 py-0.5 rounded-full text-xs" style={{ background: 'rgba(255,255,255,0.07)', color: '#D1D5DB' }}>
                            {f.split(' ').slice(0, 3).join(' ')}…
                          </span>
                        ))}
                      </div>
                    )}
                    <div className="flex items-center justify-between pt-1">
                      {data.time_saved && (
                        <div className="flex items-center gap-1.5 text-xs" style={{ color: g.color }}>
                          <Clock size={11} /> {data.time_saved}
                        </div>
                      )}
                      {data.group_leader && (
                        <div className="flex items-center gap-1.5 text-xs text-gray-500">
                          <Users size={11} /> {data.group_leader}
                        </div>
                      )}
                    </div>
                    {data.assistant_vision && (
                      <p className="text-xs text-gray-500 italic border-t pt-2 line-clamp-2" style={{ borderColor: g.border }}>
                        "{data.assistant_vision}"
                      </p>
                    )}
                  </div>
                ) : (
                  <div className="px-5 py-8 flex flex-col items-center justify-center text-center">
                    <Brain size={28} className="mb-3 text-gray-700" />
                    <p className="text-xs text-gray-600">En attente de la soumission</p>
                    <p className="text-xs text-gray-700 mt-1">du Groupe {g.id}</p>
                  </div>
                )}
              </div>
            );
          })}
        </div>

        <p className="text-center text-xs text-gray-700 mt-8">
          International Alert × XELTIS · Programme MADINI KWA AMANI NA MAENDELEO · 2026 · Mise à jour en temps réel
        </p>
      </div>
    </div>
  );
}
