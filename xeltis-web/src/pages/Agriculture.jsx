import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { LayoutDashboard, Map as MapIcon, Store, Activity, Settings, LayoutGrid, Sprout, Droplets, BarChart2, Wind, ShieldAlert } from 'lucide-react';
import { fetchIntelligenceReport } from '../services/XeltisAPI';

const FOCUS_OPTIONS = [
  { id: 'general',        label: 'General Analysis',  icon: '🌾' },
  { id: 'food_security',  label: 'Food Security',     icon: '🍽️' },
  { id: 'crop_selection', label: 'Crop Selection',    icon: '🌱' },
  { id: 'water',          label: 'Water Resources',   icon: '💧' },
  { id: 'market',         label: 'Market Intel',      icon: '📈' },
];

const XELTIS_ENGINES = [
  { id: 'GOLD',        path: '/map',         icon: '💰', title: 'Mining Intelligence',  sub: 'Mineral targeting & JORC',       color: 'text-yellow-500',  bg: 'bg-yellow-500/20' },
  { id: 'AGRI',        path: '/agriculture', icon: '🌾', title: 'Agriculture Intel',    sub: 'Food security & crop analysis',  color: 'text-green-500',   bg: 'bg-green-500/20' },
  { id: 'OPERATIONS',  path: '/operations',  icon: '⚙️', title: 'Operations Hub',       sub: 'Asset & Fleet Telemetry',        color: 'text-blue-500',    bg: 'bg-blue-500/20' },
  { id: 'DISASTER',    path: '/disaster',    icon: '⚠️', title: 'Disaster Risk',        sub: 'Flood & humanitarian impact',    color: 'text-orange-500',  bg: 'bg-orange-500/20' },
  { id: 'EARTH',       path: '/earth-intel', icon: '🌍', title: 'Earth Intelligence',   sub: 'Satellite omni-analysis',        color: 'text-cyan-500',    bg: 'bg-cyan-500/20' },
];

function StatCard({ label, value, icon: Icon, color }) {
  return (
    <div className="bg-white/5 border border-white/10 rounded-2xl p-5 flex flex-col gap-2">
      <div className="flex items-center gap-2 text-gray-400 text-xs uppercase tracking-widest">
        {Icon && <Icon size={14} className={color} />}
        {label}
      </div>
      <p className={`text-2xl font-black ${color}`}>{value ?? '—'}</p>
    </div>
  );
}

function CropCard({ crop, accent }) {
  return (
    <div className="bg-white/5 border border-green-500/20 rounded-2xl p-5">
      <h4 className="text-green-400 font-black text-lg mb-3">{crop.crop}</h4>
      <div className="grid grid-cols-2 gap-3">
        {Object.entries(crop).filter(([k]) => k !== 'crop').map(([k, v]) => (
          <div key={k} className="bg-white/5 rounded-xl p-3">
            <div className="text-gray-500 text-xs uppercase tracking-wide mb-1">{k.replace(/_/g, ' ')}</div>
            <div className="text-white text-sm font-semibold">{String(v)}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

function Section({ title, children, icon: Icon, color = 'text-green-400' }) {
  return (
    <div className="mb-6">
      <h3 className={`text-sm font-black uppercase tracking-widest ${color} mb-3 flex items-center gap-2`}>
        {Icon && <Icon size={14} />}
        {title}
      </h3>
      {children}
    </div>
  );
}

function DataGrid({ data }) {
  if (!data || typeof data !== 'object') return null;
  return (
    <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
      {Object.entries(data).map(([k, v]) => (
        <div key={k} className="bg-white/5 border border-white/10 rounded-xl p-3">
          <div className="text-gray-500 text-xs uppercase tracking-wide mb-1">{k.replace(/_/g, ' ')}</div>
          <div className="text-white text-sm font-semibold">{String(v ?? '—')}</div>
        </div>
      ))}
    </div>
  );
}

export default function Agriculture() {
  const navigate = useNavigate();
  const [data, setData] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState(null);
  const [focus, setFocus] = useState('general');
  const [lat, setLat] = useState('-1.94');
  const [lng, setLng] = useState('30.06');
  const [menuOpen, setMenuOpen] = useState(false);

  const runAnalysis = async () => {
    setScanning(true);
    setError(null);
    setData(null);
    const result = await fetchIntelligenceReport('AGRICULTURE', parseFloat(lat), parseFloat(lng), { focus });
    if (result?.error) setError(result.error);
    else setData(result);
    setScanning(false);
  };

  return (
    <div className="flex min-h-screen bg-black text-white font-sans">
      <style>{`
        .glass-orb { position: fixed; border-radius: 50%; filter: blur(150px); pointer-events: none; z-index: 0; }
        ::-webkit-scrollbar { width: 6px; } ::-webkit-scrollbar-thumb { background: rgba(255,255,255,0.2); border-radius: 10px; }
      `}</style>
      <div className="glass-orb top-[-10%] left-[-5%] w-[600px] h-[600px] bg-green-600/10"></div>
      <div className="glass-orb bottom-[-10%] right-[-5%] w-[500px] h-[500px] bg-lime-600/10"></div>

      {/* Sidebar */}
      <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-50">
        <div className="p-6 border-b border-white/10 flex justify-center">
          <img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} />
        </div>
        <nav className="flex-1 p-4 space-y-2">
          <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><LayoutDashboard size={20} /> Portefeuille</Link>
          <Link to="/map"       className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><MapIcon size={20} /> Smart Grid</Link>
          <Link to="/resources" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><Store size={20} /> Marketplace</Link>
          <Link to="/community" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><Activity size={20} /> Communauté</Link>
          <Link to="/settings"  className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><Settings size={20} /> Paramètres</Link>
        </nav>
        <div className="p-4 border-t border-white/10">
          <Link to="/map" className="flex items-center gap-2 p-3 rounded-xl text-green-400 bg-green-500/10 hover:bg-green-500/20 transition-all text-sm font-bold">
            <MapIcon size={16} /> Open Smart Grid
          </Link>
        </div>
      </aside>

      <main className="lg:ml-64 page-main p-8 w-full relative z-10 overflow-y-auto min-h-screen">
        <div className="max-w-6xl mx-auto">

          {/* Header */}
          <div className="flex flex-wrap items-center justify-between mb-8 pb-4 border-b border-green-500/30">
            <div className="flex items-center gap-4">
              <h1 className="text-3xl font-black text-white tracking-tight flex items-center">
                <Sprout className="text-green-500 mr-3" size={32} />
                Agriculture Intelligence
              </h1>
              <div className="relative">
                <button onClick={() => setMenuOpen(!menuOpen)} className="p-2.5 bg-gray-800 border border-gray-700 rounded-lg text-gray-400 hover:text-white hover:bg-gray-700 transition" title="Switch Engine">
                  <LayoutGrid size={20} />
                </button>
                {menuOpen && (
                  <div className="absolute top-full left-0 mt-3 w-80 bg-gray-900 border border-gray-700 rounded-xl shadow-2xl z-[999] overflow-hidden flex flex-col">
                    <div className="p-3 border-b border-gray-800 bg-gray-800/50">
                      <span className="text-xs font-bold text-gray-500 uppercase tracking-widest">Xeltis Earth Engines</span>
                    </div>
                    {XELTIS_ENGINES.map((eng, i) => (
                      <button key={eng.id} onClick={() => { navigate(eng.path); setMenuOpen(false); }}
                        className={`text-left px-4 py-4 hover:bg-gray-800 flex items-center gap-4 transition ${i > 0 ? 'border-t border-gray-800' : ''} ${eng.id === 'AGRI' ? 'bg-gray-800' : ''}`}>
                        <div className={`${eng.bg} p-2.5 rounded-lg ${eng.color} text-lg w-10 h-10 flex items-center justify-center`}>{eng.icon}</div>
                        <div>
                          <div className="font-bold text-white text-sm">{eng.title}</div>
                          <div className="text-xs text-gray-500 mt-0.5">{eng.sub}</div>
                        </div>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>
            <div className="text-right">
              <p className="text-green-400 font-bold text-sm">FAO Land Evaluation + CGIAR</p>
              <p className="text-gray-500 text-xs">Satellite · Soil · Market · Climate</p>
            </div>
          </div>

          {/* Control Panel */}
          <div className="bg-gray-900/60 backdrop-blur-2xl border border-green-500/20 rounded-3xl p-6 mb-8 shadow-2xl">
            <h2 className="text-white font-black text-lg mb-5 flex items-center gap-2">
              <Sprout size={18} className="text-green-400" /> Analysis Configuration
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-5">
              <div>
                <label className="text-gray-400 text-xs uppercase tracking-widest mb-2 block">Latitude</label>
                <input value={lat} onChange={e => setLat(e.target.value)} placeholder="-1.94"
                  className="w-full bg-black/40 border border-white/10 rounded-xl px-4 py-3 text-white text-sm focus:border-green-500 outline-none transition" />
              </div>
              <div>
                <label className="text-gray-400 text-xs uppercase tracking-widest mb-2 block">Longitude</label>
                <input value={lng} onChange={e => setLng(e.target.value)} placeholder="30.06"
                  className="w-full bg-black/40 border border-white/10 rounded-xl px-4 py-3 text-white text-sm focus:border-green-500 outline-none transition" />
              </div>
              <div>
                <label className="text-gray-400 text-xs uppercase tracking-widest mb-2 block">Analysis Focus</label>
                <select value={focus} onChange={e => setFocus(e.target.value)}
                  className="w-full bg-black/40 border border-white/10 rounded-xl px-4 py-3 text-white text-sm focus:border-green-500 outline-none transition">
                  {FOCUS_OPTIONS.map(f => <option key={f.id} value={f.id}>{f.icon} {f.label}</option>)}
                </select>
              </div>
            </div>

            {/* Focus chips */}
            <div className="flex flex-wrap gap-2 mb-5">
              {FOCUS_OPTIONS.map(f => (
                <button key={f.id} onClick={() => setFocus(f.id)}
                  className={`px-4 py-2 rounded-full text-sm font-semibold transition border ${focus === f.id ? 'bg-green-500 border-green-500 text-black' : 'border-white/10 text-gray-400 hover:border-green-500/50 hover:text-white'}`}>
                  {f.icon} {f.label}
                </button>
              ))}
            </div>

            <button onClick={runAnalysis} disabled={scanning}
              className="w-full py-4 rounded-2xl font-black text-base tracking-wide transition-all bg-gradient-to-r from-green-600 to-lime-500 hover:from-green-500 hover:to-lime-400 text-black shadow-lg shadow-green-500/30 disabled:opacity-50 disabled:cursor-not-allowed flex items-center justify-center gap-3">
              {scanning ? (
                <>
                  <div className="animate-spin rounded-full h-5 w-5 border-t-2 border-b-2 border-black"></div>
                  Analyzing satellite & AI data...
                </>
              ) : (
                <><Sprout size={20} /> Run Agriculture Intelligence</>
              )}
            </button>
          </div>

          {error && (
            <div className="bg-red-500/10 border border-red-500/30 rounded-2xl p-5 mb-6 text-red-400 flex items-center gap-3">
              <ShieldAlert size={20} /> {error}
            </div>
          )}

          {data && (
            <div className="space-y-6">
              {/* Hero stats */}
              {data.food_security && (
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                  <StatCard label="Food Security Index" value={data.food_security.food_security_index} icon={Sprout} color="text-green-400" />
                  <StatCard label="Risk Level" value={data.food_security.risk_level} icon={ShieldAlert} color="text-orange-400" />
                  <StatCard label="Resilience Score" value={data.food_security.resilience_score} icon={BarChart2} color="text-lime-400" />
                  <StatCard label="Vegetation Health" value={data.location_agri_profile?.vegetation_health_score} icon={Sprout} color="text-emerald-400" />
                </div>
              )}

              {/* Location Profile */}
              {data.location_agri_profile && (
                <div className="bg-gray-900/60 border border-green-500/20 rounded-3xl p-6">
                  <Section title="Location Agri Profile" icon={MapIcon} color="text-green-400">
                    <DataGrid data={data.location_agri_profile} />
                  </Section>
                </div>
              )}

              {/* Crop Recommendations */}
              {Array.isArray(data.crop_recommendations) && data.crop_recommendations.length > 0 && (
                <div className="bg-gray-900/60 border border-green-500/20 rounded-3xl p-6">
                  <Section title="Crop Recommendations" icon={Sprout} color="text-lime-400">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      {data.crop_recommendations.map((crop, i) => (
                        <CropCard key={i} crop={crop} accent="#84cc16" />
                      ))}
                    </div>
                  </Section>
                </div>
              )}

              {/* 3-column row: soil, water, market */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                {data.soil_intelligence && (
                  <div className="bg-gray-900/60 border border-green-500/20 rounded-3xl p-6">
                    <Section title="Soil Intelligence" icon={Sprout} color="text-amber-400">
                      <DataGrid data={data.soil_intelligence} />
                    </Section>
                  </div>
                )}
                {data.water_resource_analysis && (
                  <div className="bg-gray-900/60 border border-blue-500/20 rounded-3xl p-6">
                    <Section title="Water Resources" icon={Droplets} color="text-blue-400">
                      <DataGrid data={data.water_resource_analysis} />
                    </Section>
                  </div>
                )}
                {data.market_intelligence && (
                  <div className="bg-gray-900/60 border border-purple-500/20 rounded-3xl p-6">
                    <Section title="Market Intelligence" icon={BarChart2} color="text-purple-400">
                      <DataGrid data={data.market_intelligence} />
                    </Section>
                  </div>
                )}
              </div>

              {/* Climate Risk + Food Security */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                {data.climate_risk && (
                  <div className="bg-gray-900/60 border border-orange-500/20 rounded-3xl p-6">
                    <Section title="Climate Risk" icon={Wind} color="text-orange-400">
                      <DataGrid data={data.climate_risk} />
                    </Section>
                  </div>
                )}
                {data.food_security && (
                  <div className="bg-gray-900/60 border border-red-500/20 rounded-3xl p-6">
                    <Section title="Food Security" icon={ShieldAlert} color="text-red-400">
                      <DataGrid data={data.food_security} />
                    </Section>
                  </div>
                )}
              </div>

              {/* Actionable Plan */}
              {data.actionable_plan && (
                <div className="bg-gray-900/60 border border-green-500/30 rounded-3xl p-6">
                  <Section title="Actionable Development Plan" icon={BarChart2} color="text-green-300">
                    <DataGrid data={data.actionable_plan} />
                  </Section>
                </div>
              )}

              {/* Metadata */}
              {data.metadata && (
                <div className="bg-white/5 border border-white/10 rounded-2xl p-5">
                  <Section title="Satellite Metadata" color="text-gray-400">
                    <div className="flex flex-wrap gap-4">
                      {Object.entries(data.metadata).map(([k, v]) => (
                        <div key={k} className="text-xs text-gray-500">
                          <span className="uppercase tracking-widest">{k.replace(/_/g, ' ')}: </span>
                          <span className="text-gray-300 font-semibold">{String(v)}</span>
                        </div>
                      ))}
                    </div>
                  </Section>
                </div>
              )}
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
