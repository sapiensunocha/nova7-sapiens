import React, { useState, useEffect, useRef } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { 
  LayoutDashboard, Map as MapIcon, Store, Settings, UserCircle, 
  LogOut, Crosshair, MapPin, Activity, Clock, ShieldAlert, 
  Leaf, AlertTriangle, Layers, Globe
} from 'lucide-react';
import Chart from 'chart.js/auto';

// 1. COMPONENT: Metric Card
const MetricCard = ({ title, icon, value, subtitle, color }) => {
  return (
    <div className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-2xl p-6 shadow-xl flex flex-col justify-between hover:bg-white/10 transition-colors">
      <div className="flex justify-between items-center mb-2">
        <h3 className="text-gray-400 font-medium text-sm tracking-wide uppercase">{title}</h3>
        {React.createElement(icon, { className: color, size: 24 })}
      </div>
      <p className={`text-4xl font-bold ${color}`}>{value}</p>
      <p className="text-xs text-gray-500 mt-4">{subtitle}</p>
    </div>
  );
};

export default function Dashboard() {
  const navigate = useNavigate();
  const supabase = window.supabaseClient;

  const [loading, setLoading] = useState(true);
  const [userProfile, setUserProfile] = useState({ name: 'Commandant', email: '' });
  const [scanHistory, setScanHistory] = useState([]);
  const [stats, setStats] = useState({
    totalScans: 0,
    topModule: '-',
    polygonCount: 0,
    lastActive: '-'
  });

  // Chart Canvas Refs
  const timelineRef = useRef(null);
  const modulesRef = useRef(null);
  const chartInstances = useRef({ timeline: null, modules: null });

  // ─── HELPER: IDENTIFY WHICH ENGINE A SCAN BELONGS TO ───
  const identifyModule = (scan) => {
    if (scan.engine) return scan.engine.toUpperCase();
    if (scan.target_mineral) return 'MINING';
    if (scan.disaster_type) return 'DISASTER';
    if (scan.target_type === 'bunker' || scan.target_type === 'troops') return 'DEFENSE';
    if (scan.scan_type === 'carbon' || scan.scan_type === 'indoor') return 'CARBON & ESG';
    return 'UNKNOWN';
  };

  const getModuleColor = (moduleName) => {
    const colors = {
      'MINING': '#eab308', // yellow
      'CARBON & ESG': '#10b981', // emerald
      'DEFENSE': '#ef4444', // red
      'DISASTER': '#f97316', // orange
      'INFRASTRUCTURE': '#3b82f6', // blue
      'OPERATIONS': '#a855f7' // purple
    };
    return colors[moduleName] || '#6b7280';
  };

  const getScanDetail = (scan) => {
    return scan.target_mineral || scan.target_type || scan.disaster_type || scan.scan_type || 'Analyse Standard';
  };

  useEffect(() => {
    const fetchUserPortfolio = async () => {
      if (!supabase) return;

      const { data: { session } } = await supabase.auth.getSession();
      if (!session) {
        navigate('/login');
        return;
      }

      const user = session.user;
      
      // 1. Fetch Profile Name
      const { data: profile } = await supabase
        .from('profiles')
        .select('full_name')
        .eq('id', user.id)
        .maybeSingle();

      setUserProfile({
        name: profile?.full_name || user.email.split('@')[0],
        email: user.email
      });

      // 2. Fetch REAL Search History from all apps
      const { data: history, error } = await supabase
        .from('search_history')
        .select('*')
        .eq('user_email', user.email)
        .order('created_at', { ascending: false });

      if (!error && history) {
        setScanHistory(history);
        
        // Calculate Real Stats across all modules
        const total = history.length;
        const polyCount = history.filter(h => h.is_polygon).length;
        
        // Find most used Xeltis Engine
        const moduleCounts = history.reduce((acc, curr) => {
          const mod = identifyModule(curr);
          acc[mod] = (acc[mod] || 0) + 1;
          return acc;
        }, {});
        
        const topMod = Object.keys(moduleCounts).sort((a, b) => moduleCounts[b] - moduleCounts[a])[0] || '-';
        
        // Format last active date
        const lastDate = total > 0 ? new Date(history[0].created_at).toLocaleDateString('fr-FR', { day: 'numeric', month: 'short', year: 'numeric' }) : '-';

        setStats({
          totalScans: total,
          topModule: topMod,
          polygonCount: polyCount,
          lastActive: lastDate
        });
      }

      setLoading(false);
    };

    fetchUserPortfolio();
  }, [navigate, supabase]);

  // ─── RENDER CHARTS ONLY WHEN DATA CHANGES ───
  useEffect(() => {
    if (loading || scanHistory.length === 0) return;

    // Clean up old charts to prevent glitches
    if (chartInstances.current.timeline) chartInstances.current.timeline.destroy();
    if (chartInstances.current.modules) chartInstances.current.modules.destroy();

    // 1. Prepare Timeline Data (Scans per day)
    const dates = scanHistory.map(h => new Date(h.created_at).toLocaleDateString('fr-FR', { day: 'numeric', month: 'short' })).reverse();
    const dateCounts = dates.reduce((acc, date) => { acc[date] = (acc[date] || 0) + 1; return acc; }, {});
    
    if (timelineRef.current) {
      chartInstances.current.timeline = new Chart(timelineRef.current, {
        type: 'line',
        data: {
          labels: Object.keys(dateCounts),
          datasets: [{
            label: 'Analyses Multi-Domaines',
            data: Object.values(dateCounts),
            borderColor: '#3b82f6',
            backgroundColor: 'rgba(59, 130, 246, 0.1)',
            fill: true,
            tension: 0.4,
            pointBackgroundColor: '#FFF'
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: { y: { beginAtZero: true, ticks: { color: '#9CA3AF' } }, x: { ticks: { color: '#9CA3AF' } } },
          plugins: { legend: { display: false } }
        }
      });
    }

    // 2. Prepare Modules Doughnut Data
    const moduleCounts = scanHistory.reduce((acc, curr) => {
      const mod = identifyModule(curr);
      acc[mod] = (acc[mod] || 0) + 1;
      return acc;
    }, {});

    const labels = Object.keys(moduleCounts);
    const dataValues = Object.values(moduleCounts);
    const bgColors = labels.map(lbl => getModuleColor(lbl));

    if (modulesRef.current) {
      chartInstances.current.modules = new Chart(modulesRef.current, {
        type: 'doughnut',
        data: {
          labels: labels,
          datasets: [{
            data: dataValues,
            backgroundColor: bgColors,
            borderWidth: 0
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: '75%',
          plugins: { legend: { position: 'right', labels: { color: '#FFF' } } }
        }
      });
    }
  }, [scanHistory, loading]);

  const handleLogout = async () => {
    if (supabase) await supabase.auth.signOut();
    navigate('/login');
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-black flex flex-col items-center justify-center text-blue-500 font-bold">
        <div className="animate-spin rounded-full h-12 w-12 border-t-2 border-b-2 border-blue-500 mb-4"></div>
        Synchronisation du Centre de Commandement...
      </div>
    );
  }

  const timeOfDay = new Date().getHours() < 18 ? "Bonjour" : "Bonsoir";

  return (
    <div className="flex min-h-screen bg-black text-white overflow-hidden relative font-sans">
      
      {/* Ambient Background Orbs */}
      <div className="fixed top-[-10%] left-[-5%] w-[500px] h-[500px] bg-blue-600/10 rounded-full blur-[150px] pointer-events-none"></div>
      <div className="fixed bottom-[-10%] right-[-5%] w-[600px] h-[600px] bg-emerald-600/10 rounded-full blur-[150px] pointer-events-none"></div>

      {/* Sidebar */}
      <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-50">
        <div className="p-6 border-b border-white/10 flex justify-center">
          <img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} />
        </div>
        <nav className="flex-1 p-4 space-y-2">
          <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl bg-blue-600 text-white font-bold shadow-lg shadow-blue-900/20"><LayoutDashboard size={20} /> Portefeuille</Link>
          <Link to="/map" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><MapIcon size={20} /> Smart Grid</Link>
          <Link to="/marketplace" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Store size={20} /> Marketplace</Link>
          <Link to="/projects" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Crosshair size={20} /> Mining Projects</Link>
          <Link to="/community" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Activity size={20} /> Communauté</Link>
          <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Settings size={20} /> Paramètres</Link>
        </nav>
        <div className="p-4 border-t border-white/10 space-y-2">
          <Link to="/profile" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 transition-all"><UserCircle size={20} /> Profil</Link>
          <button onClick={handleLogout} className="flex items-center gap-3 p-3 w-full rounded-xl text-red-400 hover:bg-red-500/10 transition-all"><LogOut size={20} /> Déconnexion</button>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="ml-64 p-8 w-full relative z-10 overflow-y-auto h-screen custom-scrollbar">
        
        <style>{`
            .custom-scrollbar::-webkit-scrollbar { width: 6px; }
            .custom-scrollbar::-webkit-scrollbar-track { background: transparent; }
            .custom-scrollbar::-webkit-scrollbar-thumb { background: rgba(255,255,255,0.2); border-radius: 10px; }
        `}</style>

        {/* Welcome Section */}
        <div className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-8 mb-8 shadow-2xl flex justify-between items-center">
          <div>
            <h1 className="text-4xl font-bold mb-2 tracking-tight">{timeOfDay}, <span className="text-blue-400">{userProfile.name}</span></h1>
            <p className="text-gray-400 text-lg">
              Bienvenue sur votre <strong className="text-white">Centre de Commandement Xeltis</strong>.
            </p>
          </div>
          <Link to="/map" className="hidden md:flex bg-blue-600 hover:bg-blue-500 text-white px-6 py-3 rounded-full font-bold transition-all items-center shadow-lg shadow-blue-900/50">
            <Globe className="mr-2" size={20}/> Nouvelle Analyse
          </Link>
        </div>

        {/* Real Data Metrics Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
          <MetricCard title="Analyses Totales" icon={Activity} value={stats.totalScans} subtitle="Toutes applications confondues" color="text-blue-400" />
          <MetricCard title="Module Principal" icon={Layers} value={stats.topModule} subtitle="Application la plus utilisée" color="text-emerald-400" />
          <MetricCard title="Polygones Tracés" icon={MapIcon} value={stats.polygonCount} subtitle="Zones délimitées" color="text-purple-400" />
          <MetricCard title="Dernière Activité" icon={Clock} value={stats.lastActive} subtitle="Dernière synchronisation" color="text-gray-300" />
        </div>

        {/* Charts Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-8">
          {/* Timeline Chart */}
          <div className="lg:col-span-2 bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-6 shadow-xl">
            <h3 className="text-lg font-bold mb-4 text-gray-200">Activité Multi-Domaines (Timeline)</h3>
            {scanHistory.length > 0 ? (
              <div className="h-64"><canvas ref={timelineRef}></canvas></div>
            ) : (
              <div className="h-64 flex items-center justify-center text-gray-500 italic">Aucune donnée d'analyse. Démarrez une session sur l'une des applications.</div>
            )}
          </div>

          {/* Modules Chart */}
          <div className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-6 shadow-xl">
            <h3 className="text-lg font-bold mb-4 text-gray-200">Répartition par Moteur IA</h3>
            {scanHistory.length > 0 ? (
              <div className="h-64"><canvas ref={modulesRef}></canvas></div>
            ) : (
              <div className="h-64 flex items-center justify-center text-gray-500 italic">Aucune donnée.</div>
            )}
          </div>
        </div>

        {/* Real Exploration History Table */}
        <div className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-6 shadow-xl mb-12">
          <h3 className="text-xl font-bold mb-6 text-white flex items-center"><MapPin className="mr-2 text-blue-400"/> Historique Récent des Opérations</h3>
          
          {scanHistory.length === 0 ? (
            <p className="text-gray-500 text-center py-8">Vous n'avez pas encore effectué d'analyses sur la plateforme Xeltis.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-white/10 text-gray-400 text-sm tracking-wider uppercase">
                    <th className="pb-4 pl-4">Date</th>
                    <th className="pb-4">Module Xeltis</th>
                    <th className="pb-4">Sujet / Cible</th>
                    <th className="pb-4">Coordonnées</th>
                    <th className="pb-4">Zone</th>
                  </tr>
                </thead>
                <tbody className="text-gray-200">
                  {scanHistory.slice(0, 15).map((scan, idx) => {
                    const moduleName = identifyModule(scan);
                    const modColor = getModuleColor(moduleName);
                    
                    return (
                      <tr key={idx} className="border-b border-white/5 hover:bg-white/5 transition-colors">
                        <td className="py-4 pl-4 text-sm">{new Date(scan.created_at).toLocaleString('fr-FR')}</td>
                        <td className="py-4">
                            <span className="px-2.5 py-1 rounded text-[10px] font-black tracking-widest border" style={{ backgroundColor: `${modColor}20`, color: modColor, borderColor: `${modColor}50` }}>
                                {moduleName}
                            </span>
                        </td>
                        <td className="py-4 font-bold capitalize text-sm">{getScanDetail(scan)}</td>
                        <td className="py-4 font-mono text-xs text-gray-400">{scan.lat?.toFixed(4)}, {scan.lng?.toFixed(4)}</td>
                        <td className="py-4">
                          {scan.is_polygon 
                            ? <span className="px-3 py-1 rounded-full bg-blue-500/20 text-blue-300 text-xs font-bold border border-blue-500/30">Polygone</span>
                            : <span className="px-3 py-1 rounded-full bg-gray-700 text-gray-300 text-xs font-bold border border-gray-600">Point</span>
                          }
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {scanHistory.length > 15 && <p className="text-center text-gray-500 mt-4 text-sm">Affichage des 15 dernières opérations.</p>}
            </div>
          )}
        </div>

      </main>
    </div>
  );
}