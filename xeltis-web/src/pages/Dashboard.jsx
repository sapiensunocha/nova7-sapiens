import React, { useState, useEffect, useRef } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { MapPin, Activity, Clock, Layers, Globe, X, ChevronRight, TrendingUp, Star } from 'lucide-react';
import Chart from 'chart.js/auto';
import AppSidebar from '../components/AppSidebar';

const API_URL = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';

// ── Metric Card ──────────────────────────────────────────────────────────────
const MetricCard = ({ title, icon, value, subtitle, color }) => (
  <div className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-2xl p-6 shadow-xl flex flex-col justify-between hover:bg-white/10 transition-colors">
    <div className="flex justify-between items-center mb-2">
      <h3 className="text-gray-400 font-medium text-sm tracking-wide uppercase">{title}</h3>
      {React.createElement(icon, { className: color, size: 24 })}
    </div>
    <p className={`text-4xl font-bold ${color}`}>{value}</p>
    <p className="text-xs text-gray-500 mt-4">{subtitle}</p>
  </div>
);

// ── Confidence colour helper ─────────────────────────────────────────────────
const confColor = (v) => v >= 70 ? 'text-green-400' : v >= 45 ? 'text-yellow-400' : 'text-red-400';
const eciColor  = (v) => v >= 3.5 ? 'text-green-400' : v >= 2.5 ? 'text-yellow-400' : 'text-red-400';

// ── Scan Detail Drawer ───────────────────────────────────────────────────────
const ScanDrawer = ({ scan, onClose }) => {
  if (!scan) return null;
  const re  = scan.resource_estimate  || {};
  const sp  = scan.sampling_points    || [];
  const locationLabel = scan.location_name
    ? scan.location_name
    : `${parseFloat(scan.lat).toFixed(4)}, ${parseFloat(scan.lng).toFixed(4)}`;

  const dateStr = scan.created_at
    ? new Date(scan.created_at).toLocaleString('en-US', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' })
    : '—';

  const mapLink = `/map?lat=${scan.lat}&lng=${scan.lng}`;

  return (
    <>
      {/* Dark overlay */}
      <div
        className="fixed inset-0 bg-black/60 backdrop-blur-sm z-40"
        onClick={onClose}
      />

      {/* Slide-in drawer */}
      <div className="fixed top-0 right-0 h-full w-full max-w-[480px] bg-[#0d1117] border-l border-white/10 z-50 overflow-y-auto flex flex-col shadow-2xl">

        {/* Header */}
        <div className="sticky top-0 bg-[#0d1117] border-b border-white/10 p-6 flex items-start justify-between z-10">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <span className="text-yellow-400 font-black text-lg capitalize">{scan.mineral}</span>
              <span className="text-gray-500 text-sm">·</span>
              <span className="text-gray-400 text-sm capitalize">{scan.deposit_type}</span>
            </div>
            <p className="text-gray-300 text-sm">{locationLabel}</p>
            <p className="text-gray-500 text-xs mt-1">{dateStr}</p>
          </div>
          <div className="flex items-center gap-3 mt-1">
            {scan.good_deal
              ? <span className="px-3 py-1 rounded-full bg-green-500/20 text-green-400 text-xs font-black border border-green-500/40">✓ GOOD DEAL</span>
              : <span className="px-3 py-1 rounded-full bg-red-500/20 text-red-400 text-xs font-black border border-red-500/40">✗ PASS</span>
            }
            <button onClick={onClose} className="text-gray-500 hover:text-white transition-colors">
              <X size={20} />
            </button>
          </div>
        </div>

        <div className="flex-1 p-6 space-y-6">

          {/* Key metrics row */}
          <div className="grid grid-cols-3 gap-3">
            <div className="bg-white/5 rounded-xl p-3 text-center">
              <div className="text-gray-400 text-[10px] uppercase tracking-wider mb-1">Confidence</div>
              <div className={`text-xl font-black ${confColor(scan.confidence)}`}>{parseFloat(scan.confidence || 0).toFixed(1)}%</div>
            </div>
            <div className="bg-white/5 rounded-xl p-3 text-center">
              <div className="text-gray-400 text-[10px] uppercase tracking-wider mb-1">ECI Score</div>
              <div className={`text-xl font-black ${eciColor(scan.eci)}`}>{parseFloat(scan.eci || 0).toFixed(2)}</div>
            </div>
            <div className="bg-white/5 rounded-xl p-3 text-center">
              <div className="text-gray-400 text-[10px] uppercase tracking-wider mb-1">Depth</div>
              <div className="text-xl font-black text-blue-400">{parseFloat(scan.depth_m || 0).toFixed(0)}m</div>
            </div>
          </div>

          {/* Spectral indices */}
          <div>
            <h4 className="text-gray-400 text-xs uppercase tracking-wider font-bold mb-3">Spectral Indicators</h4>
            {[
              { label: 'Iron Oxide Index',    value: scan.iron_index,      max: 1 },
              { label: 'Silicification',      value: scan.silica_index,    max: 1 },
              { label: 'Structure Complexity', value: scan.structure_index, max: 1 },
            ].map(({ label, value, max }) => {
              const pct = Math.min(100, Math.round((parseFloat(value || 0) / max) * 100));
              return (
                <div key={label} className="mb-3">
                  <div className="flex justify-between text-xs text-gray-400 mb-1">
                    <span>{label}</span>
                    <span>{parseFloat(value || 0).toFixed(3)}</span>
                  </div>
                  <div className="h-2 bg-white/10 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-yellow-400 rounded-full transition-all"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          {/* Resource Estimate */}
          {(re.tonnage_low_t || re.tonnage_best_t || re.tonnage_high_t) && (
            <div>
              <h4 className="text-gray-400 text-xs uppercase tracking-wider font-bold mb-3">Resource Estimate</h4>
              <div className="grid grid-cols-3 gap-2 text-center">
                {[
                  { case: 'Low',  t: re.tonnage_low_t,  g: re.grade_low  },
                  { case: 'Best', t: re.tonnage_best_t, g: re.grade_best },
                  { case: 'High', t: re.tonnage_high_t, g: re.grade_high },
                ].map(({ case: c, t, g }) => (
                  <div key={c} className={`bg-white/5 rounded-xl p-3 border ${c === 'Best' ? 'border-yellow-400/40' : 'border-white/5'}`}>
                    <div className="text-gray-400 text-[10px] uppercase tracking-wider mb-1">{c}</div>
                    <div className="text-white font-bold text-sm">{t ? parseInt(t).toLocaleString() : '—'} t</div>
                    <div className="text-gray-400 text-xs">@ {g || '—'} {re.grade_unit || 'g/t'}</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Value */}
          {scan.value_usd > 0 && (
            <div className="bg-green-500/10 border border-green-500/20 rounded-xl p-4 flex items-center justify-between">
              <span className="text-green-400 text-sm font-bold">Estimated Value</span>
              <span className="text-green-300 font-black text-lg">${parseInt(scan.value_usd).toLocaleString()}</span>
            </div>
          )}

          {/* Sampling points count */}
          {sp.length > 0 && (
            <div className="flex items-center gap-2">
              <MapPin size={14} className="text-yellow-400" />
              <span className="text-gray-400 text-sm">{sp.length} sampling point{sp.length !== 1 ? 's' : ''} recorded</span>
            </div>
          )}

          {/* Executive Summary */}
          {scan.executive_summary && (
            <div>
              <h4 className="text-gray-400 text-xs uppercase tracking-wider font-bold mb-3">Executive Summary</h4>
              <div
                className="text-gray-300 text-sm leading-relaxed bg-white/5 rounded-xl p-4 [&_*]:text-gray-300 [&_strong]:text-white [&_b]:text-white"
                dangerouslySetInnerHTML={{ __html: scan.executive_summary }}
              />
            </div>
          )}
        </div>

        {/* Bottom actions */}
        <div className="sticky bottom-0 bg-[#0d1117] border-t border-white/10 p-4 flex gap-3">
          <Link
            to={mapLink}
            className="flex-1 bg-yellow-400 hover:bg-yellow-300 text-black text-sm font-black py-3 rounded-xl text-center transition-colors"
          >
            Open in Smart Grid
          </Link>
          <Link
            to="/jorc"
            className="flex-1 bg-white/10 hover:bg-white/20 text-white text-sm font-bold py-3 rounded-xl text-center transition-colors border border-white/10"
          >
            JORC Report
          </Link>
        </div>
      </div>
    </>
  );
};

// ── Main Dashboard ───────────────────────────────────────────────────────────
export default function Dashboard() {
  const navigate = useNavigate();
  const supabase  = window.supabaseClient;

  const [loading,      setLoading]      = useState(true);
  const [userProfile,  setUserProfile]  = useState({ name: 'Commandant', email: '' });
  const [scanHistory,  setScanHistory]  = useState([]);
  const [usingFallback, setUsingFallback] = useState(false);
  const [stats,        setStats]        = useState({ totalScans: 0, topMineral: '—', avgConf: 0, lastActive: '—' });
  const [selectedScan, setSelectedScan] = useState(null);

  const timelineRef      = useRef(null);
  const modulesRef       = useRef(null);
  const chartInstances   = useRef({ timeline: null, modules: null });

  // ── Data load ────────────────────────────────────────────────────────────
  useEffect(() => {
    const load = async () => {
      if (!supabase) return;
      const { data: { session } } = await supabase.auth.getSession();
      if (!session) { navigate('/login'); return; }

      const user = session.user;

      // Profile name
      const { data: profile } = await supabase
        .from('profiles')
        .select('full_name')
        .eq('id', user.id)
        .maybeSingle();

      setUserProfile({ name: profile?.full_name || user.email.split('@')[0], email: user.email });

      // Primary: fetch from scan_records via backend
      let history = [];
      let usedFallback = false;
      try {
        const res = await fetch(`${API_URL}/api/scan_history?email=${encodeURIComponent(user.email)}`);
        if (res.ok) {
          const data = await res.json();
          history = Array.isArray(data) ? data : [];
        }
      } catch (err) {
        console.warn('scan_history fetch failed, trying fallback', err);
      }

      // Fallback: old Supabase search_history table
      if (history.length === 0) {
        const { data: legacyHistory, error } = await supabase
          .from('search_history')
          .select('*')
          .eq('user_email', user.email)
          .order('created_at', { ascending: false });
        if (!error && legacyHistory && legacyHistory.length > 0) {
          history = legacyHistory;
          usedFallback = true;
        }
      }

      setScanHistory(history);
      setUsingFallback(usedFallback);

      if (history.length > 0 && !usedFallback) {
        const total    = history.length;
        const minerals = history.map(h => h.mineral || 'unknown');
        const mineralCounts = minerals.reduce((acc, m) => { acc[m] = (acc[m] || 0) + 1; return acc; }, {});
        const topMineral = Object.keys(mineralCounts).sort((a, b) => mineralCounts[b] - mineralCounts[a])[0] || '—';
        const avgConf = history.reduce((s, h) => s + parseFloat(h.confidence || 0), 0) / total;
        const lastDate = new Date(history[0].created_at).toLocaleDateString('en-US', { day: 'numeric', month: 'short', year: 'numeric' });
        setStats({ totalScans: total, topMineral, avgConf: avgConf.toFixed(1), lastActive: lastDate });
      } else if (history.length > 0 && usedFallback) {
        setStats({ totalScans: history.length, topMineral: 'Mixed', avgConf: '—', lastActive: new Date(history[0].created_at).toLocaleDateString() });
      }

      setLoading(false);
    };
    load();
  }, [navigate, supabase]);

  // ── Charts ───────────────────────────────────────────────────────────────
  useEffect(() => {
    if (loading || scanHistory.length === 0) return;
    if (chartInstances.current.timeline) chartInstances.current.timeline.destroy();
    if (chartInstances.current.modules)  chartInstances.current.modules.destroy();

    // Timeline — scans per day
    const dates = scanHistory
      .map(h => new Date(h.created_at).toLocaleDateString('en-US', { day: 'numeric', month: 'short' }))
      .reverse();
    const dateCounts = dates.reduce((acc, d) => { acc[d] = (acc[d] || 0) + 1; return acc; }, {});

    if (timelineRef.current) {
      chartInstances.current.timeline = new Chart(timelineRef.current, {
        type: 'line',
        data: {
          labels: Object.keys(dateCounts),
          datasets: [{
            label: 'Scans',
            data: Object.values(dateCounts),
            borderColor: '#eab308',
            backgroundColor: 'rgba(234,179,8,0.1)',
            fill: true, tension: 0.4,
            pointBackgroundColor: '#eab308',
          }]
        },
        options: {
          responsive: true, maintainAspectRatio: false,
          scales: { y: { beginAtZero: true, ticks: { color: '#9CA3AF' } }, x: { ticks: { color: '#9CA3AF' } } },
          plugins: { legend: { display: false } }
        }
      });
    }

    // Mineral breakdown doughnut
    const mineralCounts = scanHistory.reduce((acc, h) => {
      const m = (h.mineral || 'unknown').toLowerCase();
      acc[m] = (acc[m] || 0) + 1;
      return acc;
    }, {});
    const MINERAL_COLORS = ['#eab308','#10b981','#3b82f6','#ef4444','#8b5cf6','#ec4899','#14b8a6','#f97316'];
    const mLabels = Object.keys(mineralCounts);
    const mValues = Object.values(mineralCounts);

    if (modulesRef.current) {
      chartInstances.current.modules = new Chart(modulesRef.current, {
        type: 'doughnut',
        data: {
          labels: mLabels.map(l => l.charAt(0).toUpperCase() + l.slice(1)),
          datasets: [{ data: mValues, backgroundColor: MINERAL_COLORS.slice(0, mLabels.length), borderWidth: 0 }]
        },
        options: {
          responsive: true, maintainAspectRatio: false, cutout: '75%',
          plugins: { legend: { position: 'right', labels: { color: '#FFF', font: { size: 11 } } } }
        }
      });
    }
  }, [scanHistory, loading]);

  // ── Loading screen ───────────────────────────────────────────────────────
  if (loading) {
    return (
      <div className="min-h-screen bg-black flex flex-col items-center justify-center text-yellow-400 font-bold">
        <div className="animate-spin rounded-full h-12 w-12 border-t-2 border-b-2 border-yellow-400 mb-4"></div>
        Loading dashboard...
      </div>
    );
  }

  const greeting = new Date().getHours() < 12 ? 'Good morning' : new Date().getHours() < 18 ? 'Good afternoon' : 'Good evening';

  // ── Render ───────────────────────────────────────────────────────────────
  return (
    <div className="flex min-h-screen bg-black text-white overflow-hidden relative font-sans">

      {/* Ambient orbs */}
      <div className="fixed top-[-10%] left-[-5%] w-[500px] h-[500px] bg-blue-600/10 rounded-full blur-[150px] pointer-events-none"></div>
      <div className="fixed bottom-[-10%] right-[-5%] w-[600px] h-[600px] bg-yellow-600/10 rounded-full blur-[150px] pointer-events-none"></div>

      <AppSidebar active="dashboard" />

      <main className="lg:ml-64 page-main p-8 w-full relative z-10 overflow-y-auto h-screen custom-scrollbar">
        <style>{`
          .custom-scrollbar::-webkit-scrollbar { width: 6px; }
          .custom-scrollbar::-webkit-scrollbar-track { background: transparent; }
          .custom-scrollbar::-webkit-scrollbar-thumb { background: rgba(255,255,255,0.2); border-radius: 10px; }
        `}</style>

        {/* Welcome */}
        <div className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-8 mb-8 shadow-2xl flex justify-between items-center">
          <div>
            <h1 className="text-4xl font-bold mb-2 tracking-tight">{greeting}, <span className="text-yellow-400">{userProfile.name}</span></h1>
            <p className="text-gray-400 text-lg">Welcome to your <strong className="text-white">Xeltis Command Center</strong>.</p>
            {usingFallback && (
              <p className="text-yellow-500 text-xs mt-2 bg-yellow-500/10 border border-yellow-500/20 rounded-lg px-3 py-1 inline-block">
                Showing legacy history — new scans will appear here after your next session.
              </p>
            )}
          </div>
          <Link to="/map" className="hidden md:flex bg-yellow-400 hover:bg-yellow-300 text-black px-6 py-3 rounded-full font-bold transition-all items-center shadow-lg">
            <Globe className="mr-2" size={20} /> New Scan
          </Link>
        </div>

        {/* Stats cards */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
          <MetricCard title="Total Scans"     icon={Activity}    value={stats.totalScans}  subtitle="Recorded in scan_records"   color="text-blue-400"    />
          <MetricCard title="Top Mineral"     icon={Star}        value={stats.topMineral}  subtitle="Most scanned commodity"     color="text-yellow-400"  />
          <MetricCard title="Avg Confidence"  icon={TrendingUp}  value={usingFallback ? '—' : `${stats.avgConf}%`} subtitle="MCDA confidence average" color="text-green-400"   />
          <MetricCard title="Last Active"     icon={Clock}       value={stats.lastActive}  subtitle="Most recent scan"           color="text-gray-300"    />
        </div>

        {/* Charts */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-8">
          <div className="lg:col-span-2 bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-6 shadow-xl">
            <h3 className="text-lg font-bold mb-4 text-gray-200">Activity Timeline</h3>
            {scanHistory.length > 0
              ? <div className="h-64"><canvas ref={timelineRef}></canvas></div>
              : <div className="h-64 flex items-center justify-center text-gray-500 text-sm">No scan history yet.</div>
            }
          </div>
          <div className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-6 shadow-xl">
            <h3 className="text-lg font-bold mb-4 text-gray-200">Mineral Breakdown</h3>
            {scanHistory.length > 0
              ? <div className="h-64"><canvas ref={modulesRef}></canvas></div>
              : <div className="h-64 flex items-center justify-center text-gray-500 text-sm">No data.</div>
            }
          </div>
        </div>

        {/* Scan History Table */}
        <div className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-6 shadow-xl mb-12">
          <h3 className="text-xl font-bold mb-6 text-white flex items-center">
            <MapPin className="mr-2 text-yellow-400" /> Scan History
            {scanHistory.length > 0 && <span className="ml-3 text-sm font-normal text-gray-500">{scanHistory.length} record{scanHistory.length !== 1 ? 's' : ''}</span>}
          </h3>

          {scanHistory.length === 0 ? (
            <div className="text-center py-16">
              <MapPin className="mx-auto text-yellow-400/40 mb-4" size={48} />
              <p className="text-gray-400 text-lg mb-2">No scans yet</p>
              <p className="text-gray-600 text-sm mb-6">Go to Smart Grid to run your first mineral analysis.</p>
              <Link to="/map" className="inline-flex items-center bg-yellow-400 hover:bg-yellow-300 text-black px-6 py-3 rounded-full font-bold transition-all">
                <Globe className="mr-2" size={16} /> Open Smart Grid
              </Link>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-white/10 text-gray-400 text-xs tracking-wider uppercase">
                    <th className="pb-4 pl-2 pr-4">Date</th>
                    <th className="pb-4 pr-4">Location</th>
                    <th className="pb-4 pr-4">Mineral</th>
                    <th className="pb-4 pr-4">Confidence</th>
                    <th className="pb-4 pr-4">ECI</th>
                    <th className="pb-4 pr-4">Good Deal</th>
                    <th className="pb-4 pr-4">Value USD</th>
                    <th className="pb-4">View</th>
                  </tr>
                </thead>
                <tbody className="text-gray-200 text-sm">
                  {scanHistory.map((scan, idx) => {
                    const conf = parseFloat(scan.confidence || 0);
                    const eci  = parseFloat(scan.eci || 0);
                    const locationLabel = scan.location_name
                      ? scan.location_name
                      : `${parseFloat(scan.lat || 0).toFixed(4)}, ${parseFloat(scan.lng || 0).toFixed(4)}`;
                    const dateStr = scan.created_at
                      ? new Date(scan.created_at).toLocaleDateString('en-US', { day: 'numeric', month: 'short', year: 'numeric' })
                      : '—';

                    return (
                      <tr key={scan.id || idx} className="border-b border-white/5 hover:bg-white/5 transition-colors">
                        <td className="py-4 pl-2 pr-4 text-gray-400 whitespace-nowrap">{dateStr}</td>
                        <td className="py-4 pr-4 max-w-[160px] truncate font-mono text-xs text-gray-300">{locationLabel}</td>
                        <td className="py-4 pr-4">
                          <span className="px-2 py-1 rounded text-[10px] font-black tracking-widest bg-yellow-400/10 text-yellow-400 border border-yellow-400/20 capitalize">
                            {scan.mineral || 'unknown'}
                          </span>
                          {scan.deposit_type && (
                            <span className="ml-1 px-1.5 py-0.5 rounded text-[9px] text-gray-400 bg-white/5 border border-white/10 capitalize">
                              {scan.deposit_type}
                            </span>
                          )}
                        </td>
                        <td className={`py-4 pr-4 font-black ${confColor(conf)}`}>{conf.toFixed(1)}%</td>
                        <td className={`py-4 pr-4 font-black ${eciColor(eci)}`}>{eci.toFixed(2)}</td>
                        <td className="py-4 pr-4">
                          {scan.good_deal
                            ? <span className="px-3 py-1.5 rounded-full bg-green-500/15 text-green-400 text-xs font-black border border-green-500/30 whitespace-nowrap">✓ YES</span>
                            : <span className="px-3 py-1.5 rounded-full bg-red-500/15 text-red-400 text-xs font-black border border-red-500/30 whitespace-nowrap">✗ NO</span>
                          }
                        </td>
                        <td className="py-4 pr-4 text-gray-300 font-mono text-xs whitespace-nowrap">
                          {parseInt(scan.value_usd || 0) > 0
                            ? `$${parseInt(scan.value_usd).toLocaleString()}`
                            : <span className="text-gray-600">—</span>
                          }
                        </td>
                        <td className="py-4">
                          <button
                            onClick={() => setSelectedScan(scan)}
                            className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-white/10 hover:bg-white/20 text-white text-xs font-bold transition-colors border border-white/10"
                          >
                            View <ChevronRight size={12} />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {scanHistory.length >= 100 && (
                <p className="text-center text-gray-500 mt-4 text-sm">Showing 100 most recent scans.</p>
              )}
            </div>
          )}
        </div>
      </main>

      {/* Scan detail drawer */}
      {selectedScan && <ScanDrawer scan={selectedScan} onClose={() => setSelectedScan(null)} />}
    </div>
  );
}
