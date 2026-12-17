import React, { useState, useEffect, useRef, useMemo } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import {
  MapPin, Activity, Clock, Globe, X, ChevronRight, TrendingUp, Star,
  Filter, Share2, Copy, Check, ExternalLink, ShieldCheck, Users, PenLine,
  Link2, Radio, BarChart3, Zap, Layers,
} from 'lucide-react';
import Chart from 'chart.js/auto';
import { MapContainer, TileLayer, CircleMarker, Tooltip as LeafletTooltip } from 'react-leaflet';
import 'leaflet/dist/leaflet.css';
import AppSidebar from '../components/AppSidebar';

const API_URL = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';

// ── Mineral color palette ─────────────────────────────────────────────────────
const MINERAL_PALETTE = {
  gold:       '#F59E0B',
  iron:       '#EF4444',
  copper:     '#F97316',
  coltan:     '#8B5CF6',
  diamond:    '#93C5FD',
  chrome:     '#10B981',
  chromite:   '#10B981',
  bauxite:    '#84CC16',
  uranium:    '#FCD34D',
  cobalt:     '#06B6D4',
  lithium:    '#EC4899',
  nickel:     '#F87171',
  manganese:  '#A78BFA',
  tin:        '#6EE7B7',
  tungsten:   '#94A3B8',
  silver:     '#E2E8F0',
  platinum:   '#67E8F9',
  zinc:       '#FDE68A',
};

const getMineralColor = (mineral) => {
  if (!mineral) return '#94A3B8';
  const key = mineral.toLowerCase().split(/[\s/,]/)[0];
  return MINERAL_PALETTE[key] || '#94A3B8';
};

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

const confColor = (v) => v >= 70 ? 'text-green-400' : v >= 45 ? 'text-yellow-400' : 'text-red-400';
const eciColor  = (v) => v >= 3.5 ? 'text-green-400' : v >= 2.5 ? 'text-yellow-400' : 'text-red-400';

// ── Copy-link mini button ─────────────────────────────────────────────────────
function CopyLinkButton({ token }) {
  const [copied, setCopied] = useState(false);
  const url = `${window.location.origin}/public/scan/${token}`;
  const doCopy = (e) => {
    e.stopPropagation();
    navigator.clipboard.writeText(url).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  };
  return (
    <button
      onClick={doCopy}
      className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-green-500/20 hover:bg-green-500/30 text-green-400 text-xs font-bold transition-colors border border-green-500/30"
      title="Copy public link"
    >
      {copied ? <><Check size={11} /> Copied!</> : <><Copy size={11} /> Copy Link</>}
    </button>
  );
}

const STATUS_STYLES = {
  draft:               { label: 'Draft',               bg: 'bg-gray-500/20',  text: 'text-gray-400',   border: 'border-gray-500/30' },
  pending_signatures:  { label: 'Pending Signatures',  bg: 'bg-amber-500/20', text: 'text-amber-400',  border: 'border-amber-500/30' },
  signed:              { label: 'Signed ✓',            bg: 'bg-green-500/20', text: 'text-green-400',  border: 'border-green-500/30' },
};

// ── Scan Detail Drawer ────────────────────────────────────────────────────────
const ScanDrawer = ({ scan, onClose, publishedToken, onPublish, publishing, currentUserEmail, onScanUpdate }) => {
  if (!scan) return null;
  const re  = scan.resource_estimate  || {};
  const sp  = scan.sampling_points    || [];
  const [reqSigCount, setReqSigCount] = useState(1);
  const [showSigRequest, setShowSigRequest] = useState(false);
  const [sigNote, setSigNote] = useState('');
  const [sigBusy, setSigBusy] = useState(false);
  const [localScan, setLocalScan] = useState(scan);

  useEffect(() => { setLocalScan(scan); }, [scan]);

  const signatures   = localScan.signatures  || [];
  const reportStatus = localScan.report_status || 'draft';
  const statusStyle  = STATUS_STYLES[reportStatus] || STATUS_STYLES.draft;
  const alreadySigned = currentUserEmail && signatures.some(s => s.signer_email === currentUserEmail);
  const token = publishedToken;

  const handleRequestSignatures = async () => {
    setSigBusy(true);
    try {
      const res = await fetch(`${API_URL}/api/request_signatures`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scan_id: localScan.id, required_signatures: reqSigCount }),
      });
      const data = await res.json();
      if (data.updated) {
        const updated = { ...localScan, report_status: 'pending_signatures', required_signatures: reqSigCount };
        setLocalScan(updated);
        onScanUpdate?.(updated);
      }
    } catch (e) { console.error(e); }
    finally { setSigBusy(false); setShowSigRequest(false); }
  };

  const handleSign = async () => {
    setSigBusy(true);
    try {
      const res = await fetch(`${API_URL}/api/sign_scan`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scan_id: localScan.id, signer_email: currentUserEmail, note: sigNote }),
      });
      const data = await res.json();
      if (data.updated) {
        const updated = { ...localScan, signatures: data.signatures, report_status: data.report_status };
        setLocalScan(updated);
        onScanUpdate?.(updated);
      }
    } catch (e) { console.error(e); }
    finally { setSigBusy(false); }
  };

  return (
    <>
      <div className="fixed inset-0 bg-black/60 z-40 backdrop-blur-sm" onClick={onClose} />
      <div className="fixed right-0 top-0 h-full w-full max-w-lg bg-[#0d1117] border-l border-white/10 z-50 flex flex-col shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between px-6 py-4 border-b border-white/10 flex-shrink-0">
          <div>
            <h2 className="text-white font-black text-lg capitalize">{localScan.mineral || 'Scan'} Deposit</h2>
            <p className="text-gray-500 text-xs">{localScan.location_name || `${parseFloat(localScan.lat||0).toFixed(4)}, ${parseFloat(localScan.lng||0).toFixed(4)}`}</p>
          </div>
          <button onClick={onClose} className="text-gray-500 hover:text-white transition p-2 rounded-lg hover:bg-white/10"><X size={20} /></button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-4 custom-scrollbar">
          {/* Key metrics */}
          <div className="grid grid-cols-3 gap-3">
            <div className="bg-white/5 rounded-xl p-3 text-center border border-white/10">
              <p className={`text-xl font-black ${confColor(parseFloat(localScan.confidence||0))}`}>{parseFloat(localScan.confidence||0).toFixed(1)}%</p>
              <p className="text-gray-500 text-[10px] uppercase tracking-wider mt-1">Confidence</p>
            </div>
            <div className="bg-white/5 rounded-xl p-3 text-center border border-white/10">
              <p className={`text-xl font-black ${eciColor(parseFloat(localScan.eci||0))}`}>{parseFloat(localScan.eci||0).toFixed(2)}</p>
              <p className="text-gray-500 text-[10px] uppercase tracking-wider mt-1">ECI</p>
            </div>
            <div className="bg-white/5 rounded-xl p-3 text-center border border-white/10">
              <p className="text-xl font-black text-blue-400">{localScan.depth_m ? `${localScan.depth_m}m` : '—'}</p>
              <p className="text-gray-500 text-[10px] uppercase tracking-wider mt-1">Depth</p>
            </div>
          </div>

          {/* Spectral indices */}
          {(localScan.iron_index || localScan.silica_index || localScan.structure_index) && (
            <div className="bg-white/5 rounded-xl p-4 border border-white/10">
              <h4 className="text-gray-400 text-xs uppercase tracking-wider font-bold mb-3">Spectral Indices</h4>
              <div className="space-y-2">
                {[
                  { label: 'Iron',      val: localScan.iron_index,      color: 'bg-red-400' },
                  { label: 'Silica',    val: localScan.silica_index,    color: 'bg-blue-400' },
                  { label: 'Structure', val: localScan.structure_index, color: 'bg-purple-400' },
                ].map(({ label, val, color }) => val != null && (
                  <div key={label} className="flex items-center gap-3">
                    <span className="text-gray-400 text-xs w-20">{label}</span>
                    <div className="flex-1 h-1.5 bg-white/10 rounded-full overflow-hidden">
                      <div className={`h-full ${color} rounded-full`} style={{ width: `${Math.min(100, parseFloat(val) * 20)}%` }} />
                    </div>
                    <span className="text-white text-xs font-bold w-10 text-right">{parseFloat(val).toFixed(2)}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Value */}
          {localScan.value_usd > 0 && (
            <div className="bg-green-500/10 border border-green-500/20 rounded-xl p-4 flex items-center justify-between">
              <span className="text-green-400 text-sm font-bold">Estimated Value</span>
              <span className="text-green-300 font-black text-lg">${parseInt(localScan.value_usd).toLocaleString()}</span>
            </div>
          )}

          {sp.length > 0 && (
            <div className="flex items-center gap-2">
              <MapPin size={14} className="text-yellow-400" />
              <span className="text-gray-400 text-sm">{sp.length} sampling point{sp.length !== 1 ? 's' : ''} recorded</span>
            </div>
          )}

          {localScan.executive_summary && (
            <div>
              <h4 className="text-gray-400 text-xs uppercase tracking-wider font-bold mb-3">Executive Summary</h4>
              <div
                className="text-gray-300 text-sm leading-relaxed bg-white/5 rounded-xl p-4 [&_*]:text-gray-300 [&_strong]:text-white [&_b]:text-white"
                dangerouslySetInnerHTML={{ __html: localScan.executive_summary }}
              />
            </div>
          )}

          {localScan.concession_name && (
            <div className="flex items-center gap-2 text-xs text-amber-400 font-bold bg-amber-400/10 border border-amber-400/20 rounded-lg px-3 py-2">
              Concession: {localScan.concession_name}
            </div>
          )}

          {localScan.blockchain_hash && (
            <div className="bg-white/5 border border-white/10 rounded-xl p-4">
              <h4 className="text-gray-400 text-xs uppercase tracking-wider font-bold mb-2 flex items-center gap-2">
                <ShieldCheck size={12} className="text-blue-400" /> Blockchain Fingerprint
              </h4>
              <div className="font-mono text-[10px] text-blue-300 break-all bg-black/40 rounded-lg p-2 mb-2 select-all">{localScan.blockchain_hash}</div>
              <div className="flex items-center justify-between">
                <span className={`text-[10px] font-black px-2 py-0.5 rounded-full border ${statusStyle.bg} ${statusStyle.text} ${statusStyle.border}`}>{statusStyle.label}</span>
                <button onClick={() => navigator.clipboard.writeText(localScan.blockchain_hash)} className="text-[10px] text-gray-500 hover:text-blue-400 transition flex items-center gap-1"><Copy size={10} /> Copy Hash</button>
              </div>
            </div>
          )}

          {/* Signatures */}
          <div className="border border-white/10 rounded-xl p-4">
            <h4 className="text-gray-300 text-xs uppercase tracking-wider font-bold mb-3 flex items-center gap-2">
              <PenLine size={12} className="text-purple-400" /> Report Signatures
            </h4>
            {signatures.length > 0 && (
              <div className="space-y-2 mb-3">
                {signatures.map((s, i) => (
                  <div key={i} className="bg-white/5 rounded-lg p-2.5 flex items-start gap-2">
                    <div className="w-6 h-6 rounded-full bg-purple-500/30 flex items-center justify-center text-purple-300 text-[10px] font-black flex-shrink-0">{(s.signer_name||'?')[0].toUpperCase()}</div>
                    <div className="min-w-0">
                      <div className="text-white text-xs font-bold truncate">{s.signer_name || s.signer_email}</div>
                      <div className="text-gray-500 text-[10px]">{new Date(s.signed_at).toLocaleString('en-US', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}</div>
                      {s.note && <div className="text-gray-400 text-[10px] italic mt-0.5">"{s.note}"</div>}
                      <div className="font-mono text-[9px] text-blue-400/60 truncate mt-0.5">{s.sig_hash?.slice(0,24)}…</div>
                    </div>
                    <Check size={12} className="text-green-400 flex-shrink-0 mt-0.5" />
                  </div>
                ))}
              </div>
            )}

            {reportStatus === 'draft' && !showSigRequest && (
              <button onClick={() => setShowSigRequest(true)} className="w-full text-xs font-bold py-2 rounded-lg bg-purple-600/20 text-purple-400 border border-purple-500/30 hover:bg-purple-600/40 transition flex items-center justify-center gap-2">
                <Users size={12} /> Request Peer Signatures Before Publishing
              </button>
            )}
            {showSigRequest && (
              <div className="space-y-2">
                <label className="text-gray-400 text-xs">Required signatures to unlock report:</label>
                <div className="flex gap-2">
                  {[1,2,3].map(n => (
                    <button key={n} onClick={() => setReqSigCount(n)} className={`flex-1 py-2 rounded-lg text-sm font-black border transition ${reqSigCount === n ? 'bg-purple-600 border-purple-500 text-white' : 'bg-white/5 border-white/10 text-gray-400 hover:bg-white/10'}`}>{n}</button>
                  ))}
                </div>
                <button onClick={handleRequestSignatures} disabled={sigBusy} className="w-full py-2 rounded-lg bg-purple-600 text-white text-xs font-black hover:bg-purple-500 disabled:opacity-50 transition">
                  {sigBusy ? 'Saving…' : `Require ${reqSigCount} Signature${reqSigCount > 1 ? 's' : ''}`}
                </button>
                <button onClick={() => setShowSigRequest(false)} className="w-full text-xs text-gray-500 hover:text-white transition">Cancel</button>
              </div>
            )}

            {(reportStatus === 'pending_signatures' || reportStatus === 'signed') && !alreadySigned && currentUserEmail && (
              <div className="mt-3 space-y-2">
                <input value={sigNote} onChange={e => setSigNote(e.target.value)} placeholder="Optional note for your signature…" className="w-full bg-white/5 border border-white/10 text-white text-xs rounded-lg px-3 py-2 outline-none focus:border-purple-500 transition placeholder-gray-600" />
                <button onClick={handleSign} disabled={sigBusy} className="w-full py-2 rounded-lg bg-purple-600 text-white text-xs font-black hover:bg-purple-500 disabled:opacity-50 transition flex items-center justify-center gap-2">
                  <PenLine size={12} /> {sigBusy ? 'Signing…' : 'Sign This Report'}
                </button>
              </div>
            )}
            {alreadySigned && <p className="text-green-400 text-xs font-bold mt-2 flex items-center gap-1"><Check size={11} /> You have signed this report</p>}
            {localScan.required_signatures > 0 && (
              <p className="text-gray-500 text-[10px] mt-2">{signatures.length}/{localScan.required_signatures} signatures collected</p>
            )}
          </div>

          {/* Publish */}
          <div className="border border-white/10 rounded-xl p-4">
            <h4 className="text-gray-300 text-xs uppercase tracking-wider font-bold mb-2 flex items-center gap-2">
              <Share2 size={12} /> Capital Raising — Public Link
            </h4>
            <p className="text-gray-500 text-xs mb-3">Publish this scan to generate a shareable investor page. No login required to view.</p>
            {token ? (
              <div className="space-y-2">
                <div className="bg-white/5 rounded-lg px-3 py-2 text-xs text-blue-300 font-mono truncate">{window.location.origin}/public/scan/{token}</div>
                <div className="flex gap-2">
                  <CopyLinkButton token={token} />
                  <a href={`/public/scan/${token}`} target="_blank" rel="noopener noreferrer" className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-white/10 hover:bg-white/20 text-white text-xs font-bold transition-colors border border-white/10">
                    <ExternalLink size={11} /> Preview
                  </a>
                </div>
              </div>
            ) : (
              <button onClick={() => onPublish(localScan)} disabled={publishing} className="w-full bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm font-bold py-2 rounded-lg transition-colors flex items-center justify-center gap-2">
                <Share2 size={14} /> {publishing ? 'Publishing…' : 'Publish for Investors'}
              </button>
            )}
          </div>
        </div>

        <div className="sticky bottom-0 bg-[#0d1117] border-t border-white/10 p-4 flex gap-3">
          <Link to="/ni43101" className="flex-1 bg-yellow-400 hover:bg-yellow-300 text-black text-sm font-bold py-3 rounded-xl text-center transition-colors">NI 43-101</Link>
          <Link to="/jorc"    className="flex-1 bg-white/10 hover:bg-white/20 text-white text-sm font-bold py-3 rounded-xl text-center transition-colors border border-white/10">JORC Report</Link>
        </div>
      </div>
    </>
  );
};

// ── World Map ─────────────────────────────────────────────────────────────────
const WorldMap = ({ points }) => (
  <MapContainer
    center={[5, 20]}
    zoom={2}
    minZoom={1}
    maxZoom={10}
    style={{ height: '100%', width: '100%', background: '#0a0a14' }}
    zoomControl
    scrollWheelZoom
  >
    <TileLayer
      url="https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}"
      attribution="Imagery © Esri"
      maxZoom={19}
    />
    <TileLayer
      url="https://server.arcgisonline.com/ArcGIS/rest/services/Reference/World_Boundaries_and_Places/MapServer/tile/{z}/{y}/{x}"
      attribution=""
      maxZoom={19}
    />
    {points.map((pt, i) => (
      <CircleMarker
        key={i}
        center={[pt.lat, pt.lng]}
        radius={7}
        pathOptions={{
          color: '#fff',
          fillColor: getMineralColor(pt.mineral),
          fillOpacity: 0.95,
          weight: 1.5,
        }}
      >
        <LeafletTooltip>
          <div style={{ fontSize: 12, lineHeight: 1.5 }}>
            <strong style={{ color: getMineralColor(pt.mineral), textTransform: 'capitalize' }}>{pt.mineral || 'Unknown mineral'}</strong>
            {pt.location_name && <div>{pt.location_name}</div>}
            {pt.confidence != null && <div>Confidence: {pt.confidence.toFixed(1)}%</div>}
          </div>
        </LeafletTooltip>
      </CircleMarker>
    ))}
  </MapContainer>
);

// ── Main Dashboard ─────────────────────────────────────────────────────────────
export default function Dashboard() {
  const navigate = useNavigate();
  const supabase  = window.supabaseClient;

  const [activeTab,     setActiveTab]     = useState('global');
  const [userProfile,   setUserProfile]   = useState({ name: 'Commandant', email: '' });
  const [loading,       setLoading]       = useState(true);

  // ── Global stats ─────────────────────────────────────────────────────────
  const [globalStats,   setGlobalStats]   = useState({
    total_scans: 0, unique_users: 0, minerals_mapped: 0, total_value: 0,
    minerals: {}, points: [], recent: [],
  });
  const [globalLoading, setGlobalLoading] = useState(true);
  const mineralChartRef  = useRef(null);
  const mineralChartInst = useRef(null);

  // ── My Scans state ────────────────────────────────────────────────────────
  const [scanHistory,    setScanHistory]    = useState([]);
  const [usingFallback,  setUsingFallback]  = useState(false);
  const [myStats,        setMyStats]        = useState({ totalScans: 0, topMineral: '—', avgConf: 0, lastActive: '—' });
  const [selectedScan,   setSelectedScan]   = useState(null);
  const [supabaseUserId, setSupabaseUserId] = useState(null);
  const [publishing,     setPublishing]     = useState(false);
  const [publishedTokens, setPublishedTokens] = useState({});
  const [mineralFilter,  setMineralFilter]  = useState('all');
  const [goodDealFilter, setGoodDealFilter] = useState('all');
  const [dateFrom,       setDateFrom]       = useState('');
  const [dateTo,         setDateTo]         = useState('');
  const [minConf,        setMinConf]        = useState(0);
  const [showFilters,    setShowFilters]    = useState(false);
  const timelineRef    = useRef(null);
  const modulesRef     = useRef(null);
  const chartInstances = useRef({ timeline: null, modules: null });

  const uniqueMinerals = useMemo(() => {
    const set = new Set(scanHistory.map(h => (h.mineral || 'unknown').toLowerCase()));
    return Array.from(set).sort();
  }, [scanHistory]);

  const filteredHistory = useMemo(() => scanHistory.filter(s => {
    if (mineralFilter !== 'all' && (s.mineral || 'unknown').toLowerCase() !== mineralFilter) return false;
    if (goodDealFilter === 'yes' && !s.good_deal) return false;
    if (goodDealFilter === 'no'  &&  s.good_deal) return false;
    if (minConf > 0 && parseFloat(s.confidence || 0) < minConf) return false;
    if (dateFrom && s.created_at && s.created_at < dateFrom) return false;
    if (dateTo   && s.created_at && s.created_at.slice(0,10) > dateTo) return false;
    return true;
  }), [scanHistory, mineralFilter, goodDealFilter, minConf, dateFrom, dateTo]);

  const filtersActive = mineralFilter !== 'all' || goodDealFilter !== 'all' || minConf > 0 || dateFrom || dateTo;

  // ── Load global stats ─────────────────────────────────────────────────────
  useEffect(() => {
    fetch(`${API_URL}/api/global_scan_stats`)
      .then(r => r.json())
      .then(data => { setGlobalStats(data); setGlobalLoading(false); })
      .catch(() => setGlobalLoading(false));
  }, []);

  // ── Load user + personal scans ────────────────────────────────────────────
  useEffect(() => {
    const load = async () => {
      if (!supabase) return;
      const { data: { session } } = await supabase.auth.getSession();
      if (!session) { navigate('/login'); return; }
      const user = session.user;

      const { data: profile } = await supabase.from('profiles').select('full_name').eq('id', user.id).maybeSingle();
      setUserProfile({ name: profile?.full_name || user.email.split('@')[0], email: user.email });
      setSupabaseUserId(user.id);

      let history = [];
      let usedFallback = false;
      try {
        const res = await fetch(`${API_URL}/api/scan_history?email=${encodeURIComponent(user.email)}`);
        if (res.ok) { const d = await res.json(); history = Array.isArray(d) ? d : []; }
      } catch (_) {}

      if (history.length === 0) {
        const { data: leg, error } = await supabase.from('search_history').select('*').eq('user_email', user.email).order('created_at', { ascending: false });
        if (!error && leg?.length) { history = leg; usedFallback = true; }
      }

      setScanHistory(history);
      setUsingFallback(usedFallback);
      const tokenMap = {};
      history.forEach(h => { if (h.public_token) tokenMap[h.id] = h.public_token; });
      setPublishedTokens(tokenMap);

      if (history.length > 0 && !usedFallback) {
        const mineralCounts = history.reduce((a, h) => { const m = h.mineral||'unknown'; a[m]=(a[m]||0)+1; return a; }, {});
        const topMineral = Object.keys(mineralCounts).sort((a,b) => mineralCounts[b]-mineralCounts[a])[0] || '—';
        const avgConf = (history.reduce((s,h) => s+parseFloat(h.confidence||0), 0) / history.length).toFixed(1);
        const lastDate = new Date(history[0].created_at).toLocaleDateString('en-US', { day:'numeric', month:'short', year:'numeric' });
        setMyStats({ totalScans: history.length, topMineral, avgConf, lastActive: lastDate });
      } else if (history.length > 0) {
        setMyStats({ totalScans: history.length, topMineral: 'Mixed', avgConf: '—', lastActive: new Date(history[0].created_at).toLocaleDateString() });
      }
      setLoading(false);
    };
    load();
  }, [navigate, supabase]);

  // ── Global mineral donut chart ────────────────────────────────────────────
  useEffect(() => {
    if (globalLoading || activeTab !== 'global') return;
    if (mineralChartInst.current) mineralChartInst.current.destroy();
    const minerals = globalStats.minerals;
    if (!mineralChartRef.current || !Object.keys(minerals).length) return;
    const labels = Object.keys(minerals);
    const values = Object.values(minerals);
    const colors = labels.map(l => getMineralColor(l));
    mineralChartInst.current = new Chart(mineralChartRef.current, {
      type: 'doughnut',
      data: { labels: labels.map(l => l.charAt(0).toUpperCase() + l.slice(1)), datasets: [{ data: values, backgroundColor: colors, borderWidth: 0 }] },
      options: {
        responsive: true, maintainAspectRatio: false, cutout: '70%',
        plugins: { legend: { position: 'right', labels: { color: '#FFF', font: { size: 11 }, boxWidth: 12 } } },
      },
    });
    return () => { if (mineralChartInst.current) mineralChartInst.current.destroy(); };
  }, [globalStats, globalLoading, activeTab]);

  // ── Personal scan charts ──────────────────────────────────────────────────
  useEffect(() => {
    if (loading || scanHistory.length === 0 || activeTab !== 'myScans') return;
    if (chartInstances.current.timeline) chartInstances.current.timeline.destroy();
    if (chartInstances.current.modules)  chartInstances.current.modules.destroy();

    const dates = scanHistory.map(h => new Date(h.created_at).toLocaleDateString('en-US', { day:'numeric', month:'short' })).reverse();
    const dateCounts = dates.reduce((a, d) => { a[d]=(a[d]||0)+1; return a; }, {});

    if (timelineRef.current) {
      chartInstances.current.timeline = new Chart(timelineRef.current, {
        type: 'line',
        data: { labels: Object.keys(dateCounts), datasets: [{ label:'Scans', data: Object.values(dateCounts), borderColor:'#eab308', backgroundColor:'rgba(234,179,8,0.1)', fill:true, tension:0.4, pointBackgroundColor:'#eab308' }] },
        options: { responsive:true, maintainAspectRatio:false, scales:{ y:{beginAtZero:true,ticks:{color:'#9CA3AF'}}, x:{ticks:{color:'#9CA3AF'}} }, plugins:{legend:{display:false}} },
      });
    }
    const mineralCounts = scanHistory.reduce((a,h) => { const m=(h.mineral||'unknown').toLowerCase(); a[m]=(a[m]||0)+1; return a; }, {});
    if (modulesRef.current) {
      const mLabels = Object.keys(mineralCounts);
      chartInstances.current.modules = new Chart(modulesRef.current, {
        type: 'doughnut',
        data: { labels: mLabels.map(l => l.charAt(0).toUpperCase()+l.slice(1)), datasets:[{ data:Object.values(mineralCounts), backgroundColor:mLabels.map(l => getMineralColor(l)), borderWidth:0 }] },
        options: { responsive:true, maintainAspectRatio:false, cutout:'75%', plugins:{legend:{position:'right',labels:{color:'#FFF',font:{size:11}}}} },
      });
    }
  }, [scanHistory, loading, activeTab]);

  // ── Publish handler ───────────────────────────────────────────────────────
  const handlePublish = async (scan) => {
    if (!scan.id || publishing) return;
    setPublishing(true);
    try {
      const res = await fetch(`${API_URL}/api/publish_scan`, {
        method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify({ scan_id: scan.id, user_email: userProfile.email }),
      });
      const data = await res.json();
      if (data.token) {
        setPublishedTokens(prev => ({ ...prev, [scan.id]: data.token }));
        setScanHistory(prev => prev.map(s => s.id === scan.id ? { ...s, published: true, public_token: data.token } : s));
        if (selectedScan?.id === scan.id) setSelectedScan(prev => ({ ...prev, published: true, public_token: data.token }));
        if (supabaseUserId) {
          try {
            const locationLabel = scan.location_name || `${parseFloat(scan.lat||0).toFixed(4)}, ${parseFloat(scan.lng||0).toFixed(4)}`;
            await supabase.from('community_posts').insert({
              user_id: supabaseUserId,
              content: JSON.stringify({ __scan: true, token: data.token, mineral: scan.mineral||'unknown', deposit_type: scan.deposit_type||'', confidence: parseFloat(scan.confidence||0), eci: parseFloat(scan.eci||0), good_deal: !!scan.good_deal, value_usd: parseInt(scan.value_usd||0), location: locationLabel }),
              location_name: locationLabel,
            });
          } catch (_) {}
        }
      }
    } catch (err) { console.error('publish failed', err); }
    finally { setPublishing(false); }
  };

  const greeting = new Date().getHours() < 12 ? 'Good morning' : new Date().getHours() < 18 ? 'Good afternoon' : 'Good evening';

  return (
    <div className="flex min-h-screen bg-black text-white overflow-hidden relative font-sans">
      <div className="fixed top-[-10%] left-[-5%] w-[500px] h-[500px] bg-blue-600/10 rounded-full blur-[150px] pointer-events-none" />
      <div className="fixed bottom-[-10%] right-[-5%] w-[600px] h-[600px] bg-yellow-600/10 rounded-full blur-[150px] pointer-events-none" />

      <AppSidebar active="dashboard" />

      <main className="lg:ml-64 page-main p-6 w-full relative z-10 overflow-y-auto h-screen custom-scrollbar">
        <style>{`
          .custom-scrollbar::-webkit-scrollbar { width: 6px; }
          .custom-scrollbar::-webkit-scrollbar-track { background: transparent; }
          .custom-scrollbar::-webkit-scrollbar-thumb { background: rgba(255,255,255,0.2); border-radius: 10px; }
          .leaflet-container { background: #0a0a14 !important; }
          .leaflet-tooltip { background: #0d1117; border: 1px solid rgba(255,255,255,0.15); color: #fff; border-radius: 8px; padding: 8px 12px; font-size: 12px; }
          .leaflet-tooltip::before { display: none; }
        `}</style>

        {/* Header */}
        <div className="flex items-center justify-between mb-6 flex-wrap gap-4">
          <div>
            <h1 className="text-3xl font-bold tracking-tight">
              {activeTab === 'global'
                ? <><span className="text-yellow-400">Global</span> Intelligence</>
                : <>{greeting}, <span className="text-yellow-400">{userProfile.name}</span></>
              }
            </h1>
            <p className="text-gray-500 text-sm mt-1">
              {activeTab === 'global' ? 'Live scan activity from all prospectors worldwide' : 'Your personal scan history and reports'}
            </p>
          </div>
          <div className="flex items-center gap-3">
            {/* Tab switcher */}
            <div className="flex bg-white/5 border border-white/10 rounded-xl p-1 gap-1">
              {[
                { id: 'global',  label: 'Global',   icon: Globe },
                { id: 'myScans', label: 'My Scans', icon: Layers },
              ].map(({ id, label, icon: Icon }) => (
                <button
                  key={id}
                  onClick={() => setActiveTab(id)}
                  className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-bold transition-all ${
                    activeTab === id
                      ? 'bg-yellow-400 text-black shadow'
                      : 'text-gray-400 hover:text-white'
                  }`}
                >
                  <Icon size={15} /> {label}
                </button>
              ))}
            </div>
            <Link to="/map" className="hidden md:flex bg-yellow-400 hover:bg-yellow-300 text-black px-5 py-2.5 rounded-full font-bold transition-all items-center shadow-lg text-sm gap-2">
              <Zap size={16} /> New Scan
            </Link>
          </div>
        </div>

        {/* ── GLOBAL TAB ─────────────────────────────────────────────────────── */}
        {activeTab === 'global' && (
          <>
            {/* Global metric cards */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
              <MetricCard title="Total Scans"       icon={Activity}    value={globalLoading ? '…' : globalStats.total_scans.toLocaleString()}   subtitle="All users worldwide"          color="text-yellow-400" />
              <MetricCard title="Active Prospectors" icon={Users}       value={globalLoading ? '…' : globalStats.unique_users.toLocaleString()}  subtitle="Unique accounts scanning"     color="text-blue-400"   />
              <MetricCard title="Minerals Mapped"   icon={BarChart3}   value={globalLoading ? '…' : globalStats.minerals_mapped.toLocaleString()} subtitle="Distinct commodities found"  color="text-green-400"  />
              <MetricCard title="Total Value Found" icon={TrendingUp}  value={globalLoading ? '…' : `$${(globalStats.total_value/1e6).toFixed(1)}M`} subtitle="Aggregate estimated value" color="text-purple-400" />
            </div>

            {/* World map */}
            <div className="bg-black border border-white/10 rounded-3xl overflow-hidden mb-6 shadow-2xl" style={{ height: 420 }}>
              {globalLoading ? (
                <div className="h-full flex items-center justify-center text-gray-500 text-sm flex-col gap-3">
                  <div className="animate-spin rounded-full h-8 w-8 border-t-2 border-yellow-400" />
                  Loading scan data…
                </div>
              ) : globalStats.points.length === 0 ? (
                <div className="h-full flex items-center justify-center text-gray-500 text-sm">No scan coordinates available yet.</div>
              ) : (
                <WorldMap points={globalStats.points} />
              )}
              {/* Legend */}
              {!globalLoading && globalStats.points.length > 0 && (
                <div className="absolute bottom-4 left-4 bg-black/80 backdrop-blur-sm border border-white/10 rounded-xl px-3 py-2 z-[1000] flex flex-wrap gap-x-3 gap-y-1 max-w-xs" style={{ position: 'relative' }}>
                  {Object.entries(MINERAL_PALETTE).slice(0, 8).map(([name, color]) => (
                    <div key={name} className="flex items-center gap-1.5">
                      <div className="w-2 h-2 rounded-full flex-shrink-0" style={{ background: color }} />
                      <span className="text-gray-400 text-[10px] capitalize">{name}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Bottom: mineral chart + recent activity */}
            <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
              {/* Mineral breakdown donut */}
              <div className="lg:col-span-2 bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-6 shadow-xl">
                <h3 className="text-base font-bold mb-4 text-gray-200 flex items-center gap-2"><BarChart3 size={16} className="text-yellow-400" /> Mineral Breakdown</h3>
                {globalLoading ? (
                  <div className="h-56 flex items-center justify-center text-gray-500 text-sm">Loading…</div>
                ) : Object.keys(globalStats.minerals).length === 0 ? (
                  <div className="h-56 flex items-center justify-center text-gray-500 text-sm">No data yet.</div>
                ) : (
                  <div className="h-56"><canvas ref={mineralChartRef} /></div>
                )}
              </div>

              {/* Recent activity feed */}
              <div className="lg:col-span-3 bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-6 shadow-xl">
                <h3 className="text-base font-bold mb-4 text-gray-200 flex items-center gap-2"><Radio size={16} className="text-green-400" /> Recent Activity</h3>
                {globalLoading ? (
                  <div className="space-y-3">
                    {[...Array(5)].map((_, i) => <div key={i} className="h-10 bg-white/5 rounded-xl animate-pulse" />)}
                  </div>
                ) : globalStats.recent.length === 0 ? (
                  <div className="text-gray-500 text-sm text-center py-8">No recent scans.</div>
                ) : (
                  <div className="space-y-2 overflow-y-auto max-h-56 custom-scrollbar">
                    {globalStats.recent.map((r, i) => (
                      <div key={i} className="flex items-center justify-between gap-3 py-2.5 border-b border-white/5 last:border-0">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <div className="w-2.5 h-2.5 rounded-full flex-shrink-0" style={{ background: getMineralColor(r.mineral) }} />
                          <div className="min-w-0">
                            <span className="text-white text-xs font-bold capitalize">{r.mineral || 'Unknown'}</span>
                            {r.location_name && <span className="text-gray-500 text-xs ml-2 truncate">{r.location_name}</span>}
                          </div>
                        </div>
                        <div className="flex items-center gap-3 flex-shrink-0">
                          {r.confidence > 0 && (
                            <span className={`text-xs font-bold ${confColor(r.confidence)}`}>{r.confidence.toFixed(0)}%</span>
                          )}
                          {r.value_usd > 0 && (
                            <span className="text-xs text-green-400 font-mono">${(r.value_usd/1e6).toFixed(1)}M</span>
                          )}
                          <span className="text-gray-600 text-[10px] whitespace-nowrap">
                            {r.created_at ? new Date(r.created_at).toLocaleDateString('en-US', { day:'numeric', month:'short' }) : ''}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </>
        )}

        {/* ── MY SCANS TAB ───────────────────────────────────────────────────── */}
        {activeTab === 'myScans' && (
          <>
            {loading ? (
              <div className="flex items-center justify-center py-24 flex-col gap-3">
                <div className="animate-spin rounded-full h-10 w-10 border-t-2 border-yellow-400" />
                <span className="text-gray-500 text-sm">Loading your scans…</span>
              </div>
            ) : (
              <>
                {usingFallback && (
                  <div className="mb-4 text-yellow-500 text-xs bg-yellow-500/10 border border-yellow-500/20 rounded-lg px-4 py-2 inline-block">
                    Showing legacy history — new scans will appear here after your next session.
                  </div>
                )}

                {/* Personal metric cards */}
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
                  <MetricCard title="Total Scans"    icon={Activity}   value={myStats.totalScans}  subtitle="Your recorded scans"         color="text-blue-400"   />
                  <MetricCard title="Top Mineral"    icon={Star}       value={myStats.topMineral}  subtitle="Most scanned commodity"      color="text-yellow-400" />
                  <MetricCard title="Avg Confidence" icon={TrendingUp} value={usingFallback ? '—' : `${myStats.avgConf}%`} subtitle="MCDA confidence average" color="text-green-400"  />
                  <MetricCard title="Last Active"    icon={Clock}      value={myStats.lastActive}  subtitle="Most recent scan"            color="text-gray-300"   />
                </div>

                {/* Personal charts */}
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
                  <div className="lg:col-span-2 bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-6 shadow-xl">
                    <h3 className="text-lg font-bold mb-4 text-gray-200">Activity Timeline</h3>
                    {scanHistory.length > 0
                      ? <div className="h-56"><canvas ref={timelineRef} /></div>
                      : <div className="h-56 flex items-center justify-center text-gray-500 text-sm">No scan history yet.</div>
                    }
                  </div>
                  <div className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-6 shadow-xl">
                    <h3 className="text-lg font-bold mb-4 text-gray-200">Mineral Breakdown</h3>
                    {scanHistory.length > 0
                      ? <div className="h-56"><canvas ref={modulesRef} /></div>
                      : <div className="h-56 flex items-center justify-center text-gray-500 text-sm">No data.</div>
                    }
                  </div>
                </div>

                {/* Scan history table */}
                <div className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-6 shadow-xl mb-10">
                  <div className="flex items-center justify-between mb-4 flex-wrap gap-3">
                    <h3 className="text-xl font-bold text-white flex items-center">
                      <MapPin className="mr-2 text-yellow-400" /> Scan History
                      {scanHistory.length > 0 && (
                        <span className="ml-3 text-sm font-normal text-gray-500">
                          {filteredHistory.length}{filtersActive ? ` of ${scanHistory.length}` : ''} record{filteredHistory.length !== 1 ? 's' : ''}
                        </span>
                      )}
                    </h3>
                    {scanHistory.length > 0 && (
                      <button
                        onClick={() => setShowFilters(f => !f)}
                        className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-bold transition-colors border ${
                          filtersActive ? 'bg-yellow-400/20 text-yellow-400 border-yellow-400/40' : 'bg-white/5 text-gray-400 border-white/10 hover:bg-white/10'
                        }`}
                      >
                        <Filter size={14} /> Filters
                        {filtersActive && <span className="w-2 h-2 rounded-full bg-yellow-400 inline-block" />}
                      </button>
                    )}
                  </div>

                  {showFilters && scanHistory.length > 0 && (
                    <div className="bg-white/3 border border-white/10 rounded-2xl p-4 mb-5 flex flex-wrap gap-4 items-end">
                      <div className="flex flex-col gap-1">
                        <label className="text-gray-500 text-[10px] uppercase tracking-wider font-bold">Mineral</label>
                        <select value={mineralFilter} onChange={e => setMineralFilter(e.target.value)} className="bg-white/10 border border-white/10 rounded-lg px-3 py-2 text-white text-sm focus:outline-none focus:border-yellow-400/50 min-w-[120px]">
                          <option value="all">All</option>
                          {uniqueMinerals.map(m => <option key={m} value={m} className="bg-[#1a1a2e] text-white capitalize">{m.charAt(0).toUpperCase()+m.slice(1)}</option>)}
                        </select>
                      </div>
                      <div className="flex flex-col gap-1">
                        <label className="text-gray-500 text-[10px] uppercase tracking-wider font-bold">Good Deal</label>
                        <div className="flex rounded-lg overflow-hidden border border-white/10">
                          {['all','yes','no'].map(v => (
                            <button key={v} onClick={() => setGoodDealFilter(v)} className={`px-4 py-2 text-sm font-bold transition-colors capitalize ${goodDealFilter===v ? v==='yes'?'bg-green-500/30 text-green-400':v==='no'?'bg-red-500/30 text-red-400':'bg-white/20 text-white' : 'bg-white/5 text-gray-400 hover:bg-white/10'}`}>
                              {v==='all'?'All':v==='yes'?'✓ Yes':'✗ No'}
                            </button>
                          ))}
                        </div>
                      </div>
                      <div className="flex flex-col gap-1">
                        <label className="text-gray-500 text-[10px] uppercase tracking-wider font-bold">Min Confidence: {minConf}%</label>
                        <input type="range" min={0} max={100} step={5} value={minConf} onChange={e => setMinConf(Number(e.target.value))} className="w-32 accent-yellow-400" />
                      </div>
                      <div className="flex flex-col gap-1">
                        <label className="text-gray-500 text-[10px] uppercase tracking-wider font-bold">From</label>
                        <input type="date" value={dateFrom} onChange={e => setDateFrom(e.target.value)} className="bg-white/10 border border-white/10 rounded-lg px-3 py-2 text-white text-sm focus:outline-none focus:border-yellow-400/50 [color-scheme:dark]" />
                      </div>
                      <div className="flex flex-col gap-1">
                        <label className="text-gray-500 text-[10px] uppercase tracking-wider font-bold">To</label>
                        <input type="date" value={dateTo} onChange={e => setDateTo(e.target.value)} className="bg-white/10 border border-white/10 rounded-lg px-3 py-2 text-white text-sm focus:outline-none focus:border-yellow-400/50 [color-scheme:dark]" />
                      </div>
                      {filtersActive && (
                        <button onClick={() => { setMineralFilter('all'); setGoodDealFilter('all'); setMinConf(0); setDateFrom(''); setDateTo(''); }} className="px-4 py-2 rounded-lg bg-white/5 hover:bg-white/15 text-gray-400 hover:text-white text-sm font-bold transition-colors border border-white/10 flex items-center gap-2">
                          <X size={13} /> Clear
                        </button>
                      )}
                    </div>
                  )}

                  {scanHistory.length === 0 ? (
                    <div className="text-center py-16">
                      <MapPin className="mx-auto text-yellow-400/40 mb-4" size={48} />
                      <p className="text-gray-400 text-lg mb-2">No scans yet</p>
                      <p className="text-gray-600 text-sm mb-6">Go to Smart Grid to run your first mineral analysis.</p>
                      <Link to="/map" className="inline-flex items-center bg-yellow-400 hover:bg-yellow-300 text-black px-6 py-3 rounded-full font-bold transition-all">
                        <Globe className="mr-2" size={16} /> Open Smart Grid
                      </Link>
                    </div>
                  ) : filteredHistory.length === 0 ? (
                    <div className="text-center py-12">
                      <Filter className="mx-auto text-gray-600 mb-3" size={36} />
                      <p className="text-gray-400 text-base mb-1">No records match these filters</p>
                      <button onClick={() => { setMineralFilter('all'); setGoodDealFilter('all'); setMinConf(0); setDateFrom(''); setDateTo(''); }} className="text-yellow-400 text-sm underline mt-2">Clear filters</button>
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
                            <th className="pb-4 pr-4">Status</th>
                            <th className="pb-4">Actions</th>
                          </tr>
                        </thead>
                        <tbody className="text-gray-200 text-sm">
                          {filteredHistory.map((scan, idx) => {
                            const conf  = parseFloat(scan.confidence || 0);
                            const eci   = parseFloat(scan.eci || 0);
                            const token = publishedTokens[scan.id] || scan.public_token;
                            const locationLabel = scan.location_name || `${parseFloat(scan.lat||0).toFixed(4)}, ${parseFloat(scan.lng||0).toFixed(4)}`;
                            const dateStr = scan.created_at ? new Date(scan.created_at).toLocaleDateString('en-US', { day:'numeric', month:'short', year:'numeric' }) : '—';
                            const st = scan.report_status || 'draft';
                            const ss = STATUS_STYLES[st] || STATUS_STYLES.draft;

                            return (
                              <tr key={scan.id||idx} className="border-b border-white/5 hover:bg-white/5 transition-colors">
                                <td className="py-4 pl-2 pr-4 text-gray-400 whitespace-nowrap">{dateStr}</td>
                                <td className="py-4 pr-4 max-w-[140px] truncate font-mono text-xs text-gray-300">{locationLabel}</td>
                                <td className="py-4 pr-4">
                                  <span className="px-2 py-1 rounded text-[10px] font-black tracking-widest bg-yellow-400/10 text-yellow-400 border border-yellow-400/20 capitalize">{scan.mineral||'unknown'}</span>
                                  {scan.deposit_type && <span className="ml-1 px-1.5 py-0.5 rounded text-[9px] text-gray-400 bg-white/5 border border-white/10 capitalize">{scan.deposit_type}</span>}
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
                                  {parseInt(scan.value_usd||0) > 0 ? `$${parseInt(scan.value_usd).toLocaleString()}` : <span className="text-gray-600">—</span>}
                                </td>
                                <td className="py-4 pr-4">
                                  <div className="flex flex-col gap-1">
                                    <span className={`px-2 py-0.5 rounded text-[9px] font-black border whitespace-nowrap ${ss.bg} ${ss.text} ${ss.border}`}>{ss.label}</span>
                                    {token
                                      ? <span className="px-2 py-1 rounded-full bg-blue-500/15 text-blue-400 text-[9px] font-black border border-blue-500/30 whitespace-nowrap">Published</span>
                                      : <span className="text-gray-600 text-[10px]">Private</span>
                                    }
                                    {scan.blockchain_hash && <span className="font-mono text-[8px] text-blue-400/60 truncate max-w-[80px]" title={scan.blockchain_hash}>{scan.blockchain_hash.slice(0,8)}…</span>}
                                    {(scan.signatures||[]).length > 0 && <span className="text-[9px] text-purple-400">{(scan.signatures||[]).length} sig{(scan.signatures||[]).length!==1?'s':''}</span>}
                                  </div>
                                </td>
                                <td className="py-4">
                                  <div className="flex items-center gap-2">
                                    <button onClick={() => setSelectedScan(scan)} className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-white/10 hover:bg-white/20 text-white text-xs font-bold transition-colors border border-white/10">
                                      View <ChevronRight size={12} />
                                    </button>
                                    {token
                                      ? <CopyLinkButton token={token} />
                                      : (
                                        <button onClick={() => handlePublish(scan)} disabled={publishing} className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-blue-600/20 hover:bg-blue-600/40 text-blue-400 text-xs font-bold transition-colors border border-blue-600/30 disabled:opacity-50 whitespace-nowrap">
                                          <Share2 size={11} /> Publish
                                        </button>
                                      )
                                    }
                                  </div>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                      {scanHistory.length >= 100 && <p className="text-center text-gray-500 mt-4 text-sm">Showing 100 most recent scans.</p>}
                    </div>
                  )}
                </div>
              </>
            )}
          </>
        )}
      </main>

      {selectedScan && (
        <ScanDrawer
          scan={selectedScan}
          onClose={() => setSelectedScan(null)}
          publishedToken={publishedTokens[selectedScan.id] || selectedScan.public_token}
          onPublish={handlePublish}
          publishing={publishing}
          currentUserEmail={userProfile.email}
          onScanUpdate={(updated) => {
            setScanHistory(prev => prev.map(s => s.id === updated.id ? { ...s, ...updated } : s));
            setSelectedScan(updated);
          }}
        />
      )}
    </div>
  );
}
