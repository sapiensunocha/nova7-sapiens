import React, { useState, useEffect, useRef, useMemo } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { MapPin, Activity, Clock, Layers, Globe, X, ChevronRight, TrendingUp, Star, Filter, Share2, Copy, Check, ExternalLink, ShieldCheck, Users, PenLine, Link2 } from 'lucide-react';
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

const API_URL_DASH = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';

const STATUS_STYLES = {
  draft:               { label: 'Draft',               bg: 'bg-gray-500/20', text: 'text-gray-400',   border: 'border-gray-500/30' },
  pending_signatures:  { label: 'Pending Signatures',  bg: 'bg-amber-500/20', text: 'text-amber-400', border: 'border-amber-500/30' },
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

  const signatures  = localScan.signatures  || [];
  const reportStatus = localScan.report_status || 'draft';
  const statusStyle  = STATUS_STYLES[reportStatus] || STATUS_STYLES.draft;
  const alreadySigned = currentUserEmail && signatures.some(s => s.signer_email === currentUserEmail);

  const handleRequestSignatures = async () => {
    setSigBusy(true);
    try {
      const res = await fetch(`${API_URL_DASH}/api/request_signatures`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scan_id: localScan.id, required_signatures: reqSigCount }),
      });
      const data = await res.json();
      if (data.updated) {
        const updated = { ...localScan, report_status: 'pending_signatures', required_signatures: reqSigCount };
        setLocalScan(updated);
        onScanUpdate?.(updated);
        setShowSigRequest(false);
      }
    } catch(e) { console.error(e); } finally { setSigBusy(false); }
  };

  const handleSign = async () => {
    if (!currentUserEmail) return;
    setSigBusy(true);
    try {
      const res = await fetch(`${API_URL_DASH}/api/sign_report`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scan_id: localScan.id, signer_email: currentUserEmail, signer_name: currentUserEmail.split('@')[0], note: sigNote }),
      });
      const data = await res.json();
      if (data.signed) {
        const newSig = { signer_email: currentUserEmail, signer_name: currentUserEmail.split('@')[0], note: sigNote, signed_at: new Date().toISOString(), sig_hash: data.sig_hash };
        const updated = { ...localScan, report_status: data.status, signatures: [...signatures, newSig] };
        setLocalScan(updated);
        onScanUpdate?.(updated);
        setSigNote('');
      }
    } catch(e) { console.error(e); } finally { setSigBusy(false); }
  };
  const token = publishedToken || scan.public_token;
  const locationLabel = scan.location_name
    ? scan.location_name
    : `${parseFloat(scan.lat).toFixed(4)}, ${parseFloat(scan.lng).toFixed(4)}`;

  const dateStr = scan.created_at
    ? new Date(scan.created_at).toLocaleString('en-US', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' })
    : '—';

  const mapLink = `/map?lat=${scan.lat}&lng=${scan.lng}`;

  return (
    <>
      <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-40" onClick={onClose} />
      <div className="fixed top-0 right-0 h-full w-full max-w-[480px] bg-[#0d1117] border-l border-white/10 z-50 overflow-y-auto flex flex-col shadow-2xl">

        {/* Header */}
        <div className="sticky top-0 bg-[#0d1117] border-b border-white/10 p-6 flex items-start justify-between z-10">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <span className="text-yellow-400 font-black text-lg capitalize">{scan.mineral}</span>
              <span className="text-gray-500 text-sm">·</span>
              <span className="text-gray-400 text-sm capitalize">{scan.deposit_type}</span>
              {(scan.published || token) && (
                <span className="px-2 py-0.5 rounded-full bg-blue-500/20 text-blue-400 text-[9px] font-black border border-blue-500/30 uppercase tracking-wider">Published</span>
              )}
            </div>
            <p className="text-gray-300 text-sm">{locationLabel}</p>
            <p className="text-gray-500 text-xs mt-1">{dateStr}</p>
          </div>
          <div className="flex items-center gap-3 mt-1">
            {scan.good_deal
              ? <span className="px-3 py-1 rounded-full bg-green-500/20 text-green-400 text-xs font-black border border-green-500/40">✓ GOOD DEAL</span>
              : <span className="px-3 py-1 rounded-full bg-red-500/20 text-red-400 text-xs font-black border border-red-500/40">✗ PASS</span>
            }
            <button onClick={onClose} className="text-gray-500 hover:text-white transition-colors"><X size={20} /></button>
          </div>
        </div>

        <div className="flex-1 p-6 space-y-6">

          {/* Key metrics */}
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

          {/* Spectral */}
          <div>
            <h4 className="text-gray-400 text-xs uppercase tracking-wider font-bold mb-3">Spectral Indicators</h4>
            {[
              { label: 'Iron Oxide Index',     value: scan.iron_index },
              { label: 'Silicification',        value: scan.silica_index },
              { label: 'Structure Complexity',  value: scan.structure_index },
            ].map(({ label, value }) => {
              const pct = Math.min(100, Math.round(parseFloat(value || 0) * 100));
              return (
                <div key={label} className="mb-3">
                  <div className="flex justify-between text-xs text-gray-400 mb-1">
                    <span>{label}</span><span>{parseFloat(value || 0).toFixed(3)}</span>
                  </div>
                  <div className="h-2 bg-white/10 rounded-full overflow-hidden">
                    <div className="h-full bg-yellow-400 rounded-full transition-all" style={{ width: `${pct}%` }} />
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

          {/* Concession name */}
          {localScan.concession_name && (
            <div className="flex items-center gap-2 text-xs text-amber-400 font-bold bg-amber-400/10 border border-amber-400/20 rounded-lg px-3 py-2">
              <i className="fas fa-draw-polygon"></i> Concession: {localScan.concession_name}
            </div>
          )}

          {/* Blockchain fingerprint */}
          {localScan.blockchain_hash && (
            <div className="bg-white/5 border border-white/10 rounded-xl p-4">
              <h4 className="text-gray-400 text-xs uppercase tracking-wider font-bold mb-2 flex items-center gap-2">
                <ShieldCheck size={12} className="text-blue-400"/> Blockchain Fingerprint
              </h4>
              <div className="font-mono text-[10px] text-blue-300 break-all bg-black/40 rounded-lg p-2 mb-2 select-all">{localScan.blockchain_hash}</div>
              <div className="flex items-center justify-between">
                <span className={`text-[10px] font-black px-2 py-0.5 rounded-full border ${statusStyle.bg} ${statusStyle.text} ${statusStyle.border}`}>{statusStyle.label}</span>
                <button onClick={() => { navigator.clipboard.writeText(localScan.blockchain_hash); }} className="text-[10px] text-gray-500 hover:text-blue-400 transition flex items-center gap-1"><Copy size={10}/> Copy Hash</button>
              </div>
            </div>
          )}

          {/* Signatures */}
          <div className="border border-white/10 rounded-xl p-4">
            <h4 className="text-gray-300 text-xs uppercase tracking-wider font-bold mb-3 flex items-center gap-2">
              <PenLine size={12} className="text-purple-400"/> Report Signatures
            </h4>

            {signatures.length > 0 && (
              <div className="space-y-2 mb-3">
                {signatures.map((s, i) => (
                  <div key={i} className="bg-white/5 rounded-lg p-2.5 flex items-start gap-2">
                    <div className="w-6 h-6 rounded-full bg-purple-500/30 flex items-center justify-center text-purple-300 text-[10px] font-black flex-shrink-0">{(s.signer_name||'?')[0].toUpperCase()}</div>
                    <div className="min-w-0">
                      <div className="text-white text-xs font-bold truncate">{s.signer_name || s.signer_email}</div>
                      <div className="text-gray-500 text-[10px]">{new Date(s.signed_at).toLocaleString('en-US', { day:'numeric', month:'short', hour:'2-digit', minute:'2-digit' })}</div>
                      {s.note && <div className="text-gray-400 text-[10px] italic mt-0.5">"{s.note}"</div>}
                      <div className="font-mono text-[9px] text-blue-400/60 truncate mt-0.5">{s.sig_hash?.slice(0,24)}…</div>
                    </div>
                    <Check size={12} className="text-green-400 flex-shrink-0 mt-0.5"/>
                  </div>
                ))}
              </div>
            )}

            {reportStatus === 'draft' && !showSigRequest && (
              <button onClick={() => setShowSigRequest(true)} className="w-full text-xs font-bold py-2 rounded-lg bg-purple-600/20 text-purple-400 border border-purple-500/30 hover:bg-purple-600/40 transition flex items-center justify-center gap-2">
                <Users size={12}/> Request Peer Signatures Before Publishing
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
                <input value={sigNote} onChange={e => setSigNote(e.target.value)} placeholder="Optional note for your signature…" className="w-full bg-white/5 border border-white/10 text-white text-xs rounded-lg px-3 py-2 outline-none focus:border-purple-500 transition placeholder-gray-600"/>
                <button onClick={handleSign} disabled={sigBusy} className="w-full py-2 rounded-lg bg-purple-600 text-white text-xs font-black hover:bg-purple-500 disabled:opacity-50 transition flex items-center justify-center gap-2">
                  <PenLine size={12}/> {sigBusy ? 'Signing…' : 'Sign This Report'}
                </button>
              </div>
            )}
            {alreadySigned && <p className="text-green-400 text-xs font-bold mt-2 flex items-center gap-1"><Check size={11}/> You have signed this report</p>}
            {localScan.required_signatures > 0 && (
              <p className="text-gray-500 text-[10px] mt-2">{signatures.length}/{localScan.required_signatures} signatures collected</p>
            )}
          </div>

          {/* Publish section */}
          <div className="border border-white/10 rounded-xl p-4">
            <h4 className="text-gray-300 text-xs uppercase tracking-wider font-bold mb-2 flex items-center gap-2">
              <Share2 size={12} /> Capital Raising — Public Link
            </h4>
            <p className="text-gray-500 text-xs mb-3">Publish this scan to generate a shareable investor page. No login required to view.</p>
            {token ? (
              <div className="space-y-2">
                <div className="bg-white/5 rounded-lg px-3 py-2 text-xs text-blue-300 font-mono truncate">
                  {window.location.origin}/public/scan/{token}
                </div>
                <div className="flex gap-2">
                  <CopyLinkButton token={token} />
                  <a
                    href={`/public/scan/${token}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-white/10 hover:bg-white/20 text-white text-xs font-bold transition-colors border border-white/10"
                  >
                    <ExternalLink size={11} /> Preview
                  </a>
                </div>
              </div>
            ) : (
              <button
                onClick={() => onPublish(scan)}
                disabled={publishing}
                className="w-full bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm font-bold py-2 rounded-lg transition-colors flex items-center justify-center gap-2"
              >
                <Share2 size={14} />
                {publishing ? 'Publishing…' : 'Publish for Investors'}
              </button>
            )}
          </div>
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

// ── Main Dashboard ─────────────────────────────────────────────────────────────
export default function Dashboard() {
  const navigate = useNavigate();
  const supabase  = window.supabaseClient;

  const [loading,       setLoading]       = useState(true);
  const [userProfile,   setUserProfile]   = useState({ name: 'Commandant', email: '' });
  const [scanHistory,   setScanHistory]   = useState([]);
  const [usingFallback, setUsingFallback] = useState(false);
  const [stats,         setStats]         = useState({ totalScans: 0, topMineral: '—', avgConf: 0, lastActive: '—' });
  const [selectedScan,  setSelectedScan]  = useState(null);

  // Publish state
  const [supabaseUserId,  setSupabaseUserId]  = useState(null);
  const [publishing,      setPublishing]      = useState(false);
  const [publishedTokens, setPublishedTokens] = useState({}); // { scanId: token }

  // Filters
  const [mineralFilter,  setMineralFilter]  = useState('all');
  const [goodDealFilter, setGoodDealFilter] = useState('all');
  const [dateFrom,       setDateFrom]       = useState('');
  const [dateTo,         setDateTo]         = useState('');
  const [minConf,        setMinConf]        = useState(0);
  const [showFilters,    setShowFilters]    = useState(false);

  const timelineRef    = useRef(null);
  const modulesRef     = useRef(null);
  const chartInstances = useRef({ timeline: null, modules: null });

  // ── Unique minerals for filter dropdown ──────────────────────────────────
  const uniqueMinerals = useMemo(() => {
    const set = new Set(scanHistory.map(h => (h.mineral || 'unknown').toLowerCase()));
    return Array.from(set).sort();
  }, [scanHistory]);

  // ── Filtered history ─────────────────────────────────────────────────────
  const filteredHistory = useMemo(() => {
    return scanHistory.filter(s => {
      if (mineralFilter !== 'all' && (s.mineral || 'unknown').toLowerCase() !== mineralFilter) return false;
      if (goodDealFilter === 'yes' && !s.good_deal) return false;
      if (goodDealFilter === 'no'  &&  s.good_deal) return false;
      if (minConf > 0 && parseFloat(s.confidence || 0) < minConf) return false;
      if (dateFrom && s.created_at && s.created_at < dateFrom) return false;
      if (dateTo   && s.created_at && s.created_at.slice(0,10) > dateTo) return false;
      return true;
    });
  }, [scanHistory, mineralFilter, goodDealFilter, minConf, dateFrom, dateTo]);

  const filtersActive = mineralFilter !== 'all' || goodDealFilter !== 'all' || minConf > 0 || dateFrom || dateTo;

  // ── Data load ─────────────────────────────────────────────────────────────
  useEffect(() => {
    const load = async () => {
      if (!supabase) return;
      const { data: { session } } = await supabase.auth.getSession();
      if (!session) { navigate('/login'); return; }

      const user = session.user;

      const { data: profile } = await supabase
        .from('profiles')
        .select('full_name')
        .eq('id', user.id)
        .maybeSingle();

      setUserProfile({ name: profile?.full_name || user.email.split('@')[0], email: user.email });
      setSupabaseUserId(user.id);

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

      // Seed publishedTokens from existing published records
      const tokenMap = {};
      history.forEach(h => { if (h.public_token) tokenMap[h.id] = h.public_token; });
      setPublishedTokens(tokenMap);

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

  // ── Charts ────────────────────────────────────────────────────────────────
  useEffect(() => {
    if (loading || scanHistory.length === 0) return;
    if (chartInstances.current.timeline) chartInstances.current.timeline.destroy();
    if (chartInstances.current.modules)  chartInstances.current.modules.destroy();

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

  // ── Publish handler ───────────────────────────────────────────────────────
  const handlePublish = async (scan) => {
    if (!scan.id || publishing) return;
    setPublishing(true);
    try {
      const res = await fetch(`${API_URL}/api/publish_scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scan_id: scan.id, user_email: userProfile.email }),
      });
      const data = await res.json();
      if (data.token) {
        setPublishedTokens(prev => ({ ...prev, [scan.id]: data.token }));
        setScanHistory(prev => prev.map(s =>
          s.id === scan.id ? { ...s, published: true, public_token: data.token } : s
        ));
        if (selectedScan && selectedScan.id === scan.id) {
          setSelectedScan(prev => ({ ...prev, published: true, public_token: data.token }));
        }

        // Auto-post to Community feed
        if (supabaseUserId) {
          try {
            const locationLabel = scan.location_name
              || `${parseFloat(scan.lat || 0).toFixed(4)}, ${parseFloat(scan.lng || 0).toFixed(4)}`;
            const scanPostPayload = JSON.stringify({
              __scan: true,
              token: data.token,
              mineral: scan.mineral || 'unknown',
              deposit_type: scan.deposit_type || '',
              confidence: parseFloat(scan.confidence || 0),
              eci: parseFloat(scan.eci || 0),
              good_deal: !!scan.good_deal,
              value_usd: parseInt(scan.value_usd || 0),
              location: locationLabel,
            });
            await supabase.from('community_posts').insert({
              user_id: supabaseUserId,
              content: scanPostPayload,
              location_name: locationLabel,
            });
          } catch (communityErr) {
            console.warn('Community post (non-critical):', communityErr);
          }
        }
      }
    } catch (err) {
      console.error('publish failed', err);
    } finally {
      setPublishing(false);
    }
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-black flex flex-col items-center justify-center text-yellow-400 font-bold">
        <div className="animate-spin rounded-full h-12 w-12 border-t-2 border-b-2 border-yellow-400 mb-4"></div>
        Loading dashboard...
      </div>
    );
  }

  const greeting = new Date().getHours() < 12 ? 'Good morning' : new Date().getHours() < 18 ? 'Good afternoon' : 'Good evening';

  return (
    <div className="flex min-h-screen bg-black text-white overflow-hidden relative font-sans">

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

        {/* Stats */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
          <MetricCard title="Total Scans"    icon={Activity}   value={stats.totalScans}  subtitle="Recorded in scan_records"   color="text-blue-400"   />
          <MetricCard title="Top Mineral"    icon={Star}       value={stats.topMineral}  subtitle="Most scanned commodity"     color="text-yellow-400" />
          <MetricCard title="Avg Confidence" icon={TrendingUp} value={usingFallback ? '—' : `${stats.avgConf}%`} subtitle="MCDA confidence average" color="text-green-400"  />
          <MetricCard title="Last Active"    icon={Clock}      value={stats.lastActive}  subtitle="Most recent scan"           color="text-gray-300"   />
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
          {/* Table header row */}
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
                  filtersActive
                    ? 'bg-yellow-400/20 text-yellow-400 border-yellow-400/40'
                    : 'bg-white/5 text-gray-400 border-white/10 hover:bg-white/10'
                }`}
              >
                <Filter size={14} />
                Filters
                {filtersActive && <span className="w-2 h-2 rounded-full bg-yellow-400 inline-block"></span>}
              </button>
            )}
          </div>

          {/* Filter bar */}
          {showFilters && scanHistory.length > 0 && (
            <div className="bg-white/3 border border-white/10 rounded-2xl p-4 mb-5 flex flex-wrap gap-4 items-end">
              {/* Mineral */}
              <div className="flex flex-col gap-1">
                <label className="text-gray-500 text-[10px] uppercase tracking-wider font-bold">Mineral</label>
                <select
                  value={mineralFilter}
                  onChange={e => setMineralFilter(e.target.value)}
                  className="bg-white/10 border border-white/10 rounded-lg px-3 py-2 text-white text-sm focus:outline-none focus:border-yellow-400/50 min-w-[120px]"
                >
                  <option value="all">All</option>
                  {uniqueMinerals.map(m => (
                    <option key={m} value={m} className="bg-[#1a1a2e] text-white capitalize">{m.charAt(0).toUpperCase() + m.slice(1)}</option>
                  ))}
                </select>
              </div>

              {/* Good Deal */}
              <div className="flex flex-col gap-1">
                <label className="text-gray-500 text-[10px] uppercase tracking-wider font-bold">Good Deal</label>
                <div className="flex rounded-lg overflow-hidden border border-white/10">
                  {['all','yes','no'].map(v => (
                    <button
                      key={v}
                      onClick={() => setGoodDealFilter(v)}
                      className={`px-4 py-2 text-sm font-bold transition-colors capitalize ${
                        goodDealFilter === v
                          ? v === 'yes' ? 'bg-green-500/30 text-green-400' : v === 'no' ? 'bg-red-500/30 text-red-400' : 'bg-white/20 text-white'
                          : 'bg-white/5 text-gray-400 hover:bg-white/10'
                      }`}
                    >
                      {v === 'all' ? 'All' : v === 'yes' ? '✓ Yes' : '✗ No'}
                    </button>
                  ))}
                </div>
              </div>

              {/* Min Confidence */}
              <div className="flex flex-col gap-1">
                <label className="text-gray-500 text-[10px] uppercase tracking-wider font-bold">Min Confidence: {minConf}%</label>
                <input
                  type="range" min={0} max={100} step={5}
                  value={minConf}
                  onChange={e => setMinConf(Number(e.target.value))}
                  className="w-32 accent-yellow-400"
                />
              </div>

              {/* Date From */}
              <div className="flex flex-col gap-1">
                <label className="text-gray-500 text-[10px] uppercase tracking-wider font-bold">From</label>
                <input
                  type="date"
                  value={dateFrom}
                  onChange={e => setDateFrom(e.target.value)}
                  className="bg-white/10 border border-white/10 rounded-lg px-3 py-2 text-white text-sm focus:outline-none focus:border-yellow-400/50 [color-scheme:dark]"
                />
              </div>

              {/* Date To */}
              <div className="flex flex-col gap-1">
                <label className="text-gray-500 text-[10px] uppercase tracking-wider font-bold">To</label>
                <input
                  type="date"
                  value={dateTo}
                  onChange={e => setDateTo(e.target.value)}
                  className="bg-white/10 border border-white/10 rounded-lg px-3 py-2 text-white text-sm focus:outline-none focus:border-yellow-400/50 [color-scheme:dark]"
                />
              </div>

              {/* Clear */}
              {filtersActive && (
                <button
                  onClick={() => { setMineralFilter('all'); setGoodDealFilter('all'); setMinConf(0); setDateFrom(''); setDateTo(''); }}
                  className="px-4 py-2 rounded-lg bg-white/5 hover:bg-white/15 text-gray-400 hover:text-white text-sm font-bold transition-colors border border-white/10 flex items-center gap-2"
                >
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
              <button
                onClick={() => { setMineralFilter('all'); setGoodDealFilter('all'); setMinConf(0); setDateFrom(''); setDateTo(''); }}
                className="text-yellow-400 text-sm underline mt-2"
              >Clear filters</button>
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
                    const conf = parseFloat(scan.confidence || 0);
                    const eci  = parseFloat(scan.eci || 0);
                    const token = publishedTokens[scan.id] || scan.public_token;
                    const locationLabel = scan.location_name
                      ? scan.location_name
                      : `${parseFloat(scan.lat || 0).toFixed(4)}, ${parseFloat(scan.lng || 0).toFixed(4)}`;
                    const dateStr = scan.created_at
                      ? new Date(scan.created_at).toLocaleDateString('en-US', { day: 'numeric', month: 'short', year: 'numeric' })
                      : '—';

                    return (
                      <tr key={scan.id || idx} className="border-b border-white/5 hover:bg-white/5 transition-colors">
                        <td className="py-4 pl-2 pr-4 text-gray-400 whitespace-nowrap">{dateStr}</td>
                        <td className="py-4 pr-4 max-w-[140px] truncate font-mono text-xs text-gray-300">{locationLabel}</td>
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
                        <td className="py-4 pr-4">
                          {token
                            ? <span className="px-2 py-1 rounded-full bg-blue-500/15 text-blue-400 text-[9px] font-black border border-blue-500/30 whitespace-nowrap">Published</span>
                            : <span className="text-gray-600 text-[10px]">Private</span>
                          }
                        </td>
                        <td className="py-4 pr-4">
                          {(() => {
                            const st = scan.report_status || 'draft';
                            const s = STATUS_STYLES[st] || STATUS_STYLES.draft;
                            return (
                              <div className="flex flex-col gap-1">
                                <span className={`px-2 py-0.5 rounded text-[9px] font-black border whitespace-nowrap ${s.bg} ${s.text} ${s.border}`}>{s.label}</span>
                                {scan.blockchain_hash && <span className="font-mono text-[8px] text-blue-400/60 truncate max-w-[80px]" title={scan.blockchain_hash}>{scan.blockchain_hash.slice(0,8)}…</span>}
                                {(scan.signatures||[]).length > 0 && <span className="text-[9px] text-purple-400">{(scan.signatures||[]).length} sig{(scan.signatures||[]).length!==1?'s':''}</span>}
                              </div>
                            );
                          })()}
                        </td>
                        <td className="py-4">
                          <div className="flex items-center gap-2">
                            <button
                              onClick={() => setSelectedScan(scan)}
                              className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-white/10 hover:bg-white/20 text-white text-xs font-bold transition-colors border border-white/10"
                            >
                              View <ChevronRight size={12} />
                            </button>
                            {token
                              ? <CopyLinkButton token={token} />
                              : (
                                <button
                                  onClick={() => handlePublish(scan)}
                                  disabled={publishing}
                                  className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-blue-600/20 hover:bg-blue-600/40 text-blue-400 text-xs font-bold transition-colors border border-blue-600/30 disabled:opacity-50 whitespace-nowrap"
                                  title="Publish for investors"
                                >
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
              {scanHistory.length >= 100 && (
                <p className="text-center text-gray-500 mt-4 text-sm">Showing 100 most recent scans.</p>
              )}
            </div>
          )}
        </div>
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
