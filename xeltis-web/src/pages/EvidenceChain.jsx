import React, { useState, useEffect } from 'react';
import {
  ShieldCheck, ShieldAlert, RefreshCw, Download, Filter, AlertTriangle, CheckCircle,
  Clock, Hash, User, Zap
} from 'lucide-react';
import AppSidebar from '../components/AppSidebar';

const API_BASE = import.meta.env.VITE_API_URL || 'https://nova7-backend-382117221028.us-central1.run.app';

const ACTION_COLORS = {
  collect:  'bg-blue-500/20 text-blue-400 border-blue-500/30',
  submit:   'bg-purple-500/20 text-purple-400 border-purple-500/30',
  receive:  'bg-cyan-500/20 text-cyan-400 border-cyan-500/30',
  analyse:  'bg-orange-500/20 text-orange-400 border-orange-500/30',
  certify:  'bg-emerald-500/20 text-emerald-400 border-emerald-500/30',
  reject:   'bg-red-500/20 text-red-400 border-red-500/30',
  transfer: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
};

function truncate(str, n = 8) {
  if (!str) return '—';
  return str.length <= n ? str : str.slice(0, n) + '…';
}

function escapeCSV(val) {
  if (val == null) return '';
  const s = String(val);
  if (s.includes(',') || s.includes('"') || s.includes('\n')) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

function downloadCSV(rows) {
  if (!rows.length) return;
  const headers = ['timestamp', 'action', 'sample_id', 'signer', 'entry_hash', 'fabric_tx_id', 'fabric_block'];
  const csv = [
    headers.join(','),
    ...rows.map(r => headers.map(h => escapeCSV(r[h] ?? r[h.replace('fabric_', '')])).join(',')),
  ].join('\n');
  const blob = new Blob([csv], { type: 'text/csv' });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href = url; a.download = 'evidence_chain.csv'; a.click();
  URL.revokeObjectURL(url);
}

export default function EvidenceChain() {
  const [projectId, setProjectId]   = useState('');
  const [inputId, setInputId]       = useState('');
  const [entries, setEntries]       = useState([]);
  const [verified, setVerified]     = useState(null); // null = not checked
  const [loading, setLoading]       = useState(false);
  const [verifying, setVerifying]   = useState(false);
  const [error, setError]           = useState('');

  // Filters
  const [filterSample, setFilterSample] = useState('');
  const [filterAction, setFilterAction] = useState('');
  const [filterFrom,   setFilterFrom]   = useState('');
  const [filterTo,     setFilterTo]     = useState('');

  const loadChain = async () => {
    if (!inputId.trim()) return;
    setLoading(true); setError(''); setVerified(null);
    try {
      const res = await fetch(`${API_BASE}/api/chain/project/${inputId.trim()}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setProjectId(inputId.trim());
      setEntries(data.entries || data.chain || []);
    } catch (e) {
      setError('Failed to load chain: ' + e.message);
    } finally {
      setLoading(false);
    }
  };

  const verifyChain = async () => {
    if (!projectId) return;
    setVerifying(true);
    try {
      const res = await fetch(`${API_BASE}/api/chain/verify/${projectId}`);
      if (!res.ok) { setVerified(false); return; }
      const data = await res.json();
      setVerified(data.verified !== false && data.status !== 'tampered');
    } catch {
      setVerified(false);
    } finally {
      setVerifying(false);
    }
  };

  const filteredEntries = entries.filter(e => {
    if (filterSample && !String(e.sample_id || '').toLowerCase().includes(filterSample.toLowerCase())) return false;
    if (filterAction && e.action !== filterAction) return false;
    if (filterFrom && new Date(e.timestamp) < new Date(filterFrom)) return false;
    if (filterTo   && new Date(e.timestamp) > new Date(filterTo + 'T23:59:59')) return false;
    return true;
  });

  const uniqueActions = [...new Set(entries.map(e => e.action).filter(Boolean))];

  return (
    <div className="flex h-screen bg-black text-white overflow-hidden">
      <AppSidebar active="chain" />

      <div className="flex-1 flex flex-col lg:ml-64 overflow-hidden">
        {/* Top bar */}
        <div className="shrink-0 px-4 pt-16 pb-3 lg:pt-4 border-b border-white/10 bg-gray-950">
          <div className="flex items-center justify-between gap-3 flex-wrap">
            <div>
              <h1 className="text-lg font-bold text-yellow-400">Evidence Chain</h1>
              <p className="text-xs text-gray-400">SHA-256 hash-linked chain of custody</p>
            </div>
            {/* Blockchain notice */}
            <div className="flex items-center gap-1.5 bg-gray-900 border border-gray-700 px-3 py-1.5 rounded-lg text-xs text-gray-400">
              <AlertTriangle size={12} className="text-amber-400" />
              <span><strong className="text-gray-300">IS_DISTRIBUTED_BLOCKCHAIN = False</strong> — Evidence ledger: SHA-256 hash-linked. Not a distributed blockchain.</span>
            </div>
          </div>

          {/* Load controls */}
          <div className="mt-3 flex gap-2 flex-wrap">
            <input
              className="flex-1 min-w-0 bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-yellow-400"
              placeholder="Enter Project ID…"
              value={inputId}
              onChange={e => setInputId(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && loadChain()}
            />
            <button
              onClick={loadChain}
              disabled={loading}
              className="bg-yellow-400 text-black font-bold px-4 py-2 rounded-lg text-sm hover:bg-yellow-300 transition-colors disabled:opacity-50"
            >
              {loading ? <RefreshCw size={14} className="animate-spin" /> : 'Load'}
            </button>
            {projectId && (
              <>
                <button
                  onClick={verifyChain}
                  disabled={verifying}
                  className="flex items-center gap-1 bg-gray-800 hover:bg-gray-700 text-gray-300 px-3 py-2 rounded-lg text-sm transition-colors"
                >
                  {verifying ? <RefreshCw size={13} className="animate-spin" /> : <ShieldCheck size={13} />}
                  Verify
                </button>
                <button
                  onClick={() => downloadCSV(filteredEntries)}
                  className="flex items-center gap-1 bg-gray-800 hover:bg-gray-700 text-gray-300 px-3 py-2 rounded-lg text-sm transition-colors"
                >
                  <Download size={13} /> CSV
                </button>
              </>
            )}
          </div>
          {error && <p className="mt-2 text-xs text-red-400">{error}</p>}
        </div>

        {projectId ? (
          <div className="flex-1 flex flex-col overflow-hidden">
            {/* Verification status */}
            {verified !== null && (
              <div className={`shrink-0 px-4 py-3 flex items-center gap-2 border-b ${verified ? 'bg-emerald-900/20 border-emerald-500/30' : 'bg-red-900/20 border-red-500/30'}`}>
                {verified
                  ? <><CheckCircle size={16} className="text-emerald-400" /><span className="text-emerald-400 font-semibold text-sm">Chain verified — no tampering detected</span></>
                  : <><ShieldAlert size={16} className="text-red-400" /><span className="text-red-400 font-semibold text-sm">Chain integrity check FAILED — possible tampering</span></>
                }
              </div>
            )}

            {/* Filters */}
            <div className="shrink-0 px-4 py-3 bg-gray-950 border-b border-white/10 flex flex-wrap gap-3 items-end">
              <div>
                <label className="block text-[10px] text-gray-500 mb-1 uppercase tracking-wider">Sample ID</label>
                <input
                  className="bg-gray-900 border border-gray-700 rounded-lg px-3 py-1.5 text-xs text-white placeholder-gray-600 focus:outline-none focus:border-yellow-400 w-36"
                  placeholder="Filter…"
                  value={filterSample}
                  onChange={e => setFilterSample(e.target.value)}
                />
              </div>
              <div>
                <label className="block text-[10px] text-gray-500 mb-1 uppercase tracking-wider">Action</label>
                <select
                  className="bg-gray-900 border border-gray-700 rounded-lg px-3 py-1.5 text-xs text-white focus:outline-none focus:border-yellow-400"
                  value={filterAction}
                  onChange={e => setFilterAction(e.target.value)}
                >
                  <option value="">All</option>
                  {uniqueActions.map(a => <option key={a} value={a}>{a}</option>)}
                </select>
              </div>
              <div>
                <label className="block text-[10px] text-gray-500 mb-1 uppercase tracking-wider">From</label>
                <input type="date"
                  className="bg-gray-900 border border-gray-700 rounded-lg px-3 py-1.5 text-xs text-white focus:outline-none focus:border-yellow-400"
                  value={filterFrom} onChange={e => setFilterFrom(e.target.value)}
                />
              </div>
              <div>
                <label className="block text-[10px] text-gray-500 mb-1 uppercase tracking-wider">To</label>
                <input type="date"
                  className="bg-gray-900 border border-gray-700 rounded-lg px-3 py-1.5 text-xs text-white focus:outline-none focus:border-yellow-400"
                  value={filterTo} onChange={e => setFilterTo(e.target.value)}
                />
              </div>
              <div className="text-xs text-gray-500">
                {filteredEntries.length} of {entries.length} entries
              </div>
            </div>

            {/* Timeline */}
            <div className="flex-1 overflow-y-auto px-4 py-4">
              {filteredEntries.length === 0 ? (
                <div className="text-center text-gray-600 text-sm py-12">No chain entries match the current filters.</div>
              ) : (
                <div className="relative">
                  {/* Vertical line */}
                  <div className="absolute left-5 top-0 bottom-0 w-0.5 bg-white/5" />

                  <div className="space-y-4">
                    {filteredEntries.map((entry, i) => {
                      const actionKey = (entry.action || '').toLowerCase();
                      const actionClass = ACTION_COLORS[actionKey] || 'bg-gray-700/20 text-gray-400 border-gray-600/30';

                      return (
                        <div key={entry.id || entry.entry_hash || i} className="flex gap-4 relative">
                          {/* Timeline dot */}
                          <div className="w-10 shrink-0 flex flex-col items-center">
                            <div className="w-3 h-3 rounded-full bg-gray-700 border-2 border-gray-600 mt-3" />
                          </div>

                          {/* Entry card */}
                          <div className="flex-1 bg-gray-900 rounded-xl border border-white/5 p-4 hover:border-white/10 transition-colors">
                            <div className="flex flex-wrap items-start justify-between gap-2 mb-2">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full border uppercase tracking-wider ${actionClass}`}>
                                  {entry.action || 'unknown'}
                                </span>
                                <span className="text-xs font-mono text-gray-300">{entry.sample_id || '—'}</span>
                              </div>
                              <span className="text-[10px] text-gray-500 flex items-center gap-1 shrink-0">
                                <Clock size={10} />
                                {entry.timestamp ? new Date(entry.timestamp).toLocaleString() : '—'}
                              </span>
                            </div>

                            <div className="grid grid-cols-2 md:grid-cols-3 gap-x-4 gap-y-1 text-xs mt-2">
                              <div className="flex items-center gap-1 text-gray-500">
                                <User size={10} className="shrink-0" />
                                <span className="truncate">{entry.signer || entry.operator || '—'}</span>
                              </div>
                              <div className="flex items-center gap-1 text-gray-500 font-mono">
                                <Hash size={10} className="shrink-0 text-yellow-400/60" />
                                <span title={entry.entry_hash} className="truncate">{truncate(entry.entry_hash, 8)}</span>
                              </div>
                              {(entry.fabric_tx_id || entry.tx_id) && (
                                <div className="flex items-center gap-1 text-gray-500 font-mono col-span-2 md:col-span-1">
                                  <Zap size={10} className="shrink-0 text-sky-400" />
                                  <span title={entry.fabric_tx_id || entry.tx_id} className="truncate">
                                    {truncate(entry.fabric_tx_id || entry.tx_id, 10)}
                                  </span>
                                  {entry.fabric_block != null && (
                                    <span className="ml-1 text-gray-600">blk {entry.fabric_block}</span>
                                  )}
                                </div>
                              )}
                            </div>

                            {entry.notes && (
                              <p className="mt-2 text-xs text-gray-500 italic">{entry.notes}</p>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          </div>
        ) : (
          <div className="flex-1 flex items-center justify-center">
            <div className="text-center space-y-4 max-w-sm px-4">
              <div className="w-20 h-20 rounded-full bg-yellow-400/10 flex items-center justify-center mx-auto">
                <ShieldCheck size={32} className="text-yellow-400" />
              </div>
              <h2 className="text-white font-bold text-xl">Evidence Chain</h2>
              <p className="text-gray-500 text-sm">
                Enter a Project ID above to load the SHA-256 hash-linked chain of custody for samples collected at this site.
              </p>
              <div className="bg-gray-900 rounded-xl p-3 text-xs text-gray-500 text-left space-y-1">
                <p><span className="text-gray-300 font-semibold">Hash-linked:</span> Each entry includes the hash of the previous entry</p>
                <p><span className="text-gray-300 font-semibold">Tamper-evident:</span> Any modification breaks the chain</p>
                <p><span className="text-gray-300 font-semibold">Not blockchain:</span> Centralized DB, not a distributed ledger</p>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
