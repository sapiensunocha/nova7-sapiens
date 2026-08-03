import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  LayoutDashboard, AlertTriangle, CheckCircle, Clock, Truck, Package,
  DollarSign, Shield, RefreshCw, Search, ChevronDown, ChevronUp,
  MapPin, X, Send, AlertCircle, Activity, Eye, ArrowRight
} from 'lucide-react';
import AppSidebar from '../components/AppSidebar';

const API_BASE = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';

const STATUS_META = {
  pending_payment:    { label: 'Pending Payment',    color: 'text-orange-400',  bg: 'bg-orange-400/10 border-orange-400/30' },
  payment_processing: { label: 'Processing Payment', color: 'text-yellow-400',  bg: 'bg-yellow-400/10 border-yellow-400/30' },
  escrowed:           { label: 'Escrowed',           color: 'text-blue-400',    bg: 'bg-blue-400/10 border-blue-400/30' },
  supplier_preparing: { label: 'Preparing',          color: 'text-cyan-400',    bg: 'bg-cyan-400/10 border-cyan-400/30' },
  dispatched:         { label: 'Dispatched',         color: 'text-indigo-400',  bg: 'bg-indigo-400/10 border-indigo-400/30' },
  in_transit:         { label: 'In Transit',         color: 'text-violet-400',  bg: 'bg-violet-400/10 border-violet-400/30' },
  arrived:            { label: 'Arrived',            color: 'text-teal-400',    bg: 'bg-teal-400/10 border-teal-400/30' },
  delivered:          { label: 'Delivered',          color: 'text-emerald-400', bg: 'bg-emerald-400/10 border-emerald-400/30' },
  completed:          { label: 'Completed',          color: 'text-green-400',   bg: 'bg-green-400/10 border-green-400/30' },
  disputed:           { label: 'Disputed',           color: 'text-red-400',     bg: 'bg-red-400/10 border-red-400/30' },
  cancelled:          { label: 'Cancelled',          color: 'text-gray-400',    bg: 'bg-gray-400/10 border-gray-400/30' },
};

const ALL_STATUSES = Object.keys(STATUS_META);

function StatusBadge({ status }) {
  const m = STATUS_META[status] || { label: status, color: 'text-gray-400', bg: 'bg-gray-400/10 border-gray-400/30' };
  return (
    <span className={`text-xs px-2 py-0.5 rounded-full font-semibold border ${m.bg} ${m.color}`}>
      {m.label}
    </span>
  );
}

function StatCard({ label, value, sub, color = 'text-white', icon }) {
  return (
    <div className="bg-white/5 border border-white/10 rounded-2xl p-4 flex flex-col gap-1">
      <div className="flex items-center justify-between mb-1">
        <span className="text-xs text-gray-500 uppercase tracking-wider">{label}</span>
        {icon && <span className="text-gray-600">{icon}</span>}
      </div>
      <span className={`text-2xl font-black ${color}`}>{value}</span>
      {sub && <span className="text-xs text-gray-500">{sub}</span>}
    </div>
  );
}

// ─── ACTION MODAL ─────────────────────────────────────────────────────────────
function ActionModal({ deal, onClose, onSuccess }) {
  const [action, setAction] = useState('update_status');
  const [sellerNetworkId, setSellerNetworkId] = useState('');
  const [resolution, setResolution] = useState('supplier');
  const [newStatus, setNewStatus] = useState(deal?.status || 'escrowed');
  const [note, setNote] = useState('');
  const [checkpointData, setCheckpointData] = useState({ event_type: 'checkpoint', location_name: '', vessel_name: '', notes: '' });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  async function submit() {
    setLoading(true);
    setError('');
    try {
      let url, body;
      if (action === 'add_checkpoint') {
        url = `${API_BASE}/api/deals/${deal.id}/admin-checkpoint`;
        body = { ...checkpointData, admin_id: null };
      } else {
        url = `${API_BASE}/api/deals/${deal.id}/admin-action`;
        body = { action, note };
        if (action === 'release_escrow') body.seller_network_id = sellerNetworkId;
        if (action === 'resolve_dispute') body.resolution = resolution;
        if (action === 'update_status') body.status = newStatus;
      }
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Action failed');
      onSuccess(data);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" onClick={onClose}>
      <div className="absolute inset-0 bg-black/70 backdrop-blur-sm" />
      <div className="relative bg-gray-950 border border-white/15 rounded-2xl w-full max-w-lg p-6 shadow-2xl"
        onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between mb-5">
          <h3 className="text-lg font-black text-white">Admin Action</h3>
          <button onClick={onClose} className="text-gray-500 hover:text-white transition-colors">
            <X size={20} />
          </button>
        </div>

        {/* Deal summary */}
        <div className="bg-white/5 border border-white/10 rounded-xl p-3 mb-5 flex items-center gap-3">
          <div>
            <p className="text-sm font-bold text-white">{deal.mineral_type} — {deal.quantity} {deal.unit}</p>
            <p className="text-xs text-gray-400">${Number(deal.total_price).toLocaleString()} {deal.currency}</p>
          </div>
          <div className="ml-auto"><StatusBadge status={deal.status} /></div>
        </div>

        {/* Action selector */}
        <div className="grid grid-cols-2 gap-2 mb-5">
          {[
            { key: 'update_status', label: 'Update Status', icon: <Activity size={14} /> },
            { key: 'release_escrow', label: 'Release Escrow', icon: <DollarSign size={14} /> },
            { key: 'resolve_dispute', label: 'Resolve Dispute', icon: <Shield size={14} /> },
            { key: 'add_checkpoint', label: 'Add Checkpoint', icon: <MapPin size={14} /> },
          ].map(a => (
            <button key={a.key} onClick={() => setAction(a.key)}
              className={`flex items-center gap-2 text-xs font-semibold px-3 py-2.5 rounded-xl border transition-all ${
                action === a.key
                  ? 'bg-yellow-400/20 border-yellow-400/50 text-yellow-300'
                  : 'bg-white/5 border-white/10 text-gray-400 hover:text-white'
              }`}>
              {a.icon} {a.label}
            </button>
          ))}
        </div>

        {/* Action-specific fields */}
        {action === 'update_status' && (
          <div className="mb-4">
            <label className="text-xs text-gray-500 mb-1.5 block">New Status</label>
            <select value={newStatus} onChange={e => setNewStatus(e.target.value)}
              className="w-full bg-white/8 border border-white/15 rounded-xl px-3 py-2 text-sm text-white">
              {ALL_STATUSES.map(s => <option key={s} value={s}>{STATUS_META[s]?.label || s}</option>)}
            </select>
          </div>
        )}

        {action === 'release_escrow' && (
          <div className="mb-4 space-y-3">
            <div className="bg-amber-400/10 border border-amber-400/25 rounded-xl px-3 py-2 text-xs text-amber-300">
              This will transfer ${Number(deal.total_price).toLocaleString()} {deal.currency} to the supplier via DEUS IFB.
            </div>
            <div>
              <label className="text-xs text-gray-500 mb-1.5 block">Supplier IFB Network ID</label>
              <input value={sellerNetworkId} onChange={e => setSellerNetworkId(e.target.value)}
                placeholder="USXM... or supplier network ID"
                className="w-full bg-white/8 border border-white/15 rounded-xl px-3 py-2 text-sm text-white placeholder-gray-600" />
            </div>
          </div>
        )}

        {action === 'resolve_dispute' && (
          <div className="mb-4">
            <label className="text-xs text-gray-500 mb-1.5 block">Resolution</label>
            <div className="grid grid-cols-2 gap-2">
              {['buyer', 'supplier'].map(r => (
                <button key={r} onClick={() => setResolution(r)}
                  className={`text-sm font-bold py-2.5 rounded-xl border transition-all capitalize ${
                    resolution === r
                      ? r === 'buyer' ? 'bg-red-400/20 border-red-400/50 text-red-300' : 'bg-emerald-400/20 border-emerald-400/50 text-emerald-300'
                      : 'bg-white/5 border-white/10 text-gray-400'
                  }`}>
                  {r === 'buyer' ? '↩ Refund Buyer' : '✓ Pay Supplier'}
                </button>
              ))}
            </div>
          </div>
        )}

        {action === 'add_checkpoint' && (
          <div className="mb-4 space-y-3">
            <div>
              <label className="text-xs text-gray-500 mb-1.5 block">Event Type</label>
              <select value={checkpointData.event_type} onChange={e => setCheckpointData(p => ({ ...p, event_type: e.target.value }))}
                className="w-full bg-white/8 border border-white/15 rounded-xl px-3 py-2 text-sm text-white">
                {['dispatched','checkpoint','port_loading','port_arrival','customs','delivered'].map(t =>
                  <option key={t} value={t}>{t.replace(/_/g, ' ')}</option>
                )}
              </select>
            </div>
            <input value={checkpointData.location_name} onChange={e => setCheckpointData(p => ({ ...p, location_name: e.target.value }))}
              placeholder="Location name (e.g. Jebel Ali Port)"
              className="w-full bg-white/8 border border-white/15 rounded-xl px-3 py-2 text-sm text-white placeholder-gray-600" />
            <input value={checkpointData.vessel_name} onChange={e => setCheckpointData(p => ({ ...p, vessel_name: e.target.value }))}
              placeholder="Vessel / flight name (optional)"
              className="w-full bg-white/8 border border-white/15 rounded-xl px-3 py-2 text-sm text-white placeholder-gray-600" />
            <textarea value={checkpointData.notes} onChange={e => setCheckpointData(p => ({ ...p, notes: e.target.value }))}
              placeholder="Notes..."
              rows={2}
              className="w-full bg-white/8 border border-white/15 rounded-xl px-3 py-2 text-sm text-white placeholder-gray-600 resize-none" />
          </div>
        )}

        {/* Shared note field */}
        {action !== 'add_checkpoint' && (
          <div className="mb-5">
            <label className="text-xs text-gray-500 mb-1.5 block">Admin Note (optional)</label>
            <textarea value={note} onChange={e => setNote(e.target.value)}
              placeholder="Internal note for this action..."
              rows={2}
              className="w-full bg-white/8 border border-white/15 rounded-xl px-3 py-2 text-sm text-white placeholder-gray-600 resize-none" />
          </div>
        )}

        {error && (
          <div className="mb-4 flex items-center gap-2 text-red-400 text-xs bg-red-400/10 border border-red-400/25 rounded-xl px-3 py-2">
            <AlertCircle size={14} /> {error}
          </div>
        )}

        <div className="flex gap-3">
          <button onClick={onClose}
            className="flex-1 bg-white/8 hover:bg-white/15 text-gray-300 font-semibold py-2.5 rounded-xl transition-colors text-sm border border-white/10">
            Cancel
          </button>
          <button onClick={submit} disabled={loading}
            className="flex-1 bg-yellow-400 hover:bg-yellow-300 disabled:opacity-50 text-black font-bold py-2.5 rounded-xl transition-colors text-sm flex items-center justify-center gap-2">
            {loading ? <RefreshCw size={14} className="animate-spin" /> : <Send size={14} />}
            {loading ? 'Processing…' : 'Confirm'}
          </button>
        </div>
      </div>
    </div>
  );
}

// ─── DEAL ROW ─────────────────────────────────────────────────────────────────
function DealRow({ deal, onAction }) {
  const [expanded, setExpanded] = useState(false);

  return (
    <>
      <tr className={`border-b border-white/5 hover:bg-white/3 transition-colors ${
        deal.status === 'disputed' ? 'bg-red-500/5' :
        deal.status === 'payment_processing' ? 'bg-yellow-500/5' : ''
      }`}>
        <td className="px-4 py-3">
          <div className="text-xs text-gray-400 font-mono">{deal.id?.substring(0,8)}…</div>
        </td>
        <td className="px-4 py-3">
          <div className="text-sm font-bold text-white">{deal.mineral_type}</div>
          <div className="text-xs text-gray-500">{Number(deal.quantity).toLocaleString()} {deal.unit}</div>
        </td>
        <td className="px-4 py-3">
          <div className="text-sm font-bold text-yellow-400">${Number(deal.total_price).toLocaleString()}</div>
          <div className="text-xs text-gray-500">{deal.currency}</div>
        </td>
        <td className="px-4 py-3">
          <StatusBadge status={deal.status} />
        </td>
        <td className="px-4 py-3 text-xs text-gray-400">
          {deal.incoterms || '—'}
        </td>
        <td className="px-4 py-3 text-xs text-gray-400">
          {deal.created_at ? new Date(deal.created_at).toLocaleDateString() : '—'}
        </td>
        <td className="px-4 py-3">
          <div className="flex items-center gap-2">
            <button onClick={() => onAction(deal)}
              className="text-xs bg-yellow-400/15 hover:bg-yellow-400/25 text-yellow-300 border border-yellow-400/25 px-2.5 py-1 rounded-lg font-medium transition-colors">
              Action
            </button>
            <button onClick={() => setExpanded(p => !p)}
              className="text-gray-500 hover:text-white transition-colors">
              {expanded ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
            </button>
          </div>
        </td>
      </tr>
      {expanded && (
        <tr className="bg-black/20">
          <td colSpan={7} className="px-4 py-3">
            <div className="grid grid-cols-3 gap-4 text-xs">
              <div>
                <p className="text-gray-500 mb-1">Logistics</p>
                <p className="text-gray-300">Loading: {deal.port_of_loading || '—'}</p>
                <p className="text-gray-300">Destination: {deal.destination_port || '—'}</p>
                {deal.skyhol_order_id && <p className="text-cyan-400 mt-1">Skyhol: {deal.skyhol_order_id}</p>}
                {deal.estimated_delivery_date && <p className="text-gray-300">ETA: {deal.estimated_delivery_date}</p>}
              </div>
              <div>
                <p className="text-gray-500 mb-1">Payment</p>
                <p className="text-gray-300">Method: {deal.payment_method || '—'}</p>
                {deal.escrow_amount && <p className="text-blue-400">Escrowed: ${Number(deal.escrow_amount).toLocaleString()}</p>}
                {deal.payment_confirmed_at && <p className="text-gray-300">Confirmed: {new Date(deal.payment_confirmed_at).toLocaleDateString()}</p>}
                {deal.escrow_released_at && <p className="text-emerald-400">Released: {new Date(deal.escrow_released_at).toLocaleDateString()}</p>}
              </div>
              <div>
                <p className="text-gray-500 mb-1">Admin Notes</p>
                <p className="text-gray-300">{deal.admin_notes || 'None'}</p>
                {deal.dispute_reason && (
                  <p className="text-red-400 mt-1">Dispute: {deal.dispute_reason}</p>
                )}
                {deal.blockchain_tx_hash && (
                  <p className="text-purple-400 mt-1 font-mono text-xs truncate">TX: {deal.blockchain_tx_hash}</p>
                )}
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

// ─── MAIN ADMIN DASHBOARD ─────────────────────────────────────────────────────
export default function AdminDeals({ session }) {
  const navigate = useNavigate();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [actionDeal, setActionDeal] = useState(null);
  const [tab, setTab] = useState('overview');
  const [lastRefresh, setLastRefresh] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetch(`${API_BASE}/api/deals/admin/overview`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = await res.json();
      setData(json);
      setLastRefresh(new Date());
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  function handleActionSuccess() {
    setActionDeal(null);
    load();
  }

  const deals = data?.deals || [];
  const filtered = deals.filter(d => {
    const matchSearch = !search ||
      d.mineral_type?.toLowerCase().includes(search.toLowerCase()) ||
      d.id?.toLowerCase().includes(search.toLowerCase()) ||
      d.status?.toLowerCase().includes(search.toLowerCase());
    const matchStatus = statusFilter === 'all' || d.status === statusFilter;
    return matchSearch && matchStatus;
  });

  const stats = data?.stats || {};
  const pipeline = data?.pipeline || {};
  const attention = data?.needs_attention || [];
  const rfqs = data?.rfqs || [];
  const totalValue = data?.total_value || 0;

  return (
    <div className="flex h-screen bg-gray-950 text-white overflow-hidden">
      <AppSidebar session={session} activePage="admin-deals" />

      <div className="flex-1 flex flex-col overflow-hidden">
        {/* Top bar */}
        <div className="bg-gray-900/60 border-b border-white/8 px-6 py-4 flex items-center justify-between shrink-0">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-yellow-400/15 border border-yellow-400/30 flex items-center justify-center">
              <LayoutDashboard size={18} className="text-yellow-400" />
            </div>
            <div>
              <h1 className="text-lg font-black text-white">Deal Operations Center</h1>
              <p className="text-xs text-gray-500">
                {lastRefresh ? `Last updated ${lastRefresh.toLocaleTimeString()}` : 'Loading…'}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            {attention.length > 0 && (
              <div className="flex items-center gap-1.5 text-xs text-red-400 bg-red-400/10 border border-red-400/25 px-3 py-1.5 rounded-full font-semibold">
                <AlertTriangle size={13} /> {attention.length} need{attention.length === 1 ? 's' : ''} attention
              </div>
            )}
            <button onClick={load} disabled={loading}
              className="flex items-center gap-1.5 text-xs bg-white/8 hover:bg-white/15 border border-white/10 text-gray-300 px-3 py-1.5 rounded-xl transition-colors">
              <RefreshCw size={13} className={loading ? 'animate-spin' : ''} /> Refresh
            </button>
          </div>
        </div>

        {/* Tabs */}
        <div className="border-b border-white/8 px-6 flex gap-1 shrink-0">
          {[
            { id: 'overview', label: 'Overview', icon: <Activity size={13} /> },
            { id: 'deals', label: `All Deals (${deals.length})`, icon: <Package size={13} /> },
            { id: 'rfqs', label: `RFQs (${rfqs.length})`, icon: <Eye size={13} /> },
            { id: 'attention', label: `Attention (${attention.length})`, icon: <AlertTriangle size={13} />, alert: attention.length > 0 },
          ].map(t => (
            <button key={t.id} onClick={() => setTab(t.id)}
              className={`flex items-center gap-1.5 text-xs font-semibold px-4 py-3 border-b-2 transition-colors ${
                tab === t.id
                  ? 'border-yellow-400 text-yellow-400'
                  : 'border-transparent text-gray-500 hover:text-white'
              }`}>
              {t.icon} {t.label}
              {t.alert && <span className="w-2 h-2 rounded-full bg-red-400 ml-0.5" />}
            </button>
          ))}
        </div>

        <div className="flex-1 overflow-y-auto p-6">
          {error && (
            <div className="mb-4 flex items-center gap-2 text-red-400 text-sm bg-red-400/10 border border-red-400/25 rounded-xl px-4 py-3">
              <AlertCircle size={16} /> {error}
              <button onClick={load} className="ml-auto underline text-xs">Retry</button>
            </div>
          )}

          {/* ── OVERVIEW TAB ─────────────────────────────────────────── */}
          {tab === 'overview' && (
            <div className="space-y-6">
              {/* KPI Grid */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <StatCard label="Total Deal Value" value={`$${(totalValue / 1_000_000).toFixed(2)}M`}
                  color="text-yellow-400" icon={<DollarSign size={16} />} sub={`${deals.length} deals total`} />
                <StatCard label="In Escrow" value={pipeline.escrowed || 0}
                  color="text-blue-400" icon={<Shield size={16} />} sub="awaiting dispatch" />
                <StatCard label="In Transit" value={pipeline.in_transit || 0}
                  color="text-violet-400" icon={<Truck size={16} />} sub="dispatched + in transit" />
                <StatCard label="Disputed" value={pipeline.disputed || 0}
                  color={pipeline.disputed > 0 ? 'text-red-400' : 'text-gray-400'}
                  icon={<AlertTriangle size={16} />} sub="needs resolution" />
              </div>

              {/* Full pipeline */}
              <div className="bg-white/5 border border-white/10 rounded-2xl p-5">
                <h2 className="text-sm font-bold text-white mb-4 flex items-center gap-2">
                  <Activity size={15} className="text-yellow-400" /> Deal Pipeline
                </h2>
                <div className="grid grid-cols-3 lg:grid-cols-6 gap-3">
                  {Object.entries(STATUS_META).map(([key, meta]) => (
                    <button key={key} onClick={() => { setStatusFilter(key); setTab('deals'); }}
                      className="text-center bg-white/5 hover:bg-white/10 border border-white/8 rounded-xl p-3 transition-colors group">
                      <p className={`text-xl font-black ${stats[key] > 0 ? meta.color : 'text-gray-700'}`}>
                        {stats[key] || 0}
                      </p>
                      <p className="text-xs text-gray-500 mt-0.5 group-hover:text-gray-300 transition-colors leading-tight">
                        {meta.label}
                      </p>
                    </button>
                  ))}
                </div>
              </div>

              {/* Needs Attention */}
              {attention.length > 0 && (
                <div className="bg-red-500/5 border border-red-400/20 rounded-2xl p-5">
                  <h2 className="text-sm font-bold text-red-400 mb-3 flex items-center gap-2">
                    <AlertTriangle size={15} /> Needs Attention ({attention.length})
                  </h2>
                  <div className="space-y-2">
                    {attention.map(d => (
                      <div key={d.id} className="flex items-center gap-3 bg-white/5 border border-white/8 rounded-xl p-3">
                        <StatusBadge status={d.status} />
                        <div className="flex-1 min-w-0">
                          <p className="text-sm font-bold text-white">{d.mineral_type} — {Number(d.quantity).toLocaleString()} {d.unit}</p>
                          <p className="text-xs text-gray-400">${Number(d.total_price).toLocaleString()} {d.currency}</p>
                          {d.dispute_reason && <p className="text-xs text-red-400 mt-0.5">{d.dispute_reason}</p>}
                        </div>
                        <button onClick={() => setActionDeal(d)}
                          className="flex items-center gap-1.5 text-xs bg-yellow-400 hover:bg-yellow-300 text-black font-bold px-3 py-1.5 rounded-lg transition-colors shrink-0">
                          Resolve <ArrowRight size={12} />
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Recent completed */}
              <div className="bg-white/5 border border-white/10 rounded-2xl p-5">
                <h2 className="text-sm font-bold text-white mb-3 flex items-center gap-2">
                  <CheckCircle size={15} className="text-emerald-400" /> Completed Deals ({stats.completed || 0})
                </h2>
                {deals.filter(d => d.status === 'completed').length === 0 ? (
                  <p className="text-xs text-gray-600 text-center py-4">No completed deals yet</p>
                ) : (
                  <div className="space-y-2">
                    {deals.filter(d => d.status === 'completed').slice(0, 5).map(d => (
                      <div key={d.id} className="flex items-center gap-3 text-sm p-2 rounded-xl hover:bg-white/5 transition-colors">
                        <CheckCircle size={14} className="text-emerald-400 shrink-0" />
                        <span className="text-white font-medium">{d.mineral_type}</span>
                        <span className="text-gray-400">{Number(d.quantity).toLocaleString()} {d.unit}</span>
                        <span className="text-yellow-400 ml-auto font-bold">${Number(d.total_price).toLocaleString()}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* ── ALL DEALS TAB ─────────────────────────────────────────── */}
          {tab === 'deals' && (
            <div className="space-y-4">
              {/* Search + filter */}
              <div className="flex gap-3 flex-wrap">
                <div className="relative flex-1 min-w-48">
                  <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
                  <input value={search} onChange={e => setSearch(e.target.value)}
                    placeholder="Search by mineral, ID, status…"
                    className="w-full bg-white/8 border border-white/15 rounded-xl pl-8 pr-3 py-2.5 text-sm text-white placeholder-gray-600" />
                </div>
                <select value={statusFilter} onChange={e => setStatusFilter(e.target.value)}
                  className="bg-white/8 border border-white/15 rounded-xl px-3 py-2.5 text-sm text-white">
                  <option value="all">All Statuses</option>
                  {ALL_STATUSES.map(s => (
                    <option key={s} value={s}>{STATUS_META[s].label} ({stats[s] || 0})</option>
                  ))}
                </select>
              </div>

              {/* Table */}
              <div className="bg-white/5 border border-white/10 rounded-2xl overflow-hidden">
                {loading ? (
                  <div className="flex items-center justify-center py-12 gap-2 text-gray-500 text-sm">
                    <RefreshCw size={16} className="animate-spin" /> Loading deals…
                  </div>
                ) : filtered.length === 0 ? (
                  <div className="text-center py-12 text-gray-600">
                    <Package size={32} className="mx-auto mb-2 opacity-30" />
                    <p className="text-sm">No deals match your filter</p>
                  </div>
                ) : (
                  <table className="w-full">
                    <thead>
                      <tr className="border-b border-white/8 bg-white/3">
                        <th className="px-4 py-3 text-left text-xs text-gray-500 font-semibold">ID</th>
                        <th className="px-4 py-3 text-left text-xs text-gray-500 font-semibold">Mineral</th>
                        <th className="px-4 py-3 text-left text-xs text-gray-500 font-semibold">Value</th>
                        <th className="px-4 py-3 text-left text-xs text-gray-500 font-semibold">Status</th>
                        <th className="px-4 py-3 text-left text-xs text-gray-500 font-semibold">Incoterms</th>
                        <th className="px-4 py-3 text-left text-xs text-gray-500 font-semibold">Created</th>
                        <th className="px-4 py-3 text-left text-xs text-gray-500 font-semibold">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filtered.map(d => (
                        <DealRow key={d.id} deal={d} onAction={setActionDeal} />
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
              <p className="text-xs text-gray-600 text-center">{filtered.length} of {deals.length} deals shown</p>
            </div>
          )}

          {/* ── RFQS TAB ─────────────────────────────────────────────── */}
          {tab === 'rfqs' && (
            <div className="bg-white/5 border border-white/10 rounded-2xl overflow-hidden">
              {rfqs.length === 0 ? (
                <div className="text-center py-12 text-gray-600">
                  <Clock size={32} className="mx-auto mb-2 opacity-30" />
                  <p className="text-sm">No RFQs yet</p>
                </div>
              ) : (
                <table className="w-full">
                  <thead>
                    <tr className="border-b border-white/8 bg-white/3">
                      <th className="px-4 py-3 text-left text-xs text-gray-500 font-semibold">Mineral</th>
                      <th className="px-4 py-3 text-left text-xs text-gray-500 font-semibold">Quantity</th>
                      <th className="px-4 py-3 text-left text-xs text-gray-500 font-semibold">Destination</th>
                      <th className="px-4 py-3 text-left text-xs text-gray-500 font-semibold">Budget/unit</th>
                      <th className="px-4 py-3 text-left text-xs text-gray-500 font-semibold">Status</th>
                      <th className="px-4 py-3 text-left text-xs text-gray-500 font-semibold">Expires</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rfqs.map(r => (
                      <tr key={r.id} className="border-b border-white/5 hover:bg-white/3 transition-colors">
                        <td className="px-4 py-3">
                          <p className="text-sm font-bold text-white">{r.mineral_type}</p>
                          {r.purity_min && <p className="text-xs text-gray-500">{r.purity_min}</p>}
                        </td>
                        <td className="px-4 py-3 text-sm text-gray-300">{Number(r.quantity).toLocaleString()} {r.unit}</td>
                        <td className="px-4 py-3 text-xs text-gray-400">
                          {r.destination_country || '—'}{r.destination_port ? ` / ${r.destination_port}` : ''}
                        </td>
                        <td className="px-4 py-3 text-sm text-yellow-400">
                          {r.budget_max_per_unit ? `$${Number(r.budget_max_per_unit).toLocaleString()}` : '—'}
                        </td>
                        <td className="px-4 py-3"><StatusBadge status={r.status} /></td>
                        <td className="px-4 py-3 text-xs text-gray-500">
                          {r.expires_at ? new Date(r.expires_at).toLocaleDateString() : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}

          {/* ── ATTENTION TAB ─────────────────────────────────────────── */}
          {tab === 'attention' && (
            <div className="space-y-4">
              {attention.length === 0 ? (
                <div className="text-center py-16 text-gray-600">
                  <CheckCircle size={40} className="mx-auto mb-3 opacity-30" />
                  <p className="text-sm">All clear — no deals need attention</p>
                </div>
              ) : (
                attention.map(d => (
                  <div key={d.id} className={`border rounded-2xl p-5 ${
                    d.status === 'disputed' ? 'bg-red-500/5 border-red-400/25' : 'bg-yellow-500/5 border-yellow-400/25'
                  }`}>
                    <div className="flex items-start gap-4">
                      <div className={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 ${
                        d.status === 'disputed' ? 'bg-red-400/15' : 'bg-yellow-400/15'
                      }`}>
                        {d.status === 'disputed'
                          ? <AlertTriangle size={18} className="text-red-400" />
                          : <Clock size={18} className="text-yellow-400" />
                        }
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-3 mb-1">
                          <p className="text-base font-black text-white">
                            {d.mineral_type} — {Number(d.quantity).toLocaleString()} {d.unit}
                          </p>
                          <StatusBadge status={d.status} />
                        </div>
                        <p className="text-sm text-yellow-400 font-bold mb-2">
                          ${Number(d.total_price).toLocaleString()} {d.currency}
                        </p>
                        {d.dispute_reason && (
                          <p className="text-sm text-red-300 mb-2 bg-red-400/10 border border-red-400/20 rounded-lg px-3 py-2">
                            Dispute: {d.dispute_reason}
                          </p>
                        )}
                        <div className="grid grid-cols-3 gap-3 text-xs mt-3">
                          <div>
                            <p className="text-gray-500">Incoterms</p>
                            <p className="text-gray-300">{d.incoterms || '—'}</p>
                          </div>
                          <div>
                            <p className="text-gray-500">Payment</p>
                            <p className="text-gray-300">{d.payment_method || '—'}</p>
                          </div>
                          <div>
                            <p className="text-gray-500">Created</p>
                            <p className="text-gray-300">{d.created_at ? new Date(d.created_at).toLocaleDateString() : '—'}</p>
                          </div>
                        </div>
                      </div>
                      <button onClick={() => setActionDeal(d)}
                        className="flex items-center gap-2 bg-yellow-400 hover:bg-yellow-300 text-black font-bold text-sm px-4 py-2 rounded-xl transition-colors shrink-0">
                        Take Action <ArrowRight size={14} />
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          )}
        </div>
      </div>

      {/* Action Modal */}
      {actionDeal && (
        <ActionModal
          deal={actionDeal}
          onClose={() => setActionDeal(null)}
          onSuccess={handleActionSuccess}
        />
      )}
    </div>
  );
}
