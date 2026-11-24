import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  FileText, Send, CheckCircle, Clock, Truck, Package,
  AlertTriangle, X, ChevronDown, ChevronUp, Plus, MapPin,
  DollarSign, Shield, Star, Loader2, Bell, Eye, RefreshCw,
  ArrowRight, Building2, Anchor, Globe, MessageSquare,
  CreditCard, Zap, CheckCheck, Navigation
} from 'lucide-react';
import AppSidebar from '../components/AppSidebar';

const API = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';

const STATUS_META = {
  pending_payment:    { label: 'Awaiting Payment',   color: '#F59E0B', icon: <Clock size={14}/> },
  payment_processing: { label: 'Payment Processing', color: '#3B82F6', icon: <Loader2 size={14} className="animate-spin"/> },
  escrowed:           { label: 'In Escrow',          color: '#8B5CF6', icon: <Shield size={14}/> },
  supplier_preparing: { label: 'Preparing Shipment', color: '#F97316', icon: <Package size={14}/> },
  dispatched:         { label: 'Dispatched',         color: '#06B6D4', icon: <Truck size={14}/> },
  in_transit:         { label: 'In Transit',         color: '#06B6D4', icon: <Navigation size={14}/> },
  port_arrival:       { label: 'Arrived at Port',    color: '#10B981', icon: <Anchor size={14}/> },
  customs:            { label: 'In Customs',         color: '#6366F1', icon: <Building2 size={14}/> },
  arrived:            { label: 'Arrived',            color: '#10B981', icon: <MapPin size={14}/> },
  delivered:          { label: 'Delivered',          color: '#10B981', icon: <CheckCircle size={14}/> },
  completed:          { label: 'Completed',          color: '#10B981', icon: <CheckCheck size={14}/> },
  disputed:           { label: 'Disputed',           color: '#EF4444', icon: <AlertTriangle size={14}/> },
  cancelled:          { label: 'Cancelled',          color: '#6B7280', icon: <X size={14}/> },
  open:               { label: 'Open',               color: '#F59E0B', icon: <FileText size={14}/> },
  quoted:             { label: 'Quoted',             color: '#3B82F6', icon: <MessageSquare size={14}/> },
  accepted:           { label: 'Accepted',           color: '#10B981', icon: <CheckCircle size={14}/> },
};

const StatusBadge = ({ status }) => {
  const m = STATUS_META[status] || { label: status, color: '#6B7280', icon: null };
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-bold"
      style={{ backgroundColor: m.color + '20', color: m.color, border: `1px solid ${m.color}40` }}>
      {m.icon} {m.label}
    </span>
  );
};

const call = async (path, method = 'GET', body = null) => {
  const res = await fetch(`${API}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  return res.json();
};

// ─── RFQ FORM ─────────────────────────────────────────────────────────────────
const RFQForm = ({ userId, onSubmitted, prefillMineral }) => {
  const [form, setForm] = useState({
    mineral_type: prefillMineral || 'Sulfur', quantity: '', unit: 'tonnes',
    purity_min: '', destination_country: '', destination_port: '',
    incoterms_preference: 'CIF', budget_max_per_unit: '',
    description: '', routing_notes: '',
  });
  const [loading, setLoading] = useState(false);
  const [msg, setMsg] = useState('');

  const MINERALS = ['Sulfur','Gold','Copper','Cobalt','Lithium','Iron','Zinc','Nickel',
    'Tin','Manganese','Chromium','Vanadium','Uranium','Coal','Graphite','REE',
    'Bauxite','Coltan','Phosphate','Potash','Silver','Platinum','Lead','Diamond'];

  const submit = async (e) => {
    e.preventDefault();
    if (!form.quantity) { setMsg('Quantity is required'); return; }
    setLoading(true);
    try {
      const res = await call('/api/deals/rfq', 'POST', { ...form, buyer_id: userId });
      if (res.ok) { onSubmitted(res.rfq); setMsg(''); }
      else setMsg(res.error || 'Failed to submit RFQ');
    } catch (err) { setMsg(err.message); }
    finally { setLoading(false); }
  };

  const F = ({ label, children }) => (
    <div>
      <label className="block text-xs text-gray-400 mb-1 font-medium">{label}</label>
      {children}
    </div>
  );

  const inp = "w-full bg-white/5 border border-white/10 rounded-xl px-3 py-2 text-white text-sm focus:border-yellow-400/50 focus:outline-none";
  const sel = inp + " appearance-none";

  return (
    <form onSubmit={submit} className="space-y-4">
      <div className="grid grid-cols-2 gap-4">
        <F label="Mineral Type">
          <select value={form.mineral_type} onChange={e => setForm(f => ({...f, mineral_type: e.target.value}))} className={sel}>
            {MINERALS.map(m => <option key={m}>{m}</option>)}
          </select>
        </F>
        <F label="Quantity">
          <div className="flex gap-2">
            <input type="number" placeholder="e.g. 30000" value={form.quantity}
              onChange={e => setForm(f => ({...f, quantity: e.target.value}))}
              className={inp + " flex-1"} required />
            <select value={form.unit} onChange={e => setForm(f => ({...f, unit: e.target.value}))} className="bg-white/5 border border-white/10 rounded-xl px-2 text-white text-sm">
              {['tonnes','MT','kg','lb'].map(u => <option key={u}>{u}</option>)}
            </select>
          </div>
        </F>
      </div>

      <div className="grid grid-cols-2 gap-4">
        <F label="Minimum Purity / Grade">
          <input type="text" placeholder="e.g. 95% S min, 99.5% preferred"
            value={form.purity_min} onChange={e => setForm(f => ({...f, purity_min: e.target.value}))}
            className={inp} />
        </F>
        <F label="Max Budget (per unit, USD)">
          <input type="number" placeholder="e.g. 200"
            value={form.budget_max_per_unit} onChange={e => setForm(f => ({...f, budget_max_per_unit: e.target.value}))}
            className={inp} />
        </F>
      </div>

      <div className="grid grid-cols-2 gap-4">
        <F label="Destination Country">
          <input type="text" placeholder="e.g. Kenya"
            value={form.destination_country} onChange={e => setForm(f => ({...f, destination_country: e.target.value}))}
            className={inp} />
        </F>
        <F label="Destination Port">
          <input type="text" placeholder="e.g. Mombasa"
            value={form.destination_port} onChange={e => setForm(f => ({...f, destination_port: e.target.value}))}
            className={inp} />
        </F>
      </div>

      <div className="grid grid-cols-2 gap-4">
        <F label="Preferred Incoterms">
          <select value={form.incoterms_preference} onChange={e => setForm(f => ({...f, incoterms_preference: e.target.value}))} className={sel}>
            {['CIF','CFR','FOB','DAP','DDP'].map(t => <option key={t}>{t}</option>)}
          </select>
        </F>
      </div>

      <F label="Routing Notes (optional)">
        <input type="text" placeholder="e.g. Avoid Red Sea — prefer Jebel Ali route"
          value={form.routing_notes} onChange={e => setForm(f => ({...f, routing_notes: e.target.value}))}
          className={inp} />
      </F>

      <F label="Additional Requirements">
        <textarea placeholder="Inspection requirements, certifications, packaging, payment terms preference..."
          value={form.description} onChange={e => setForm(f => ({...f, description: e.target.value}))}
          className={inp + " resize-none"} rows={3} />
      </F>

      {msg && <p className="text-red-400 text-sm">{msg}</p>}

      <button type="submit" disabled={loading}
        className="w-full bg-yellow-400 hover:bg-yellow-300 text-black font-black py-3 rounded-xl text-sm transition-all flex items-center justify-center gap-2 disabled:opacity-50">
        {loading ? <Loader2 size={16} className="animate-spin" /> : <Send size={16} />}
        {loading ? 'Sending RFQ to suppliers...' : 'Send RFQ to All Suppliers'}
      </button>
    </form>
  );
};

// ─── QUOTE FORM (supplier) ────────────────────────────────────────────────────
const QuoteForm = ({ rfq, supplierId, onSubmitted }) => {
  const [form, setForm] = useState({
    price_per_unit: '', lead_time_days: '', port_of_loading: '',
    incoterms: rfq.incoterms_preference || 'CIF',
    purity_guaranteed: '', inspection_provider: '',
    certificate_of_analysis: false, war_zone_safe_route: false,
    route_description: '', notes: '',
  });
  const [loading, setLoading] = useState(false);
  const [msg, setMsg] = useState('');

  const totalPrice = form.price_per_unit && rfq.quantity
    ? (parseFloat(form.price_per_unit) * parseFloat(rfq.quantity)).toFixed(2)
    : '—';

  const submit = async (e) => {
    e.preventDefault();
    setLoading(true);
    try {
      const res = await call(`/api/deals/rfq/${rfq.id}/quote`, 'POST', {
        ...form, supplier_id: supplierId,
        price_per_unit: parseFloat(form.price_per_unit),
        total_price: parseFloat(form.price_per_unit) * parseFloat(rfq.quantity),
        lead_time_days: parseInt(form.lead_time_days) || null,
      });
      if (res.ok) { onSubmitted(res.quote); setMsg(''); }
      else setMsg(res.error || 'Failed to submit quote');
    } catch (err) { setMsg(err.message); }
    finally { setLoading(false); }
  };

  const inp = "w-full bg-white/5 border border-white/10 rounded-xl px-3 py-2 text-white text-sm focus:border-yellow-400/50 focus:outline-none";

  return (
    <form onSubmit={submit} className="space-y-3">
      <div className="bg-yellow-400/10 border border-yellow-400/20 rounded-xl p-3 mb-4">
        <p className="text-yellow-400 text-xs font-bold">RFQ: {rfq.mineral_type} — {rfq.quantity} {rfq.unit}</p>
        {rfq.purity_min && <p className="text-gray-400 text-xs">Purity: {rfq.purity_min}</p>}
        {rfq.destination_port && <p className="text-gray-400 text-xs">Destination: {rfq.destination_port}, {rfq.destination_country}</p>}
        {rfq.routing_notes && <p className="text-gray-400 text-xs">Routing: {rfq.routing_notes}</p>}
      </div>

      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="text-xs text-gray-400 mb-1 block">Price per {rfq.unit} (USD) *</label>
          <input type="number" step="0.01" placeholder="185.00" value={form.price_per_unit}
            onChange={e => setForm(f => ({...f, price_per_unit: e.target.value}))} className={inp} required />
        </div>
        <div>
          <label className="text-xs text-gray-400 mb-1 block">Total Deal Value</label>
          <div className="bg-white/5 border border-white/10 rounded-xl px-3 py-2 text-yellow-400 font-black text-sm">
            ${totalPrice !== '—' ? Number(totalPrice).toLocaleString() : '—'}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="text-xs text-gray-400 mb-1 block">Port of Loading</label>
          <input type="text" placeholder="e.g. Jubail, Saudi Arabia" value={form.port_of_loading}
            onChange={e => setForm(f => ({...f, port_of_loading: e.target.value}))} className={inp} />
        </div>
        <div>
          <label className="text-xs text-gray-400 mb-1 block">Lead Time (days)</label>
          <input type="number" placeholder="21" value={form.lead_time_days}
            onChange={e => setForm(f => ({...f, lead_time_days: e.target.value}))} className={inp} />
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="text-xs text-gray-400 mb-1 block">Incoterms</label>
          <select value={form.incoterms} onChange={e => setForm(f => ({...f, incoterms: e.target.value}))} className={inp}>
            {['CIF','CFR','FOB','DAP','DDP'].map(t => <option key={t}>{t}</option>)}
          </select>
        </div>
        <div>
          <label className="text-xs text-gray-400 mb-1 block">Purity Guaranteed</label>
          <input type="text" placeholder="e.g. 99.5% S min" value={form.purity_guaranteed}
            onChange={e => setForm(f => ({...f, purity_guaranteed: e.target.value}))} className={inp} />
        </div>
      </div>

      <div>
        <label className="text-xs text-gray-400 mb-1 block">Route Description</label>
        <input type="text" placeholder="e.g. Jubail → Jebel Ali → Mombasa (avoids Red Sea)"
          value={form.route_description} onChange={e => setForm(f => ({...f, route_description: e.target.value}))}
          className={inp} />
      </div>

      <div>
        <label className="text-xs text-gray-400 mb-1 block">Inspection / Certification</label>
        <input type="text" placeholder="SGS / Bureau Veritas / Intertek"
          value={form.inspection_provider} onChange={e => setForm(f => ({...f, inspection_provider: e.target.value}))}
          className={inp} />
      </div>

      <div className="flex gap-4">
        <label className="flex items-center gap-2 text-xs text-gray-300 cursor-pointer">
          <input type="checkbox" checked={form.certificate_of_analysis}
            onChange={e => setForm(f => ({...f, certificate_of_analysis: e.target.checked}))}
            className="accent-yellow-400" />
          Certificate of Analysis included
        </label>
        <label className="flex items-center gap-2 text-xs text-gray-300 cursor-pointer">
          <input type="checkbox" checked={form.war_zone_safe_route}
            onChange={e => setForm(f => ({...f, war_zone_safe_route: e.target.checked}))}
            className="accent-emerald-400" />
          War-zone safe route
        </label>
      </div>

      <div>
        <label className="text-xs text-gray-400 mb-1 block">Notes</label>
        <textarea placeholder="Additional terms, packaging, payment preference..."
          value={form.notes} onChange={e => setForm(f => ({...f, notes: e.target.value}))}
          className={inp + " resize-none"} rows={2} />
      </div>

      {msg && <p className="text-red-400 text-xs">{msg}</p>}

      <button type="submit" disabled={loading}
        className="w-full bg-emerald-500 hover:bg-emerald-400 text-white font-black py-2.5 rounded-xl text-sm transition-all flex items-center justify-center gap-2 disabled:opacity-50">
        {loading ? <Loader2 size={14} className="animate-spin" /> : <Send size={14} />}
        Submit Quote
      </button>
    </form>
  );
};

// ─── TRACKING TIMELINE ────────────────────────────────────────────────────────
const TrackingTimeline = ({ events, deal }) => {
  const ICONS = {
    dispatched:    <Truck size={14}/>,
    in_transit:    <Navigation size={14}/>,
    port_loading:  <Anchor size={14}/>,
    port_arrival:  <Anchor size={14}/>,
    customs:       <Building2 size={14}/>,
    checkpoint:    <MapPin size={14}/>,
    arrived:       <MapPin size={14}/>,
    delivered:     <CheckCircle size={14}/>,
  };

  if (!events?.length) return (
    <div className="text-center py-8 text-gray-500 text-sm">No tracking events yet.</div>
  );

  return (
    <div className="space-y-0">
      {events.map((ev, i) => (
        <div key={ev.id} className="flex gap-3">
          <div className="flex flex-col items-center">
            <div className="w-8 h-8 rounded-full bg-emerald-500/20 border border-emerald-500/40 flex items-center justify-center text-emerald-400 shrink-0">
              {ICONS[ev.event_type] || <MapPin size={14}/>}
            </div>
            {i < events.length - 1 && <div className="w-px flex-1 bg-white/10 my-1" />}
          </div>
          <div className="pb-4 flex-1">
            <div className="flex items-start justify-between">
              <div>
                <p className="text-white text-sm font-bold capitalize">{ev.event_type.replace(/_/g, ' ')}</p>
                {ev.location_name && (
                  <p className="text-gray-400 text-xs flex items-center gap-1">
                    <MapPin size={10}/> {ev.location_name}
                    {ev.vessel_name && ` · ${ev.vessel_name}`}
                  </p>
                )}
                {ev.notes && <p className="text-gray-500 text-xs mt-0.5">{ev.notes}</p>}
              </div>
              <span className="text-gray-600 text-xs whitespace-nowrap ml-2">
                {new Date(ev.created_at).toLocaleDateString()}
              </span>
            </div>
          </div>
        </div>
      ))}
    </div>
  );
};

// ─── DEAL CARD ────────────────────────────────────────────────────────────────
const DealCard = ({ deal, userId, onRefresh }) => {
  const [expanded, setExpanded] = useState(false);
  const [tracking, setTracking] = useState(null);
  const [paying, setPaying] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [networkId, setNetworkId] = useState('');
  const [msg, setMsg] = useState('');

  const isBuyer    = deal.buyer_id    === userId;
  const isSupplier = deal.supplier_id === userId;

  const loadTracking = async () => {
    const res = await call(`/api/deals/${deal.id}/tracking`);
    setTracking(res);
  };

  useEffect(() => { if (expanded) loadTracking(); }, [expanded]);

  const handlePay = async () => {
    if (!networkId) { setMsg('Enter your DEUS Network ID'); return; }
    setPaying(true);
    try {
      const res = await call(`/api/deals/${deal.id}/initiate-payment`, 'POST', {
        payment_method: 'deus_ifb', buyer_network_id: networkId,
      });
      if (res.ok) {
        // Auto-confirm payment (in production, DEUS webhook would do this)
        await call(`/api/deals/${deal.id}/confirm-payment`, 'POST', { buyer_network_id: networkId });
        setMsg('Payment confirmed! Funds in escrow.');
        onRefresh();
      } else setMsg(res.error || 'Payment failed');
    } catch (err) { setMsg(err.message); }
    finally { setPaying(false); }
  };

  const handleDispatch = async () => {
    setPaying(true);
    const res = await call(`/api/deals/${deal.id}/dispatch`, 'POST', { supplier_id: userId });
    if (res.ok) { setMsg('Shipment dispatched via Skyhol!'); onRefresh(); }
    else setMsg(res.error || 'Dispatch failed');
    setPaying(false);
  };

  const handleConfirmDelivery = async () => {
    setConfirming(true);
    const res = await call(`/api/deals/${deal.id}/confirm-delivery`, 'POST', { buyer_id: userId });
    if (res.ok) { setMsg('Delivery confirmed! Funds released to supplier.'); onRefresh(); }
    else setMsg(res.error || 'Confirmation failed');
    setConfirming(false);
  };

  return (
    <div className="bg-white/5 border border-white/10 rounded-2xl overflow-hidden">
      <div className="p-4 cursor-pointer" onClick={() => setExpanded(!expanded)}>
        <div className="flex items-start justify-between">
          <div className="flex-1">
            <div className="flex items-center gap-2 mb-1">
              <span className="text-white font-black text-sm">{deal.mineral_type}</span>
              <StatusBadge status={deal.status} />
              {deal.skyhol_order_id && (
                <span className="text-xs px-2 py-0.5 rounded-full bg-blue-500/20 text-blue-400 border border-blue-500/30">Skyhol</span>
              )}
            </div>
            <p className="text-gray-400 text-xs">
              {deal.quantity} {deal.unit} · ${Number(deal.total_price).toLocaleString()} {deal.currency}
              {deal.incoterms && ` · ${deal.incoterms}`}
            </p>
            {deal.estimated_delivery_date && (
              <p className="text-xs text-emerald-400 mt-0.5">
                Est. delivery: {new Date(deal.estimated_delivery_date).toLocaleDateString()}
              </p>
            )}
          </div>
          <div className="flex items-center gap-2">
            <span className="text-gray-500 text-xs">{new Date(deal.created_at).toLocaleDateString()}</span>
            {expanded ? <ChevronUp size={16} className="text-gray-400" /> : <ChevronDown size={16} className="text-gray-400" />}
          </div>
        </div>
      </div>

      {expanded && (
        <div className="border-t border-white/10 p-4 space-y-4">
          {/* Action panels */}
          {isBuyer && deal.status === 'pending_payment' && (
            <div className="bg-yellow-400/10 border border-yellow-400/20 rounded-xl p-4 space-y-3">
              <p className="text-yellow-400 font-bold text-sm flex items-center gap-2">
                <CreditCard size={16}/> Pay via DEUS · IFB
              </p>
              <p className="text-gray-400 text-xs">
                Amount: <strong className="text-white">${Number(deal.total_price).toLocaleString()}</strong> held in escrow until delivery confirmed.
              </p>
              <input type="text" placeholder="Your DEUS Network ID (IFB-XXXX-...)"
                value={networkId} onChange={e => setNetworkId(e.target.value)}
                className="w-full bg-black/30 border border-yellow-400/30 rounded-xl px-3 py-2 text-white text-sm focus:outline-none" />
              <button onClick={handlePay} disabled={paying}
                className="w-full bg-yellow-400 hover:bg-yellow-300 text-black font-black py-2 rounded-xl text-sm flex items-center justify-center gap-2">
                {paying ? <Loader2 size={14} className="animate-spin"/> : <Zap size={14}/>}
                {paying ? 'Processing...' : 'Pay & Lock in Escrow'}
              </button>
            </div>
          )}

          {isSupplier && deal.status === 'escrowed' && (
            <div className="bg-emerald-500/10 border border-emerald-500/20 rounded-xl p-4 space-y-2">
              <p className="text-emerald-400 font-bold text-sm flex items-center gap-2">
                <Package size={16}/> Payment confirmed — prepare shipment
              </p>
              <p className="text-gray-400 text-xs">
                ${Number(deal.total_price).toLocaleString()} is in escrow. Dispatch when ready.
              </p>
              <button onClick={handleDispatch} disabled={paying}
                className="w-full bg-emerald-500 hover:bg-emerald-400 text-white font-black py-2 rounded-xl text-sm flex items-center justify-center gap-2">
                {paying ? <Loader2 size={14} className="animate-spin"/> : <Truck size={14}/>}
                {paying ? 'Dispatching...' : 'Dispatch via Skyhol'}
              </button>
            </div>
          )}

          {isBuyer && ['dispatched','in_transit','port_arrival','arrived'].includes(deal.status) && (
            <div className="bg-blue-500/10 border border-blue-500/20 rounded-xl p-4 space-y-2">
              <p className="text-blue-400 font-bold text-sm flex items-center gap-2">
                <CheckCircle size={16}/> Confirm delivery to release escrow
              </p>
              {deal.skyhol_tracking_url && (
                <a href={deal.skyhol_tracking_url} target="_blank" rel="noreferrer"
                  className="text-xs text-blue-400 underline flex items-center gap-1">
                  <Globe size={10}/> Track on Skyhol
                </a>
              )}
              <button onClick={handleConfirmDelivery} disabled={confirming}
                className="w-full bg-blue-500 hover:bg-blue-400 text-white font-black py-2 rounded-xl text-sm flex items-center justify-center gap-2">
                {confirming ? <Loader2 size={14} className="animate-spin"/> : <CheckCheck size={14}/>}
                {confirming ? 'Confirming...' : 'Confirm Delivery & Release Payment'}
              </button>
            </div>
          )}

          {msg && (
            <div className={`text-xs p-2 rounded-lg ${msg.includes('failed') || msg.includes('error') ? 'bg-red-500/20 text-red-400' : 'bg-emerald-500/20 text-emerald-400'}`}>
              {msg}
            </div>
          )}

          {/* Deal details */}
          <div className="grid grid-cols-2 gap-2 text-xs">
            {[
              ['Port of Loading', deal.port_of_loading],
              ['Destination Port', deal.destination_port],
              ['Incoterms', deal.incoterms],
              ['Payment', deal.payment_method === 'deus_ifb' ? 'DEUS · IFB' : deal.payment_method],
              ['Skyhol Order', deal.skyhol_order_id],
              ['Deal ID', deal.id?.slice(0,8) + '...'],
            ].filter(([,v]) => v).map(([k, v]) => (
              <div key={k} className="bg-white/5 rounded-xl p-2">
                <p className="text-gray-500">{k}</p>
                <p className="text-white font-medium">{v}</p>
              </div>
            ))}
          </div>

          {/* Tracking */}
          <div>
            <div className="flex items-center justify-between mb-3">
              <p className="text-sm font-bold text-white flex items-center gap-2"><Navigation size={14}/> Live Tracking</p>
              <button onClick={loadTracking} className="text-xs text-gray-400 hover:text-white flex items-center gap-1">
                <RefreshCw size={10}/> Refresh
              </button>
            </div>
            {tracking ? (
              <TrackingTimeline events={tracking.tracking} deal={deal} />
            ) : (
              <div className="text-center py-4 text-gray-500 text-xs"><Loader2 size={14} className="animate-spin mx-auto" /></div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

// ─── MAIN PAGE ────────────────────────────────────────────────────────────────
export default function Deals({ session }) {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const userId  = session?.user?.id;
  const [tab, setTab]         = useState('rfqs');
  const [myRfqs, setMyRfqs]   = useState([]);
  const [openRfqs, setOpenRfqs] = useState([]);
  const [myDeals, setMyDeals]   = useState({ as_buyer: [], as_supplier: [] });
  const [notifs, setNotifs]     = useState({ notifications: [], unread: 0 });
  const [loading, setLoading]   = useState(false);
  const prefillMineral = searchParams.get('mineral');
  const [showRFQForm, setShowRFQForm] = useState(!!prefillMineral);
  const [selectedRFQ, setSelectedRFQ] = useState(null);
  const [showQuoteForm, setShowQuoteForm] = useState(false);
  const [msg, setMsg] = useState('');

  const load = useCallback(async () => {
    if (!userId) return;
    setLoading(true);
    try {
      const [rfqRes, openRes, dealsRes, notifRes] = await Promise.all([
        call(`/api/deals/rfqs/mine?buyer_id=${userId}`),
        call('/api/deals/rfqs/open'),
        call(`/api/deals/mine?user_id=${userId}`),
        call(`/api/deals/notifications?user_id=${userId}`),
      ]);
      setMyRfqs(rfqRes.rfqs || []);
      setOpenRfqs(openRes.rfqs || []);
      setMyDeals(dealsRes);
      setNotifs(notifRes);
    } catch (e) { console.error(e); }
    finally { setLoading(false); }
  }, [userId]);

  useEffect(() => { load(); }, [load]);

  const markRead = async () => {
    await call('/api/deals/notifications/mark-read', 'POST', { user_id: userId });
    setNotifs(n => ({ ...n, unread: 0 }));
  };

  if (!userId) return (
    <div className="flex items-center justify-center h-screen bg-gray-950 text-white">
      Please log in to access deals.
    </div>
  );

  const allDeals = [...(myDeals.as_buyer || []), ...(myDeals.as_supplier || [])];
  const uniqueDeals = [...new Map(allDeals.map(d => [d.id, d])).values()];

  const TABS = [
    { id: 'rfqs',       label: 'My RFQs',      count: myRfqs.length },
    { id: 'open',       label: 'Open RFQs',    count: openRfqs.length },
    { id: 'deals',      label: 'My Deals',     count: uniqueDeals.length },
    { id: 'notifs',     label: 'Notifications', count: notifs.unread || 0, badge: true },
  ];

  return (
    <div className="flex h-screen bg-gray-950 text-white overflow-hidden">
      <AppSidebar session={session} activePage="deals" />

      <div className="flex-1 flex flex-col overflow-hidden">
        {/* Header */}
        <header className="flex items-center justify-between px-8 py-5 border-b border-white/10 bg-gray-950/80 backdrop-blur shrink-0">
          <div>
            <h1 className="text-2xl font-black text-white">Deal Room</h1>
            <p className="text-gray-500 text-sm">RFQ → Quote → Escrow → Skyhol → Delivery</p>
          </div>
          <div className="flex items-center gap-3">
            <button onClick={load} className="p-2 rounded-xl bg-white/5 hover:bg-white/10 border border-white/10 transition-all">
              <RefreshCw size={16} className={loading ? 'animate-spin text-yellow-400' : 'text-gray-400'} />
            </button>
            <button onClick={() => { setShowRFQForm(true); setTab('rfqs'); }}
              className="flex items-center gap-2 bg-yellow-400 hover:bg-yellow-300 text-black font-black px-4 py-2 rounded-xl text-sm transition-all">
              <Plus size={16}/> New RFQ
            </button>
          </div>
        </header>

        {/* Tabs */}
        <div className="flex gap-1 px-8 pt-4 shrink-0">
          {TABS.map(t => (
            <button key={t.id} onClick={() => { setTab(t.id); if (t.id === 'notifs') markRead(); }}
              className={`relative flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-bold transition-all ${
                tab === t.id ? 'bg-yellow-400 text-black' : 'text-gray-400 hover:text-white hover:bg-white/5'
              }`}>
              {t.label}
              {t.count > 0 && (
                <span className={`text-xs px-1.5 py-0.5 rounded-full font-black ${
                  tab === t.id ? 'bg-black/20 text-black' :
                  t.badge ? 'bg-red-500 text-white' : 'bg-white/10 text-gray-300'
                }`}>{t.count}</span>
              )}
            </button>
          ))}
        </div>

        {/* Content */}
        <div className="flex-1 overflow-y-auto px-8 py-6">

          {/* ── MY RFQs ── */}
          {tab === 'rfqs' && (
            <div className="space-y-4 max-w-3xl">
              {showRFQForm && (
                <div className="bg-white/5 border border-white/10 rounded-2xl p-6">
                  <div className="flex items-center justify-between mb-4">
                    <h2 className="font-black text-white">New Request for Quote</h2>
                    <button onClick={() => setShowRFQForm(false)}><X size={18} className="text-gray-400" /></button>
                  </div>
                  <RFQForm userId={userId} prefillMineral={prefillMineral} onSubmitted={(rfq) => {
                    setMyRfqs(r => [rfq, ...r]);
                    setShowRFQForm(false);
                    setMsg('RFQ sent to all suppliers!');
                  }} />
                </div>
              )}

              {msg && <div className="bg-emerald-500/20 border border-emerald-500/30 rounded-xl p-3 text-emerald-400 text-sm">{msg}</div>}

              {myRfqs.length === 0 && !showRFQForm && (
                <div className="text-center py-16 space-y-3">
                  <FileText size={40} className="mx-auto text-gray-600" />
                  <p className="text-gray-400">No RFQs yet.</p>
                  <button onClick={() => setShowRFQForm(true)}
                    className="bg-yellow-400 text-black font-black px-6 py-2 rounded-xl text-sm">
                    Submit your first RFQ
                  </button>
                </div>
              )}

              {myRfqs.map(rfq => (
                <div key={rfq.id} className="bg-white/5 border border-white/10 rounded-2xl p-4 hover:border-yellow-400/20 transition-all">
                  <div className="flex items-start justify-between">
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <span className="text-white font-black">{rfq.mineral_type}</span>
                        <StatusBadge status={rfq.status} />
                      </div>
                      <p className="text-gray-400 text-xs">{rfq.quantity} {rfq.unit}
                        {rfq.purity_min ? ` · ${rfq.purity_min}` : ''}
                        {rfq.destination_port ? ` · ${rfq.destination_port}` : ''}
                        {rfq.budget_max_per_unit ? ` · Budget: $${rfq.budget_max_per_unit}/${rfq.unit}` : ''}
                      </p>
                      {rfq.routing_notes && <p className="text-xs text-blue-400 mt-0.5">{rfq.routing_notes}</p>}
                    </div>
                    <div className="text-right">
                      <p className="text-emerald-400 text-xs font-bold">{rfq.quote_count || 0} quote{rfq.quote_count !== 1 ? 's' : ''}</p>
                      <p className="text-gray-600 text-xs">{new Date(rfq.created_at).toLocaleDateString()}</p>
                    </div>
                  </div>
                  {rfq.pending_quotes > 0 && (
                    <div className="mt-3 bg-yellow-400/10 border border-yellow-400/20 rounded-xl p-2 text-yellow-400 text-xs flex items-center gap-2">
                      <Bell size={12}/> {rfq.pending_quotes} new quote{rfq.pending_quotes !== 1 ? 's' : ''} waiting for review
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

          {/* ── OPEN RFQs (for suppliers) ── */}
          {tab === 'open' && (
            <div className="space-y-4 max-w-3xl">
              <p className="text-gray-400 text-sm">{openRfqs.length} open requests — submit quotes to win deals.</p>

              {openRfqs.map(rfq => (
                <div key={rfq.id} className="bg-white/5 border border-white/10 rounded-2xl p-4">
                  <div className="flex items-start justify-between mb-3">
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <span className="text-white font-black">{rfq.mineral_type}</span>
                        <StatusBadge status={rfq.status} />
                      </div>
                      <p className="text-gray-400 text-xs">
                        {rfq.quantity} {rfq.unit}
                        {rfq.purity_min ? ` · ${rfq.purity_min}` : ''}
                        {rfq.destination_port ? ` → ${rfq.destination_port}, ${rfq.destination_country || ''}` : ''}
                        {rfq.incoterms_preference ? ` · ${rfq.incoterms_preference}` : ''}
                      </p>
                      {rfq.routing_notes && (
                        <p className="text-xs text-blue-400 mt-0.5 flex items-center gap-1">
                          <Globe size={10}/> {rfq.routing_notes}
                        </p>
                      )}
                      {rfq.budget_max_per_unit && (
                        <p className="text-xs text-yellow-400 mt-0.5">Budget: max ${rfq.budget_max_per_unit}/{rfq.unit}</p>
                      )}
                      {rfq.description && <p className="text-gray-500 text-xs mt-1">{rfq.description}</p>}
                    </div>
                    <p className="text-gray-600 text-xs whitespace-nowrap">{new Date(rfq.created_at).toLocaleDateString()}</p>
                  </div>

                  {selectedRFQ?.id === rfq.id && showQuoteForm ? (
                    <div className="mt-3 border-t border-white/10 pt-3">
                      <QuoteForm rfq={rfq} supplierId={userId} onSubmitted={() => {
                        setShowQuoteForm(false);
                        setSelectedRFQ(null);
                        setMsg('Quote submitted!');
                        load();
                      }} />
                    </div>
                  ) : (
                    <button onClick={() => { setSelectedRFQ(rfq); setShowQuoteForm(true); }}
                      className="mt-2 w-full text-sm bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 border border-emerald-500/20 hover:border-emerald-500/40 py-2 rounded-xl font-bold transition-all flex items-center justify-center gap-2">
                      <Send size={14}/> Submit Quote
                    </button>
                  )}
                </div>
              ))}

              {openRfqs.length === 0 && (
                <div className="text-center py-16 text-gray-500">No open RFQs at the moment.</div>
              )}
            </div>
          )}

          {/* ── MY DEALS ── */}
          {tab === 'deals' && (
            <div className="space-y-3 max-w-3xl">
              {uniqueDeals.length === 0 && (
                <div className="text-center py-16 space-y-3">
                  <Package size={40} className="mx-auto text-gray-600" />
                  <p className="text-gray-400">No active deals yet.</p>
                  <p className="text-gray-600 text-sm">Submit an RFQ to get started.</p>
                </div>
              )}
              {uniqueDeals.map(deal => (
                <DealCard key={deal.id} deal={deal} userId={userId} onRefresh={load} />
              ))}
            </div>
          )}

          {/* ── NOTIFICATIONS ── */}
          {tab === 'notifs' && (
            <div className="space-y-2 max-w-2xl">
              {notifs.notifications?.length === 0 && (
                <div className="text-center py-16 text-gray-500">No notifications yet.</div>
              )}
              {notifs.notifications?.map(n => (
                <div key={n.id} className={`p-4 rounded-xl border transition-all ${
                  !n.read ? 'bg-yellow-400/5 border-yellow-400/20' : 'bg-white/3 border-white/10'
                }`}>
                  <div className="flex items-start justify-between">
                    <div>
                      <p className="text-white text-sm font-bold">{n.title}</p>
                      <p className="text-gray-400 text-xs mt-0.5">{n.message}</p>
                    </div>
                    <span className="text-gray-600 text-xs whitespace-nowrap ml-4">
                      {new Date(n.created_at).toLocaleDateString()}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
