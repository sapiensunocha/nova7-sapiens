import React, { useState, useEffect } from 'react';
import { useParams, Link } from 'react-router-dom';
import { BLOCK_TYPE_LABELS, BLOCK_TYPE_COLORS, fetchSkyholTracking } from '../services/marketplace';
import AppSidebar from '../components/AppSidebar';

const API = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';

const STATUS_COLORS = {
  pending_payment: 'bg-gray-500/20 text-gray-400',
  escrowed: 'bg-blue-500/20 text-blue-400',
  delivery_assigned: 'bg-purple-500/20 text-purple-400',
  in_transit: 'bg-orange-500/20 text-orange-400',
  delivered: 'bg-green-500/20 text-green-400',
  completed: 'bg-yellow-400/20 text-yellow-400',
  disputed: 'bg-red-500/20 text-red-400',
  refunded: 'bg-gray-400/20 text-gray-300',
};

export default function OrderTracking() {
  const { id } = useParams();
  const supabase = window.supabaseClient;
  const [order, setOrder] = useState(null);
  const [contract, setContract] = useState(null);
  const [blocks, setBlocks] = useState([]);
  const [userId, setUserId] = useState(null);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [chainResult, setChainResult] = useState(null);
  const [disputeModal, setDisputeModal] = useState(false);
  const [disputeReason, setDisputeReason] = useState('');
  const [checkpointModal, setCheckpointModal] = useState(false);
  const [cpNotes, setCpNotes] = useState('');
  const [actionLoading, setActionLoading] = useState(false);
  const [skyhol, setSkyhol] = useState(null);

  useEffect(() => {
    supabase.auth.getUser().then(({ data }) => setUserId(data.user?.id));
    fetchAll();
    fetchSkyholTracking(id).then(setSkyhol).catch(() => {});
  }, [id]);

  const fetchAll = async () => {
    setLoading(true);
    try {
      const [orderRes, blocksRes] = await Promise.all([
        supabase.from('marketplace_orders').select('*, marketplace_listings(title, mineral_type, unit), marketplace_contracts(*)').eq('id', id).single(),
        fetch(`${API}/api/marketplace/blockchain/${id}`).then(r => r.json()),
      ]);
      if (orderRes.data) { setOrder(orderRes.data); setContract(orderRes.data.marketplace_contracts); }
      setBlocks(blocksRes.blocks || []);
    } finally { setLoading(false); }
  };

  const verifyChain = async () => {
    setVerifying(true);
    const res = await fetch(`${API}/api/marketplace/verify-chain/${id}`).then(r => r.json());
    setChainResult(res);
    setVerifying(false);
  };

  const confirmDelivery = async () => {
    setActionLoading(true);
    await fetch(`${API}/api/marketplace/confirm-delivery`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ order_id: id, confirmed_by: userId }),
    });
    await fetchAll();
    setActionLoading(false);
  };

  const submitDispute = async () => {
    setActionLoading(true);
    await fetch(`${API}/api/marketplace/dispute`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ order_id: id, reason: disputeReason, raised_by: userId }),
    });
    setDisputeModal(false);
    await fetchAll();
    setActionLoading(false);
  };

  const addCheckpoint = async () => {
    setActionLoading(true);
    await fetch(`${API}/api/marketplace/checkpoint`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ order_id: id, notes: cpNotes, provider_id: userId }),
    });
    setCheckpointModal(false);
    await fetchAll();
    setActionLoading(false);
  };

  if (loading) return (
    <div className="flex min-h-screen bg-black">
      <AppSidebar active="marketplace" />
      <div className="lg:ml-64 page-main flex-1 flex items-center justify-center text-yellow-400 font-bold">Loading order...</div>
    </div>
  );
  if (!order) return (
    <div className="flex min-h-screen bg-black">
      <AppSidebar active="marketplace" />
      <div className="lg:ml-64 page-main flex-1 flex items-center justify-center text-red-400">Order not found.</div>
    </div>
  );

  const isBuyer = userId === order.buyer_id;
  const isSeller = userId === order.seller_id;
  const isProvider = userId === order.delivery_provider_id;
  const autoRelease = contract?.auto_release_at ? new Date(contract.auto_release_at).toLocaleDateString() : '—';

  return (
    <div className="flex min-h-screen bg-black text-white">
      <AppSidebar active="marketplace" />
      <div className="lg:ml-64 page-main flex-1 p-8 overflow-y-auto">
      <div className="max-w-4xl mx-auto py-2">
        <div className="flex items-center gap-4 mb-8">
          <Link to="/marketplace" className="text-gray-400 hover:text-white text-sm">← Marketplace</Link>
          <h1 className="text-xl font-black text-yellow-400">Order Tracking</h1>
          <span className={`ml-auto px-3 py-1 rounded-full text-xs font-bold ${STATUS_COLORS[order.status] || 'bg-gray-500/20 text-gray-400'}`}>
            {order.status?.replace(/_/g, ' ').toUpperCase()}
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Left: Order + Contract */}
          <div className="lg:col-span-1 space-y-4">
            {/* Order summary */}
            <div className="bg-white/5 border border-white/10 rounded-2xl p-5">
              <p className="text-xs font-bold text-gray-400 uppercase tracking-widest mb-3">Order</p>
              <p className="font-bold text-white">{order.marketplace_listings?.title}</p>
              <p className="text-sm text-gray-400 mt-1">{order.quantity} {order.marketplace_listings?.unit} · {order.marketplace_listings?.mineral_type}</p>
              <p className="text-2xl font-black text-yellow-400 mt-2">${order.total_price?.toLocaleString()}</p>
              <p className="text-xs text-gray-500 mt-1">Transport: ${order.transport_allocation?.toFixed(2)} allocated</p>
            </div>

            {/* Smart contract */}
            <div className="bg-blue-500/10 border border-blue-500/30 rounded-2xl p-5">
              <p className="text-xs font-bold text-blue-400 uppercase tracking-widest mb-3">🔐 Smart Contract</p>
              <div className="space-y-2 text-sm">
                <div className="flex justify-between"><span className="text-gray-400">Contract ID</span><span className="font-mono text-blue-300">{contract?.id?.slice(0, 8)}...</span></div>
                <div className="flex justify-between"><span className="text-gray-400">Escrow</span><span className="text-white font-bold">${contract?.escrow_amount?.toLocaleString()}</span></div>
                <div className="flex justify-between"><span className="text-gray-400">Auto-release</span><span className="text-white">{autoRelease}</span></div>
                <div className="flex justify-between"><span className="text-gray-400">Status</span>
                  <span className={`font-bold ${contract?.status === 'completed' ? 'text-green-400' : contract?.status === 'disputed' ? 'text-red-400' : 'text-yellow-400'}`}>
                    {contract?.status?.toUpperCase()}
                  </span>
                </div>
                <div className="mt-2 pt-2 border-t border-blue-500/20">
                  <p className="text-xs text-gray-500">Terms hash</p>
                  <p className="font-mono text-xs text-blue-300 break-all">{contract?.terms_hash?.slice(0, 32)}...</p>
                </div>
              </div>
            </div>

            {/* Chain verify */}
            <div className="bg-white/5 border border-white/10 rounded-2xl p-5">
              <p className="text-xs font-bold text-gray-400 uppercase tracking-widest mb-3">⛓ Chain Integrity</p>
              <button onClick={verifyChain} disabled={verifying}
                className="w-full py-2 bg-white/10 hover:bg-white/20 rounded-xl text-sm font-bold text-white transition-all disabled:opacity-50">
                {verifying ? 'Verifying...' : '🔍 Verify Blockchain'}
              </button>
              {chainResult && (
                <div className={`mt-3 p-3 rounded-xl text-sm font-bold ${chainResult.valid ? 'bg-green-500/10 text-green-400' : 'bg-red-500/10 text-red-400'}`}>
                  {chainResult.message}
                </div>
              )}
            </div>

            {/* Skyhol delivery tracking */}
            {skyhol && (
              <div className="bg-cyan-500/10 border border-cyan-500/30 rounded-2xl p-5">
                <p className="text-xs font-bold text-cyan-400 uppercase tracking-widest mb-3">🚚 Skyhol Live Delivery</p>
                {skyhol.dispatched ? (
                  <div className="space-y-2 text-sm">
                    <div className="flex justify-between"><span className="text-gray-400">Status</span>
                      <span className="font-bold text-cyan-300 capitalize">{skyhol.skyhol_status || 'Dispatched'}</span>
                    </div>
                    {skyhol.carrier && (
                      <div className="flex justify-between"><span className="text-gray-400">Carrier</span>
                        <span className="text-white">{skyhol.carrier}</span>
                      </div>
                    )}
                    {skyhol.checkpoints?.length > 0 && (
                      <div className="mt-2 pt-2 border-t border-cyan-500/20">
                        <p className="text-xs text-gray-500 mb-1">Checkpoints ({skyhol.checkpoints.length})</p>
                        {skyhol.checkpoints.slice(-2).map((cp, i) => (
                          <p key={i} className="text-xs text-gray-400">📍 {cp.location || cp.notes || 'Update'}</p>
                        ))}
                      </div>
                    )}
                    {skyhol.tracking_url && (
                      <a href={skyhol.tracking_url} target="_blank" rel="noopener noreferrer"
                        className="flex items-center justify-center gap-2 mt-3 w-full py-2 bg-cyan-500 hover:bg-cyan-600 text-white font-bold rounded-xl text-sm transition-all">
                        🔗 Track on Skyhol
                      </a>
                    )}
                  </div>
                ) : (
                  <p className="text-sm text-gray-500">Delivery not yet dispatched via Skyhol.</p>
                )}
              </div>
            )}

            {/* Actions */}
            {isBuyer && order.status === 'delivered' && (
              <div className="space-y-3">
                <button onClick={confirmDelivery} disabled={actionLoading}
                  className="w-full py-3 bg-green-500 hover:bg-green-600 text-white font-black rounded-xl transition-all disabled:opacity-50">
                  ✅ Confirm Receipt & Release Funds
                </button>
                <button onClick={() => setDisputeModal(true)}
                  className="w-full py-3 bg-red-500/20 border border-red-500/50 text-red-400 font-bold rounded-xl hover:bg-red-500/30 transition-all">
                  ⚠️ Raise Dispute
                </button>
              </div>
            )}
            {isProvider && ['delivery_assigned', 'in_transit'].includes(order.status) && (
              <button onClick={() => setCheckpointModal(true)}
                className="w-full py-3 bg-orange-500 hover:bg-orange-600 text-white font-black rounded-xl transition-all">
                📍 Add Delivery Checkpoint
              </button>
            )}
          </div>

          {/* Right: Blockchain timeline */}
          <div className="lg:col-span-2">
            <div className="bg-white/5 border border-white/10 rounded-2xl p-5">
              <p className="text-xs font-bold text-gray-400 uppercase tracking-widest mb-5">⛓ Blockchain Ledger — {blocks.length} blocks</p>
              {blocks.length === 0 && <p className="text-gray-500 text-sm">No blockchain events yet.</p>}
              <div className="relative">
                {blocks.map((block, i) => {
                  const color = BLOCK_TYPE_COLORS[block.block_type] || '#6B7280';
                  const label = BLOCK_TYPE_LABELS[block.block_type] || block.block_type;
                  return (
                    <div key={block.id} className="flex gap-4 pb-6 relative">
                      {/* Vertical line */}
                      {i < blocks.length - 1 && <div className="absolute left-4 top-8 bottom-0 w-0.5 bg-white/10" />}
                      {/* Block number badge */}
                      <div className="w-8 h-8 rounded-full flex items-center justify-center text-xs font-black flex-shrink-0 z-10"
                        style={{ backgroundColor: color + '22', border: `2px solid ${color}`, color }}>
                        #{block.block_number}
                      </div>
                      <div className="flex-1 bg-black/30 rounded-xl p-4 border border-white/5">
                        <div className="flex items-center justify-between mb-2">
                          <span className="text-sm font-bold" style={{ color }}>{label}</span>
                          <span className="text-xs text-gray-500">{new Date(block.created_at).toLocaleString()}</span>
                        </div>
                        <p className="font-mono text-xs text-gray-500 mb-2">Hash: {block.block_hash?.slice(0, 20)}...</p>
                        {block.data_json && (
                          <div className="text-xs text-gray-400 space-y-1">
                            {Object.entries(block.data_json).filter(([k]) => !['order_id','listing_id','stage_id','project_id'].includes(k)).slice(0, 3).map(([k, v]) => (
                              <p key={k}><span className="text-gray-500">{k}:</span> <span className="text-gray-300">{String(v).slice(0, 40)}</span></p>
                            ))}
                          </div>
                        )}
                        {block.verified_by && <p className="text-xs text-green-400 mt-1">✓ Verified</p>}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Dispute modal */}
      {disputeModal && (
        <div className="fixed inset-0 bg-black/80 flex items-center justify-center z-50 p-4">
          <div className="bg-gray-900 border border-red-500/30 rounded-2xl p-6 w-full max-w-md">
            <h3 className="text-lg font-black text-red-400 mb-4">Raise Dispute</h3>
            <textarea value={disputeReason} onChange={e => setDisputeReason(e.target.value)} rows={4}
              placeholder="Describe the issue in detail..."
              className="w-full bg-black border border-white/10 rounded-xl p-3 text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-red-500 mb-4" />
            <div className="flex gap-3">
              <button onClick={() => setDisputeModal(false)} className="flex-1 py-2 border border-white/20 rounded-xl text-gray-400 font-bold">Cancel</button>
              <button onClick={submitDispute} disabled={actionLoading || !disputeReason}
                className="flex-1 py-2 bg-red-500 rounded-xl text-white font-black disabled:opacity-50">
                {actionLoading ? 'Submitting...' : 'Submit Dispute'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Checkpoint modal */}
      {checkpointModal && (
        <div className="fixed inset-0 bg-black/80 flex items-center justify-center z-50 p-4">
          <div className="bg-gray-900 border border-orange-500/30 rounded-2xl p-6 w-full max-w-md">
            <h3 className="text-lg font-black text-orange-400 mb-4">Add Delivery Checkpoint</h3>
            <textarea value={cpNotes} onChange={e => setCpNotes(e.target.value)} rows={3}
              placeholder="Current location and status..."
              className="w-full bg-black border border-white/10 rounded-xl p-3 text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-orange-500 mb-4" />
            <div className="flex gap-3">
              <button onClick={() => setCheckpointModal(false)} className="flex-1 py-2 border border-white/20 rounded-xl text-gray-400 font-bold">Cancel</button>
              <button onClick={addCheckpoint} disabled={actionLoading}
                className="flex-1 py-2 bg-orange-500 rounded-xl text-white font-black disabled:opacity-50">
                {actionLoading ? 'Saving...' : '📍 Add Checkpoint'}
              </button>
            </div>
          </div>
        </div>
      )}
      </div>
    </div>
  );
}
