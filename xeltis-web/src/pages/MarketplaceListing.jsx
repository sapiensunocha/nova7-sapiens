import React, { useState, useEffect, useCallback } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  ArrowLeft, Star, Shield, MapPin, Package, ChevronRight,
  ShoppingCart, Truck, FileText, AlertCircle, Clock, User,
  CheckCircle, Loader2, Store, ChevronLeft, ExternalLink, Plus, Minus,
  LayoutDashboard, Map as MapIcon, Settings, UserCircle, LogOut, Crosshair, Activity
} from 'lucide-react';

function Sidebar() {
  const navigate = useNavigate();
  const handleLogout = async () => {
    if (window.supabaseClient) await window.supabaseClient.auth.signOut();
    navigate('/login');
  };
  return (
    <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-50">
      <div className="p-6 border-b border-white/10 flex justify-center">
        <img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} />
      </div>
      <nav className="flex-1 p-4 space-y-2">
        <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><LayoutDashboard size={20} /> Portefeuille</Link>
        <Link to="/map" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><MapIcon size={20} /> Smart Grid</Link>
        <Link to="/marketplace" className="flex items-center gap-3 p-3 rounded-xl bg-yellow-400/10 border border-yellow-400/30 text-yellow-400 font-bold transition-all"><Store size={20} /> Marketplace</Link>
        <Link to="/projects" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Crosshair size={20} /> Mining Projects</Link>
        <Link to="/community" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Activity size={20} /> Communauté</Link>
        <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Settings size={20} /> Paramètres</Link>
      </nav>
      <div className="p-4 border-t border-white/10 space-y-2">
        <Link to="/profile" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 transition-all"><UserCircle size={20} /> Profil</Link>
        <button onClick={handleLogout} className="flex items-center gap-3 p-3 w-full rounded-xl text-red-400 hover:bg-red-500/10 transition-all"><LogOut size={20} /> Déconnexion</button>
      </div>
    </aside>
  );
}

const API = 'https://nova7-backend-382117221028.us-central1.run.app';

// ─── CONSTANTS ────────────────────────────────────────────────────────────────
const MINERAL_COLORS = {
  Gold:'#F59E0B', Copper:'#B45309', Cobalt:'#6366F1', Coltan:'#8B5CF6',
  Lithium:'#10B981', Diamond:'#E0F2FE', Tin:'#6B7280', Iron:'#DC2626',
  Zinc:'#059669', Uranium:'#84CC16', REE:'#EC4899',
};

// ─── HELPERS ─────────────────────────────────────────────────────────────────
const StarRating = ({ rating = 0, size = 14, showCount, count }) => (
  <div className="flex items-center gap-1">
    {[1,2,3,4,5].map(i => (
      <Star key={i} size={size} className={i <= Math.round(rating) ? 'text-yellow-400 fill-yellow-400' : 'text-gray-600'} />
    ))}
    {showCount && <span className="text-sm text-gray-400 ml-1">({count ?? 0})</span>}
  </div>
);

const MineralBadge = ({ mineral }) => {
  const color = MINERAL_COLORS[mineral] || '#6B7280';
  return (
    <span className="inline-flex items-center px-3 py-1 rounded-full text-sm font-bold" style={{ backgroundColor: color + '20', color, border: `1px solid ${color}40` }}>
      {mineral}
    </span>
  );
};

const PlaceholderImage = ({ mineral }) => {
  const color = MINERAL_COLORS[mineral] || '#6B7280';
  return (
    <div className="w-full h-full flex flex-col items-center justify-center" style={{ background: `linear-gradient(135deg, ${color}10, ${color}25)` }}>
      <div className="text-7xl mb-3">{mineral === 'Gold' ? '⬡' : mineral === 'Diamond' ? '◈' : '◉'}</div>
      <span className="text-sm font-bold tracking-widest uppercase" style={{ color }}>{mineral || 'Mineral'}</span>
    </div>
  );
};

// ─── SMART CONTRACT PREVIEW ───────────────────────────────────────────────────
const SmartContractPreview = ({ listing, quantity, totalPrice }) => {
  const releaseDate = new Date(Date.now() + 15 * 24 * 60 * 60 * 1000).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  const transportBudget = totalPrice * 0.08;
  const escrow = totalPrice;

  return (
    <div className="bg-indigo-950/40 border border-indigo-500/30 rounded-2xl p-5 space-y-3">
      <div className="flex items-center gap-2 mb-4">
        <div className="w-8 h-8 rounded-lg bg-indigo-500/20 flex items-center justify-center">
          <FileText size={16} className="text-indigo-400" />
        </div>
        <div>
          <h3 className="text-sm font-bold text-white">Smart Contract Preview</h3>
          <p className="text-xs text-indigo-400">Auto-generated escrow agreement</p>
        </div>
      </div>

      <div className="space-y-2.5 text-sm">
        <div className="flex justify-between items-center py-2 border-b border-white/5">
          <span className="text-gray-400">Escrow Amount</span>
          <span className="font-bold text-white">${escrow.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}</span>
        </div>
        <div className="flex justify-between items-center py-2 border-b border-white/5">
          <span className="text-gray-400">Transport Allocation (8%)</span>
          <span className="font-bold text-yellow-400">${transportBudget.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}</span>
        </div>
        <div className="flex justify-between items-center py-2 border-b border-white/5">
          <span className="text-gray-400">Auto-Release Timer</span>
          <span className="font-bold text-white flex items-center gap-1"><Clock size={12} /> 15 days after delivery</span>
        </div>
        <div className="flex justify-between items-center py-2">
          <span className="text-gray-400">Estimated Release Date</span>
          <span className="font-bold text-emerald-400">{releaseDate}</span>
        </div>
      </div>

      <div className="bg-indigo-500/10 border border-indigo-500/20 rounded-xl p-3 text-xs text-indigo-300 leading-relaxed mt-2">
        Funds are held in escrow until buyer confirms delivery or 15 days elapse. Transport cost is allocated from the escrow and released to the winning delivery bid upon pickup confirmation.
      </div>
    </div>
  );
};

// ─── REVIEWS SECTION ──────────────────────────────────────────────────────────
const ReviewsSection = ({ sellerId }) => {
  const [reviews, setReviews] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchReviews = async () => {
      const supabase = window.supabaseClient;
      if (!supabase || !sellerId) { setLoading(false); return; }

      try {
        const { data } = await supabase
          .from('seller_reviews')
          .select('*, reviewer:reviewer_id(full_name, avatar_url)')
          .eq('seller_id', sellerId)
          .order('created_at', { ascending: false })
          .limit(5);
        setReviews(data || []);
      } catch {
        setReviews([]);
      } finally {
        setLoading(false);
      }
    };
    fetchReviews();
  }, [sellerId]);

  if (loading) return <div className="flex justify-center py-8"><Loader2 className="animate-spin text-yellow-400" size={24} /></div>;

  if (reviews.length === 0) return (
    <div className="text-center py-8 text-gray-500">
      <Star size={32} className="mx-auto mb-2 opacity-30" />
      <p className="text-sm">No reviews yet</p>
    </div>
  );

  return (
    <div className="space-y-4">
      {reviews.map(r => (
        <div key={r.id} className="bg-white/5 border border-white/10 rounded-2xl p-4">
          <div className="flex items-start justify-between mb-2">
            <div className="flex items-center gap-2">
              <div className="w-8 h-8 rounded-full bg-yellow-400/20 flex items-center justify-center text-yellow-400 font-bold text-xs border border-yellow-400/20">
                {(r.reviewer?.full_name || 'B')[0].toUpperCase()}
              </div>
              <div>
                <p className="text-sm font-bold text-white">{r.reviewer?.full_name || 'Buyer'}</p>
                <p className="text-xs text-gray-500">{new Date(r.created_at).toLocaleDateString()}</p>
              </div>
            </div>
            <StarRating rating={r.rating} size={13} />
          </div>
          {r.comment && <p className="text-sm text-gray-300 leading-relaxed">{r.comment}</p>}
        </div>
      ))}
    </div>
  );
};

// ─── SELLER OTHER LISTINGS ────────────────────────────────────────────────────
const SellerOtherListings = ({ sellerId, currentListingId }) => {
  const [listings, setListings] = useState([]);

  useEffect(() => {
    const fetch = async () => {
      const supabase = window.supabaseClient;
      if (!supabase || !sellerId) return;
      try {
        const { data } = await supabase
          .from('marketplace_listings')
          .select('id, title, mineral_type, price_per_unit, unit, images')
          .eq('seller_id', sellerId)
          .eq('status', 'active')
          .neq('id', currentListingId)
          .limit(3);
        setListings(data || []);
      } catch { setListings([]); }
    };
    fetch();
  }, [sellerId, currentListingId]);

  if (listings.length === 0) return null;

  return (
    <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
      {listings.map(l => {
        const color = MINERAL_COLORS[l.mineral_type] || '#6B7280';
        return (
          <Link key={l.id} to={`/marketplace/${l.id}`} className="bg-white/5 border border-white/10 rounded-2xl overflow-hidden hover:border-yellow-400/30 transition-all">
            <div className="h-28 relative" style={{ background: `linear-gradient(135deg, ${color}15, ${color}25)` }}>
              {l.images?.[0]
                ? <img src={l.images[0]} alt={l.title} className="w-full h-full object-cover" />
                : <div className="w-full h-full flex items-center justify-center text-3xl">◉</div>
              }
            </div>
            <div className="p-3">
              <span className="text-xs font-bold px-2 py-0.5 rounded-full" style={{ backgroundColor: color + '20', color }}>{l.mineral_type}</span>
              <p className="text-sm text-white font-medium mt-1 line-clamp-2">{l.title}</p>
              <p className="text-yellow-400 font-bold text-sm mt-1">${Number(l.price_per_unit).toLocaleString()}/{l.unit}</p>
            </div>
          </Link>
        );
      })}
    </div>
  );
};

// ─── MAIN COMPONENT ──────────────────────────────────────────────────────────
export default function MarketplaceListing() {
  const { id } = useParams();
  const navigate = useNavigate();
  const supabase = window.supabaseClient;

  const [listing, setListing] = useState(null);
  const [seller, setSeller] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [activeImage, setActiveImage] = useState(0);
  const [quantity, setQuantity] = useState(1);
  const [buying, setBuying] = useState(false);
  const [activeTab, setActiveTab] = useState('description');

  const fetchListing = useCallback(async () => {
    if (!supabase || !id) return;
    setLoading(true);
    try {
      const { data, error: err } = await supabase
        .from('marketplace_listings')
        .select('*')
        .eq('id', id)
        .single();

      if (err) throw err;
      setListing(data);

      if (data.seller_id) {
        const { data: sellerData } = await supabase
          .from('user_profiles_extended')
          .select('*')
          .eq('id', data.seller_id)
          .single();
        setSeller(sellerData);
      }
    } catch (err) {
      console.error(err);
      setError('Listing not found.');
    } finally {
      setLoading(false);
    }
  }, [supabase, id]);

  useEffect(() => { fetchListing(); }, [fetchListing]);

  const handleBuy = async () => {
    const { data: { session } } = await supabase.auth.getSession();
    if (!session) { navigate('/login'); return; }

    setBuying(true);
    try {
      const res = await fetch(`${API}/api/marketplace/payment-intent`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${session.access_token}`,
        },
        body: JSON.stringify({ listing_id: id, quantity, buyer_id: session.user.id }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Failed to create order');
      navigate(`/marketplace/order/${json.order_id}`);
    } catch (err) {
      console.error(err);
      alert(err.message || 'Failed to create order. Please try again.');
    } finally {
      setBuying(false);
    }
  };

  if (loading) return (
    <div className="flex min-h-screen bg-black">
      <Sidebar />
      <div className="ml-64 flex-1 flex items-center justify-center">
        <div className="flex flex-col items-center gap-4">
          <Loader2 className="animate-spin text-yellow-400" size={40} />
          <p className="text-gray-400 text-sm">Loading listing…</p>
        </div>
      </div>
    </div>
  );

  if (error || !listing) return (
    <div className="flex min-h-screen bg-black">
      <Sidebar />
      <div className="ml-64 flex-1 flex items-center justify-center">
        <div className="text-center">
          <AlertCircle size={48} className="text-red-400 mx-auto mb-4" />
          <h2 className="text-xl font-bold text-white mb-2">Listing Not Found</h2>
          <p className="text-gray-400 mb-6">{error || 'This listing may have been removed.'}</p>
          <Link to="/marketplace" className="bg-yellow-400 text-black px-6 py-2.5 rounded-xl font-bold hover:bg-yellow-300 transition-colors">
            Back to Marketplace
          </Link>
        </div>
      </div>
    </div>
  );

  const images = listing.images || [];
  const hasImages = images.length > 0;
  const totalPrice = listing.price_per_unit * quantity;
  const color = MINERAL_COLORS[listing.mineral_type] || '#6B7280';
  const maxQty = Math.max(1, listing.quantity || 1);

  return (
    <div className="flex min-h-screen bg-black text-white font-sans">
      <Sidebar />
      <div className="ml-64 flex-1 overflow-y-auto">
      {/* Background orbs */}
      <div className="fixed top-0 left-1/3 w-96 h-96 bg-yellow-500/5 rounded-full blur-[140px] pointer-events-none" />

      {/* Top nav */}
      <header className="sticky top-0 z-40 bg-black/80 backdrop-blur-2xl border-b border-white/10 px-6 py-4 flex items-center gap-4">
        <button onClick={() => navigate(-1)} className="p-2 rounded-xl border border-white/10 text-gray-400 hover:text-white hover:border-white/20 transition-all">
          <ArrowLeft size={18} />
        </button>
        <div className="flex items-center gap-2 text-sm text-gray-400">
          <Link to="/marketplace" className="hover:text-white transition-colors flex items-center gap-1"><Store size={14} /> Marketplace</Link>
          <ChevronRight size={14} />
          <span className="text-white truncate max-w-xs">{listing.title}</span>
        </div>
      </header>

      <div className="max-w-7xl mx-auto px-6 py-8">
        <div className="grid grid-cols-1 lg:grid-cols-5 gap-8">

          {/* LEFT — Image gallery */}
          <div className="lg:col-span-3 space-y-4">
            {/* Main image */}
            <div className="aspect-video w-full rounded-2xl overflow-hidden border border-white/10 bg-black/40">
              {hasImages ? (
                <img src={images[activeImage]} alt={listing.title} className="w-full h-full object-cover" />
              ) : (
                <PlaceholderImage mineral={listing.mineral_type} />
              )}
            </div>

            {/* Thumbnails */}
            {images.length > 1 && (
              <div className="flex gap-3 overflow-x-auto pb-1">
                {images.map((img, i) => (
                  <button
                    key={i}
                    onClick={() => setActiveImage(i)}
                    className={`w-20 h-20 shrink-0 rounded-xl overflow-hidden border-2 transition-all ${i === activeImage ? 'border-yellow-400' : 'border-white/10 hover:border-white/30'}`}
                  >
                    <img src={img} alt="" className="w-full h-full object-cover" />
                  </button>
                ))}
              </div>
            )}

            {/* Tabs */}
            <div className="border-b border-white/10 flex gap-6">
              {[
                { id: 'description', label: 'Description' },
                { id: 'other',       label: `More from Seller` },
                { id: 'reviews',     label: 'Reviews' },
              ].map(tab => (
                <button
                  key={tab.id}
                  onClick={() => setActiveTab(tab.id)}
                  className={`pb-3 text-sm font-bold border-b-2 transition-all -mb-px ${
                    activeTab === tab.id ? 'border-yellow-400 text-yellow-400' : 'border-transparent text-gray-400 hover:text-white'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {/* Tab content */}
            <div>
              {activeTab === 'description' && (
                <div>
                  <p className="text-gray-300 leading-relaxed text-sm">
                    {listing.description || 'No description provided. Contact the seller for more details.'}
                  </p>

                  {/* Location map */}
                  <div className="mt-6">
                    <h3 className="text-white font-bold mb-3 flex items-center gap-2"><MapPin size={16} className="text-yellow-400" /> Location</h3>
                    {listing.lat && listing.lng ? (
                      <div className="rounded-2xl overflow-hidden border border-white/10 h-48">
                        <iframe
                          title="Location"
                          className="w-full h-full"
                          src={`https://www.openstreetmap.org/export/embed.html?bbox=${listing.lng - 0.1},${listing.lat - 0.1},${listing.lng + 0.1},${listing.lat + 0.1}&layer=mapnik&marker=${listing.lat},${listing.lng}`}
                          style={{ filter: 'invert(0.9) hue-rotate(180deg)' }}
                        />
                      </div>
                    ) : (
                      <div className="bg-white/5 border border-white/10 rounded-2xl p-6 flex items-center gap-3 text-gray-400">
                        <MapPin size={20} />
                        <div>
                          <p className="font-medium text-white">{listing.location_name || 'Location not specified'}</p>
                          {listing.lat && <p className="text-xs text-gray-500 mt-0.5">{listing.lat.toFixed(6)}, {listing.lng.toFixed(6)}</p>}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {activeTab === 'other' && (
                <SellerOtherListings sellerId={listing.seller_id} currentListingId={id} />
              )}

              {activeTab === 'reviews' && (
                <ReviewsSection sellerId={listing.seller_id} />
              )}
            </div>
          </div>

          {/* RIGHT — Purchase panel */}
          <div className="lg:col-span-2 space-y-4">
            {/* Title & badge */}
            <div>
              <div className="flex items-center gap-3 mb-3">
                <MineralBadge mineral={listing.mineral_type} />
                {listing.status === 'active' && (
                  <span className="text-xs text-emerald-400 font-bold bg-emerald-500/10 border border-emerald-500/20 px-2.5 py-1 rounded-full flex items-center gap-1">
                    <CheckCircle size={11} /> Active
                  </span>
                )}
              </div>
              <h1 className="text-2xl font-black text-white leading-tight">{listing.title}</h1>
            </div>

            {/* Seller card */}
            {seller && (
              <div className="bg-white/5 border border-white/10 rounded-2xl p-4">
                <div className="flex items-center gap-3">
                  <div
                    className="w-12 h-12 rounded-full flex items-center justify-center font-bold text-lg border-2"
                    style={{ backgroundColor: color + '20', color, borderColor: color + '40' }}
                  >
                    {(seller.full_name || seller.username || 'S')[0].toUpperCase()}
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <p className="font-bold text-white truncate">{seller.full_name || seller.username}</p>
                      {seller.is_verified && <Shield size={14} className="text-emerald-400 shrink-0" />}
                    </div>
                    <StarRating rating={seller.avg_rating || 0} size={13} showCount count={seller.total_reviews} />
                    <p className="text-xs text-gray-500 mt-0.5">{seller.total_sales ?? 0} sales completed</p>
                  </div>
                  <Link to={`/seller/${seller.id}`} className="text-xs text-yellow-400 hover:text-yellow-300 font-medium flex items-center gap-1 shrink-0">
                    Profile <ExternalLink size={11} />
                  </Link>
                </div>
              </div>
            )}

            {/* Price */}
            <div className="bg-white/5 border border-white/10 rounded-2xl p-5">
              <div className="flex items-baseline gap-2 mb-1">
                <span className="text-4xl font-black text-yellow-400">
                  ${Number(listing.price_per_unit).toLocaleString()}
                </span>
                <span className="text-gray-400 text-sm">per {listing.unit}</span>
              </div>
              <div className="flex items-center gap-4 text-sm text-gray-400 mt-2">
                <span className="flex items-center gap-1"><Package size={14} /> {Number(listing.quantity).toLocaleString()} {listing.unit} available</span>
                {listing.currency && listing.currency !== 'USD' && (
                  <span className="text-xs text-gray-500">Priced in {listing.currency}</span>
                )}
              </div>
            </div>

            {/* Quantity selector */}
            <div className="bg-white/5 border border-white/10 rounded-2xl p-5">
              <label className="text-sm font-bold text-white mb-3 block">Quantity ({listing.unit})</label>
              <div className="flex items-center gap-3">
                <button
                  onClick={() => setQuantity(q => Math.max(1, q - 1))}
                  className="w-10 h-10 rounded-xl bg-white/10 border border-white/10 flex items-center justify-center hover:bg-white/20 transition-colors disabled:opacity-30"
                  disabled={quantity <= 1}
                >
                  <Minus size={16} />
                </button>
                <input
                  type="number"
                  value={quantity}
                  min={1}
                  max={maxQty}
                  onChange={e => setQuantity(Math.min(maxQty, Math.max(1, parseInt(e.target.value) || 1)))}
                  className="flex-1 bg-black/40 border border-white/10 rounded-xl px-4 py-2.5 text-white text-center font-bold text-lg focus:outline-none focus:border-yellow-400/50"
                />
                <button
                  onClick={() => setQuantity(q => Math.min(maxQty, q + 1))}
                  className="w-10 h-10 rounded-xl bg-white/10 border border-white/10 flex items-center justify-center hover:bg-white/20 transition-colors disabled:opacity-30"
                  disabled={quantity >= maxQty}
                >
                  <Plus size={16} />
                </button>
              </div>
              <p className="text-xs text-gray-500 mt-2">Max: {maxQty.toLocaleString()} {listing.unit}</p>
            </div>

            {/* Total */}
            <div className="bg-yellow-400/10 border border-yellow-400/30 rounded-2xl p-4 flex items-center justify-between">
              <span className="text-sm font-medium text-gray-300">Total Price</span>
              <span className="text-2xl font-black text-yellow-400">
                ${totalPrice.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}
              </span>
            </div>

            {/* Smart contract */}
            <SmartContractPreview listing={listing} quantity={quantity} totalPrice={totalPrice} />

            {/* Delivery info */}
            <div className="bg-white/5 border border-white/10 rounded-2xl p-4 flex items-start gap-3">
              <Truck size={18} className="text-blue-400 shrink-0 mt-0.5" />
              <div>
                <p className="text-sm font-bold text-white">Open Delivery Network</p>
                <p className="text-xs text-gray-400 mt-0.5 leading-relaxed">
                  Delivery bids open to verified network carriers. Transport cost automatically allocated from your total (8%). You select the best bid.
                </p>
              </div>
            </div>

            {/* Buy Now */}
            <button
              onClick={handleBuy}
              disabled={buying}
              className="w-full bg-yellow-400 text-black font-black py-4 rounded-2xl text-lg hover:bg-yellow-300 transition-colors shadow-xl shadow-yellow-400/20 flex items-center justify-center gap-3 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {buying ? (
                <><Loader2 size={20} className="animate-spin" /> Processing…</>
              ) : (
                <><ShoppingCart size={20} /> Buy Now — ${totalPrice.toLocaleString(undefined, { minimumFractionDigits: 2 })}</>
              )}
            </button>

            <p className="text-center text-xs text-gray-600">
              By purchasing you agree to the Xeltis Marketplace terms and smart contract escrow terms.
            </p>
          </div>
        </div>
      </div>
      </div>
    </div>
  );
}
