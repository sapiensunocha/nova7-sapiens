import React, { useState, useEffect, useCallback } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard, Map as MapIcon, Settings, LogOut,
  Search, SlidersHorizontal, Star, MapPin, Package,
  ShoppingCart, Eye, ChevronLeft, ChevronRight, Plus,
  Filter, X, Loader2, Store, TrendingUp, Shield, AlertCircle
} from 'lucide-react';

// ─── MINERAL COLOR MAP ───────────────────────────────────────────────────────
const MINERAL_COLORS = {
  Gold:     '#F59E0B',
  Copper:   '#B45309',
  Cobalt:   '#6366F1',
  Coltan:   '#8B5CF6',
  Lithium:  '#10B981',
  Diamond:  '#E0F2FE',
  Tin:      '#6B7280',
  Iron:     '#DC2626',
  Zinc:     '#059669',
  Uranium:  '#84CC16',
  REE:      '#EC4899',
};

const MINERAL_TYPES = Object.keys(MINERAL_COLORS);
const UNITS = ['kg', 'ton', 'gram', 'oz'];
const SORT_OPTIONS = [
  { value: 'newest',    label: 'Newest' },
  { value: 'price_asc', label: 'Price Low → High' },
  { value: 'price_desc','label': 'Price High → Low' },
  { value: 'reviewed',  label: 'Most Reviewed' },
];

// ─── SUB-COMPONENTS ──────────────────────────────────────────────────────────

const StarRating = ({ rating = 0, size = 14 }) => (
  <div className="flex items-center gap-0.5">
    {[1,2,3,4,5].map(i => (
      <Star
        key={i}
        size={size}
        className={i <= Math.round(rating) ? 'text-yellow-400 fill-yellow-400' : 'text-gray-600'}
      />
    ))}
  </div>
);

const MineralBadge = ({ mineral }) => {
  const color = MINERAL_COLORS[mineral] || '#6B7280';
  return (
    <span
      className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-bold tracking-wide"
      style={{ backgroundColor: color + '22', color, border: `1px solid ${color}55` }}
    >
      {mineral}
    </span>
  );
};

const SkeletonCard = () => (
  <div className="bg-white/5 border border-white/10 rounded-2xl overflow-hidden animate-pulse">
    <div className="h-44 bg-white/10" />
    <div className="p-4 space-y-3">
      <div className="h-3 bg-white/10 rounded w-1/3" />
      <div className="h-5 bg-white/10 rounded w-3/4" />
      <div className="h-3 bg-white/10 rounded w-1/2" />
      <div className="flex gap-2 mt-4">
        <div className="h-9 bg-white/10 rounded-xl flex-1" />
        <div className="h-9 bg-white/10 rounded-xl flex-1" />
      </div>
    </div>
  </div>
);

const PlaceholderImage = ({ mineral }) => {
  const color = MINERAL_COLORS[mineral] || '#6B7280';
  return (
    <div
      className="w-full h-full flex flex-col items-center justify-center"
      style={{ background: `linear-gradient(135deg, ${color}15, ${color}30)` }}
    >
      <div className="text-5xl mb-2">
        {mineral === 'Gold' ? '⬡' : mineral === 'Diamond' ? '◈' : mineral === 'Lithium' ? '⚡' : '◉'}
      </div>
      <span className="text-xs font-bold tracking-widest uppercase" style={{ color }}>
        {mineral || 'Mineral'}
      </span>
    </div>
  );
};

const ListingCard = ({ listing }) => {
  const color = MINERAL_COLORS[listing.mineral_type] || '#6B7280';
  const image = listing.images?.[0] || null;
  const seller = listing.seller || {};
  const rating = seller.avg_rating ?? 0;

  return (
    <div className="group bg-white/5 backdrop-blur border border-white/10 rounded-2xl overflow-hidden hover:border-yellow-400/30 hover:bg-white/8 transition-all duration-300 flex flex-col shadow-xl">
      {/* Image */}
      <div className="relative h-44 overflow-hidden bg-black/40">
        {image ? (
          <img src={image} alt={listing.title} className="w-full h-full object-cover group-hover:scale-105 transition-transform duration-500" />
        ) : (
          <PlaceholderImage mineral={listing.mineral_type} />
        )}
        <div className="absolute top-3 left-3">
          <MineralBadge mineral={listing.mineral_type} />
        </div>
        {seller.is_verified && (
          <div className="absolute top-3 right-3 bg-emerald-500/20 border border-emerald-500/40 rounded-full p-1">
            <Shield size={12} className="text-emerald-400" />
          </div>
        )}
      </div>

      {/* Content */}
      <div className="p-4 flex flex-col flex-1">
        <h3 className="font-bold text-white text-sm leading-snug mb-2 line-clamp-2">{listing.title}</h3>

        {/* Seller */}
        <div className="flex items-center gap-2 mb-2">
          <div
            className="w-7 h-7 rounded-full flex items-center justify-center text-xs font-bold border"
            style={{ backgroundColor: color + '22', color, borderColor: color + '55' }}
          >
            {(seller.full_name || seller.username || 'S')[0].toUpperCase()}
          </div>
          <div className="min-w-0">
            <p className="text-xs text-gray-300 font-medium truncate">{seller.full_name || seller.username || 'Seller'}</p>
            <div className="flex items-center gap-1">
              <StarRating rating={rating} size={10} />
              <span className="text-xs text-gray-500">({seller.total_reviews ?? 0})</span>
            </div>
          </div>
        </div>

        {/* Location */}
        <div className="flex items-center gap-1 text-xs text-gray-500 mb-3">
          <MapPin size={11} />
          <span className="truncate">{listing.location_name || 'Location TBD'}</span>
        </div>

        {/* Price */}
        <div className="mt-auto">
          <div className="flex items-baseline gap-1 mb-1">
            <span className="text-xl font-black text-yellow-400">
              ${Number(listing.price_per_unit).toLocaleString()}
            </span>
            <span className="text-xs text-gray-400">/{listing.unit}</span>
          </div>
          <div className="flex items-center gap-1 text-xs text-gray-500 mb-3">
            <Package size={11} />
            <span>{Number(listing.quantity).toLocaleString()} {listing.unit} available</span>
          </div>

          {/* Actions */}
          <div className="flex gap-2">
            <Link
              to={`/marketplace/${listing.id}`}
              className="flex-1 bg-yellow-400 text-black text-xs font-bold py-2 rounded-xl text-center hover:bg-yellow-300 transition-colors flex items-center justify-center gap-1"
            >
              <ShoppingCart size={13} /> Buy Now
            </Link>
            <Link
              to={`/marketplace/${listing.id}`}
              className="flex-1 bg-white/10 text-white text-xs font-bold py-2 rounded-xl text-center hover:bg-white/20 transition-colors flex items-center justify-center gap-1 border border-white/10"
            >
              <Eye size={13} /> Details
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
};

const Sidebar = ({ filters, setFilters }) => {
  const updateFilter = (key, value) => setFilters(prev => ({ ...prev, [key]: value }));

  const toggleMineral = (mineral) => {
    setFilters(prev => {
      const minerals = prev.selectedMinerals.includes(mineral)
        ? prev.selectedMinerals.filter(m => m !== mineral)
        : [...prev.selectedMinerals, mineral];
      return { ...prev, selectedMinerals: minerals };
    });
  };

  return (
    <aside className="w-72 shrink-0 space-y-6">
      {/* Mineral Type */}
      <div className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-5">
        <h3 className="text-white font-bold mb-4 flex items-center gap-2 text-sm uppercase tracking-wider">
          <SlidersHorizontal size={15} className="text-yellow-400" /> Mineral Type
        </h3>
        <div className="space-y-2">
          {MINERAL_TYPES.map(mineral => {
            const color = MINERAL_COLORS[mineral];
            const checked = filters.selectedMinerals.includes(mineral);
            return (
              <label key={mineral} className="flex items-center gap-3 cursor-pointer group">
                <div
                  className="w-4 h-4 rounded flex items-center justify-center border-2 transition-all shrink-0"
                  style={{
                    borderColor: checked ? color : '#4b5563',
                    backgroundColor: checked ? color + '30' : 'transparent',
                  }}
                  onClick={() => toggleMineral(mineral)}
                >
                  {checked && <div className="w-2 h-2 rounded-sm" style={{ backgroundColor: color }} />}
                </div>
                <span className="text-sm text-gray-300 group-hover:text-white transition-colors">{mineral}</span>
                <span
                  className="ml-auto w-3 h-3 rounded-full shrink-0"
                  style={{ backgroundColor: color }}
                />
              </label>
            );
          })}
        </div>
      </div>

      {/* Price Range */}
      <div className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-5">
        <h3 className="text-white font-bold mb-4 text-sm uppercase tracking-wider">Price Range ($/unit)</h3>
        <div className="flex gap-3">
          <div className="flex-1">
            <label className="text-xs text-gray-500 mb-1 block">Min</label>
            <input
              type="number"
              value={filters.priceMin}
              onChange={e => updateFilter('priceMin', e.target.value)}
              placeholder="0"
              className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-white text-sm focus:outline-none focus:border-yellow-400/50"
            />
          </div>
          <div className="flex-1">
            <label className="text-xs text-gray-500 mb-1 block">Max</label>
            <input
              type="number"
              value={filters.priceMax}
              onChange={e => updateFilter('priceMax', e.target.value)}
              placeholder="∞"
              className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-white text-sm focus:outline-none focus:border-yellow-400/50"
            />
          </div>
        </div>
      </div>

      {/* Unit */}
      <div className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-5">
        <h3 className="text-white font-bold mb-4 text-sm uppercase tracking-wider">Unit</h3>
        <div className="grid grid-cols-2 gap-2">
          {UNITS.map(unit => (
            <button
              key={unit}
              onClick={() => updateFilter('unit', filters.unit === unit ? '' : unit)}
              className={`py-2 rounded-xl text-sm font-medium transition-all border ${
                filters.unit === unit
                  ? 'bg-yellow-400 text-black border-yellow-400'
                  : 'bg-white/5 text-gray-300 border-white/10 hover:border-yellow-400/30'
              }`}
            >
              {unit}
            </button>
          ))}
        </div>
      </div>

      {/* Location */}
      <div className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-5">
        <h3 className="text-white font-bold mb-4 text-sm uppercase tracking-wider">Location</h3>
        <input
          type="text"
          value={filters.location}
          onChange={e => updateFilter('location', e.target.value)}
          placeholder="Country, region…"
          className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-white text-sm focus:outline-none focus:border-yellow-400/50 placeholder-gray-600"
        />
      </div>

      {/* Verified Sellers */}
      <div className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-5">
        <label className="flex items-center justify-between cursor-pointer">
          <div>
            <p className="text-sm font-bold text-white">Verified Sellers Only</p>
            <p className="text-xs text-gray-500 mt-0.5">Show KYC-verified accounts</p>
          </div>
          <div
            className={`w-12 h-6 rounded-full relative transition-colors ${filters.verifiedOnly ? 'bg-yellow-400' : 'bg-white/10'}`}
            onClick={() => updateFilter('verifiedOnly', !filters.verifiedOnly)}
          >
            <div className={`absolute top-1 w-4 h-4 rounded-full bg-white transition-transform ${filters.verifiedOnly ? 'translate-x-7' : 'translate-x-1'}`} />
          </div>
        </label>
      </div>

      {/* Reset */}
      <button
        onClick={() => setFilters({ selectedMinerals: [], priceMin: '', priceMax: '', unit: '', location: '', verifiedOnly: false })}
        className="w-full py-2.5 rounded-xl border border-white/10 text-gray-400 hover:text-white hover:border-white/20 text-sm transition-all flex items-center justify-center gap-2"
      >
        <X size={14} /> Clear Filters
      </button>
    </aside>
  );
};

// ─── MAIN COMPONENT ──────────────────────────────────────────────────────────
export default function Marketplace() {
  const navigate = useNavigate();
  const supabase = window.supabaseClient;

  const [listings, setListings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [search, setSearch] = useState('');
  const [sort, setSort] = useState('newest');
  const [page, setPage] = useState(1);
  const [totalCount, setTotalCount] = useState(0);
  const [filters, setFilters] = useState({
    selectedMinerals: [],
    priceMin: '',
    priceMax: '',
    unit: '',
    location: '',
    verifiedOnly: false,
  });

  const PER_PAGE = 12;

  const fetchListings = useCallback(async () => {
    if (!supabase) return;
    setLoading(true);
    setError(null);

    try {
      let query = supabase
        .from('marketplace_listings')
        .select(`
          *,
          seller:user_profiles_extended!marketplace_listings_seller_id_fkey(
            id, full_name, username, avatar_url, avg_rating, total_reviews, is_verified
          )
        `, { count: 'exact' })
        .eq('status', 'active');

      if (search) {
        query = query.or(`title.ilike.%${search}%,mineral_type.ilike.%${search}%`);
      }
      if (filters.selectedMinerals.length > 0) {
        query = query.in('mineral_type', filters.selectedMinerals);
      }
      if (filters.priceMin) query = query.gte('price_per_unit', parseFloat(filters.priceMin));
      if (filters.priceMax) query = query.lte('price_per_unit', parseFloat(filters.priceMax));
      if (filters.unit)     query = query.eq('unit', filters.unit);
      if (filters.location) query = query.ilike('location_name', `%${filters.location}%`);
      if (filters.verifiedOnly) query = query.eq('seller.is_verified', true);

      if (sort === 'newest')     query = query.order('created_at', { ascending: false });
      if (sort === 'price_asc')  query = query.order('price_per_unit', { ascending: true });
      if (sort === 'price_desc') query = query.order('price_per_unit', { ascending: false });
      if (sort === 'reviewed')   query = query.order('review_count', { ascending: false });

      const from = (page - 1) * PER_PAGE;
      query = query.range(from, from + PER_PAGE - 1);

      const { data, error: fetchErr, count } = await query;
      if (fetchErr) throw fetchErr;

      setListings(data || []);
      setTotalCount(count || 0);
    } catch (err) {
      console.error('Marketplace fetch error:', err);
      setError('Failed to load listings. Please try again.');
      // Use demo data for graceful degradation
      setListings(DEMO_LISTINGS);
      setTotalCount(DEMO_LISTINGS.length);
    } finally {
      setLoading(false);
    }
  }, [supabase, search, filters, sort, page]);

  useEffect(() => {
    setPage(1);
  }, [search, filters, sort]);

  useEffect(() => {
    fetchListings();
  }, [fetchListings]);

  const totalPages = Math.ceil(totalCount / PER_PAGE);
  const activeFilterCount =
    filters.selectedMinerals.length +
    (filters.priceMin ? 1 : 0) +
    (filters.priceMax ? 1 : 0) +
    (filters.unit ? 1 : 0) +
    (filters.location ? 1 : 0) +
    (filters.verifiedOnly ? 1 : 0);

  return (
    <div className="flex min-h-screen bg-black text-white font-sans">
      {/* Background orbs */}
      <div className="fixed top-0 left-1/3 w-96 h-96 bg-yellow-500/5 rounded-full blur-[140px] pointer-events-none" />
      <div className="fixed bottom-1/3 right-1/4 w-80 h-80 bg-indigo-500/5 rounded-full blur-[120px] pointer-events-none" />

      {/* Sidebar Nav */}
      <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-50">
        <div className="p-6 border-b border-white/10 flex justify-center">
          <img src="/xeltis-logo.png" alt="Xeltis" className="h-10" style={{ filter: 'brightness(0) invert(1)' }} />
        </div>
        <nav className="flex-1 p-4 space-y-1">
          <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all text-sm">
            <LayoutDashboard size={18} /> Dashboard
          </Link>
          <Link to="/map" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all text-sm">
            <MapIcon size={18} /> Smart Grid
          </Link>
          <Link to="/marketplace" className="flex items-center gap-3 p-3 rounded-xl bg-yellow-400 text-black font-bold text-sm shadow-lg">
            <Store size={18} /> Marketplace
          </Link>
          <Link to="/investment" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all text-sm">
            <TrendingUp size={18} /> Investment
          </Link>
          <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all text-sm">
            <Settings size={18} /> Settings
          </Link>
        </nav>
        <div className="p-4 border-t border-white/10">
          <button
            onClick={async () => { await supabase?.auth.signOut(); navigate('/login'); }}
            className="flex items-center gap-3 p-3 rounded-xl text-gray-500 hover:text-red-400 hover:bg-red-400/10 transition-all w-full text-sm"
          >
            <LogOut size={18} /> Sign Out
          </button>
        </div>
      </aside>

      {/* Main content */}
      <div className="ml-64 flex-1 flex flex-col min-h-screen">
        {/* Top bar */}
        <header className="sticky top-0 z-40 bg-black/80 backdrop-blur-2xl border-b border-white/10 px-8 py-4">
          <div className="flex items-center gap-4">
            <div>
              <h1 className="text-2xl font-black tracking-tight text-white">Xeltis Marketplace</h1>
              <p className="text-xs text-gray-500 mt-0.5">
                {loading ? 'Loading…' : `${totalCount.toLocaleString()} active listing${totalCount !== 1 ? 's' : ''}`}
              </p>
            </div>

            {/* Search */}
            <div className="flex-1 max-w-lg ml-6 relative">
              <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
              <input
                type="text"
                value={search}
                onChange={e => setSearch(e.target.value)}
                placeholder="Search minerals, titles…"
                className="w-full bg-white/5 border border-white/10 rounded-xl pl-9 pr-4 py-2.5 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-yellow-400/40 transition-colors"
              />
              {search && (
                <button onClick={() => setSearch('')} className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-500 hover:text-white">
                  <X size={14} />
                </button>
              )}
            </div>

            {/* Sort */}
            <select
              value={sort}
              onChange={e => setSort(e.target.value)}
              className="bg-white/5 border border-white/10 rounded-xl px-3 py-2.5 text-sm text-white focus:outline-none focus:border-yellow-400/40"
            >
              {SORT_OPTIONS.map(o => <option key={o.value} value={o.value} className="bg-black">{o.label}</option>)}
            </select>

            {/* Sell button */}
            <Link
              to="/marketplace/create"
              className="flex items-center gap-2 bg-yellow-400 text-black px-5 py-2.5 rounded-xl font-bold text-sm hover:bg-yellow-300 transition-colors shadow-lg shadow-yellow-400/20 whitespace-nowrap"
            >
              <Plus size={16} /> Sell a Mineral
            </Link>
          </div>

          {/* Active filter chips */}
          {activeFilterCount > 0 && (
            <div className="flex items-center gap-2 mt-3 flex-wrap">
              <span className="text-xs text-gray-500 flex items-center gap-1"><Filter size={11} /> Active filters:</span>
              {filters.selectedMinerals.map(m => (
                <span key={m} className="inline-flex items-center gap-1 bg-white/10 text-white text-xs px-2.5 py-1 rounded-full border border-white/10">
                  {m}
                  <X size={10} className="cursor-pointer hover:text-red-400" onClick={() => setFilters(p => ({ ...p, selectedMinerals: p.selectedMinerals.filter(x => x !== m) }))} />
                </span>
              ))}
              {filters.unit && (
                <span className="inline-flex items-center gap-1 bg-white/10 text-white text-xs px-2.5 py-1 rounded-full border border-white/10">
                  Unit: {filters.unit}
                  <X size={10} className="cursor-pointer hover:text-red-400" onClick={() => setFilters(p => ({ ...p, unit: '' }))} />
                </span>
              )}
              {filters.verifiedOnly && (
                <span className="inline-flex items-center gap-1 bg-emerald-500/20 text-emerald-400 text-xs px-2.5 py-1 rounded-full border border-emerald-500/30">
                  <Shield size={10} /> Verified only
                  <X size={10} className="cursor-pointer hover:text-red-400" onClick={() => setFilters(p => ({ ...p, verifiedOnly: false }))} />
                </span>
              )}
            </div>
          )}
        </header>

        {/* Content area */}
        <div className="flex-1 flex gap-6 p-8">
          {/* Filter sidebar */}
          <Sidebar filters={filters} setFilters={setFilters} />

          {/* Grid */}
          <div className="flex-1 min-w-0">
            {error && (
              <div className="mb-6 bg-red-500/10 border border-red-500/30 rounded-2xl p-4 flex items-center gap-3 text-red-400 text-sm">
                <AlertCircle size={18} /> {error}
              </div>
            )}

            {loading ? (
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
                {Array.from({ length: 9 }).map((_, i) => <SkeletonCard key={i} />)}
              </div>
            ) : listings.length === 0 ? (
              /* Empty state */
              <div className="flex flex-col items-center justify-center py-24 text-center">
                <div className="w-24 h-24 rounded-full bg-yellow-400/10 flex items-center justify-center mb-6 border border-yellow-400/20">
                  <Store size={40} className="text-yellow-400" />
                </div>
                <h2 className="text-2xl font-black text-white mb-2">No listings found</h2>
                <p className="text-gray-500 mb-8 max-w-sm">
                  {activeFilterCount > 0 || search
                    ? "Try adjusting your filters or search terms."
                    : "Be the first to list a mineral on the Xeltis Marketplace."}
                </p>
                <div className="flex gap-3">
                  {(activeFilterCount > 0 || search) && (
                    <button
                      onClick={() => { setSearch(''); setFilters({ selectedMinerals: [], priceMin: '', priceMax: '', unit: '', location: '', verifiedOnly: false }); }}
                      className="px-6 py-2.5 rounded-xl border border-white/10 text-gray-300 hover:text-white hover:border-white/20 transition-all text-sm font-medium"
                    >
                      Clear all filters
                    </button>
                  )}
                  <Link
                    to="/marketplace/create"
                    className="px-6 py-2.5 rounded-xl bg-yellow-400 text-black font-bold text-sm hover:bg-yellow-300 transition-colors flex items-center gap-2"
                  >
                    <Plus size={15} /> Create Listing
                  </Link>
                </div>
              </div>
            ) : (
              <>
                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
                  {listings.map(listing => <ListingCard key={listing.id} listing={listing} />)}
                </div>

                {/* Pagination */}
                {totalPages > 1 && (
                  <div className="flex items-center justify-center gap-2 mt-10">
                    <button
                      onClick={() => setPage(p => Math.max(1, p - 1))}
                      disabled={page === 1}
                      className="p-2.5 rounded-xl border border-white/10 text-gray-400 hover:text-white hover:border-white/20 disabled:opacity-30 disabled:cursor-not-allowed transition-all"
                    >
                      <ChevronLeft size={18} />
                    </button>

                    {Array.from({ length: Math.min(7, totalPages) }, (_, i) => {
                      let pageNum;
                      if (totalPages <= 7) pageNum = i + 1;
                      else if (page <= 4) pageNum = i + 1;
                      else if (page >= totalPages - 3) pageNum = totalPages - 6 + i;
                      else pageNum = page - 3 + i;

                      return (
                        <button
                          key={pageNum}
                          onClick={() => setPage(pageNum)}
                          className={`w-10 h-10 rounded-xl text-sm font-bold transition-all border ${
                            page === pageNum
                              ? 'bg-yellow-400 text-black border-yellow-400'
                              : 'border-white/10 text-gray-400 hover:text-white hover:border-white/20'
                          }`}
                        >
                          {pageNum}
                        </button>
                      );
                    })}

                    <button
                      onClick={() => setPage(p => Math.min(totalPages, p + 1))}
                      disabled={page === totalPages}
                      className="p-2.5 rounded-xl border border-white/10 text-gray-400 hover:text-white hover:border-white/20 disabled:opacity-30 disabled:cursor-not-allowed transition-all"
                    >
                      <ChevronRight size={18} />
                    </button>
                  </div>
                )}

                <p className="text-center text-xs text-gray-600 mt-4">
                  Showing {Math.min((page - 1) * PER_PAGE + 1, totalCount)}–{Math.min(page * PER_PAGE, totalCount)} of {totalCount} listings
                </p>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

// ─── DEMO DATA (shown if Supabase fails) ─────────────────────────────────────
const DEMO_LISTINGS = [
  { id: '1', title: 'High-Grade Gold Ore Concentrate', mineral_type: 'Gold', price_per_unit: 1850, unit: 'oz', quantity: 500, location_name: 'Kibali, DRC', images: [], status: 'active', seller: { full_name: 'Kibali Mining Co.', avg_rating: 4.8, total_reviews: 124, is_verified: true } },
  { id: '2', title: 'Industrial Copper Cathodes 99.9%', mineral_type: 'Copper', price_per_unit: 9200, unit: 'ton', quantity: 120, location_name: 'Lubumbashi, DRC', images: [], status: 'active', seller: { full_name: 'CopperTrade Ltd', avg_rating: 4.5, total_reviews: 87, is_verified: true } },
  { id: '3', title: 'Battery-Grade Cobalt Hydroxide', mineral_type: 'Cobalt', price_per_unit: 33000, unit: 'ton', quantity: 45, location_name: 'Kolwezi, DRC', images: [], status: 'active', seller: { full_name: 'EV Minerals Inc.', avg_rating: 4.9, total_reviews: 56, is_verified: true } },
  { id: '4', title: 'Coltan Ore Run of Mine', mineral_type: 'Coltan', price_per_unit: 75, unit: 'kg', quantity: 2000, location_name: 'South Kivu, DRC', images: [], status: 'active', seller: { full_name: 'Eastern Minerals', avg_rating: 3.9, total_reviews: 23, is_verified: false } },
  { id: '5', title: 'Spodumene Lithium Concentrate', mineral_type: 'Lithium', price_per_unit: 4200, unit: 'ton', quantity: 85, location_name: 'Manono, DRC', images: [], status: 'active', seller: { full_name: 'Lithium Africa', avg_rating: 4.7, total_reviews: 41, is_verified: true } },
  { id: '6', title: 'Rough Diamond Parcel — Gem Quality', mineral_type: 'Diamond', price_per_unit: 8500, unit: 'gram', quantity: 12, location_name: 'Mbuji-Mayi, DRC', images: [], status: 'active', seller: { full_name: 'Prestige Diamonds', avg_rating: 5.0, total_reviews: 18, is_verified: true } },
];
