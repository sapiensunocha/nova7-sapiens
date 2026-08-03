import React, { useState, useEffect, useCallback } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Search, SlidersHorizontal, Star, MapPin, Package,
  ShoppingCart, Eye, ChevronLeft, ChevronRight, Plus,
  Filter, X, Loader2, Store, TrendingUp, Shield, AlertCircle
} from 'lucide-react';
import AppSidebar from '../components/AppSidebar';
import { MINERAL_COLORS, MINERAL_EMOJIS, MINERALS_LIST, PRODUCT_CATEGORIES, fetchCatalog } from '../services/marketplace';

const MINERAL_TYPES = MINERALS_LIST;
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
      <div className="text-5xl mb-2">{MINERAL_EMOJIS[mineral] || '◉'}</div>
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
  const rating = seller.rating_avg ?? 0;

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
            {(seller.display_name || 'S')[0].toUpperCase()}
          </div>
          <div className="min-w-0">
            <p className="text-xs text-gray-300 font-medium truncate">{seller.display_name || 'Seller'}</p>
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
  const [activeTab, setActiveTab] = useState('listings'); // 'listings' | 'catalog'
  const [catalog, setCatalog] = useState([]);
  const [catalogCategory, setCatalogCategory] = useState('All');
  const [catalogLoading, setCatalogLoading] = useState(false);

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
          seller:user_profiles_extended!marketplace_listings_seller_profile_fkey(
            id, display_name, avatar_url, rating_avg, total_reviews, is_verified, role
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
      // verifiedOnly filter applied client-side after fetch

      if (sort === 'newest')     query = query.order('created_at', { ascending: false });
      if (sort === 'price_asc')  query = query.order('price_per_unit', { ascending: true });
      if (sort === 'price_desc') query = query.order('price_per_unit', { ascending: false });
      if (sort === 'reviewed')   query = query.order('review_count', { ascending: false });

      const from = (page - 1) * PER_PAGE;
      query = query.range(from, from + PER_PAGE - 1);

      const { data, error: fetchErr, count } = await query;
      if (fetchErr) throw fetchErr;

      const results = filters.verifiedOnly
        ? (data || []).filter(l => l.seller?.is_verified)
        : (data || []);
      setListings(results);
      setTotalCount(count || 0);
    } catch (err) {
      console.error('Marketplace fetch error:', err);
      setError('Failed to load listings. Please try again.');
      setListings([]);
      setTotalCount(0);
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

  useEffect(() => {
    if (activeTab !== 'catalog') return;
    setCatalogLoading(true);
    fetchCatalog(catalogCategory === 'All' ? null : catalogCategory)
      .then(d => setCatalog(d.catalog || []))
      .catch(() => setCatalog([]))
      .finally(() => setCatalogLoading(false));
  }, [activeTab, catalogCategory]);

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

      <AppSidebar active="marketplace" />

      {/* Main content */}
      <div className="lg:ml-64 page-main flex-1 flex flex-col min-h-screen">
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
          {/* Tab bar */}
          <div className="flex items-center gap-1 mt-4 border-b border-white/10 pb-0">
            {[{id:'listings', label:'Listings'}, {id:'catalog', label:'Product Catalog'}].map(tab => (
              <button key={tab.id} onClick={() => setActiveTab(tab.id)}
                className={`px-5 py-2.5 text-sm font-bold rounded-t-xl transition-all border-b-2 -mb-px ${
                  activeTab === tab.id
                    ? 'text-yellow-400 border-yellow-400 bg-yellow-400/5'
                    : 'text-gray-500 border-transparent hover:text-gray-300'
                }`}>
                {tab.label}
              </button>
            ))}
          </div>
        </header>

        {/* Content area */}
        <div className="flex-1 flex gap-6 p-8">
          {/* Filter sidebar — only on listings tab */}
          {activeTab === 'listings' && <Sidebar filters={filters} setFilters={setFilters} />}

          {/* Catalog panel */}
          {activeTab === 'catalog' && (
            <div className="flex-1 min-w-0">
              {/* Category filter */}
              <div className="flex gap-2 flex-wrap mb-6">
                {PRODUCT_CATEGORIES.map(cat => (
                  <button key={cat} onClick={() => setCatalogCategory(cat)}
                    className={`px-4 py-1.5 rounded-full text-sm font-bold transition-all border ${
                      catalogCategory === cat
                        ? 'bg-yellow-400 text-black border-yellow-400'
                        : 'bg-white/5 text-gray-400 border-white/10 hover:border-yellow-400/30'
                    }`}>
                    {cat}
                  </button>
                ))}
              </div>
              {catalogLoading ? (
                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
                  {Array.from({length: 6}).map((_,i) => <SkeletonCard key={i}/>)}
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
                  {catalog.map((item, i) => {
                    const color = MINERAL_COLORS[item.mineral_type] || '#9CA3AF';
                    return (
                      <div key={i} className="bg-white/5 border border-white/10 rounded-2xl overflow-hidden hover:border-yellow-400/30 transition-all flex flex-col">
                        <div className="h-28 flex items-center justify-center" style={{background:`linear-gradient(135deg,${color}10,${color}25)`}}>
                          <span className="text-4xl">{MINERAL_EMOJIS[item.mineral_type] || '📦'}</span>
                        </div>
                        <div className="p-4 flex flex-col flex-1">
                          <div className="flex items-start justify-between gap-2 mb-1">
                            <p className="font-bold text-white text-sm leading-snug">{item.name}</p>
                            <span className="shrink-0 text-xs px-2 py-0.5 rounded-full font-bold" style={{backgroundColor:color+'20',color}}>{item.category}</span>
                          </div>
                          <p className="text-xs text-gray-500 leading-relaxed mb-3 flex-1">{item.description}</p>
                          <div className="flex items-center justify-between">
                            <p className="text-yellow-400 font-black">${item.typical_price?.toLocaleString()} <span className="text-gray-500 font-normal text-xs">/ {item.unit}</span></p>
                            <Link to="/marketplace/create" state={{prefill: item}}
                              className="text-xs bg-yellow-400 text-black px-3 py-1.5 rounded-xl font-bold hover:bg-yellow-300 transition-colors">
                              List This
                            </Link>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
              <p className="text-center text-xs text-gray-600 mt-8">Standard catalog prices are indicative. Final price set by seller.</p>
            </div>
          )}

          {/* Grid — listings tab */}
          {activeTab === 'listings' && <div className="flex-1 min-w-0">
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
          </div>}
        </div>
      </div>
    </div>
  );
}

