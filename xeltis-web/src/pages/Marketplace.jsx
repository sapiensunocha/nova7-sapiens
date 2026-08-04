import React, { useState, useEffect, useCallback } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Search, SlidersHorizontal, Star, MapPin, Package,
  ShoppingCart, Eye, ChevronLeft, ChevronRight, Plus,
  Filter, X, Loader2, Store, TrendingUp, Shield, AlertCircle,
  CheckCircle, Truck, FlaskConical, Wrench, Gem, BarChart3,
  ExternalLink, ChevronDown, ChevronUp, Globe, Award
} from 'lucide-react';
import AppSidebar from '../components/AppSidebar';
import { MINERAL_COLORS, MINERAL_EMOJIS, MINERALS_LIST, PRODUCT_CATEGORIES, fetchCatalog, fetchLivePrices } from '../services/marketplace';

const MINERAL_TYPES = MINERALS_LIST;
const UNITS = ['kg', 'ton', 'gram', 'oz'];
const SORT_OPTIONS = [
  { value: 'newest',    label: 'Newest' },
  { value: 'price_asc', label: 'Price Low → High' },
  { value: 'price_desc', label: 'Price High → Low' },
  { value: 'reviewed',  label: 'Most Reviewed' },
];

const CAT_ICONS = {
  All:          <Globe size={14} />,
  Minerals:     <Gem size={14} />,
  Equipment:    <Wrench size={14} />,
  Chemicals:    <FlaskConical size={14} />,
  'Lab Services': <BarChart3 size={14} />,
  Transport:    <Truck size={14} />,
};

// ─── HELPERS ─────────────────────────────────────────────────────────────────

const StarRating = ({ rating = 0, size = 14 }) => (
  <div className="flex items-center gap-0.5">
    {[1,2,3,4,5].map(i => (
      <Star key={i} size={size}
        className={i <= Math.round(rating) ? 'text-yellow-400 fill-yellow-400' : 'text-gray-600'} />
    ))}
  </div>
);

const MineralBadge = ({ mineral }) => {
  const color = MINERAL_COLORS[mineral] || '#6B7280';
  return (
    <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-bold tracking-wide"
      style={{ backgroundColor: color + '22', color, border: `1px solid ${color}55` }}>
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

// Real image with fallback
const MineralImage = ({ imageUrl, mineral, className = 'w-full h-full object-cover' }) => {
  const [failed, setFailed] = useState(false);
  const color = MINERAL_COLORS[mineral] || '#6B7280';
  if (imageUrl && !failed) {
    return <img src={imageUrl} alt={mineral} className={className}
      onError={() => setFailed(true)} />;
  }
  return (
    <div className="w-full h-full flex flex-col items-center justify-center"
      style={{ background: `linear-gradient(135deg, ${color}20, ${color}40)` }}>
      <div className="w-16 h-16 rounded-full flex items-center justify-center mb-2 border-2"
        style={{ backgroundColor: color + '30', borderColor: color + '60' }}>
        <span className="text-2xl font-black tracking-tighter" style={{ color }}>
          {mineral?.substring(0, 2).toUpperCase()}
        </span>
      </div>
      <span className="text-xs font-bold tracking-widest uppercase" style={{ color }}>{mineral}</span>
    </div>
  );
};

// ─── LISTING CARD ─────────────────────────────────────────────────────────────

const ListingCard = ({ listing }) => {
  const color = MINERAL_COLORS[listing.mineral_type] || '#6B7280';
  const image = listing.images?.[0] || null;
  const seller = listing.seller || {};
  const rating = seller.rating_avg ?? 0;
  return (
    <div className="group bg-white/5 backdrop-blur border border-white/10 rounded-2xl overflow-hidden hover:border-yellow-400/30 hover:bg-white/8 transition-all duration-300 flex flex-col shadow-xl">
      <div className="relative h-44 overflow-hidden bg-black/40">
        {image
          ? <img src={image} alt={listing.title} className="w-full h-full object-cover group-hover:scale-105 transition-transform duration-500" />
          : <MineralImage mineral={listing.mineral_type} />}
        <div className="absolute top-3 left-3"><MineralBadge mineral={listing.mineral_type} /></div>
        {seller.is_verified && (
          <div className="absolute top-3 right-3 bg-emerald-500/20 border border-emerald-500/40 rounded-full p-1">
            <Shield size={12} className="text-emerald-400" />
          </div>
        )}
      </div>
      <div className="p-4 flex flex-col flex-1">
        <h3 className="font-bold text-white text-sm leading-snug mb-2 line-clamp-2">{listing.title}</h3>
        <div className="flex items-center gap-2 mb-2">
          <div className="w-7 h-7 rounded-full flex items-center justify-center text-xs font-bold border"
            style={{ backgroundColor: color + '22', color, borderColor: color + '55' }}>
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
        <div className="flex items-center gap-1 text-xs text-gray-500 mb-3">
          <MapPin size={11} />
          <span className="truncate">{listing.location_name || 'Location TBD'}</span>
        </div>
        <div className="mt-auto">
          <div className="flex items-baseline gap-1 mb-1">
            <span className="text-xl font-black text-yellow-400">${Number(listing.price_per_unit).toLocaleString()}</span>
            <span className="text-xs text-gray-400">/{listing.unit}</span>
          </div>
          <div className="flex items-center gap-1 text-xs text-gray-500 mb-3">
            <Package size={11} />
            <span>{Number(listing.quantity).toLocaleString()} {listing.unit} available</span>
          </div>
          <div className="flex gap-2">
            <Link to={`/marketplace/${listing.id}`}
              className="flex-1 bg-yellow-400 text-black text-xs font-bold py-2 rounded-xl text-center hover:bg-yellow-300 transition-colors flex items-center justify-center gap-1">
              <ShoppingCart size={13} /> Buy Now
            </Link>
            <Link to={`/marketplace/${listing.id}`}
              className="flex-1 bg-white/10 text-white text-xs font-bold py-2 rounded-xl text-center hover:bg-white/20 transition-colors flex items-center justify-center gap-1 border border-white/10">
              <Eye size={13} /> Details
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
};

// ─── CATALOG CARD (compact) ────────────────────────────────────────────────────

const LivePriceBadge = ({ sourceType }) => {
  if (sourceType === 'live')    return <span className="text-xs px-1.5 py-0.5 rounded-full bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 font-bold">LIVE</span>;
  if (sourceType === 'monthly') return <span className="text-xs px-1.5 py-0.5 rounded-full bg-blue-500/20 text-blue-400 border border-blue-500/30 font-bold">IMF</span>;
  if (sourceType === 'proxy')   return <span className="text-xs px-1.5 py-0.5 rounded-full bg-amber-500/20 text-amber-400 border border-amber-500/30 font-bold">EST</span>;
  return null;
};

const CatalogCard = ({ item, onClick, livePrices, formatPrice, currency }) => {
  const color = MINERAL_COLORS[item.mineral_type] || '#9CA3AF';
  const lp = livePrices?.[item.mineral_type];
  const displayPrice = lp?.price ?? item.typical_price;
  const displayUnit  = lp?.unit  ?? `/${item.unit}`;
  const priceDiff    = lp && item.typical_price
    ? ((lp.price - item.typical_price) / item.typical_price * 100).toFixed(1)
    : null;

  return (
    <div onClick={() => onClick(item)}
      className="group bg-white/5 border border-white/10 rounded-2xl overflow-hidden hover:border-yellow-400/40 hover:bg-white/8 transition-all cursor-pointer flex flex-col shadow-lg">
      <div className="h-36 overflow-hidden relative">
        <MineralImage imageUrl={item.image_url} mineral={item.mineral_type}
          className="w-full h-full object-cover group-hover:scale-105 transition-transform duration-500" />
        <div className="absolute inset-0 bg-gradient-to-t from-black/60 to-transparent" />
        <div className="absolute top-2 left-2">
          <span className="text-xs px-2 py-0.5 rounded-full font-bold flex items-center gap-1"
            style={{ backgroundColor: color + '30', color, border: `1px solid ${color}50` }}>
            {CAT_ICONS[item.category]} {item.category}
          </span>
        </div>
        <div className="absolute top-2 right-2 flex flex-col items-end gap-1">
          {item.specifications?.['S purity (standard)'] && (
            <span className="bg-yellow-400/20 border border-yellow-400/40 rounded-full px-2 py-0.5 text-yellow-300 text-xs font-bold">95%+ purity</span>
          )}
          <LivePriceBadge sourceType={lp?.source_type} />
        </div>
      </div>
      <div className="p-4 flex flex-col flex-1">
        <h3 className="font-bold text-white text-sm leading-snug mb-1 line-clamp-2">{item.name}</h3>
        <div className="flex items-center gap-1 text-xs text-gray-500 mb-2">
          <Globe size={10} />
          <span className="truncate">{item.origin_regions?.slice(0,3).join(' · ')}</span>
        </div>
        {item.specifications && (
          <div className="text-xs text-gray-400 mb-3 line-clamp-1">
            {Object.entries(item.specifications)[0]?.join(': ')}
          </div>
        )}
        <div className="mt-auto flex items-center justify-between">
          <div>
            <div className="flex items-baseline gap-1">
              <span className="text-yellow-400 font-black text-base">{formatPrice ? formatPrice(displayPrice) : `$${Number(displayPrice).toLocaleString()}`}</span>
              <span className="text-gray-500 text-xs">{displayUnit}</span>
            </div>
            {priceDiff !== null && (
              <div className={`text-xs font-semibold ${parseFloat(priceDiff) >= 0 ? 'text-emerald-400' : 'text-red-400'}`}>
                {parseFloat(priceDiff) >= 0 ? '+' : ''}{priceDiff}% vs estimate
              </div>
            )}
          </div>
          <div className="flex items-center gap-1.5">
            <span className="text-xs text-gray-400 flex items-center gap-1">
              <CheckCircle size={11} className="text-emerald-400" />
              {item.suppliers?.filter(s => s.verified).length} verified
            </span>
          </div>
        </div>
        <button className="mt-3 w-full text-xs bg-white/10 hover:bg-yellow-400/20 text-gray-300 hover:text-yellow-300 border border-white/10 hover:border-yellow-400/30 py-1.5 rounded-xl font-medium transition-all flex items-center justify-center gap-1">
          <Eye size={12} /> View Full Details
        </button>
      </div>
    </div>
  );
};

// ─── CATALOG DETAIL PANEL ─────────────────────────────────────────────────────

const CatalogDetailPanel = ({ item, onClose, livePrices, formatPrice }) => {
  const [openSection, setOpenSection] = useState('specs');
  if (!item) return null;
  const color = MINERAL_COLORS[item.mineral_type] || '#6B7280';
  const lp = livePrices?.[item.mineral_type];

  const toggle = (s) => setOpenSection(openSection === s ? null : s);

  const Section = ({ id, title, icon, children }) => (
    <div className="border border-white/10 rounded-xl overflow-hidden">
      <button onClick={() => toggle(id)}
        className="w-full flex items-center justify-between px-4 py-3 bg-white/5 hover:bg-white/8 transition-colors">
        <span className="flex items-center gap-2 text-sm font-bold text-white">{icon} {title}</span>
        {openSection === id ? <ChevronUp size={16} className="text-gray-400" /> : <ChevronDown size={16} className="text-gray-400" />}
      </button>
      {openSection === id && <div className="px-4 py-4 bg-black/20">{children}</div>}
    </div>
  );

  return (
    <div className="fixed inset-0 z-50 flex" onClick={onClose}>
      {/* Backdrop */}
      <div className="absolute inset-0 bg-black/60 backdrop-blur-sm" />
      {/* Panel */}
      <div className="relative ml-auto w-full max-w-2xl h-full bg-gray-950 border-l border-white/10 overflow-y-auto flex flex-col"
        onClick={e => e.stopPropagation()}>

        {/* Header image */}
        <div className="h-56 relative shrink-0 overflow-hidden">
          <MineralImage imageUrl={item.image_url} mineral={item.mineral_type}
            className="w-full h-full object-cover" />
          <div className="absolute inset-0 bg-gradient-to-t from-gray-950 via-gray-950/40 to-transparent" />
          <button onClick={onClose}
            className="absolute top-4 right-4 bg-black/50 hover:bg-black/80 border border-white/20 rounded-full p-2 transition-colors">
            <X size={18} className="text-white" />
          </button>
          <div className="absolute bottom-4 left-5 right-5">
            <div className="flex items-start gap-3">
              <div className="w-12 h-12 rounded-xl flex items-center justify-center shrink-0 border-2"
                style={{ backgroundColor: color + '30', borderColor: color + '60' }}>
                <span className="text-base font-black" style={{ color }}>
                  {item.mineral_type?.substring(0, 2).toUpperCase()}
                </span>
              </div>
              <div>
                <h2 className="text-xl font-black text-white leading-tight">{item.name}</h2>
                <div className="flex items-center gap-2 mt-1">
                  <span className="text-xs px-2 py-0.5 rounded-full font-bold"
                    style={{ backgroundColor: color + '25', color, border: `1px solid ${color}50` }}>
                    {item.category}
                  </span>
                  <span className="text-xs text-gray-400">{item.origin_regions?.slice(0,3).join(' · ')}</span>
                </div>
              </div>
            </div>
          </div>
        </div>

        <div className="flex-1 p-5 space-y-4">
          {/* Price + qty strip */}
          <div className="grid grid-cols-3 gap-3">
            <div className="bg-white/5 border border-white/10 rounded-xl p-3 text-center relative">
              {lp ? (
                <>
                  <div className="absolute top-1.5 right-1.5"><LivePriceBadge sourceType={lp.source_type} /></div>
                  <p className="text-xs text-gray-500 mb-1">Live Market Price</p>
                  <p className="text-yellow-400 font-black text-lg">{formatPrice ? formatPrice(lp.price) : `$${Number(lp.price).toLocaleString()}`}</p>
                  <p className="text-xs text-gray-500 truncate">{lp.unit}</p>
                  <p className="text-xs text-gray-600 mt-1 truncate">{lp.source}</p>
                </>
              ) : (
                <>
                  <p className="text-xs text-gray-500 mb-1">Indicative Price</p>
                  <p className="text-yellow-400 font-black text-lg">{formatPrice ? formatPrice(item.typical_price) : `$${item.typical_price?.toLocaleString()}`}</p>
                  <p className="text-xs text-gray-500">/ {item.unit}</p>
                </>
              )}
            </div>
            <div className="bg-white/5 border border-white/10 rounded-xl p-3 text-center">
              <p className="text-xs text-gray-500 mb-1">Min Order</p>
              <p className="text-white font-bold text-lg">{item.qty_range?.min?.toLocaleString()}</p>
              <p className="text-xs text-gray-500">{item.qty_range?.unit || item.unit}</p>
            </div>
            <div className="bg-white/5 border border-white/10 rounded-xl p-3 text-center">
              <p className="text-xs text-gray-500 mb-1">Verified Suppliers</p>
              <p className="text-emerald-400 font-bold text-lg">{item.suppliers?.filter(s => s.verified).length || 0}</p>
              <p className="text-xs text-gray-500">of {item.suppliers?.length || 0} total</p>
            </div>
          </div>

          {/* Description */}
          <p className="text-sm text-gray-300 leading-relaxed">{item.description}</p>

          {/* Price reference */}
          <div className="bg-yellow-400/8 border border-yellow-400/20 rounded-xl px-4 py-3">
            <p className="text-xs text-yellow-400/70 font-medium uppercase tracking-wider mb-0.5">Price Reference</p>
            <p className="text-sm text-yellow-300 font-medium">{item.price_reference}</p>
            <p className="text-xs text-gray-500 mt-1">Source: {item.source}</p>
          </div>

          {/* Accordion sections */}
          <Section id="specs" title="Specifications" icon={<BarChart3 size={14} className="text-blue-400" />}>
            <div className="space-y-2">
              {Object.entries(item.specifications || {}).map(([k, v]) => (
                <div key={k} className="flex justify-between gap-4 py-1.5 border-b border-white/5 last:border-0">
                  <span className="text-xs text-gray-400 shrink-0">{k}</span>
                  <span className="text-xs text-white font-medium text-right">{v}</span>
                </div>
              ))}
            </div>
          </Section>

          <Section id="suppliers" title="Suppliers" icon={<Store size={14} className="text-emerald-400" />}>
            <div className="space-y-3">
              {(item.suppliers || []).map((s, i) => (
                <div key={i} className="flex items-start gap-3 p-3 bg-white/5 rounded-xl border border-white/8">
                  <div className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0"
                    style={{ backgroundColor: color + '20', border: `1px solid ${color}40` }}>
                    <span className="text-xs font-black" style={{ color }}>{s.name[0]}</span>
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-0.5">
                      <p className="text-sm font-bold text-white truncate">{s.name}</p>
                      {s.verified && <CheckCircle size={12} className="text-emerald-400 shrink-0" />}
                    </div>
                    <p className="text-xs text-gray-400">{s.region}</p>
                    <p className="text-xs text-gray-500 mt-0.5">{s.type}</p>
                  </div>
                </div>
              ))}
            </div>
          </Section>

          <Section id="logistics" title="Logistics & Delivery" icon={<Truck size={14} className="text-cyan-400" />}>
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <div className="bg-white/5 rounded-lg p-3 border border-white/8">
                  <p className="text-xs text-gray-500 mb-1">Incoterms</p>
                  <p className="text-xs text-white font-bold">{item.logistics?.incoterms}</p>
                </div>
                <div className="bg-white/5 rounded-lg p-3 border border-white/8">
                  <p className="text-xs text-gray-500 mb-1">Lead Time</p>
                  <p className="text-xs text-white font-bold">{item.logistics?.lead_time_days} days</p>
                </div>
              </div>
              <div className="bg-white/5 rounded-lg p-3 border border-white/8">
                <p className="text-xs text-gray-500 mb-2">Transport Modes</p>
                <div className="flex flex-wrap gap-1.5">
                  {(item.logistics?.transport_modes || []).map((m, i) => (
                    <span key={i} className="text-xs bg-cyan-400/10 text-cyan-300 border border-cyan-400/20 px-2 py-0.5 rounded-full">{m}</span>
                  ))}
                </div>
              </div>
              <div className="bg-white/5 rounded-lg p-3 border border-white/8">
                <p className="text-xs text-gray-500 mb-2">Key Ports / Hubs</p>
                <div className="flex flex-wrap gap-1.5">
                  {(item.logistics?.key_ports || []).map((p, i) => (
                    <span key={i} className="text-xs bg-white/8 text-gray-300 border border-white/10 px-2 py-0.5 rounded-full">{p}</span>
                  ))}
                </div>
              </div>
              {item.logistics?.notes && (
                <p className="text-xs text-gray-400 leading-relaxed bg-amber-400/5 border border-amber-400/15 rounded-lg p-3">
                  {item.logistics.notes}
                </p>
              )}
            </div>
          </Section>

          <Section id="certs" title="Certifications & Compliance" icon={<Award size={14} className="text-purple-400" />}>
            <div className="flex flex-wrap gap-2">
              {(item.certifications || []).map((c, i) => (
                <span key={i} className="flex items-center gap-1.5 text-xs bg-purple-400/10 text-purple-300 border border-purple-400/20 px-3 py-1.5 rounded-full font-medium">
                  <CheckCircle size={11} /> {c}
                </span>
              ))}
            </div>
          </Section>

          <Section id="origins" title="Origin Regions" icon={<Globe size={14} className="text-blue-400" />}>
            <div className="flex flex-wrap gap-2">
              {(item.origin_regions || []).map((r, i) => (
                <span key={i} className="flex items-center gap-1.5 text-xs bg-blue-400/10 text-blue-300 border border-blue-400/20 px-3 py-1.5 rounded-full">
                  <MapPin size={10} /> {r}
                </span>
              ))}
            </div>
          </Section>

          {/* CTAs */}
          <div className="flex gap-3 pt-2">
            <Link
              to={`/deals?mineral=${encodeURIComponent(item.mineral_type)}`}
              className="flex-1 bg-yellow-400 text-black font-bold text-sm py-3 rounded-xl text-center hover:bg-yellow-300 transition-colors flex items-center justify-center gap-2">
              <ShoppingCart size={16} /> Request Quote
            </Link>
            <Link to="/marketplace/create" state={{ prefill: item }}
              className="flex-1 bg-white/10 text-white font-bold text-sm py-3 rounded-xl text-center hover:bg-white/20 transition-colors border border-white/10 flex items-center justify-center gap-2">
              <Plus size={16} /> List This Product
            </Link>
          </div>
          <p className="text-center text-xs text-gray-600">
            Prices are indicative market references. Final price set by seller. Source: {item.source}
          </p>
        </div>
      </div>
    </div>
  );
};

// ─── SIDEBAR ─────────────────────────────────────────────────────────────────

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
                <div className="w-4 h-4 rounded flex items-center justify-center border-2 transition-all shrink-0"
                  style={{ borderColor: checked ? color : '#4b5563', backgroundColor: checked ? color + '30' : 'transparent' }}
                  onClick={() => toggleMineral(mineral)}>
                  {checked && <div className="w-2 h-2 rounded-sm" style={{ backgroundColor: color }} />}
                </div>
                <span className="text-sm text-gray-300 group-hover:text-white transition-colors">{mineral}</span>
                <span className="ml-auto w-3 h-3 rounded-full shrink-0" style={{ backgroundColor: color }} />
              </label>
            );
          })}
        </div>
      </div>
      <div className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-5">
        <h3 className="text-white font-bold mb-4 text-sm uppercase tracking-wider">Price Range ($/unit)</h3>
        <div className="flex gap-3">
          <div className="flex-1">
            <label className="text-xs text-gray-500 mb-1 block">Min</label>
            <input type="number" value={filters.priceMin}
              onChange={e => updateFilter('priceMin', e.target.value)} placeholder="0"
              className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-white text-sm focus:outline-none focus:border-yellow-400/50" />
          </div>
          <div className="flex-1">
            <label className="text-xs text-gray-500 mb-1 block">Max</label>
            <input type="number" value={filters.priceMax}
              onChange={e => updateFilter('priceMax', e.target.value)} placeholder="∞"
              className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-white text-sm focus:outline-none focus:border-yellow-400/50" />
          </div>
        </div>
      </div>
      <div className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-5">
        <h3 className="text-white font-bold mb-4 text-sm uppercase tracking-wider">Unit</h3>
        <div className="grid grid-cols-2 gap-2">
          {UNITS.map(unit => (
            <button key={unit} onClick={() => updateFilter('unit', filters.unit === unit ? '' : unit)}
              className={`py-2 rounded-xl text-sm font-medium transition-all border ${
                filters.unit === unit ? 'bg-yellow-400 text-black border-yellow-400' : 'bg-white/5 text-gray-300 border-white/10 hover:border-yellow-400/30'
              }`}>{unit}</button>
          ))}
        </div>
      </div>
      <div className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-5">
        <h3 className="text-white font-bold mb-4 text-sm uppercase tracking-wider">Location</h3>
        <input type="text" value={filters.location} onChange={e => updateFilter('location', e.target.value)}
          placeholder="Country, region…"
          className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-white text-sm focus:outline-none focus:border-yellow-400/50 placeholder-gray-600" />
      </div>
      <div className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-5">
        <label className="flex items-center justify-between cursor-pointer">
          <div>
            <p className="text-sm font-bold text-white">Verified Sellers Only</p>
            <p className="text-xs text-gray-500 mt-0.5">Show KYC-verified accounts</p>
          </div>
          <div className={`w-12 h-6 rounded-full relative transition-colors ${filters.verifiedOnly ? 'bg-yellow-400' : 'bg-white/10'}`}
            onClick={() => updateFilter('verifiedOnly', !filters.verifiedOnly)}>
            <div className={`absolute top-1 w-4 h-4 rounded-full bg-white transition-transform ${filters.verifiedOnly ? 'translate-x-7' : 'translate-x-1'}`} />
          </div>
        </label>
      </div>
      <button onClick={() => setFilters({ selectedMinerals: [], priceMin: '', priceMax: '', unit: '', location: '', verifiedOnly: false })}
        className="w-full py-2.5 rounded-xl border border-white/10 text-gray-400 hover:text-white hover:border-white/20 text-sm transition-all flex items-center justify-center gap-2">
        <X size={14} /> Clear Filters
      </button>
    </aside>
  );
};

// ─── MAIN ─────────────────────────────────────────────────────────────────────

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
  const [filters, setFilters] = useState({ selectedMinerals: [], priceMin: '', priceMax: '', unit: '', location: '', verifiedOnly: false });

  const [activeTab, setActiveTab] = useState('listings');
  const [catalog, setCatalog] = useState(() => {
    // Catalog is static — load synchronously, no spinner needed
    const d = fetchCatalog(null);
    return d instanceof Promise ? [] : (d.catalog || []);
  });
  const [catalogCategory, setCatalogCategory] = useState('All');
  const [selectedItem, setSelectedItem] = useState(null);
  const [livePrices, setLivePrices] = useState({});
  const [pricesLoading, setPricesLoading] = useState(false);
  const [pricesLastUpdated, setPricesLastUpdated] = useState(null);
  const [currency, setCurrency] = useState('USD');
  const [currencyRates, setCurrencyRates] = useState({});

  const PER_PAGE = 12;

  // Catalog is synchronous — filter client-side when category changes
  useEffect(() => {
    fetchCatalog(catalogCategory === 'All' ? null : catalogCategory)
      .then(d => setCatalog(d.catalog || []));
  }, [catalogCategory]);

  // Load live prices asynchronously — does not block catalog display
  useEffect(() => {
    setPricesLoading(true);
    fetchLivePrices()
      .then(d => {
        if (d?.prices) {
          setLivePrices(d.prices);
          setPricesLastUpdated(new Date());
        }
      })
      .catch(() => {})
      .finally(() => setPricesLoading(false));
  }, []);

  // Load currency rates from CDN (no key, cached 6h on CDN)
  useEffect(() => {
    fetch('https://cdn.jsdelivr.net/npm/@fawazahmed0/currency-api@latest/v1/currencies/usd.json')
      .then(r => r.json())
      .then(d => { if (d?.usd) setCurrencyRates(d.usd); })
      .catch(() => {});
  }, []);

  const CURRENCY_SYMBOLS = {
    USD: '$', EUR: '€', GBP: '£', JPY: '¥', CNY: '¥',
    AED: 'AED ', ZAR: 'R', AUD: 'A$', CAD: 'C$', CHF: 'CHF ',
    SGD: 'S$', BRL: 'R$', INR: '₹', NGN: '₦', ZAR: 'R',
  };
  const CURRENCIES = ['USD', 'EUR', 'GBP', 'CNY', 'AED', 'ZAR', 'AUD', 'CAD', 'CHF', 'JPY'];

  const formatPrice = (usdPrice) => {
    if (!usdPrice && usdPrice !== 0) return '—';
    const rate = currency !== 'USD' && currencyRates[currency.toLowerCase()] ? currencyRates[currency.toLowerCase()] : 1;
    const converted = Number(usdPrice) * rate;
    const sym = CURRENCY_SYMBOLS[currency] || currency + ' ';
    const decimals = converted >= 100 ? 0 : converted >= 1 ? 2 : 4;
    return `${sym}${converted.toLocaleString(undefined, { maximumFractionDigits: decimals, minimumFractionDigits: 0 })}`;
  };

  const filteredCatalog = catalog.filter(item =>
    filters.selectedMinerals.length === 0 ||
    filters.selectedMinerals.includes(item.mineral_type)
  );

  const fetchListings = useCallback(async () => {
    if (!supabase) return;
    setLoading(true); setError(null);
    try {
      let query = supabase
        .from('marketplace_listings')
        .select(`*, seller:user_profiles_extended!marketplace_listings_seller_profile_fkey(id, display_name, avatar_url, rating_avg, total_reviews, is_verified, role)`, { count: 'exact' })
        .eq('status', 'active');
      if (search) query = query.or(`title.ilike.%${search}%,mineral_type.ilike.%${search}%`);
      if (filters.selectedMinerals.length > 0) query = query.in('mineral_type', filters.selectedMinerals);
      if (filters.priceMin) query = query.gte('price_per_unit', parseFloat(filters.priceMin));
      if (filters.priceMax) query = query.lte('price_per_unit', parseFloat(filters.priceMax));
      if (filters.unit)     query = query.eq('unit', filters.unit);
      if (filters.location) query = query.ilike('location_name', `%${filters.location}%`);
      if (sort === 'newest')     query = query.order('created_at', { ascending: false });
      if (sort === 'price_asc')  query = query.order('price_per_unit', { ascending: true });
      if (sort === 'price_desc') query = query.order('price_per_unit', { ascending: false });
      if (sort === 'reviewed')   query = query.order('review_count', { ascending: false });
      const from = (page - 1) * PER_PAGE;
      query = query.range(from, from + PER_PAGE - 1);
      const { data, error: fetchErr, count } = await query;
      if (fetchErr) throw fetchErr;
      const results = filters.verifiedOnly ? (data || []).filter(l => l.seller?.is_verified) : (data || []);
      setListings(results); setTotalCount(count || 0);
    } catch (err) {
      console.error('Marketplace fetch error:', err);
      setError('Failed to load listings. Please try again.');
      setListings([]); setTotalCount(0);
    } finally { setLoading(false); }
  }, [supabase, search, filters, sort, page]);

  useEffect(() => { setPage(1); }, [search, filters, sort]);
  useEffect(() => { fetchListings(); }, [fetchListings]);

  const totalPages = Math.ceil(totalCount / PER_PAGE);
  const activeFilterCount = filters.selectedMinerals.length + (filters.priceMin ? 1 : 0) + (filters.priceMax ? 1 : 0) + (filters.unit ? 1 : 0) + (filters.location ? 1 : 0) + (filters.verifiedOnly ? 1 : 0);

  return (
    <div className="flex min-h-screen bg-black text-white font-sans">
      <div className="fixed top-0 left-1/3 w-96 h-96 bg-yellow-500/5 rounded-full blur-[140px] pointer-events-none" />
      <div className="fixed bottom-1/3 right-1/4 w-80 h-80 bg-indigo-500/5 rounded-full blur-[120px] pointer-events-none" />

      <AppSidebar active="marketplace" />

      <div className="lg:ml-64 page-main flex-1 flex flex-col min-h-screen">
        {/* Top bar */}
        <header className="sticky top-0 z-40 bg-black/80 backdrop-blur-2xl border-b border-white/10 px-8 py-4">
          <div className="flex items-center gap-4">
            <div>
              <h1 className="text-2xl font-black tracking-tight text-white">Xeltis Marketplace</h1>
              <p className="text-xs text-gray-500 mt-0.5">
                {loading ? 'Loading…' : `${totalCount.toLocaleString()} active listing${totalCount !== 1 ? 's' : ''} · ${filteredCatalog.length} catalog product${filteredCatalog.length !== 1 ? 's' : ''}`}
              </p>
            </div>
            <div className="flex-1 max-w-lg ml-6 relative">
              <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
              <input type="text" value={search} onChange={e => setSearch(e.target.value)}
                placeholder="Search minerals, titles…"
                className="w-full bg-white/5 border border-white/10 rounded-xl pl-9 pr-4 py-2.5 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-yellow-400/40 transition-colors" />
              {search && <button onClick={() => setSearch('')} className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-500 hover:text-white"><X size={14} /></button>}
            </div>
            <select value={sort} onChange={e => setSort(e.target.value)}
              className="bg-white/5 border border-white/10 rounded-xl px-3 py-2.5 text-sm text-white focus:outline-none focus:border-yellow-400/40">
              {SORT_OPTIONS.map(o => <option key={o.value} value={o.value} className="bg-black">{o.label}</option>)}
            </select>
            <Link to="/marketplace/create"
              className="flex items-center gap-2 bg-yellow-400 text-black px-5 py-2.5 rounded-xl font-bold text-sm hover:bg-yellow-300 transition-colors shadow-lg shadow-yellow-400/20 whitespace-nowrap">
              <Plus size={16} /> Sell a Mineral
            </Link>
          </div>

          {activeFilterCount > 0 && (
            <div className="flex items-center gap-2 mt-3 flex-wrap">
              <span className="text-xs text-gray-500 flex items-center gap-1"><Filter size={11} /> Active filters:</span>
              {filters.selectedMinerals.map(m => (
                <span key={m} className="inline-flex items-center gap-1 bg-white/10 text-white text-xs px-2.5 py-1 rounded-full border border-white/10">
                  {m} <X size={10} className="cursor-pointer hover:text-red-400" onClick={() => setFilters(p => ({ ...p, selectedMinerals: p.selectedMinerals.filter(x => x !== m) }))} />
                </span>
              ))}
              {filters.unit && (
                <span className="inline-flex items-center gap-1 bg-white/10 text-white text-xs px-2.5 py-1 rounded-full border border-white/10">
                  Unit: {filters.unit} <X size={10} className="cursor-pointer hover:text-red-400" onClick={() => setFilters(p => ({ ...p, unit: '' }))} />
                </span>
              )}
              {filters.verifiedOnly && (
                <span className="inline-flex items-center gap-1 bg-emerald-500/20 text-emerald-400 text-xs px-2.5 py-1 rounded-full border border-emerald-500/30">
                  <Shield size={10} /> Verified only <X size={10} className="cursor-pointer hover:text-red-400" onClick={() => setFilters(p => ({ ...p, verifiedOnly: false }))} />
                </span>
              )}
            </div>
          )}

          {/* Tab bar */}
          <div className="flex items-center gap-1 mt-4 border-b border-white/10 pb-0">
            {[{id:'listings', label:'Listings'}, {id:'catalog', label:'Product Catalog'}].map(tab => (
              <button key={tab.id} onClick={() => setActiveTab(tab.id)}
                className={`px-5 py-2.5 text-sm font-bold rounded-t-xl transition-all border-b-2 -mb-px ${
                  activeTab === tab.id ? 'text-yellow-400 border-yellow-400 bg-yellow-400/5' : 'text-gray-500 border-transparent hover:text-gray-300'
                }`}>{tab.label}</button>
            ))}
          </div>
        </header>

        {/* Content */}
        <div className="flex-1 flex gap-6 p-8">
          {activeTab === 'listings' && <Sidebar filters={filters} setFilters={setFilters} />}

          {/* ── LISTINGS TAB ── */}
          {activeTab === 'listings' && (
            <div className="flex-1 min-w-0 space-y-10">
              {/* Featured catalog strip */}
              {catalog.length > 0 && (
                <div>
                  <div className="flex items-center justify-between mb-4">
                    <div>
                      <h2 className="text-base font-black text-white">Available Products</h2>
                      <p className="text-xs text-gray-500 flex items-center gap-2 flex-wrap">
                        <span>{filteredCatalog.length} product{filteredCatalog.length !== 1 ? 's' : ''}
                        {filters.selectedMinerals.length > 0 ? ` matching ${filters.selectedMinerals.join(', ')}` : ' · all types'}</span>
                        {pricesLoading && <span className="flex items-center gap-1 text-yellow-400"><Loader2 size={10} className="animate-spin" /> fetching live prices…</span>}
                        {!pricesLoading && Object.keys(livePrices).length > 0 && (
                          <span className="flex items-center gap-1 text-emerald-400">
                            <CheckCircle size={10} /> {Object.keys(livePrices).length} live prices
                            {pricesLastUpdated && ` · ${pricesLastUpdated.toLocaleTimeString()}`}
                          </span>
                        )}
                        <span className="flex items-center gap-1">
                          <Globe size={10} className="text-gray-500" />
                          <select
                            value={currency}
                            onChange={e => setCurrency(e.target.value)}
                            className="bg-white/5 border border-white/10 rounded-md text-xs text-gray-300 px-1.5 py-0.5 cursor-pointer hover:border-yellow-400/40 focus:outline-none focus:border-yellow-400/60"
                          >
                            {['USD', 'EUR', 'GBP', 'CNY', 'AED', 'ZAR', 'AUD', 'CAD', 'CHF', 'JPY'].map(c => (
                              <option key={c} value={c} className="bg-gray-900">{c}</option>
                            ))}
                          </select>
                        </span>
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      {/* Category quick filter */}
                      <div className="flex gap-1.5 flex-wrap">
                        {PRODUCT_CATEGORIES.map(cat => (
                          <button key={cat} onClick={() => setCatalogCategory(cat)}
                            className={`flex items-center gap-1 px-3 py-1 rounded-full text-xs font-bold transition-all border ${
                              catalogCategory === cat ? 'bg-yellow-400 text-black border-yellow-400' : 'bg-white/5 text-gray-400 border-white/10 hover:border-yellow-400/30'
                            }`}>
                            {CAT_ICONS[cat]} {cat}
                          </button>
                        ))}
                      </div>
                      <button onClick={() => setActiveTab('catalog')}
                        className="text-xs text-yellow-400 hover:text-yellow-300 border border-yellow-400/30 hover:border-yellow-400/60 px-3 py-1 rounded-full transition-all whitespace-nowrap">
                        View all →
                      </button>
                    </div>
                  </div>
                  <div className="grid grid-cols-2 xl:grid-cols-3 gap-4">
                    {filteredCatalog.map((item, i) => (
                      <CatalogCard key={i} item={item} onClick={setSelectedItem} livePrices={livePrices} formatPrice={formatPrice} currency={currency} />
                    ))}
                  </div>
                </div>
              )}

              {/* Active marketplace listings */}
              <div>
                <div className="flex items-center justify-between mb-4">
                  <div>
                    <h2 className="text-base font-black text-white">Active Listings</h2>
                    <p className="text-xs text-gray-500">{totalCount} listing{totalCount !== 1 ? 's' : ''} from verified sellers</p>
                  </div>
                </div>

                {error && (
                  <div className="mb-6 bg-red-500/10 border border-red-500/30 rounded-2xl p-4 flex items-center gap-3 text-red-400 text-sm">
                    <AlertCircle size={18} /> {error}
                  </div>
                )}

                {loading ? (
                  <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
                    {Array.from({ length: 6 }).map((_, i) => <SkeletonCard key={i} />)}
                  </div>
                ) : listings.length === 0 ? (
                  <div className="flex flex-col items-center justify-center py-16 text-center bg-white/3 border border-white/8 rounded-2xl">
                    <div className="w-20 h-20 rounded-full bg-yellow-400/10 flex items-center justify-center mb-5 border border-yellow-400/20">
                      <Store size={36} className="text-yellow-400" />
                    </div>
                    <h3 className="text-xl font-black text-white mb-2">No listings yet</h3>
                    <p className="text-gray-500 mb-6 max-w-sm text-sm">
                      {activeFilterCount > 0 || search ? 'Try adjusting your filters.' : 'Be the first to list a product from our catalog above.'}
                    </p>
                    <div className="flex gap-3">
                      {(activeFilterCount > 0 || search) && (
                        <button onClick={() => { setSearch(''); setFilters({ selectedMinerals: [], priceMin: '', priceMax: '', unit: '', location: '', verifiedOnly: false }); }}
                          className="px-5 py-2 rounded-xl border border-white/10 text-gray-300 hover:text-white text-sm">Clear filters</button>
                      )}
                      <Link to="/marketplace/create"
                        className="px-5 py-2 rounded-xl bg-yellow-400 text-black font-bold text-sm hover:bg-yellow-300 flex items-center gap-2">
                        <Plus size={15} /> Create Listing
                      </Link>
                    </div>
                  </div>
                ) : (
                  <>
                    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
                      {listings.map(listing => <ListingCard key={listing.id} listing={listing} />)}
                    </div>
                    {totalPages > 1 && (
                      <div className="flex items-center justify-center gap-2 mt-10">
                        <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1}
                          className="p-2.5 rounded-xl border border-white/10 text-gray-400 hover:text-white disabled:opacity-30 disabled:cursor-not-allowed">
                          <ChevronLeft size={18} />
                        </button>
                        {Array.from({ length: Math.min(7, totalPages) }, (_, i) => {
                          let pn = totalPages <= 7 ? i+1 : page <= 4 ? i+1 : page >= totalPages-3 ? totalPages-6+i : page-3+i;
                          return (
                            <button key={pn} onClick={() => setPage(pn)}
                              className={`w-10 h-10 rounded-xl text-sm font-bold border transition-all ${pn === page ? 'bg-yellow-400 text-black border-yellow-400' : 'border-white/10 text-gray-400 hover:text-white'}`}>
                              {pn}
                            </button>
                          );
                        })}
                        <button onClick={() => setPage(p => Math.min(totalPages, p + 1))} disabled={page === totalPages}
                          className="p-2.5 rounded-xl border border-white/10 text-gray-400 hover:text-white disabled:opacity-30 disabled:cursor-not-allowed">
                          <ChevronRight size={18} />
                        </button>
                      </div>
                    )}
                  </>
                )}
              </div>
            </div>
          )}

          {/* ── CATALOG TAB ── */}
          {activeTab === 'catalog' && (
            <div className="flex-1 min-w-0">
              <div className="flex items-center justify-between mb-6">
                <div>
                  <h2 className="text-base font-black text-white">Product Catalog</h2>
                  <p className="text-xs text-gray-500">
                    {filteredCatalog.length} product{filteredCatalog.length !== 1 ? 's' : ''}
                    {filters.selectedMinerals.length > 0 ? ` · filtered: ${filters.selectedMinerals.join(', ')}` : ' · suppliers · logistics · specs · verifiable data'}
                  </p>
                </div>
                <div className="flex gap-2 flex-wrap">
                  {PRODUCT_CATEGORIES.map(cat => (
                    <button key={cat} onClick={() => setCatalogCategory(cat)}
                      className={`flex items-center gap-1.5 px-4 py-1.5 rounded-full text-sm font-bold transition-all border ${
                        catalogCategory === cat ? 'bg-yellow-400 text-black border-yellow-400' : 'bg-white/5 text-gray-400 border-white/10 hover:border-yellow-400/30'
                      }`}>
                      {CAT_ICONS[cat]} {cat}
                    </button>
                  ))}
                </div>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
                {filteredCatalog.map((item, i) => <CatalogCard key={i} item={item} onClick={setSelectedItem} livePrices={livePrices} formatPrice={formatPrice} currency={currency} />)}
              </div>
              <p className="text-center text-xs text-gray-600 mt-8">
                Standard catalog prices are indicative market references. Final price set by seller.
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Detail panel */}
      {selectedItem && <CatalogDetailPanel item={selectedItem} onClose={() => setSelectedItem(null)} livePrices={livePrices} formatPrice={formatPrice} />}
    </div>
  );
}
