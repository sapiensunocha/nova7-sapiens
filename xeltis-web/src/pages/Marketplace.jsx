import React, { useState, useEffect, useCallback } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import SEO from '../components/SEO';
import {
  Search, SlidersHorizontal, Star, MapPin, Package,
  ShoppingCart, Eye, ChevronLeft, ChevronRight, Plus,
  Filter, X, Loader2, Store, TrendingUp, Shield, AlertCircle,
  CheckCircle, Truck, FlaskConical, Wrench, Gem, BarChart3,
  ExternalLink, ChevronDown, ChevronUp, Globe, Award, FileText, Mail, Send,
  FolderOpen, Microscope, DollarSign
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

// ─── LOA DOCUMENT GENERATOR ──────────────────────────────────────────────────

function generateLOAHtml({ item, lp, recipient, terms, refNum: providedRef }) {
  const refNum = providedRef || `XLT-LOA-${new Date().getFullYear()}-${Math.floor(100000 + Math.random() * 900000)}`;
  const dateStr = new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
  const validUntil = new Date(Date.now() + parseInt(terms.validity) * 86400000)
    .toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
  const priceDisplay = lp
    ? `USD ${Number(lp.price).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })} ${lp.unit}`
    : item.typical_price
      ? `USD ${Number(item.typical_price).toLocaleString(undefined, { minimumFractionDigits: 2 })} / ${item.unit}`
      : 'Price on Application (POA)';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>Xeltis LOA — ${item.mineral_type} — ${refNum}</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'Georgia', serif; font-size: 11pt; color: #1a1a1a; background: #fff; }
  @page { size: A4; margin: 20mm 18mm 20mm 18mm; }
  @media print { body { print-color-adjust: exact; -webkit-print-color-adjust: exact; } }

  .page { max-width: 794px; margin: 0 auto; padding: 40px 48px; min-height: 100vh; position: relative; }

  /* Header */
  .header { display: flex; justify-content: space-between; align-items: flex-start; padding-bottom: 18px; border-bottom: 3px solid #B8960C; margin-bottom: 22px; }
  .logo-block { display: flex; align-items: center; gap: 14px; }
  .logo-hex { width: 54px; height: 54px; background: linear-gradient(135deg, #B8960C, #F5C842); border-radius: 12px; display: flex; align-items: center; justify-content: center; }
  .logo-hex span { font-size: 22px; font-weight: 900; color: #fff; font-family: Arial, sans-serif; letter-spacing: -1px; }
  .logo-text h1 { font-size: 22pt; font-weight: 900; color: #B8960C; font-family: Arial, sans-serif; letter-spacing: 2px; }
  .logo-text p { font-size: 8pt; color: #555; letter-spacing: 1px; text-transform: uppercase; margin-top: 2px; }
  .ref-block { text-align: right; }
  .ref-block .ref-num { font-size: 9pt; font-weight: bold; color: #B8960C; font-family: Arial, sans-serif; letter-spacing: 1px; }
  .ref-block .ref-date { font-size: 8.5pt; color: #555; margin-top: 3px; }

  /* Doc title */
  .doc-title { text-align: center; margin-bottom: 22px; }
  .doc-title h2 { font-size: 16pt; font-weight: bold; color: #1a1a1a; font-family: Arial, sans-serif; text-transform: uppercase; letter-spacing: 3px; }
  .doc-title p { font-size: 9pt; color: #777; margin-top: 5px; text-transform: uppercase; letter-spacing: 1.5px; }
  .title-rule { height: 1px; background: #ddd; margin: 10px 0; }

  /* Address block */
  .address-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 22px; }
  .address-card { padding: 14px 16px; background: #f9f9f9; border-left: 3px solid #B8960C; }
  .address-card .label { font-size: 7.5pt; color: #999; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 6px; font-family: Arial, sans-serif; }
  .address-card p { font-size: 9.5pt; color: #222; line-height: 1.7; }
  .address-card strong { color: #000; }

  /* Section */
  .section { margin-bottom: 16px; }
  .section-title { font-size: 9pt; font-weight: bold; color: #B8960C; text-transform: uppercase; letter-spacing: 2px; font-family: Arial, sans-serif; margin-bottom: 8px; padding-bottom: 4px; border-bottom: 1px solid #e8e8e8; }
  .row-grid { display: grid; grid-template-columns: 38% 62%; gap: 0; }
  .row-grid .r { display: flex; border-bottom: 1px solid #f0f0f0; }
  .row-grid .r .k { flex: 0 0 38%; font-size: 9.5pt; color: #555; padding: 6px 8px 6px 0; }
  .row-grid .r .v { flex: 1; font-size: 9.5pt; color: #111; font-weight: bold; padding: 6px 0; }

  /* Highlight box */
  .price-box { background: linear-gradient(135deg, #fffbe6, #fef3c7); border: 1.5px solid #B8960C; border-radius: 6px; padding: 14px 18px; margin-bottom: 16px; display: flex; align-items: center; justify-content: space-between; }
  .price-box .label { font-size: 9pt; color: #7a5c00; text-transform: uppercase; letter-spacing: 1px; font-family: Arial, sans-serif; }
  .price-box .price { font-size: 18pt; font-weight: 900; color: #7a5c00; font-family: Arial, sans-serif; }
  .price-box .unit { font-size: 8pt; color: #a07800; margin-top: 2px; }

  /* Disclaimer */
  .disclaimer { background: #f8f8f8; border: 1px solid #ddd; border-radius: 4px; padding: 10px 14px; margin-bottom: 16px; }
  .disclaimer p { font-size: 7.5pt; color: #777; line-height: 1.6; }

  /* Signature */
  .sig-block { display: grid; grid-template-columns: 1fr 1fr; gap: 40px; margin-top: 24px; padding-top: 16px; border-top: 1px solid #ddd; }
  .sig-col .sig-line { border-bottom: 1.5px solid #1a1a1a; height: 40px; margin-bottom: 6px; }
  .sig-col .sig-name { font-size: 9.5pt; font-weight: bold; color: #1a1a1a; }
  .sig-col .sig-title { font-size: 8pt; color: #555; margin-top: 2px; }
  .sig-col .sig-date { font-size: 8pt; color: #777; margin-top: 1px; }

  .seal { width: 80px; height: 80px; border: 3px solid #B8960C; border-radius: 50%; display: flex; align-items: center; justify-content: center; position: absolute; right: 48px; bottom: 120px; opacity: 0.35; }
  .seal span { font-size: 7.5pt; color: #B8960C; text-transform: uppercase; letter-spacing: 0.5px; text-align: center; line-height: 1.4; font-family: Arial, sans-serif; font-weight: bold; }

  /* Footer */
  .footer { margin-top: 30px; padding-top: 10px; border-top: 1px solid #eee; display: flex; justify-content: space-between; align-items: center; }
  .footer p { font-size: 7pt; color: #aaa; }

  .print-btn { display: block; text-align: center; margin: 20px auto; padding: 10px 30px; background: #B8960C; color: #fff; border: none; border-radius: 6px; font-size: 12pt; font-family: Arial, sans-serif; cursor: pointer; }
  @media print { .print-btn { display: none; } .seal { opacity: 0.25; } }
</style>
</head>
<body>
<button class="print-btn" onclick="window.print()">⬇ Save as PDF / Print</button>
<div class="page">

  <!-- Header -->
  <div class="header">
    <div class="logo-block">
      <div class="logo-hex"><span>X</span></div>
      <div class="logo-text">
        <h1>XELTIS</h1>
        <p>Mining Intelligence · Commodity Markets</p>
      </div>
    </div>
    <div class="ref-block">
      <div class="ref-num">Ref: ${refNum}</div>
      <div class="ref-date">Date: ${dateStr}</div>
      <div class="ref-date" style="margin-top:2px">Valid until: ${validUntil}</div>
    </div>
  </div>

  <!-- Title -->
  <div class="doc-title">
    <div class="title-rule"></div>
    <h2>Letter of Availability &amp; Commodity Offer</h2>
    <p>${item.mineral_type} — Preliminary Soft Offer (PSO)</p>
    <div class="title-rule"></div>
  </div>

  <!-- Address grid -->
  <div class="address-grid">
    <div class="address-card">
      <div class="label">Addressed To</div>
      <p><strong>${recipient.name || '—'}</strong><br/>
      ${recipient.title ? recipient.title + '<br/>' : ''}
      ${recipient.company || '—'}<br/>
      ${recipient.address || ''}<br/>
      ${recipient.city ? recipient.city + ', ' : ''}${recipient.country || ''}</p>
      ${recipient.email ? `<p style="margin-top:6px;font-size:8.5pt;color:#555">${recipient.email}</p>` : ''}
    </div>
    <div class="address-card">
      <div class="label">Issued By</div>
      <p><strong>Xeltis International Ltd</strong><br/>
      Mining Intelligence Division<br/>
      World Disaster Center Network<br/>
      contact@xeltis.org<br/>
      www.xeltis.org</p>
    </div>
  </div>

  <!-- Opening -->
  <div class="section">
    <p style="font-size:10pt;line-height:1.8;color:#333;margin-bottom:14px">
      Dear ${recipient.name ? recipient.name.split(' ')[0] : 'Sir/Madam'},<br/><br/>
      We are pleased to present this Letter of Availability for the commodity listed below.
      Xeltis confirms availability of the specified material through its verified supply network
      and invites you to proceed with further commercial engagement on the terms herein.
    </p>
  </div>

  <!-- Price highlight -->
  <div class="price-box">
    <div>
      <div class="label">Indicative Unit Price</div>
      <div class="price">${priceDisplay.split(' ').slice(0,2).join(' ')}</div>
      <div class="unit">${priceDisplay.split(' ').slice(2).join(' ')} ${lp ? '· ' + (lp.source_type === 'live' ? 'Live market' : lp.source_type === 'proxy' ? 'Derived estimate' : 'Reference') : ''}</div>
    </div>
    <div style="text-align:right">
      <div class="label">Commodity</div>
      <div style="font-size:16pt;font-weight:900;color:#7a5c00;font-family:Arial">${item.mineral_type}</div>
      <div class="unit">${item.category || 'Mineral'}</div>
    </div>
  </div>

  <!-- Commodity Details -->
  <div class="section">
    <div class="section-title">Commodity Details</div>
    <div class="row-grid">
      <div class="r"><span class="k">Product</span><span class="v">${item.name}</span></div>
      <div class="r"><span class="k">Mineral Type</span><span class="v">${item.mineral_type}</span></div>
      <div class="r"><span class="k">Category</span><span class="v">${item.category || '—'}</span></div>
      <div class="r"><span class="k">Origin Regions</span><span class="v">${(item.origin_regions || []).join(', ') || '—'}</span></div>
      <div class="r"><span class="k">Quantity Available</span><span class="v">${terms.quantity ? Number(terms.quantity).toLocaleString() + ' Metric Tons' : 'Subject to Confirmation'}</span></div>
      <div class="r"><span class="k">Specifications</span><span class="v">${item.price_reference || '—'}</span></div>
    </div>
  </div>

  <!-- Commercial Terms -->
  <div class="section">
    <div class="section-title">Commercial &amp; Delivery Terms</div>
    <div class="row-grid">
      <div class="r"><span class="k">Incoterms</span><span class="v">${terms.incoterms} — ${terms.port || 'Port TBD'}</span></div>
      <div class="r"><span class="k">Payment Terms</span><span class="v">${terms.payment}</span></div>
      <div class="r"><span class="k">Currency</span><span class="v">United States Dollars (USD)</span></div>
      <div class="r"><span class="k">Lead Time</span><span class="v">${item.logistics?.lead_time_days ? item.logistics.lead_time_days + ' business days after contract' : '30–60 days after contract execution'}</span></div>
      <div class="r"><span class="k">Transport</span><span class="v">${(item.logistics?.transport_modes || ['Sea Freight']).join(', ')}</span></div>
      <div class="r"><span class="k">Loading Port</span><span class="v">${(item.logistics?.key_ports || []).slice(0,2).join(', ') || terms.port || 'As agreed'}</span></div>
    </div>
  </div>

  <!-- Insurance & Quality -->
  <div class="section">
    <div class="section-title">Insurance &amp; Quality Assurance</div>
    <div class="row-grid">
      <div class="r"><span class="k">Insurance</span><span class="v">${terms.insurance === 'seller' ? 'Covered by Seller (included in price)' : terms.insurance === 'buyer' ? 'Buyer to Arrange Own Coverage' : 'All Risk Marine Insurance, ICC(A)'}</span></div>
      <div class="r"><span class="k">Inspection</span><span class="v">SGS / Intertek at load port — certificate required</span></div>
      <div class="r"><span class="k">Certifications</span><span class="v">${(item.certifications || ['ISO 9001']).slice(0,3).join(', ')}</span></div>
      <div class="r"><span class="k">Packaging</span><span class="v">As per commodity standard / buyer specification</span></div>
    </div>
  </div>

  ${terms.notes ? `<div class="section">
    <div class="section-title">Additional Terms &amp; Notes</div>
    <p style="font-size:9.5pt;color:#333;line-height:1.7;padding:8px 0">${terms.notes}</p>
  </div>` : ''}

  <!-- Disclaimer -->
  <div class="disclaimer">
    <p><strong>DISCLAIMER:</strong> This document constitutes a preliminary soft offer only and does not represent
    a legally binding contract. All quantities, pricing and terms are subject to final management approval,
    satisfactory completion of buyer KYC/AML verification, and execution of a formal Sales &amp; Purchase Agreement.
    Xeltis reserves the right to modify or withdraw this offer without prior notice. This offer is subject to prior sale.
    Prices are indicative market references as of the date of issue.</p>
  </div>

  <!-- Signature -->
  <div class="sig-block">
    <div class="sig-col">
      <div class="sig-line"></div>
      <div class="sig-name">Michael Sapiensndatabaye</div>
      <div class="sig-title">Chief Executive Officer</div>
      <div class="sig-title">Xeltis International Ltd</div>
      <div class="sig-date">${dateStr}</div>
    </div>
    <div class="sig-col">
      <div class="sig-line"></div>
      <div class="sig-name">${recipient.name || '_______________________'}</div>
      <div class="sig-title">Recipient Acknowledgement</div>
      <div class="sig-title">${recipient.company || ''}</div>
      <div class="sig-date">Date: _________________</div>
    </div>
  </div>

  <!-- Seal -->
  <div class="seal"><span>XELTIS<br/>MINING<br/>INTELLIGENCE<br/>VERIFIED</span></div>

  <!-- Footer -->
  <div class="footer">
    <p>Xeltis International Ltd · Mining Intelligence Division · contact@xeltis.org</p>
    <p>Ref: ${refNum} · ${dateStr} · CONFIDENTIAL</p>
  </div>
</div>
<button class="print-btn" onclick="window.print()">⬇ Save as PDF / Print</button>
</body></html>`;
}

// generateLOAEmail is now handled server-side via /api/marketplace/generate-loa (Gemini-powered)
function _generateLOAEmail_UNUSED({ item, lp, recipient, terms, refNum }) {
  const dateStr = new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
  const validUntil = new Date(Date.now() + parseInt(terms.validity) * 86400000)
    .toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
  const priceDisplay = lp
    ? `USD ${Number(lp.price).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })} / ${lp.unit}`
    : item.typical_price
      ? `USD ${Number(item.typical_price).toLocaleString(undefined, { minimumFractionDigits: 2 })} / ${item.unit}`
      : 'Price on Application (POA)';
  const sourceLabel = lp ? (lp.source_type === 'live' ? 'Live market price' : lp.source_type === 'proxy' ? 'Derived market estimate' : 'Market reference') : '';
  const insuranceLabel = terms.insurance === 'seller' ? 'Covered by Seller' : terms.insurance === 'buyer' ? 'Buyer to Arrange' : 'Shared — ICC(A)';
  const rows = [
    ['Reference No.', refNum],
    ['Product', item.name],
    ['Quantity', terms.quantity ? `${Number(terms.quantity).toLocaleString()} Metric Tons` : 'Subject to confirmation'],
    ['Incoterms', `${terms.incoterms}${terms.port ? ' — ' + terms.port : ''}`],
    ['Payment Terms', terms.payment],
    ['Insurance', insuranceLabel],
    ['Origin', (item.origin_regions || []).join(', ') || '—'],
    ['Offer Valid Until', validUntil],
  ];

  return `<!DOCTYPE html>
<html><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width"/></head>
<body style="margin:0;padding:0;background:#f0f0f0;font-family:Arial,Helvetica,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f0f0f0;padding:24px 0;">
<tr><td align="center">
<table width="600" cellpadding="0" cellspacing="0" border="0" style="background:#ffffff;border-radius:8px;overflow:hidden;">

  <!-- Header -->
  <tr><td style="background:#111111;padding:28px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      <td>
        <div style="display:inline-block;background:#F5C842;border-radius:8px;width:44px;height:44px;text-align:center;line-height:44px;font-size:20px;font-weight:900;color:#000;vertical-align:middle;margin-right:12px">X</div>
        <span style="font-size:22px;font-weight:900;color:#F5C842;letter-spacing:3px;vertical-align:middle">XELTIS</span><br/>
        <span style="font-size:10px;color:#666;letter-spacing:2px;text-transform:uppercase;display:block;margin-top:4px;margin-left:56px">Mining Intelligence · Commodity Markets</span>
      </td>
      <td align="right" valign="top">
        <span style="display:inline-block;background:#F5C842;border-radius:5px;padding:5px 12px;font-size:9px;font-weight:bold;color:#000;letter-spacing:2px;text-transform:uppercase">LETTER OF AVAILABILITY</span>
      </td>
    </tr></table>
  </td></tr>

  <!-- Gold stripe -->
  <tr><td style="background:#B8960C;height:3px;font-size:0;line-height:0;">&nbsp;</td></tr>

  <!-- Body -->
  <tr><td style="padding:32px 36px;">

    <p style="font-size:14px;color:#333;margin:0 0 6px">Dear ${recipient.name ? recipient.name.split(' ')[0] : 'Sir/Madam'},</p>
    <p style="font-size:13px;color:#555;line-height:1.8;margin:0 0 28px">
      Xeltis is pleased to present you with the following <strong>Letter of Availability</strong> for the commodity listed below.
      Please review the terms and reply to this email to indicate your intention.
    </p>

    <!-- Price box -->
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#fffbe6;border:1.5px solid #B8960C;border-radius:6px;margin-bottom:28px;">
    <tr><td style="padding:18px 24px;">
      <table width="100%" cellpadding="0" cellspacing="0"><tr>
        <td valign="top">
          <div style="font-size:10px;color:#7a5c00;text-transform:uppercase;letter-spacing:1.5px;font-weight:bold;margin-bottom:4px">Indicative Unit Price</div>
          <div style="font-size:22px;font-weight:900;color:#7a5c00;line-height:1.2">${priceDisplay}</div>
          ${sourceLabel ? `<div style="font-size:10px;color:#a07800;margin-top:4px">${sourceLabel}</div>` : ''}
        </td>
        <td align="right" valign="top">
          <div style="font-size:10px;color:#7a5c00;text-transform:uppercase;letter-spacing:1.5px;font-weight:bold;margin-bottom:4px">Commodity</div>
          <div style="font-size:20px;font-weight:900;color:#7a5c00">${item.mineral_type}</div>
          <div style="font-size:10px;color:#a07800;margin-top:2px">${item.category || 'Mineral'}</div>
        </td>
      </tr></table>
    </td></tr></table>

    <!-- Terms table -->
    <div style="font-size:10px;font-weight:bold;color:#B8960C;text-transform:uppercase;letter-spacing:2px;margin-bottom:8px;padding-bottom:6px;border-bottom:2px solid #B8960C">Key Commercial Terms</div>
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:28px;">
    ${rows.map(([k, v], idx) => `<tr style="background:${idx % 2 === 0 ? '#fafafa' : '#fff'}">
      <td style="font-size:12px;color:#888;padding:9px 12px 9px 0;border-bottom:1px solid #f0f0f0;width:36%">${k}</td>
      <td style="font-size:12px;color:#222;font-weight:bold;padding:9px 0 9px 12px;border-bottom:1px solid #f0f0f0">${v}</td>
    </tr>`).join('')}
    </table>

    ${terms.notes ? `<table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-left:3px solid #B8960C;background:#f9f9f9;margin-bottom:28px;"><tr><td style="padding:14px 18px;font-size:12px;color:#555;line-height:1.7"><strong style="color:#333">Additional Notes:</strong><br/>${terms.notes}</td></tr></table>` : ''}

    <!-- CTA box -->
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#111;border-radius:8px;margin-bottom:28px;">
    <tr><td style="padding:28px;text-align:center;">
      <div style="font-size:12px;color:#F5C842;font-weight:bold;letter-spacing:1.5px;text-transform:uppercase;margin-bottom:6px">Please Reply to This Email</div>
      <div style="font-size:12px;color:#888;margin-bottom:20px">Indicate your intention regarding this offer:</div>
      <table align="center" cellpadding="0" cellspacing="0"><tr>
        <td style="padding:0 8px">
          <div style="background:#16a34a;border-radius:6px;padding:11px 24px;">
            <span style="color:#fff;font-weight:bold;font-size:13px">✅ Good to Move</span>
          </div>
        </td>
        <td style="padding:0 8px">
          <div style="background:#dc2626;border-radius:6px;padding:11px 24px;">
            <span style="color:#fff;font-weight:bold;font-size:13px">❌ Not at this time</span>
          </div>
        </td>
      </tr></table>
      <div style="font-size:10px;color:#555;margin-top:16px">Simply reply with your choice — our team will follow up within 24 hours.</div>
    </td></tr></table>

    <!-- Disclaimer -->
    <p style="font-size:10px;color:#aaa;line-height:1.7;margin:0 0 4px">
      This Letter of Availability constitutes a preliminary soft offer only and does not represent a legally binding contract.
      All terms are subject to final management approval and execution of a formal Sales &amp; Purchase Agreement.
      Prices are indicative market references as of the date of issue. Ref: <strong>${refNum}</strong>.
    </p>
  </td></tr>

  <!-- Footer -->
  <tr><td style="background:#0d0d0d;padding:20px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      <td>
        <span style="font-size:13px;font-weight:900;color:#F5C842;letter-spacing:2px">XELTIS</span>
        <span style="font-size:11px;color:#444"> · Mining Intelligence</span><br/>
        <a href="mailto:contact@xeltis.org" style="color:#666;font-size:10px;text-decoration:none">contact@xeltis.org</a>
        <span style="color:#333;font-size:10px;"> · www.xeltis.org</span>
      </td>
      <td align="right">
        <span style="color:#333;font-size:10px;line-height:1.6">Ref: ${refNum}<br/>${dateStr}<br/>CONFIDENTIAL</span>
      </td>
    </tr></table>
  </td></tr>

</table>
</td></tr></table>
</body></html>`;
}

const API_BASE = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';

// ─── DEAL TRACKING (localStorage) ────────────────────────────────────────────
const DEALS_KEY = 'xeltis_deals';
const saveDeal = (mineral, itemName, type, refNum, recipient, loaRef = null, subject = '', blockHash = '') => {
  const all = JSON.parse(localStorage.getItem(DEALS_KEY) || '[]');
  all.unshift({ id: `${Date.now()}-${Math.random().toString(36).slice(2)}`, type, mineral, itemName, refNum, loaRef, recipient: { ...recipient }, sentAt: new Date().toISOString(), subject, blockHash });
  localStorage.setItem(DEALS_KEY, JSON.stringify(all.slice(0, 300)));
};
const getDeals = (mineral, itemName) =>
  JSON.parse(localStorage.getItem(DEALS_KEY) || '[]').filter(d => d.mineral === mineral && d.itemName === itemName);

// ─── BULK SUPPLIER OUTREACH MODAL ────────────────────────────────────────────
const BulkOutreachModal = ({ item, onClose }) => {
  const [form, setForm] = useState({
    quantity: '50,000 MT',
    destination: '',
    incoterms: item.logistics?.incoterms?.split(';')[0]?.trim() || 'CIF',
    deadline: 'Q4 2026',
    payment_terms: 'Irrevocable LC at sight',
    min_purity: Object.entries(item.specifications || {}).find(([k]) => /purity|grade|content/i.test(k))?.[1] || '',
    inspection: (item.certifications || []).slice(0, 2).join(', ') || 'SGS / Saybolt CoA',
    buyer_country: '',
    custom_note: '',
  });
  const [sending, setSending] = useState(false);
  const [result, setResult] = useState(null);
  const [previewIdx, setPreviewIdx] = useState(0);

  const set = (k, v) => setForm(f => ({ ...f, [k]: v }));
  const inputCls = "w-full bg-white/5 border border-white/10 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-amber-400/60 transition-colors";
  const labelCls = "text-xs text-gray-400 mb-1 block";

  const send = async () => {
    setSending(true);
    try {
      const res = await fetch(`${API_BASE}/api/marketplace/send-bulk-outreach`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mineral: item.mineral_type,
          item_name: item.name,
          ...form,
        }),
      });
      const data = await res.json();
      setResult(data);
    } catch {
      setResult({ ok: false, error: 'Network error — please retry' });
    } finally {
      setSending(false);
    }
  };

  const supplierCount = (SUPPLIER_CONTACTS_PREVIEW[item.mineral_type] || 0);

  return (
    <div className="fixed inset-0 z-[95] flex items-center justify-center p-4" onClick={onClose}>
      <div className="absolute inset-0 bg-black/80 backdrop-blur-sm" />
      <div className="relative w-full max-w-2xl bg-gray-950 border border-white/10 rounded-2xl overflow-hidden shadow-2xl max-h-[92vh] flex flex-col" onClick={e => e.stopPropagation()}>

        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-white/10 bg-gradient-to-r from-amber-400/10 to-transparent shrink-0">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 bg-amber-400/15 border border-amber-400/30 rounded-xl flex items-center justify-center">
              <Send size={16} className="text-amber-400" />
            </div>
            <div>
              <p className="text-sm font-bold text-white">Bulk Supplier Outreach — {item.mineral_type}</p>
              <p className="text-xs text-gray-500">AI writes one premium email per company · CC: sapiens, abraham, ifb</p>
            </div>
          </div>
          <button onClick={onClose} className="text-gray-500 hover:text-white transition-colors"><X size={18} /></button>
        </div>

        <div className="overflow-y-auto flex-1 p-6 space-y-5">
          {!result ? (
            <>
              {/* Info strip */}
              <div className="bg-amber-400/8 border border-amber-400/20 rounded-xl p-4 flex items-start gap-3">
                <Mail size={14} className="text-amber-400 mt-0.5 shrink-0" />
                <div>
                  <p className="text-xs text-amber-300 font-semibold mb-0.5">One click → all {item.mineral_type} suppliers receive your request</p>
                  <p className="text-xs text-gray-400 leading-relaxed">
                    Groq AI writes each email personalised to the company (their name, region, capacity). You are CC'd on every send alongside abraham@xeltis.org and sapiens@infinitefuturebank.org.
                  </p>
                </div>
              </div>

              {/* Form */}
              <div className="grid grid-cols-2 gap-4">
                <div className="col-span-2">
                  <label className={labelCls}>Quantity requested *</label>
                  <input className={inputCls} value={form.quantity} onChange={e => set('quantity', e.target.value)} placeholder="e.g. 50,000 MT" />
                </div>
                <div>
                  <label className={labelCls}>Incoterms</label>
                  <select className={inputCls} value={form.incoterms} onChange={e => set('incoterms', e.target.value)}>
                    {['CIF','FOB','CFR','DAP','EXW','FCA'].map(t => <option key={t} value={t}>{t}</option>)}
                  </select>
                </div>
                <div>
                  <label className={labelCls}>Destination port / country *</label>
                  <input className={inputCls} value={form.destination} onChange={e => set('destination', e.target.value)} placeholder="e.g. Port of Antwerp, Belgium" />
                </div>
                <div>
                  <label className={labelCls}>Required delivery / deadline</label>
                  <input className={inputCls} value={form.deadline} onChange={e => set('deadline', e.target.value)} placeholder="e.g. Q4 2026 / January 2027" />
                </div>
                <div>
                  <label className={labelCls}>Payment terms</label>
                  <input className={inputCls} value={form.payment_terms} onChange={e => set('payment_terms', e.target.value)} placeholder="e.g. Irrevocable LC at sight" />
                </div>
                <div>
                  <label className={labelCls}>Minimum purity / grade</label>
                  <input className={inputCls} value={form.min_purity} onChange={e => set('min_purity', e.target.value)} placeholder="e.g. 99.5% S min" />
                </div>
                <div>
                  <label className={labelCls}>Inspection / certification</label>
                  <input className={inputCls} value={form.inspection} onChange={e => set('inspection', e.target.value)} placeholder="e.g. SGS / Saybolt CoA at load port" />
                </div>
                <div>
                  <label className={labelCls}>Buyer country (optional)</label>
                  <input className={inputCls} value={form.buyer_country} onChange={e => set('buyer_country', e.target.value)} placeholder="e.g. Belgium" />
                </div>
                <div className="col-span-2">
                  <label className={labelCls}>Additional instructions / custom note (optional)</label>
                  <textarea className={inputCls + " resize-none"} rows={3} value={form.custom_note} onChange={e => set('custom_note', e.target.value)} placeholder="Any specific requirement to include in every email…" />
                </div>
              </div>

              {/* CC notice */}
              <div className="bg-white/3 border border-white/8 rounded-xl p-3">
                <p className="text-xs text-gray-500 mb-1.5 font-semibold uppercase tracking-wide">CC on every email</p>
                <div className="flex flex-wrap gap-2">
                  {['sapiens@xeltis.org','sapiens@infinitefuturebank.org','abraham@xeltis.org'].map(e => (
                    <span key={e} className="text-xs bg-green-400/10 text-green-300 border border-green-400/20 px-2.5 py-1 rounded-full">{e}</span>
                  ))}
                </div>
              </div>

              <button
                onClick={send}
                disabled={sending || !form.quantity || !form.destination}
                className="w-full bg-amber-400 hover:bg-amber-300 disabled:opacity-40 disabled:cursor-not-allowed text-black font-black text-sm py-3 rounded-xl transition-colors flex items-center justify-center gap-2">
                {sending
                  ? <><Loader2 size={15} className="animate-spin" /> AI writing &amp; sending to all suppliers…</>
                  : <><Send size={15} /> Send to All {item.mineral_type} Suppliers</>}
              </button>
            </>
          ) : (
            <>
              {/* Results */}
              <div className={`rounded-xl p-4 border flex items-start gap-3 ${result.ok ? 'bg-green-400/8 border-green-400/25' : 'bg-red-400/8 border-red-400/25'}`}>
                <CheckCircle size={16} className={result.ok ? 'text-green-400 mt-0.5 shrink-0' : 'text-red-400 mt-0.5 shrink-0'} />
                <div>
                  {result.ok
                    ? <p className="text-sm font-bold text-green-300">{result.sent} email{result.sent !== 1 ? 's' : ''} sent · Batch ref: {result.batch_ref}</p>
                    : <p className="text-sm font-bold text-red-300">{result.error || 'Send failed'}</p>}
                  <p className="text-xs text-gray-400 mt-0.5">You are CC'd on every email sent.</p>
                </div>
              </div>

              {/* Per-supplier results */}
              {(result.results || []).map((r, i) => (
                <div key={i} className={`flex items-center justify-between p-3 rounded-xl border ${r.ok ? 'border-white/10 bg-white/3' : 'border-red-400/20 bg-red-400/5'}`}>
                  <div>
                    <p className="text-xs font-semibold text-white">{r.supplier}</p>
                    <p className="text-xs text-gray-500">{r.email} · {r.ref_num}</p>
                    {!r.ok && <p className="text-xs text-red-400 mt-0.5">{r.error}</p>}
                  </div>
                  {r.ok && (
                    <button onClick={() => setPreviewIdx(i)} className="text-xs text-amber-400 hover:text-amber-300 underline">Preview</button>
                  )}
                </div>
              ))}

              {/* Email preview */}
              {result.results?.[previewIdx]?.email_html && (
                <div>
                  <p className="text-xs text-gray-500 mb-2 font-semibold uppercase tracking-wide">Email preview — {result.results[previewIdx].supplier}</p>
                  <iframe
                    srcDoc={result.results[previewIdx].email_html}
                    title="Email preview"
                    sandbox="allow-scripts"
                    className="w-full rounded-xl border border-white/10"
                    style={{ height: 440, background: '#fff' }}
                  />
                </div>
              )}

              <button onClick={onClose} className="w-full border border-white/15 text-gray-300 hover:text-white text-sm font-semibold py-2.5 rounded-xl transition-colors">Close</button>
            </>
          )}
        </div>
      </div>
    </div>
  );
};

// Supplier count lookup (for the modal subtitle)
const SUPPLIER_CONTACTS_PREVIEW = {
  'Sulfur': 4, 'Cobalt': 1, 'Copper': 3, 'Gold': 2, 'Iron Ore': 2,
  'Manganese': 1, 'Lithium': 1, 'Phosphate': 1, 'Potash': 1, 'Chromite': 1,
};

// ─── SUPPLIER CONTACTS MODAL ─────────────────────────────────────────────────
const SupplierContactsModal = ({ item, onClose }) => {
  const [code, setCode] = useState('');
  const [suppliers, setSuppliers] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [sendingIdx, setSendingIdx] = useState(null);
  const [sentIdx, setSentIdx] = useState(new Set());
  const [sentError, setSentError] = useState(null);
  const [previewHtml, setPreviewHtml] = useState(null);
  const [previewFor, setPreviewFor] = useState(null);

  const unlock = async () => {
    setLoading(true); setError(null);
    try {
      const res = await fetch(`${API_BASE}/api/marketplace/supplier-contacts`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code, mineral: item.mineral_type }),
      });
      const data = await res.json();
      if (data.ok) setSuppliers(data.suppliers);
      else setError(data.error || 'Access denied');
    } catch { setError('Network error'); }
    finally { setLoading(false); }
  };

  const copy = (text) => navigator.clipboard?.writeText(text).catch(() => {});

  const sendVerification = async (s, idx) => {
    setSendingIdx(idx); setSentError(null);
    try {
      const res = await fetch(`${API_BASE}/api/marketplace/send-supplier-verification`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          supplier_name: s.name,
          supplier_email: s.email,
          contact_person: s.contact_person || 'Trading Desk',
          mineral: item.mineral_type,
          item_name: item.name,
          quantity: '30,000 MT',
          incoterms: item.logistics?.incoterms?.split(';')[0]?.trim() || 'CIF',
          destination: 'buyer\'s designated port',
          specs: Object.entries(item.specifications || {}).slice(0, 4).map(([k, v]) => `${k}: ${v}`).join(', '),
          certifications: (item.certifications || []).slice(0, 3).join(', ') || 'SGS / Saybolt CoA',
        }),
      });
      const data = await res.json();
      if (data.ok) {
        setSentIdx(prev => new Set([...prev, idx]));
        setPreviewHtml(data.email_html);
        setPreviewFor(idx);
      } else {
        setSentError(`${s.name}: ${data.error || 'Send failed'}`);
      }
    } catch { setSentError('Network error — please retry'); }
    finally { setSendingIdx(null); }
  };

  return (
    <div className="fixed inset-0 z-[90] flex items-center justify-center p-4" onClick={onClose}>
      <div className="absolute inset-0 bg-black/75 backdrop-blur-sm" />
      <div className="relative w-full max-w-lg bg-gray-950 border border-white/10 rounded-2xl overflow-hidden shadow-2xl max-h-[90vh] flex flex-col" onClick={e => e.stopPropagation()}>

        <div className="flex items-center justify-between px-5 py-4 border-b border-white/10 bg-gradient-to-r from-blue-400/10 to-transparent">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-blue-400/15 border border-blue-400/30 rounded-lg flex items-center justify-center">
              <Shield size={15} className="text-blue-400" />
            </div>
            <div>
              <p className="text-sm font-bold text-white">Supplier Contacts — {item.mineral_type}</p>
              <p className="text-xs text-gray-500">Code-protected · Verify availability before quoting</p>
            </div>
          </div>
          <button onClick={onClose} className="text-gray-500 hover:text-white transition-colors"><X size={18} /></button>
        </div>

        {!suppliers ? (
          <div className="p-6 space-y-4">
            <div className="bg-blue-400/5 border border-blue-400/20 rounded-xl p-4">
              <p className="text-xs text-blue-300 leading-relaxed">Enter your Xeltis verification code to access supplier contact details and send verification emails directly from sapiens@xeltis.org.</p>
            </div>
            <div>
              <label className="text-xs text-gray-400 mb-1.5 block">Verification Code</label>
              <input
                type="password"
                className="w-full bg-white/5 border border-white/15 rounded-lg px-3 py-2.5 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-blue-400/60 transition-colors font-mono tracking-widest"
                placeholder="XLTIS-VFY-****"
                value={code}
                onChange={e => setCode(e.target.value)}
                onKeyDown={e => e.key === 'Enter' && code && unlock()}
              />
            </div>
            {error && (
              <div className="flex items-center gap-2 bg-red-500/10 border border-red-500/30 rounded-lg px-3 py-2">
                <AlertCircle size={13} className="text-red-400 shrink-0" /><p className="text-xs text-red-400">{error}</p>
              </div>
            )}
            <button onClick={unlock} disabled={!code || loading}
              className="w-full bg-blue-500 hover:bg-blue-400 disabled:opacity-40 disabled:cursor-not-allowed text-white font-bold text-sm py-2.5 rounded-xl transition-colors flex items-center justify-center gap-2">
              {loading ? <><Loader2 size={15} className="animate-spin" /> Verifying…</> : <><Shield size={15} /> Unlock Contacts</>}
            </button>
          </div>
        ) : previewHtml ? (
          /* Email preview after send */
          <div className="flex-1 flex flex-col p-4 gap-3">
            <div className="flex items-center gap-2 bg-green-500/10 border border-green-500/30 rounded-lg px-3 py-2">
              <CheckCircle size={13} className="text-green-400 shrink-0" />
              <p className="text-xs text-green-400 font-semibold">Verification email sent from sapiens@xeltis.org</p>
            </div>
            <div className="border border-white/10 rounded-xl overflow-hidden flex-1 min-h-[300px]">
              <iframe srcDoc={previewHtml} title="Sent email preview" sandbox="allow-scripts" style={{ width: '100%', height: '100%', minHeight: 300, border: 'none', background: '#fff' }} />
            </div>
            <button onClick={() => { setPreviewHtml(null); setPreviewFor(null); }}
              className="w-full border border-white/15 text-gray-400 hover:text-white text-sm py-2.5 rounded-xl transition-colors">
              ← Back to contacts
            </button>
          </div>
        ) : (
          <div className="flex-1 overflow-y-auto p-4 space-y-3">
            <div className="flex items-center justify-between">
              <p className="text-xs text-green-400 flex items-center gap-1.5">
                <CheckCircle size={11} /> {suppliers.length} supplier{suppliers.length !== 1 ? 's' : ''} unlocked
              </p>
              <span className="text-xs text-gray-600">From: sapiens@xeltis.org</span>
            </div>

            {sentError && (
              <div className="flex items-center gap-2 bg-red-500/10 border border-red-500/30 rounded-lg px-3 py-2">
                <AlertCircle size={12} className="text-red-400 shrink-0" /><p className="text-xs text-red-400">{sentError}</p>
              </div>
            )}

            {suppliers.map((s, i) => (
              <div key={i} className={`border rounded-xl p-4 space-y-3 ${s.verified ? 'bg-white/5 border-white/10' : 'bg-amber-400/5 border-amber-400/20'}`}>
                {/* Header */}
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <p className="text-sm font-bold text-white leading-tight">{s.name}</p>
                    <p className="text-xs text-gray-400 mt-0.5">{s.region}</p>
                    {s.annual_capacity_mt && (
                      <p className="text-xs text-yellow-400/70 mt-0.5">Capacity: {s.annual_capacity_mt} MT/yr</p>
                    )}
                  </div>
                  {s.verified
                    ? <span className="text-xs bg-green-400/15 text-green-400 border border-green-400/25 px-2 py-0.5 rounded-full font-bold shrink-0">Verified</span>
                    : <span className="text-xs bg-amber-400/15 text-amber-400 border border-amber-400/25 px-2 py-0.5 rounded-full font-bold shrink-0">Unverified</span>
                  }
                </div>

                <p className="text-xs text-gray-500 font-medium">{s.contact_person}</p>

                {/* Contact copy buttons */}
                <div className="grid grid-cols-2 gap-2">
                  <button onClick={() => copy(s.email)}
                    className="flex items-center gap-1.5 bg-white/5 hover:bg-white/10 border border-white/10 rounded-lg px-2.5 py-2 text-xs text-gray-300 transition-colors text-left">
                    <Mail size={11} className="text-blue-400 shrink-0" />
                    <span className="truncate">{s.email}</span>
                  </button>
                  <button onClick={() => copy(s.whatsapp)}
                    className="flex items-center gap-1.5 bg-green-400/5 hover:bg-green-400/10 border border-green-400/20 rounded-lg px-2.5 py-2 text-xs text-green-300 transition-colors text-left">
                    <span className="shrink-0 text-green-400 font-bold text-xs">WA</span>
                    <span className="truncate">{s.whatsapp}</span>
                  </button>
                </div>

                {s.notes && <p className="text-xs text-gray-600 bg-white/3 rounded-lg px-2.5 py-1.5 leading-relaxed">{s.notes}</p>}

                {/* Send verification email button */}
                {sentIdx.has(i) ? (
                  <div className="flex items-center gap-2 bg-green-500/10 border border-green-500/25 rounded-lg px-3 py-2">
                    <CheckCircle size={12} className="text-green-400 shrink-0" />
                    <p className="text-xs text-green-400 font-semibold">Verification email sent to {s.email}</p>
                    <button onClick={() => { setPreviewFor(i); setPreviewHtml(null); setSentIdx(prev => { const n = new Set(prev); n.delete(i); return n; }); }}
                      className="ml-auto text-xs text-green-400/60 hover:text-green-300 underline shrink-0">resend</button>
                  </div>
                ) : (
                  <button onClick={() => sendVerification(s, i)} disabled={sendingIdx !== null}
                    className="w-full flex items-center justify-center gap-2 bg-blue-500/10 hover:bg-blue-500/20 border border-blue-400/30 text-blue-300 font-bold text-xs py-2.5 rounded-lg transition-colors disabled:opacity-40">
                    {sendingIdx === i
                      ? <><Loader2 size={13} className="animate-spin" /> AI writing verification email…</>
                      : <><Send size={13} /> Send Verification Email from sapiens@xeltis.org</>
                    }
                  </button>
                )}
              </div>
            ))}
            <p className="text-xs text-gray-700 text-center pt-1">Tap email or WhatsApp to copy to clipboard</p>
          </div>
        )}
      </div>
    </div>
  );
};

// ─── PROJECTS PANEL ───────────────────────────────────────────────────────────
const ProjectsPanel = ({ item, onClose, onSendCoaFromDeal }) => {
  const deals = getDeals(item.mineral_type, item.name);
  const coaRefs = new Set(deals.filter(d => d.type === 'CoA').map(d => d.loaRef).filter(Boolean));
  return (
    <div className="fixed inset-0 z-[80] flex items-center justify-center p-4" onClick={onClose}>
      <div className="absolute inset-0 bg-black/70 backdrop-blur-sm" />
      <div className="relative w-full max-w-md bg-gray-950 border border-white/10 rounded-2xl overflow-hidden shadow-2xl max-h-[80vh] flex flex-col" onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between px-5 py-4 border-b border-white/10 bg-gradient-to-r from-purple-400/10 to-transparent">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-purple-400/15 border border-purple-400/30 rounded-lg flex items-center justify-center">
              <FolderOpen size={15} className="text-purple-400" />
            </div>
            <div>
              <p className="text-sm font-bold text-white">Projects — {item.mineral_type}</p>
              <p className="text-xs text-gray-500">{deals.length} document{deals.length !== 1 ? 's' : ''} sent</p>
            </div>
          </div>
          <button onClick={onClose} className="text-gray-500 hover:text-white transition-colors"><X size={18} /></button>
        </div>
        <div className="flex-1 overflow-y-auto p-4 space-y-3">
          {deals.length === 0 ? (
            <div className="text-center py-10">
              <FolderOpen size={36} className="text-gray-700 mx-auto mb-3" />
              <p className="text-sm text-gray-500">No documents sent yet</p>
              <p className="text-xs text-gray-600 mt-1">Send an LOA from this product to start a project</p>
            </div>
          ) : deals.map(deal => (
            <div key={deal.id} className="bg-white/5 border border-white/10 rounded-xl p-3">
              <div className="flex items-center justify-between gap-2 mb-2">
                <div className="flex items-center gap-2">
                  <span className={`text-xs font-bold px-2 py-0.5 rounded-full ${
                    deal.type === 'LOA'  ? 'bg-yellow-400/15 text-yellow-400 border border-yellow-400/25' :
                    deal.type === 'CoA'  ? 'bg-green-400/15 text-green-400 border border-green-400/25' :
                    deal.type === 'SPC'  ? 'bg-amber-400/15 text-amber-400 border border-amber-400/25' :
                    deal.type === 'ICPO' ? 'bg-blue-400/15 text-blue-400 border border-blue-400/25' :
                    deal.type === 'FCO'  ? 'bg-yellow-300/15 text-yellow-300 border border-yellow-300/30 font-black' :
                    'bg-white/10 text-white border border-white/20'
                  }`}>
                    {deal.type}
                  </span>
                  <span className="text-xs text-gray-500 font-mono">{deal.refNum}</span>
                </div>
                <span className="text-xs text-gray-600 shrink-0">{new Date(deal.sentAt).toLocaleDateString('en-GB', { day:'2-digit', month:'short', year:'numeric' })}</span>
              </div>
              <p className="text-sm font-semibold text-white">{deal.recipient.name}</p>
              <p className="text-xs text-gray-400">{deal.recipient.company}{deal.recipient.country ? ` · ${deal.recipient.country}` : ''}</p>
              <p className="text-xs text-gray-600">{deal.recipient.email}</p>
              {deal.type === 'LOA' && !coaRefs.has(deal.refNum) && (
                <button onClick={() => { onClose(); onSendCoaFromDeal(deal); }}
                  className="mt-3 w-full flex items-center justify-center gap-2 bg-green-400/10 border border-green-400/30 text-green-400 hover:bg-green-400/20 text-xs font-bold py-2 rounded-lg transition-colors">
                  <Microscope size={12} /> Send Certificate of Analysis
                </button>
              )}
              {deal.blockHash && (
                <div className="mt-2 flex items-center gap-1.5 bg-green-950/40 border border-green-900/40 rounded-lg px-2 py-1.5">
                  <span className="text-xs text-green-600 font-bold shrink-0">⛓</span>
                  <span className="text-xs text-green-700 font-mono truncate">{deal.blockHash.slice(0,16)}…{deal.blockHash.slice(-6)}</span>
                </div>
              )}
              {deal.type === 'CoA' && (
                <div className="mt-2 flex items-center gap-1.5 text-xs text-green-400/60">
                  <CheckCircle size={11} /> CoA sent for LOA {deal.loaRef}
                </div>
              )}
              {deal.type === 'LOA' && coaRefs.has(deal.refNum) && (
                <div className="mt-2 flex items-center gap-1.5 text-xs text-green-400/60">
                  <CheckCircle size={11} /> CoA already sent
                </div>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

// ─── CoA MODAL ───────────────────────────────────────────────────────────────
const CoAModal = ({ item, lp, prefillRecipient, loaRef, onClose, onCoaSent }) => {
  const [refNum] = useState(`XLT-COA-${new Date().getFullYear()}-${Math.floor(100000 + Math.random() * 900000)}`);
  const [recipient, setRecipient] = useState(prefillRecipient || { name: '', title: '', company: '', address: '', city: '', country: '', email: '' });
  const [step, setStep] = useState(1);
  const [emailHtml, setEmailHtml] = useState('');
  const [emailSending, setEmailSending] = useState(false);
  const [emailSent, setEmailSent] = useState(false);
  const [emailError, setEmailError] = useState(null);
  const [blockHash, setBlockHash] = useState('');
  const setR = (k, v) => setRecipient(p => ({ ...p, [k]: v }));

  const goToEmail = async () => {
    setEmailSent(false); setEmailError(null); setEmailHtml(''); setStep(2);
    try {
      const res = await fetch(`${API_BASE}/api/marketplace/generate-coa`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ item, recipient, loa_ref: loaRef, ref_num: refNum }),
      });
      const data = await res.json();
      if (data.ok) { setEmailHtml(data.email_html); setBlockHash(data.block_hash || ''); }
      else setEmailError(data.error || 'Could not generate CoA preview');
    } catch { setEmailError('Network error — please try again'); }
  };

  const sendEmail = async () => {
    setEmailSending(true); setEmailError(null);
    try {
      const subject = `Certificate of Analysis — ${item.mineral_type} — Ref: ${refNum} | ${recipient.company}`;
      const res = await fetch(`${API_BASE}/api/marketplace/send-loa-email`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recipient_email: recipient.email, recipient_name: recipient.name, subject, html_body: emailHtml, ref_num: refNum }),
      });
      const data = await res.json();
      if (data.ok) {
        saveDeal(item.mineral_type, item.name, 'CoA', refNum, recipient, loaRef, subject, blockHash);
        setEmailSent(true);
        onCoaSent?.();
      } else {
        setEmailError(data.error || 'Send failed — please try again');
      }
    } catch { setEmailError('Network error — please try again'); }
    finally { setEmailSending(false); }
  };

  const inputCls = 'w-full bg-white/5 border border-white/15 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-green-400/60 focus:bg-white/8 transition-colors';
  const labelCls = 'text-xs text-gray-400 mb-1 block';

  return (
    <div className="fixed inset-0 z-[90] flex items-center justify-center p-4" onClick={onClose}>
      <div className="absolute inset-0 bg-black/70 backdrop-blur-md" />
      <div className="relative w-full max-w-lg bg-gray-950 border border-white/10 rounded-2xl overflow-hidden shadow-2xl" onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between px-5 py-4 border-b border-white/10 bg-gradient-to-r from-green-400/10 to-transparent">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-green-400/15 border border-green-400/30 rounded-lg flex items-center justify-center">
              <Microscope size={15} className="text-green-400" />
            </div>
            <div>
              <p className="text-sm font-bold text-white">Certificate of Analysis — {item.mineral_type}</p>
              <p className="text-xs text-gray-500">{step === 1 ? 'Confirm recipient' : 'Review & Send'}
                {loaRef && <span className="ml-2 text-yellow-400/60 font-mono">{loaRef}</span>}
              </p>
            </div>
          </div>
          <button onClick={onClose} className="text-gray-500 hover:text-white transition-colors"><X size={18} /></button>
        </div>

        <div className="flex items-center gap-1 px-5 pt-4">
          {['Recipient', 'Send CoA'].map((label, i) => (
            <React.Fragment key={i}>
              <div className="flex items-center gap-1.5">
                <div className={`w-5 h-5 rounded-full flex items-center justify-center text-xs font-bold shrink-0 ${step >= i + 1 ? 'bg-green-400 text-black' : 'bg-white/10 text-gray-500'}`}>{i + 1}</div>
                <span className={`text-xs ${step === i + 1 ? 'text-green-400 font-semibold' : 'text-gray-600'}`}>{label}</span>
              </div>
              {i < 1 && <div className="flex-1 h-px bg-white/10 mx-1" />}
            </React.Fragment>
          ))}
        </div>

        {step === 1 && (
          <div className="p-5 space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div className="col-span-2"><label className={labelCls}>Full Name *</label><input className={inputCls} placeholder="e.g. Mahir Yilmaz" value={recipient.name} onChange={e => setR('name', e.target.value)} /></div>
              <div><label className={labelCls}>Job Title</label><input className={inputCls} placeholder="CEO / Director / Trader" value={recipient.title} onChange={e => setR('title', e.target.value)} /></div>
              <div><label className={labelCls}>Company *</label><input className={inputCls} placeholder="Company name" value={recipient.company} onChange={e => setR('company', e.target.value)} /></div>
              <div><label className={labelCls}>City</label><input className={inputCls} placeholder="City" value={recipient.city} onChange={e => setR('city', e.target.value)} /></div>
              <div><label className={labelCls}>Country *</label><input className={inputCls} placeholder="Country" value={recipient.country} onChange={e => setR('country', e.target.value)} /></div>
              <div className="col-span-2"><label className={labelCls}>Email *</label><input className={inputCls} type="email" placeholder="email@company.com" value={recipient.email} onChange={e => setR('email', e.target.value)} /></div>
            </div>
            <div className="bg-green-400/5 border border-green-400/15 rounded-xl p-3 space-y-1.5">
              <p className="text-xs text-green-400/80 font-semibold mb-2">CoA will include</p>
              {[
                ['Product', item.name],
                ['Specifications', `${Object.keys(item.specifications || {}).length} parameters`],
                ['Certifications', (item.certifications || []).slice(0,3).join(', ') || '—'],
                ['Origin', (item.origin_regions || []).join(', ') || '—'],
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between text-xs">
                  <span className="text-gray-500">{k}</span>
                  <span className="text-gray-300 font-medium text-right max-w-[60%] truncate">{v}</span>
                </div>
              ))}
            </div>
            <button onClick={goToEmail} disabled={!recipient.name || !recipient.company || !recipient.email}
              className="w-full bg-green-500 hover:bg-green-400 disabled:opacity-40 disabled:cursor-not-allowed text-black font-bold text-sm py-2.5 rounded-xl transition-colors flex items-center justify-center gap-2">
              <Microscope size={15} /> Generate &amp; Preview CoA →
            </button>
          </div>
        )}

        {step === 2 && (
          <div className="p-5">
            <div className="bg-white/5 border border-white/10 rounded-xl p-3 mb-4 space-y-1.5 text-xs">
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">To</span><span className="text-white font-medium">{recipient.name} &lt;{recipient.email}&gt;</span></div>
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">CC</span><span className="text-gray-400">sapiens@xeltis.org</span></div>
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">Subject</span><span className="text-gray-300">Certificate of Analysis — {item.mineral_type} — Ref: {refNum}</span></div>
            </div>
            <div className="border border-white/10 rounded-xl overflow-hidden mb-4 bg-white/5" style={{ height: 300 }}>
              {emailHtml ? (
                <iframe srcDoc={emailHtml} title="CoA Preview" sandbox="allow-scripts" style={{ width: '100%', height: '100%', border: 'none' }} />
              ) : !emailError ? (
                <div className="w-full h-full flex flex-col items-center justify-center gap-3">
                  <Loader2 size={22} className="text-green-400 animate-spin" />
                  <p className="text-xs text-gray-500">AI is writing your Certificate of Analysis…</p>
                </div>
              ) : null}
            </div>
            {emailError && (
              <div className="flex items-center gap-2 bg-red-500/10 border border-red-500/30 rounded-lg px-3 py-2 mb-3">
                <AlertCircle size={13} className="text-red-400 shrink-0" /><p className="text-xs text-red-400">{emailError}</p>
              </div>
            )}
            {emailSent && (
              <div className="flex items-center gap-2 bg-green-500/10 border border-green-500/30 rounded-lg px-3 py-2 mb-3">
                <CheckCircle size={13} className="text-green-400 shrink-0" />
                <p className="text-xs text-green-400">CoA sent to {recipient.name} · CC sapiens@xeltis.org</p>
              </div>
            )}
            <div className="flex gap-2">
              <button onClick={() => setStep(1)} className="flex-none px-4 bg-white/8 hover:bg-white/15 text-white font-bold text-sm py-2.5 rounded-xl transition-colors border border-white/10">← Back</button>
              <button onClick={sendEmail} disabled={!emailHtml || emailSending || emailSent}
                className="flex-1 bg-green-500 hover:bg-green-400 disabled:opacity-40 disabled:cursor-not-allowed text-black font-bold text-sm py-2.5 rounded-xl transition-colors flex items-center justify-center gap-2">
                {emailSending ? <><Loader2 size={15} className="animate-spin" /> Sending…</> : emailSent ? <><CheckCircle size={15} /> Sent</> : <><Send size={15} /> Send CoA from Xeltis</>}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

// ─── SPC MODAL ────────────────────────────────────────────────────────────────
const SPCModal = ({ item, lp, prefillRecipient, loaRef, onClose, onSPCSent }) => {
  const [refNum] = useState(`XLT-SPC-${new Date().getFullYear()}-${Math.floor(100000 + Math.random() * 900000)}`);
  const [recipient, setRecipient] = useState(prefillRecipient || { name: '', title: '', company: '', city: '', country: '', email: '' });
  const autoPrice = lp?.price ? `USD ${Math.round(lp.price)} / ${item.unit || 'MT'}` : (item.typical_price ? `USD ${item.typical_price} / ${item.unit || 'MT'}` : '');
  const autoQty = item.qty_range ? `${(item.qty_range.max || 50000).toLocaleString()} ${item.qty_range.unit || 'MT'} per month` : `10,000 ${item.unit || 'MT'} per month`;
  const autoPort = item.logistics?.incoterms?.split(';')[0]?.split('/')[0]?.replace(/FOB|CIF/i, 'FOB')?.trim() || 'FOB Jubail / Jebel Ali';
  const [confirmedPrice, setConfirmedPrice] = useState(autoPrice);
  const [availableQty, setAvailableQty] = useState(autoQty);
  const [loadingPort, setLoadingPort] = useState(autoPort);
  const [leadTime, setLeadTime] = useState(item.logistics?.lead_time_days ? `${item.logistics.lead_time_days} days from contract` : '21–28 days from contract');
  const [step, setStep] = useState(1);
  const [emailHtml, setEmailHtml] = useState('');
  const [emailSending, setEmailSending] = useState(false);
  const [emailSent, setEmailSent] = useState(false);
  const [emailError, setEmailError] = useState(null);
  const [blockHash, setBlockHash] = useState('');
  const setR = (k, v) => setRecipient(p => ({ ...p, [k]: v }));

  const goToEmail = async () => {
    setEmailSent(false); setEmailError(null); setEmailHtml(''); setStep(2);
    try {
      const res = await fetch(`${API_BASE}/api/marketplace/generate-spc`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ item, recipient, confirmed_price: confirmedPrice, available_qty: availableQty, loading_port: loadingPort, lead_time: leadTime, ref_num: refNum }),
      });
      const data = await res.json();
      if (data.ok) { setEmailHtml(data.email_html); setBlockHash(data.block_hash || ''); }
      else setEmailError(data.error || 'Could not generate SPC preview');
    } catch { setEmailError('Network error — please try again'); }
  };

  const sendEmail = async () => {
    setEmailSending(true); setEmailError(null);
    try {
      const subject = `Supplier Confirmation — ${item.mineral_type} — Ref: ${refNum} | ${recipient.company}`;
      const res = await fetch(`${API_BASE}/api/marketplace/send-loa-email`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recipient_email: recipient.email, recipient_name: recipient.name, subject, html_body: emailHtml, ref_num: refNum }),
      });
      const data = await res.json();
      if (data.ok) {
        saveDeal(item.mineral_type, item.name, 'SPC', refNum, recipient, loaRef, subject, blockHash);
        setEmailSent(true);
        onSPCSent?.();
      } else {
        setEmailError(data.error || 'Send failed — please try again');
      }
    } catch { setEmailError('Network error — please try again'); }
    finally { setEmailSending(false); }
  };

  const inputCls = 'w-full bg-white/5 border border-white/15 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-amber-400/60 focus:bg-white/8 transition-colors';
  const labelCls = 'text-xs text-gray-400 mb-1 block';

  return (
    <div className="fixed inset-0 z-[90] flex items-center justify-center p-4" onClick={onClose}>
      <div className="absolute inset-0 bg-black/70 backdrop-blur-md" />
      <div className="relative w-full max-w-lg bg-gray-950 border border-white/10 rounded-2xl overflow-hidden shadow-2xl max-h-[90vh] flex flex-col" onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between px-5 py-4 border-b border-white/10 bg-gradient-to-r from-amber-400/10 to-transparent">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-amber-400/15 border border-amber-400/30 rounded-lg flex items-center justify-center">
              <Award size={15} className="text-amber-400" />
            </div>
            <div>
              <p className="text-sm font-bold text-white">Supplier Confirmation — {item.mineral_type}</p>
              <p className="text-xs text-gray-500">{step === 1 ? 'Confirmed terms' : 'Review & Send'}
                {loaRef && <span className="ml-2 text-yellow-400/60 font-mono">{loaRef}</span>}
              </p>
            </div>
          </div>
          <button onClick={onClose} className="text-gray-500 hover:text-white transition-colors"><X size={18} /></button>
        </div>

        <div className="flex items-center gap-1 px-5 pt-4">
          {['Terms', 'Send SPC'].map((label, i) => (
            <React.Fragment key={i}>
              <div className="flex items-center gap-1.5">
                <div className={`w-5 h-5 rounded-full flex items-center justify-center text-xs font-bold shrink-0 ${step >= i + 1 ? 'bg-amber-400 text-black' : 'bg-white/10 text-gray-500'}`}>{i + 1}</div>
                <span className={`text-xs ${step === i + 1 ? 'text-amber-400 font-semibold' : 'text-gray-600'}`}>{label}</span>
              </div>
              {i < 1 && <div className="flex-1 h-px bg-white/10 mx-1" />}
            </React.Fragment>
          ))}
        </div>

        {step === 1 && (
          <div className="p-5 space-y-3 overflow-y-auto flex-1">
            <div className="grid grid-cols-2 gap-3">
              <div className="col-span-2"><label className={labelCls}>Recipient Name *</label><input className={inputCls} placeholder="e.g. Mahir Yilmaz" value={recipient.name} onChange={e => setR('name', e.target.value)} /></div>
              <div><label className={labelCls}>Job Title</label><input className={inputCls} placeholder="CEO / Director" value={recipient.title} onChange={e => setR('title', e.target.value)} /></div>
              <div><label className={labelCls}>Company *</label><input className={inputCls} placeholder="Company name" value={recipient.company} onChange={e => setR('company', e.target.value)} /></div>
              <div className="col-span-2"><label className={labelCls}>Email *</label><input className={inputCls} type="email" placeholder="email@company.com" value={recipient.email} onChange={e => setR('email', e.target.value)} /></div>
              <div className="col-span-2"><label className={labelCls}>Confirmed Price *</label><input className={inputCls} placeholder="e.g. USD 340/MT FOB Jubail" value={confirmedPrice} onChange={e => setConfirmedPrice(e.target.value)} /></div>
              <div className="col-span-2"><label className={labelCls}>Available Quantity *</label><input className={inputCls} placeholder="e.g. 50,000 MT/month" value={availableQty} onChange={e => setAvailableQty(e.target.value)} /></div>
              <div><label className={labelCls}>Loading Port *</label><input className={inputCls} placeholder="e.g. Jubail, Saudi Arabia" value={loadingPort} onChange={e => setLoadingPort(e.target.value)} /></div>
              <div><label className={labelCls}>Lead Time</label><input className={inputCls} placeholder="e.g. 21–28 days" value={leadTime} onChange={e => setLeadTime(e.target.value)} /></div>
            </div>
            <div className="bg-amber-400/5 border border-amber-400/15 rounded-xl p-3 space-y-1.5">
              <p className="text-xs text-amber-400/80 font-semibold mb-2">SPC will include</p>
              {[
                ['Product', item.name],
                ['Origin', (item.origin_regions || []).join(', ') || '—'],
                ['Inspection', 'SGS / Bureau Veritas at origin'],
                ['Next Step', 'Awaiting ICPO to proceed to FCO'],
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between text-xs">
                  <span className="text-gray-500">{k}</span>
                  <span className="text-gray-300 font-medium text-right max-w-[60%] truncate">{v}</span>
                </div>
              ))}
            </div>
            <button onClick={goToEmail} disabled={!recipient.name || !recipient.company || !recipient.email || !confirmedPrice || !availableQty || !loadingPort}
              className="w-full bg-amber-500 hover:bg-amber-400 disabled:opacity-40 disabled:cursor-not-allowed text-black font-bold text-sm py-2.5 rounded-xl transition-colors flex items-center justify-center gap-2">
              <Award size={15} /> Generate &amp; Preview SPC →
            </button>
          </div>
        )}

        {step === 2 && (
          <div className="p-5">
            <div className="bg-white/5 border border-white/10 rounded-xl p-3 mb-4 space-y-1.5 text-xs">
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">To</span><span className="text-white font-medium">{recipient.name} &lt;{recipient.email}&gt;</span></div>
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">CC</span><span className="text-gray-400">sapiens@xeltis.org</span></div>
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">Subject</span><span className="text-gray-300">Supplier Confirmation — {item.mineral_type} — Ref: {refNum}</span></div>
            </div>
            <div className="border border-white/10 rounded-xl overflow-hidden mb-4 bg-white/5" style={{ height: 300 }}>
              {emailHtml ? (
                <iframe srcDoc={emailHtml} title="SPC Preview" sandbox="allow-scripts" style={{ width: '100%', height: '100%', border: 'none' }} />
              ) : !emailError ? (
                <div className="w-full h-full flex flex-col items-center justify-center gap-3">
                  <Loader2 size={22} className="text-amber-400 animate-spin" />
                  <p className="text-xs text-gray-500">AI is writing your Supplier Confirmation…</p>
                </div>
              ) : null}
            </div>
            {emailError && (
              <div className="flex items-center gap-2 bg-red-500/10 border border-red-500/30 rounded-lg px-3 py-2 mb-3">
                <AlertCircle size={13} className="text-red-400 shrink-0" /><p className="text-xs text-red-400">{emailError}</p>
              </div>
            )}
            {emailSent && (
              <div className="flex items-center gap-2 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2 mb-3">
                <CheckCircle size={13} className="text-amber-400 shrink-0" />
                <p className="text-xs text-amber-400">SPC sent to {recipient.name} · CC sapiens@xeltis.org</p>
              </div>
            )}
            <div className="flex gap-2">
              <button onClick={() => setStep(1)} className="flex-none px-4 bg-white/8 hover:bg-white/15 text-white font-bold text-sm py-2.5 rounded-xl transition-colors border border-white/10">← Back</button>
              <button onClick={sendEmail} disabled={!emailHtml || emailSending || emailSent}
                className="flex-1 bg-amber-500 hover:bg-amber-400 disabled:opacity-40 disabled:cursor-not-allowed text-black font-bold text-sm py-2.5 rounded-xl transition-colors flex items-center justify-center gap-2">
                {emailSending ? <><Loader2 size={15} className="animate-spin" /> Sending…</> : emailSent ? <><CheckCircle size={15} /> Sent</> : <><Send size={15} /> Send SPC from Xeltis</>}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

// ─── ICPO REQUEST MODAL ───────────────────────────────────────────────────────
const ICPORequestModal = ({ item, lp, prefillRecipient, loaRef, onClose, onICPOSent }) => {
  const [refNum] = useState(`XLT-ICPO-REQ-${new Date().getFullYear()}-${Math.floor(100000 + Math.random() * 900000)}`);
  const [recipient, setRecipient] = useState(prefillRecipient || { name: '', title: '', company: '', city: '', country: '', email: '' });
  const [deadline, setDeadline] = useState('48 hours');
  const [step, setStep] = useState(1);
  const [emailHtml, setEmailHtml] = useState('');
  const [emailSending, setEmailSending] = useState(false);
  const [emailSent, setEmailSent] = useState(false);
  const [emailError, setEmailError] = useState(null);
  const [blockHash, setBlockHash] = useState('');
  const setR = (k, v) => setRecipient(p => ({ ...p, [k]: v }));

  const goToEmail = async () => {
    setEmailSent(false); setEmailError(null); setEmailHtml(''); setStep(2);
    try {
      const res = await fetch(`${API_BASE}/api/marketplace/generate-icpo-request`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ item, recipient, deadline, ref_num: refNum }),
      });
      const data = await res.json();
      if (data.ok) { setEmailHtml(data.email_html); setBlockHash(data.block_hash || ''); }
      else setEmailError(data.error || 'Could not generate ICPO request preview');
    } catch { setEmailError('Network error — please try again'); }
  };

  const sendEmail = async () => {
    setEmailSending(true); setEmailError(null);
    try {
      const subject = `ICPO Request — ${item.mineral_type} — Ref: ${refNum} | ${recipient.company}`;
      const res = await fetch(`${API_BASE}/api/marketplace/send-loa-email`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recipient_email: recipient.email, recipient_name: recipient.name, subject, html_body: emailHtml, ref_num: refNum }),
      });
      const data = await res.json();
      if (data.ok) {
        saveDeal(item.mineral_type, item.name, 'ICPO', refNum, recipient, loaRef, subject, blockHash);
        setEmailSent(true);
        onICPOSent?.();
      } else {
        setEmailError(data.error || 'Send failed — please try again');
      }
    } catch { setEmailError('Network error — please try again'); }
    finally { setEmailSending(false); }
  };

  const inputCls = 'w-full bg-white/5 border border-white/15 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-blue-400/60 focus:bg-white/8 transition-colors';
  const labelCls = 'text-xs text-gray-400 mb-1 block';

  return (
    <div className="fixed inset-0 z-[90] flex items-center justify-center p-4" onClick={onClose}>
      <div className="absolute inset-0 bg-black/70 backdrop-blur-md" />
      <div className="relative w-full max-w-lg bg-gray-950 border border-white/10 rounded-2xl overflow-hidden shadow-2xl max-h-[90vh] flex flex-col" onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between px-5 py-4 border-b border-white/10 bg-gradient-to-r from-blue-400/10 to-transparent">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-blue-400/15 border border-blue-400/30 rounded-lg flex items-center justify-center">
              <FileText size={15} className="text-blue-400" />
            </div>
            <div>
              <p className="text-sm font-bold text-white">ICPO Request — {item.mineral_type}</p>
              <p className="text-xs text-gray-500">{step === 1 ? 'Recipient & deadline' : 'Review & Send'}
                {loaRef && <span className="ml-2 text-yellow-400/60 font-mono">{loaRef}</span>}
              </p>
            </div>
          </div>
          <button onClick={onClose} className="text-gray-500 hover:text-white transition-colors"><X size={18} /></button>
        </div>

        <div className="flex items-center gap-1 px-5 pt-4">
          {['Recipient', 'Send ICPO'].map((label, i) => (
            <React.Fragment key={i}>
              <div className="flex items-center gap-1.5">
                <div className={`w-5 h-5 rounded-full flex items-center justify-center text-xs font-bold shrink-0 ${step >= i + 1 ? 'bg-blue-400 text-black' : 'bg-white/10 text-gray-500'}`}>{i + 1}</div>
                <span className={`text-xs ${step === i + 1 ? 'text-blue-400 font-semibold' : 'text-gray-600'}`}>{label}</span>
              </div>
              {i < 1 && <div className="flex-1 h-px bg-white/10 mx-1" />}
            </React.Fragment>
          ))}
        </div>

        {step === 1 && (
          <div className="p-5 space-y-3 overflow-y-auto flex-1">
            <div className="grid grid-cols-2 gap-3">
              <div className="col-span-2"><label className={labelCls}>Recipient Name *</label><input className={inputCls} placeholder="e.g. Mahir Yilmaz" value={recipient.name} onChange={e => setR('name', e.target.value)} /></div>
              <div><label className={labelCls}>Job Title</label><input className={inputCls} placeholder="CEO / Director" value={recipient.title} onChange={e => setR('title', e.target.value)} /></div>
              <div><label className={labelCls}>Company *</label><input className={inputCls} placeholder="Company name" value={recipient.company} onChange={e => setR('company', e.target.value)} /></div>
              <div className="col-span-2"><label className={labelCls}>Email *</label><input className={inputCls} type="email" placeholder="email@company.com" value={recipient.email} onChange={e => setR('email', e.target.value)} /></div>
              <div className="col-span-2"><label className={labelCls}>Deadline for ICPO submission</label><input className={inputCls} placeholder="e.g. 48 hours" value={deadline} onChange={e => setDeadline(e.target.value)} /></div>
            </div>
            <div className="bg-blue-400/5 border border-blue-400/15 rounded-xl p-3 space-y-1.5">
              <p className="text-xs text-blue-400/80 font-semibold mb-2">ICPO Request will include</p>
              {[
                ['Required Items', 'Buyer Company, Signatory, Quantity, Port, Price, Payment'],
                ['Deadline', deadline || '48 hours'],
                ['Purpose', 'To proceed to FCO issuance'],
                ['Next Step', 'FCO → SPA → Execution'],
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between text-xs">
                  <span className="text-gray-500">{k}</span>
                  <span className="text-gray-300 font-medium text-right max-w-[60%] truncate">{v}</span>
                </div>
              ))}
            </div>
            <button onClick={goToEmail} disabled={!recipient.name || !recipient.company || !recipient.email}
              className="w-full bg-blue-500 hover:bg-blue-400 disabled:opacity-40 disabled:cursor-not-allowed text-white font-bold text-sm py-2.5 rounded-xl transition-colors flex items-center justify-center gap-2">
              <FileText size={15} /> Generate &amp; Preview ICPO Request →
            </button>
          </div>
        )}

        {step === 2 && (
          <div className="p-5">
            <div className="bg-white/5 border border-white/10 rounded-xl p-3 mb-4 space-y-1.5 text-xs">
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">To</span><span className="text-white font-medium">{recipient.name} &lt;{recipient.email}&gt;</span></div>
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">CC</span><span className="text-gray-400">sapiens@xeltis.org</span></div>
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">Subject</span><span className="text-gray-300">ICPO Request — {item.mineral_type} — Ref: {refNum}</span></div>
            </div>
            <div className="border border-white/10 rounded-xl overflow-hidden mb-4 bg-white/5" style={{ height: 300 }}>
              {emailHtml ? (
                <iframe srcDoc={emailHtml} title="ICPO Request Preview" sandbox="allow-scripts" style={{ width: '100%', height: '100%', border: 'none' }} />
              ) : !emailError ? (
                <div className="w-full h-full flex flex-col items-center justify-center gap-3">
                  <Loader2 size={22} className="text-blue-400 animate-spin" />
                  <p className="text-xs text-gray-500">AI is writing your ICPO Request…</p>
                </div>
              ) : null}
            </div>
            {emailError && (
              <div className="flex items-center gap-2 bg-red-500/10 border border-red-500/30 rounded-lg px-3 py-2 mb-3">
                <AlertCircle size={13} className="text-red-400 shrink-0" /><p className="text-xs text-red-400">{emailError}</p>
              </div>
            )}
            {emailSent && (
              <div className="flex items-center gap-2 bg-blue-500/10 border border-blue-500/30 rounded-lg px-3 py-2 mb-3">
                <CheckCircle size={13} className="text-blue-400 shrink-0" />
                <p className="text-xs text-blue-400">ICPO Request sent to {recipient.name} · CC sapiens@xeltis.org</p>
              </div>
            )}
            <div className="flex gap-2">
              <button onClick={() => setStep(1)} className="flex-none px-4 bg-white/8 hover:bg-white/15 text-white font-bold text-sm py-2.5 rounded-xl transition-colors border border-white/10">← Back</button>
              <button onClick={sendEmail} disabled={!emailHtml || emailSending || emailSent}
                className="flex-1 bg-blue-500 hover:bg-blue-400 disabled:opacity-40 disabled:cursor-not-allowed text-white font-bold text-sm py-2.5 rounded-xl transition-colors flex items-center justify-center gap-2">
                {emailSending ? <><Loader2 size={15} className="animate-spin" /> Sending…</> : emailSent ? <><CheckCircle size={15} /> Sent</> : <><Send size={15} /> Send ICPO Request from Xeltis</>}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

// ─── SCO MODAL — Soft Corporate Offer with Xeltis commission breakdown ────────
const SCOModal = ({ item, lp, prefillRecipient, loaRef, onClose, onSCOSent }) => {
  const [refNum] = useState(`XLT-SCO-${new Date().getFullYear()}-${Math.floor(100000 + Math.random() * 900000)}`);
  const [recipient, setRecipient] = useState(prefillRecipient || { name: '', title: '', company: '', city: '', country: '', email: '' });

  // Auto-fill all fields from catalog item + live price — user only needs to check/adjust
  const autoPrice = lp?.price ? Math.round(lp.price) : (item.typical_price || '');
  const autoQty = item.qty_range
    ? `${(item.qty_range.min || 1000).toLocaleString()}–${(item.qty_range.max || 50000).toLocaleString()} ${item.qty_range.unit || 'MT'}`
    : `5,000 ${item.unit || 'MT'}`;
  const autoIncoterms = item.logistics?.incoterms?.split(';')[0]?.split('/')[0]?.trim() || 'CIF Rotterdam';
  const autoLeadTime = item.logistics?.lead_time_days ? `${item.logistics.lead_time_days} days from contract execution` : '21–28 days from contract execution';

  const [supplierPrice, setSupplierPrice] = useState(String(autoPrice));
  const [commissionPct, setCommissionPct] = useState('5');
  const [quantity, setQuantity] = useState(autoQty);
  const [incoterms, setIncoterms] = useState(autoIncoterms);
  const [validityDays, setValidityDays] = useState('5');
  const [paymentTerms, setPaymentTerms] = useState('Irrevocable LC at Sight');
  const [leadTime, setLeadTime] = useState(autoLeadTime);
  const [step, setStep] = useState(1);
  const [emailHtml, setEmailHtml] = useState('');
  const [emailSending, setEmailSending] = useState(false);
  const [emailSent, setEmailSent] = useState(false);
  const [emailError, setEmailError] = useState(null);
  const [blockHash, setBlockHash] = useState('');
  const [calcResult, setCalcResult] = useState(null);
  const setR = (k, v) => setRecipient(p => ({ ...p, [k]: v }));

  const sp = parseFloat(supplierPrice) || 0;
  const cp = parseFloat(commissionPct) || 0;
  const commissionAmt = Math.round(sp * cp / 100 * 100) / 100;
  const buyerPrice = Math.round((sp + commissionAmt) * 100) / 100;

  const expiryDate = new Date(Date.now() + parseInt(validityDays || '5') * 86400000)
    .toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });

  const goToEmail = async () => {
    setEmailSent(false); setEmailError(null); setEmailHtml(''); setStep(2);
    try {
      const res = await fetch(`${API_BASE}/api/marketplace/generate-sco`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          item, recipient,
          supplier_price: sp, commission_pct: cp,
          quantity, incoterms, validity_days: validityDays,
          payment_terms: paymentTerms, lead_time: leadTime,
          ref_num: refNum,
        }),
      });
      const data = await res.json();
      if (data.ok) {
        setEmailHtml(data.email_html);
        setBlockHash(data.block_hash || '');
        setCalcResult({ supplierPrice: data.supplier_price, commission: data.commission_per_unit, buyerPrice: data.buyer_price });
      } else setEmailError(data.error || 'Could not generate SCO preview');
    } catch { setEmailError('Network error — please try again'); }
  };

  const sendEmail = async () => {
    setEmailSending(true); setEmailError(null);
    try {
      const subject = `Soft Corporate Offer — ${item.mineral_type} — Ref: ${refNum} | ${recipient.company}`;
      const res = await fetch(`${API_BASE}/api/marketplace/send-loa-email`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recipient_email: recipient.email, recipient_name: recipient.name, subject, html_body: emailHtml, ref_num: refNum }),
      });
      const data = await res.json();
      if (data.ok) {
        saveDeal(item.mineral_type, item.name, 'SCO', refNum, recipient, loaRef, subject, blockHash);
        setEmailSent(true);
        onSCOSent?.();
      } else {
        setEmailError(data.error || 'Send failed — please try again');
      }
    } catch { setEmailError('Network error — please try again'); }
    finally { setEmailSending(false); }
  };

  const inputCls = 'w-full bg-white/5 border border-white/15 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-yellow-400/60 focus:bg-white/8 transition-colors';
  const labelCls = 'text-xs text-gray-400 mb-1 block';

  return (
    <div className="fixed inset-0 z-[90] flex items-center justify-center p-4" onClick={onClose}>
      <div className="absolute inset-0 bg-black/70 backdrop-blur-md" />
      <div className="relative w-full max-w-lg bg-gray-950 border border-yellow-400/20 rounded-2xl overflow-hidden shadow-2xl max-h-[90vh] flex flex-col" onClick={e => e.stopPropagation()}>
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-yellow-400/20 bg-gradient-to-r from-yellow-400/10 to-transparent">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-yellow-400/20 border border-yellow-400/40 rounded-lg flex items-center justify-center">
              <DollarSign size={15} className="text-yellow-400" />
            </div>
            <div>
              <p className="text-sm font-bold text-yellow-300">Soft Corporate Offer — {item.mineral_type}</p>
              <p className="text-xs text-gray-500">{step === 1 ? 'Price + commission' : 'Review & Send'}
                {loaRef && <span className="ml-2 text-yellow-400/60 font-mono">{loaRef}</span>}
              </p>
            </div>
          </div>
          <button onClick={onClose} className="text-gray-500 hover:text-white transition-colors"><X size={18} /></button>
        </div>

        {/* Steps */}
        <div className="flex items-center gap-1 px-5 pt-4">
          {['Pricing & Terms', 'Send SCO'].map((label, i) => (
            <React.Fragment key={i}>
              <div className="flex items-center gap-1.5">
                <div className={`w-5 h-5 rounded-full flex items-center justify-center text-xs font-bold shrink-0 ${step >= i + 1 ? 'bg-yellow-400 text-black' : 'bg-white/10 text-gray-500'}`}>{i + 1}</div>
                <span className={`text-xs ${step === i + 1 ? 'text-yellow-400 font-semibold' : 'text-gray-600'}`}>{label}</span>
              </div>
              {i < 1 && <div className="flex-1 h-px bg-white/10 mx-1" />}
            </React.Fragment>
          ))}
        </div>

        {step === 1 && (
          <div className="p-5 space-y-3 overflow-y-auto flex-1">

            {/* Recipient — minimal: name, company, email */}
            <div className="bg-white/3 border border-white/8 rounded-xl p-3 space-y-2">
              <p className="text-xs text-gray-500 font-semibold uppercase tracking-wider mb-1">Send To</p>
              <input className={inputCls} placeholder="Recipient name *" value={recipient.name} onChange={e => setR('name', e.target.value)} />
              <div className="grid grid-cols-2 gap-2">
                <input className={inputCls} placeholder="Company *" value={recipient.company} onChange={e => setR('company', e.target.value)} />
                <input className={inputCls} placeholder="Job title" value={recipient.title} onChange={e => setR('title', e.target.value)} />
              </div>
              <input className={inputCls} type="email" placeholder="Email address *" value={recipient.email} onChange={e => setR('email', e.target.value)} />
            </div>

            {/* Commission — the only thing that needs user decision */}
            <div className="bg-yellow-400/5 border border-yellow-400/30 rounded-xl p-3 space-y-2">
              <p className="text-xs text-yellow-400 font-bold uppercase tracking-wider">Xeltis Commission</p>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className={labelCls}>Supplier price (USD/{item.unit || 'MT'})</label>
                  <input className={inputCls} type="number" value={supplierPrice} onChange={e => setSupplierPrice(e.target.value)} />
                </div>
                <div>
                  <label className={labelCls}>Commission %</label>
                  <input className={inputCls} type="number" step="0.5" min="1" max="30" value={commissionPct} onChange={e => setCommissionPct(e.target.value)} />
                </div>
              </div>
              {/* Live calculator */}
              <div className="rounded-lg overflow-hidden border border-yellow-400/20 text-xs mt-1">
                <div className="flex justify-between px-3 py-1.5 bg-white/3">
                  <span className="text-gray-500">Supplier price (FOB)</span>
                  <span className="text-gray-200 font-mono">{sp > 0 ? `USD ${sp.toFixed(2)}` : '—'}</span>
                </div>
                <div className="flex justify-between px-3 py-1.5 bg-white/2">
                  <span className="text-gray-500">Xeltis commission ({cp}%)</span>
                  <span className="text-blue-300 font-mono">{sp > 0 ? `+ USD ${commissionAmt.toFixed(2)}` : '—'}</span>
                </div>
                <div className="flex justify-between px-3 py-2 bg-yellow-400/10 border-t border-yellow-400/20">
                  <span className="text-yellow-400 font-bold">Buyer pays / {item.unit || 'MT'}</span>
                  <span className="text-yellow-300 font-black font-mono">{sp > 0 ? `USD ${buyerPrice.toFixed(2)}` : '—'}</span>
                </div>
              </div>
            </div>

            {/* Auto-filled deal terms — editable but pre-populated */}
            <div className="bg-white/3 border border-white/8 rounded-xl p-3 space-y-2">
              <p className="text-xs text-gray-500 font-semibold uppercase tracking-wider mb-1">Deal Terms (auto-filled from catalog)</p>
              <div className="grid grid-cols-2 gap-2">
                <div className="col-span-2">
                  <label className={labelCls}>Quantity</label>
                  <input className={inputCls} value={quantity} onChange={e => setQuantity(e.target.value)} />
                </div>
                <div className="col-span-2">
                  <label className={labelCls}>Incoterms / Port</label>
                  <input className={inputCls} value={incoterms} onChange={e => setIncoterms(e.target.value)} />
                </div>
                <div>
                  <label className={labelCls}>Validity (banking days)</label>
                  <input className={inputCls} value={validityDays} onChange={e => setValidityDays(e.target.value)} />
                </div>
                <div>
                  <label className={labelCls}>Payment Terms</label>
                  <input className={inputCls} value={paymentTerms} onChange={e => setPaymentTerms(e.target.value)} />
                </div>
              </div>
            </div>

            <button onClick={goToEmail}
              disabled={!recipient.name || !recipient.email || sp <= 0}
              className="w-full bg-yellow-400 hover:bg-yellow-300 disabled:opacity-40 disabled:cursor-not-allowed text-black font-bold text-sm py-3 rounded-xl transition-colors flex items-center justify-center gap-2">
              <DollarSign size={15} /> Generate SCO — AI writes the full offer →
            </button>
          </div>
        )}

        {step === 2 && (
          <div className="p-5 flex-1 overflow-y-auto">
            <div className="bg-white/5 border border-white/10 rounded-xl p-3 mb-4 space-y-1.5 text-xs">
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">To</span><span className="text-white font-medium">{recipient.name} &lt;{recipient.email}&gt;</span></div>
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">CC</span><span className="text-gray-400">sapiens@xeltis.org</span></div>
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">Subject</span><span className="text-gray-300">Soft Corporate Offer — {item.mineral_type} — Ref: {refNum}</span></div>
              {calcResult && (
                <div className="pt-1 border-t border-white/8 flex gap-4 flex-wrap">
                  <span className="text-gray-500">Supplier: <span className="text-white">USD {calcResult.supplierPrice?.toFixed(2)}</span></span>
                  <span className="text-gray-500">Commission: <span className="text-blue-300">+USD {calcResult.commission?.toFixed(2)}</span></span>
                  <span className="text-gray-500">Buyer pays: <span className="text-yellow-400 font-bold">USD {calcResult.buyerPrice?.toFixed(2)}</span></span>
                </div>
              )}
            </div>
            <div className="border border-yellow-400/20 rounded-xl overflow-hidden mb-4 bg-black/40" style={{ height: 320 }}>
              {emailHtml ? (
                <iframe srcDoc={emailHtml} title="SCO Preview" sandbox="allow-scripts" style={{ width: '100%', height: '100%', border: 'none' }} />
              ) : !emailError ? (
                <div className="w-full h-full flex flex-col items-center justify-center gap-3">
                  <Loader2 size={22} className="text-yellow-400 animate-spin" />
                  <p className="text-xs text-gray-500">AI is writing your Soft Corporate Offer…</p>
                </div>
              ) : null}
            </div>
            {emailError && (
              <div className="flex items-center gap-2 bg-red-500/10 border border-red-500/30 rounded-lg px-3 py-2 mb-3">
                <AlertCircle size={13} className="text-red-400 shrink-0" /><p className="text-xs text-red-400">{emailError}</p>
              </div>
            )}
            {emailSent ? (
              <div className="flex items-center gap-2 bg-yellow-500/10 border border-yellow-500/30 rounded-lg px-3 py-2 mb-3">
                <CheckCircle size={13} className="text-yellow-400 shrink-0" />
                <p className="text-xs text-yellow-400">SCO sent to {recipient.name} · CC sapiens@xeltis.org</p>
              </div>
            ) : (
              <div className="flex gap-2">
                <button onClick={() => setStep(1)} className="flex-1 border border-white/15 text-gray-400 hover:text-white text-sm py-2.5 rounded-xl transition-colors">← Back</button>
                <button onClick={sendEmail} disabled={emailSending || !emailHtml}
                  className="flex-2 bg-yellow-400 hover:bg-yellow-300 disabled:opacity-40 text-black font-bold text-sm py-2.5 px-6 rounded-xl transition-colors flex items-center justify-center gap-2">
                  {emailSending ? <Loader2 size={14} className="animate-spin" /> : <Send size={14} />}
                  {emailSending ? 'Sending…' : 'Send SCO'}
                </button>
              </div>
            )}
            {emailSent && (
              <button onClick={onClose} className="w-full mt-2 border border-white/15 text-gray-400 hover:text-white text-sm py-2.5 rounded-xl transition-colors">Close</button>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

// ─── FCO MODAL ────────────────────────────────────────────────────────────────
const FCOModal = ({ item, lp, prefillRecipient, loaRef, onClose, onFCOSent }) => {
  const [refNum] = useState(`XLT-FCO-${new Date().getFullYear()}-${Math.floor(100000 + Math.random() * 900000)}`);
  const [recipient, setRecipient] = useState(prefillRecipient || { name: '', title: '', company: '', city: '', country: '', email: '' });
  const autoPrice = lp?.price ? `USD ${Math.round(lp.price)} / ${item.unit || 'MT'}` : (item.typical_price ? `USD ${item.typical_price} / ${item.unit || 'MT'}` : '');
  const autoQty = item.qty_range ? `${(item.qty_range.min || 1000).toLocaleString()}–${(item.qty_range.max || 50000).toLocaleString()} ${item.qty_range.unit || 'MT'}` : `5,000 ${item.unit || 'MT'}`;
  const [unitPrice, setUnitPrice] = useState(autoPrice);
  const [totalQuantity, setTotalQuantity] = useState(autoQty);
  const [destinationPort, setDestinationPort] = useState(item.logistics?.incoterms?.split(';')[0]?.trim() || 'CIF Rotterdam');
  const [validityDays, setValidityDays] = useState('7');
  const [paymentTerms, setPaymentTerms] = useState('Irrevocable LC at Sight');
  const [step, setStep] = useState(1);
  const [emailHtml, setEmailHtml] = useState('');
  const [emailSending, setEmailSending] = useState(false);
  const [emailSent, setEmailSent] = useState(false);
  const [emailError, setEmailError] = useState(null);
  const [blockHash, setBlockHash] = useState('');
  const setR = (k, v) => setRecipient(p => ({ ...p, [k]: v }));

  const expiryDate = new Date(Date.now() + parseInt(validityDays || '7') * 86400000)
    .toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });

  const goToEmail = async () => {
    setEmailSent(false); setEmailError(null); setEmailHtml(''); setStep(2);
    try {
      const res = await fetch(`${API_BASE}/api/marketplace/generate-fco`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ item, recipient, unit_price: unitPrice, total_quantity: totalQuantity, destination_port: destinationPort, validity_days: validityDays, payment_terms: paymentTerms, ref_num: refNum }),
      });
      const data = await res.json();
      if (data.ok) { setEmailHtml(data.email_html); setBlockHash(data.block_hash || ''); }
      else setEmailError(data.error || 'Could not generate FCO preview');
    } catch { setEmailError('Network error — please try again'); }
  };

  const sendEmail = async () => {
    setEmailSending(true); setEmailError(null);
    try {
      const subject = `Full Corporate Offer — ${item.mineral_type} — Ref: ${refNum} | ${recipient.company}`;
      const res = await fetch(`${API_BASE}/api/marketplace/send-loa-email`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recipient_email: recipient.email, recipient_name: recipient.name, subject, html_body: emailHtml, ref_num: refNum }),
      });
      const data = await res.json();
      if (data.ok) {
        saveDeal(item.mineral_type, item.name, 'FCO', refNum, recipient, loaRef, subject, blockHash);
        setEmailSent(true);
        onFCOSent?.();
      } else {
        setEmailError(data.error || 'Send failed — please try again');
      }
    } catch { setEmailError('Network error — please try again'); }
    finally { setEmailSending(false); }
  };

  const inputCls = 'w-full bg-white/5 border border-white/15 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-yellow-400/60 focus:bg-white/8 transition-colors';
  const labelCls = 'text-xs text-gray-400 mb-1 block';

  return (
    <div className="fixed inset-0 z-[90] flex items-center justify-center p-4" onClick={onClose}>
      <div className="absolute inset-0 bg-black/70 backdrop-blur-md" />
      <div className="relative w-full max-w-lg bg-gray-950 border border-yellow-400/20 rounded-2xl overflow-hidden shadow-2xl max-h-[90vh] flex flex-col" onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between px-5 py-4 border-b border-yellow-400/20 bg-gradient-to-r from-yellow-400/10 to-transparent">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-yellow-400/20 border border-yellow-400/40 rounded-lg flex items-center justify-center">
              <TrendingUp size={15} className="text-yellow-400" />
            </div>
            <div>
              <p className="text-sm font-bold text-yellow-300">Full Corporate Offer — {item.mineral_type}</p>
              <p className="text-xs text-gray-500">{step === 1 ? 'Offer terms' : 'Review & Send'}
                {loaRef && <span className="ml-2 text-yellow-400/60 font-mono">{loaRef}</span>}
              </p>
            </div>
          </div>
          <button onClick={onClose} className="text-gray-500 hover:text-white transition-colors"><X size={18} /></button>
        </div>

        <div className="flex items-center gap-1 px-5 pt-4">
          {['Terms', 'Send FCO'].map((label, i) => (
            <React.Fragment key={i}>
              <div className="flex items-center gap-1.5">
                <div className={`w-5 h-5 rounded-full flex items-center justify-center text-xs font-bold shrink-0 ${step >= i + 1 ? 'bg-yellow-400 text-black' : 'bg-white/10 text-gray-500'}`}>{i + 1}</div>
                <span className={`text-xs ${step === i + 1 ? 'text-yellow-400 font-semibold' : 'text-gray-600'}`}>{label}</span>
              </div>
              {i < 1 && <div className="flex-1 h-px bg-white/10 mx-1" />}
            </React.Fragment>
          ))}
        </div>

        {step === 1 && (
          <div className="p-5 space-y-3 overflow-y-auto flex-1">
            <div className="grid grid-cols-2 gap-3">
              <div className="col-span-2"><label className={labelCls}>Recipient Name *</label><input className={inputCls} placeholder="e.g. Mahir Yilmaz" value={recipient.name} onChange={e => setR('name', e.target.value)} /></div>
              <div><label className={labelCls}>Job Title</label><input className={inputCls} placeholder="CEO / Director" value={recipient.title} onChange={e => setR('title', e.target.value)} /></div>
              <div><label className={labelCls}>Company *</label><input className={inputCls} placeholder="Company name" value={recipient.company} onChange={e => setR('company', e.target.value)} /></div>
              <div className="col-span-2"><label className={labelCls}>Email *</label><input className={inputCls} type="email" placeholder="email@company.com" value={recipient.email} onChange={e => setR('email', e.target.value)} /></div>
              <div className="col-span-2"><label className={labelCls}>Unit Price *</label><input className={inputCls} placeholder="e.g. USD 345/MT" value={unitPrice} onChange={e => setUnitPrice(e.target.value)} /></div>
              <div className="col-span-2"><label className={labelCls}>Total Quantity *</label><input className={inputCls} placeholder="e.g. 5,000 MT" value={totalQuantity} onChange={e => setTotalQuantity(e.target.value)} /></div>
              <div className="col-span-2"><label className={labelCls}>Destination Port / Incoterms</label><input className={inputCls} placeholder="e.g. CIF Rotterdam" value={destinationPort} onChange={e => setDestinationPort(e.target.value)} /></div>
              <div><label className={labelCls}>Validity (days)</label><input className={inputCls} placeholder="7" value={validityDays} onChange={e => setValidityDays(e.target.value)} /></div>
              <div><label className={labelCls}>Payment Terms</label><input className={inputCls} placeholder="Irrevocable LC at Sight" value={paymentTerms} onChange={e => setPaymentTerms(e.target.value)} /></div>
            </div>
            <div className="bg-yellow-400/5 border border-yellow-400/20 rounded-xl p-3 space-y-1.5">
              <p className="text-xs text-yellow-400/80 font-semibold mb-2">FCO will include</p>
              {[
                ['Offer Expires', expiryDate],
                ['Inspection', 'SGS / Saybolt at origin'],
                ['Authorization', 'Duly authorised — Xeltis International Ltd'],
                ['Next Step', 'Countersign → SPA'],
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between text-xs">
                  <span className="text-gray-500">{k}</span>
                  <span className="text-yellow-300/80 font-medium text-right max-w-[60%] truncate">{v}</span>
                </div>
              ))}
            </div>
            <button onClick={goToEmail} disabled={!recipient.name || !recipient.company || !recipient.email || !unitPrice || !totalQuantity}
              className="w-full bg-yellow-400 hover:bg-yellow-300 disabled:opacity-40 disabled:cursor-not-allowed text-black font-bold text-sm py-2.5 rounded-xl transition-colors flex items-center justify-center gap-2">
              <TrendingUp size={15} /> Generate &amp; Preview FCO →
            </button>
          </div>
        )}

        {step === 2 && (
          <div className="p-5">
            <div className="bg-white/5 border border-white/10 rounded-xl p-3 mb-4 space-y-1.5 text-xs">
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">To</span><span className="text-white font-medium">{recipient.name} &lt;{recipient.email}&gt;</span></div>
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">CC</span><span className="text-gray-400">sapiens@xeltis.org</span></div>
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">Subject</span><span className="text-gray-300">Full Corporate Offer — {item.mineral_type} — Ref: {refNum}</span></div>
            </div>
            <div className="border border-yellow-400/20 rounded-xl overflow-hidden mb-4 bg-black/40" style={{ height: 300 }}>
              {emailHtml ? (
                <iframe srcDoc={emailHtml} title="FCO Preview" sandbox="allow-scripts" style={{ width: '100%', height: '100%', border: 'none' }} />
              ) : !emailError ? (
                <div className="w-full h-full flex flex-col items-center justify-center gap-3">
                  <Loader2 size={22} className="text-yellow-400 animate-spin" />
                  <p className="text-xs text-gray-500">AI is writing your Full Corporate Offer…</p>
                </div>
              ) : null}
            </div>
            {emailError && (
              <div className="flex items-center gap-2 bg-red-500/10 border border-red-500/30 rounded-lg px-3 py-2 mb-3">
                <AlertCircle size={13} className="text-red-400 shrink-0" /><p className="text-xs text-red-400">{emailError}</p>
              </div>
            )}
            {emailSent && (
              <div className="flex items-center gap-2 bg-yellow-500/10 border border-yellow-500/30 rounded-lg px-3 py-2 mb-3">
                <CheckCircle size={13} className="text-yellow-400 shrink-0" />
                <p className="text-xs text-yellow-400">FCO sent to {recipient.name} · CC sapiens@xeltis.org</p>
              </div>
            )}
            <div className="flex gap-2">
              <button onClick={() => setStep(1)} className="flex-none px-4 bg-white/8 hover:bg-white/15 text-white font-bold text-sm py-2.5 rounded-xl transition-colors border border-white/10">← Back</button>
              <button onClick={sendEmail} disabled={!emailHtml || emailSending || emailSent}
                className="flex-1 bg-yellow-400 hover:bg-yellow-300 disabled:opacity-40 disabled:cursor-not-allowed text-black font-bold text-sm py-2.5 rounded-xl transition-colors flex items-center justify-center gap-2">
                {emailSending ? <><Loader2 size={15} className="animate-spin" /> Sending…</> : emailSent ? <><CheckCircle size={15} /> Sent</> : <><Send size={15} /> Send FCO from Xeltis</>}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

const LOAModal = ({ item, lp, onClose, onLoaSent }) => {
  const [step, setStep] = useState(1);
  const [refNum] = useState(`XLT-LOA-${new Date().getFullYear()}-${Math.floor(100000 + Math.random() * 900000)}`);
  const [recipient, setRecipient] = useState({ name: '', title: '', company: '', address: '', city: '', country: '', email: '' });
  const [emailHtml, setEmailHtml] = useState('');
  const [emailSending, setEmailSending] = useState(false);
  const [emailSent, setEmailSent] = useState(false);
  const [emailError, setEmailError] = useState(null);
  const [blockHash, setBlockHash] = useState('');

  // All commercial terms derived automatically from the catalog item — user sets nothing
  const autoTerms = React.useMemo(() => {
    const logInco = item.logistics?.incoterms || '';
    const incoMatch = logInco.match(/^(FOB|CIF|CFR|EXW|DAP|DDP|FAS|CPT)/i);
    const incoterms = incoMatch ? incoMatch[1].toUpperCase() : 'FOB';
    const port = item.logistics?.key_ports?.[0] || logInco.replace(/^(FOB|CIF|CFR|EXW|DAP|DDP|FAS|CPT)\s*/i, '').split('/')[0].trim() || 'As agreed';
    return {
      incoterms,
      port,
      payment: 'Irrevocable LC at Sight',
      insurance: incoterms === 'CIF' ? 'seller' : 'buyer',
      validity: '30',
      quantity: '',
      notes: item.price_reference || '',
    };
  }, [item]);

  const setR = (k, v) => setRecipient(p => ({ ...p, [k]: v }));

  const openDoc = () => {
    const html = generateLOAHtml({ item, lp, recipient, terms: autoTerms, refNum });
    const win = window.open('', '_blank');
    if (win) { win.document.write(html); win.document.close(); win.focus(); }
  };

  const goToEmail = async () => {
    setEmailSent(false);
    setEmailError(null);
    setEmailHtml('');
    setStep(2);
    try {
      const res = await fetch(`${API_BASE}/api/marketplace/generate-loa`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ item, lp, recipient, terms: autoTerms, ref_num: refNum }),
      });
      const data = await res.json();
      if (data.ok) { setEmailHtml(data.email_html); setBlockHash(data.block_hash || ''); }
      else setEmailError(data.error || 'Could not generate email preview');
    } catch {
      setEmailError('Network error — please try again');
    }
  };

  const sendEmail = async () => {
    setEmailSending(true);
    setEmailError(null);
    try {
      const subject = `Letter of Availability — ${item.mineral_type} — Ref: ${refNum} | ${recipient.company}`;
      const res = await fetch(`${API_BASE}/api/marketplace/send-loa-email`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recipient_email: recipient.email, recipient_name: recipient.name, subject, html_body: emailHtml, ref_num: refNum }),
      });
      const data = await res.json();
      if (data.ok) {
        saveDeal(item.mineral_type, item.name, 'LOA', refNum, recipient, null, subject, blockHash);
        setEmailSent(true);
      } else {
        setEmailError(data.error || 'Send failed — please try again');
      }
    } catch {
      setEmailError('Network error — please try again');
    } finally {
      setEmailSending(false);
    }
  };

  const inputCls = 'w-full bg-white/5 border border-white/15 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-yellow-400/60 focus:bg-white/8 transition-colors';
  const labelCls = 'text-xs text-gray-400 mb-1 block';

  return (
    <div className="fixed inset-0 z-[70] flex items-center justify-center p-4" onClick={onClose}>
      <div className="absolute inset-0 bg-black/70 backdrop-blur-md" />
      <div className="relative w-full max-w-lg bg-gray-950 border border-white/10 rounded-2xl overflow-hidden shadow-2xl" onClick={e => e.stopPropagation()}>

        {/* Header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-white/10 bg-gradient-to-r from-yellow-400/10 to-transparent">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-yellow-400/15 border border-yellow-400/30 rounded-lg flex items-center justify-center">
              <FileText size={16} className="text-yellow-400" />
            </div>
            <div>
              <p className="text-sm font-bold text-white">Letter of Availability — {item.mineral_type}</p>
              <p className="text-xs text-gray-500">{step === 1 ? 'Who is this for?' : 'Review & Send'}</p>
            </div>
          </div>
          <button onClick={onClose} className="text-gray-500 hover:text-white transition-colors"><X size={18} /></button>
        </div>

        {/* Step indicator */}
        <div className="flex items-center gap-1 px-5 pt-4">
          {['Recipient', 'Send'].map((label, i) => (
            <React.Fragment key={i}>
              <div className="flex items-center gap-1.5">
                <div className={`w-5 h-5 rounded-full flex items-center justify-center text-xs font-bold shrink-0 ${step > i + 1 ? 'bg-yellow-400 text-black' : step === i + 1 ? 'bg-yellow-400 text-black' : 'bg-white/10 text-gray-500'}`}>{i + 1}</div>
                <span className={`text-xs ${step === i + 1 ? 'text-yellow-400 font-semibold' : 'text-gray-600'}`}>{label}</span>
              </div>
              {i < 1 && <div className="flex-1 h-px bg-white/10 mx-1" />}
            </React.Fragment>
          ))}
        </div>

        {/* Step 1: Recipient only */}
        {step === 1 && (
          <div className="p-5 space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div className="col-span-2">
                <label className={labelCls}>Full Name *</label>
                <input className={inputCls} placeholder="e.g. Mahir Yilmaz" value={recipient.name} onChange={e => setR('name', e.target.value)} />
              </div>
              <div>
                <label className={labelCls}>Job Title</label>
                <input className={inputCls} placeholder="CEO / Director / Trader" value={recipient.title} onChange={e => setR('title', e.target.value)} />
              </div>
              <div>
                <label className={labelCls}>Company *</label>
                <input className={inputCls} placeholder="Company name" value={recipient.company} onChange={e => setR('company', e.target.value)} />
              </div>
              <div>
                <label className={labelCls}>City</label>
                <input className={inputCls} placeholder="City" value={recipient.city} onChange={e => setR('city', e.target.value)} />
              </div>
              <div>
                <label className={labelCls}>Country *</label>
                <input className={inputCls} placeholder="Country" value={recipient.country} onChange={e => setR('country', e.target.value)} />
              </div>
              <div className="col-span-2">
                <label className={labelCls}>Email *</label>
                <input className={inputCls} type="email" placeholder="email@company.com" value={recipient.email} onChange={e => setR('email', e.target.value)} />
              </div>
            </div>

            {/* Auto-derived terms preview — read only */}
            <div className="bg-white/5 border border-white/10 rounded-xl p-3 space-y-1.5">
              <p className="text-xs text-yellow-400/80 font-semibold mb-2">Auto-filled from catalog</p>
              {[
                ['Incoterms', `${autoTerms.incoterms} — ${autoTerms.port}`],
                ['Payment', autoTerms.payment],
                ['Insurance', autoTerms.insurance === 'seller' ? 'Covered by Seller' : 'Buyer Arranges'],
                ['Validity', '30 days'],
                ['Price', lp ? `USD ${Number(lp.price).toLocaleString()} / ${lp.unit}` : item.typical_price ? `USD ${Number(item.typical_price).toLocaleString()} / ${item.unit}` : 'POA'],
                ['Origin', (item.origin_regions || []).join(', ') || '—'],
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between text-xs">
                  <span className="text-gray-500">{k}</span>
                  <span className="text-gray-300 font-medium text-right max-w-[60%] truncate">{v}</span>
                </div>
              ))}
            </div>

            <div className="flex gap-2 pt-1">
              <button onClick={openDoc} className="flex-none px-4 bg-white/8 hover:bg-white/15 text-white font-semibold text-sm py-2.5 rounded-xl transition-colors border border-yellow-400/30 flex items-center gap-1.5">
                <FileText size={14} className="text-yellow-400" /> PDF
              </button>
              <button
                onClick={goToEmail}
                disabled={!recipient.name || !recipient.company || !recipient.country || !recipient.email}
                className="flex-1 bg-yellow-400 hover:bg-yellow-300 disabled:opacity-40 disabled:cursor-not-allowed text-black font-bold text-sm py-2.5 rounded-xl transition-colors flex items-center justify-center gap-2">
                <Mail size={15} /> Generate &amp; Preview Email →
              </button>
            </div>
          </div>
        )}

        {/* Step 2: Email preview + send */}
        {step === 2 && (
          <div className="p-5">
            <div className="bg-white/5 border border-white/10 rounded-xl p-3 mb-4 space-y-1.5 text-xs">
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">To</span><span className="text-white font-medium">{recipient.name} &lt;{recipient.email}&gt;</span></div>
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">CC</span><span className="text-gray-400">sapiens@xeltis.org</span></div>
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">Subject</span><span className="text-gray-300">Letter of Availability — {item.mineral_type} — Ref: {refNum}</span></div>
              <div className="flex gap-2"><span className="text-gray-500 w-12 shrink-0">Reply-To</span><span className="text-gray-400">sapiens@xeltis.org</span></div>
            </div>

            <div className="border border-white/10 rounded-xl overflow-hidden mb-4 bg-white/5" style={{ height: 300 }}>
              {emailHtml ? (
                <iframe srcDoc={emailHtml} title="Email Preview" sandbox="allow-scripts" style={{ width: '100%', height: '100%', border: 'none' }} />
              ) : !emailError ? (
                <div className="w-full h-full flex flex-col items-center justify-center gap-3">
                  <Loader2 size={22} className="text-yellow-400 animate-spin" />
                  <p className="text-xs text-gray-500">Gemini is writing your LOA…</p>
                </div>
              ) : null}
            </div>

            {emailError && (
              <div className="flex items-center gap-2 bg-red-500/10 border border-red-500/30 rounded-lg px-3 py-2 mb-3">
                <AlertCircle size={13} className="text-red-400 shrink-0" />
                <p className="text-xs text-red-400">{emailError}</p>
              </div>
            )}
            {emailSent && (
              <div className="space-y-2 mb-3">
                <div className="flex items-center gap-2 bg-green-500/10 border border-green-500/30 rounded-lg px-3 py-2">
                  <CheckCircle size={13} className="text-green-400 shrink-0" />
                  <p className="text-xs text-green-400">LOA sent to {recipient.name} · CC sapiens@xeltis.org · Ref: {refNum}</p>
                </div>
                <button onClick={() => onLoaSent?.(recipient, refNum)}
                  className="w-full flex items-center justify-center gap-2 bg-green-400/10 border border-green-400/30 text-green-400 hover:bg-green-400/20 font-bold text-sm py-2.5 rounded-xl transition-colors">
                  <Microscope size={15} /> Send Certificate of Analysis (CoA) →
                </button>
              </div>
            )}

            <div className="flex gap-2">
              <button onClick={() => setStep(1)} className="flex-none px-4 bg-white/8 hover:bg-white/15 text-white font-bold text-sm py-2.5 rounded-xl transition-colors border border-white/10">← Back</button>
              <button
                onClick={sendEmail}
                disabled={!emailHtml || emailSending || emailSent}
                className="flex-1 bg-yellow-400 hover:bg-yellow-300 disabled:opacity-40 disabled:cursor-not-allowed text-black font-bold text-sm py-2.5 rounded-xl transition-colors flex items-center justify-center gap-2">
                {emailSending ? <><Loader2 size={15} className="animate-spin" /> Sending…</> : emailSent ? <><CheckCircle size={15} /> Sent</> : <><Send size={15} /> Send from Xeltis</>}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

// ─── CATALOG DETAIL PANEL ─────────────────────────────────────────────────────

const CatalogDetailPanel = ({ item, onClose, livePrices, formatPrice }) => {
  const [openSection, setOpenSection] = useState('specs');
  const [showLOA, setShowLOA] = useState(false);
  const [showCoA, setShowCoA] = useState(false);
  const [showSPC, setShowSPC] = useState(false);
  const [showICPO, setShowICPO] = useState(false);
  const [showFCO, setShowFCO] = useState(false);
  const [showSCO, setShowSCO] = useState(false);
  const [showProjects, setShowProjects] = useState(false);
  const [showContacts, setShowContacts] = useState(false);
  const [showBulkOutreach, setShowBulkOutreach] = useState(false);
  const [coaInitRecipient, setCoaInitRecipient] = useState(null);
  const [coaLoaRef, setCoaLoaRef] = useState(null);
  const [dealCount, setDealCount] = useState(() => item ? getDeals(item.mineral_type, item.name).length : 0);
  if (!item) return null;
  const color = MINERAL_COLORS[item.mineral_type] || '#6B7280';
  const lp = livePrices?.[item.mineral_type];

  const toggle = (s) => setOpenSection(openSection === s ? null : s);

  const refreshDealCount = () => setDealCount(getDeals(item.mineral_type, item.name).length);

  const handleLoaSent = (recipient, refNum) => {
    refreshDealCount();
    setShowLOA(false);
    setCoaInitRecipient(recipient);
    setCoaLoaRef(refNum);
    setShowCoA(true);
  };

  const handleSendCoaFromDeal = (deal) => {
    setCoaInitRecipient(deal.recipient);
    setCoaLoaRef(deal.refNum);
    setShowCoA(true);
  };

  const handleSPCSent = () => { refreshDealCount(); setShowSPC(false); };
  const handleICPOSent = () => { refreshDealCount(); setShowICPO(false); };
  const handleFCOSent = () => { refreshDealCount(); setShowFCO(false); };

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

          {/* Documents row */}
          <div className="flex gap-2">
            <button onClick={() => setShowLOA(true)}
              className="flex-1 flex items-center justify-center gap-2 border border-yellow-400/30 text-yellow-400 hover:bg-yellow-400/10 font-bold text-sm py-2.5 rounded-xl transition-colors">
              <FileText size={15} /> Send LOA
            </button>
            <button onClick={() => { refreshDealCount(); setShowProjects(true); }}
              className="flex items-center gap-2 border border-purple-400/30 text-purple-400 hover:bg-purple-400/10 font-bold text-sm px-4 py-2.5 rounded-xl transition-colors relative">
              <FolderOpen size={15} /> Projects
              {dealCount > 0 && (
                <span className="absolute -top-1.5 -right-1.5 bg-purple-400 text-black text-xs font-black w-4 h-4 rounded-full flex items-center justify-center leading-none">
                  {dealCount}
                </span>
              )}
            </button>
          </div>

          {/* SCO — Soft Corporate Offer with commission (primary next step for Mahir) */}
          <button onClick={() => setShowSCO(true)}
            className="w-full flex items-center justify-center gap-2 bg-yellow-400/10 border border-yellow-400/40 text-yellow-300 hover:bg-yellow-400/20 font-bold text-sm py-3 rounded-xl transition-colors">
            <DollarSign size={16} /> Soft Offer + Commission (SCO) — Send to Broker
          </button>

          {/* Trade document row 2: SPC / ICPO / FCO */}
          <div className="flex gap-2">
            <button onClick={() => setShowSPC(true)}
              className="flex-1 flex items-center justify-center gap-1.5 border border-amber-400/30 text-amber-400 hover:bg-amber-400/10 font-bold text-xs py-2.5 rounded-xl transition-colors">
              <Award size={14} /> Supplier Confirmation
            </button>
            <button onClick={() => setShowICPO(true)}
              className="flex-1 flex items-center justify-center gap-1.5 border border-blue-400/30 text-blue-400 hover:bg-blue-400/10 font-bold text-xs py-2.5 rounded-xl transition-colors">
              <FileText size={14} /> ICPO Request
            </button>
            <button onClick={() => setShowFCO(true)}
              className="flex-1 flex items-center justify-center gap-1.5 border border-yellow-400/40 text-yellow-400 hover:bg-yellow-400/10 font-black text-xs py-2.5 rounded-xl transition-colors">
              <TrendingUp size={14} /> FCO
            </button>
          </div>

          {/* Verify supplier contacts (code-protected) */}
          <button onClick={() => setShowContacts(true)}
            className="w-full flex items-center justify-center gap-2 border border-blue-400/25 text-blue-400 hover:bg-blue-400/8 font-semibold text-sm py-2.5 rounded-xl transition-colors">
            <Shield size={14} /> Verify Supplier — Get Contacts
          </button>

          {/* Bulk outreach — send request to all suppliers at once */}
          <button onClick={() => setShowBulkOutreach(true)}
            className="w-full flex items-center justify-center gap-2 bg-amber-400/10 border border-amber-400/30 text-amber-400 hover:bg-amber-400/18 font-bold text-sm py-2.5 rounded-xl transition-colors">
            <Send size={14} /> Send Request to All Suppliers
          </button>

          <p className="text-center text-xs text-gray-600">
            Prices are indicative market references. Final price set by seller. Source: {item.source}
          </p>
        </div>
      </div>

      {showLOA && (
        <LOAModal item={item} lp={lp} onClose={() => setShowLOA(false)} onLoaSent={handleLoaSent} />
      )}
      {showCoA && (
        <CoAModal item={item} lp={lp} prefillRecipient={coaInitRecipient} loaRef={coaLoaRef}
          onClose={() => setShowCoA(false)}
          onCoaSent={() => { refreshDealCount(); setShowCoA(false); }} />
      )}
      {showProjects && (
        <ProjectsPanel item={item} onClose={() => setShowProjects(false)} onSendCoaFromDeal={handleSendCoaFromDeal} />
      )}
      {showContacts && (
        <SupplierContactsModal item={item} onClose={() => setShowContacts(false)} />
      )}
      {showBulkOutreach && (
        <BulkOutreachModal item={item} onClose={() => setShowBulkOutreach(false)} />
      )}
      {showSCO && (
        <SCOModal item={item} lp={lp} prefillRecipient={coaInitRecipient} loaRef={coaLoaRef}
          onClose={() => setShowSCO(false)} onSCOSent={() => { refreshDealCount(); setShowSCO(false); }} />
      )}
      {showSPC && (
        <SPCModal item={item} lp={lp} prefillRecipient={coaInitRecipient} loaRef={coaLoaRef}
          onClose={() => setShowSPC(false)} onSPCSent={handleSPCSent} />
      )}
      {showICPO && (
        <ICPORequestModal item={item} lp={lp} prefillRecipient={coaInitRecipient} loaRef={coaLoaRef}
          onClose={() => setShowICPO(false)} onICPOSent={handleICPOSent} />
      )}
      {showFCO && (
        <FCOModal item={item} lp={lp} prefillRecipient={coaInitRecipient} loaRef={coaLoaRef}
          onClose={() => setShowFCO(false)} onFCOSent={handleFCOSent} />
      )}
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
    <>
      <SEO title="Mineral Marketplace" description="Browse verified African mineral suppliers on the XELTIS marketplace. Gold, copper, cobalt, coltan, lithium and 30+ commodities." canonical="/marketplace" />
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
    </>
  );
}
