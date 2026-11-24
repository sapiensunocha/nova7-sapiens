const API_BASE = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';

// ── Listing CRUD ─────────────────────────────────────────────────────────────

export async function fetchListings(supabase, { mineralType, minPrice, maxPrice, location, verifiedOnly, sort, page = 1, limit = 12 } = {}) {
  let query = supabase
    .from('marketplace_listings')
    .select(`*, user_profiles_extended(display_name, rating_avg, total_reviews, is_seller)`)
    .eq('status', 'active');

  if (mineralType && mineralType !== 'All') query = query.eq('mineral_type', mineralType);
  if (minPrice)    query = query.gte('price_per_unit', minPrice);
  if (maxPrice)    query = query.lte('price_per_unit', maxPrice);
  if (location)    query = query.ilike('location_name', `%${location}%`);
  if (verifiedOnly) query = query.eq('verified', true);

  if (sort === 'price_asc')  query = query.order('price_per_unit', { ascending: true });
  else if (sort === 'price_desc') query = query.order('price_per_unit', { ascending: false });
  else query = query.order('created_at', { ascending: false });

  query = query.range((page - 1) * limit, page * limit - 1);

  const { data, error, count } = await query;
  if (error) throw error;
  return { listings: data || [], total: count };
}

export async function fetchListingById(supabase, id) {
  const { data, error } = await supabase
    .from('marketplace_listings')
    .select(`*, user_profiles_extended(display_name, rating_avg, total_reviews, bio, location_name)`)
    .eq('id', id)
    .single();
  if (error) throw error;
  return data;
}

export async function createListing(supabase, listing) {
  const { data, error } = await supabase
    .from('marketplace_listings')
    .insert(listing)
    .select()
    .single();
  if (error) throw error;
  return data;
}

export async function fetchSellerListings(supabase, sellerId) {
  const { data, error } = await supabase
    .from('marketplace_listings')
    .select('*')
    .eq('seller_id', sellerId)
    .order('created_at', { ascending: false });
  if (error) throw error;
  return data || [];
}

// ── Orders ───────────────────────────────────────────────────────────────────

export async function createOrder(supabase, { listingId, buyerId, sellerId, quantity, totalPrice, transportAllocation }) {
  const { data, error } = await supabase
    .from('marketplace_orders')
    .insert({
      listing_id:           listingId,
      buyer_id:             buyerId,
      seller_id:            sellerId,
      quantity,
      total_price:          totalPrice,
      transport_allocation: transportAllocation,
      status:               'pending_payment',
    })
    .select()
    .single();
  if (error) throw error;
  return data;
}

export async function fetchMyOrders(supabase, userId) {
  const { data, error } = await supabase
    .from('marketplace_orders')
    .select(`*, marketplace_listings(title, mineral_type, unit), user_profiles_extended!marketplace_orders_seller_id_fkey(display_name)`)
    .or(`buyer_id.eq.${userId},seller_id.eq.${userId}`)
    .order('created_at', { ascending: false });
  if (error) throw error;
  return data || [];
}

export async function fetchOrderById(supabase, orderId) {
  const { data, error } = await supabase
    .from('marketplace_orders')
    .select(`*, marketplace_listings(*), marketplace_contracts(*)`)
    .eq('id', orderId)
    .single();
  if (error) throw error;
  return data;
}

export async function confirmDelivery(orderId, confirmedBy) {
  const res = await fetch(`${API_BASE}/api/marketplace/confirm-delivery`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ order_id: orderId, confirmed_by: confirmedBy }),
  });
  return res.json();
}

export async function raiseDispute(orderId, reason, raisedBy) {
  const res = await fetch(`${API_BASE}/api/marketplace/dispute`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ order_id: orderId, reason, raised_by: raisedBy }),
  });
  return res.json();
}

// ── Delivery bids ────────────────────────────────────────────────────────────

export async function submitDeliveryBid({ orderId, bidderId, proposedPrice, estimatedDays, routeDescription }) {
  const res = await fetch(`${API_BASE}/api/marketplace/bid`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      order_id:          orderId,
      bidder_id:         bidderId,
      proposed_price:    proposedPrice,
      estimated_days:    estimatedDays,
      route_description: routeDescription,
    }),
  });
  return res.json();
}

export async function fetchOrderBids(supabase, orderId) {
  const { data, error } = await supabase
    .from('delivery_bids')
    .select(`*, user_profiles_extended(display_name, rating_avg)`)
    .eq('order_id', orderId)
    .order('created_at');
  if (error) throw error;
  return data || [];
}

export async function addCheckpoint({ orderId, lat, lng, locationName, notes, providerId }) {
  const res = await fetch(`${API_BASE}/api/marketplace/checkpoint`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ order_id: orderId, lat, lng, location_name: locationName, notes, provider_id: providerId }),
  });
  return res.json();
}

// ── Blockchain ────────────────────────────────────────────────────────────────

export async function fetchBlockchain(entityId) {
  const res = await fetch(`${API_BASE}/api/marketplace/blockchain/${entityId}`);
  return res.json();
}

export async function verifyChain(entityId) {
  const res = await fetch(`${API_BASE}/api/marketplace/verify-chain/${entityId}`);
  return res.json();
}

// ── Transport allocation ──────────────────────────────────────────────────────

export function calculateTransportAllocation(totalValue) {
  if (totalValue <= 0) return 0;
  return Math.max(0, Math.min(totalValue * 0.12, totalValue - 500));
}

// ── Mining Projects ───────────────────────────────────────────────────────────

export async function fetchMyProjects(supabase, userId) {
  const { data, error } = await supabase
    .from('mining_projects')
    .select(`*, project_members!inner(user_id), project_stages(stage_number, status)`)
    .eq('project_members.user_id', userId)
    .order('created_at', { ascending: false });
  if (error) throw error;
  return data || [];
}

export async function fetchProjectById(supabase, projectId) {
  const { data, error } = await supabase
    .from('mining_projects')
    .select(`*, project_stages(*), project_members(*, user_profiles_extended(display_name, rating_avg))`)
    .eq('id', projectId)
    .single();
  if (error) throw error;
  return data;
}

export async function createProject(supabase, project) {
  const { data, error } = await supabase
    .from('mining_projects')
    .insert(project)
    .select()
    .single();
  if (error) throw error;
  return data;
}

export async function validateStage({ stageId, projectId, validatorId, stageData, action, notes }) {
  const res = await fetch(`${API_BASE}/api/marketplace/validate-project-stage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      stage_id:     stageId,
      project_id:   projectId,
      validator_id: validatorId,
      stage_data:   stageData,
      action,
      notes,
    }),
  });
  return res.json();
}

// ── Reviews ───────────────────────────────────────────────────────────────────

export async function fetchSellerReviews(supabase, sellerId) {
  const { data, error } = await supabase
    .from('marketplace_reviews')
    .select(`*, user_profiles_extended!marketplace_reviews_reviewer_id_fkey(display_name)`)
    .eq('reviewed_id', sellerId)
    .eq('type', 'seller')
    .order('created_at', { ascending: false });
  if (error) throw error;
  return data || [];
}

export async function submitReview(supabase, { orderId, reviewerId, reviewedId, rating, comment, type }) {
  const { data, error } = await supabase
    .from('marketplace_reviews')
    .insert({ order_id: orderId, reviewer_id: reviewerId, reviewed_id: reviewedId, rating, comment, type })
    .select()
    .single();
  if (error) throw error;
  return data;
}

// ── Seller profile ────────────────────────────────────────────────────────────

export async function fetchSellerProfile(supabase, userId) {
  const { data, error } = await supabase
    .from('user_profiles_extended')
    .select('*')
    .eq('id', userId)
    .single();
  if (error) throw error;
  return data;
}

export async function updateSellerProfile(supabase, userId, updates) {
  const { data, error } = await supabase
    .from('user_profiles_extended')
    .upsert({ id: userId, ...updates })
    .select()
    .single();
  if (error) throw error;
  return data;
}

// ── Skyhol delivery tracking ──────────────────────────────────────────────────

export async function fetchSkyholTracking(orderId) {
  const res = await fetch(`${API_BASE}/api/marketplace/skyhol-tracking/${orderId}`);
  return res.json();
}

// ── Product catalog ───────────────────────────────────────────────────────────
// Catalog is embedded in the bundle — zero API call, renders instantly.
// Live prices still fetch from the backend in the background.

import { CATALOG_DATA } from './catalog_data.js';

export function fetchCatalog(category = null) {
  const data = (!category || category === 'All')
    ? CATALOG_DATA
    : CATALOG_DATA.filter(p => p.category === category);
  return Promise.resolve({ catalog: data });
}

export async function fetchLivePrices() {
  const res = await fetch(`${API_BASE}/api/marketplace/live-prices`);
  return res.json();
}

export const PRODUCT_CATEGORIES = ['All', 'Minerals', 'Equipment', 'Chemicals', 'Lab Services', 'Transport'];

// ── Mineral metadata ──────────────────────────────────────────────────────────

export const MINERAL_COLORS = {
  // Precious
  Gold:      '#F59E0B',
  Silver:    '#9CA3AF',
  Platinum:  '#E2E8F0',
  // Base metals
  Copper:    '#B45309',
  Cathode:   '#0EA5E9',
  Iron:      '#DC2626',
  Zinc:      '#059669',
  Tin:       '#6B7280',
  Nickel:    '#78716C',
  Manganese: '#92400E',
  Lead:      '#475569',
  Chromium:  '#1D4ED8',
  Bauxite:   '#C2410C',
  // Battery / tech
  Cobalt:    '#6366F1',
  Coltan:    '#8B5CF6',
  Lithium:   '#10B981',
  Graphite:  '#374151',
  Vanadium:  '#7C3AED',
  Niobium:   '#5B21B6',
  Tantalum:  '#4C1D95',
  // Energy
  Uranium:   '#84CC16',
  Coal:      '#1C1917',
  // Critical
  REE:       '#EC4899',
  Phosphate: '#16A34A',
  Potash:    '#CA8A04',
  // Gems
  Diamond:   '#60A5FA',
  // Industrial
  Sulfur:    '#EAB308',
  // Other
  Other:     '#9CA3AF',
  // Precious (additional)
  Palladium:   '#D1D5DB',
  Rhodium:     '#F8FAFC',
  Iridium:     '#E2E8F0',
  // Industrial metals (new)
  Aluminum:    '#94A3B8',
  Molybdenum:  '#64748B',
  Tungsten:    '#1E293B',
  Antimony:    '#7C3AED',
  Titanium:    '#BAE6FD',
  Magnesium:   '#86EFAC',
  Silicon:     '#3B82F6',
  Gallium:     '#06B6D4',
  Germanium:   '#8B5CF6',
  Indium:      '#0EA5E9',
  Fluorspar:   '#67E8F9',
  Urea:        '#84CC16',
};

export const MINERAL_EMOJIS = {
  Gold: '🥇', Silver: '🪙', Platinum: '⬜', Copper: '🔶', Cathode: '🔷', Iron: '🔩',
  Zinc: '🔘', Tin: '⬜', Nickel: '⚙️', Manganese: '🪨', Lead: '🧱', Chromium: '🔵',
  Bauxite: '🏔️', Cobalt: '💙', Coltan: '⚫', Lithium: '⚡', Graphite: '✏️',
  Vanadium: '🔋', Niobium: '🔬', Tantalum: '🔋', Uranium: '☢️', Coal: '⬛',
  REE: '🌟', Phosphate: '🌱', Potash: '🌾', Diamond: '💎', Sulfur: '🟡', Other: '🪨',
  Palladium: '🪙', Rhodium: '⚪', Iridium: '🔮',
  Aluminum: '🔩', Molybdenum: '⚙️', Tungsten: '🪨',
  Antimony: '🔥', Titanium: '✈️', Magnesium: '💡',
  Silicon: '💻', Gallium: '📱', Germanium: '🔬',
  Indium: '📺', Fluorspar: '💎',
  Urea: '🌿',
};

export const MINERALS_LIST = Object.keys(MINERAL_COLORS);

export const STAGE_LABELS = {
  EXPLORATION_TARGET:   'Exploration Target',
  INITIAL_SURVEY:       'Initial Survey',
  SAMPLING_DESIGN:      'Sampling Design',
  FIELD_SAMPLING:       'Field Sampling',
  CHEMICAL_ANALYSIS:    'Chemical Analysis',
  RESOURCE_ESTIMATION:  'Resource Estimation',
  PREFEASIBILITY:       'Prefeasibility Study',
  ENVIRONMENTAL_IMPACT: 'Environmental Impact',
  PERMITTING:           'Permitting',
  RESERVE_DECLARATION:  'Reserve Declaration',
  MINE_PLAN:            'Mine Development Plan',
  FIRST_EXTRACTION:     'First Extraction',
  PROCESSING:           'Processing & Refining',
  COMMERCIAL_SALE:      'Commercial Sale',
};

export const BLOCK_TYPE_LABELS = {
  ORDER_CREATED:          'Order Created',
  PAYMENT_ESCROWED:       'Payment Escrowed',
  DELIVERY_DISPATCHED:    'Delivery Dispatched via Skyhol',
  DELIVERY_BID_ACCEPTED:  'Delivery Assigned',
  DELIVERY_PICKUP:        'Pickup Confirmed',
  DELIVERY_CHECKPOINT:    'Delivery Checkpoint',
  DELIVERY_COMPLETE:      'Delivery Complete',
  FUNDS_RELEASED:         'Funds Released to Seller',
  PROJECT_STAGE:          'Project Stage Validated',
  COMPLIANCE_CHECK:       'Compliance Event',
  CERTIFICATE_ISSUED:     'Certificate Issued',
};

export const BLOCK_TYPE_COLORS = {
  ORDER_CREATED:          '#F59E0B',
  PAYMENT_ESCROWED:       '#3B82F6',
  DELIVERY_DISPATCHED:    '#06B6D4',
  DELIVERY_BID_ACCEPTED:  '#8B5CF6',
  DELIVERY_PICKUP:        '#F97316',
  DELIVERY_CHECKPOINT:    '#6B7280',
  DELIVERY_COMPLETE:      '#10B981',
  FUNDS_RELEASED:         '#F59E0B',
  PROJECT_STAGE:          '#6366F1',
  COMPLIANCE_CHECK:       '#EF4444',
  CERTIFICATE_ISSUED:     '#10B981',
};
