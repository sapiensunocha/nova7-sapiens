/**
 * Nova7 Mining — Smart Contract Service
 *
 * Manages the lifecycle of a trade contract between buyer and seller,
 * with escrow, delivery orchestration, and automatic fund release.
 *
 * Every state-changing operation writes an immutable block to the
 * blockchain via the blockchain service.
 *
 * Requires a Supabase SERVICE-ROLE client for all write operations
 * (blockchain_blocks and marketplace_contracts bypass RLS for writes).
 */

import { createBlock } from './blockchain.js';

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/**
 * Converts an ArrayBuffer to a lowercase hex string.
 * @param {ArrayBuffer} buffer
 * @returns {string}
 */
function bufferToHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Computes the SHA-256 hash of any string using SubtleCrypto.
 * @param {string} input
 * @returns {Promise<string>} lowercase hex digest
 */
async function sha256(input) {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return bufferToHex(digest);
}

/**
 * Calculates the transport allocation amount.
 * Formula: min(totalValue × 12%, totalValue − 500), floored at 0.
 *
 * @param {number} totalValue
 * @returns {number}
 */
function calcTransportAllocation(totalValue) {
  return Math.max(0, Math.min(totalValue * 0.12, totalValue - 500));
}

/**
 * Returns an ISO-8601 timestamp N days from now.
 * @param {number} days
 * @returns {string}
 */
function daysFromNow(days) {
  const d = new Date();
  d.setDate(d.getDate() + days);
  return d.toISOString();
}

// ---------------------------------------------------------------------------
// generateContractTermsHash
// ---------------------------------------------------------------------------

/**
 * Produces a canonical SHA-256 hash of the contract terms object.
 * Both parties can independently reproduce this hash to verify the agreed
 * terms have not been altered.
 *
 * @param {object} terms - arbitrary terms object (will be JSON.stringify-ed)
 * @returns {Promise<string>} lowercase hex SHA-256 digest
 */
export async function generateContractTermsHash(terms) {
  return sha256(JSON.stringify(terms));
}

// ---------------------------------------------------------------------------
// createContract
// ---------------------------------------------------------------------------

/**
 * Creates a new smart_contract record and writes an ORDER_CREATED block to
 * the blockchain.
 *
 * @param {import('@supabase/supabase-js').SupabaseClient} supabase - service-role client
 * @param {object} orderData
 * @param {string} orderData.orderId
 * @param {string} orderData.buyerId
 * @param {string} orderData.sellerId
 * @param {string} orderData.mineralType
 * @param {number} orderData.quantity
 * @param {string} orderData.unit
 * @param {number} orderData.pricePerUnit
 * @param {number} orderData.totalValue
 * @param {object} [orderData.terms={}]   - human-readable contract terms
 * @returns {Promise<{contract: object, block: object}>}
 */
export async function createContract(supabase, orderData) {
  const {
    orderId,
    buyerId,
    sellerId,
    mineralType,
    quantity,
    unit,
    pricePerUnit,
    totalValue,
    terms = {},
  } = orderData;

  const transportAllocation = calcTransportAllocation(totalValue);
  const escrowAmount = totalValue + transportAllocation;
  const autoReleaseAt = daysFromNow(15);
  const termsHash = await generateContractTermsHash({
    orderId,
    buyerId,
    sellerId,
    mineralType,
    quantity,
    unit,
    pricePerUnit,
    totalValue,
    transportAllocation,
    escrowAmount,
    autoReleaseAt,
    ...terms,
  });

  const contractPayload = {
    order_id: orderId,
    buyer_id: buyerId,
    seller_id: sellerId,
    mineral_type: mineralType,
    quantity,
    unit,
    price_per_unit: pricePerUnit,
    total_value: totalValue,
    transport_allocation: transportAllocation,
    escrow_amount: escrowAmount,
    terms_hash: termsHash,
    auto_release_at: autoReleaseAt,
    status: 'active',
  };

  const { data: contract, error: contractError } = await supabase
    .from('marketplace_contracts')
    .insert(contractPayload)
    .select()
    .single();

  if (contractError) {
    throw new Error(`[smartContract] createContract failed: ${contractError.message}`);
  }

  const block = await createBlock(
    supabase,
    'ORDER_CREATED',
    orderId,
    'order',
    {
      contractId: contract.id,
      buyerId,
      sellerId,
      mineralType,
      quantity,
      unit,
      totalValue,
      transportAllocation,
      escrowAmount,
      termsHash,
      autoReleaseAt,
    },
  );

  return { contract, block };
}

// ---------------------------------------------------------------------------
// escrowPayment
// ---------------------------------------------------------------------------

/**
 * Records a successful Stripe payment and moves the order into escrow.
 *
 * Updates:
 *   - marketplace_orders.stripe_payment_intent_id, stripe_status, status
 *   - marketplace_contracts.status (kept as 'active'; escrow is now funded)
 *
 * Writes a PAYMENT_ESCROWED block.
 *
 * @param {import('@supabase/supabase-js').SupabaseClient} supabase
 * @param {string} orderId
 * @param {string} stripePaymentIntentId
 * @returns {Promise<{order: object, block: object}>}
 */
export async function escrowPayment(supabase, orderId, stripePaymentIntentId) {
  const { data: order, error: orderError } = await supabase
    .from('marketplace_orders')
    .update({
      stripe_payment_intent_id: stripePaymentIntentId,
      stripe_status: 'escrowed',
      status: 'escrowed',
    })
    .eq('id', orderId)
    .select()
    .single();

  if (orderError) {
    throw new Error(`[smartContract] escrowPayment — order update failed: ${orderError.message}`);
  }

  const block = await createBlock(
    supabase,
    'PAYMENT_ESCROWED',
    orderId,
    'order',
    {
      stripePaymentIntentId,
      escrowedAt: new Date().toISOString(),
      totalPrice: order.total_price,
      transportAllocation: order.transport_allocation,
    },
  );

  return { order, block };
}

// ---------------------------------------------------------------------------
// assignDelivery
// ---------------------------------------------------------------------------

/**
 * Accepts a delivery bid, assigns the delivery provider to the order, and
 * advances the order status to 'delivery_assigned'.
 *
 * Writes a DELIVERY_BID_ACCEPTED block.
 *
 * @param {import('@supabase/supabase-js').SupabaseClient} supabase
 * @param {string} orderId
 * @param {string} deliveryProviderId - UUID of the winning delivery agent
 * @param {number} deliveryPrice      - agreed transport price from the bid
 * @returns {Promise<{order: object, block: object}>}
 */
export async function assignDelivery(supabase, orderId, deliveryProviderId, deliveryPrice) {
  // Mark the accepted bid
  const { error: bidError } = await supabase
    .from('delivery_bids')
    .update({ status: 'accepted' })
    .eq('order_id', orderId)
    .eq('bidder_id', deliveryProviderId);

  if (bidError) {
    throw new Error(`[smartContract] assignDelivery — bid update failed: ${bidError.message}`);
  }

  // Reject all other bids for this order
  await supabase
    .from('delivery_bids')
    .update({ status: 'rejected' })
    .eq('order_id', orderId)
    .neq('bidder_id', deliveryProviderId)
    .eq('status', 'pending');

  // Update smart contract with delivery provider
  await supabase
    .from('marketplace_contracts')
    .update({ delivery_provider_id: deliveryProviderId })
    .eq('order_id', orderId);

  const { data: order, error: orderError } = await supabase
    .from('marketplace_orders')
    .update({
      delivery_provider_id: deliveryProviderId,
      status: 'delivery_assigned',
    })
    .eq('id', orderId)
    .select()
    .single();

  if (orderError) {
    throw new Error(`[smartContract] assignDelivery — order update failed: ${orderError.message}`);
  }

  const block = await createBlock(
    supabase,
    'DELIVERY_BID_ACCEPTED',
    orderId,
    'order',
    {
      deliveryProviderId,
      deliveryPrice,
      assignedAt: new Date().toISOString(),
    },
  );

  return { order, block };
}

// ---------------------------------------------------------------------------
// addDeliveryCheckpoint
// ---------------------------------------------------------------------------

/**
 * Records a GPS checkpoint during transit.
 *
 * Writes a DELIVERY_CHECKPOINT block; does not change order status.
 *
 * @param {import('@supabase/supabase-js').SupabaseClient} supabase
 * @param {string} orderId
 * @param {object} checkpointData
 * @param {number} checkpointData.lat
 * @param {number} checkpointData.lng
 * @param {string} checkpointData.locationName
 * @param {string} [checkpointData.notes]
 * @param {string} [checkpointData.timestamp] - ISO-8601; defaults to now()
 * @returns {Promise<{block: object}>}
 */
export async function addDeliveryCheckpoint(supabase, orderId, checkpointData) {
  const {
    lat,
    lng,
    locationName,
    notes = '',
    timestamp = new Date().toISOString(),
  } = checkpointData;

  // Advance order to in_transit if it is still in delivery_assigned
  await supabase
    .from('marketplace_orders')
    .update({ status: 'in_transit' })
    .eq('id', orderId)
    .eq('status', 'delivery_assigned');

  const block = await createBlock(
    supabase,
    'DELIVERY_CHECKPOINT',
    orderId,
    'order',
    {
      lat,
      lng,
      locationName,
      notes,
      timestamp,
    },
  );

  return { block };
}

// ---------------------------------------------------------------------------
// confirmDelivery
// ---------------------------------------------------------------------------

/**
 * Confirms that goods have been physically received by the buyer.
 *
 * - Updates order status to 'delivered'.
 * - Writes a DELIVERY_COMPLETE block.
 * - The 15-day auto-release window starts from this moment (already set at
 *   contract creation via auto_release_at, which is 15 days after contract
 *   creation; for maximum accuracy you may wish to reset it here).
 *
 * @param {import('@supabase/supabase-js').SupabaseClient} supabase
 * @param {string} orderId
 * @param {string} confirmedBy - UUID of the user confirming delivery
 * @returns {Promise<{order: object, block: object}>}
 */
export async function confirmDelivery(supabase, orderId, confirmedBy) {
  const deliveredAt = new Date().toISOString();

  // Reset auto_release_at to 15 days from confirmed delivery
  const autoReleaseAt = daysFromNow(15);

  await supabase
    .from('marketplace_contracts')
    .update({ auto_release_at: autoReleaseAt })
    .eq('order_id', orderId);

  const { data: order, error: orderError } = await supabase
    .from('marketplace_orders')
    .update({ status: 'delivered' })
    .eq('id', orderId)
    .select()
    .single();

  if (orderError) {
    throw new Error(`[smartContract] confirmDelivery failed: ${orderError.message}`);
  }

  const block = await createBlock(
    supabase,
    'DELIVERY_COMPLETE',
    orderId,
    'order',
    {
      confirmedBy,
      deliveredAt,
      autoReleaseAt,
    },
    confirmedBy,
  );

  return { order, block };
}

// ---------------------------------------------------------------------------
// releaseFunds
// ---------------------------------------------------------------------------

/**
 * Releases escrow funds to the seller after delivery is confirmed.
 * Triggered either manually by the buyer or automatically after 15 days.
 *
 * - Updates order status to 'completed' and sets completed_at.
 * - Updates smart_contract status to 'completed'.
 * - Writes a FUNDS_RELEASED block.
 *
 * @param {import('@supabase/supabase-js').SupabaseClient} supabase
 * @param {string} orderId
 * @returns {Promise<{order: object, contract: object, block: object}>}
 */
export async function releaseFunds(supabase, orderId) {
  const completedAt = new Date().toISOString();

  const { data: order, error: orderError } = await supabase
    .from('marketplace_orders')
    .update({
      status: 'completed',
      completed_at: completedAt,
    })
    .eq('id', orderId)
    .select()
    .single();

  if (orderError) {
    throw new Error(`[smartContract] releaseFunds — order update failed: ${orderError.message}`);
  }

  const { data: contract, error: contractError } = await supabase
    .from('marketplace_contracts')
    .update({ status: 'completed' })
    .eq('order_id', orderId)
    .select()
    .single();

  if (contractError) {
    throw new Error(`[smartContract] releaseFunds — contract update failed: ${contractError.message}`);
  }

  const block = await createBlock(
    supabase,
    'FUNDS_RELEASED',
    orderId,
    'order',
    {
      releasedAt: completedAt,
      sellerId: order.seller_id,
      totalPrice: order.total_price,
      transportAllocation: order.transport_allocation,
    },
  );

  return { order, contract, block };
}

// ---------------------------------------------------------------------------
// raiseDispute
// ---------------------------------------------------------------------------

/**
 * Opens a dispute on an order.
 *
 * - Updates smart_contract status to 'disputed'.
 * - Updates order status to 'disputed'.
 * - Writes a COMPLIANCE_CHECK block recording the dispute reason.
 *
 * @param {import('@supabase/supabase-js').SupabaseClient} supabase
 * @param {string} orderId
 * @param {string} reason    - description of the dispute
 * @param {string} raisedBy  - UUID of the user raising the dispute
 * @returns {Promise<{order: object, contract: object, block: object}>}
 */
export async function raiseDispute(supabase, orderId, reason, raisedBy) {
  const raisedAt = new Date().toISOString();

  const { data: contract, error: contractError } = await supabase
    .from('marketplace_contracts')
    .update({
      status: 'disputed',
      dispute_reason: reason,
      dispute_raised_at: raisedAt,
    })
    .eq('order_id', orderId)
    .select()
    .single();

  if (contractError) {
    throw new Error(`[smartContract] raiseDispute — contract update failed: ${contractError.message}`);
  }

  const { data: order, error: orderError } = await supabase
    .from('marketplace_orders')
    .update({ status: 'disputed' })
    .eq('id', orderId)
    .select()
    .single();

  if (orderError) {
    throw new Error(`[smartContract] raiseDispute — order update failed: ${orderError.message}`);
  }

  const block = await createBlock(
    supabase,
    'COMPLIANCE_CHECK',
    orderId,
    'order',
    {
      disputeReason: reason,
      raisedBy,
      raisedAt,
      contractId: contract.id,
    },
    raisedBy,
  );

  return { order, contract, block };
}
