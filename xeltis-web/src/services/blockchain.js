/**
 * Nova7 Mining — Blockchain Service
 *
 * Provides an append-only, hash-chained audit log stored in Supabase.
 * Hashing is performed with the SubtleCrypto Web API (no external dependencies).
 *
 * All writes require the Supabase service-role client so they bypass RLS.
 * Read operations work with the anon/authenticated client.
 */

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
 * Encodes a string to a Uint8Array using UTF-8.
 * @param {string} str
 * @returns {Uint8Array}
 */
function encode(str) {
  return new TextEncoder().encode(str);
}

// ---------------------------------------------------------------------------
// hashBlock
// ---------------------------------------------------------------------------

/**
 * Computes the SHA-256 block hash using SubtleCrypto (browser-native).
 *
 * The pre-image is the concatenation of:
 *   prevHash + blockType + entityId + JSON.stringify(dataJson) + timestamp
 *
 * @param {string} prevHash     - hash of the immediately preceding block
 * @param {string} blockType    - one of the allowed block_type values
 * @param {string} entityId     - UUID of the related entity
 * @param {object} dataJson     - arbitrary metadata object
 * @param {string} timestamp    - ISO-8601 timestamp string
 * @returns {Promise<string>}   - lowercase hex SHA-256 digest
 */
export async function hashBlock(prevHash, blockType, entityId, dataJson, timestamp) {
  const preImage =
    prevHash +
    blockType +
    entityId +
    JSON.stringify(dataJson) +
    timestamp;

  const digest = await crypto.subtle.digest('SHA-256', encode(preImage));
  return bufferToHex(digest);
}

// ---------------------------------------------------------------------------
// getLastBlock
// ---------------------------------------------------------------------------

/**
 * Returns the most recently inserted blockchain block, or null if the chain
 * is empty.
 *
 * @param {import('@supabase/supabase-js').SupabaseClient} supabase
 * @returns {Promise<object|null>}
 */
export async function getLastBlock(supabase) {
  // Try block_number ordering first; fall back to created_at if column is absent
  let result = await supabase
    .from('blockchain_blocks')
    .select('*')
    .order('block_number', { ascending: false })
    .limit(1)
    .maybeSingle();

  if (result.error && result.error.message?.includes('block_number')) {
    result = await supabase
      .from('blockchain_blocks')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(1)
      .maybeSingle();
  }

  if (result.error) {
    throw new Error(`[blockchain] getLastBlock failed: ${result.error.message}`);
  }

  return result.data; // null when chain is empty
}

// ---------------------------------------------------------------------------
// createBlock
// ---------------------------------------------------------------------------

/**
 * Appends a new block to the chain.
 *
 * Steps:
 *   1. Fetch the last block to obtain prev_hash.
 *   2. Record the current timestamp (used both for the hash pre-image and
 *      the created_at stored in the DB).
 *   3. Compute the block hash via hashBlock().
 *   4. Insert the block; the DB auto-assigns block_number via the sequence.
 *
 * The Supabase client passed here MUST use the service-role key because
 * blockchain_blocks has no INSERT policy for authenticated users.
 *
 * @param {import('@supabase/supabase-js').SupabaseClient} supabase  - service-role client
 * @param {string} blockType    - block type constant
 * @param {string} entityId     - UUID of the order / project / stage
 * @param {string} entityType   - 'order' | 'project' | 'stage'
 * @param {object} dataJson     - additional metadata to embed in the block
 * @param {string|null} [verifiedBy=null] - UUID of the verifying user, if any
 * @returns {Promise<object>}   - the newly created block row
 */
export async function createBlock(
  supabase,
  blockType,
  entityId,
  entityType,
  dataJson,
  verifiedBy = null,
) {
  const lastBlock = await getLastBlock(supabase);

  // Genesis block uses a zeroed-out hash as the sentinel prev_hash
  const prevHash = lastBlock
    ? lastBlock.block_hash
    : '0000000000000000000000000000000000000000000000000000000000000000';

  const timestamp = new Date().toISOString();
  const blockHash = await hashBlock(prevHash, blockType, entityId, dataJson, timestamp);

  const payload = {
    block_hash: blockHash,
    prev_hash: prevHash,
    block_type: blockType,
    entity_id: entityId,
    entity_type: entityType,
    data_json: dataJson,
    created_at: timestamp,
    ...(verifiedBy
      ? { verified_by: verifiedBy, verified_at: timestamp }
      : {}),
  };

  const { data, error } = await supabase
    .from('blockchain_blocks')
    .insert(payload)
    .select()
    .single();

  if (error) {
    throw new Error(`[blockchain] createBlock failed (${blockType}): ${error.message}`);
  }

  return data;
}

// ---------------------------------------------------------------------------
// getBlockChain
// ---------------------------------------------------------------------------

/**
 * Returns all blockchain blocks associated with a given entity, ordered by
 * block_number ascending (oldest → newest).
 *
 * @param {import('@supabase/supabase-js').SupabaseClient} supabase
 * @param {string} entityId - UUID of the entity whose history you want
 * @returns {Promise<object[]>}
 */
export async function getBlockChain(supabase, entityId) {
  const { data, error } = await supabase
    .from('blockchain_blocks')
    .select('*')
    .eq('entity_id', entityId)
    .order('block_number', { ascending: true });

  if (error) {
    throw new Error(`[blockchain] getBlockChain failed: ${error.message}`);
  }

  return data ?? [];
}

// ---------------------------------------------------------------------------
// verifyChain
// ---------------------------------------------------------------------------

/**
 * Validates the integrity of a sequence of blocks by re-hashing each one and
 * confirming that every block's prev_hash matches the preceding block's
 * block_hash.
 *
 * This is intentionally a pure function — it accepts a pre-fetched array so
 * it can be called client-side without an extra network round-trip.
 *
 * @param {object[]} blocks - ordered array of blockchain_blocks rows
 *                            (block_number ascending)
 * @returns {Promise<{valid: boolean, brokenAt: number|null}>}
 *   - valid:    true if every block's hash and prev_hash chain correctly
 *   - brokenAt: the block_number of the first invalid block, or null
 */
export async function verifyChain(blocks) {
  if (!blocks || blocks.length === 0) {
    return { valid: true, brokenAt: null };
  }

  for (let i = 0; i < blocks.length; i++) {
    const block = blocks[i];

    // Verify the block's own hash
    const expectedHash = await hashBlock(
      block.prev_hash,
      block.block_type,
      block.entity_id,
      block.data_json,
      block.created_at,
    );

    if (expectedHash !== block.block_hash) {
      return { valid: false, brokenAt: block.block_number };
    }

    // Verify linkage to the previous block in the provided array
    if (i > 0) {
      const prevBlock = blocks[i - 1];
      if (block.prev_hash !== prevBlock.block_hash) {
        return { valid: false, brokenAt: block.block_number };
      }
    }
  }

  return { valid: true, brokenAt: null };
}
