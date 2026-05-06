import React, { useState, useEffect, useCallback } from 'react';
import {
  View, Text, StyleSheet, ScrollView, TouchableOpacity,
  ActivityIndicator, SafeAreaView, Alert,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { useNavigation, useRoute } from '@react-navigation/native';
import { useAuth } from '../../context/AuthContext';
import { colors, spacing, radius } from '../../config/theme';

const MINERAL_COLOR = {
  Gold: '#F59E0B', Copper: '#B45309', Cobalt: '#6366F1', Coltan: '#8B5CF6',
  Lithium: '#10B981', Diamond: '#60A5FA', Tin: '#6B7280', Iron: '#DC2626',
};
const MINERAL_EMOJI = {
  Gold: '🟡', Copper: '🔶', Cobalt: '🔵', Coltan: '🟣',
  Lithium: '🟢', Diamond: '💎', Tin: '⬜', Iron: '🔴',
};

function StarRating({ rating }) {
  return (
    <View style={{ flexDirection: 'row', gap: 2 }}>
      {[1, 2, 3, 4, 5].map(i => (
        <Ionicons key={i} name={i <= Math.round(rating || 0) ? 'star' : 'star-outline'} size={13} color={colors.accent} />
      ))}
    </View>
  );
}

function InfoBox({ label, value, accent }) {
  return (
    <View style={styles.infoBox}>
      <Text style={styles.infoLabel}>{label}</Text>
      <Text style={[styles.infoValue, accent && { color: accent }]}>{value}</Text>
    </View>
  );
}

export default function ListingDetailScreen() {
  const navigation = useNavigation();
  const route      = useRoute();
  const { supabase, session } = useAuth();

  const initialListing = route.params?.listing || null;
  const listingId      = route.params?.id || initialListing?.id;

  const [listing, setListing]   = useState(initialListing);
  const [seller, setSeller]     = useState(null);
  const [loading, setLoading]   = useState(!initialListing);
  const [submitting, setSubmitting] = useState(false);
  const [quantity, setQuantity] = useState(1);

  const mineralColor = MINERAL_COLOR[listing?.mineral_type] || colors.accent;
  const mineralEmoji = MINERAL_EMOJI[listing?.mineral_type] || '💎';

  const fetchListing = useCallback(async () => {
    if (!listingId) return;
    try {
      const { data, error } = await supabase
        .from('marketplace_listings')
        .select('*')
        .eq('id', listingId)
        .single();
      if (error) throw error;
      setListing(data);

      if (data?.seller_id) {
        const { data: prof } = await supabase
          .from('profiles')
          .select('full_name, rating, bio, avatar_url')
          .eq('id', data.seller_id)
          .single();
        setSeller(prof);
      }
    } catch (err) {
      Alert.alert('Error', err.message || 'Failed to load listing');
    } finally {
      setLoading(false);
    }
  }, [supabase, listingId]);

  useEffect(() => {
    if (!initialListing) fetchListing();
    else if (initialListing.seller_id) {
      supabase
        .from('profiles')
        .select('full_name, rating, bio')
        .eq('id', initialListing.seller_id)
        .single()
        .then(({ data }) => setSeller(data));
    }
  }, []);

  const totalPrice = ((listing?.price_per_unit || 0) * quantity).toLocaleString('en-US', {
    style: 'currency', currency: 'USD',
  });

  const handleBuy = async () => {
    if (!session) {
      Alert.alert('Sign in required', 'Please sign in to place an order.');
      return;
    }
    setSubmitting(true);
    try {
      const releaseDate = new Date(Date.now() + 15 * 24 * 60 * 60 * 1000).toISOString();
      const total = (listing.price_per_unit || 0) * quantity;
      const transport = total * 0.12;

      const { data: order, error: orderErr } = await supabase
        .from('marketplace_orders')
        .insert({
          listing_id:    listing.id,
          buyer_id:      session.user.id,
          seller_id:     listing.seller_id,
          quantity,
          unit:          listing.unit,
          total_price:   total,
          transport_fee: transport,
          status:        'pending',
          mineral_type:  listing.mineral_type,
        })
        .select()
        .single();

      if (orderErr) throw orderErr;

      // Smart contract record
      await supabase.from('smart_contracts').insert({
        order_id:            order.id,
        escrow_amount:       total - transport,
        transport_allocation: transport,
        auto_release_date:   releaseDate,
        status:              'active',
      }).select().single().catch(() => null);

      // Blockchain genesis block
      await supabase.from('blockchain_blocks').insert({
        order_id: order.id,
        type:     'ORDER_CREATED',
        data:     { quantity, total, mineral: listing.mineral_type, listing_id: listing.id },
      }).catch(() => null);

      navigation.replace('OrderTracking', { orderId: order.id });
    } catch (err) {
      Alert.alert('Order failed', err.message || 'Could not place order. Please try again.');
    } finally {
      setSubmitting(false);
    }
  };

  if (loading) {
    return (
      <View style={[styles.container, { alignItems: 'center', justifyContent: 'center' }]}>
        <ActivityIndicator color={colors.accent} size="large" />
      </View>
    );
  }

  if (!listing) {
    return (
      <View style={[styles.container, { alignItems: 'center', justifyContent: 'center' }]}>
        <Text style={{ color: colors.textMuted }}>Listing not found.</Text>
        <TouchableOpacity onPress={() => navigation.goBack()}>
          <Text style={{ color: colors.accent, marginTop: 16 }}>Go back</Text>
        </TouchableOpacity>
      </View>
    );
  }

  return (
    <View style={styles.container}>
      <ScrollView showsVerticalScrollIndicator={false}>
        {/* Mineral header */}
        <View style={[styles.mineralHeader, { backgroundColor: mineralColor + '22' }]}>
          <SafeAreaView>
            <View style={styles.backRow}>
              <TouchableOpacity style={styles.backBtn} onPress={() => navigation.goBack()}>
                <Ionicons name="arrow-back" size={20} color={colors.text} />
              </TouchableOpacity>
            </View>
          </SafeAreaView>
          <Text style={styles.mineralEmojiLarge}>{mineralEmoji}</Text>
          <View style={[styles.mineralTypeBadge, { backgroundColor: mineralColor }]}>
            <Text style={styles.mineralTypeBadgeText}>{listing.mineral_type || 'Unknown'}</Text>
          </View>
        </View>

        <View style={styles.body}>
          {/* Title */}
          <Text style={styles.title}>{listing.title || 'Untitled Listing'}</Text>

          {/* Seller row */}
          <View style={styles.sellerRow}>
            <View style={styles.sellerAvatarWrap}>
              <Text style={styles.sellerAvatarText}>
                {(seller?.full_name || 'A').charAt(0).toUpperCase()}
              </Text>
            </View>
            <View style={{ flex: 1 }}>
              <Text style={styles.sellerName}>{seller?.full_name || 'Anonymous'}</Text>
              <StarRating rating={seller?.rating || 0} />
            </View>
            <TouchableOpacity style={styles.profileBtn} activeOpacity={0.75}>
              <Text style={styles.profileBtnText}>View Profile</Text>
            </TouchableOpacity>
          </View>

          {/* Price box */}
          <View style={styles.priceBox}>
            <View style={{ flex: 1 }}>
              <Text style={styles.priceLabel}>Price per {listing.unit || 'kg'}</Text>
              <Text style={[styles.priceValue, { color: mineralColor }]}>
                ${Number(listing.price_per_unit || 0).toLocaleString()}
              </Text>
            </View>
            <View style={styles.priceDivider} />
            <InfoBox label="Available" value={`${listing.quantity_available || 0} ${listing.unit || 'kg'}`} />
          </View>

          {/* Quantity selector */}
          <View style={styles.quantityWrap}>
            <Text style={styles.quantityLabel}>Quantity ({listing.unit || 'kg'})</Text>
            <View style={styles.quantityRow}>
              <TouchableOpacity
                style={styles.qtyBtn}
                onPress={() => setQuantity(q => Math.max(1, q - 1))}
                activeOpacity={0.75}
              >
                <Ionicons name="remove" size={18} color={colors.text} />
              </TouchableOpacity>
              <Text style={styles.qtyValue}>{quantity}</Text>
              <TouchableOpacity
                style={styles.qtyBtn}
                onPress={() => setQuantity(q => Math.min(listing.quantity_available || 9999, q + 1))}
                activeOpacity={0.75}
              >
                <Ionicons name="add" size={18} color={colors.text} />
              </TouchableOpacity>
            </View>
          </View>

          {/* Total */}
          <View style={styles.totalRow}>
            <Text style={styles.totalLabel}>Total Price</Text>
            <Text style={[styles.totalValue, { color: mineralColor }]}>{totalPrice}</Text>
          </View>

          {/* Smart contract info */}
          <View style={styles.contractBox}>
            <View style={styles.contractHeader}>
              <Ionicons name="shield-checkmark" size={18} color={colors.info} />
              <Text style={styles.contractTitle}>Smart Contract Protection</Text>
            </View>
            <View style={styles.contractItem}>
              <Text style={styles.contractKey}>Escrow</Text>
              <Text style={styles.contractVal}>
                ${((listing.price_per_unit || 0) * quantity * 0.88).toLocaleString(undefined, { maximumFractionDigits: 2 })}
              </Text>
            </View>
            <View style={styles.contractItem}>
              <Text style={styles.contractKey}>Transport (12%)</Text>
              <Text style={styles.contractVal}>
                ${((listing.price_per_unit || 0) * quantity * 0.12).toLocaleString(undefined, { maximumFractionDigits: 2 })}
              </Text>
            </View>
            <View style={styles.contractItem}>
              <Text style={styles.contractKey}>Auto-release</Text>
              <Text style={styles.contractVal}>15 days after delivery</Text>
            </View>
            <Text style={styles.contractNote}>
              Your purchase is protected by smart contract — funds are held in escrow until confirmed delivery.
            </Text>
          </View>

          {/* Description */}
          {listing.description ? (
            <View style={styles.section}>
              <Text style={styles.sectionTitle}>Description</Text>
              <Text style={styles.descriptionText}>{listing.description}</Text>
            </View>
          ) : null}

          {/* Location */}
          {listing.location_name ? (
            <View style={styles.locationRow}>
              <Ionicons name="location" size={16} color={colors.accent} />
              <Text style={styles.locationText}>{listing.location_name}</Text>
              {listing.lat && listing.lng ? (
                <Text style={styles.coordText}>
                  {Number(listing.lat).toFixed(4)}, {Number(listing.lng).toFixed(4)}
                </Text>
              ) : null}
            </View>
          ) : null}

          <View style={{ height: 20 }} />
        </View>
      </ScrollView>

      {/* Buy button */}
      <View style={styles.buyFooter}>
        <View style={{ flex: 1 }}>
          <Text style={styles.buyTotalLabel}>Total</Text>
          <Text style={[styles.buyTotalValue, { color: mineralColor }]}>{totalPrice}</Text>
        </View>
        <TouchableOpacity
          style={[styles.buyBtn, { backgroundColor: mineralColor }, submitting && { opacity: 0.7 }]}
          onPress={handleBuy}
          disabled={submitting}
          activeOpacity={0.85}
        >
          {submitting
            ? <ActivityIndicator color={colors.bg} size="small" />
            : <Text style={styles.buyBtnText}>Buy Now</Text>}
        </TouchableOpacity>
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  container:     { flex: 1, backgroundColor: colors.bg },
  mineralHeader: {
    height: 200, alignItems: 'center', justifyContent: 'flex-end',
    paddingBottom: 24, position: 'relative',
  },
  backRow: {
    position: 'absolute', top: 0, left: 0, right: 0,
    paddingHorizontal: spacing.md, paddingTop: 4,
  },
  backBtn: {
    width: 36, height: 36, borderRadius: radius.full,
    backgroundColor: 'rgba(0,0,0,0.45)', alignItems: 'center', justifyContent: 'center',
  },
  mineralEmojiLarge: { fontSize: 64, marginBottom: 10 },
  mineralTypeBadge: {
    paddingHorizontal: 14, paddingVertical: 4, borderRadius: radius.full,
  },
  mineralTypeBadgeText: { color: '#fff', fontWeight: '800', fontSize: 13 },

  body:          { padding: spacing.md },
  title:         { fontSize: 22, fontWeight: '900', color: colors.text, marginBottom: 16 },

  sellerRow: {
    flexDirection: 'row', alignItems: 'center', gap: 12,
    backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 12,
    borderWidth: 0.5, borderColor: colors.border, marginBottom: 16,
  },
  sellerAvatarWrap: {
    width: 40, height: 40, borderRadius: 20,
    backgroundColor: colors.accent + '22', borderWidth: 1, borderColor: colors.accent,
    alignItems: 'center', justifyContent: 'center',
  },
  sellerAvatarText: { fontSize: 18, fontWeight: '900', color: colors.accent },
  sellerName:    { fontSize: 14, fontWeight: '700', color: colors.text, marginBottom: 3 },
  profileBtn: {
    paddingHorizontal: 12, paddingVertical: 6, borderRadius: radius.full,
    borderWidth: 1, borderColor: colors.accent,
  },
  profileBtnText: { fontSize: 11, fontWeight: '700', color: colors.accent },

  priceBox: {
    flexDirection: 'row', alignItems: 'center',
    backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 16,
    borderWidth: 0.5, borderColor: colors.border, marginBottom: 16,
  },
  priceLabel:    { fontSize: 11, color: colors.textMuted, fontWeight: '600', marginBottom: 4 },
  priceValue:    { fontSize: 28, fontWeight: '900' },
  priceDivider:  { width: 1, height: 40, backgroundColor: colors.border, marginHorizontal: 16 },
  infoBox:       { alignItems: 'center' },
  infoLabel:     { fontSize: 11, color: colors.textMuted, fontWeight: '600', marginBottom: 4 },
  infoValue:     { fontSize: 16, fontWeight: '800', color: colors.text },

  quantityWrap:  { marginBottom: 16 },
  quantityLabel: { fontSize: 12, color: colors.textMuted, fontWeight: '600', marginBottom: 8 },
  quantityRow:   { flexDirection: 'row', alignItems: 'center', gap: 16 },
  qtyBtn: {
    width: 44, height: 44, borderRadius: radius.md,
    backgroundColor: colors.bgCard, borderWidth: 0.5, borderColor: colors.border,
    alignItems: 'center', justifyContent: 'center',
  },
  qtyValue:      { fontSize: 24, fontWeight: '900', color: colors.text, minWidth: 40, textAlign: 'center' },

  totalRow: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between',
    backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 14,
    borderWidth: 0.5, borderColor: colors.border, marginBottom: 16,
  },
  totalLabel:    { fontSize: 14, fontWeight: '700', color: colors.textSub },
  totalValue:    { fontSize: 22, fontWeight: '900' },

  contractBox: {
    backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 16,
    borderWidth: 0.5, borderColor: colors.info + '44', marginBottom: 16,
  },
  contractHeader: { flexDirection: 'row', alignItems: 'center', gap: 8, marginBottom: 12 },
  contractTitle:  { fontSize: 14, fontWeight: '800', color: colors.info },
  contractItem: {
    flexDirection: 'row', justifyContent: 'space-between',
    marginBottom: 8,
  },
  contractKey:   { fontSize: 12, color: colors.textMuted },
  contractVal:   { fontSize: 12, fontWeight: '700', color: colors.text },
  contractNote: {
    marginTop: 8, fontSize: 11, color: colors.textMuted, fontStyle: 'italic', lineHeight: 16,
  },

  section:       { marginBottom: 16 },
  sectionTitle:  { fontSize: 14, fontWeight: '800', color: colors.text, marginBottom: 8 },
  descriptionText: { fontSize: 14, color: colors.textSub, lineHeight: 21 },

  locationRow: {
    flexDirection: 'row', alignItems: 'center', gap: 6,
    backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 12,
    borderWidth: 0.5, borderColor: colors.border, marginBottom: 8,
  },
  locationText:  { flex: 1, fontSize: 13, color: colors.text, fontWeight: '600' },
  coordText:     { fontSize: 11, color: colors.textMuted },

  buyFooter: {
    flexDirection: 'row', alignItems: 'center', gap: 16,
    backgroundColor: colors.bgCard, borderTopWidth: 0.5, borderTopColor: colors.border,
    paddingHorizontal: spacing.md, paddingVertical: 14, paddingBottom: 28,
  },
  buyTotalLabel: { fontSize: 11, color: colors.textMuted },
  buyTotalValue: { fontSize: 20, fontWeight: '900' },
  buyBtn: {
    flex: 1, paddingVertical: 14, borderRadius: radius.full,
    alignItems: 'center', justifyContent: 'center',
    shadowOffset: { width: 0, height: 4 }, shadowOpacity: 0.4, shadowRadius: 8, elevation: 6,
  },
  buyBtnText: { fontSize: 16, fontWeight: '900', color: colors.bg },
});
