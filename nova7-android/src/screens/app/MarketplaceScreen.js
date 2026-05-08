import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  View, Text, StyleSheet, FlatList, TextInput, TouchableOpacity,
  ScrollView, SafeAreaView, RefreshControl, ActivityIndicator, Animated,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { useNavigation } from '@react-navigation/native';
import { useAuth } from '../../context/AuthContext';
import { useNetwork } from '../../context/NetworkContext';
import { colors, spacing, radius } from '../../config/theme';
import OfflineBanner from '../../components/OfflineBanner';

const MINERALS = [
  { key: 'All',     color: colors.accent,   emoji: '🌍' },
  { key: 'Gold',    color: '#F59E0B',        emoji: '🟡' },
  { key: 'Copper',  color: '#B45309',        emoji: '🔶' },
  { key: 'Cathode', color: '#0EA5E9',        emoji: '🔷' }, // LME Grade A copper cathode 99.99% Cu
  { key: 'Cobalt',  color: '#6366F1',        emoji: '🔵' },
  { key: 'Coltan',  color: '#8B5CF6',        emoji: '🟣' },
  { key: 'Lithium', color: '#10B981',        emoji: '🟢' },
  { key: 'Diamond', color: '#60A5FA',        emoji: '💎' },
  { key: 'Tin',     color: '#6B7280',        emoji: '⬜' },
  { key: 'Iron',    color: '#DC2626',        emoji: '🔴' },
];

const MINERAL_COLOR = Object.fromEntries(MINERALS.map(m => [m.key, m.color]));
const MINERAL_EMOJI = Object.fromEntries(MINERALS.map(m => [m.key, m.emoji]));

function MineralChip({ mineral, selected, onPress }) {
  return (
    <TouchableOpacity
      style={[
        styles.chip,
        selected && { backgroundColor: mineral.color + '22', borderColor: mineral.color },
        !selected && { borderColor: colors.border },
      ]}
      onPress={onPress}
      activeOpacity={0.75}
    >
      <Text style={{ fontSize: 12 }}>{mineral.emoji}</Text>
      <Text style={[styles.chipText, selected && { color: mineral.color }]}>{mineral.key}</Text>
    </TouchableOpacity>
  );
}

function StarRating({ rating }) {
  return (
    <View style={{ flexDirection: 'row', gap: 1 }}>
      {[1, 2, 3, 4, 5].map(i => (
        <Ionicons
          key={i}
          name={i <= Math.round(rating || 0) ? 'star' : 'star-outline'}
          size={10}
          color={colors.accent}
        />
      ))}
    </View>
  );
}

function ListingCard({ item, onPress }) {
  const mineralColor = MINERAL_COLOR[item.mineral_type] || colors.accent;
  const mineralEmoji = MINERAL_EMOJI[item.mineral_type] || '💎';
  const scale = useRef(new Animated.Value(1)).current;
  const onIn  = () => Animated.spring(scale, { toValue: 0.96, useNativeDriver: true, speed: 40 }).start();
  const onOut = () => Animated.spring(scale, { toValue: 1,    useNativeDriver: true, speed: 40 }).start();

  return (
    <Animated.View style={[styles.cardWrap, { transform: [{ scale }] }]}>
      <TouchableOpacity
        style={styles.card}
        onPress={() => onPress(item)}
        onPressIn={onIn}
        onPressOut={onOut}
        activeOpacity={1}
      >
        <View style={[styles.cardImage, { backgroundColor: mineralColor + '18' }]}>
          <Text style={{ fontSize: 32 }}>{mineralEmoji}</Text>
          <View style={[styles.mineralBadge, { backgroundColor: mineralColor }]}>
            <Text style={styles.mineralBadgeText}>{item.mineral_type || '—'}</Text>
          </View>
          {item.seller?.is_verified && (
            <View style={styles.verifiedBadge}>
              <Ionicons name="shield-checkmark" size={10} color="#fff" />
            </View>
          )}
        </View>

        <View style={styles.cardBody}>
          <Text style={styles.cardTitle} numberOfLines={2}>{item.title || 'Untitled Listing'}</Text>

          <Text style={styles.cardPrice}>
            <Text style={{ color: mineralColor, fontWeight: '900' }}>
              ${Number(item.price_per_unit || 0).toLocaleString()}
            </Text>
            <Text style={styles.cardUnit}> /{item.unit || 'kg'}</Text>
          </Text>

          <View style={styles.cardRow}>
            <Ionicons name="location-outline" size={10} color={colors.textMuted} />
            <Text style={styles.cardMeta} numberOfLines={1}>{item.location_name || '—'}</Text>
          </View>

          {item.seller?.display_name ? (
            <View style={styles.cardRow}>
              <Ionicons name="person-outline" size={10} color={colors.textMuted} />
              <Text style={styles.cardMeta}>{item.seller.display_name}</Text>
              <StarRating rating={item.seller.rating_avg} />
            </View>
          ) : null}

          <TouchableOpacity
            style={[styles.viewBtn, { borderColor: mineralColor }]}
            onPress={() => onPress(item)}
            activeOpacity={0.8}
          >
            <Text style={[styles.viewBtnText, { color: mineralColor }]}>View Details</Text>
          </TouchableOpacity>
        </View>
      </TouchableOpacity>
    </Animated.View>
  );
}

export default function MarketplaceScreen() {
  const navigation = useNavigation();
  const { supabase } = useAuth();
  const { isOnline } = useNetwork();

  const [listings, setListings]   = useState([]);
  const [loading, setLoading]     = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [search, setSearch]       = useState('');
  const [mineral, setMineral]     = useState('All');
  const [error, setError]         = useState(null);

  const fetchListings = useCallback(async () => {
    if (!isOnline) {
      setError('You are offline. Listings require an internet connection.');
      setLoading(false);
      setRefreshing(false);
      return;
    }
    try {
      setError(null);
      let query = supabase
        .from('marketplace_listings')
        .select(`
          id, title, mineral_type, price_per_unit, unit, quantity_available,
          location_name, status, created_at, seller_id,
          seller:user_profiles_extended!marketplace_listings_seller_profile_fkey(
            id, display_name, avatar_url, rating_avg, total_reviews, is_verified, role
          )
        `)
        .eq('status', 'active')
        .order('created_at', { ascending: false })
        .limit(60);

      if (mineral !== 'All') query = query.eq('mineral_type', mineral);
      if (search.trim())     query = query.ilike('title', `%${search.trim()}%`);

      const { data, error: dbErr } = await query;
      if (dbErr) throw dbErr;
      setListings(data || []);
    } catch (err) {
      setError(err.message || 'Failed to load listings');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [supabase, mineral, search, isOnline]);

  useEffect(() => {
    setLoading(true);
    fetchListings();
  }, [mineral]);

  const searchTimer = useRef(null);
  const handleSearch = (text) => {
    setSearch(text);
    clearTimeout(searchTimer.current);
    searchTimer.current = setTimeout(() => { setLoading(true); fetchListings(); }, 500);
  };

  const onRefresh = () => { setRefreshing(true); fetchListings(); };

  const renderItem = ({ item }) => (
    <ListingCard
      item={item}
      onPress={(listing) => navigation.navigate('ListingDetail', { listing, id: listing.id })}
    />
  );

  return (
    <View style={styles.container}>
      <OfflineBanner />
      <SafeAreaView>
        <View style={styles.header}>
          <Text style={styles.headerTitle}>Marketplace</Text>
          <TouchableOpacity
            style={styles.headerBtn}
            onPress={() => navigation.navigate('CreateListing')}
            activeOpacity={0.8}
          >
            <Ionicons name="add" size={20} color={colors.accent} />
          </TouchableOpacity>
        </View>

        <View style={styles.searchWrap}>
          <Ionicons name="search-outline" size={16} color={colors.textMuted} />
          <TextInput
            style={styles.searchInput}
            placeholder="Search minerals, listings..."
            placeholderTextColor={colors.textMuted}
            value={search}
            onChangeText={handleSearch}
            returnKeyType="search"
            onSubmitEditing={() => { setLoading(true); fetchListings(); }}
          />
          {search.length > 0 && (
            <TouchableOpacity onPress={() => { setSearch(''); setLoading(true); setTimeout(fetchListings, 50); }}>
              <Ionicons name="close-circle" size={16} color={colors.textMuted} />
            </TouchableOpacity>
          )}
        </View>

        <ScrollView
          horizontal
          showsHorizontalScrollIndicator={false}
          contentContainerStyle={styles.chipsRow}
        >
          {MINERALS.map(m => (
            <MineralChip
              key={m.key}
              mineral={m}
              selected={mineral === m.key}
              onPress={() => setMineral(m.key)}
            />
          ))}
        </ScrollView>
      </SafeAreaView>

      {loading ? (
        <ActivityIndicator color={colors.accent} style={{ marginTop: 60 }} />
      ) : error ? (
        <View style={styles.emptyState}>
          <Ionicons name={isOnline ? 'warning-outline' : 'cloud-offline-outline'} size={40} color={isOnline ? colors.error : colors.warning} />
          <Text style={styles.emptyTitle}>{isOnline ? 'Failed to load' : 'Offline'}</Text>
          <Text style={styles.emptySub}>{error}</Text>
          {isOnline && (
            <TouchableOpacity style={styles.retryBtn} onPress={() => { setLoading(true); fetchListings(); }}>
              <Text style={styles.retryBtnText}>Retry</Text>
            </TouchableOpacity>
          )}
        </View>
      ) : listings.length === 0 ? (
        <View style={styles.emptyState}>
          <Text style={{ fontSize: 48, marginBottom: 12 }}>🪨</Text>
          <Text style={styles.emptyTitle}>No listings found</Text>
          <Text style={styles.emptySub}>Be the first to list a mineral.</Text>
        </View>
      ) : (
        <FlatList
          data={listings}
          renderItem={renderItem}
          keyExtractor={item => String(item.id)}
          numColumns={2}
          contentContainerStyle={styles.listContent}
          showsVerticalScrollIndicator={false}
          refreshControl={
            <RefreshControl refreshing={refreshing} onRefresh={onRefresh} tintColor={colors.accent} />
          }
        />
      )}

      <TouchableOpacity
        style={styles.fab}
        onPress={() => navigation.navigate('CreateListing')}
        activeOpacity={0.85}
      >
        <Ionicons name="add" size={22} color={colors.bg} />
        <Text style={styles.fabText}>Sell</Text>
      </TouchableOpacity>
    </View>
  );
}

const styles = StyleSheet.create({
  container:     { flex: 1, backgroundColor: colors.bg },
  header: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between',
    paddingHorizontal: spacing.md, paddingTop: 16, paddingBottom: 10,
  },
  headerTitle:   { fontSize: 26, fontWeight: '900', color: colors.text },
  headerBtn: {
    width: 38, height: 38, borderRadius: radius.full,
    backgroundColor: colors.accent + '18', borderWidth: 1, borderColor: colors.accent + '55',
    alignItems: 'center', justifyContent: 'center',
  },
  searchWrap: {
    flexDirection: 'row', alignItems: 'center', gap: 8,
    marginHorizontal: spacing.md, marginBottom: 10,
    backgroundColor: colors.bgCard, borderRadius: radius.md,
    paddingHorizontal: 12, paddingVertical: 10,
    borderWidth: 0.5, borderColor: colors.border,
  },
  searchInput: { flex: 1, color: colors.text, fontSize: 14, padding: 0 },
  chipsRow:    { paddingHorizontal: spacing.md, gap: 8, paddingBottom: 12 },
  chip: {
    flexDirection: 'row', alignItems: 'center', gap: 4,
    paddingHorizontal: 10, paddingVertical: 6, borderRadius: radius.full,
    backgroundColor: colors.bgCard, borderWidth: 1, borderColor: colors.border,
  },
  chipText: { fontSize: 12, fontWeight: '700', color: colors.textMuted },

  listContent:   { paddingHorizontal: 8, paddingBottom: 100 },
  cardWrap:      { flex: 1, margin: 6 },
  card: {
    backgroundColor: colors.bgCard, borderRadius: radius.lg, overflow: 'hidden',
    borderWidth: 0.5, borderColor: colors.border,
  },
  cardImage: {
    height: 100, alignItems: 'center', justifyContent: 'center', position: 'relative',
  },
  mineralBadge: {
    position: 'absolute', bottom: 6, left: 6,
    paddingHorizontal: 6, paddingVertical: 2, borderRadius: radius.full,
  },
  mineralBadgeText: { fontSize: 9, fontWeight: '800', color: '#fff' },
  verifiedBadge: {
    position: 'absolute', top: 6, right: 6,
    width: 20, height: 20, borderRadius: 10,
    backgroundColor: colors.success, alignItems: 'center', justifyContent: 'center',
  },
  cardBody:      { padding: 10, gap: 4 },
  cardTitle:     { fontSize: 12, fontWeight: '700', color: colors.text, lineHeight: 16 },
  cardPrice:     { fontSize: 14, marginTop: 2 },
  cardUnit:      { color: colors.textMuted, fontWeight: '400', fontSize: 11 },
  cardRow:       { flexDirection: 'row', alignItems: 'center', gap: 4 },
  cardMeta:      { fontSize: 10, color: colors.textMuted, flex: 1 },
  viewBtn: {
    marginTop: 6, borderRadius: radius.full, borderWidth: 1,
    paddingVertical: 5, alignItems: 'center',
  },
  viewBtnText:   { fontSize: 11, fontWeight: '800' },

  emptyState:    { flex: 1, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 40 },
  emptyTitle:    { fontSize: 18, fontWeight: '800', color: colors.text, marginTop: 12 },
  emptySub:      { fontSize: 13, color: colors.textMuted, marginTop: 6, textAlign: 'center' },
  retryBtn: {
    marginTop: 20, backgroundColor: colors.accent, borderRadius: radius.full,
    paddingHorizontal: 24, paddingVertical: 11,
  },
  retryBtnText:  { fontSize: 14, fontWeight: '800', color: colors.bg },

  fab: {
    position: 'absolute', bottom: 24, right: 20,
    flexDirection: 'row', alignItems: 'center', gap: 6,
    backgroundColor: colors.accent, borderRadius: radius.full,
    paddingHorizontal: 18, paddingVertical: 12,
    shadowColor: colors.accent, shadowOffset: { width: 0, height: 4 },
    shadowOpacity: 0.5, shadowRadius: 8, elevation: 8,
  },
  fabText: { fontSize: 14, fontWeight: '900', color: colors.bg },
});
