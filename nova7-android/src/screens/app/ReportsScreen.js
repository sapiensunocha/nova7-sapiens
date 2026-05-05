import React, { useState, useEffect, useCallback } from 'react';
import {
  View, Text, ScrollView, TouchableOpacity, StyleSheet,
  SafeAreaView, RefreshControl, ActivityIndicator, TextInput,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { useNavigation } from '@react-navigation/native';
import { useAuth } from '../../context/AuthContext';
import { useNetwork } from '../../context/NetworkContext';
import { getCachedScans, cacheScans } from '../../services/offlineCache';
import { colors, spacing, radius } from '../../config/theme';
import { ENGINES } from '../../services/api';
import OfflineBanner from '../../components/OfflineBanner';

const ENGINE_MAP = Object.fromEntries(ENGINES.map(e => [e.id.toLowerCase(), e]));
const FILTERS = ['All', 'Mining', 'Carbon', 'Disaster', 'Operations', 'Strategic'];

export default function ReportsScreen() {
  const navigation = useNavigation();
  const { session, supabase } = useAuth();
  const { isOnline } = useNetwork();
  const [scans, setScans]           = useState([]);
  const [filter, setFilter]         = useState('All');
  const [search, setSearch]         = useState('');
  const [loading, setLoading]       = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [fromCache, setFromCache]   = useState(false);

  const fetchScans = useCallback(async () => {
    if (!session) return;

    if (!isOnline) {
      const cached = await getCachedScans();
      setScans(cached);
      setFromCache(true);
      setLoading(false);
      setRefreshing(false);
      return;
    }

    try {
      const { data } = await supabase
        .from('user_scans')
        .select('*')
        .eq('user_id', session.user.id)
        .order('created_at', { ascending: false })
        .limit(100);
      const toStore = data || [];
      setScans(toStore);
      setFromCache(false);
      await cacheScans(toStore);
    } catch (_) {
      const cached = await getCachedScans();
      setScans(cached);
      setFromCache(true);
    }
    finally { setLoading(false); setRefreshing(false); }
  }, [session, supabase, isOnline]);

  useEffect(() => { fetchScans(); }, [fetchScans]);

  const filtered = scans.filter(s => {
    const matchFilter = filter === 'All' || (s.engine || '').toUpperCase().includes(filter.toUpperCase());
    const q = search.toLowerCase();
    const matchSearch = !q || (s.target_mineral || '').toLowerCase().includes(q)
      || (s.engine || '').toLowerCase().includes(q)
      || String(s.lat || '').includes(q);
    return matchFilter && matchSearch;
  });

  const getEngineForScan = (scan) => {
    return ENGINE_MAP[scan.engine?.toLowerCase()] || ENGINES[0];
  };

  return (
    <View style={{ flex: 1, backgroundColor: colors.bg }}>
      <OfflineBanner />
      <SafeAreaView>
        <View style={styles.header}>
          <Text style={styles.title}>Rapports</Text>
          <View style={{ flexDirection: 'row', alignItems: 'center', gap: 6 }}>
            <Text style={styles.subtitle}>{scans.length} analyses</Text>
            {fromCache && (
              <View style={styles.cacheBadge}>
                <Ionicons name="cloud-offline-outline" size={10} color={colors.warning} />
                <Text style={styles.cacheBadgeText}>Cache</Text>
              </View>
            )}
          </View>
        </View>

        {/* Search */}
        <View style={styles.searchRow}>
          <Ionicons name="search-outline" size={16} color={colors.textMuted} style={styles.searchIcon} />
          <TextInput
            style={styles.searchInput}
            placeholder="Search reports..."
            placeholderTextColor={colors.textMuted}
            value={search}
            onChangeText={setSearch}
          />
          {search.length > 0 && (
            <TouchableOpacity onPress={() => setSearch('')}>
              <Ionicons name="close-circle" size={18} color={colors.textMuted} />
            </TouchableOpacity>
          )}
        </View>

        {/* Filter chips */}
        <ScrollView
          horizontal showsHorizontalScrollIndicator={false}
          contentContainerStyle={styles.filtersRow}
        >
          {FILTERS.map(f => (
            <TouchableOpacity
              key={f}
              style={[styles.chip, filter === f && styles.chipActive]}
              onPress={() => setFilter(f)}
            >
              <Text style={[styles.chipText, filter === f && styles.chipTextActive]}>{f}</Text>
            </TouchableOpacity>
          ))}
        </ScrollView>
      </SafeAreaView>

      {loading ? (
        <ActivityIndicator color={colors.accent} style={{ marginTop: 48 }} />
      ) : (
        <ScrollView
          refreshControl={<RefreshControl refreshing={refreshing} onRefresh={() => { setRefreshing(true); fetchScans(); }} tintColor={colors.accent} />}
          showsVerticalScrollIndicator={false}
          contentContainerStyle={styles.list}
        >
          {filtered.length === 0 ? (
            <View style={styles.empty}>
              <Text style={styles.emptyIcon}>📄</Text>
              <Text style={styles.emptyTitle}>No reports found</Text>
              <Text style={styles.emptySub}>Run analyses from the Map or Analyze screen.</Text>
            </View>
          ) : filtered.map((scan, i) => {
            const eng = getEngineForScan(scan);
            const date = scan.created_at ? new Date(scan.created_at) : null;
            return (
              <TouchableOpacity
                key={scan.id || i}
                style={styles.reportCard}
                activeOpacity={0.8}
                onPress={() => navigation.navigate('Result', {
                  engine: eng,
                  lat: Number(scan.lat),
                  lng: Number(scan.lng),
                  data: scan.result_data || {},
                })}
              >
                <View style={[styles.reportAccent, { backgroundColor: eng.accentColor }]} />
                <View style={[styles.reportIconBox, { backgroundColor: eng.bgColor }]}>
                  <Text style={{ fontSize: 20 }}>{eng.icon}</Text>
                </View>
                <View style={{ flex: 1 }}>
                  <Text style={[styles.reportEngine, { color: eng.accentColor }]}>{eng.title}</Text>
                  <Text style={styles.reportDetail}>
                    {scan.target_mineral || scan.disaster_type || scan.scan_type || 'Standard Analysis'}
                  </Text>
                  <View style={styles.reportMeta}>
                    <Ionicons name="location-outline" size={11} color={colors.textMuted} />
                    <Text style={styles.reportCoord}>
                      {Number(scan.lat).toFixed(3)}°, {Number(scan.lng).toFixed(3)}°
                    </Text>
                    {date && (
                      <>
                        <Text style={styles.reportDot}>·</Text>
                        <Text style={styles.reportDate}>{date.toLocaleDateString()}</Text>
                      </>
                    )}
                  </View>
                </View>
                <Ionicons name="chevron-forward" size={16} color={colors.textMuted} />
              </TouchableOpacity>
            );
          })}
          <View style={{ height: 32 }} />
        </ScrollView>
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  header:   { paddingHorizontal: spacing.md, paddingTop: 20, paddingBottom: 4 },
  title:    { fontSize: 26, fontWeight: '900', color: colors.text },
  subtitle: { fontSize: 13, color: colors.textMuted, marginTop: 2, marginBottom: 12 },
  cacheBadge: {
    flexDirection: 'row', alignItems: 'center', gap: 4,
    backgroundColor: colors.warning + '22', borderRadius: 6,
    paddingHorizontal: 6, paddingVertical: 2,
    borderWidth: 0.5, borderColor: colors.warning + '55',
  },
  cacheBadgeText: { fontSize: 10, fontWeight: '700', color: colors.warning },
  searchRow: {
    flexDirection: 'row', alignItems: 'center',
    backgroundColor: colors.bgCard, borderRadius: radius.md,
    marginHorizontal: spacing.md, marginBottom: 12,
    paddingHorizontal: 12, borderWidth: 0.5, borderColor: colors.border,
    height: 44,
  },
  searchIcon:  { marginRight: 8 },
  searchInput: { flex: 1, color: colors.text, fontSize: 14 },
  filtersRow:  { paddingHorizontal: spacing.md, paddingBottom: 12, gap: 8 },
  chip: {
    paddingHorizontal: 14, paddingVertical: 7,
    borderRadius: radius.full, borderWidth: 1,
    backgroundColor: colors.bgCard, borderColor: colors.border,
  },
  chipActive:     { backgroundColor: colors.accent, borderColor: colors.accent },
  chipText:       { fontSize: 12, fontWeight: '700', color: colors.textMuted },
  chipTextActive: { color: colors.bg },
  list:  { paddingHorizontal: spacing.md, paddingTop: 4 },
  reportCard: {
    flexDirection: 'row', alignItems: 'center', gap: 12,
    backgroundColor: colors.bgCard, borderRadius: radius.lg,
    padding: 14, marginBottom: 8,
    borderWidth: 0.5, borderColor: colors.border,
    overflow: 'hidden',
  },
  reportAccent:  { position: 'absolute', left: 0, top: 0, bottom: 0, width: 3 },
  reportIconBox: { width: 44, height: 44, borderRadius: radius.md, alignItems: 'center', justifyContent: 'center' },
  reportEngine:  { fontSize: 14, fontWeight: '800' },
  reportDetail:  { fontSize: 12, color: colors.textSub, marginTop: 2, textTransform: 'capitalize' },
  reportMeta:    { flexDirection: 'row', alignItems: 'center', gap: 4, marginTop: 5 },
  reportCoord:   { fontSize: 11, color: colors.textMuted },
  reportDot:     { fontSize: 11, color: colors.textMuted },
  reportDate:    { fontSize: 11, color: colors.textMuted },
  empty:     { alignItems: 'center', padding: 48 },
  emptyIcon: { fontSize: 48, marginBottom: 16 },
  emptyTitle: { fontSize: 18, fontWeight: '800', color: colors.text },
  emptySub:  { fontSize: 14, color: colors.textMuted, textAlign: 'center', marginTop: 8 },
});
