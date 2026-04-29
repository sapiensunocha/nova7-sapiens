import React, { useState, useEffect, useCallback } from 'react';
import {
  View, Text, ScrollView, StyleSheet, TouchableOpacity,
  SafeAreaView, RefreshControl, ActivityIndicator,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { LinearGradient } from 'expo-linear-gradient';
import { useNavigation } from '@react-navigation/native';
import { useAuth } from '../../context/AuthContext';
import { colors, spacing, radius } from '../../config/theme';
import { ENGINES } from '../../services/api';

const ENGINE_MAP = Object.fromEntries(ENGINES.map(e => [e.id.toLowerCase(), e]));

function StatCard({ icon, label, value, accent }) {
  return (
    <View style={[styles.statCard, { borderTopColor: accent }]}>
      <Ionicons name={icon} size={20} color={accent} />
      <Text style={[styles.statValue, { color: accent }]}>{value}</Text>
      <Text style={styles.statLabel}>{label}</Text>
    </View>
  );
}

function ScanRow({ scan, onPress }) {
  const engineKey = scan.engine?.toLowerCase() || scan.target_mineral ? 'mining' : 'operations';
  const eng = ENGINE_MAP[engineKey] || ENGINES[0];
  const time = scan.created_at ? new Date(scan.created_at).toLocaleDateString() : '—';

  return (
    <TouchableOpacity style={styles.scanRow} onPress={() => onPress(scan)} activeOpacity={0.8}>
      <View style={[styles.scanIconBox, { backgroundColor: eng.bgColor }]}>
        <Text style={{ fontSize: 18 }}>{eng.icon}</Text>
      </View>
      <View style={{ flex: 1 }}>
        <Text style={styles.scanTitle}>{eng.title}</Text>
        <Text style={styles.scanSub}>
          {scan.target_mineral || scan.disaster_type || scan.scan_type || 'Analysis'}
        </Text>
      </View>
      <View style={{ alignItems: 'flex-end' }}>
        <Text style={styles.scanCoord}>
          {Number(scan.lat).toFixed(3)}, {Number(scan.lng).toFixed(3)}
        </Text>
        <Text style={styles.scanTime}>{time}</Text>
      </View>
    </TouchableOpacity>
  );
}

export default function DashboardScreen() {
  const navigation    = useNavigation();
  const { session, supabase } = useAuth();
  const [scans, setScans]       = useState([]);
  const [loading, setLoading]   = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [profile, setProfile]   = useState({ full_name: 'Analyst', email: '' });

  const fetchData = useCallback(async () => {
    if (!supabase || !session) return;
    try {
      const user = session.user;
      setProfile({
        full_name: user.user_metadata?.full_name || user.email?.split('@')[0] || 'Analyst',
        email: user.email || '',
      });

      const { data: scanData } = await supabase
        .from('user_scans')
        .select('*')
        .eq('user_id', user.id)
        .order('created_at', { ascending: false })
        .limit(30);

      setScans(scanData || []);
    } catch (_) {}
    finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [session, supabase]);

  useEffect(() => { fetchData(); }, [fetchData]);

  const onRefresh = () => { setRefreshing(true); fetchData(); };

  const stats = {
    totalScans:  scans.length,
    thisWeek:    scans.filter(s => new Date(s.created_at) > new Date(Date.now() - 7*86400000)).length,
    topEngine:   (() => {
      const cnt = {};
      scans.forEach(s => { const k = s.engine || 'Mining'; cnt[k] = (cnt[k]||0)+1; });
      return Object.entries(cnt).sort((a,b)=>b[1]-a[1])[0]?.[0] || '—';
    })(),
  };

  const hour = new Date().getHours();
  const greeting = hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening';

  return (
    <View style={{ flex: 1, backgroundColor: colors.bg }}>
      <ScrollView
        refreshControl={<RefreshControl refreshing={refreshing} onRefresh={onRefresh} tintColor={colors.accent} />}
        showsVerticalScrollIndicator={false}
      >
        <SafeAreaView>
          {/* Header gradient */}
          <LinearGradient
            colors={['rgba(245,158,11,0.12)', 'transparent']}
            style={styles.topGlow}
            pointerEvents="none"
          />

          <View style={styles.header}>
            <View>
              <Text style={styles.greeting}>{greeting},</Text>
              <Text style={styles.name}>{profile.full_name}</Text>
            </View>
            <TouchableOpacity
              style={styles.avatar}
              onPress={() => navigation.navigate('Profile')}
            >
              <Text style={styles.avatarText}>{profile.full_name.charAt(0).toUpperCase()}</Text>
            </TouchableOpacity>
          </View>
        </SafeAreaView>

        {/* Stats row */}
        <View style={styles.statsRow}>
          <StatCard icon="scan-circle" label="Total Scans" value={stats.totalScans} accent={colors.accent} />
          <StatCard icon="time"        label="This Week"   value={stats.thisWeek}   accent={colors.info} />
          <StatCard icon="star"        label="Top Engine"  value={stats.topEngine}  accent={colors.success} />
        </View>

        {/* Quick launch */}
        <View style={styles.sectionHeader}>
          <Text style={styles.sectionTitle}>Quick Launch</Text>
        </View>
        <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={styles.quickRow}>
          {ENGINES.slice(0, 5).map(eng => (
            <TouchableOpacity
              key={eng.id}
              style={[styles.quickCard, { borderColor: eng.accentColor + '44' }]}
              onPress={() => navigation.navigate('Analyze')}
              activeOpacity={0.8}
            >
              <Text style={{ fontSize: 22 }}>{eng.icon}</Text>
              <Text style={[styles.quickLabel, { color: eng.accentColor }]} numberOfLines={2}>
                {eng.title.split(' ')[0]}
              </Text>
            </TouchableOpacity>
          ))}
        </ScrollView>

        {/* Recent scans */}
        <View style={styles.sectionHeader}>
          <Text style={styles.sectionTitle}>Recent Activity</Text>
          <Text style={styles.sectionCount}>{scans.length} scans</Text>
        </View>

        {loading ? (
          <ActivityIndicator color={colors.accent} style={{ marginTop: 32 }} />
        ) : scans.length === 0 ? (
          <View style={styles.emptyState}>
            <Text style={styles.emptyIcon}>🌍</Text>
            <Text style={styles.emptyTitle}>No scans yet</Text>
            <Text style={styles.emptySub}>Go to Map or Analyze to run your first intelligence report.</Text>
            <TouchableOpacity
              style={styles.emptyBtn}
              onPress={() => navigation.navigate('Analyze')}
            >
              <Text style={styles.emptyBtnText}>Start Analyzing</Text>
            </TouchableOpacity>
          </View>
        ) : (
          <View style={styles.scanList}>
            {scans.slice(0, 15).map((s, i) => (
              <ScanRow
                key={s.id || i}
                scan={s}
                onPress={(scan) => navigation.navigate('Result', {
                  engine: ENGINE_MAP[scan.engine?.toLowerCase()] || ENGINES[0],
                  lat: Number(scan.lat),
                  lng: Number(scan.lng),
                  data: scan.result_data || {},
                })}
              />
            ))}
          </View>
        )}

        <View style={{ height: 32 }} />
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  topGlow: { position: 'absolute', top: 0, left: 0, right: 0, height: 200 },
  header: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between',
    paddingHorizontal: spacing.md, paddingTop: 20, paddingBottom: 16,
  },
  greeting: { fontSize: 14, color: colors.textMuted },
  name:     { fontSize: 26, fontWeight: '900', color: colors.text, marginTop: 2 },
  avatar:   {
    width: 44, height: 44, borderRadius: 22,
    backgroundColor: colors.accent + '22', borderWidth: 2, borderColor: colors.accent,
    alignItems: 'center', justifyContent: 'center',
  },
  avatarText: { fontSize: 18, fontWeight: '900', color: colors.accent },
  statsRow: {
    flexDirection: 'row', gap: 8,
    paddingHorizontal: spacing.md, marginBottom: spacing.md,
  },
  statCard: {
    flex: 1, backgroundColor: colors.bgCard,
    borderRadius: radius.lg, padding: 14,
    alignItems: 'center', borderTopWidth: 2,
    borderWidth: 0.5, borderColor: colors.border,
    gap: 4,
  },
  statValue: { fontSize: 22, fontWeight: '900', marginTop: 4 },
  statLabel: { fontSize: 10, color: colors.textMuted, fontWeight: '600', textAlign: 'center' },
  sectionHeader: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between',
    paddingHorizontal: spacing.md, marginBottom: 12,
  },
  sectionTitle: { fontSize: 16, fontWeight: '800', color: colors.text },
  sectionCount: { fontSize: 12, color: colors.textMuted },
  quickRow: { paddingHorizontal: spacing.md, gap: 10, paddingBottom: 4 },
  quickCard: {
    width: 80, alignItems: 'center',
    backgroundColor: colors.bgCard, borderRadius: radius.lg, padding: 12,
    borderWidth: 1, gap: 6,
  },
  quickLabel: { fontSize: 11, fontWeight: '700', textAlign: 'center' },
  scanList: { paddingHorizontal: spacing.md, marginTop: 8 },
  scanRow: {
    flexDirection: 'row', alignItems: 'center', gap: 12,
    backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 12,
    marginBottom: 8, borderWidth: 0.5, borderColor: colors.border,
  },
  scanIconBox:  { width: 44, height: 44, borderRadius: radius.md, alignItems: 'center', justifyContent: 'center' },
  scanTitle:    { fontSize: 14, fontWeight: '700', color: colors.text },
  scanSub:      { fontSize: 11, color: colors.textMuted, marginTop: 2, textTransform: 'capitalize' },
  scanCoord:    { fontSize: 11, color: colors.textMuted },
  scanTime:     { fontSize: 11, color: colors.textMuted, marginTop: 2 },
  emptyState:   { alignItems: 'center', padding: spacing.xl },
  emptyIcon:    { fontSize: 52, marginBottom: 16 },
  emptyTitle:   { fontSize: 18, fontWeight: '800', color: colors.text, marginBottom: 8 },
  emptySub:     { fontSize: 14, color: colors.textMuted, textAlign: 'center', lineHeight: 20 },
  emptyBtn:     {
    marginTop: 20, backgroundColor: colors.accent,
    borderRadius: radius.full, paddingHorizontal: 24, paddingVertical: 12,
  },
  emptyBtnText: { fontSize: 14, fontWeight: '800', color: colors.bg },
});
