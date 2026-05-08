import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  View, Text, ScrollView, StyleSheet, TouchableOpacity,
  SafeAreaView, RefreshControl, ActivityIndicator, Animated, Easing,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { LinearGradient } from 'expo-linear-gradient';
import { useNavigation } from '@react-navigation/native';
import { useAuth } from '../../context/AuthContext';
import { useNetwork } from '../../context/NetworkContext';
import { getCachedScans, cacheScans } from '../../services/offlineCache';
import { colors, spacing, radius } from '../../config/theme';
import { ENGINES } from '../../services/api';
import OfflineBanner from '../../components/OfflineBanner';

const ENGINE_MAP = Object.fromEntries(ENGINES.map(e => [e.id.toLowerCase(), e]));

function getEngineForScan(scan) {
  if (scan.engine) return ENGINE_MAP[scan.engine.toLowerCase()] || ENGINES[0];
  if (scan.target_mineral) return ENGINE_MAP['mining'] || ENGINES[0];
  return ENGINES[0];
}

// ── Animated counter ─────────────────────────────────────────────────────────
function CountUp({ to, duration = 1000, style }) {
  const [val, setVal] = useState(0);
  const anim = useRef(new Animated.Value(0)).current;
  useEffect(() => {
    Animated.timing(anim, { toValue: to, duration, easing: Easing.out(Easing.quad), useNativeDriver: false }).start();
    const listener = anim.addListener(({ value }) => setVal(Math.floor(value)));
    return () => anim.removeListener(listener);
  }, [to]);
  return <Text style={style}>{val}</Text>;
}

// ── Stat card ────────────────────────────────────────────────────────────────
function StatCard({ icon, label, value, accent, index }) {
  const fade  = useRef(new Animated.Value(0)).current;
  const slide = useRef(new Animated.Value(20)).current;
  useEffect(() => {
    Animated.parallel([
      Animated.timing(fade,  { toValue: 1, duration: 450, delay: index * 100, useNativeDriver: true }),
      Animated.timing(slide, { toValue: 0, duration: 450, delay: index * 100, easing: Easing.out(Easing.quad), useNativeDriver: true }),
    ]).start();
  }, []);

  return (
    <Animated.View style={[styles.statCard, { borderTopColor: accent, opacity: fade, transform: [{ translateY: slide }] }]}>
      <View style={[styles.statIconWrap, { backgroundColor: accent + '18' }]}>
        <Ionicons name={icon} size={18} color={accent} />
      </View>
      {typeof value === 'number'
        ? <CountUp to={value} style={[styles.statValue, { color: accent }]} />
        : <Text style={[styles.statValue, { color: accent }]}>{value}</Text>}
      <Text style={styles.statLabel}>{label}</Text>
    </Animated.View>
  );
}

// ── Engine usage bar ─────────────────────────────────────────────────────────
function EngineBar({ name, count, total, accent, delay }) {
  const anim = useRef(new Animated.Value(0)).current;
  const fade = useRef(new Animated.Value(0)).current;
  useEffect(() => {
    Animated.parallel([
      Animated.timing(fade, { toValue: 1, duration: 300, delay, useNativeDriver: true }),
      Animated.timing(anim, { toValue: count / Math.max(total, 1), duration: 700, delay: delay + 150, easing: Easing.out(Easing.quad), useNativeDriver: false }),
    ]).start();
  }, [count]);

  const width = anim.interpolate({ inputRange: [0, 1], outputRange: ['0%', '100%'] });

  return (
    <Animated.View style={[styles.barRow, { opacity: fade }]}>
      <Text style={styles.barLabel}>{name}</Text>
      <View style={styles.barTrack}>
        <Animated.View style={[styles.barFill, { width, backgroundColor: accent }]} />
      </View>
      <Text style={[styles.barCount, { color: accent }]}>{count}</Text>
    </Animated.View>
  );
}

// ── Scan row ─────────────────────────────────────────────────────────────────
function ScanRow({ scan, onPress, index }) {
  const eng  = getEngineForScan(scan);
  const time = scan.created_at ? new Date(scan.created_at).toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) : '—';
  const fade  = useRef(new Animated.Value(0)).current;
  const slide = useRef(new Animated.Value(16)).current;

  useEffect(() => {
    Animated.parallel([
      Animated.timing(fade,  { toValue: 1, duration: 350, delay: index * 50, useNativeDriver: true }),
      Animated.timing(slide, { toValue: 0, duration: 350, delay: index * 50, easing: Easing.out(Easing.quad), useNativeDriver: true }),
    ]).start();
  }, []);

  const pressScale = useRef(new Animated.Value(1)).current;
  const onIn  = () => Animated.spring(pressScale, { toValue: 0.97, useNativeDriver: true, speed: 30 }).start();
  const onOut = () => Animated.spring(pressScale, { toValue: 1,    useNativeDriver: true, speed: 30 }).start();

  return (
    <Animated.View style={{ opacity: fade, transform: [{ translateY: slide }, { scale: pressScale }] }}>
      <TouchableOpacity style={styles.scanRow} onPress={() => onPress(scan)} onPressIn={onIn} onPressOut={onOut} activeOpacity={1}>
        <View style={[styles.scanIconBox, { backgroundColor: eng.bgColor }]}>
          <Text style={{ fontSize: 18 }}>{eng.icon}</Text>
        </View>
        <View style={{ flex: 1 }}>
          <Text style={styles.scanTitle}>{eng.title}</Text>
          <Text style={styles.scanSub} numberOfLines={1}>
            {scan.target_mineral || scan.disaster_type || scan.scan_type || eng.sub.split(',')[0]}
          </Text>
        </View>
        <View style={{ alignItems: 'flex-end' }}>
          <Text style={[styles.scanCoord, { color: eng.accentColor }]}>
            {Number(scan.lat || 0).toFixed(3)}°, {Number(scan.lng || 0).toFixed(3)}°
          </Text>
          <Text style={styles.scanTime}>{time}</Text>
        </View>
        <Ionicons name="chevron-forward" size={14} color={colors.textMuted} style={{ marginLeft: 4 }} />
      </TouchableOpacity>
    </Animated.View>
  );
}

// ── Quick launch card ─────────────────────────────────────────────────────────
function QuickCard({ eng, onPress, index }) {
  const fade  = useRef(new Animated.Value(0)).current;
  const scale = useRef(new Animated.Value(0.85)).current;
  useEffect(() => {
    Animated.parallel([
      Animated.timing(fade,  { toValue: 1, duration: 350, delay: index * 70, useNativeDriver: true }),
      Animated.spring(scale, { toValue: 1, delay: index * 70, useNativeDriver: true, speed: 12, bounciness: 6 }),
    ]).start();
  }, []);

  const pressScale = useRef(new Animated.Value(1)).current;

  return (
    <Animated.View style={{ opacity: fade, transform: [{ scale }] }}>
      <TouchableOpacity
        style={[styles.quickCard, { borderColor: eng.accentColor + '55' }]}
        onPress={onPress}
        onPressIn={() => Animated.spring(pressScale, { toValue: 0.92, useNativeDriver: true, speed: 40 }).start()}
        onPressOut={() => Animated.spring(pressScale, { toValue: 1,    useNativeDriver: true, speed: 40 }).start()}
        activeOpacity={1}
      >
        <Animated.View style={{ alignItems: 'center', transform: [{ scale: pressScale }] }}>
          <LinearGradient colors={[eng.bgColor, 'transparent']} style={StyleSheet.absoluteFill} start={{ x: 0, y: 0 }} end={{ x: 1, y: 1 }} />
          <Text style={{ fontSize: 24, marginBottom: 4 }}>{eng.icon}</Text>
          <Text style={[styles.quickLabel, { color: eng.accentColor }]} numberOfLines={2}>{eng.title.split(' ')[0]}</Text>
        </Animated.View>
      </TouchableOpacity>
    </Animated.View>
  );
}

// ── Main screen ───────────────────────────────────────────────────────────────
export default function DashboardScreen() {
  const navigation          = useNavigation();
  const { session, supabase } = useAuth();
  const { isOnline }        = useNetwork();
  const [scans, setScans]     = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [profile, setProfile] = useState({ full_name: 'Analyst', email: '' });

  const headerFade = useRef(new Animated.Value(0)).current;
  const headerSlide = useRef(new Animated.Value(-30)).current;
  useEffect(() => {
    Animated.parallel([
      Animated.timing(headerFade,  { toValue: 1, duration: 600, useNativeDriver: true }),
      Animated.timing(headerSlide, { toValue: 0, duration: 600, easing: Easing.out(Easing.quad), useNativeDriver: true }),
    ]).start();
  }, []);

  const fetchData = useCallback(async () => {
    if (!session) { setLoading(false); return; }
    const user = session.user;

    // Fallback profile from auth metadata
    setProfile({
      full_name: user.user_metadata?.full_name || user.email?.split('@')[0] || 'Analyst',
      email: user.email || '',
    });

    if (!isOnline) {
      const cached = await getCachedScans();
      setScans(cached);
      setLoading(false);
      setRefreshing(false);
      return;
    }

    try {
      // Fetch real profile from user_profiles_extended
      const [{ data: profileData }, { data: scanData }] = await Promise.all([
        supabase
          .from('user_profiles_extended')
          .select('display_name, role, avatar_url, is_verified')
          .eq('id', user.id)
          .single(),
        supabase
          .from('user_scans')
          .select('*')
          .eq('user_id', user.id)
          .order('created_at', { ascending: false })
          .limit(50),
      ]);

      if (profileData?.display_name) {
        setProfile({
          full_name: profileData.display_name,
          email: user.email || '',
          role: profileData.role,
          avatar_url: profileData.avatar_url,
          is_verified: profileData.is_verified,
        });
      }

      const scansToStore = scanData || [];
      setScans(scansToStore);
      await cacheScans(scansToStore);
    } catch (_) {
      const cached = await getCachedScans();
      setScans(cached);
    }
    finally { setLoading(false); setRefreshing(false); }
  }, [session, supabase, isOnline]);

  useEffect(() => { fetchData(); }, [fetchData]);

  const onRefresh = () => { setRefreshing(true); fetchData(); };

  // Compute real stats from actual scan data
  const now = Date.now();
  const thisWeek  = scans.filter(s => new Date(s.created_at) > new Date(now - 7  * 86400000)).length;
  const thisMonth = scans.filter(s => new Date(s.created_at) > new Date(now - 30 * 86400000)).length;

  const engineCounts = {};
  scans.forEach(s => {
    const k = (s.engine || 'MINING').toUpperCase();
    engineCounts[k] = (engineCounts[k] || 0) + 1;
  });
  const topEntries = Object.entries(engineCounts).sort((a, b) => b[1] - a[1]).slice(0, 5);
  const topEngine  = topEntries[0]?.[0] || '—';
  const maxCount   = topEntries[0]?.[1] || 1;

  const hour = new Date().getHours();
  const greeting = hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening';

  return (
    <View style={{ flex: 1, backgroundColor: colors.bg }}>
      <OfflineBanner />
      <ScrollView
        refreshControl={<RefreshControl refreshing={refreshing} onRefresh={onRefresh} tintColor={colors.accent} />}
        showsVerticalScrollIndicator={false}
      >
        <SafeAreaView>
          {/* Header */}
          <LinearGradient colors={['rgba(245,158,11,0.10)', 'transparent']} style={styles.topGlow} pointerEvents="none" />
          <Animated.View style={[styles.header, { opacity: headerFade, transform: [{ translateY: headerSlide }] }]}>
            <View>
              <Text style={styles.greeting}>{greeting},</Text>
              <Text style={styles.name}>{profile.full_name}</Text>
              {profile.email ? <Text style={styles.email}>{profile.email}</Text> : null}
            </View>
            <TouchableOpacity style={styles.avatar} onPress={() => navigation.navigate('Profile')}>
              <Text style={styles.avatarText}>{profile.full_name.charAt(0).toUpperCase()}</Text>
              <View style={styles.avatarPulse} />
            </TouchableOpacity>
          </Animated.View>
        </SafeAreaView>

        {/* Stats row */}
        <View style={styles.statsRow}>
          <StatCard index={0} icon="scan-circle"  label="Total Scans"   value={scans.length} accent={colors.accent} />
          <StatCard index={1} icon="today"         label="This Week"     value={thisWeek}     accent="#6366F1" />
          <StatCard index={2} icon="calendar"      label="This Month"    value={thisMonth}    accent="#10B981" />
        </View>

        {/* Engine Activity */}
        {topEntries.length > 0 && (
          <>
            <View style={styles.sectionHeader}>
              <Text style={styles.sectionTitle}>Engine Activity</Text>
              <Text style={styles.sectionCount}>Top {topEntries.length}</Text>
            </View>
            <View style={styles.engineBars}>
              {topEntries.map(([name, cnt], i) => {
                const eng = ENGINE_MAP[name.toLowerCase()] || ENGINES[0];
                return (
                  <EngineBar
                    key={name}
                    name={eng.title || name}
                    count={cnt}
                    total={maxCount}
                    accent={eng.accentColor || colors.accent}
                    delay={i * 80}
                  />
                );
              })}
            </View>
          </>
        )}

        {/* Quick launch */}
        <View style={styles.sectionHeader}>
          <Text style={styles.sectionTitle}>Quick Launch</Text>
          <TouchableOpacity onPress={() => navigation.navigate('Analyze')}>
            <Text style={[styles.sectionCount, { color: colors.accent }]}>See all →</Text>
          </TouchableOpacity>
        </View>
        <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={styles.quickRow}>
          {ENGINES.slice(0, 7).map((eng, i) => (
            <QuickCard
              key={eng.id}
              eng={eng}
              index={i}
              onPress={() => navigation.navigate('Analyze')}
            />
          ))}
        </ScrollView>

        {/* Recent activity */}
        <View style={styles.sectionHeader}>
          <Text style={styles.sectionTitle}>Recent Activity</Text>
          <Text style={styles.sectionCount}>{scans.length} total</Text>
        </View>

        {loading ? (
          <ActivityIndicator color={colors.accent} style={{ marginVertical: 32 }} />
        ) : scans.length === 0 ? (
          <View style={styles.emptyState}>
            <Text style={styles.emptyIcon}>🌍</Text>
            <Text style={styles.emptyTitle}>No scans yet</Text>
            <Text style={styles.emptySub}>Run your first intelligence report from the Map or Analyze tab.</Text>
            <TouchableOpacity style={[styles.emptyBtn, { backgroundColor: colors.accent }]} onPress={() => navigation.navigate('Analyze')}>
              <Ionicons name="flash" size={16} color={colors.bg} />
              <Text style={styles.emptyBtnText}>Start Analyzing</Text>
            </TouchableOpacity>
          </View>
        ) : (
          <View style={styles.scanList}>
            {scans.slice(0, 15).map((s, i) => (
              <ScanRow
                key={s.id || i}
                scan={s}
                index={i}
                onPress={(scan) => navigation.navigate('Result', {
                  engine: getEngineForScan(scan),
                  lat:    Number(scan.lat || 0),
                  lng:    Number(scan.lng || 0),
                  data:   scan.result_data || {},
                })}
              />
            ))}
          </View>
        )}

        <View style={{ height: 40 }} />
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  topGlow: { position: 'absolute', top: 0, left: 0, right: 0, height: 220 },
  header: {
    flexDirection: 'row', alignItems: 'flex-start', justifyContent: 'space-between',
    paddingHorizontal: spacing.md, paddingTop: 20, paddingBottom: 20,
  },
  greeting: { fontSize: 13, color: colors.textMuted, letterSpacing: 0.3 },
  name:     { fontSize: 28, fontWeight: '900', color: colors.text, marginTop: 2 },
  email:    { fontSize: 11, color: colors.textMuted, marginTop: 2 },
  avatar: {
    width: 46, height: 46, borderRadius: 23,
    backgroundColor: colors.accent + '20', borderWidth: 2, borderColor: colors.accent,
    alignItems: 'center', justifyContent: 'center',
  },
  avatarText:  { fontSize: 19, fontWeight: '900', color: colors.accent },
  avatarPulse: {
    position: 'absolute', top: -3, left: -3, right: -3, bottom: -3,
    borderRadius: 26, borderWidth: 1, borderColor: colors.accent + '33',
  },

  statsRow: {
    flexDirection: 'row', gap: 8,
    paddingHorizontal: spacing.md, marginBottom: spacing.lg,
  },
  statCard: {
    flex: 1, backgroundColor: colors.bgCard,
    borderRadius: radius.lg, padding: 14,
    alignItems: 'center', borderTopWidth: 2,
    borderWidth: 0.5, borderColor: colors.border, gap: 6,
  },
  statIconWrap: { width: 34, height: 34, borderRadius: 10, alignItems: 'center', justifyContent: 'center' },
  statValue:    { fontSize: 24, fontWeight: '900' },
  statLabel:    { fontSize: 10, color: colors.textMuted, fontWeight: '600', textAlign: 'center' },

  sectionHeader: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between',
    paddingHorizontal: spacing.md, marginBottom: 12, marginTop: 4,
  },
  sectionTitle: { fontSize: 16, fontWeight: '800', color: colors.text },
  sectionCount: { fontSize: 12, color: colors.textMuted },

  engineBars: {
    marginHorizontal: spacing.md, backgroundColor: colors.bgCard,
    borderRadius: radius.lg, padding: 16, marginBottom: spacing.lg,
    borderWidth: 0.5, borderColor: colors.border,
  },
  barRow:   { flexDirection: 'row', alignItems: 'center', gap: 10, marginBottom: 10 },
  barLabel: { fontSize: 11, color: colors.textSub, fontWeight: '700', width: 72 },
  barTrack: { flex: 1, height: 5, backgroundColor: colors.bgCard2, borderRadius: 3, overflow: 'hidden' },
  barFill:  { height: '100%', borderRadius: 3 },
  barCount: { fontSize: 12, fontWeight: '800', width: 22, textAlign: 'right' },

  quickRow:  { paddingHorizontal: spacing.md, gap: 10, paddingBottom: 8, marginBottom: 8 },
  quickCard: {
    width: 82, height: 90, borderRadius: radius.lg, overflow: 'hidden',
    backgroundColor: colors.bgCard, borderWidth: 1,
    alignItems: 'center', justifyContent: 'center', padding: 10,
  },
  quickLabel: { fontSize: 11, fontWeight: '700', textAlign: 'center' },

  scanList: { paddingHorizontal: spacing.md, marginTop: 4 },
  scanRow: {
    flexDirection: 'row', alignItems: 'center', gap: 12,
    backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 13,
    marginBottom: 8, borderWidth: 0.5, borderColor: colors.border,
  },
  scanIconBox: { width: 44, height: 44, borderRadius: radius.md, alignItems: 'center', justifyContent: 'center' },
  scanTitle:   { fontSize: 14, fontWeight: '700', color: colors.text },
  scanSub:     { fontSize: 11, color: colors.textMuted, marginTop: 2 },
  scanCoord:   { fontSize: 11, fontWeight: '600' },
  scanTime:    { fontSize: 11, color: colors.textMuted, marginTop: 2 },

  emptyState: { alignItems: 'center', paddingVertical: 40, paddingHorizontal: spacing.xl },
  emptyIcon:  { fontSize: 56, marginBottom: 16 },
  emptyTitle: { fontSize: 18, fontWeight: '800', color: colors.text, marginBottom: 8 },
  emptySub:   { fontSize: 14, color: colors.textMuted, textAlign: 'center', lineHeight: 21 },
  emptyBtn:   {
    marginTop: 24, flexDirection: 'row', alignItems: 'center', gap: 8,
    borderRadius: radius.full, paddingHorizontal: 24, paddingVertical: 13,
  },
  emptyBtnText: { fontSize: 14, fontWeight: '800', color: colors.bg },
});
