import React, { useState, useEffect, useCallback } from 'react';
import { View, Text, FlatList, TouchableOpacity, StyleSheet, SafeAreaView, ActivityIndicator, RefreshControl } from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { useNavigation, useFocusEffect } from '@react-navigation/native';
import { colors, spacing, radius } from '../../config/theme';
import { useAuth } from '../../context/AuthContext';
import { MINERAL_COLORS, MINERAL_EMOJIS, STAGE_LABELS } from '../../services/marketplace';

const STATUS_COLORS = {
  proposed: '#F59E0B', under_review: '#6366F1', approved: '#10B981',
  in_progress: '#3B82F6', completed: '#F59E0B', rejected: '#EF4444',
};

const STAGE_TYPES = Object.keys(STAGE_LABELS);

function StageBar({ stages = [] }) {
  return (
    <View style={{ flexDirection: 'row', gap: 2, marginTop: 8 }}>
      {Array.from({ length: 14 }, (_, i) => {
        const stage = stages.find(s => s.stage_number === i + 1);
        const color = stage?.status === 'validated' ? '#10B981' : stage?.status === 'in_progress' ? colors.accent : '#1E1E1E';
        return <View key={i} style={{ flex: 1, height: 5, borderRadius: 2, backgroundColor: color }} />;
      })}
    </View>
  );
}

export default function ProjectsScreen() {
  const navigation = useNavigation();
  const { supabase, session } = useAuth();
  const userId = session?.user?.id;
  const [tab, setTab] = useState('mine');
  const [myProjects, setMyProjects] = useState([]);
  const [allProjects, setAllProjects] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  useFocusEffect(useCallback(() => { fetchAll(); }, []));

  const fetchAll = async () => {
    setLoading(true);
    try {
      const [mine, all] = await Promise.all([
        supabase.from('mining_projects')
          .select('*, project_members!inner(user_id), project_stages(stage_number, status)')
          .eq('project_members.user_id', userId)
          .order('created_at', { ascending: false }),
        supabase.from('mining_projects')
          .select('*, project_stages(stage_number, status)')
          .in('status', ['approved', 'in_progress'])
          .order('created_at', { ascending: false })
          .limit(30),
      ]);
      setMyProjects(mine.data || []);
      setAllProjects(all.data || []);
    } finally { setLoading(false); setRefreshing(false); }
  };

  const renderProject = ({ item }) => {
    const statusColor = STATUS_COLORS[item.status] || '#6B7280';
    const mineralColor = MINERAL_COLORS[item.mineral_type] || '#6B7280';
    const validatedCount = (item.project_stages || []).filter(s => s.status === 'validated').length;

    return (
      <TouchableOpacity style={styles.card} onPress={() => navigation.navigate('ProjectDetail', { projectId: item.id })} activeOpacity={0.8}>
        <View style={styles.cardTop}>
          <View style={[styles.mineralBadge, { backgroundColor: mineralColor + '22' }]}>
            <Text style={[styles.mineralText, { color: mineralColor }]}>{MINERAL_EMOJIS[item.mineral_type] || '🪨'} {item.mineral_type}</Text>
          </View>
          <View style={[styles.statusPill, { backgroundColor: statusColor + '22', borderColor: statusColor + '44' }]}>
            <Text style={[styles.statusText, { color: statusColor }]}>{item.status?.replace(/_/g, ' ').toUpperCase()}</Text>
          </View>
        </View>
        <Text style={styles.projectTitle} numberOfLines={2}>{item.title}</Text>
        <View style={styles.locationRow}>
          <Ionicons name="location-outline" size={12} color={colors.textMuted} />
          <Text style={styles.locationText}>{item.location_name || 'Location TBD'}</Text>
        </View>
        <StageBar stages={item.project_stages || []} />
        <View style={styles.cardFooter}>
          <Text style={styles.stageLabel}>Stage {item.current_stage || 1}/14 · {validatedCount} validated</Text>
          <Ionicons name="chevron-forward" size={14} color={colors.textMuted} />
        </View>
      </TouchableOpacity>
    );
  };

  const data = tab === 'mine' ? myProjects : allProjects;

  return (
    <View style={{ flex: 1, backgroundColor: colors.bg }}>
      <SafeAreaView>
        <View style={styles.header}>
          <View>
            <Text style={styles.headerTitle}>Mining Projects</Text>
            <Text style={styles.headerSub}>Full cycle · Exploration to commercial sale</Text>
          </View>
          <TouchableOpacity style={styles.addBtn} onPress={() => navigation.navigate('ProposeProject')}>
            <Ionicons name="add" size={20} color={colors.bg} />
          </TouchableOpacity>
        </View>
      </SafeAreaView>

      {/* Tabs */}
      <View style={styles.tabRow}>
        {[{ key: 'mine', label: 'My Projects' }, { key: 'all', label: 'Active' }].map(t => (
          <TouchableOpacity key={t.key} style={[styles.tab, tab === t.key && styles.tabActive]} onPress={() => setTab(t.key)}>
            <Text style={[styles.tabText, tab === t.key && styles.tabTextActive]}>{t.label}</Text>
          </TouchableOpacity>
        ))}
      </View>

      {loading ? (
        <View style={{ flex: 1, alignItems: 'center', justifyContent: 'center' }}>
          <ActivityIndicator color={colors.accent} size="large" />
        </View>
      ) : (
        <FlatList
          data={data}
          keyExtractor={i => i.id}
          renderItem={renderProject}
          contentContainerStyle={{ padding: spacing.md, paddingBottom: 80 }}
          refreshControl={<RefreshControl refreshing={refreshing} onRefresh={() => { setRefreshing(true); fetchAll(); }} tintColor={colors.accent} />}
          ListEmptyComponent={
            <View style={{ alignItems: 'center', paddingTop: 60 }}>
              <Text style={{ fontSize: 40, marginBottom: 12 }}>⛏️</Text>
              <Text style={{ color: colors.textMuted, fontWeight: '700', fontSize: 15 }}>No projects yet</Text>
              <TouchableOpacity style={[styles.addBtn, { marginTop: 16, paddingHorizontal: 20, borderRadius: radius.full }]} onPress={() => navigation.navigate('ProposeProject')}>
                <Text style={{ color: colors.bg, fontWeight: '900', fontSize: 13 }}>+ Propose a Project</Text>
              </TouchableOpacity>
            </View>
          }
        />
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  header: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', paddingHorizontal: spacing.md, paddingTop: 16, paddingBottom: 12 },
  headerTitle: { fontSize: 24, fontWeight: '900', color: colors.text },
  headerSub: { fontSize: 11, color: colors.textMuted, marginTop: 2 },
  addBtn: { width: 40, height: 40, borderRadius: 20, backgroundColor: colors.accent, alignItems: 'center', justifyContent: 'center' },
  tabRow: { flexDirection: 'row', marginHorizontal: spacing.md, marginBottom: 12, backgroundColor: colors.bgCard2, borderRadius: radius.md, padding: 3 },
  tab: { flex: 1, paddingVertical: 8, alignItems: 'center', borderRadius: radius.sm },
  tabActive: { backgroundColor: colors.accent },
  tabText: { fontSize: 13, fontWeight: '700', color: colors.textMuted },
  tabTextActive: { color: colors.bg },
  card: { backgroundColor: colors.bgCard, borderRadius: radius.lg, padding: 14, marginBottom: 12, borderWidth: 0.5, borderColor: colors.border },
  cardTop: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 },
  mineralBadge: { paddingHorizontal: 10, paddingVertical: 4, borderRadius: radius.full },
  mineralText: { fontSize: 11, fontWeight: '800' },
  statusPill: { paddingHorizontal: 8, paddingVertical: 3, borderRadius: radius.full, borderWidth: 1 },
  statusText: { fontSize: 9, fontWeight: '800', letterSpacing: 0.5 },
  projectTitle: { fontSize: 14, fontWeight: '800', color: colors.text, marginBottom: 6 },
  locationRow: { flexDirection: 'row', alignItems: 'center', gap: 4 },
  locationText: { fontSize: 11, color: colors.textMuted },
  cardFooter: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', marginTop: 10 },
  stageLabel: { fontSize: 11, color: colors.textMuted, fontWeight: '600' },
});
