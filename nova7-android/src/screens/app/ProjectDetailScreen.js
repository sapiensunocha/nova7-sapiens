import React, { useState, useEffect } from 'react';
import { View, Text, ScrollView, TouchableOpacity, StyleSheet, SafeAreaView, ActivityIndicator, Alert } from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { useNavigation, useRoute } from '@react-navigation/native';
import { colors, spacing, radius } from '../../config/theme';
import { useAuth } from '../../context/AuthContext';
import { MINERAL_COLORS, MINERAL_EMOJIS, STAGE_LABELS, BLOCK_TYPE_LABELS, BLOCK_TYPE_COLORS, verifyChain, validateStage, fetchBlockchain } from '../../services/marketplace';

const STAGE_TYPES_ARR = ['EXPLORATION_TARGET','INITIAL_SURVEY','SAMPLING_DESIGN','FIELD_SAMPLING','CHEMICAL_ANALYSIS','RESOURCE_ESTIMATION','PREFEASIBILITY','ENVIRONMENTAL_IMPACT','PERMITTING','RESERVE_DECLARATION','MINE_PLAN','FIRST_EXTRACTION','PROCESSING','COMMERCIAL_SALE'];
const SUPERUSER_STAGES = [1, 6, 9, 10, 11, 14];

const STATUS_ICON = { locked: '🔒', in_progress: '🔄', pending_validation: '⏳', validated: '✅', rejected: '❌' };
const STATUS_COLOR = { locked: '#374151', in_progress: colors.accent, pending_validation: '#8B5CF6', validated: '#10B981', rejected: '#EF4444' };

export default function ProjectDetailScreen() {
  const navigation = useNavigation();
  const route = useRoute();
  const { supabase, session } = useAuth();
  const { projectId } = route.params;
  const userId = session?.user?.id;

  const [project, setProject] = useState(null);
  const [stages, setStages] = useState([]);
  const [members, setMembers] = useState([]);
  const [blocks, setBlocks] = useState([]);
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState('stages');
  const [chainResult, setChainResult] = useState(null);
  const [isSuperUser, setIsSuperUser] = useState(false);

  useEffect(() => { fetchAll(); checkSuperUser(); }, [projectId]);

  const checkSuperUser = async () => {
    const { data } = await supabase.from('user_profiles_extended').select('role').eq('id', userId).single();
    setIsSuperUser(data?.role === 'superuser');
  };

  const fetchAll = async () => {
    setLoading(true);
    try {
      const [projRes, blocksRes] = await Promise.all([
        supabase.from('mining_projects').select('*, project_stages(*), project_members(*, user_profiles_extended(display_name))').eq('id', projectId).single(),
        fetchBlockchain(projectId),
      ]);
      if (projRes.data) {
        setProject(projRes.data);
        setStages((projRes.data.project_stages || []).sort((a, b) => a.stage_number - b.stage_number));
        setMembers(projRes.data.project_members || []);
      }
      setBlocks(blocksRes.blocks || []);
    } finally { setLoading(false); }
  };

  const handleValidate = async (stage, action) => {
    Alert.alert(action === 'validate' ? 'Validate Stage' : 'Reject Stage', `Are you sure you want to ${action} "${STAGE_LABELS[stage.stage_type]}"?`, [
      { text: 'Cancel', style: 'cancel' },
      { text: action === 'validate' ? '✅ Validate' : '❌ Reject', onPress: async () => {
        const res = await validateStage({ stageId: stage.id, projectId, validatorId: userId, action, notes: '' });
        if (res.success) { Alert.alert('Done', `Stage ${action}d successfully.`); fetchAll(); }
        else Alert.alert('Error', res.error || 'Something went wrong');
      }},
    ]);
  };

  const handleVerifyChain = async () => {
    const res = await verifyChain(projectId);
    setChainResult(res);
    Alert.alert(res.valid ? '✅ Chain Intact' : '❌ Chain Broken', res.message);
  };

  if (loading) return <View style={{ flex: 1, backgroundColor: colors.bg, alignItems: 'center', justifyContent: 'center' }}><ActivityIndicator color={colors.accent} size="large" /></View>;
  if (!project) return <View style={{ flex: 1, backgroundColor: colors.bg, alignItems: 'center', justifyContent: 'center' }}><Text style={{ color: '#EF4444' }}>Project not found</Text></View>;

  const mineralColor = MINERAL_COLORS[project.mineral_type] || '#6B7280';

  return (
    <View style={{ flex: 1, backgroundColor: colors.bg }}>
      <SafeAreaView>
        <View style={styles.header}>
          <TouchableOpacity onPress={() => navigation.goBack()}><Ionicons name="arrow-back" size={22} color={colors.accent} /></TouchableOpacity>
          <View style={{ flex: 1, marginLeft: 12 }}>
            <Text style={styles.headerTitle} numberOfLines={1}>{project.title}</Text>
            <Text style={styles.headerSub}>📍 {project.location_name}</Text>
          </View>
          <View style={[styles.mineralBadge, { backgroundColor: mineralColor + '22' }]}>
            <Text style={[styles.mineralText, { color: mineralColor }]}>{MINERAL_EMOJIS[project.mineral_type]} {project.mineral_type}</Text>
          </View>
        </View>
      </SafeAreaView>

      {/* Tabs */}
      <View style={styles.tabRow}>
        {['stages', 'team', 'chain'].map(t => (
          <TouchableOpacity key={t} style={[styles.tab, tab === t && styles.tabActive]} onPress={() => setTab(t)}>
            <Text style={[styles.tabText, tab === t && styles.tabTextActive]}>{t === 'stages' ? 'Stages' : t === 'team' ? 'Team' : '⛓ Chain'}</Text>
          </TouchableOpacity>
        ))}
      </View>

      <ScrollView contentContainerStyle={{ padding: spacing.md, paddingBottom: 60 }}>
        {/* Stages tab */}
        {tab === 'stages' && stages.map((stage) => {
          const stColor = STATUS_COLOR[stage.status] || '#374151';
          const needsSuperUser = SUPERUSER_STAGES.includes(stage.stage_number);
          const isActive = stage.status === 'in_progress';
          const isPending = stage.status === 'pending_validation';
          const isValidated = stage.status === 'validated';

          return (
            <View key={stage.id} style={[styles.stageCard, { borderLeftColor: stColor, borderLeftWidth: 3 }]}>
              <View style={styles.stageHeader}>
                <View style={[styles.stageNumBadge, { backgroundColor: stColor + '22' }]}>
                  <Text style={[styles.stageNum, { color: stColor }]}>{stage.stage_number}</Text>
                </View>
                <View style={{ flex: 1 }}>
                  <Text style={styles.stageType}>{STAGE_LABELS[stage.stage_type] || stage.stage_type}</Text>
                  {needsSuperUser && <Text style={styles.superBadge}>👤 Superuser required</Text>}
                </View>
                <Text style={{ fontSize: 18 }}>{STATUS_ICON[stage.status] || '❓'}</Text>
              </View>

              {isValidated && stage.blockchain_block_id && (
                <Text style={styles.hashText}>⛓ {stage.blockchain_block_id?.slice(0, 12)}...</Text>
              )}

              {isActive && (
                <View style={styles.stageActions}>
                  <TouchableOpacity style={styles.uploadBtn} onPress={() => Alert.alert('Documents', 'Document upload available via web app at app.xeltis.org/projects/' + projectId)}>
                    <Text style={styles.uploadBtnText}>📎 Upload Documents</Text>
                  </TouchableOpacity>
                  {!needsSuperUser && (
                    <TouchableOpacity style={[styles.uploadBtn, { backgroundColor: '#8B5CF6' + '22', borderColor: '#8B5CF6' }]}
                      onPress={() => Alert.alert('Submit', 'Submit this stage for validation?', [
                        { text: 'Cancel', style: 'cancel' },
                        { text: 'Submit', onPress: async () => {
                          await supabase.from('project_stages').update({ status: 'pending_validation' }).eq('id', stage.id);
                          fetchAll();
                        }},
                      ])}>
                      <Text style={[styles.uploadBtnText, { color: '#8B5CF6' }]}>⏳ Submit for Validation</Text>
                    </TouchableOpacity>
                  )}
                </View>
              )}

              {isPending && isSuperUser && (
                <View style={styles.stageActions}>
                  <TouchableOpacity style={[styles.uploadBtn, { backgroundColor: '#10B981' + '22', borderColor: '#10B981' }]} onPress={() => handleValidate(stage, 'validate')}>
                    <Text style={[styles.uploadBtnText, { color: '#10B981' }]}>✅ Validate</Text>
                  </TouchableOpacity>
                  <TouchableOpacity style={[styles.uploadBtn, { backgroundColor: '#EF4444' + '22', borderColor: '#EF4444' }]} onPress={() => handleValidate(stage, 'reject')}>
                    <Text style={[styles.uploadBtnText, { color: '#EF4444' }]}>❌ Reject</Text>
                  </TouchableOpacity>
                </View>
              )}
            </View>
          );
        })}

        {/* Team tab */}
        {tab === 'team' && (
          <View>
            {members.map(m => (
              <View key={m.id} style={styles.memberRow}>
                <View style={styles.memberAvatar}>
                  <Text style={styles.memberInitial}>{m.user_profiles_extended?.display_name?.[0]?.toUpperCase() || '?'}</Text>
                </View>
                <View style={{ flex: 1 }}>
                  <Text style={styles.memberName}>{m.user_profiles_extended?.display_name || 'Team member'}</Text>
                  <Text style={styles.memberRole}>{m.role}</Text>
                </View>
              </View>
            ))}
          </View>
        )}

        {/* Chain tab */}
        {tab === 'chain' && (
          <View>
            <TouchableOpacity style={styles.verifyBtn} onPress={handleVerifyChain}>
              <Ionicons name="link" size={16} color={colors.accent} />
              <Text style={styles.verifyText}>Verify Chain Integrity</Text>
            </TouchableOpacity>
            {chainResult && (
              <View style={[styles.chainResult, { borderColor: chainResult.valid ? '#10B981' : '#EF4444' }]}>
                <Text style={{ color: chainResult.valid ? '#10B981' : '#EF4444', fontWeight: 'bold', fontSize: 13 }}>{chainResult.message}</Text>
              </View>
            )}
            {blocks.map((block) => {
              const color = BLOCK_TYPE_COLORS[block.block_type] || '#6B7280';
              return (
                <View key={block.id} style={[styles.blockRow, { borderLeftColor: color }]}>
                  <Text style={[styles.blockType, { color }]}>#{block.block_number} · {BLOCK_TYPE_LABELS[block.block_type] || block.block_type}</Text>
                  <Text style={styles.blockTime}>{new Date(block.created_at).toLocaleString()}</Text>
                  <Text style={styles.mono}>{block.block_hash?.slice(0, 20)}...</Text>
                </View>
              );
            })}
            {blocks.length === 0 && <Text style={{ color: colors.textMuted, textAlign: 'center', marginTop: 20 }}>No blockchain events yet</Text>}
          </View>
        )}
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  header: { flexDirection: 'row', alignItems: 'center', paddingHorizontal: spacing.md, paddingTop: 14, paddingBottom: 12 },
  headerTitle: { fontSize: 16, fontWeight: '900', color: colors.text },
  headerSub: { fontSize: 11, color: colors.textMuted, marginTop: 1 },
  mineralBadge: { paddingHorizontal: 10, paddingVertical: 5, borderRadius: radius.full },
  mineralText: { fontSize: 11, fontWeight: '800' },
  tabRow: { flexDirection: 'row', marginHorizontal: spacing.md, marginBottom: 12, backgroundColor: colors.bgCard2, borderRadius: radius.md, padding: 3 },
  tab: { flex: 1, paddingVertical: 8, alignItems: 'center', borderRadius: radius.sm },
  tabActive: { backgroundColor: colors.accent },
  tabText: { fontSize: 12, fontWeight: '700', color: colors.textMuted },
  tabTextActive: { color: colors.bg },
  stageCard: { backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 14, marginBottom: 10, borderWidth: 0.5, borderColor: colors.border },
  stageHeader: { flexDirection: 'row', alignItems: 'center', gap: 10, marginBottom: 6 },
  stageNumBadge: { width: 32, height: 32, borderRadius: 16, alignItems: 'center', justifyContent: 'center' },
  stageNum: { fontSize: 13, fontWeight: '900' },
  stageType: { fontSize: 13, fontWeight: '800', color: colors.text },
  superBadge: { fontSize: 10, color: '#F59E0B', marginTop: 2 },
  hashText: { fontSize: 10, fontFamily: 'monospace', color: '#60A5FA', marginTop: 4 },
  stageActions: { flexDirection: 'row', gap: 8, marginTop: 10 },
  uploadBtn: { flex: 1, paddingVertical: 8, borderRadius: radius.sm, borderWidth: 1, borderColor: colors.border, alignItems: 'center', backgroundColor: colors.bgCard2 },
  uploadBtnText: { fontSize: 11, fontWeight: '700', color: colors.textMuted },
  memberRow: { flexDirection: 'row', alignItems: 'center', gap: 12, backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 12, marginBottom: 8 },
  memberAvatar: { width: 40, height: 40, borderRadius: 20, backgroundColor: colors.accent + '22', alignItems: 'center', justifyContent: 'center' },
  memberInitial: { fontSize: 16, fontWeight: '900', color: colors.accent },
  memberName: { fontSize: 14, fontWeight: '700', color: colors.text },
  memberRole: { fontSize: 11, color: colors.textMuted, textTransform: 'capitalize' },
  verifyBtn: { flexDirection: 'row', alignItems: 'center', gap: 8, backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 12, borderWidth: 1, borderColor: colors.accent + '33', marginBottom: 10 },
  verifyText: { fontSize: 13, fontWeight: '700', color: colors.accent },
  chainResult: { padding: 12, borderRadius: radius.md, borderWidth: 1, marginBottom: 10 },
  blockRow: { backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 12, marginBottom: 8, borderLeftWidth: 3 },
  blockType: { fontSize: 12, fontWeight: '800', marginBottom: 3 },
  blockTime: { fontSize: 10, color: colors.textMuted, marginBottom: 3 },
  mono: { fontSize: 10, fontFamily: 'monospace', color: '#60A5FA' },
});
