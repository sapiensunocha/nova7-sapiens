import React, { useState, useEffect } from 'react';
import { View, Text, ScrollView, TouchableOpacity, StyleSheet, Alert, Modal, TextInput, ActivityIndicator, SafeAreaView } from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { useNavigation, useRoute } from '@react-navigation/native';
import { colors, spacing, radius } from '../../config/theme';
import { useAuth } from '../../context/AuthContext';
import { BLOCK_TYPE_LABELS, BLOCK_TYPE_COLORS, fetchBlockchain, verifyChain, confirmDelivery, raiseDispute, addCheckpoint } from '../../services/marketplace';

const STATUS_COLORS = {
  pending_payment: '#6B7280', escrowed: '#3B82F6', delivery_assigned: '#8B5CF6',
  in_transit: '#F97316', delivered: '#10B981', completed: '#F59E0B',
  disputed: '#EF4444', refunded: '#9CA3AF',
};

export default function OrderTrackingScreen() {
  const navigation = useNavigation();
  const route = useRoute();
  const { supabase, session } = useAuth();
  const { orderId } = route.params;
  const userId = session?.user?.id;

  const [order, setOrder] = useState(null);
  const [contract, setContract] = useState(null);
  const [blocks, setBlocks] = useState([]);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [chainResult, setChainResult] = useState(null);
  const [disputeModal, setDisputeModal] = useState(false);
  const [cpModal, setCpModal] = useState(false);
  const [disputeReason, setDisputeReason] = useState('');
  const [cpNotes, setCpNotes] = useState('');
  const [actionLoading, setActionLoading] = useState(false);

  useEffect(() => { fetchAll(); }, [orderId]);

  const fetchAll = async () => {
    setLoading(true);
    try {
      const [orderRes, blocksRes] = await Promise.all([
        supabase.from('marketplace_orders').select('*, marketplace_listings(title, mineral_type, unit), marketplace_contracts(*)').eq('id', orderId).single(),
        fetchBlockchain(orderId),
      ]);
      if (orderRes.data) { setOrder(orderRes.data); setContract(orderRes.data.marketplace_contracts); }
      setBlocks(blocksRes.blocks || []);
    } catch (e) { console.warn(e); }
    finally { setLoading(false); }
  };

  const handleVerify = async () => {
    setVerifying(true);
    const res = await verifyChain(orderId);
    setChainResult(res);
    setVerifying(false);
    Alert.alert(res.valid ? '✅ Chain Intact' : '❌ Chain Broken', res.message);
  };

  const handleConfirmDelivery = async () => {
    Alert.alert('Confirm Receipt', 'Funds will be released to the seller. Continue?', [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Confirm', onPress: async () => {
        setActionLoading(true);
        await confirmDelivery(orderId, userId);
        await fetchAll();
        setActionLoading(false);
      }},
    ]);
  };

  const handleDispute = async () => {
    setActionLoading(true);
    await raiseDispute(orderId, disputeReason, userId);
    setDisputeModal(false);
    await fetchAll();
    setActionLoading(false);
  };

  const handleCheckpoint = async () => {
    setActionLoading(true);
    await addCheckpoint({ orderId, notes: cpNotes, providerId: userId });
    setCpModal(false);
    await fetchAll();
    setActionLoading(false);
  };

  if (loading) return <View style={[styles.center, { backgroundColor: colors.bg }]}><ActivityIndicator color={colors.accent} size="large" /></View>;
  if (!order) return <View style={[styles.center, { backgroundColor: colors.bg }]}><Text style={{ color: '#EF4444', fontWeight: 'bold' }}>Order not found</Text></View>;

  const isBuyer    = userId === order.buyer_id;
  const isProvider = userId === order.delivery_provider_id;
  const statusColor = STATUS_COLORS[order.status] || '#6B7280';

  return (
    <View style={{ flex: 1, backgroundColor: colors.bg }}>
      <SafeAreaView>
        <View style={styles.header}>
          <TouchableOpacity onPress={() => navigation.goBack()}>
            <Ionicons name="arrow-back" size={22} color={colors.accent} />
          </TouchableOpacity>
          <Text style={styles.headerTitle}>Order Tracking</Text>
          <View style={[styles.statusPill, { backgroundColor: statusColor + '22', borderColor: statusColor + '66' }]}>
            <Text style={[styles.statusText, { color: statusColor }]}>{order.status?.replace(/_/g, ' ').toUpperCase()}</Text>
          </View>
        </View>
      </SafeAreaView>

      <ScrollView contentContainerStyle={{ padding: spacing.md, paddingBottom: 60 }}>
        {/* Order summary */}
        <View style={styles.card}>
          <Text style={styles.sectionLabel}>ORDER SUMMARY</Text>
          <Text style={styles.listingTitle}>{order.marketplace_listings?.title}</Text>
          <Text style={styles.subText}>{order.quantity} {order.marketplace_listings?.unit} · {order.marketplace_listings?.mineral_type}</Text>
          <Text style={styles.price}>${parseFloat(order.total_price || 0).toLocaleString()}</Text>
          <Text style={styles.transport}>Transport allocated: ${parseFloat(order.transport_allocation || 0).toFixed(2)}</Text>
        </View>

        {/* Smart contract */}
        <View style={[styles.card, { borderColor: '#3B82F6' + '44' }]}>
          <Text style={[styles.sectionLabel, { color: '#3B82F6' }]}>🔐 SMART CONTRACT</Text>
          <View style={styles.row}><Text style={styles.rowLabel}>Contract ID</Text><Text style={styles.mono}>{contract?.id?.slice(0, 8)}...</Text></View>
          <View style={styles.row}><Text style={styles.rowLabel}>Escrow</Text><Text style={styles.rowValue}>${parseFloat(contract?.escrow_amount || 0).toLocaleString()}</Text></View>
          <View style={styles.row}><Text style={styles.rowLabel}>Auto-release</Text><Text style={styles.rowValue}>{contract?.auto_release_at ? new Date(contract.auto_release_at).toLocaleDateString() : '—'}</Text></View>
          <View style={styles.row}><Text style={styles.rowLabel}>Status</Text>
            <Text style={{ fontWeight: 'bold', color: contract?.status === 'completed' ? '#10B981' : contract?.status === 'disputed' ? '#EF4444' : colors.accent }}>
              {contract?.status?.toUpperCase()}
            </Text>
          </View>
          <Text style={styles.hashLabel}>Terms hash</Text>
          <Text style={styles.mono}>{contract?.terms_hash?.slice(0, 28)}...</Text>
        </View>

        {/* Chain verify */}
        <TouchableOpacity style={styles.verifyBtn} onPress={handleVerify} disabled={verifying}>
          <Ionicons name="link" size={16} color={colors.accent} />
          <Text style={styles.verifyText}>{verifying ? 'Verifying...' : '⛓ Verify Blockchain Integrity'}</Text>
        </TouchableOpacity>
        {chainResult && (
          <View style={[styles.chainResult, { borderColor: chainResult.valid ? '#10B981' : '#EF4444' }]}>
            <Text style={{ color: chainResult.valid ? '#10B981' : '#EF4444', fontWeight: 'bold', fontSize: 13 }}>{chainResult.message}</Text>
          </View>
        )}

        {/* Blockchain timeline */}
        <Text style={[styles.sectionLabel, { marginTop: spacing.lg }]}>⛓ BLOCKCHAIN LEDGER — {blocks.length} BLOCKS</Text>
        {blocks.map((block, i) => {
          const color = BLOCK_TYPE_COLORS[block.block_type] || '#6B7280';
          const label = BLOCK_TYPE_LABELS[block.block_type] || block.block_type;
          return (
            <View key={block.id} style={[styles.blockRow, { borderLeftColor: color }]}>
              <View style={[styles.blockBadge, { backgroundColor: color + '22', borderColor: color }]}>
                <Text style={[styles.blockNum, { color }]}>#{block.block_number}</Text>
              </View>
              <View style={{ flex: 1 }}>
                <Text style={[styles.blockType, { color }]}>{label}</Text>
                <Text style={styles.blockTime}>{new Date(block.created_at).toLocaleString()}</Text>
                <Text style={styles.mono}>{block.block_hash?.slice(0, 18)}...</Text>
                {block.data_json && Object.entries(block.data_json).filter(([k]) => !['order_id', 'listing_id'].includes(k)).slice(0, 2).map(([k, v]) => (
                  <Text key={k} style={styles.dataText}>{k}: {String(v).slice(0, 30)}</Text>
                ))}
              </View>
            </View>
          );
        })}

        {/* Actions */}
        {isBuyer && order.status === 'delivered' && (
          <View style={{ marginTop: spacing.lg, gap: 10 }}>
            <TouchableOpacity style={[styles.actionBtn, { backgroundColor: '#10B981' }]} onPress={handleConfirmDelivery} disabled={actionLoading}>
              <Text style={styles.actionBtnText}>✅ Confirm Receipt & Release Funds</Text>
            </TouchableOpacity>
            <TouchableOpacity style={[styles.actionBtn, { backgroundColor: '#EF4444' + '22', borderWidth: 1, borderColor: '#EF4444' + '66' }]} onPress={() => setDisputeModal(true)}>
              <Text style={[styles.actionBtnText, { color: '#EF4444' }]}>⚠️ Raise Dispute</Text>
            </TouchableOpacity>
          </View>
        )}
        {isProvider && ['delivery_assigned', 'in_transit'].includes(order.status) && (
          <TouchableOpacity style={[styles.actionBtn, { backgroundColor: '#F97316', marginTop: spacing.lg }]} onPress={() => setCpModal(true)}>
            <Text style={styles.actionBtnText}>📍 Add Delivery Checkpoint</Text>
          </TouchableOpacity>
        )}
      </ScrollView>

      {/* Dispute modal */}
      <Modal visible={disputeModal} transparent animationType="slide">
        <TouchableOpacity style={styles.modalBg} onPress={() => setDisputeModal(false)} />
        <View style={styles.modalSheet}>
          <Text style={[styles.modalTitle, { color: '#EF4444' }]}>Raise Dispute</Text>
          <TextInput value={disputeReason} onChangeText={setDisputeReason} multiline numberOfLines={4}
            placeholder="Describe the issue..." placeholderTextColor={colors.textMuted}
            style={styles.textArea} />
          <View style={{ flexDirection: 'row', gap: 10, marginTop: 12 }}>
            <TouchableOpacity style={[styles.modalBtn, { flex: 1, backgroundColor: colors.bgCard2 }]} onPress={() => setDisputeModal(false)}>
              <Text style={{ color: colors.textMuted, fontWeight: 'bold' }}>Cancel</Text>
            </TouchableOpacity>
            <TouchableOpacity style={[styles.modalBtn, { flex: 1, backgroundColor: '#EF4444' }]} onPress={handleDispute} disabled={actionLoading}>
              <Text style={{ color: '#fff', fontWeight: 'bold' }}>{actionLoading ? '...' : 'Submit'}</Text>
            </TouchableOpacity>
          </View>
        </View>
      </Modal>

      {/* Checkpoint modal */}
      <Modal visible={cpModal} transparent animationType="slide">
        <TouchableOpacity style={styles.modalBg} onPress={() => setCpModal(false)} />
        <View style={styles.modalSheet}>
          <Text style={[styles.modalTitle, { color: '#F97316' }]}>Add Checkpoint</Text>
          <TextInput value={cpNotes} onChangeText={setCpNotes} multiline numberOfLines={3}
            placeholder="Current location and status..." placeholderTextColor={colors.textMuted}
            style={styles.textArea} />
          <TouchableOpacity style={[styles.modalBtn, { backgroundColor: '#F97316', marginTop: 12 }]} onPress={handleCheckpoint} disabled={actionLoading}>
            <Text style={{ color: '#fff', fontWeight: 'bold', textAlign: 'center' }}>{actionLoading ? '...' : '📍 Add Checkpoint'}</Text>
          </TouchableOpacity>
        </View>
      </Modal>
    </View>
  );
}

const styles = StyleSheet.create({
  center: { flex: 1, alignItems: 'center', justifyContent: 'center' },
  header: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingHorizontal: spacing.md, paddingVertical: 14 },
  headerTitle: { flex: 1, fontSize: 18, fontWeight: '900', color: colors.text },
  statusPill: { paddingHorizontal: 10, paddingVertical: 4, borderRadius: radius.full, borderWidth: 1 },
  statusText: { fontSize: 9, fontWeight: '800', letterSpacing: 0.5 },
  card: { backgroundColor: colors.bgCard, borderRadius: radius.lg, padding: 16, marginBottom: 12, borderWidth: 1, borderColor: colors.border },
  sectionLabel: { fontSize: 10, fontWeight: '700', color: colors.textMuted, letterSpacing: 1.5, marginBottom: 10 },
  listingTitle: { fontSize: 15, fontWeight: '800', color: colors.text, marginBottom: 4 },
  subText: { fontSize: 12, color: colors.textMuted, marginBottom: 6 },
  price: { fontSize: 24, fontWeight: '900', color: colors.accent },
  transport: { fontSize: 11, color: colors.textMuted, marginTop: 4 },
  row: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', paddingVertical: 5 },
  rowLabel: { fontSize: 12, color: colors.textMuted },
  rowValue: { fontSize: 12, fontWeight: '700', color: colors.text },
  mono: { fontSize: 10, fontFamily: 'monospace', color: '#60A5FA', marginTop: 2 },
  hashLabel: { fontSize: 10, color: colors.textMuted, marginTop: 8 },
  verifyBtn: { flexDirection: 'row', alignItems: 'center', gap: 8, backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 12, borderWidth: 1, borderColor: colors.accent + '33', marginBottom: 10 },
  verifyText: { fontSize: 13, fontWeight: '700', color: colors.accent },
  chainResult: { padding: 12, borderRadius: radius.md, borderWidth: 1, marginBottom: 10 },
  blockRow: { flexDirection: 'row', gap: 10, marginBottom: 10, backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 12, borderLeftWidth: 3 },
  blockBadge: { width: 36, height: 36, borderRadius: 18, alignItems: 'center', justifyContent: 'center', borderWidth: 1.5, flexShrink: 0 },
  blockNum: { fontSize: 9, fontWeight: '900' },
  blockType: { fontSize: 12, fontWeight: '800', marginBottom: 2 },
  blockTime: { fontSize: 10, color: colors.textMuted, marginBottom: 2 },
  dataText: { fontSize: 10, color: colors.textMuted },
  actionBtn: { borderRadius: radius.md, paddingVertical: 14, alignItems: 'center' },
  actionBtnText: { fontSize: 14, fontWeight: '900', color: '#fff' },
  modalBg: { ...StyleSheet.absoluteFillObject, backgroundColor: 'rgba(0,0,0,0.7)' },
  modalSheet: { position: 'absolute', bottom: 0, left: 0, right: 0, backgroundColor: '#111', borderTopLeftRadius: 20, borderTopRightRadius: 20, padding: 20, paddingBottom: 40 },
  modalTitle: { fontSize: 16, fontWeight: '900', marginBottom: 12 },
  textArea: { backgroundColor: colors.bgCard2, borderRadius: radius.md, padding: 12, color: colors.text, borderWidth: 1, borderColor: colors.border, minHeight: 80, textAlignVertical: 'top' },
  modalBtn: { borderRadius: radius.md, paddingVertical: 12, alignItems: 'center' },
});
