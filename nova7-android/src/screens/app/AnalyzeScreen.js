import React, { useState } from 'react';
import {
  View, Text, ScrollView, TouchableOpacity, StyleSheet,
  TextInput, Modal, ActivityIndicator, Alert, SafeAreaView, KeyboardAvoidingView, Platform,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { LinearGradient } from 'expo-linear-gradient';
import { useNavigation } from '@react-navigation/native';
import { colors, spacing, radius } from '../../config/theme';
import { ENGINES } from '../../services/api';
import { useAuth } from '../../context/AuthContext';

export default function AnalyzeScreen() {
  const navigation = useNavigation();
  const { session, supabase } = useAuth();
  const [selected, setSelected]   = useState(null);
  const [lat, setLat]             = useState('');
  const [lng, setLng]             = useState('');
  const [params, setParams]       = useState({});
  const [loading, setLoading]     = useState(false);
  const [modalOpen, setModalOpen] = useState(false);

  const openEngine = (engine) => {
    setSelected(engine);
    setLat('');
    setLng('');
    setParams({});
    setModalOpen(true);
  };

  const runAnalysis = async () => {
    const latN = parseFloat(lat);
    const lngN = parseFloat(lng);
    if (isNaN(latN) || isNaN(lngN))
      return Alert.alert('Invalid coordinates', 'Enter valid latitude and longitude.');
    if (latN < -90 || latN > 90)
      return Alert.alert('Invalid latitude', 'Must be between -90 and 90.');
    if (lngN < -180 || lngN > 180)
      return Alert.alert('Invalid longitude', 'Must be between -180 and 180.');

    setLoading(true);
    try {
      const resp = await selected.call(latN, lngN, params);

      // Persist scan to Supabase so Dashboard/Reports see it
      if (supabase && session) {
        supabase.from('user_scans').insert({
          user_id: session.user.id,
          engine:  selected.id,
          lat:     latN,
          lng:     lngN,
          target_mineral: params.mineral || null,
          scan_type:      selected.id.toLowerCase(),
          result_data:    resp.data,
        }).then(() => {});
      }

      setLoading(false);
      setModalOpen(false);
      navigation.navigate('Result', {
        engine: selected,
        lat: latN,
        lng: lngN,
        data: resp.data,
      });
    } catch (err) {
      setLoading(false);
      Alert.alert('Analysis failed', err.response?.data?.error || err.message || 'Server error. Try again.');
    }
  };

  return (
    <View style={{ flex: 1, backgroundColor: colors.bg }}>
      <SafeAreaView>
        <View style={styles.header}>
          <View>
            <Text style={styles.headerTitle}>Analyze</Text>
            <Text style={styles.headerSub}>8 intelligence engines</Text>
          </View>
          <View style={styles.badge}>
            <Ionicons name="flash" size={14} color={colors.accent} />
            <Text style={styles.badgeText}>AI-Powered</Text>
          </View>
        </View>
      </SafeAreaView>

      <ScrollView contentContainerStyle={styles.grid} showsVerticalScrollIndicator={false}>
        {ENGINES.map(eng => (
          <TouchableOpacity
            key={eng.id}
            style={[styles.card, { borderTopColor: eng.accentColor }]}
            onPress={() => openEngine(eng)}
            activeOpacity={0.8}
          >
            <LinearGradient
              colors={[eng.bgColor, 'transparent']}
              style={StyleSheet.absoluteFill}
              start={{ x: 0, y: 0 }} end={{ x: 1, y: 1 }}
            />
            <Text style={styles.cardIcon}>{eng.icon}</Text>
            <Text style={[styles.cardTitle, { color: eng.accentColor }]}>{eng.title}</Text>
            <Text style={styles.cardSub}>{eng.sub}</Text>
            <View style={[styles.runBtn, { backgroundColor: eng.accentColor + '22', borderColor: eng.accentColor + '55' }]}>
              <Text style={[styles.runBtnText, { color: eng.accentColor }]}>RUN →</Text>
            </View>
          </TouchableOpacity>
        ))}

        <View style={{ height: 32 }} />
      </ScrollView>

      {/* Analysis Modal */}
      <Modal visible={modalOpen} transparent animationType="slide" onRequestClose={() => !loading && setModalOpen(false)}>
        <TouchableOpacity
          style={styles.modalBg}
          activeOpacity={1}
          onPress={() => !loading && setModalOpen(false)}
        />
        <KeyboardAvoidingView
          behavior={Platform.OS === 'ios' ? 'padding' : undefined}
          style={styles.sheetWrapper}
        >
          <View style={styles.sheet}>
            <View style={styles.sheetHandle} />

            {selected && (
              <>
                <View style={styles.sheetHeader}>
                  <Text style={styles.sheetIcon}>{selected.icon}</Text>
                  <View style={{ flex: 1 }}>
                    <Text style={[styles.sheetTitle, { color: selected.accentColor }]}>{selected.title}</Text>
                    <Text style={styles.sheetSub}>{selected.sub}</Text>
                  </View>
                </View>

                <View style={styles.coordRow}>
                  <View style={[styles.coordField, { flex: 1, marginRight: 8 }]}>
                    <Text style={styles.fieldLabel}>LATITUDE</Text>
                    <TextInput
                      style={styles.fieldInput}
                      placeholder="-2.5401"
                      placeholderTextColor={colors.textMuted}
                      value={lat}
                      onChangeText={setLat}
                      keyboardType="decimal-pad"
                    />
                  </View>
                  <View style={[styles.coordField, { flex: 1 }]}>
                    <Text style={styles.fieldLabel}>LONGITUDE</Text>
                    <TextInput
                      style={styles.fieldInput}
                      placeholder="28.8547"
                      placeholderTextColor={colors.textMuted}
                      value={lng}
                      onChangeText={setLng}
                      keyboardType="decimal-pad"
                    />
                  </View>
                </View>

                {/* Engine-specific params */}
                {selected.fields.map(f => (
                  f.options ? (
                    <View key={f.key} style={{ marginBottom: spacing.md }}>
                      <Text style={styles.fieldLabel}>{f.label}</Text>
                      <ScrollView horizontal showsHorizontalScrollIndicator={false}>
                        <View style={{ flexDirection: 'row', gap: 8 }}>
                          {f.options.map(opt => (
                            <TouchableOpacity
                              key={opt}
                              style={[
                                styles.optChip,
                                (params[f.key] || f.placeholder) === opt && { backgroundColor: selected.accentColor, borderColor: selected.accentColor },
                              ]}
                              onPress={() => setParams(p => ({ ...p, [f.key]: opt }))}
                            >
                              <Text style={[
                                styles.optChipText,
                                (params[f.key] || f.placeholder) === opt && { color: colors.bg },
                              ]}>
                                {opt}
                              </Text>
                            </TouchableOpacity>
                          ))}
                        </View>
                      </ScrollView>
                    </View>
                  ) : (
                    <View key={f.key} style={{ marginBottom: spacing.md }}>
                      <Text style={styles.fieldLabel}>{f.label}</Text>
                      <TextInput
                        style={styles.fieldInput}
                        placeholder={f.placeholder}
                        placeholderTextColor={colors.textMuted}
                        value={params[f.key] || ''}
                        onChangeText={v => setParams(p => ({ ...p, [f.key]: v }))}
                      />
                    </View>
                  )
                ))}

                <TouchableOpacity
                  style={[styles.goBtn, { backgroundColor: selected.accentColor }, loading && { opacity: 0.6 }]}
                  onPress={runAnalysis}
                  disabled={loading}
                  activeOpacity={0.85}
                >
                  {loading
                    ? <><ActivityIndicator color={colors.bg} /><Text style={styles.goBtnText}>  Analyzing (up to 60s)...</Text></>
                    : <><Ionicons name="flash" size={18} color={colors.bg} /><Text style={styles.goBtnText}>  RUN ANALYSIS</Text></>
                  }
                </TouchableOpacity>
              </>
            )}
          </View>
        </KeyboardAvoidingView>
      </Modal>
    </View>
  );
}

const styles = StyleSheet.create({
  header: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between',
    paddingHorizontal: spacing.md, paddingTop: 16, paddingBottom: 12,
  },
  headerTitle: { fontSize: 26, fontWeight: '900', color: colors.text },
  headerSub:   { fontSize: 13, color: colors.textMuted, marginTop: 2 },
  badge: {
    flexDirection: 'row', alignItems: 'center', gap: 5,
    backgroundColor: colors.bgCard2, borderRadius: radius.full,
    paddingHorizontal: 12, paddingVertical: 6,
    borderWidth: 0.5, borderColor: colors.border,
  },
  badgeText: { fontSize: 12, color: colors.accent, fontWeight: '700' },
  grid: {
    flexDirection: 'row', flexWrap: 'wrap',
    paddingHorizontal: 10, paddingTop: 8,
    gap: 10,
  },
  card: {
    width: '47%', backgroundColor: colors.bgCard,
    borderRadius: radius.lg, padding: 16, overflow: 'hidden',
    borderTopWidth: 2, borderColor: colors.border,
    borderWidth: 0.5,
    minHeight: 160,
    justifyContent: 'space-between',
  },
  cardIcon:  { fontSize: 28, marginBottom: 8 },
  cardTitle: { fontSize: 14, fontWeight: '800', marginBottom: 4 },
  cardSub:   { fontSize: 11, color: colors.textMuted, lineHeight: 16, flex: 1 },
  runBtn:    {
    marginTop: 12, paddingVertical: 6,
    borderRadius: radius.sm, borderWidth: 1,
    alignItems: 'center',
  },
  runBtnText: { fontSize: 12, fontWeight: '800', letterSpacing: 0.5 },
  modalBg:    { ...StyleSheet.absoluteFillObject, backgroundColor: 'rgba(0,0,0,0.6)' },
  sheetWrapper: { position: 'absolute', bottom: 0, left: 0, right: 0 },
  sheet: {
    backgroundColor: colors.bgCard,
    borderTopLeftRadius: radius.xl, borderTopRightRadius: radius.xl,
    paddingHorizontal: spacing.md, paddingBottom: 40, paddingTop: 12,
    borderTopWidth: 0.5, borderColor: colors.border,
  },
  sheetHandle: { width: 40, height: 4, borderRadius: 2, backgroundColor: colors.border, alignSelf: 'center', marginBottom: 20 },
  sheetHeader: { flexDirection: 'row', alignItems: 'center', gap: 12, marginBottom: 20 },
  sheetIcon:   { fontSize: 32 },
  sheetTitle:  { fontSize: 18, fontWeight: '800' },
  sheetSub:    { fontSize: 12, color: colors.textMuted, marginTop: 2 },
  coordRow:    { flexDirection: 'row', marginBottom: spacing.md },
  coordField:  {},
  fieldLabel:  { fontSize: 11, fontWeight: '700', color: colors.textMuted, letterSpacing: 1.5, marginBottom: 6 },
  fieldInput:  {
    backgroundColor: colors.bgCard2, borderRadius: radius.md,
    borderWidth: 1, borderColor: colors.border,
    padding: 12, color: colors.text, fontSize: 15,
  },
  optChip:     {
    paddingHorizontal: 14, paddingVertical: 8,
    borderRadius: radius.full, borderWidth: 1,
    backgroundColor: colors.bgCard2, borderColor: colors.border,
  },
  optChipText: { fontSize: 12, fontWeight: '700', color: colors.textSub },
  goBtn: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'center',
    borderRadius: radius.md, height: 54, marginTop: spacing.sm,
  },
  goBtnText: { fontSize: 15, fontWeight: '800', color: colors.bg, letterSpacing: 1 },
});
