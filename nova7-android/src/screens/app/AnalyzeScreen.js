import React, { useState, useRef, useEffect } from 'react';
import {
  View, Text, ScrollView, TouchableOpacity, StyleSheet,
  TextInput, Modal, Alert, SafeAreaView, KeyboardAvoidingView,
  Platform, Animated, Easing,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { LinearGradient } from 'expo-linear-gradient';
import { useNavigation } from '@react-navigation/native';
import { colors, spacing, radius } from '../../config/theme';
import { ENGINES } from '../../services/api';
import { useAuth } from '../../context/AuthContext';
import ScanningOverlay from '../../components/ScanningOverlay';

function EngineCard({ eng, onPress, index }) {
  const fadeAnim = useRef(new Animated.Value(0)).current;
  const slideAnim = useRef(new Animated.Value(24)).current;
  const scaleAnim = useRef(new Animated.Value(0.94)).current;

  useEffect(() => {
    Animated.parallel([
      Animated.timing(fadeAnim,  { toValue: 1, duration: 400, delay: index * 60, easing: Easing.out(Easing.quad), useNativeDriver: true }),
      Animated.timing(slideAnim, { toValue: 0, duration: 400, delay: index * 60, easing: Easing.out(Easing.quad), useNativeDriver: true }),
      Animated.timing(scaleAnim, { toValue: 1, duration: 400, delay: index * 60, easing: Easing.out(Easing.back(1.2)), useNativeDriver: true }),
    ]).start();
  }, []);

  const pressScale = useRef(new Animated.Value(1)).current;
  const onPressIn  = () => Animated.spring(pressScale, { toValue: 0.96, useNativeDriver: true, speed: 30 }).start();
  const onPressOut = () => Animated.spring(pressScale, { toValue: 1,    useNativeDriver: true, speed: 30 }).start();

  return (
    <Animated.View style={{
      opacity: fadeAnim,
      transform: [{ translateY: slideAnim }, { scale: scaleAnim }],
      width: '47%',
    }}>
      <TouchableOpacity
        onPress={onPress}
        onPressIn={onPressIn}
        onPressOut={onPressOut}
        activeOpacity={1}
      >
        <Animated.View style={[styles.card, { borderTopColor: eng.accentColor, transform: [{ scale: pressScale }] }]}>
          <LinearGradient
            colors={[eng.bgColor, 'transparent']}
            style={StyleSheet.absoluteFill}
            start={{ x: 0, y: 0 }} end={{ x: 1, y: 1 }}
          />
          <Text style={styles.cardIcon}>{eng.icon}</Text>
          <Text style={[styles.cardTitle, { color: eng.accentColor }]}>{eng.title}</Text>
          <Text style={styles.cardSub}>{eng.sub}</Text>
          <View style={[styles.runBtn, { backgroundColor: eng.accentColor + '22', borderColor: eng.accentColor + '55' }]}>
            <Text style={[styles.runBtnText, { color: eng.accentColor }]}>RUN ANALYSIS →</Text>
          </View>
        </Animated.View>
      </TouchableOpacity>
    </Animated.View>
  );
}

export default function AnalyzeScreen() {
  const navigation = useNavigation();
  const { session, supabase } = useAuth();
  const [selected, setSelected]   = useState(null);
  const [lat, setLat]             = useState('');
  const [lng, setLng]             = useState('');
  const [params, setParams]       = useState({});
  const [scanning, setScanning]   = useState(false);
  const [modalOpen, setModalOpen] = useState(false);

  const headerFade  = useRef(new Animated.Value(0)).current;
  const headerSlide = useRef(new Animated.Value(-20)).current;
  useEffect(() => {
    Animated.parallel([
      Animated.timing(headerFade,  { toValue: 1, duration: 600, useNativeDriver: true }),
      Animated.timing(headerSlide, { toValue: 0, duration: 600, easing: Easing.out(Easing.quad), useNativeDriver: true }),
    ]).start();
  }, []);

  const openEngine = (engine) => {
    setSelected(engine);
    setLat(''); setLng(''); setParams({});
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

    setModalOpen(false);
    setScanning(true);
    try {
      const resp = await selected.call(latN, lngN, params);

      if (supabase && session) {
        supabase.from('user_scans').insert({
          user_id:        session.user.id,
          engine:         selected.id,
          lat:            latN,
          lng:            lngN,
          target_mineral: params.mineral || null,
          scan_type:      selected.id.toLowerCase(),
          result_data:    resp.data,
        }).then(() => {});
      }

      setScanning(false);
      navigation.navigate('Result', { engine: selected, lat: latN, lng: lngN, data: resp.data });
    } catch (err) {
      setScanning(false);
      Alert.alert('Analysis failed', err.response?.data?.error || err.message || 'Server error. Try again.');
    }
  };

  return (
    <View style={{ flex: 1, backgroundColor: colors.bg }}>
      {/* Scanning overlay shows background process */}
      <ScanningOverlay
        visible={scanning}
        engine={selected}
        lat={parseFloat(lat)}
        lng={parseFloat(lng)}
      />

      <SafeAreaView>
        <Animated.View style={[styles.header, { opacity: headerFade, transform: [{ translateY: headerSlide }] }]}>
          <View>
            <Text style={styles.headerTitle}>Intelligence Hub</Text>
            <Text style={styles.headerSub}>{ENGINES.length} AI-powered earth engines</Text>
          </View>
          <View style={styles.badge}>
            <View style={styles.liveDot} />
            <Text style={styles.badgeText}>Groq + EE Live</Text>
          </View>
        </Animated.View>
      </SafeAreaView>

      <ScrollView contentContainerStyle={styles.grid} showsVerticalScrollIndicator={false}>
        {ENGINES.map((eng, i) => (
          <EngineCard key={eng.id} eng={eng} index={i} onPress={() => openEngine(eng)} />
        ))}
        <View style={{ height: 32 }} />
      </ScrollView>

      {/* Engine config bottom sheet */}
      <Modal visible={modalOpen} transparent animationType="slide" onRequestClose={() => setModalOpen(false)}>
        <TouchableOpacity style={styles.modalBg} activeOpacity={1} onPress={() => setModalOpen(false)} />
        <KeyboardAvoidingView behavior={Platform.OS === 'ios' ? 'padding' : undefined} style={styles.sheetWrapper}>
          <View style={[styles.sheet, selected && { borderTopColor: selected.accentColor + '55' }]}>
            <View style={styles.sheetHandle} />

            {selected && (
              <>
                <View style={styles.sheetHeader}>
                  <View style={[styles.iconCircle, { backgroundColor: selected.bgColor }]}>
                    <Text style={{ fontSize: 28 }}>{selected.icon}</Text>
                  </View>
                  <View style={{ flex: 1 }}>
                    <Text style={[styles.sheetTitle, { color: selected.accentColor }]}>{selected.title}</Text>
                    <Text style={styles.sheetSub}>{selected.sub}</Text>
                  </View>
                </View>

                <Text style={styles.fieldLabel}>COORDINATES</Text>
                <View style={styles.coordRow}>
                  <View style={[styles.coordField, { flex: 1, marginRight: 8 }]}>
                    <Text style={styles.coordHint}>LATITUDE</Text>
                    <TextInput
                      style={[styles.fieldInput, { borderColor: selected.accentColor + '33' }]}
                      placeholder="-2.5401"
                      placeholderTextColor={colors.textMuted}
                      value={lat}
                      onChangeText={setLat}
                      keyboardType="decimal-pad"
                    />
                  </View>
                  <View style={[styles.coordField, { flex: 1 }]}>
                    <Text style={styles.coordHint}>LONGITUDE</Text>
                    <TextInput
                      style={[styles.fieldInput, { borderColor: selected.accentColor + '33' }]}
                      placeholder="28.8547"
                      placeholderTextColor={colors.textMuted}
                      value={lng}
                      onChangeText={setLng}
                      keyboardType="decimal-pad"
                    />
                  </View>
                </View>

                {selected.fields.map(f => (
                  f.options ? (
                    <View key={f.key} style={{ marginBottom: spacing.md }}>
                      <Text style={styles.fieldLabel}>{f.label.toUpperCase()}</Text>
                      <ScrollView horizontal showsHorizontalScrollIndicator={false}>
                        <View style={{ flexDirection: 'row', gap: 8 }}>
                          {f.options.map(opt => {
                            const active = (params[f.key] || f.placeholder) === opt;
                            return (
                              <TouchableOpacity
                                key={opt}
                                style={[styles.optChip, active && { backgroundColor: selected.accentColor, borderColor: selected.accentColor }]}
                                onPress={() => setParams(p => ({ ...p, [f.key]: opt }))}
                              >
                                <Text style={[styles.optChipText, active && { color: colors.bg }]}>{opt}</Text>
                              </TouchableOpacity>
                            );
                          })}
                        </View>
                      </ScrollView>
                    </View>
                  ) : (
                    <View key={f.key} style={{ marginBottom: spacing.md }}>
                      <Text style={styles.fieldLabel}>{f.label.toUpperCase()}</Text>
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
                  style={[styles.goBtn, { backgroundColor: selected.accentColor }]}
                  onPress={runAnalysis}
                  activeOpacity={0.85}
                >
                  <Ionicons name="flash" size={18} color={colors.bg} />
                  <Text style={styles.goBtnText}>RUN ANALYSIS</Text>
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
    flexDirection: 'row', alignItems: 'center', gap: 6,
    backgroundColor: colors.bgCard2, borderRadius: radius.full,
    paddingHorizontal: 12, paddingVertical: 6,
    borderWidth: 0.5, borderColor: colors.border,
  },
  liveDot:  { width: 6, height: 6, borderRadius: 3, backgroundColor: '#10B981' },
  badgeText: { fontSize: 11, color: '#10B981', fontWeight: '700' },
  grid: {
    flexDirection: 'row', flexWrap: 'wrap',
    paddingHorizontal: 10, paddingTop: 8, gap: 10,
  },
  card: {
    backgroundColor: colors.bgCard,
    borderRadius: radius.lg, padding: 16, overflow: 'hidden',
    borderTopWidth: 2, borderColor: colors.border, borderWidth: 0.5,
    minHeight: 160, justifyContent: 'space-between',
  },
  cardIcon:  { fontSize: 28, marginBottom: 8 },
  cardTitle: { fontSize: 14, fontWeight: '800', marginBottom: 4 },
  cardSub:   { fontSize: 11, color: colors.textMuted, lineHeight: 16, flex: 1 },
  runBtn:    { marginTop: 12, paddingVertical: 7, borderRadius: radius.sm, borderWidth: 1, alignItems: 'center' },
  runBtnText: { fontSize: 11, fontWeight: '800', letterSpacing: 0.8 },

  modalBg:      { ...StyleSheet.absoluteFillObject, backgroundColor: 'rgba(0,0,0,0.65)' },
  sheetWrapper: { position: 'absolute', bottom: 0, left: 0, right: 0 },
  sheet: {
    backgroundColor: '#111', borderTopLeftRadius: 24, borderTopRightRadius: 24,
    paddingHorizontal: spacing.md, paddingBottom: 44, paddingTop: 12,
    borderTopWidth: 1,
  },
  sheetHandle: { width: 40, height: 4, borderRadius: 2, backgroundColor: colors.border, alignSelf: 'center', marginBottom: 20 },
  sheetHeader: { flexDirection: 'row', alignItems: 'center', gap: 12, marginBottom: 20 },
  iconCircle:  { width: 56, height: 56, borderRadius: 16, alignItems: 'center', justifyContent: 'center' },
  sheetTitle:  { fontSize: 18, fontWeight: '800' },
  sheetSub:    { fontSize: 12, color: colors.textMuted, marginTop: 2 },
  coordRow:    { flexDirection: 'row', marginBottom: spacing.md },
  coordField:  {},
  coordHint:   { fontSize: 9, fontWeight: '700', color: colors.textMuted, letterSpacing: 1.5, marginBottom: 5 },
  fieldLabel:  { fontSize: 11, fontWeight: '700', color: colors.textMuted, letterSpacing: 1.5, marginBottom: 8 },
  fieldInput:  {
    backgroundColor: colors.bgCard2, borderRadius: radius.md,
    borderWidth: 1, borderColor: colors.border,
    padding: 13, color: colors.text, fontSize: 15,
  },
  optChip:     {
    paddingHorizontal: 14, paddingVertical: 8,
    borderRadius: radius.full, borderWidth: 1,
    backgroundColor: colors.bgCard2, borderColor: colors.border,
  },
  optChipText: { fontSize: 12, fontWeight: '700', color: colors.textSub },
  goBtn: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'center', gap: 8,
    borderRadius: radius.md, height: 54, marginTop: spacing.sm,
  },
  goBtnText: { fontSize: 15, fontWeight: '900', color: colors.bg, letterSpacing: 1.2 },
});
