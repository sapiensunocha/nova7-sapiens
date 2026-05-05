import React, { useState, useRef, useEffect } from 'react';
import {
  View, Text, ScrollView, TouchableOpacity, StyleSheet,
  TextInput, Modal, Alert, SafeAreaView, KeyboardAvoidingView,
  Platform, Animated, Easing, ActivityIndicator,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { LinearGradient } from 'expo-linear-gradient';
import { useNavigation } from '@react-navigation/native';
import * as Location from 'expo-location';
import { colors, spacing, radius } from '../../config/theme';
import { ENGINES } from '../../services/api';
import { useAuth } from '../../context/AuthContext';
import { useNetwork } from '../../context/NetworkContext';
import { addToQueue, getQueue, clearQueue, cacheSingleScan } from '../../services/offlineCache';
import { analyzeOffline } from '../../services/offlineAnalysis';
import ScanningOverlay from '../../components/ScanningOverlay';
import OfflineBanner from '../../components/OfflineBanner';

// Featured engines for new users — most relevant for field work
const FEATURED_IDS = ['MINING', 'JORC', 'DISASTER', 'OPERATIONS'];
const FEATURED = ENGINES.filter(e => FEATURED_IDS.includes(e.id));

function EngineCard({ eng, onPress, index, compact = false }) {
  const fadeAnim  = useRef(new Animated.Value(0)).current;
  const slideAnim = useRef(new Animated.Value(16)).current;

  useEffect(() => {
    Animated.parallel([
      Animated.timing(fadeAnim,  { toValue: 1, duration: 350, delay: index * 50, easing: Easing.out(Easing.quad), useNativeDriver: true }),
      Animated.timing(slideAnim, { toValue: 0, duration: 350, delay: index * 50, easing: Easing.out(Easing.quad), useNativeDriver: true }),
    ]).start();
  }, []);

  const pressScale = useRef(new Animated.Value(1)).current;

  if (compact) {
    return (
      <Animated.View style={{ opacity: fadeAnim, transform: [{ translateY: slideAnim }] }}>
        <TouchableOpacity
          style={[styles.compactCard, { borderLeftColor: eng.accentColor }]}
          onPress={onPress}
          onPressIn={() => Animated.spring(pressScale, { toValue: 0.97, useNativeDriver: true, speed: 30 }).start()}
          onPressOut={() => Animated.spring(pressScale, { toValue: 1, useNativeDriver: true, speed: 30 }).start()}
          activeOpacity={1}
        >
          <View style={[styles.compactIcon, { backgroundColor: eng.bgColor }]}>
            <Text style={{ fontSize: 18 }}>{eng.icon}</Text>
          </View>
          <View style={{ flex: 1 }}>
            <Text style={[styles.compactTitle, { color: eng.accentColor }]}>{eng.title}</Text>
            <Text style={styles.compactSub} numberOfLines={1}>{eng.sub}</Text>
          </View>
          <Ionicons name="chevron-forward" size={16} color={colors.textMuted} />
        </TouchableOpacity>
      </Animated.View>
    );
  }

  return (
    <Animated.View style={{ opacity: fadeAnim, transform: [{ translateY: slideAnim }], width: '47%' }}>
      <TouchableOpacity
        onPress={onPress}
        onPressIn={() => Animated.spring(pressScale, { toValue: 0.95, useNativeDriver: true, speed: 30 }).start()}
        onPressOut={() => Animated.spring(pressScale, { toValue: 1, useNativeDriver: true, speed: 30 }).start()}
        activeOpacity={1}
      >
        <Animated.View style={[styles.card, { borderTopColor: eng.accentColor, transform: [{ scale: pressScale }] }]}>
          <LinearGradient colors={[eng.bgColor, 'transparent']} style={StyleSheet.absoluteFill} start={{ x: 0, y: 0 }} end={{ x: 1, y: 1 }} />
          <Text style={styles.cardIcon}>{eng.icon}</Text>
          <Text style={[styles.cardTitle, { color: eng.accentColor }]}>{eng.title}</Text>
          <Text style={styles.cardSub} numberOfLines={2}>{eng.sub}</Text>
          <View style={[styles.runBtn, { backgroundColor: eng.accentColor + '22', borderColor: eng.accentColor + '55' }]}>
            <Text style={[styles.runBtnText, { color: eng.accentColor }]}>ANALYSER →</Text>
          </View>
        </Animated.View>
      </TouchableOpacity>
    </Animated.View>
  );
}

export default function AnalyzeScreen() {
  const navigation  = useNavigation();
  const { session, supabase } = useAuth();
  const { isOnline } = useNetwork();

  const [selected,    setSelected]   = useState(null);
  const [lat,         setLat]        = useState('');
  const [lng,         setLng]        = useState('');
  const [params,      setParams]     = useState({});
  const [scanning,    setScanning]   = useState(false);
  const [modalOpen,   setModalOpen]  = useState(false);
  const [showAll,     setShowAll]    = useState(false);
  const [locating,    setLocating]   = useState(false);
  const [queue,       setQueue]      = useState([]);

  useEffect(() => {
    loadQueue();
  }, []);

  const loadQueue = async () => {
    const q = await getQueue();
    setQueue(q);
  };

  const headerFade = useRef(new Animated.Value(0)).current;
  useEffect(() => {
    Animated.timing(headerFade, { toValue: 1, duration: 500, useNativeDriver: true }).start();
  }, []);

  const openEngine = (engine) => {
    setSelected(engine);
    setLat(''); setLng(''); setParams({});
    setModalOpen(true);
  };

  const useGPS = async () => {
    setLocating(true);
    try {
      const { status } = await Location.requestForegroundPermissionsAsync();
      if (status !== 'granted') {
        Alert.alert('Permission refusée', 'L\'accès à la localisation est nécessaire.');
        return;
      }
      const loc = await Location.getCurrentPositionAsync({ accuracy: Location.Accuracy.High });
      setLat(String(parseFloat(loc.coords.latitude.toFixed(6))));
      setLng(String(parseFloat(loc.coords.longitude.toFixed(6))));
    } catch (e) {
      Alert.alert('Erreur GPS', e.message);
    } finally {
      setLocating(false);
    }
  };

  const runAnalysis = async () => {
    const latN = parseFloat(lat);
    const lngN = parseFloat(lng);
    if (isNaN(latN) || isNaN(lngN))
      return Alert.alert('Coordonnées invalides', 'Entrez une latitude et longitude valides, ou utilisez le GPS.');
    if (latN < -90 || latN > 90)
      return Alert.alert('Latitude invalide', 'Doit être entre -90 et 90.');
    if (lngN < -180 || lngN > 180)
      return Alert.alert('Longitude invalide', 'Doit être entre -180 et 180.');

    if (!isOnline) {
      setModalOpen(false);
      setScanning(true);
      try {
        const offlineResult = await analyzeOffline(latN, lngN, selected.id, params);
        const scanRecord = {
          id: `local_${Date.now()}`,
          user_id: session?.user.id,
          engine: selected.id,
          lat: latN,
          lng: lngN,
          target_mineral: params.mineral || null,
          scan_type: selected.id.toLowerCase(),
          result_data: offlineResult,
          created_at: new Date().toISOString(),
        };
        await cacheSingleScan(scanRecord);
        await addToQueue({ engine: selected.id, lat: latN, lng: lngN, params, engineTitle: selected.title });
        await loadQueue();
        setScanning(false);
        navigation.navigate('Result', { engine: selected, lat: latN, lng: lngN, data: offlineResult });
      } catch (err) {
        setScanning(false);
        Alert.alert('Analyse hors ligne échouée', err.message || 'Erreur lors de l\'analyse locale.');
      }
      return;
    }

    setModalOpen(false);
    setScanning(true);
    try {
      const resp = await selected.call(latN, lngN, params);

      const scanRecord = {
        user_id:        session?.user.id,
        engine:         selected.id,
        lat:            latN,
        lng:            lngN,
        target_mineral: params.mineral || null,
        scan_type:      selected.id.toLowerCase(),
        result_data:    resp.data,
        created_at:     new Date().toISOString(),
      };

      if (supabase && session) {
        supabase.from('user_scans').insert(scanRecord).then(() => {});
      }
      await cacheSingleScan({ id: `local_${Date.now()}`, ...scanRecord });

      setScanning(false);
      navigation.navigate('Result', { engine: selected, lat: latN, lng: lngN, data: resp.data });
    } catch (err) {
      setScanning(false);
      Alert.alert('Analyse échouée', err.response?.data?.error || err.message || 'Erreur serveur. Réessayez.');
    }
  };

  const runQueued = async () => {
    if (!isOnline) { Alert.alert('Pas de connexion', 'Connexion internet requise.'); return; }
    if (queue.length === 0) return;

    Alert.alert(
      `${queue.length} analyse(s) en attente`,
      'Voulez-vous les exécuter maintenant ?',
      [
        { text: 'Annuler', style: 'cancel' },
        {
          text: 'Exécuter',
          onPress: async () => {
            for (let i = 0; i < queue.length; i++) {
              const item = queue[i];
              const eng = ENGINES.find(e => e.id === item.engine);
              if (!eng) continue;
              try {
                const resp = await eng.call(item.lat, item.lng, item.params || {});
                if (supabase && session) {
                  supabase.from('user_scans').insert({
                    user_id: session.user.id,
                    engine: eng.id, lat: item.lat, lng: item.lng,
                    scan_type: eng.id.toLowerCase(), result_data: resp.data,
                    created_at: new Date().toISOString(),
                  }).then(() => {});
                }
              } catch (_) {}
            }
            await clearQueue();
            setQueue([]);
            Alert.alert('Terminé', 'Toutes les analyses en file d\'attente ont été exécutées.');
          },
        },
      ]
    );
  };

  const displayEngines = showAll ? ENGINES : FEATURED;

  return (
    <View style={{ flex: 1, backgroundColor: colors.bg }}>
      <ScanningOverlay visible={scanning} engine={selected} lat={parseFloat(lat)} lng={parseFloat(lng)} />
      <OfflineBanner queueCount={queue.length} />

      <SafeAreaView>
        <Animated.View style={[styles.header, { opacity: headerFade }]}>
          <View>
            <Text style={styles.headerTitle}>Analyse</Text>
            <Text style={styles.headerSub}>{ENGINES.length} moteurs d'intelligence terrestre</Text>
          </View>
          <View style={styles.badge}>
            <View style={[styles.liveDot, { backgroundColor: isOnline ? '#10B981' : '#EF4444' }]} />
            <Text style={[styles.badgeText, { color: isOnline ? '#10B981' : '#EF4444' }]}>
              {isOnline ? 'En ligne' : 'Hors ligne'}
            </Text>
          </View>
        </Animated.View>
      </SafeAreaView>

      {/* Offline queue banner */}
      {queue.length > 0 && isOnline && (
        <TouchableOpacity style={styles.queueBar} onPress={runQueued} activeOpacity={0.8}>
          <Ionicons name="time-outline" size={16} color={colors.bg} />
          <Text style={styles.queueBarText}>{queue.length} analyse(s) en attente · Appuyez pour exécuter</Text>
          <Ionicons name="flash" size={16} color={colors.bg} />
        </TouchableOpacity>
      )}

      <ScrollView contentContainerStyle={styles.scroll} showsVerticalScrollIndicator={false}>
        {/* Featured section */}
        {!showAll && (
          <>
            <Text style={styles.sectionLabel}>MOTEURS PRINCIPAUX</Text>
            <View style={styles.grid}>
              {FEATURED.map((eng, i) => (
                <EngineCard key={eng.id} eng={eng} index={i} onPress={() => openEngine(eng)} />
              ))}
            </View>

            <TouchableOpacity style={styles.showAllBtn} onPress={() => setShowAll(true)} activeOpacity={0.8}>
              <Text style={styles.showAllText}>Voir tous les moteurs ({ENGINES.length})</Text>
              <Ionicons name="chevron-down" size={16} color={colors.accent} />
            </TouchableOpacity>
          </>
        )}

        {/* All engines list */}
        {showAll && (
          <>
            <View style={styles.allHeader}>
              <Text style={styles.sectionLabel}>TOUS LES MOTEURS</Text>
              <TouchableOpacity onPress={() => setShowAll(false)}>
                <Text style={styles.collapseText}>Réduire ↑</Text>
              </TouchableOpacity>
            </View>
            {ENGINES.map((eng, i) => (
              <EngineCard key={eng.id} eng={eng} index={i} onPress={() => openEngine(eng)} compact />
            ))}
          </>
        )}

        <View style={{ height: 40 }} />
      </ScrollView>

      {/* Engine config modal */}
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

                {/* GPS button */}
                <TouchableOpacity style={styles.gpsBtn} onPress={useGPS} disabled={locating} activeOpacity={0.85}>
                  {locating
                    ? <ActivityIndicator size="small" color={colors.bg} />
                    : <Ionicons name="navigate" size={16} color={colors.bg} />
                  }
                  <Text style={styles.gpsBtnText}>
                    {locating ? 'Localisation...' : 'Utiliser ma position GPS'}
                  </Text>
                </TouchableOpacity>

                <Text style={styles.orLabel}>— ou entrer manuellement —</Text>

                <Text style={styles.fieldLabel}>COORDONNÉES</Text>
                <View style={styles.coordRow}>
                  <View style={{ flex: 1, marginRight: 8 }}>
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
                  <View style={{ flex: 1 }}>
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
                ))}

                <TouchableOpacity
                  style={[styles.goBtn, { backgroundColor: selected.accentColor }]}
                  onPress={runAnalysis}
                  activeOpacity={0.85}
                >
                  <Ionicons name={isOnline ? 'flash' : 'radio-outline'} size={18} color={colors.bg} />
                  <Text style={styles.goBtnText}>
                    {isOnline ? 'LANCER L\'ANALYSE' : 'ANALYSER HORS LIGNE'}
                  </Text>
                </TouchableOpacity>

                {!isOnline && (
                  <Text style={styles.offlineNote}>
                    Hors ligne · Analyse géologique locale · Confirmation en ligne automatique au retour de la connexion
                  </Text>
                )}
              </>
            )}
          </View>
        </KeyboardAvoidingView>
      </Modal>
    </View>
  );
}

const styles = StyleSheet.create({
  scroll: { paddingHorizontal: 12, paddingTop: 8 },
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
  liveDot:   { width: 6, height: 6, borderRadius: 3 },
  badgeText: { fontSize: 11, fontWeight: '700' },

  queueBar: {
    flexDirection: 'row', alignItems: 'center', gap: 8,
    backgroundColor: colors.accent,
    paddingHorizontal: 16, paddingVertical: 10,
  },
  queueBarText: { flex: 1, fontSize: 12, fontWeight: '700', color: colors.bg },

  sectionLabel: {
    fontSize: 11, fontWeight: '700', color: colors.textMuted,
    letterSpacing: 1.5, marginBottom: 10, marginTop: 4,
    paddingHorizontal: 2,
  },
  grid: { flexDirection: 'row', flexWrap: 'wrap', gap: 10 },

  card: {
    backgroundColor: colors.bgCard,
    borderRadius: radius.lg, padding: 16, overflow: 'hidden',
    borderTopWidth: 2, borderColor: colors.border, borderWidth: 0.5,
    minHeight: 155, justifyContent: 'space-between',
  },
  cardIcon:   { fontSize: 26, marginBottom: 8 },
  cardTitle:  { fontSize: 14, fontWeight: '800', marginBottom: 4 },
  cardSub:    { fontSize: 11, color: colors.textMuted, lineHeight: 16, flex: 1 },
  runBtn:     { marginTop: 10, paddingVertical: 7, borderRadius: radius.sm, borderWidth: 1, alignItems: 'center' },
  runBtnText: { fontSize: 11, fontWeight: '800', letterSpacing: 0.8 },

  compactCard: {
    flexDirection: 'row', alignItems: 'center', gap: 12,
    backgroundColor: colors.bgCard, borderRadius: radius.md,
    padding: 13, marginBottom: 8,
    borderWidth: 0.5, borderColor: colors.border,
    borderLeftWidth: 3,
  },
  compactIcon:  { width: 40, height: 40, borderRadius: radius.md, alignItems: 'center', justifyContent: 'center' },
  compactTitle: { fontSize: 14, fontWeight: '700' },
  compactSub:   { fontSize: 11, color: colors.textMuted, marginTop: 2 },

  showAllBtn: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'center', gap: 6,
    backgroundColor: colors.bgCard, borderRadius: radius.md,
    padding: 14, marginTop: 16, marginHorizontal: 2,
    borderWidth: 1, borderColor: colors.accent + '44',
  },
  showAllText: { fontSize: 14, fontWeight: '700', color: colors.accent },

  allHeader: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10, marginTop: 4 },
  collapseText: { fontSize: 13, color: colors.accent, fontWeight: '600' },

  modalBg:      { ...StyleSheet.absoluteFillObject, backgroundColor: 'rgba(0,0,0,0.65)' },
  sheetWrapper: { position: 'absolute', bottom: 0, left: 0, right: 0 },
  sheet: {
    backgroundColor: '#111', borderTopLeftRadius: 24, borderTopRightRadius: 24,
    paddingHorizontal: spacing.md, paddingBottom: 44, paddingTop: 12,
    borderTopWidth: 1,
  },
  sheetHandle:  { width: 40, height: 4, borderRadius: 2, backgroundColor: colors.border, alignSelf: 'center', marginBottom: 20 },
  sheetHeader:  { flexDirection: 'row', alignItems: 'center', gap: 12, marginBottom: 16 },
  iconCircle:   { width: 56, height: 56, borderRadius: 16, alignItems: 'center', justifyContent: 'center' },
  sheetTitle:   { fontSize: 18, fontWeight: '800' },
  sheetSub:     { fontSize: 12, color: colors.textMuted, marginTop: 2 },

  gpsBtn: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'center', gap: 8,
    backgroundColor: '#1D4ED8', borderRadius: radius.md, paddingVertical: 12, marginBottom: 12,
  },
  gpsBtnText: { fontSize: 14, fontWeight: '700', color: '#fff' },
  orLabel:    { fontSize: 11, color: colors.textMuted, textAlign: 'center', marginBottom: 12, letterSpacing: 0.5 },

  coordRow:   { flexDirection: 'row', marginBottom: spacing.md },
  coordHint:  { fontSize: 9, fontWeight: '700', color: colors.textMuted, letterSpacing: 1.5, marginBottom: 5 },
  fieldLabel: { fontSize: 11, fontWeight: '700', color: colors.textMuted, letterSpacing: 1.5, marginBottom: 8 },
  fieldInput: {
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
  goBtnText:    { fontSize: 15, fontWeight: '900', color: colors.bg, letterSpacing: 1.2 },
  offlineNote:  { fontSize: 11, color: colors.textMuted, textAlign: 'center', marginTop: 8 },
});
