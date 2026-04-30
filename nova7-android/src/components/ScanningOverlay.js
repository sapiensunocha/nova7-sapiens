import React, { useEffect, useRef, useState } from 'react';
import {
  View, Text, Animated, StyleSheet, Easing, Modal,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { BlurView } from 'expo-blur';
import { colors, radius } from '../config/theme';

// Steps that show transparently what the backend is actually doing
const STEP_SETS = {
  // Earth Engine heavy engines
  EE: [
    { icon: 'satellite-outline',  label: 'Connecting to Google Earth Engine...' },
    { icon: 'cloudy-outline',     label: 'Loading Sentinel-2 & Landsat imagery...' },
    { icon: 'analytics-outline',  label: 'Computing spectral indices (NDVI, NDWI, SAVI)...' },
    { icon: 'layers-outline',     label: 'Running terrain & slope analysis...' },
    { icon: 'time-outline',       label: 'Processing 36-month composite stack...' },
    { icon: 'flash-outline',      label: 'Initializing Groq LLaMA 3.3-70B model...' },
    { icon: 'brain-outline',      label: 'Feeding satellite data into AI context...' },
    { icon: 'document-text-outline', label: 'Generating expert intelligence report...' },
    { icon: 'checkmark-circle-outline', label: 'Compiling final analysis...' },
  ],
  // Fast AI-only engines
  AI: [
    { icon: 'globe-outline',      label: 'Geolocating target coordinates...' },
    { icon: 'search-outline',     label: 'Querying geospatial knowledge base...' },
    { icon: 'flash-outline',      label: 'Initializing Groq LLaMA 3.3-70B...' },
    { icon: 'analytics-outline',  label: 'Running multi-domain risk models...' },
    { icon: 'brain-outline',      label: 'Cross-referencing open-source data...' },
    { icon: 'document-text-outline', label: 'Generating structured report...' },
    { icon: 'checkmark-circle-outline', label: 'Compiling final analysis...' },
  ],
};

const EE_ENGINES = new Set(['MINING', 'JORC', 'GREEN', 'EARTH', 'STOCKPILE', 'AGRICULTURE']);

function PulseRing({ color, delay = 0, size = 120 }) {
  const anim = useRef(new Animated.Value(0)).current;
  useEffect(() => {
    const loop = Animated.loop(
      Animated.sequence([
        Animated.delay(delay),
        Animated.timing(anim, { toValue: 1, duration: 2000, easing: Easing.out(Easing.ease), useNativeDriver: true }),
        Animated.timing(anim, { toValue: 0, duration: 0, useNativeDriver: true }),
      ])
    );
    loop.start();
    return () => loop.stop();
  }, []);

  const scale  = anim.interpolate({ inputRange: [0, 1], outputRange: [0.5, 1.6] });
  const opacity = anim.interpolate({ inputRange: [0, 0.4, 1], outputRange: [0.6, 0.3, 0] });

  return (
    <Animated.View style={{
      position: 'absolute',
      width: size, height: size, borderRadius: size / 2,
      borderWidth: 1.5, borderColor: color,
      transform: [{ scale }], opacity,
    }} />
  );
}

function RotatingRing({ color, size = 80 }) {
  const spin = useRef(new Animated.Value(0)).current;
  useEffect(() => {
    Animated.loop(
      Animated.timing(spin, { toValue: 1, duration: 3000, easing: Easing.linear, useNativeDriver: true })
    ).start();
  }, []);
  const rotate = spin.interpolate({ inputRange: [0, 1], outputRange: ['0deg', '360deg'] });
  return (
    <Animated.View style={{
      width: size, height: size, borderRadius: size / 2,
      borderWidth: 2, borderColor: 'transparent',
      borderTopColor: color, borderRightColor: color + '44',
      transform: [{ rotate }],
    }} />
  );
}

function StepRow({ step, state, accent }) {
  const fade = useRef(new Animated.Value(0)).current;
  const slide = useRef(new Animated.Value(12)).current;

  useEffect(() => {
    if (state !== 'pending') {
      Animated.parallel([
        Animated.timing(fade,  { toValue: 1, duration: 300, useNativeDriver: true }),
        Animated.timing(slide, { toValue: 0, duration: 300, useNativeDriver: true }),
      ]).start();
    }
  }, [state]);

  if (state === 'pending') return null;

  const iconName = state === 'done' ? 'checkmark-circle' : step.icon;
  const iconColor = state === 'done' ? '#10B981' : accent;
  const textOpacity = state === 'done' ? 0.5 : 1;

  return (
    <Animated.View style={[styles.stepRow, { opacity: fade, transform: [{ translateY: slide }] }]}>
      <Ionicons name={iconName} size={14} color={iconColor} />
      <Text style={[styles.stepText, { opacity: textOpacity, color: state === 'active' ? '#fff' : colors.textSub }]}>
        {step.label}
      </Text>
      {state === 'active' && (
        <ActivityDot color={accent} />
      )}
    </Animated.View>
  );
}

function ActivityDot({ color }) {
  const op = useRef(new Animated.Value(1)).current;
  useEffect(() => {
    Animated.loop(
      Animated.sequence([
        Animated.timing(op, { toValue: 0.1, duration: 500, useNativeDriver: true }),
        Animated.timing(op, { toValue: 1,   duration: 500, useNativeDriver: true }),
      ])
    ).start();
  }, []);
  return <Animated.View style={[styles.dot, { backgroundColor: color, opacity: op }]} />;
}

function ProgressBar({ progress, color }) {
  const anim = useRef(new Animated.Value(0)).current;
  useEffect(() => {
    Animated.timing(anim, { toValue: progress, duration: 400, easing: Easing.out(Easing.quad), useNativeDriver: false }).start();
  }, [progress]);
  const width = anim.interpolate({ inputRange: [0, 1], outputRange: ['0%', '100%'] });
  return (
    <View style={styles.progressTrack}>
      <Animated.View style={[styles.progressFill, { width, backgroundColor: color }]} />
    </View>
  );
}

export default function ScanningOverlay({ visible, engine, lat, lng }) {
  const steps = EE_ENGINES.has(engine?.id) ? STEP_SETS.EE : STEP_SETS.AI;
  const [currentStep, setCurrentStep] = useState(0);
  const timerRef = useRef(null);

  useEffect(() => {
    if (!visible) { setCurrentStep(0); return; }
    setCurrentStep(0);
    let step = 0;
    const totalDuration = 55000;
    const stepDuration  = Math.floor(totalDuration / steps.length);

    timerRef.current = setInterval(() => {
      step++;
      if (step < steps.length) {
        setCurrentStep(step);
      } else {
        clearInterval(timerRef.current);
      }
    }, stepDuration);

    return () => clearInterval(timerRef.current);
  }, [visible]);

  if (!visible || !engine) return null;

  const accent  = engine.accentColor;
  const progress = steps.length > 1 ? currentStep / (steps.length - 1) : 0;

  return (
    <Modal visible={visible} transparent animationType="fade">
      <BlurView intensity={90} tint="dark" style={StyleSheet.absoluteFill}>
        <View style={styles.container}>

          {/* Radar rings */}
          <View style={styles.radarWrap}>
            <PulseRing color={accent} delay={0}    size={200} />
            <PulseRing color={accent} delay={700}  size={200} />
            <PulseRing color={accent} delay={1400} size={200} />
            <RotatingRing color={accent} size={90} />
            <View style={[styles.centerOrb, { borderColor: accent + '55' }]}>
              <Text style={styles.engineIcon}>{engine.icon}</Text>
            </View>
          </View>

          {/* Engine label */}
          <Text style={[styles.engineName, { color: accent }]}>{engine.title}</Text>
          <View style={styles.coordPill}>
            <Ionicons name="location" size={11} color={accent} />
            <Text style={[styles.coordText, { color: accent }]}>
              {lat?.toFixed(4)}°  {lng?.toFixed(4)}°
            </Text>
          </View>

          {/* Live process log */}
          <View style={styles.logBox}>
            <View style={styles.logHeader}>
              <View style={styles.liveDot} />
              <Text style={styles.logHeaderText}>LIVE PROCESS LOG</Text>
            </View>

            {steps.map((step, i) => (
              <StepRow
                key={i}
                step={step}
                state={i < currentStep ? 'done' : i === currentStep ? 'active' : 'pending'}
                accent={accent}
              />
            ))}
          </View>

          {/* Progress */}
          <View style={{ width: '100%', paddingHorizontal: 32 }}>
            <ProgressBar progress={progress} color={accent} />
            <Text style={styles.progressLabel}>
              {Math.round(progress * 100)}% — Powered by Groq LLaMA 3.3-70B + Google Earth Engine
            </Text>
          </View>

        </View>
      </BlurView>
    </Modal>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 24,
  },
  radarWrap: {
    width: 200, height: 200, alignItems: 'center', justifyContent: 'center', marginBottom: 24,
  },
  centerOrb: {
    position: 'absolute',
    width: 64, height: 64, borderRadius: 32,
    backgroundColor: 'rgba(0,0,0,0.7)',
    borderWidth: 2,
    alignItems: 'center', justifyContent: 'center',
  },
  engineIcon: { fontSize: 28 },
  engineName: { fontSize: 22, fontWeight: '900', letterSpacing: 0.5, marginBottom: 6 },
  coordPill: {
    flexDirection: 'row', alignItems: 'center', gap: 4,
    backgroundColor: 'rgba(255,255,255,0.07)',
    borderRadius: radius.full, paddingHorizontal: 12, paddingVertical: 5,
    marginBottom: 28,
  },
  coordText: { fontSize: 12, fontWeight: '700' },

  logBox: {
    width: '100%',
    backgroundColor: 'rgba(0,0,0,0.5)',
    borderRadius: radius.lg,
    borderWidth: 0.5, borderColor: 'rgba(255,255,255,0.1)',
    padding: 16, marginBottom: 24,
    minHeight: 200,
  },
  logHeader: { flexDirection: 'row', alignItems: 'center', gap: 6, marginBottom: 14 },
  liveDot: { width: 6, height: 6, borderRadius: 3, backgroundColor: '#10B981' },
  logHeaderText: { fontSize: 10, fontWeight: '800', color: colors.textMuted, letterSpacing: 1.5 },

  stepRow: {
    flexDirection: 'row', alignItems: 'center', gap: 8,
    marginBottom: 10,
  },
  stepText: { fontSize: 13, flex: 1, lineHeight: 18 },
  dot: { width: 5, height: 5, borderRadius: 3 },

  progressTrack: {
    height: 3, backgroundColor: 'rgba(255,255,255,0.08)',
    borderRadius: 2, overflow: 'hidden', marginBottom: 10,
  },
  progressFill: { height: '100%', borderRadius: 2 },
  progressLabel: { fontSize: 10, color: colors.textMuted, textAlign: 'center', lineHeight: 14 },
});
