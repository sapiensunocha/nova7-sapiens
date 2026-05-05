import React, { useEffect, useRef } from 'react';
import { View, Text, StyleSheet, Animated, TouchableOpacity } from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { useNetwork } from '../context/NetworkContext';
import { colors } from '../config/theme';

export default function OfflineBanner({ queueCount = 0 }) {
  const { isOnline, checkNow } = useNetwork();
  const slideAnim = useRef(new Animated.Value(-60)).current;
  const wasOffline = useRef(false);

  useEffect(() => {
    if (!isOnline) {
      wasOffline.current = true;
      Animated.spring(slideAnim, {
        toValue: 0, useNativeDriver: true, speed: 14, bounciness: 4,
      }).start();
    } else {
      Animated.timing(slideAnim, {
        toValue: -60, duration: 300, useNativeDriver: true,
      }).start();
    }
  }, [isOnline]);

  if (isOnline) return null;

  return (
    <Animated.View style={[styles.banner, { transform: [{ translateY: slideAnim }] }]}>
      <Ionicons name="cloud-offline-outline" size={15} color="#fff" />
      <Text style={styles.text}>
        {queueCount > 0 ? `Offline · ${queueCount} analysis queued` : 'No internet · Offline mode'}
      </Text>
      <TouchableOpacity onPress={checkNow} style={styles.retryBtn}>
        <Text style={styles.retryText}>Retry</Text>
      </TouchableOpacity>
    </Animated.View>
  );
}

const styles = StyleSheet.create({
  banner: {
    flexDirection: 'row', alignItems: 'center', gap: 8,
    backgroundColor: '#991B1B',
    paddingHorizontal: 14, paddingVertical: 10,
    borderBottomWidth: 0.5, borderColor: '#7F1D1D',
  },
  text:      { flex: 1, fontSize: 12, fontWeight: '700', color: '#FCA5A5' },
  retryBtn:  { paddingHorizontal: 10, paddingVertical: 4, backgroundColor: 'rgba(255,255,255,0.15)', borderRadius: 6 },
  retryText: { fontSize: 11, fontWeight: '700', color: '#fff' },
});
