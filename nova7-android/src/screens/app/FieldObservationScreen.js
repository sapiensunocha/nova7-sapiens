import React, { useState, useEffect } from 'react';
import {
  View, Text, ScrollView, TouchableOpacity, StyleSheet,
  TextInput, Alert, SafeAreaView, ActivityIndicator, KeyboardAvoidingView, Platform,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import * as Location from 'expo-location';
import { useNavigation, useRoute } from '@react-navigation/native';
import { colors, spacing, radius } from '../../config/theme';
import { API_BASE } from '../../services/api';

const OBS_FIELDS = {
  ROCK_SAMPLE: ['sample_id', 'rock_type', 'alteration', 'structure', 'mineralisation_notes', 'weight_kg'],
  SOIL_SAMPLE: ['sample_id', 'horizon', 'depth_cm', 'colour', 'texture', 'moisture'],
  STREAM_SED: ['sample_id', 'stream_name', 'drainage_area_km2', 'sediment_type', 'colour'],
  GEOLOGICAL_MAPPING: ['unit_name', 'rock_type', 'strike_deg', 'dip_deg', 'dip_direction_deg', 'fabric', 'notes'],
  OUTCROP: ['outcrop_id', 'rock_type', 'alteration_intensity', 'alteration_type', 'veining', 'mineralisation', 'notes'],
  WATER_SAMPLE: ['sample_id', 'source_type', 'ph', 'conductivity_us_cm', 'temperature_c', 'turbidity', 'notes'],
  TRENCH: ['trench_id', 'azimuth_deg', 'length_m', 'depth_m', 'logged_by', 'mineralisation_summary'],
  ANOMALY_FLAG: ['anomaly_id', 'anomaly_type', 'severity', 'satellite_source', 'field_verification', 'notes'],
};

const OBS_TYPES = Object.keys(OBS_FIELDS);

export default function FieldObservationScreen() {
  const navigation = useNavigation();
  const route = useRoute();
  const { waypoint, projectId, currentLocation: initLocation } = route.params || {};

  const [obsType, setObsType] = useState(waypoint?.recommended_obs_types?.[0] || 'ROCK_SAMPLE');
  const [readings, setReadings] = useState({});
  const [currentLocation, setCurrentLocation] = useState(initLocation || null);
  const [locationLoading, setLocationLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [validationErrors, setValidationErrors] = useState({});

  const refreshGPS = async () => {
    setLocationLoading(true);
    try {
      const { status } = await Location.requestForegroundPermissionsAsync();
      if (status !== 'granted') {
        Alert.alert('Permission Denied', 'GPS permission is required to record field observations.');
        return;
      }
      const loc = await Location.getCurrentPositionAsync({ accuracy: Location.Accuracy.High });
      setCurrentLocation(loc.coords);
    } catch (e) {
      Alert.alert('GPS Error', 'Could not obtain a GPS fix. Try moving to an open area.');
    } finally {
      setLocationLoading(false);
    }
  };

  const validateAndSubmit = async () => {
    const errors = {};

    // GPS is mandatory — backend enforces this too
    if (!currentLocation) {
      errors._gps = 'GPS coordinates are required. Tap "Refresh GPS" before submitting.';
    }

    // Check required fields
    const fields = OBS_FIELDS[obsType] || [];
    for (const f of fields) {
      if (f === 'notes') continue; // notes are optional
      if (!readings[f] || String(readings[f]).trim() === '') {
        errors[f] = `${f.replace(/_/g, ' ')} is required`;
      }
    }

    setValidationErrors(errors);
    if (Object.keys(errors).length > 0) {
      Alert.alert(
        'Missing Information',
        'Please complete all required fields before submitting.',
      );
      return;
    }

    setSubmitting(true);
    try {
      const payload = {
        project_id: projectId,
        obs_type: obsType,
        lat: currentLocation.latitude,
        lng: currentLocation.longitude,
        gps_accuracy_m: currentLocation.accuracy,
        waypoint_id: waypoint?.waypoint_id,
        readings,
        observer: '',
        timestamp: new Date().toISOString(),
      };

      const res = await fetch(`${API_BASE}/api/field/observe`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        const err = await res.json();
        throw new Error(err.error || `HTTP ${res.status}`);
      }

      setSubmitted(true);
      setTimeout(() => navigation.goBack(), 2000);
    } catch (e) {
      Alert.alert('Submission Failed', e.message);
    } finally {
      setSubmitting(false);
    }
  };

  if (submitted) {
    return (
      <SafeAreaView style={[styles.container, { justifyContent: 'center', alignItems: 'center' }]}>
        <Ionicons name="checkmark-circle" size={80} color="#44DD44" />
        <Text style={styles.successTitle}>Observation Recorded</Text>
        <Text style={styles.successSub}>GPS: {currentLocation?.latitude?.toFixed(5)}, {currentLocation?.longitude?.toFixed(5)}</Text>
      </SafeAreaView>
    );
  }

  return (
    <SafeAreaView style={styles.container}>
      <KeyboardAvoidingView style={{ flex: 1 }} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
        <View style={styles.header}>
          <TouchableOpacity onPress={() => navigation.goBack()}>
            <Ionicons name="arrow-back" size={22} color={colors.accent} />
          </TouchableOpacity>
          <Text style={styles.title}>Field Observation</Text>
        </View>

        <ScrollView style={{ flex: 1 }} keyboardShouldPersistTaps="handled">
          {/* Waypoint info */}
          {waypoint && (
            <View style={styles.waypointInfo}>
              <Text style={styles.infoLabel}>WAYPOINT</Text>
              <Text style={styles.infoValue}>{waypoint.lat?.toFixed(5)}, {waypoint.lng?.toFixed(5)}</Text>
            </View>
          )}

          {/* GPS — MANDATORY */}
          <View style={styles.section}>
            <Text style={styles.sectionTitle}>GPS Coordinates <Text style={styles.required}>*REQUIRED</Text></Text>
            {currentLocation ? (
              <View style={styles.gpsCard}>
                <Ionicons name="location" size={20} color="#44DD44" />
                <View style={{ flex: 1, marginLeft: 10 }}>
                  <Text style={styles.gpsValue}>
                    {currentLocation.latitude.toFixed(6)}, {currentLocation.longitude.toFixed(6)}
                  </Text>
                  <Text style={styles.gpsAccuracy}>
                    Accuracy: ±{currentLocation.accuracy?.toFixed(0) ?? '?'}m
                  </Text>
                </View>
                <TouchableOpacity onPress={refreshGPS} disabled={locationLoading}>
                  <Ionicons name="refresh" size={18} color={colors.accent} />
                </TouchableOpacity>
              </View>
            ) : (
              <TouchableOpacity style={styles.gpsButton} onPress={refreshGPS} disabled={locationLoading}>
                {locationLoading
                  ? <ActivityIndicator color="#fff" />
                  : <><Ionicons name="locate" size={18} color="#fff" /><Text style={styles.gpsButtonText}> Get GPS Fix</Text></>
                }
              </TouchableOpacity>
            )}
            {validationErrors._gps && <Text style={styles.error}>{validationErrors._gps}</Text>}
          </View>

          {/* Observation type */}
          <View style={styles.section}>
            <Text style={styles.sectionTitle}>Observation Type</Text>
            <ScrollView horizontal showsHorizontalScrollIndicator={false}>
              {OBS_TYPES.map(t => (
                <TouchableOpacity
                  key={t}
                  style={[styles.typeChip, obsType === t && styles.typeChipActive]}
                  onPress={() => { setObsType(t); setReadings({}); setValidationErrors({}); }}
                >
                  <Text style={[styles.typeChipText, obsType === t && { color: '#fff' }]}>
                    {t.replace(/_/g, ' ')}
                  </Text>
                </TouchableOpacity>
              ))}
            </ScrollView>
          </View>

          {/* Dynamic fields */}
          <View style={styles.section}>
            <Text style={styles.sectionTitle}>Measurements</Text>
            {(OBS_FIELDS[obsType] || []).map(field => (
              <View key={field} style={styles.fieldRow}>
                <Text style={styles.fieldLabel}>
                  {field.replace(/_/g, ' ')}
                  {field !== 'notes' && field !== 'photo_ref' && <Text style={styles.required}> *</Text>}
                </Text>
                <TextInput
                  style={[styles.fieldInput, validationErrors[field] && styles.fieldInputError]}
                  value={readings[field] || ''}
                  onChangeText={v => setReadings(prev => ({ ...prev, [field]: v }))}
                  placeholder={field.replace(/_/g, ' ')}
                  placeholderTextColor="#555"
                  keyboardType={field.includes('_m') || field.includes('kg') || field.includes('deg') || field.includes('pct') ? 'decimal-pad' : 'default'}
                  multiline={field === 'notes' || field.includes('summary') || field.includes('notes')}
                />
                {validationErrors[field] && <Text style={styles.error}>{validationErrors[field]}</Text>}
              </View>
            ))}
          </View>

          <View style={{ padding: spacing.md, paddingBottom: 60 }}>
            <TouchableOpacity
              style={[styles.submitBtn, submitting && styles.submitBtnDisabled]}
              onPress={validateAndSubmit}
              disabled={submitting}
            >
              {submitting
                ? <ActivityIndicator color="#fff" />
                : <Text style={styles.submitBtnText}>Submit Observation</Text>
              }
            </TouchableOpacity>
            <Text style={styles.mandatoryNote}>
              * GPS coordinates and all starred fields are mandatory. Submissions without GPS will be rejected.
            </Text>
          </View>
        </ScrollView>
      </KeyboardAvoidingView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#0A0A0A' },
  header: { flexDirection: 'row', alignItems: 'center', padding: spacing.md, gap: 12, borderBottomWidth: 0.5, borderBottomColor: '#222' },
  title: { color: '#fff', fontSize: 18, fontWeight: '700', flex: 1 },
  waypointInfo: { backgroundColor: '#0d1a2a', margin: spacing.md, padding: 12, borderRadius: radius.sm, borderWidth: 1, borderColor: colors.accent },
  infoLabel: { color: colors.accent, fontSize: 10, fontWeight: '800', letterSpacing: 1 },
  infoValue: { color: '#fff', fontSize: 13, marginTop: 2 },
  section: { padding: spacing.md, borderBottomWidth: 0.5, borderBottomColor: '#1a1a1a' },
  sectionTitle: { color: '#aaa', fontSize: 12, fontWeight: '700', letterSpacing: 1, marginBottom: 10 },
  required: { color: '#FF4444', fontWeight: '800' },
  gpsCard: { flexDirection: 'row', alignItems: 'center', backgroundColor: '#0d2a0d', padding: 14, borderRadius: radius.sm, borderWidth: 1, borderColor: '#44DD44' },
  gpsValue: { color: '#44DD44', fontSize: 13, fontWeight: '600' },
  gpsAccuracy: { color: '#888', fontSize: 11, marginTop: 2 },
  gpsButton: { backgroundColor: '#1a3a1a', borderRadius: radius.sm, padding: 14, flexDirection: 'row', alignItems: 'center', justifyContent: 'center' },
  gpsButtonText: { color: '#fff', fontWeight: '700' },
  typeChip: { backgroundColor: '#1a1a1a', paddingHorizontal: 14, paddingVertical: 8, borderRadius: 20, marginRight: 8, borderWidth: 1, borderColor: '#333' },
  typeChipActive: { backgroundColor: colors.accent, borderColor: colors.accent },
  typeChipText: { color: '#888', fontSize: 12, fontWeight: '600' },
  fieldRow: { marginBottom: 16 },
  fieldLabel: { color: '#aaa', fontSize: 12, fontWeight: '600', marginBottom: 6 },
  fieldInput: { backgroundColor: '#1a1a1a', color: '#fff', padding: 12, borderRadius: radius.sm, borderWidth: 1, borderColor: '#333', fontSize: 14, minHeight: 44 },
  fieldInputError: { borderColor: '#FF4444' },
  error: { color: '#FF4444', fontSize: 11, marginTop: 4 },
  submitBtn: { backgroundColor: colors.accent, borderRadius: radius.md, padding: 16, alignItems: 'center', marginBottom: 12 },
  submitBtnDisabled: { opacity: 0.5 },
  submitBtnText: { color: '#fff', fontWeight: '800', fontSize: 16 },
  mandatoryNote: { color: '#555', fontSize: 11, textAlign: 'center' },
  successTitle: { color: '#44DD44', fontSize: 24, fontWeight: '800', marginTop: 20 },
  successSub: { color: '#888', fontSize: 13, marginTop: 8 },
});
