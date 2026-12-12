import React, { useState, useEffect, useCallback } from 'react';
import {
  View, Text, ScrollView, TouchableOpacity, StyleSheet,
  TextInput, Alert, SafeAreaView, ActivityIndicator, RefreshControl,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import * as Location from 'expo-location';
import { useNavigation } from '@react-navigation/native';
import { colors, spacing, radius } from '../../config/theme';
import { API_BASE } from '../../services/api';

const STAGE_ICONS = {
  REMOTE_ASSESSMENT: 'satellite',
  WAYPOINT_PLANNING: 'location',
  FIELD_OBSERVATION: 'eye',
  SAMPLE_COLLECTION: 'flask',
  LAB_SUBMISSION: 'business',
  ASSAY_RECEIPT: 'document-text',
  RESOURCE_CLASSIFICATION: 'cube',
  PROFESSIONAL_REVIEW: 'ribbon',
  REPORT_GENERATION: 'newspaper',
};

const PRIORITY_COLORS = {
  CRITICAL: '#FF4444',
  HIGH: '#FF8C00',
  MEDIUM: '#FFD700',
  LOW: '#44BB44',
};

export default function FieldScreen() {
  const navigation = useNavigation();
  const [projectId, setProjectId] = useState('');
  const [inputProjectId, setInputProjectId] = useState('');
  const [workflow, setWorkflow] = useState(null);
  const [waypoints, setWaypoints] = useState([]);
  const [currentLocation, setCurrentLocation] = useState(null);
  const [loading, setLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [locationError, setLocationError] = useState(null);

  useEffect(() => {
    requestLocation();
  }, []);

  const requestLocation = async () => {
    try {
      const { status } = await Location.requestForegroundPermissionsAsync();
      if (status !== 'granted') {
        setLocationError('Location permission denied — GPS coordinates cannot be auto-filled');
        return;
      }
      const loc = await Location.getCurrentPositionAsync({ accuracy: Location.Accuracy.High });
      setCurrentLocation(loc.coords);
    } catch (e) {
      setLocationError('Could not obtain GPS fix');
    }
  };

  const loadProject = async (id) => {
    if (!id.trim()) return;
    setLoading(true);
    try {
      const [wfRes, wpRes] = await Promise.all([
        fetch(`${API_BASE}/api/field/workflow/${id}`),
        fetch(`${API_BASE}/api/field/waypoints/${id}`),
      ]);
      if (wfRes.ok) {
        const wf = await wfRes.json();
        setWorkflow(wf);
      }
      if (wpRes.ok) {
        const wp = await wpRes.json();
        const wps = wp.waypoints || [];
        // Sort by distance from current location
        if (currentLocation) {
          wps.sort((a, b) => haversineM(currentLocation.latitude, currentLocation.longitude, a.lat, a.lng)
            - haversineM(currentLocation.latitude, currentLocation.longitude, b.lat, b.lng));
        }
        setWaypoints(wps);
      }
      setProjectId(id.trim());
    } catch (e) {
      Alert.alert('Connection Error', 'Could not reach XELTIS backend. Check connectivity.');
    } finally {
      setLoading(false);
    }
  };

  const onRefresh = useCallback(async () => {
    setRefreshing(true);
    await loadProject(projectId);
    setRefreshing(false);
  }, [projectId]);

  const haversineM = (lat1, lng1, lat2, lng2) => {
    const R = 6371000;
    const phi1 = lat1 * Math.PI / 180;
    const phi2 = lat2 * Math.PI / 180;
    const dPhi = (lat2 - lat1) * Math.PI / 180;
    const dLam = (lng2 - lng1) * Math.PI / 180;
    const a = Math.sin(dPhi / 2) ** 2 + Math.cos(phi1) * Math.cos(phi2) * Math.sin(dLam / 2) ** 2;
    return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  };

  const formatDistance = (m) => m < 1000 ? `${Math.round(m)}m` : `${(m / 1000).toFixed(1)}km`;

  const renderStageRow = (stageId, stageData) => {
    const icon = STAGE_ICONS[stageId] || 'ellipse';
    const completed = stageData.completed;
    const canProceed = stageData.dependencies_satisfied && !completed;
    const blocked = !stageData.dependencies_satisfied && !completed;

    return (
      <View key={stageId} style={[styles.stageRow, completed && styles.stageCompleted, blocked && styles.stageBlocked]}>
        <View style={[styles.stageIcon, { backgroundColor: completed ? '#1a3a1a' : blocked ? '#2a1a1a' : '#1a2a3a' }]}>
          <Ionicons
            name={completed ? 'checkmark-circle' : blocked ? 'lock-closed' : icon}
            size={20}
            color={completed ? '#44DD44' : blocked ? '#884444' : colors.accent}
          />
        </View>
        <View style={{ flex: 1, marginLeft: 12 }}>
          <Text style={[styles.stageName, completed && { color: '#44DD44' }, blocked && { color: '#884444' }]}>
            {stageId.replace(/_/g, ' ')}
          </Text>
          {!completed && (
            <Text style={styles.stageAction} numberOfLines={2}>{stageData.action}</Text>
          )}
          {stageData.completed_at && (
            <Text style={styles.stageDate}>{new Date(stageData.completed_at).toLocaleDateString()}</Text>
          )}
          {stageData.external && (
            <Text style={styles.externalBadge}>⚠ Requires external professional action</Text>
          )}
        </View>
      </View>
    );
  };

  const renderWaypoint = (wp, idx) => {
    const dist = currentLocation
      ? haversineM(currentLocation.latitude, currentLocation.longitude, wp.lat, wp.lng)
      : null;
    const priorityColor = PRIORITY_COLORS[wp.priority] || colors.accent;

    return (
      <TouchableOpacity
        key={wp.waypoint_id}
        style={[styles.waypointCard, { borderLeftColor: priorityColor }]}
        onPress={() => navigation.navigate('FieldObservation', { waypoint: wp, projectId, currentLocation })}
      >
        <View style={styles.waypointHeader}>
          <Text style={[styles.waypointPriority, { color: priorityColor }]}>{wp.priority}</Text>
          {dist !== null && (
            <Text style={styles.waypointDist}>{formatDistance(dist)} away</Text>
          )}
        </View>
        <Text style={styles.waypointId}>Waypoint {idx + 1}</Text>
        <Text style={styles.waypointCoords}>{wp.lat?.toFixed(5)}, {wp.lng?.toFixed(5)}</Text>
        {wp.recommended_obs_types?.length > 0 && (
          <Text style={styles.waypointObs}>
            Recommended: {wp.recommended_obs_types.slice(0, 2).join(', ')}
          </Text>
        )}
        <View style={styles.waypointStatus}>
          <View style={[styles.statusDot, { backgroundColor: wp.status === 'COMPLETED' ? '#44DD44' : wp.status === 'IN_PROGRESS' ? '#FFD700' : '#666' }]} />
          <Text style={styles.statusText}>{wp.status}</Text>
        </View>
      </TouchableOpacity>
    );
  };

  if (!projectId) {
    return (
      <SafeAreaView style={styles.container}>
        <View style={styles.header}>
          <Text style={styles.title}>Field Intelligence</Text>
          <Text style={styles.subtitle}>Guided exploration from assessment to evidence</Text>
        </View>
        <View style={styles.inputSection}>
          <Text style={styles.label}>Project ID</Text>
          <TextInput
            style={styles.input}
            value={inputProjectId}
            onChangeText={setInputProjectId}
            placeholder="Enter project ID..."
            placeholderTextColor={colors.textMuted}
            autoCapitalize="none"
          />
          {locationError && (
            <Text style={styles.locationWarning}>⚠ {locationError}</Text>
          )}
          {currentLocation && (
            <Text style={styles.locationOk}>
              ✓ GPS: {currentLocation.latitude.toFixed(4)}, {currentLocation.longitude.toFixed(4)}
            </Text>
          )}
          <TouchableOpacity
            style={[styles.btn, loading && styles.btnDisabled]}
            onPress={() => loadProject(inputProjectId)}
            disabled={loading}
          >
            {loading ? <ActivityIndicator color="#fff" /> : <Text style={styles.btnText}>Load Project</Text>}
          </TouchableOpacity>
        </View>
      </SafeAreaView>
    );
  }

  return (
    <SafeAreaView style={styles.container}>
      <View style={styles.header}>
        <TouchableOpacity onPress={() => setProjectId('')} style={{ flexDirection: 'row', alignItems: 'center' }}>
          <Ionicons name="arrow-back" size={18} color={colors.accent} />
          <Text style={[styles.subtitle, { marginLeft: 4 }]}>Change project</Text>
        </TouchableOpacity>
        <Text style={styles.title}>Project: {projectId}</Text>
        {currentLocation && (
          <Text style={styles.gpsStatus}>
            GPS {currentLocation.latitude.toFixed(4)}, {currentLocation.longitude.toFixed(4)}
          </Text>
        )}
      </View>

      <ScrollView
        style={{ flex: 1 }}
        refreshControl={<RefreshControl refreshing={refreshing} onRefresh={onRefresh} tintColor={colors.accent} />}
      >
        {/* Next required action */}
        {workflow?.next_required_action && (
          <View style={styles.nextActionBanner}>
            <Ionicons name="arrow-forward-circle" size={20} color={colors.accent} />
            <View style={{ flex: 1, marginLeft: 10 }}>
              <Text style={styles.nextActionLabel}>NEXT REQUIRED ACTION</Text>
              <Text style={styles.nextActionText}>{workflow.next_action_description}</Text>
            </View>
          </View>
        )}

        {/* Workflow stages */}
        {workflow?.stages && (
          <View style={styles.section}>
            <Text style={styles.sectionTitle}>Workflow Progress</Text>
            {Object.entries(workflow.stages)
              .sort((a, b) => a[1].order - b[1].order)
              .map(([id, data]) => renderStageRow(id, data))}
          </View>
        )}

        {/* Waypoints */}
        {waypoints.length > 0 && (
          <View style={styles.section}>
            <Text style={styles.sectionTitle}>
              Field Waypoints ({waypoints.filter(w => w.status === 'PENDING').length} pending)
            </Text>
            {waypoints.map((wp, i) => renderWaypoint(wp, i))}
          </View>
        )}

        {waypoints.length === 0 && workflow && (
          <View style={styles.emptyWaypoints}>
            <Ionicons name="location-outline" size={40} color={colors.textMuted} />
            <Text style={styles.emptyText}>No waypoints yet.</Text>
            <Text style={styles.emptySubtext}>Complete remote assessment to generate field waypoints.</Text>
          </View>
        )}

        <View style={{ height: 40 }} />
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#0A0A0A' },
  header: { padding: spacing.md, borderBottomWidth: 0.5, borderBottomColor: '#222' },
  title: { color: '#fff', fontSize: 20, fontWeight: '700', marginTop: 4 },
  subtitle: { color: colors.accent, fontSize: 13 },
  gpsStatus: { color: '#44DD44', fontSize: 11, marginTop: 2 },
  inputSection: { padding: spacing.md, gap: 12 },
  label: { color: '#aaa', fontSize: 13, fontWeight: '600' },
  input: {
    backgroundColor: '#1a1a1a', color: '#fff', padding: 14,
    borderRadius: radius.md, borderWidth: 1, borderColor: '#333', fontSize: 15,
  },
  locationWarning: { color: '#FFD700', fontSize: 12 },
  locationOk: { color: '#44DD44', fontSize: 12 },
  btn: { backgroundColor: colors.accent, borderRadius: radius.md, padding: 15, alignItems: 'center' },
  btnDisabled: { opacity: 0.5 },
  btnText: { color: '#fff', fontWeight: '700', fontSize: 15 },
  nextActionBanner: {
    flexDirection: 'row', alignItems: 'center',
    backgroundColor: '#0d1a2a', margin: spacing.md, padding: 14, borderRadius: radius.md,
    borderWidth: 1, borderColor: colors.accent,
  },
  nextActionLabel: { color: colors.accent, fontSize: 10, fontWeight: '800', letterSpacing: 1 },
  nextActionText: { color: '#fff', fontSize: 14, marginTop: 2 },
  section: { paddingHorizontal: spacing.md, marginBottom: spacing.md },
  sectionTitle: { color: '#aaa', fontSize: 12, fontWeight: '700', letterSpacing: 1, marginBottom: 10, marginTop: 10 },
  stageRow: {
    flexDirection: 'row', alignItems: 'flex-start',
    backgroundColor: '#111', borderRadius: radius.sm, padding: 12, marginBottom: 6,
  },
  stageCompleted: { backgroundColor: '#0d1a0d' },
  stageBlocked: { backgroundColor: '#1a0d0d', opacity: 0.7 },
  stageIcon: { width: 36, height: 36, borderRadius: 18, alignItems: 'center', justifyContent: 'center' },
  stageName: { color: '#fff', fontSize: 13, fontWeight: '600' },
  stageAction: { color: '#888', fontSize: 11, marginTop: 2 },
  stageDate: { color: '#44DD44', fontSize: 10, marginTop: 2 },
  externalBadge: { color: '#FFD700', fontSize: 10, marginTop: 2 },
  waypointCard: {
    backgroundColor: '#111', borderRadius: radius.sm, padding: 14, marginBottom: 8, borderLeftWidth: 3,
  },
  waypointHeader: { flexDirection: 'row', justifyContent: 'space-between', marginBottom: 4 },
  waypointPriority: { fontSize: 11, fontWeight: '800', letterSpacing: 1 },
  waypointDist: { color: '#aaa', fontSize: 11 },
  waypointId: { color: '#fff', fontSize: 14, fontWeight: '600' },
  waypointCoords: { color: '#888', fontSize: 11, marginTop: 2 },
  waypointObs: { color: colors.accent, fontSize: 11, marginTop: 4 },
  waypointStatus: { flexDirection: 'row', alignItems: 'center', marginTop: 6 },
  statusDot: { width: 8, height: 8, borderRadius: 4, marginRight: 6 },
  statusText: { color: '#888', fontSize: 11 },
  emptyWaypoints: { alignItems: 'center', padding: 40 },
  emptyText: { color: '#888', fontSize: 16, marginTop: 12 },
  emptySubtext: { color: '#555', fontSize: 13, textAlign: 'center', marginTop: 6 },
});
