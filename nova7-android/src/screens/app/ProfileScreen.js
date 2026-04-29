import React, { useState } from 'react';
import {
  View, Text, ScrollView, TouchableOpacity, StyleSheet,
  SafeAreaView, Alert, Switch,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { LinearGradient } from 'expo-linear-gradient';
import { useAuth } from '../../context/AuthContext';
import { colors, spacing, radius } from '../../config/theme';
import { API_BASE } from '../../services/api';

const VERSION = '1.0.0';

function Row({ icon, label, value, onPress, right, accent }) {
  return (
    <TouchableOpacity
      style={styles.row}
      onPress={onPress}
      disabled={!onPress}
      activeOpacity={onPress ? 0.7 : 1}
    >
      <View style={[styles.rowIcon, { backgroundColor: (accent || colors.accent) + '18' }]}>
        <Ionicons name={icon} size={18} color={accent || colors.accent} />
      </View>
      <View style={{ flex: 1 }}>
        <Text style={styles.rowLabel}>{label}</Text>
        {value ? <Text style={styles.rowValue}>{value}</Text> : null}
      </View>
      {right || (onPress && <Ionicons name="chevron-forward" size={16} color={colors.textMuted} />)}
    </TouchableOpacity>
  );
}

export default function ProfileScreen() {
  const { session, signOut } = useAuth();
  const user = session?.user;
  const name = user?.user_metadata?.full_name || user?.email?.split('@')[0] || 'Analyst';
  const email = user?.email || '';
  const initial = name.charAt(0).toUpperCase();

  const [notifications, setNotifications] = useState(true);

  const handleSignOut = () => {
    Alert.alert('Sign out', 'Are you sure?', [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Sign out', style: 'destructive', onPress: signOut },
    ]);
  };

  return (
    <View style={{ flex: 1, backgroundColor: colors.bg }}>
      <ScrollView showsVerticalScrollIndicator={false}>
        <SafeAreaView>
          <LinearGradient
            colors={['rgba(245,158,11,0.1)', 'transparent']}
            style={styles.topGlow}
            pointerEvents="none"
          />

          {/* Avatar */}
          <View style={styles.avatarBlock}>
            <View style={styles.avatarRing}>
              <View style={styles.avatar}>
                <Text style={styles.avatarText}>{initial}</Text>
              </View>
            </View>
            <Text style={styles.userName}>{name}</Text>
            <Text style={styles.userEmail}>{email}</Text>
            <View style={styles.badgeRow}>
              <View style={styles.badge}>
                <Ionicons name="shield-checkmark" size={12} color={colors.success} />
                <Text style={styles.badgeText}>Verified Analyst</Text>
              </View>
              <View style={[styles.badge, { borderColor: colors.accent + '44' }]}>
                <Ionicons name="globe" size={12} color={colors.accent} />
                <Text style={[styles.badgeText, { color: colors.accent }]}>Nova7 Pro</Text>
              </View>
            </View>
          </View>
        </SafeAreaView>

        {/* Account section */}
        <Text style={styles.sectionLabel}>ACCOUNT</Text>
        <View style={styles.card}>
          <Row icon="person-outline"       label="Full Name"    value={name}     />
          <Row icon="mail-outline"         label="Email"        value={email}    />
          <Row icon="key-outline"          label="Change Password" onPress={() => Alert.alert('Password reset', 'A reset link will be sent to ' + email)} />
        </View>

        {/* Preferences */}
        <Text style={styles.sectionLabel}>PREFERENCES</Text>
        <View style={styles.card}>
          <Row
            icon="notifications-outline"
            label="Notifications"
            right={
              <Switch
                value={notifications}
                onValueChange={setNotifications}
                thumbColor={notifications ? colors.accent : colors.textMuted}
                trackColor={{ false: colors.border, true: colors.accent + '44' }}
              />
            }
          />
          <Row icon="language-outline"    label="Language"     value="English"  />
          <Row icon="moon-outline"        label="Theme"        value="Dark"     />
        </View>

        {/* App info */}
        <Text style={styles.sectionLabel}>INTEL PLATFORM</Text>
        <View style={styles.card}>
          <Row icon="server-outline"      label="Backend"      value="Google Cloud Run" accent={colors.info} />
          <Row icon="globe-outline"       label="API Endpoint" value={API_BASE.replace('https://', '')} accent={colors.info} />
          <Row icon="layers-outline"      label="Engines Active" value="8 intelligence modules" accent={colors.success} />
          <Row icon="satellite-outline"   label="Satellite Data" value="Google Earth Engine" accent={colors.purple} />
        </View>

        {/* About */}
        <Text style={styles.sectionLabel}>ABOUT</Text>
        <View style={styles.card}>
          <Row icon="information-circle-outline" label="Version"  value={`Nova7 Mining v${VERSION}`} />
          <Row icon="business-outline"           label="Made by"  value="Xeltis Intelligence" />
          <Row icon="shield-outline"             label="Privacy"  onPress={() => Alert.alert('Privacy', 'Your data is secured with Supabase Auth and stored in encrypted databases.')} />
        </View>

        {/* Sign out */}
        <TouchableOpacity style={styles.signOutBtn} onPress={handleSignOut} activeOpacity={0.8}>
          <Ionicons name="log-out-outline" size={20} color={colors.error} />
          <Text style={styles.signOutText}>Sign Out</Text>
        </TouchableOpacity>

        <View style={{ height: 48 }} />
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  topGlow: { position: 'absolute', top: 0, left: 0, right: 0, height: 250 },
  avatarBlock: { alignItems: 'center', paddingTop: 40, paddingBottom: 28 },
  avatarRing: {
    width: 96, height: 96, borderRadius: 48,
    borderWidth: 2, borderColor: colors.accent + '66',
    alignItems: 'center', justifyContent: 'center',
    marginBottom: 14,
  },
  avatar: {
    width: 82, height: 82, borderRadius: 41,
    backgroundColor: colors.accent + '22',
    borderWidth: 2, borderColor: colors.accent,
    alignItems: 'center', justifyContent: 'center',
  },
  avatarText:  { fontSize: 34, fontWeight: '900', color: colors.accent },
  userName:    { fontSize: 22, fontWeight: '800', color: colors.text },
  userEmail:   { fontSize: 13, color: colors.textMuted, marginTop: 4 },
  badgeRow:    { flexDirection: 'row', gap: 8, marginTop: 12 },
  badge: {
    flexDirection: 'row', alignItems: 'center', gap: 5,
    paddingHorizontal: 10, paddingVertical: 5,
    borderRadius: radius.full, borderWidth: 1,
    backgroundColor: colors.bgCard, borderColor: colors.success + '44',
  },
  badgeText:  { fontSize: 11, fontWeight: '700', color: colors.success },
  sectionLabel: {
    fontSize: 11, fontWeight: '700', color: colors.textMuted, letterSpacing: 1.5,
    paddingHorizontal: spacing.md, marginTop: 20, marginBottom: 8,
  },
  card: {
    marginHorizontal: spacing.md,
    backgroundColor: colors.bgCard,
    borderRadius: radius.lg, overflow: 'hidden',
    borderWidth: 0.5, borderColor: colors.border,
  },
  row: {
    flexDirection: 'row', alignItems: 'center', gap: 12,
    padding: 14, borderBottomWidth: 0.5, borderColor: colors.border,
  },
  rowIcon: { width: 34, height: 34, borderRadius: radius.sm, alignItems: 'center', justifyContent: 'center' },
  rowLabel: { fontSize: 14, fontWeight: '600', color: colors.text },
  rowValue: { fontSize: 12, color: colors.textMuted, marginTop: 1 },
  signOutBtn: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'center', gap: 8,
    marginHorizontal: spacing.md, marginTop: 24,
    backgroundColor: colors.error + '14',
    borderRadius: radius.lg, padding: 16,
    borderWidth: 1, borderColor: colors.error + '33',
  },
  signOutText: { fontSize: 15, fontWeight: '800', color: colors.error },
});
