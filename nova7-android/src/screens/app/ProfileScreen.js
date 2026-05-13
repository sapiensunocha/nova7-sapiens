import React, { useState, useEffect } from 'react';
import {
  View, Text, ScrollView, TouchableOpacity, StyleSheet,
  SafeAreaView, Alert, Switch, Image, ActivityIndicator, TextInput,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { LinearGradient } from 'expo-linear-gradient';
import { useAuth } from '../../context/AuthContext';
import { useNetwork } from '../../context/NetworkContext';
import { colors, spacing, radius } from '../../config/theme';
import { API_BASE } from '../../services/api';

const VERSION = '2.3.0';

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
  const { session, signOut, supabase } = useAuth();
  const { isOnline } = useNetwork();
  const user = session?.user;

  const [profile, setProfile]   = useState(null);
  const [loading, setLoading]   = useState(true);
  const [notifications, setNotifications] = useState(true);
  const [discountCode, setDiscountCode] = useState('');
  const [redeemLoading, setRedeemLoading] = useState(false);
  const [redeemed, setRedeemed] = useState(false);

  useEffect(() => {
    if (!user) { setLoading(false); return; }
    const load = async () => {
      if (isOnline) {
        const { data } = await supabase
          .from('user_profiles_extended')
          .select('display_name, avatar_url, role, is_verified, location, bio')
          .eq('id', user.id)
          .single();
        setProfile(data);
      }
      setLoading(false);
    };
    load();
  }, [user, isOnline]);

  const name    = profile?.display_name || user?.user_metadata?.full_name || user?.email?.split('@')[0] || 'Analyst';
  const email   = user?.email || '';
  const role    = profile?.role || 'Xeltis Member';
  const initial = name.charAt(0).toUpperCase();

  const handleSignOut = () => {
    Alert.alert('Sign out', 'Are you sure you want to sign out?', [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Sign out', style: 'destructive', onPress: signOut },
    ]);
  };

  const handleRedeemCode = async () => {
    if (!discountCode.trim()) return;
    setRedeemLoading(true);
    try {
      const { data, error } = await supabase.rpc('redeem_discount_code', { p_code: discountCode.trim().toUpperCase() });
      if (error) throw error;
      if (data?.success) {
        setRedeemed(true);
        setDiscountCode('');
        Alert.alert('🎉 Code Activated!', 'Your subscription has been unlocked. Enjoy full access to all Xeltis features.');
      } else {
        Alert.alert('Invalid Code', data?.error || 'This code is not valid or has already been used.');
      }
    } catch (e) {
      Alert.alert('Error', e.message || 'Could not redeem code. Please try again.');
    } finally {
      setRedeemLoading(false);
    }
  };

  const handlePasswordReset = () => {
    Alert.alert(
      'Reset password',
      `A reset link will be sent to ${email}. Continue?`,
      [
        { text: 'Cancel', style: 'cancel' },
        {
          text: 'Send link',
          onPress: async () => {
            const { error } = await supabase.auth.resetPasswordForEmail(email);
            if (error) Alert.alert('Error', error.message);
            else Alert.alert('Sent', 'Check your email for the reset link.');
          },
        },
      ]
    );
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
            {loading ? (
              <View style={styles.avatarRing}>
                <ActivityIndicator color={colors.accent} />
              </View>
            ) : profile?.avatar_url ? (
              <View style={styles.avatarRing}>
                <Image source={{ uri: profile.avatar_url }} style={styles.avatarImage} />
              </View>
            ) : (
              <View style={styles.avatarRing}>
                <View style={styles.avatar}>
                  <Text style={styles.avatarText}>{initial}</Text>
                </View>
              </View>
            )}

            {/* Online dot */}
            <View style={styles.onlineDot} />

            <Text style={styles.userName}>{name}</Text>
            <Text style={styles.userEmail}>{email}</Text>
            <Text style={styles.userRole}>{role}</Text>

            {profile?.location ? (
              <View style={styles.locationRow}>
                <Ionicons name="location-outline" size={12} color={colors.textMuted} />
                <Text style={styles.locationText}>{profile.location}</Text>
              </View>
            ) : null}

            <View style={styles.badgeRow}>
              {profile?.is_verified && (
                <View style={styles.badge}>
                  <Ionicons name="shield-checkmark" size={12} color={colors.success} />
                  <Text style={styles.badgeText}>Verified</Text>
                </View>
              )}
              <View style={[styles.badge, { borderColor: colors.accent + '44' }]}>
                <Ionicons name="globe" size={12} color={colors.accent} />
                <Text style={[styles.badgeText, { color: colors.accent }]}>Nova7 Pro</Text>
              </View>
              {!isOnline && (
                <View style={[styles.badge, { borderColor: colors.warning + '44' }]}>
                  <Ionicons name="cloud-offline-outline" size={12} color={colors.warning} />
                  <Text style={[styles.badgeText, { color: colors.warning }]}>Offline</Text>
                </View>
              )}
            </View>
          </View>
        </SafeAreaView>

        {/* Account */}
        <Text style={styles.sectionLabel}>ACCOUNT</Text>
        <View style={styles.card}>
          <Row icon="person-outline"    label="Display Name"     value={name}  />
          <Row icon="mail-outline"      label="Email"            value={email} />
          {profile?.bio ? <Row icon="document-text-outline" label="Bio" value={profile.bio} /> : null}
          <Row icon="key-outline"       label="Change Password"  onPress={handlePasswordReset} />
        </View>

        {/* Preferences */}
        <Text style={styles.sectionLabel}>PREFERENCES</Text>
        <View style={styles.card}>
          <Row
            icon="notifications-outline"
            label="Push Notifications"
            right={
              <Switch
                value={notifications}
                onValueChange={setNotifications}
                thumbColor={notifications ? colors.accent : colors.textMuted}
                trackColor={{ false: colors.border, true: colors.accent + '44' }}
              />
            }
          />
          <Row icon="language-outline" label="Language"  value="English"  />
          <Row icon="moon-outline"     label="Theme"     value="Dark"     />
        </View>

        {/* Offline */}
        <Text style={styles.sectionLabel}>OFFLINE MODE</Text>
        <View style={styles.card}>
          <Row
            icon="cloud-offline-outline"
            label="Offline Cache"
            value="Last 20 scans stored locally"
            accent={colors.info}
          />
          <Row
            icon="sync-outline"
            label="Auto-sync on reconnect"
            value="Queued actions sync when online"
            accent={colors.info}
          />
          <Row
            icon="map-outline"
            label="DRC Geology Database"
            value="Embedded offline mineral map"
            accent={colors.success}
          />
        </View>

        {/* Platform info */}
        <Text style={styles.sectionLabel}>INTEL PLATFORM</Text>
        <View style={styles.card}>
          <Row icon="server-outline"    label="Backend"         value="Google Cloud Run"        accent={colors.info}    />
          <Row icon="globe-outline"     label="API Endpoint"    value={API_BASE.replace('https://', '')} accent={colors.info} />
          <Row icon="layers-outline"    label="Active Engines"  value="12 intelligence modules"  accent={colors.success} />
          <Row icon="satellite-outline" label="Satellite Data"  value="Google Earth Engine"      accent={colors.purple}  />
          <Row icon="leaf-outline"      label="Agriculture AI"  value="Crop & soil intelligence" accent="#84CC16"        />
        </View>

        {/* About */}
        <Text style={styles.sectionLabel}>ABOUT</Text>
        <View style={styles.card}>
          <Row icon="information-circle-outline" label="Version"  value={`Xeltis Mobile v${VERSION}`} />
          <Row icon="business-outline"           label="Made by"  value="Xeltis Intelligence"   />
          <Row
            icon="shield-outline"
            label="Privacy"
            onPress={() => Alert.alert('Privacy', 'Your data is secured with Supabase Auth and stored in encrypted databases. Offline data is stored in SecureStore on your device.')}
          />
        </View>

        {/* Discount / Access Code */}
        <Text style={styles.sectionLabel}>ACCESS CODE</Text>
        <View style={[styles.card, { padding: 16 }]}>
          {redeemed ? (
            <View style={{ alignItems: 'center', gap: 6 }}>
              <Ionicons name="checkmark-circle" size={36} color={colors.success} />
              <Text style={{ color: colors.success, fontWeight: '800', fontSize: 15 }}>Subscription Unlocked</Text>
              <Text style={{ color: colors.textMuted, fontSize: 12, textAlign: 'center' }}>Full access granted via discount code.</Text>
            </View>
          ) : (
            <>
              <Text style={{ color: colors.text, fontWeight: '700', fontSize: 14, marginBottom: 4 }}>Have a discount code?</Text>
              <Text style={{ color: colors.textMuted, fontSize: 12, marginBottom: 12 }}>Enter it below to unlock your subscription for free.</Text>
              <View style={{ flexDirection: 'row', gap: 8 }}>
                <TextInput
                  style={styles.codeInput}
                  value={discountCode}
                  onChangeText={t => setDiscountCode(t.toUpperCase())}
                  placeholder="XELTIS-XXXXXXXX"
                  placeholderTextColor={colors.textMuted}
                  autoCapitalize="characters"
                  autoCorrect={false}
                />
                <TouchableOpacity
                  style={[styles.redeemBtn, redeemLoading && { opacity: 0.6 }]}
                  onPress={handleRedeemCode}
                  disabled={redeemLoading || !discountCode.trim()}
                  activeOpacity={0.8}
                >
                  {redeemLoading
                    ? <ActivityIndicator size="small" color="#000" />
                    : <Text style={styles.redeemBtnText}>Apply</Text>}
                </TouchableOpacity>
              </View>
            </>
          )}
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
  avatarImage: { width: 82, height: 82, borderRadius: 41 },
  avatarText:  { fontSize: 34, fontWeight: '900', color: colors.accent },
  onlineDot: {
    position: 'absolute',
    top: 68, right: '38%',
    width: 14, height: 14,
    borderRadius: 7,
    backgroundColor: colors.success,
    borderWidth: 2, borderColor: colors.bg,
  },
  userName:  { fontSize: 22, fontWeight: '800', color: colors.text },
  userEmail: { fontSize: 13, color: colors.textMuted, marginTop: 4 },
  userRole:  { fontSize: 12, color: colors.accent, fontWeight: '700', marginTop: 4, letterSpacing: 0.5 },
  locationRow: { flexDirection: 'row', alignItems: 'center', gap: 4, marginTop: 6 },
  locationText: { fontSize: 12, color: colors.textMuted },
  badgeRow:  { flexDirection: 'row', gap: 8, marginTop: 12, flexWrap: 'wrap', justifyContent: 'center' },
  badge: {
    flexDirection: 'row', alignItems: 'center', gap: 5,
    paddingHorizontal: 10, paddingVertical: 5,
    borderRadius: radius.full, borderWidth: 1,
    backgroundColor: colors.bgCard, borderColor: colors.success + '44',
  },
  badgeText: { fontSize: 11, fontWeight: '700', color: colors.success },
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
  rowIcon:  { width: 34, height: 34, borderRadius: radius.sm, alignItems: 'center', justifyContent: 'center' },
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
  codeInput: {
    flex: 1, height: 46,
    backgroundColor: colors.bg,
    borderWidth: 1, borderColor: colors.border,
    borderRadius: radius.md,
    paddingHorizontal: 12,
    color: colors.text,
    fontSize: 14, fontWeight: '700', letterSpacing: 1,
  },
  redeemBtn: {
    height: 46, paddingHorizontal: 18,
    backgroundColor: colors.accent,
    borderRadius: radius.md,
    alignItems: 'center', justifyContent: 'center',
  },
  redeemBtnText: { color: '#000', fontWeight: '800', fontSize: 14 },
});
