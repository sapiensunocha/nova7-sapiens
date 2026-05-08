import React, { useState } from 'react';
import {
  View, Text, TextInput, TouchableOpacity, StyleSheet,
  KeyboardAvoidingView, Platform, ActivityIndicator, ScrollView, Alert,
} from 'react-native';
import { LinearGradient } from 'expo-linear-gradient';
import { Ionicons } from '@expo/vector-icons';
import { useAuth } from '../../context/AuthContext';
import { useNetwork } from '../../context/NetworkContext';
import { colors, spacing, radius } from '../../config/theme';

export default function LoginScreen({ navigation }) {
  const { signIn, resetPassword } = useAuth();
  const { isOnline } = useNetwork();
  const [email, setEmail]       = useState('');
  const [password, setPassword] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [loading, setLoading]   = useState(false);

  const handleLogin = async () => {
    if (!email.trim() || !password)
      return Alert.alert('Required', 'Please enter your email and password.');
    if (!isOnline)
      return Alert.alert('No connection', 'An internet connection is required to sign in.');
    setLoading(true);
    const { error } = await signIn(email.trim().toLowerCase(), password);
    setLoading(false);
    if (error) {
      const msg = error.message.includes('Email not confirmed')
        ? 'Check your email and click the confirmation link before signing in.'
        : error.message.includes('Invalid login')
        ? 'Incorrect email or password.'
        : error.message;
      Alert.alert('Sign in failed', msg);
    }
  };

  const handleForgotPassword = async () => {
    if (!email.trim()) {
      Alert.alert('Email required', 'Enter your email address first, then tap "Forgot password?".');
      return;
    }
    if (!isOnline) {
      Alert.alert('No connection', 'An internet connection is required.');
      return;
    }
    const { error } = await resetPassword(email.trim().toLowerCase());
    if (error) Alert.alert('Error', error.message);
    else Alert.alert('Email sent', `A reset link has been sent to ${email.trim()}.`);
  };

  return (
    <KeyboardAvoidingView
      behavior={Platform.OS === 'ios' ? 'padding' : 'height'}
      style={{ flex: 1, backgroundColor: colors.bg }}
    >
      <ScrollView contentContainerStyle={styles.scroll} keyboardShouldPersistTaps="handled">
        <LinearGradient
          colors={['rgba(245,158,11,0.18)', 'transparent']}
          style={styles.topGlow}
          pointerEvents="none"
        />

        {/* Logo */}
        <View style={styles.logoBlock}>
          <View style={styles.logoCircle}>
            <Text style={styles.logoText}>X</Text>
          </View>
          <Text style={styles.appName}>XELTIS</Text>
          <Text style={styles.tagline}>Earth Intelligence Platform</Text>
        </View>

        {/* Card */}
        <View style={styles.card}>
          <Text style={styles.cardTitle}>Sign In</Text>
          <Text style={styles.cardSub}>Welcome back — sign in to your account</Text>

          <View style={styles.field}>
            <Text style={styles.label}>EMAIL</Text>
            <View style={styles.inputRow}>
              <Ionicons name="mail-outline" size={18} color={colors.textMuted} style={styles.inputIcon} />
              <TextInput
                style={styles.input}
                placeholder="you@example.com"
                placeholderTextColor={colors.textMuted}
                value={email}
                onChangeText={setEmail}
                keyboardType="email-address"
                autoCapitalize="none"
                autoCorrect={false}
              />
            </View>
          </View>

          <View style={styles.field}>
            <Text style={styles.label}>PASSWORD</Text>
            <View style={styles.inputRow}>
              <Ionicons name="lock-closed-outline" size={18} color={colors.textMuted} style={styles.inputIcon} />
              <TextInput
                style={[styles.input, { flex: 1 }]}
                placeholder="••••••••"
                placeholderTextColor={colors.textMuted}
                value={password}
                onChangeText={setPassword}
                secureTextEntry={!showPass}
              />
              <TouchableOpacity onPress={() => setShowPass(!showPass)} style={styles.eyeBtn}>
                <Ionicons name={showPass ? 'eye-off-outline' : 'eye-outline'} size={18} color={colors.textMuted} />
              </TouchableOpacity>
            </View>
          </View>

          <TouchableOpacity onPress={handleForgotPassword} style={styles.forgotBtn}>
            <Text style={styles.forgotText}>Forgot password?</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={[styles.btn, loading && { opacity: 0.6 }]}
            onPress={handleLogin}
            disabled={loading}
            activeOpacity={0.85}
          >
            {loading
              ? <ActivityIndicator color={colors.bg} />
              : <Text style={styles.btnText}>SIGN IN</Text>
            }
          </TouchableOpacity>

          <View style={styles.divider}>
            <View style={styles.dividerLine} />
            <Text style={styles.dividerText}>NEW TO XELTIS?</Text>
            <View style={styles.dividerLine} />
          </View>

          <TouchableOpacity
            style={styles.ghostBtn}
            onPress={() => navigation.navigate('Register')}
            activeOpacity={0.8}
          >
            <Text style={styles.ghostBtnText}>Create Account</Text>
          </TouchableOpacity>
        </View>

        {/* Offline notice */}
        {!isOnline && (
          <View style={styles.offlineBox}>
            <Ionicons name="cloud-offline-outline" size={14} color={colors.warning} />
            <Text style={styles.offlineText}>
              You're offline. Previously cached data is available after sign-in.
            </Text>
          </View>
        )}

        <Text style={styles.footer}>Xeltis Intelligence · Nova7 Mining</Text>
      </ScrollView>
    </KeyboardAvoidingView>
  );
}

const styles = StyleSheet.create({
  scroll: {
    flexGrow: 1,
    backgroundColor: colors.bg,
    alignItems: 'center',
    paddingBottom: 48,
  },
  topGlow: { position: 'absolute', top: 0, left: 0, right: 0, height: 300 },
  logoBlock: {
    alignItems: 'center',
    marginTop: 80,
    marginBottom: 36,
  },
  logoCircle: {
    width: 84, height: 84,
    borderRadius: 42,
    backgroundColor: 'rgba(245,158,11,0.15)',
    borderWidth: 2, borderColor: colors.accent,
    alignItems: 'center', justifyContent: 'center',
    marginBottom: 16,
  },
  logoText: { fontSize: 32, fontWeight: '900', color: colors.accent },
  appName:  { fontSize: 22, fontWeight: '800', color: colors.text, letterSpacing: 6 },
  tagline:  { fontSize: 12, color: colors.textMuted, marginTop: 6, letterSpacing: 1.5 },
  card: {
    width: '90%',
    backgroundColor: colors.bgCard,
    borderRadius: radius.xl,
    padding: spacing.lg,
    borderWidth: 0.5,
    borderColor: colors.border,
  },
  cardTitle: { fontSize: 22, fontWeight: '800', color: colors.text, marginBottom: 4 },
  cardSub:   { fontSize: 13, color: colors.textMuted, marginBottom: spacing.lg },
  field:     { marginBottom: spacing.md },
  label:     { fontSize: 11, fontWeight: '700', color: colors.textMuted, letterSpacing: 1.5, marginBottom: 6 },
  inputRow: {
    flexDirection: 'row', alignItems: 'center',
    backgroundColor: colors.bgCard2,
    borderRadius: radius.md,
    borderWidth: 1, borderColor: colors.border,
    paddingHorizontal: spacing.sm,
  },
  inputIcon: { marginRight: 8 },
  input:     { flex: 1, height: 48, color: colors.text, fontSize: 15 },
  eyeBtn:    { padding: 8 },
  forgotBtn: { alignItems: 'flex-end', marginBottom: spacing.sm, marginTop: -4 },
  forgotText: { fontSize: 13, color: colors.accent, fontWeight: '600' },
  btn: {
    backgroundColor: colors.accent,
    borderRadius: radius.md,
    height: 52, alignItems: 'center', justifyContent: 'center',
    marginTop: spacing.sm,
  },
  btnText: { fontSize: 15, fontWeight: '800', color: colors.bg, letterSpacing: 1.5 },
  divider: {
    flexDirection: 'row', alignItems: 'center',
    marginVertical: spacing.lg,
  },
  dividerLine: { flex: 1, height: 0.5, backgroundColor: colors.border },
  dividerText: {
    fontSize: 11, fontWeight: '700', color: colors.textMuted,
    marginHorizontal: 12, letterSpacing: 1,
  },
  ghostBtn: {
    borderRadius: radius.md, height: 48,
    alignItems: 'center', justifyContent: 'center',
    borderWidth: 1.5, borderColor: colors.accentDark,
  },
  ghostBtnText: { fontSize: 14, fontWeight: '700', color: colors.accent },
  offlineBox: {
    flexDirection: 'row', alignItems: 'flex-start', gap: 8,
    width: '90%', marginTop: 16,
    backgroundColor: colors.warning + '14',
    borderRadius: radius.md, padding: 12,
    borderWidth: 1, borderColor: colors.warning + '33',
  },
  offlineText: { flex: 1, fontSize: 12, color: colors.warning, lineHeight: 17 },
  footer: { marginTop: 32, fontSize: 11, color: colors.textMuted, letterSpacing: 1 },
});
