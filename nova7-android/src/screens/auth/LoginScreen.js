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
    if (!email.trim() || !password) return Alert.alert('Requis', 'Entrez votre email et mot de passe.');
    if (!isOnline) return Alert.alert('Pas de connexion', 'Connexion internet requise pour se connecter.');
    setLoading(true);
    const { error } = await signIn(email.trim().toLowerCase(), password);
    setLoading(false);
    if (error) {
      const msg = error.message.includes('Email not confirmed')
        ? 'Vérifiez votre email et cliquez sur le lien de confirmation avant de vous connecter.'
        : error.message.includes('Invalid login')
        ? 'Email ou mot de passe incorrect.'
        : error.message;
      Alert.alert('Connexion échouée', msg);
    }
  };

  const handleForgotPassword = async () => {
    if (!email.trim()) {
      Alert.alert('Email requis', 'Entrez votre adresse email d\'abord, puis appuyez sur "Mot de passe oublié".');
      return;
    }
    if (!isOnline) { Alert.alert('Pas de connexion', 'Connexion internet requise.'); return; }
    const { error } = await resetPassword(email.trim().toLowerCase());
    if (error) Alert.alert('Erreur', error.message);
    else Alert.alert('Email envoyé', 'Un lien de réinitialisation a été envoyé à ' + email.trim() + '.');
  };

  return (
    <KeyboardAvoidingView
      behavior={Platform.OS === 'ios' ? 'padding' : 'height'}
      style={{ flex: 1, backgroundColor: colors.bg }}
    >
      <ScrollView contentContainerStyle={styles.scroll} keyboardShouldPersistTaps="handled">
        {/* Header gradient accent */}
        <LinearGradient
          colors={['rgba(245,158,11,0.18)', 'transparent']}
          style={styles.topGlow}
          pointerEvents="none"
        />

        {/* Logo */}
        <View style={styles.logoBlock}>
          <View style={styles.logoCircle}>
            <Text style={styles.logoText}>N7</Text>
          </View>
          <Text style={styles.appName}>NOVA7 MINING</Text>
          <Text style={styles.tagline}>Earth Intelligence Platform</Text>
        </View>

        {/* Card */}
        <View style={styles.card}>
          <Text style={styles.cardTitle}>Sign In</Text>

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
            <Text style={styles.dividerText}>NEW HERE?</Text>
            <View style={styles.dividerLine} />
          </View>

          <TouchableOpacity onPress={handleForgotPassword} style={styles.forgotBtn}>
            <Text style={styles.forgotText}>Mot de passe oublié ?</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={styles.ghostBtn}
            onPress={() => navigation.navigate('Register')}
            activeOpacity={0.8}
          >
            <Text style={styles.ghostBtnText}>Créer un compte</Text>
          </TouchableOpacity>
        </View>

        <Text style={styles.footer}>Nova7 Mining · Xeltis Intelligence</Text>
      </ScrollView>
    </KeyboardAvoidingView>
  );
}

const styles = StyleSheet.create({
  scroll: {
    flexGrow: 1,
    backgroundColor: colors.bg,
    alignItems: 'center',
    paddingBottom: 40,
  },
  topGlow: {
    position: 'absolute', top: 0, left: 0, right: 0, height: 300,
  },
  logoBlock: {
    alignItems: 'center',
    marginTop: 90,
    marginBottom: 40,
  },
  logoCircle: {
    width: 80, height: 80,
    borderRadius: 40,
    backgroundColor: 'rgba(245,158,11,0.15)',
    borderWidth: 2, borderColor: colors.accent,
    alignItems: 'center', justifyContent: 'center',
    marginBottom: 16,
  },
  logoText: { fontSize: 28, fontWeight: '900', color: colors.accent, letterSpacing: 2 },
  appName:  { fontSize: 20, fontWeight: '800', color: colors.text, letterSpacing: 4 },
  tagline:  { fontSize: 12, color: colors.textMuted, marginTop: 6, letterSpacing: 1.5 },
  card: {
    width: '90%',
    backgroundColor: colors.bgCard,
    borderRadius: radius.xl,
    padding: spacing.lg,
    borderWidth: 0.5,
    borderColor: colors.border,
  },
  cardTitle: {
    fontSize: 22, fontWeight: '800', color: colors.text,
    marginBottom: spacing.lg,
  },
  field:    { marginBottom: spacing.md },
  label:    { fontSize: 11, fontWeight: '700', color: colors.textMuted, letterSpacing: 1.5, marginBottom: 6 },
  inputRow: {
    flexDirection: 'row', alignItems: 'center',
    backgroundColor: colors.bgCard2,
    borderRadius: radius.md,
    borderWidth: 1, borderColor: colors.border,
    paddingHorizontal: spacing.sm,
  },
  inputIcon: { marginRight: 8 },
  input: {
    flex: 1, height: 48,
    color: colors.text, fontSize: 15,
  },
  eyeBtn: { padding: 8 },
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
  dividerText: { fontSize: 11, fontWeight: '700', color: colors.textMuted, marginHorizontal: 12, letterSpacing: 1 },
  forgotBtn:  { alignItems: 'center', marginBottom: spacing.md },
  forgotText: { fontSize: 13, color: colors.accent, fontWeight: '600' },
  ghostBtn: {
    borderRadius: radius.md, height: 48,
    alignItems: 'center', justifyContent: 'center',
    borderWidth: 1.5, borderColor: colors.accentDark,
  },
  ghostBtnText: { fontSize: 14, fontWeight: '700', color: colors.accent },
  footer: { marginTop: 32, fontSize: 11, color: colors.textMuted, letterSpacing: 1 },
});
