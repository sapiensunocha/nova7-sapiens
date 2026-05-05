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

export default function RegisterScreen({ navigation }) {
  const { signUp } = useAuth();
  const { isOnline } = useNetwork();
  const [name, setName]         = useState('');
  const [email, setEmail]       = useState('');
  const [password, setPassword] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [loading, setLoading]   = useState(false);

  const handleRegister = async () => {
    if (!name.trim() || !email.trim() || !password)
      return Alert.alert('Champs requis', 'Veuillez remplir tous les champs.');
    if (password.length < 8)
      return Alert.alert('Mot de passe trop court', 'Minimum 8 caractères requis.');
    if (!isOnline)
      return Alert.alert('Pas de connexion', 'Une connexion internet est requise pour créer un compte.');
    setLoading(true);
    const { error } = await signUp(email.trim().toLowerCase(), password, name.trim());
    setLoading(false);
    if (error) {
      const msg = error.message.includes('already registered')
        ? 'Cet email est déjà utilisé. Essayez de vous connecter.'
        : error.message;
      return Alert.alert('Échec de la création', msg);
    }
    Alert.alert(
      'Compte créé !',
      'Un email de vérification a été envoyé à ' + email.trim() + '.\n\nOuvrez cet email et cliquez sur le lien de confirmation, puis revenez vous connecter.',
      [{ text: 'Compris', onPress: () => navigation.navigate('Login') }]
    );
  };

  return (
    <KeyboardAvoidingView
      behavior={Platform.OS === 'ios' ? 'padding' : 'height'}
      style={{ flex: 1, backgroundColor: colors.bg }}
    >
      <ScrollView contentContainerStyle={styles.scroll} keyboardShouldPersistTaps="handled">
        <LinearGradient
          colors={['rgba(245,158,11,0.15)', 'transparent']}
          style={styles.topGlow}
          pointerEvents="none"
        />

        <View style={styles.headerRow}>
          <TouchableOpacity onPress={() => navigation.goBack()} style={styles.back}>
            <Ionicons name="arrow-back" size={22} color={colors.text} />
          </TouchableOpacity>
          <Text style={styles.headerTitle}>Create Account</Text>
          <View style={{ width: 38 }} />
        </View>

        <View style={styles.logoBlock}>
          <View style={styles.logoCircle}>
            <Text style={styles.logoText}>N7</Text>
          </View>
          <Text style={styles.tagline}>Join Nova7 Mining Intelligence</Text>
        </View>

        <View style={styles.card}>
          {[
            { key: 'name',     icon: 'person-outline',      label: 'FULL NAME',  placeholder: 'John Doe', value: name,     set: setName,     type: 'default',       caps: 'words' },
            { key: 'email',    icon: 'mail-outline',         label: 'EMAIL',      placeholder: 'you@example.com', value: email,    set: setEmail,    type: 'email-address', caps: 'none' },
          ].map(f => (
            <View style={styles.field} key={f.key}>
              <Text style={styles.label}>{f.label}</Text>
              <View style={styles.inputRow}>
                <Ionicons name={f.icon} size={18} color={colors.textMuted} style={styles.inputIcon} />
                <TextInput
                  style={styles.input}
                  placeholder={f.placeholder}
                  placeholderTextColor={colors.textMuted}
                  value={f.value}
                  onChangeText={f.set}
                  keyboardType={f.type}
                  autoCapitalize={f.caps}
                  autoCorrect={false}
                />
              </View>
            </View>
          ))}

          <View style={styles.field}>
            <Text style={styles.label}>PASSWORD</Text>
            <View style={styles.inputRow}>
              <Ionicons name="lock-closed-outline" size={18} color={colors.textMuted} style={styles.inputIcon} />
              <TextInput
                style={[styles.input, { flex: 1 }]}
                placeholder="Min 8 characters"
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
            onPress={handleRegister}
            disabled={loading}
            activeOpacity={0.85}
          >
            {loading
              ? <ActivityIndicator color={colors.bg} />
              : <Text style={styles.btnText}>CREATE ACCOUNT</Text>
            }
          </TouchableOpacity>

          <View style={styles.infoBox}>
            <Ionicons name="mail-outline" size={14} color={colors.accent} style={{ marginTop: 2 }} />
            <Text style={styles.infoText}>
              Un email de vérification sera envoyé à votre adresse. Cliquez sur le lien pour activer votre compte, puis connectez-vous.
            </Text>
          </View>

          <TouchableOpacity onPress={() => navigation.navigate('Login')} style={styles.link}>
            <Text style={styles.linkText}>Déjà un compte ? <Text style={{ color: colors.accent }}>Se connecter</Text></Text>
          </TouchableOpacity>
        </View>

        <Text style={styles.terms}>By registering you agree to our Terms of Service & Privacy Policy.</Text>
      </ScrollView>
    </KeyboardAvoidingView>
  );
}

const styles = StyleSheet.create({
  scroll: { flexGrow: 1, backgroundColor: colors.bg, alignItems: 'center', paddingBottom: 40 },
  topGlow: { position: 'absolute', top: 0, left: 0, right: 0, height: 200 },
  headerRow: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between',
    width: '90%', marginTop: 56, marginBottom: 20,
  },
  back: { width: 38, height: 38, alignItems: 'center', justifyContent: 'center' },
  headerTitle: { fontSize: 18, fontWeight: '800', color: colors.text },
  logoBlock: { alignItems: 'center', marginBottom: 32 },
  logoCircle: {
    width: 64, height: 64, borderRadius: 32,
    backgroundColor: 'rgba(245,158,11,0.15)',
    borderWidth: 2, borderColor: colors.accent,
    alignItems: 'center', justifyContent: 'center', marginBottom: 12,
  },
  logoText: { fontSize: 22, fontWeight: '900', color: colors.accent },
  tagline:  { fontSize: 13, color: colors.textMuted, letterSpacing: 0.5 },
  card: {
    width: '90%', backgroundColor: colors.bgCard,
    borderRadius: radius.xl, padding: spacing.lg,
    borderWidth: 0.5, borderColor: colors.border,
  },
  field:     { marginBottom: spacing.md },
  label:     { fontSize: 11, fontWeight: '700', color: colors.textMuted, letterSpacing: 1.5, marginBottom: 6 },
  inputRow:  {
    flexDirection: 'row', alignItems: 'center',
    backgroundColor: colors.bgCard2, borderRadius: radius.md,
    borderWidth: 1, borderColor: colors.border, paddingHorizontal: spacing.sm,
  },
  inputIcon: { marginRight: 8 },
  input:     { flex: 1, height: 48, color: colors.text, fontSize: 15 },
  eyeBtn:    { padding: 8 },
  btn: {
    backgroundColor: colors.accent, borderRadius: radius.md,
    height: 52, alignItems: 'center', justifyContent: 'center', marginTop: spacing.sm,
  },
  btnText: { fontSize: 15, fontWeight: '800', color: colors.bg, letterSpacing: 1.5 },
  infoBox: {
    flexDirection: 'row', gap: 8, alignItems: 'flex-start',
    backgroundColor: colors.accent + '14',
    borderRadius: radius.md, padding: 12, marginTop: spacing.sm,
    borderWidth: 1, borderColor: colors.accent + '33',
  },
  infoText: { flex: 1, fontSize: 12, color: colors.textSub, lineHeight: 17 },
  link:    { alignItems: 'center', marginTop: spacing.lg },
  linkText: { fontSize: 14, color: colors.textSub },
  terms: { marginTop: 24, fontSize: 11, color: colors.textMuted, textAlign: 'center', width: '80%' },
});
