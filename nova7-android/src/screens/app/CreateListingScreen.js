import React, { useState } from 'react';
import {
  View, Text, StyleSheet, ScrollView, TextInput, TouchableOpacity,
  SafeAreaView, ActivityIndicator, Alert, KeyboardAvoidingView, Platform,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { useNavigation } from '@react-navigation/native';
import { useAuth } from '../../context/AuthContext';
import { colors, spacing, radius } from '../../config/theme';

const MINERALS = ['Gold', 'Copper', 'Cathode', 'Cobalt', 'Coltan', 'Lithium', 'Diamond', 'Tin', 'Iron'];
const UNITS    = ['kg', 'ton', 'gram', 'oz'];
const CURRENCIES = ['USD', 'EUR', 'CDF'];

const MINERAL_COLOR = {
  Gold: '#F59E0B', Copper: '#B45309',
  Cathode: '#0EA5E9', // LME Grade A copper cathode (99.99% Cu electrowon/refined)
  Cobalt: '#6366F1', Coltan: '#8B5CF6',
  Lithium: '#10B981', Diamond: '#60A5FA', Tin: '#6B7280', Iron: '#DC2626',
};

function SectionLabel({ label }) {
  return <Text style={styles.sectionLabel}>{label}</Text>;
}

function ChipSelector({ options, selected, onSelect, colorMap }) {
  return (
    <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={styles.chipsRow}>
      {options.map(opt => {
        const accent = colorMap?.[opt] || colors.accent;
        const isSelected = selected === opt;
        return (
          <TouchableOpacity
            key={opt}
            style={[
              styles.chip,
              isSelected && { backgroundColor: accent + '22', borderColor: accent },
              !isSelected && { borderColor: colors.border },
            ]}
            onPress={() => onSelect(opt)}
            activeOpacity={0.75}
          >
            <Text style={[styles.chipText, isSelected && { color: accent }]}>{opt}</Text>
          </TouchableOpacity>
        );
      })}
    </ScrollView>
  );
}

function StyledInput({ label, placeholder, value, onChangeText, multiline, keyboardType, style }) {
  return (
    <View style={[styles.inputWrap, style]}>
      {label ? <Text style={styles.inputLabel}>{label}</Text> : null}
      <TextInput
        style={[styles.input, multiline && styles.inputMultiline]}
        placeholder={placeholder}
        placeholderTextColor={colors.textMuted}
        value={value}
        onChangeText={onChangeText}
        multiline={multiline}
        keyboardType={keyboardType || 'default'}
        textAlignVertical={multiline ? 'top' : 'center'}
      />
    </View>
  );
}

export default function CreateListingScreen() {
  const navigation = useNavigation();
  const { supabase, session } = useAuth();

  const [form, setForm] = useState({
    title:         '',
    mineral_type:  'Gold',
    quantity:      '',
    unit:          'kg',
    price_per_unit: '',
    currency:      'USD',
    description:   '',
    location_name: '',
    lat:           '',
    lng:           '',
  });
  const [submitting, setSubmitting] = useState(false);
  const [gpsLoading, setGpsLoading] = useState(false);

  const set = (key, val) => setForm(prev => ({ ...prev, [key]: val }));

  const handleGPS = async () => {
    setGpsLoading(true);
    try {
      // Dynamic import to avoid crashing if expo-location not available
      const Location = require('expo-location');
      const { status } = await Location.requestForegroundPermissionsAsync();
      if (status !== 'granted') {
        Alert.alert('Permission denied', 'Location permission is required to use GPS.');
        return;
      }
      const loc = await Location.getCurrentPositionAsync({ accuracy: Location.Accuracy.High });
      set('lat', String(loc.coords.latitude.toFixed(6)));
      set('lng', String(loc.coords.longitude.toFixed(6)));
    } catch (err) {
      Alert.alert('GPS Error', err.message || 'Could not get location.');
    } finally {
      setGpsLoading(false);
    }
  };

  const validate = () => {
    if (!form.title.trim())          return 'Title is required';
    if (!form.quantity.trim())       return 'Quantity is required';
    if (!form.price_per_unit.trim()) return 'Price is required';
    if (isNaN(Number(form.quantity)))       return 'Quantity must be a number';
    if (isNaN(Number(form.price_per_unit))) return 'Price must be a number';
    return null;
  };

  const handleSubmit = async () => {
    const err = validate();
    if (err) { Alert.alert('Validation', err); return; }
    if (!session) { Alert.alert('Sign in required', 'Please sign in to create a listing.'); return; }

    setSubmitting(true);
    try {
      const { error } = await supabase.from('marketplace_listings').insert({
        title:              form.title.trim(),
        mineral_type:       form.mineral_type,
        quantity_available: Number(form.quantity),
        unit:               form.unit,
        price_per_unit:     Number(form.price_per_unit),
        currency:           form.currency,
        description:        form.description.trim() || null,
        location_name:      form.location_name.trim() || null,
        lat:                form.lat ? Number(form.lat) : null,
        lng:                form.lng ? Number(form.lng) : null,
        seller_id:          session.user.id,
        status:             'active',
      });
      if (error) throw error;
      Alert.alert('Success!', 'Your listing is now live.', [
        { text: 'OK', onPress: () => navigation.navigate('Market', { refresh: Date.now() }) },
      ]);
    } catch (err) {
      Alert.alert('Error', err.message || 'Failed to create listing.');
    } finally {
      setSubmitting(false);
    }
  };

  const mineralColor = MINERAL_COLOR[form.mineral_type] || colors.accent;

  return (
    <View style={styles.container}>
      <SafeAreaView>
        <View style={styles.header}>
          <TouchableOpacity style={styles.backBtn} onPress={() => navigation.goBack()}>
            <Ionicons name="arrow-back" size={20} color={colors.text} />
          </TouchableOpacity>
          <Text style={styles.headerTitle}>New Listing</Text>
          <View style={{ width: 36 }} />
        </View>
      </SafeAreaView>

      <KeyboardAvoidingView
        style={{ flex: 1 }}
        behavior={Platform.OS === 'ios' ? 'padding' : undefined}
      >
        <ScrollView showsVerticalScrollIndicator={false} contentContainerStyle={styles.form}>

          <StyledInput
            label="Title *"
            placeholder="e.g., Premium Grade DRC Gold Ore"
            value={form.title}
            onChangeText={v => set('title', v)}
          />

          <SectionLabel label="Mineral Type *" />
          <ChipSelector
            options={MINERALS}
            selected={form.mineral_type}
            onSelect={v => set('mineral_type', v)}
            colorMap={MINERAL_COLOR}
          />

          <View style={styles.row}>
            <StyledInput
              label="Quantity *"
              placeholder="e.g., 500"
              value={form.quantity}
              onChangeText={v => set('quantity', v)}
              keyboardType="numeric"
              style={{ flex: 1 }}
            />
            <View style={{ width: 12 }} />
            <View style={{ flex: 1 }}>
              <Text style={styles.inputLabel}>Unit *</Text>
              <ChipSelector
                options={UNITS}
                selected={form.unit}
                onSelect={v => set('unit', v)}
              />
            </View>
          </View>

          <View style={styles.row}>
            <StyledInput
              label="Price per unit *"
              placeholder="e.g., 58000"
              value={form.price_per_unit}
              onChangeText={v => set('price_per_unit', v)}
              keyboardType="numeric"
              style={{ flex: 1 }}
            />
            <View style={{ width: 12 }} />
            <View style={{ flex: 1 }}>
              <Text style={styles.inputLabel}>Currency</Text>
              <ChipSelector
                options={CURRENCIES}
                selected={form.currency}
                onSelect={v => set('currency', v)}
              />
            </View>
          </View>

          <StyledInput
            label="Description"
            placeholder="Describe your mineral lot, grade, origin, certifications..."
            value={form.description}
            onChangeText={v => set('description', v)}
            multiline
          />

          <StyledInput
            label="Location Name"
            placeholder="e.g., Kolwezi, Lualaba Province"
            value={form.location_name}
            onChangeText={v => set('location_name', v)}
          />

          <View style={styles.gpsRow}>
            <StyledInput
              placeholder="Latitude"
              value={form.lat}
              onChangeText={v => set('lat', v)}
              keyboardType="numeric"
              style={{ flex: 1 }}
            />
            <View style={{ width: 8 }} />
            <StyledInput
              placeholder="Longitude"
              value={form.lng}
              onChangeText={v => set('lng', v)}
              keyboardType="numeric"
              style={{ flex: 1 }}
            />
            <TouchableOpacity style={styles.gpsBtn} onPress={handleGPS} disabled={gpsLoading} activeOpacity={0.8}>
              {gpsLoading
                ? <ActivityIndicator size="small" color={colors.accent} />
                : <Ionicons name="locate" size={18} color={colors.accent} />}
            </TouchableOpacity>
          </View>

          {/* Photo section */}
          <SectionLabel label="Photos (up to 5)" />
          <View style={styles.photoGrid}>
            {[0, 1, 2, 3, 4].map(i => (
              <TouchableOpacity
                key={i}
                style={[styles.photoSlot, { borderColor: mineralColor + '44' }]}
                onPress={() => Alert.alert('Coming soon', 'Photo upload requires camera roll permission.')}
                activeOpacity={0.75}
              >
                <Ionicons name="camera-outline" size={22} color={colors.textMuted} />
              </TouchableOpacity>
            ))}
          </View>
          <Text style={styles.photoNote}>Photo upload requires camera roll permission.</Text>

          {/* Preview price */}
          {form.price_per_unit && form.quantity ? (
            <View style={[styles.previewBox, { borderColor: mineralColor + '55' }]}>
              <Text style={styles.previewLabel}>Listing Preview</Text>
              <Text style={[styles.previewPrice, { color: mineralColor }]}>
                ${Number(form.price_per_unit).toLocaleString()} / {form.unit}
              </Text>
              <Text style={styles.previewSub}>
                {form.quantity} {form.unit} available · Total value: $
                {(Number(form.price_per_unit) * Number(form.quantity)).toLocaleString()}
              </Text>
            </View>
          ) : null}

          <TouchableOpacity
            style={[styles.submitBtn, { backgroundColor: mineralColor }, submitting && { opacity: 0.7 }]}
            onPress={handleSubmit}
            disabled={submitting}
            activeOpacity={0.85}
          >
            {submitting
              ? <ActivityIndicator color={colors.bg} />
              : (
                <>
                  <Ionicons name="checkmark-circle" size={20} color={colors.bg} />
                  <Text style={styles.submitBtnText}>Publish Listing</Text>
                </>
              )}
          </TouchableOpacity>

          <View style={{ height: 40 }} />
        </ScrollView>
      </KeyboardAvoidingView>
    </View>
  );
}

const styles = StyleSheet.create({
  container:    { flex: 1, backgroundColor: colors.bg },
  header: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between',
    paddingHorizontal: spacing.md, paddingTop: 12, paddingBottom: 10,
  },
  headerTitle:  { fontSize: 20, fontWeight: '900', color: colors.text },
  backBtn: {
    width: 36, height: 36, borderRadius: radius.full,
    backgroundColor: colors.bgCard, borderWidth: 0.5, borderColor: colors.border,
    alignItems: 'center', justifyContent: 'center',
  },

  form:          { paddingHorizontal: spacing.md, paddingTop: 8 },
  sectionLabel:  { fontSize: 12, fontWeight: '700', color: colors.textMuted, marginBottom: 8, marginTop: 16 },

  inputWrap:     { marginBottom: 12 },
  inputLabel:    { fontSize: 12, fontWeight: '700', color: colors.textMuted, marginBottom: 6 },
  input: {
    backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 12,
    color: colors.text, fontSize: 14, borderWidth: 0.5, borderColor: colors.border,
  },
  inputMultiline: { height: 100, paddingTop: 12 },

  row:           { flexDirection: 'row', alignItems: 'flex-start' },
  chipsRow:      { gap: 8, paddingBottom: 4 },
  chip: {
    paddingHorizontal: 12, paddingVertical: 7, borderRadius: radius.full,
    backgroundColor: colors.bgCard, borderWidth: 1, borderColor: colors.border,
  },
  chipText:      { fontSize: 12, fontWeight: '700', color: colors.textMuted },

  gpsRow:        { flexDirection: 'row', alignItems: 'flex-end', gap: 0, marginBottom: 12 },
  gpsBtn: {
    width: 46, height: 46, borderRadius: radius.md, marginLeft: 8,
    backgroundColor: colors.bgCard, borderWidth: 0.5, borderColor: colors.accent + '55',
    alignItems: 'center', justifyContent: 'center',
  },

  photoGrid:     { flexDirection: 'row', gap: 8, marginBottom: 6 },
  photoSlot: {
    width: 58, height: 58, borderRadius: radius.md,
    backgroundColor: colors.bgCard, borderWidth: 1, borderStyle: 'dashed',
    alignItems: 'center', justifyContent: 'center',
  },
  photoNote:     { fontSize: 11, color: colors.textMuted, marginBottom: 16 },

  previewBox: {
    backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 14,
    borderWidth: 1, marginBottom: 16,
  },
  previewLabel:  { fontSize: 11, color: colors.textMuted, marginBottom: 4 },
  previewPrice:  { fontSize: 24, fontWeight: '900' },
  previewSub:    { fontSize: 12, color: colors.textMuted, marginTop: 4 },

  submitBtn: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'center', gap: 8,
    borderRadius: radius.full, paddingVertical: 16, marginTop: 8,
    shadowOffset: { width: 0, height: 4 }, shadowOpacity: 0.4, shadowRadius: 8, elevation: 6,
  },
  submitBtnText: { fontSize: 16, fontWeight: '900', color: colors.bg },
});
