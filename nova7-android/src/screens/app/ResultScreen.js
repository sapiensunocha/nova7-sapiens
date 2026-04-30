import React, { useState, useRef, useEffect } from 'react';
import {
  View, Text, ScrollView, TouchableOpacity, StyleSheet,
  SafeAreaView, Share, Alert, Animated, Easing,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { useNavigation, useRoute } from '@react-navigation/native';
import { colors, spacing, radius } from '../../config/theme';

// ── Helpers ───────────────────────────────────────────────────────────────────

function stripHtml(html) {
  if (!html || typeof html !== 'string') return '';
  return html
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/p>/gi, '\n\n')
    .replace(/<\/h[1-6]>/gi, '\n')
    .replace(/<[^>]+>/g, '')
    .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&nbsp;/g, ' ').replace(/&#\d+;/g, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function stripMarkdown(md) {
  if (!md || typeof md !== 'string') return '';
  return md
    .replace(/#{1,6}\s+/g, '')
    .replace(/\*\*(.+?)\*\*/g, '$1')
    .replace(/\*(.+?)\*/g, '$1')
    .replace(/`(.+?)`/g, '$1')
    .replace(/\[(.+?)\]\(.+?\)/g, '$1')
    .replace(/^\s*[-*+]\s+/gm, '• ')
    .replace(/^\s*\d+\.\s+/gm, '')
    .replace(/---/g, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function renderValue(v) {
  if (v === null || v === undefined) return '—';
  if (typeof v === 'boolean') return v ? 'Yes' : 'No';
  if (typeof v === 'number') return Number.isInteger(v) ? v.toLocaleString() : v.toFixed(4);
  if (Array.isArray(v)) return v.map(i => (typeof i === 'object' ? JSON.stringify(i) : String(i))).join(', ');
  return String(v);
}

// ── Sub-components ────────────────────────────────────────────────────────────

function MarkdownBlock({ text, accent }) {
  const lines = text.split('\n').filter(l => l.trim());
  return (
    <View style={styles.mdBlock}>
      {lines.map((line, i) => {
        const isHeader = /^#{1,3}\s/.test(line);
        const isBullet = line.startsWith('• ') || line.startsWith('- ') || line.startsWith('* ');
        const clean = line.replace(/^#{1,3}\s/, '').replace(/^[•\-\*]\s/, '');
        return (
          <Text
            key={i}
            style={[
              styles.mdLine,
              isHeader && [styles.mdHeader, { color: accent }],
              isBullet && styles.mdBullet,
            ]}
          >
            {isBullet ? `• ${clean}` : clean}
          </Text>
        );
      })}
    </View>
  );
}

function StatGrid({ data, accent }) {
  const entries = Object.entries(data).filter(([, v]) => v !== null && v !== undefined && v !== '');
  if (!entries.length) return null;
  return (
    <View style={styles.statGrid}>
      {entries.map(([k, v]) => (
        <View key={k} style={styles.statBox}>
          <Text style={[styles.statVal, { color: accent }]} numberOfLines={2}>
            {renderValue(v)}
          </Text>
          <Text style={styles.statKey} numberOfLines={1}>
            {k.replace(/_/g, ' ')}
          </Text>
        </View>
      ))}
    </View>
  );
}

function Section({ title, children, accent, delay = 0 }) {
  const fade  = useRef(new Animated.Value(0)).current;
  const slide = useRef(new Animated.Value(18)).current;
  useEffect(() => {
    Animated.parallel([
      Animated.timing(fade,  { toValue: 1, duration: 400, delay, easing: Easing.out(Easing.quad), useNativeDriver: true }),
      Animated.timing(slide, { toValue: 0, duration: 400, delay, easing: Easing.out(Easing.quad), useNativeDriver: true }),
    ]).start();
  }, []);
  return (
    <Animated.View style={[styles.section, { borderLeftColor: accent, opacity: fade, transform: [{ translateY: slide }] }]}>
      <Text style={[styles.sectionTitle, { color: accent }]}>{title}</Text>
      {children}
    </Animated.View>
  );
}

function DataRows({ data, accent }) {
  const entries = Object.entries(data).filter(([, v]) => v !== null && v !== undefined && v !== '');
  return (
    <>
      {entries.map(([k, v]) => {
        if (typeof v === 'object' && !Array.isArray(v)) return null; // handled at parent level
        return (
          <View key={k} style={styles.row}>
            <Text style={styles.rowKey}>{k.replace(/_/g, ' ')}</Text>
            <Text style={[styles.rowVal, typeof v === 'number' && { color: accent }]} numberOfLines={4}>
              {renderValue(v)}
            </Text>
          </View>
        );
      })}
    </>
  );
}

// ── Smart renderer — detects response shape and renders accordingly ────────────

function SmartContent({ data, engine }) {
  const accent = engine.accentColor;
  if (!data) return <Text style={styles.empty}>No data returned.</Text>;

  const keys = Object.keys(data);

  // ── 1. Markdown reports (JORC, Green) ─────────────────────────────────────
  const mdKey = keys.find(k => k.endsWith('_markdown'));
  if (mdKey && data[mdKey]) {
    return (
      <>
        <Section title={engine.title + ' Report'} accent={accent}>
          <MarkdownBlock text={stripMarkdown(data[mdKey])} accent={accent} />
        </Section>
        {data.status && (
          <View style={styles.statusBadge}>
            <Ionicons name="checkmark-circle" size={14} color={colors.success} />
            <Text style={styles.statusText}>{data.status}</Text>
          </View>
        )}
      </>
    );
  }

  // ── 2. Mining analysis ─────────────────────────────────────────────────────
  if (data.analysis && typeof data.analysis === 'object') {
    const { analysis, executive_summary, Recovery_Adjusted_Value_USD, deposit_type } = data;
    return (
      <>
        {Recovery_Adjusted_Value_USD != null && (
          <View style={[styles.hero, { borderColor: accent }]}>
            <Text style={styles.heroLabel}>Estimated In-Situ Value</Text>
            <Text style={[styles.heroValue, { color: accent }]}>
              ${(Recovery_Adjusted_Value_USD / 1e6).toFixed(1)}M USD
            </Text>
            {deposit_type && <Text style={styles.heroBadge}>{deposit_type.toUpperCase()} DEPOSIT</Text>}
          </View>
        )}
        {executive_summary && (
          <Section title="Executive Summary" accent={accent}>
            <Text style={styles.prose}>{stripHtml(executive_summary)}</Text>
          </Section>
        )}
        {analysis.Indicators && (
          <Section title="Key Indicators" accent={accent}>
            <StatGrid data={analysis.Indicators} accent={accent} />
          </Section>
        )}
        {analysis.Depth_Estimate && (
          <Section title="Depth & Volume Estimate" accent={accent}>
            <StatGrid data={analysis.Depth_Estimate} accent={accent} />
          </Section>
        )}
        {analysis.Operational_Details && (
          <Section title="Operational Details" accent={accent}>
            <DataRows data={analysis.Operational_Details} accent={accent} />
          </Section>
        )}
      </>
    );
  }

  // ── 3. Earth Intelligence ─────────────────────────────────────────────────
  if (data.ai_summary) {
    return (
      <>
        <Section title="AI Summary" accent={accent}>
          <Text style={styles.prose}>{stripMarkdown(String(data.ai_summary))}</Text>
        </Section>
        {data.geo_feature && (
          <Section title="Geographic Feature" accent={accent}>
            <Text style={styles.prose}>{String(data.geo_feature)}</Text>
          </Section>
        )}
        {Array.isArray(data.dataPoints) && data.dataPoints.length > 0 && (
          <Section title="Data Points" accent={accent}>
            {data.dataPoints.slice(0, 10).map((pt, i) => (
              <Text key={i} style={styles.listItem}>• {typeof pt === 'object' ? JSON.stringify(pt) : String(pt)}</Text>
            ))}
          </Section>
        )}
      </>
    );
  }

  // ── 4. Disaster assessment ─────────────────────────────────────────────────
  if (data.event_metadata || data.humanitarian_3w || data.aid_tracking) {
    return (
      <>
        {data.event_metadata && (
          <Section title="Event Metadata" accent={accent}>
            <DataRows data={data.event_metadata} accent={accent} />
          </Section>
        )}
        {data.aid_tracking && (
          <Section title="Aid Tracking" accent={accent}>
            <DataRows data={typeof data.aid_tracking === 'object' ? data.aid_tracking : { info: data.aid_tracking }} accent={accent} />
          </Section>
        )}
        {data.infrastructure && (
          <Section title="Infrastructure Impact" accent={accent}>
            <DataRows data={typeof data.infrastructure === 'object' ? data.infrastructure : { info: data.infrastructure }} accent={accent} />
          </Section>
        )}
        {data.food_livelihoods && (
          <Section title="Food & Livelihoods" accent={accent}>
            <Text style={styles.prose}>
              {typeof data.food_livelihoods === 'string' ? data.food_livelihoods : JSON.stringify(data.food_livelihoods)}
            </Text>
          </Section>
        )}
      </>
    );
  }

  // ── 5. Agriculture Intelligence ───────────────────────────────────────────
  if (data.location_agri_profile || data.crop_recommendations) {
    const crops = Array.isArray(data.crop_recommendations) ? data.crop_recommendations : [];
    return (
      <>
        {data.location_agri_profile && (
          <Section title="Location Profile" accent={accent}>
            <StatGrid data={data.location_agri_profile} accent={accent} />
          </Section>
        )}
        {crops.length > 0 && (
          <Section title="Crop Recommendations" accent={accent}>
            {crops.map((crop, i) => (
              <View key={i} style={[styles.cropCard, { borderColor: accent + '44' }]}>
                <Text style={[styles.cropName, { color: accent }]}>{crop.crop || `Crop ${i + 1}`}</Text>
                <DataRows data={Object.fromEntries(Object.entries(crop).filter(([k]) => k !== 'crop'))} accent={accent} />
              </View>
            ))}
          </Section>
        )}
        {data.food_security && (
          <Section title="Food Security" accent={accent}>
            <StatGrid data={data.food_security} accent={accent} />
          </Section>
        )}
        {data.soil_intelligence && (
          <Section title="Soil Intelligence" accent={accent}>
            <DataRows data={data.soil_intelligence} accent={accent} />
          </Section>
        )}
        {data.water_resource_analysis && (
          <Section title="Water Resources" accent={accent}>
            <DataRows data={data.water_resource_analysis} accent={accent} />
          </Section>
        )}
        {data.market_intelligence && (
          <Section title="Market Intelligence" accent={accent}>
            <DataRows data={data.market_intelligence} accent={accent} />
          </Section>
        )}
        {data.climate_risk && (
          <Section title="Climate Risk" accent={accent}>
            <DataRows data={data.climate_risk} accent={accent} />
          </Section>
        )}
        {data.actionable_plan && (
          <Section title="Actionable Plan" accent={accent}>
            <DataRows data={data.actionable_plan} accent={accent} />
          </Section>
        )}
        {data.metadata && (
          <Section title="Metadata" accent={accent}>
            <StatGrid data={data.metadata} accent={accent} />
          </Section>
        )}
      </>
    );
  }

  // ── 6. JSON operations / infrastructure / strategic (flat JSON) ───────────
  const flatEntries = [];
  const nestedSections = [];

  keys.forEach(k => {
    const v = data[k];
    if (typeof v === 'object' && !Array.isArray(v) && v !== null) {
      nestedSections.push([k, v]);
    } else {
      flatEntries.push([k, v]);
    }
  });

  return (
    <>
      {/* Metadata / hero if present */}
      {data.metadata && (
        <Section title="Metadata" accent={accent}>
          <DataRows data={data.metadata} accent={accent} />
        </Section>
      )}

      {/* Main string fields (prose answers) */}
      {flatEntries
        .filter(([k, v]) => k !== 'error' && typeof v === 'string' && v.length > 30)
        .map(([k, v]) => (
          <Section key={k} title={k.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase())} accent={accent}>
            <Text style={styles.prose}>{v}</Text>
          </Section>
        ))
      }

      {/* Short values */}
      {flatEntries.filter(([k, v]) => k !== 'error' && (typeof v !== 'string' || v.length <= 30)).length > 0 && (
        <Section title="Data" accent={accent}>
          <StatGrid
            data={Object.fromEntries(flatEntries.filter(([k, v]) => k !== 'error' && (typeof v !== 'string' || v.length <= 30)))}
            accent={accent}
          />
        </Section>
      )}

      {/* Nested objects */}
      {nestedSections
        .filter(([k]) => k !== 'metadata')
        .map(([k, v]) => (
          <Section key={k} title={k.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase())} accent={accent}>
            <DataRows data={v} accent={accent} />
          </Section>
        ))
      }

      {data.error && (
        <View style={styles.errorBox}>
          <Ionicons name="warning" size={16} color={colors.error} />
          <Text style={styles.errorText}>{data.error}</Text>
        </View>
      )}
    </>
  );
}

// ── Main Screen ───────────────────────────────────────────────────────────────

export default function ResultScreen() {
  const navigation = useNavigation();
  const { params } = useRoute();
  const { engine, lat, lng, data } = params;
  const [tab, setTab] = useState('result');

  const shareReport = async () => {
    try {
      const text = `Nova7 Mining — ${engine.title}\nLocation: ${lat.toFixed(4)}°, ${lng.toFixed(4)}°\n\n${JSON.stringify(data, null, 2)}`;
      await Share.share({ message: text, title: `Nova7 ${engine.title}` });
    } catch (_) { Alert.alert('Share failed'); }
  };

  return (
    <View style={{ flex: 1, backgroundColor: colors.bg }}>
      <SafeAreaView>
        {/* Header */}
        <View style={styles.header}>
          <TouchableOpacity onPress={() => navigation.goBack()} style={styles.iconBtn}>
            <Ionicons name="chevron-down" size={24} color={colors.text} />
          </TouchableOpacity>

          <View style={styles.headerCenter}>
            <Text style={styles.headerTitle}>{engine.icon}  {engine.title}</Text>
            <View style={styles.locRow}>
              <Ionicons name="location" size={11} color={engine.accentColor} />
              <Text style={[styles.locText, { color: engine.accentColor }]}>
                {lat.toFixed(4)}°N  {lng.toFixed(4)}°E
              </Text>
            </View>
          </View>

          <TouchableOpacity onPress={shareReport} style={styles.iconBtn}>
            <Ionicons name="share-outline" size={22} color={colors.textSub} />
          </TouchableOpacity>
        </View>

        {/* Accent bar */}
        <View style={[styles.accentBar, { backgroundColor: engine.accentColor }]} />

        {/* Tab row */}
        <View style={styles.tabRow}>
          {['result', 'raw'].map(t => (
            <TouchableOpacity
              key={t}
              style={[styles.tab, tab === t && [styles.tabActive, { borderBottomColor: engine.accentColor }]]}
              onPress={() => setTab(t)}
            >
              <Text style={[styles.tabText, tab === t && { color: engine.accentColor }]}>
                {t === 'result' ? 'Report' : 'Raw Data'}
              </Text>
            </TouchableOpacity>
          ))}
        </View>
      </SafeAreaView>

      <ScrollView contentContainerStyle={styles.scroll} showsVerticalScrollIndicator={false}>
        {tab === 'result'
          ? <SmartContent data={data} engine={engine} />
          : <View style={styles.rawBlock}>
              <Text style={styles.rawText}>{JSON.stringify(data, null, 2)}</Text>
            </View>
        }
        <View style={{ height: 56 }} />
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  header: {
    flexDirection: 'row', alignItems: 'center',
    paddingHorizontal: spacing.md, paddingVertical: 10,
  },
  iconBtn:      { width: 36, height: 36, alignItems: 'center', justifyContent: 'center' },
  headerCenter: { flex: 1, alignItems: 'center' },
  headerTitle:  { fontSize: 15, fontWeight: '800', color: colors.text },
  locRow:       { flexDirection: 'row', alignItems: 'center', gap: 4, marginTop: 3 },
  locText:      { fontSize: 11, fontWeight: '700' },
  accentBar:    { height: 2, marginHorizontal: spacing.md, borderRadius: 1 },
  tabRow:       { flexDirection: 'row', borderBottomWidth: 0.5, borderColor: colors.border, marginTop: 4 },
  tab:          { flex: 1, paddingVertical: 10, alignItems: 'center', borderBottomWidth: 2, borderBottomColor: 'transparent' },
  tabActive:    {},
  tabText:      { fontSize: 13, fontWeight: '700', color: colors.textMuted },
  scroll:       { paddingHorizontal: spacing.md, paddingTop: spacing.md },

  hero: {
    alignItems: 'center', padding: spacing.lg,
    backgroundColor: colors.bgCard, borderRadius: radius.xl,
    borderWidth: 1.5, marginBottom: spacing.md,
  },
  heroLabel: { fontSize: 12, color: colors.textMuted, letterSpacing: 1, fontWeight: '600' },
  heroValue: { fontSize: 36, fontWeight: '900', marginTop: 6, letterSpacing: -1 },
  heroBadge: { marginTop: 6, fontSize: 11, fontWeight: '800', color: colors.textMuted, letterSpacing: 1 },

  section: {
    marginBottom: spacing.md,
    backgroundColor: colors.bgCard, borderRadius: radius.lg, padding: spacing.md,
    borderWidth: 0.5, borderColor: colors.border,
    borderLeftWidth: 3,
  },
  sectionTitle: { fontSize: 12, fontWeight: '800', letterSpacing: 0.8, marginBottom: 12 },

  prose:    { fontSize: 14, color: colors.textSub, lineHeight: 22 },
  listItem: { fontSize: 13, color: colors.textSub, lineHeight: 20, marginBottom: 4 },

  mdBlock:  {},
  mdLine:   { fontSize: 14, color: colors.textSub, lineHeight: 22, marginBottom: 4 },
  mdHeader: { fontSize: 15, fontWeight: '800', marginTop: 8, marginBottom: 6, lineHeight: 22 },
  mdBullet: { paddingLeft: 8 },

  statGrid: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, marginTop: 4 },
  statBox: {
    backgroundColor: colors.bgCard2, borderRadius: radius.md, padding: 12,
    minWidth: '45%', flex: 1, alignItems: 'center',
  },
  statVal: { fontSize: 16, fontWeight: '800', textAlign: 'center' },
  statKey: { fontSize: 10, color: colors.textMuted, marginTop: 4, textAlign: 'center', textTransform: 'capitalize' },

  cropCard: {
    backgroundColor: colors.bgCard2, borderRadius: radius.md, padding: 14,
    marginBottom: 10, borderWidth: 1,
  },
  cropName: { fontSize: 15, fontWeight: '800', marginBottom: 8 },

  row: {
    flexDirection: 'row', justifyContent: 'space-between', alignItems: 'flex-start',
    paddingVertical: 8, borderBottomWidth: 0.5, borderColor: colors.border,
  },
  rowKey: { fontSize: 12, color: colors.textMuted, flex: 1, marginRight: 12, textTransform: 'capitalize' },
  rowVal: { fontSize: 13, fontWeight: '600', color: colors.text, flex: 1.5, textAlign: 'right' },

  statusBadge: {
    flexDirection: 'row', alignItems: 'center', gap: 6,
    backgroundColor: colors.bgCard, borderRadius: radius.md, padding: 10,
    borderWidth: 0.5, borderColor: colors.success + '44', marginBottom: spacing.md,
  },
  statusText: { fontSize: 13, color: colors.success, fontWeight: '600' },

  errorBox: {
    flexDirection: 'row', alignItems: 'flex-start', gap: 8,
    backgroundColor: colors.error + '14', borderRadius: radius.md, padding: 12,
    borderWidth: 1, borderColor: colors.error + '33', marginBottom: spacing.md,
  },
  errorText: { fontSize: 13, color: colors.error, flex: 1, lineHeight: 20 },

  rawBlock: {
    backgroundColor: colors.bgCard, borderRadius: radius.lg,
    padding: spacing.md, borderWidth: 0.5, borderColor: colors.border,
  },
  rawText: { fontSize: 11, color: colors.textMuted, fontFamily: 'monospace', lineHeight: 18 },
  empty:   { fontSize: 14, color: colors.textMuted, textAlign: 'center', marginTop: 40 },
});
