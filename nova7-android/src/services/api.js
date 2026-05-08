import axios from 'axios';

export const API_BASE = 'https://nova7-backend-382117221028.us-central1.run.app';

const http = axios.create({
  baseURL: `${API_BASE}/api`,
  timeout: 120000,
  headers: { 'Content-Type': 'application/json' },
});

// All endpoints verified live against the deployed backend (2026-04-29)
const today   = new Date().toISOString().slice(0, 10);
const weekAgo = new Date(Date.now() - 7 * 86400000).toISOString().slice(0, 10);

export const ENGINES = [
  // ── VERIFIED WORKING ──────────────────────────────────────────────────────

  {
    id: 'MINING',
    title: 'Mining Intelligence',
    sub: 'Mineral confidence, depth estimate & value',
    icon: '⛏️',
    accentColor: '#F59E0B',
    bgColor: 'rgba(245,158,11,0.12)',
    fields: [
      {
        key: 'mineral', label: 'Target Mineral', placeholder: 'gold',
        options: ['gold','copper','cathode','cobalt','tin','lithium','diamonds','rare_earths','uranium','iron'],
      },
    ],
    call: (lat, lng, p) => http.post('/analyze', { lat, lng, target_mineral: p.mineral || 'gold' }),
  },

  {
    id: 'JORC',
    title: 'JORC Report',
    sub: 'Mining standard compliance & ore classification',
    icon: '📋',
    accentColor: '#FBBF24',
    bgColor: 'rgba(251,191,36,0.12)',
    fields: [
      {
        key: 'mineral', label: 'Target Mineral', placeholder: 'gold',
        options: ['gold','copper','cathode','cobalt','tin','lithium'],
      },
    ],
    call: (lat, lng, p) => http.post('/generate_jorc_report', { lat, lng, target_mineral: p.mineral || 'gold' }),
  },

  {
    id: 'GREEN',
    title: 'Environmental Intel',
    sub: 'Agricultural productivity, soil toxicity & water quality',
    icon: '🌿',
    accentColor: '#34D399',
    bgColor: 'rgba(52,211,153,0.12)',
    fields: [],
    call: (lat, lng) => http.post('/generate_green_report', { lat, lng }),
  },

  {
    id: 'DISASTER',
    title: 'Disaster Risk',
    sub: 'Flood, earthquake & humanitarian impact assessment',
    icon: '⚠️',
    accentColor: '#F97316',
    bgColor: 'rgba(249,115,22,0.12)',
    fields: [
      {
        key: 'type', label: 'Disaster Type', placeholder: 'Flood',
        options: ['Flood','Earthquake','Landslide','Drought','Volcanic'],
      },
    ],
    call: (lat, lng, p) => http.post('/analyze_disaster', {
      lat, lng,
      type: p.type || 'Flood',
      start_date: weekAgo,
      end_date: today,
    }),
  },

  {
    id: 'EARTH',
    title: 'Earth Intelligence',
    sub: 'Omni-sector satellite analysis & geo features',
    icon: '🌍',
    accentColor: '#06B6D4',
    bgColor: 'rgba(6,182,212,0.12)',
    fields: [],
    call: (lat, lng) => http.post('/earth_intelligence', { lat, lng }),
  },

  {
    id: 'PROPERTY',
    title: 'Land & Property',
    sub: 'Acquisition intelligence, zoning & parcel analysis',
    icon: '🏢',
    accentColor: '#F472B6',
    bgColor: 'rgba(244,114,182,0.12)',
    fields: [],
    call: (lat, lng) => http.post('/property_intelligence', { lat, lng, minAcres: 0, maxAcres: 5000 }),
  },

  {
    id: 'CADASTRE',
    title: 'Mining Cadastre',
    sub: 'Concession status — available, granted, or restricted',
    icon: '📌',
    accentColor: '#A78BFA',
    bgColor: 'rgba(167,139,250,0.12)',
    fields: [],
    call: (lat, lng) => http.post('/cadastre', { lat, lng }),
  },

  {
    id: 'STOCKPILE',
    title: 'Stockpile Monitor',
    sub: 'Ore stockpile detection, volume & commodity value',
    icon: '⛰️',
    accentColor: '#FB923C',
    bgColor: 'rgba(251,146,60,0.12)',
    fields: [],
    call: (lat, lng) => http.post('/stockpile_intelligence', { lat, lng }),
  },

  {
    id: 'OPERATIONS',
    title: 'Operations Hub',
    sub: 'Haul road health, asset thermal integrity & dust audit',
    icon: '⚙️',
    accentColor: '#3B82F6',
    bgColor: 'rgba(59,130,246,0.12)',
    fields: [],
    call: (lat, lng) => http.post('/generate_operations_report', { lat, lng }),
  },

  {
    id: 'INFRASTRUCTURE',
    title: 'Infrastructure Risk',
    sub: 'Slope stability, watershed runoff & chemical toxicity',
    icon: '🏗️',
    accentColor: '#6366F1',
    bgColor: 'rgba(99,102,241,0.12)',
    fields: [],
    call: (lat, lng) => http.post('/generate_infrastructure_report', { lat, lng }),
  },

  {
    id: 'STRATEGIC',
    title: 'Strategic Intel',
    sub: 'ESG alpha score, ROI model & investment committee brief',
    icon: '🎯',
    accentColor: '#10B981',
    bgColor: 'rgba(16,185,129,0.12)',
    fields: [],
    call: (lat, lng) => http.post('/generate_strategic_report', { lat, lng }),
  },

  {
    id: 'AGRICULTURE',
    title: 'Agriculture Intelligence',
    sub: 'Crop suitability, food security, soil & market analysis',
    icon: '🌾',
    accentColor: '#84CC16',
    bgColor: 'rgba(132,204,22,0.12)',
    fields: [
      {
        key: 'focus', label: 'Analysis Focus', placeholder: 'general',
        options: ['general', 'food_security', 'crop_selection', 'water', 'market'],
      },
    ],
    call: (lat, lng, p) => http.post('/agriculture_intelligence', { lat, lng, focus: p.focus || 'general' }),
  },
];

export const geeTileUrl = (layer) =>
  `${API_BASE}/api/gee_tiles/${layer}/{z}/{x}/{y}`;
