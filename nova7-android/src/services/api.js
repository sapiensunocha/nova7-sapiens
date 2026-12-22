import axios from 'axios';

export const API_BASE = 'https://nova7-backend-382117221028.us-central1.run.app';

const http = axios.create({
  baseURL: `${API_BASE}/api`,
  timeout: 120000,
  headers: { 'Content-Type': 'application/json' },
});

const ALL_MINERALS = [
  'gold','silver','platinum','palladium',
  'copper','iron','zinc','lead','nickel','manganese','tin','cassiterite',
  'lithium','cobalt','graphite','vanadium',
  'coltan','tantalum','niobium','tungsten','molybdenum',
  'rare_earths','scandium',
  'diamonds','gemstones',
  'bauxite','phosphate','potash','fluorite',
  'uranium','coal',
  'oil','groundwater',
];

const MINERAL_LABEL = ALL_MINERALS.map(m => m.replace(/_/g, ' '));

export const ENGINES = [
  {
    id: 'MINING',
    title: 'Mining Intelligence',
    sub: 'Mineral confidence, depth estimate & economic value',
    icon: '⛏️',
    accentColor: '#F59E0B',
    bgColor: 'rgba(245,158,11,0.12)',
    fields: [
      { key: 'mineral', label: 'Target Commodity', placeholder: 'gold', options: ALL_MINERALS },
    ],
    call: (lat, lng, p) => http.post('/analyze', { lat, lng, target_mineral: p.mineral || 'gold' }),
  },

  {
    id: 'JORC',
    title: 'JORC Report',
    sub: 'JORC 2012 compliance & resource classification',
    icon: '📋',
    accentColor: '#FBBF24',
    bgColor: 'rgba(251,191,36,0.12)',
    fields: [
      { key: 'mineral', label: 'Target Commodity', placeholder: 'gold', options: ALL_MINERALS },
    ],
    call: (lat, lng, p) => http.post('/generate_jorc_report', { lat, lng, target_mineral: p.mineral || 'gold' }),
  },

  {
    id: 'NI43101',
    title: 'NI 43-101 Report',
    sub: 'Canadian securities compliant technical report',
    icon: '🍁',
    accentColor: '#EF4444',
    bgColor: 'rgba(239,68,68,0.12)',
    fields: [
      { key: 'mineral', label: 'Target Commodity', placeholder: 'gold', options: ALL_MINERALS },
    ],
    call: (lat, lng, p) => http.post('/generate_ni43101_report', { lat, lng, target_mineral: p.mineral || 'gold' }),
  },

  {
    id: 'XELTIS_STD',
    title: 'XELTIS STANDARD',
    sub: '90-chapter flagship due diligence — 677 criteria',
    icon: '⭐',
    accentColor: '#F59E0B',
    bgColor: 'rgba(245,158,11,0.15)',
    fields: [
      { key: 'mineral', label: 'Target Commodity', placeholder: 'gold', options: ALL_MINERALS },
      { key: 'project_name', label: 'Project Name', placeholder: 'My Project', options: null },
    ],
    call: (lat, lng, p) => http.post('/generate_xeltis_standard', { lat, lng, target_mineral: p.mineral || 'gold', project_name: p.project_name || '' }),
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
    id: 'INFRASTRUCTURE',
    title: 'Infrastructure Intel',
    sub: 'Roads, power lines, water access & social risk',
    icon: '🏗️',
    accentColor: '#6366F1',
    bgColor: 'rgba(99,102,241,0.12)',
    fields: [],
    call: (lat, lng) => http.post('/infrastructure', { lat, lng }),
  },

  {
    id: 'AGRICULTURE',
    title: 'Agriculture Analysis',
    sub: 'Soil health, crop suitability & land productivity',
    icon: '🌱',
    accentColor: '#22C55E',
    bgColor: 'rgba(34,197,94,0.12)',
    fields: [],
    call: (lat, lng) => http.post('/agriculture', { lat, lng }),
  },

  {
    id: 'STOCKPILE',
    title: 'Stockpile Monitor',
    sub: 'Volume estimation & grade assessment from satellite',
    icon: '📦',
    accentColor: '#F97316',
    bgColor: 'rgba(249,115,22,0.12)',
    fields: [
      { key: 'mineral', label: 'Material Type', placeholder: 'gold', options: ['gold','copper','iron','coal','phosphate','limestone'] },
    ],
    call: (lat, lng, p) => http.post('/stockpile', { lat, lng, mineral: p.mineral || 'gold' }),
  },
];

export const geeTileUrl = (layer) =>
  `${API_BASE}/api/gee_tiles/${layer}/{z}/{x}/{y}`;
