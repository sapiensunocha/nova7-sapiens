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
        options: ['gold','copper','cobalt','tin','lithium','diamonds','iron'],
      },
    ],
    call: (lat, lng, p) => http.post('/analyze', { lat, lng, target_mineral: p.mineral || 'gold' }),
  },

  {
    id: 'JORC',
    title: 'JORC Report',
    sub: 'JORC 2012 compliance & ore classification',
    icon: '📋',
    accentColor: '#FBBF24',
    bgColor: 'rgba(251,191,36,0.12)',
    fields: [
      {
        key: 'mineral', label: 'Target Mineral', placeholder: 'gold',
        options: ['gold','copper','cobalt','tin','lithium'],
      },
    ],
    call: (lat, lng, p) => http.post('/generate_jorc_report', { lat, lng, target_mineral: p.mineral || 'gold' }),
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
];

export const geeTileUrl = (layer) =>
  `${API_BASE}/api/gee_tiles/${layer}/{z}/{x}/{y}`;
