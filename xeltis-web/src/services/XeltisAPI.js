// Centralized API Routing for the Xeltis Earth Engines
// Uses the Cloud Run backend directly — works in both local dev and production

const API_BASE = typeof window !== 'undefined' && window.location.hostname === 'localhost'
  ? ''  // Vite dev proxy handles /api → backend
  : (import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app');

const ENDPOINTS = {
  GOLD:           '/api/analyze',
  JORC:           '/api/generate_jorc_report',
  CARBON:         '/api/generate_carbon_report',
  GREEN:          '/api/generate_green_report',
  OPERATIONS:     '/api/generate_operations_report',
  INFRASTRUCTURE: '/api/generate_infrastructure_report',
  DEFENSE:        '/api/generate_defense_report',
  STRATEGIC:      '/api/generate_strategic_report',
  DISASTER:       '/api/analyze_disaster',
  EARTH:          '/api/earth_intelligence',
  PROPERTY:       '/api/property_intelligence',
  CADASTRE:       '/api/cadastre',
  STOCKPILE:      '/api/stockpile_intelligence',
  SENTINEL:       '/api/sentinel/activate',
  AGRICULTURE:    '/api/agriculture_intelligence',
};

const BODIES = {
  GOLD:     (lat, lng, extra = {}) => ({ lat, lng, target_mineral: extra.mineral || 'gold' }),
  JORC:     (lat, lng, extra = {}) => ({ lat, lng, target_mineral: extra.mineral || 'gold' }),
  DISASTER: (lat, lng, extra = {}) => ({
    lat, lng,
    type: extra.type || 'Flood',
    start_date: extra.start_date || new Date(Date.now() - 7 * 86400000).toISOString().slice(0, 10),
    end_date:   extra.end_date   || new Date().toISOString().slice(0, 10),
  }),
  PROPERTY: (lat, lng) => ({ lat, lng, minAcres: 0, maxAcres: 5000 }),
  AGRICULTURE: (lat, lng, extra = {}) => ({ lat, lng, focus: extra.focus || 'general' }),
  SENTINEL: (lat, lng, extra = {}) => ({ lat, lng, target_type: extra.target_type || 'anomaly', mode: extra.mode || 'DEFENSE' }),
};

const defaultBody = (lat, lng) => ({ lat, lng });

export const fetchIntelligenceReport = async (engineName, lat, lng, extra = {}) => {
  const key = engineName.toUpperCase();
  const endpoint = ENDPOINTS[key];

  if (!endpoint) {
    throw new Error(`Engine "${engineName}" is not recognized.`);
  }

  const url = `${API_BASE}${endpoint}`;
  const bodyFn = BODIES[key] || defaultBody;
  const body = bodyFn(lat, lng, extra);

  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return await response.json();
  } catch (error) {
    console.error(`[Xeltis API] ${engineName} error:`, error);
    return { error: `Connection to ${engineName} engine failed. Please try again.` };
  }
};

export const activateSentinel = async (lat, lng, targetType = 'anomaly', mode = 'DEFENSE') => {
  return fetchIntelligenceReport('SENTINEL', lat, lng, { target_type: targetType, mode });
};

export const checkSentinel = async (lat, lng, targetType = 'anomaly') => {
  const url = `${API_BASE}/api/sentinel/check`;
  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ lat, lng, target_type: targetType }),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return await response.json();
  } catch (error) {
    return { error: 'Sentinel check failed.' };
  }
};
