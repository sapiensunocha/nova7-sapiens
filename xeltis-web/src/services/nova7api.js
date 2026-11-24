import axios from 'axios';

// Single source of truth — works in local dev (Vite proxy) and production (absolute URL)
export const API_BASE = typeof window !== 'undefined' && window.location.hostname === 'localhost'
  ? ''  // Vite dev proxy handles /api → backend
  : (import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app');

const http = axios.create({
  baseURL: `${API_BASE}/api`,
  timeout: 120000,
  headers: { 'Content-Type': 'application/json' },
});

export const nova7 = {
  analyzeMineral:           (lat, lng, mineral = 'gold')  => http.post('/analyze', { lat, lng, target_mineral: mineral }),
  generateJORCReport:       (lat, lng, mineral = 'gold')  => http.post('/generate_jorc_report', { lat, lng, target_mineral: mineral }),
  generateCarbonReport:     (lat, lng)                    => http.post('/generate_carbon_report', { lat, lng }),
  generateGreenReport:      (lat, lng)                    => http.post('/generate_green_report', { lat, lng }),
  generateOperationsReport: (lat, lng)                    => http.post('/generate_operations_report', { lat, lng }),
  generateInfraReport:      (lat, lng)                    => http.post('/generate_infrastructure_report', { lat, lng }),
  generateDisasterReport:   (lat, lng, type = 'Flood')    => http.post('/analyze_disaster', { lat, lng, type, start_date: new Date(Date.now()-7*86400000).toISOString().slice(0,10), end_date: new Date().toISOString().slice(0,10) }),
  generateStrategicReport:  (lat, lng)                    => http.post('/generate_strategic_report', { lat, lng }),
  lookupCadastre:           (lat, lng)                    => http.post('/cadastre', { lat, lng }),
  geeTileUrl:               (layer)                       => `${API_BASE}/api/gee_tiles/${layer}/{z}/{x}/{y}`,
};

export default nova7;
