// Centralized API Routing for the Xeltis 9-Engine Architecture

// THE FIX: Vite uses import.meta.env, NOT process.env. 
// This safe fallback prevents the entire app from crashing in the browser.
const BASE_URL = (typeof import.meta !== 'undefined' && import.meta.env && import.meta.env.VITE_API_URL) 
    ? import.meta.env.VITE_API_URL 
    : "http://localhost";

const PORTS = {
    GOLD: 5001,
    JORC: 5002,
    CARBON: 5003,
    GREEN: 5004,
    OPERATIONS: 5005,
    INFRASTRUCTURE: 5006,
    DEFENSE: 5007,
    STRATEGIC: 5008,
    SENTINEL: 5009
};

const ENDPOINTS = {
    GOLD: '/api/get_gold_prediction',
    JORC: '/api/generate_jorc_report',
    CARBON: '/api/generate_carbon_report',
    GREEN: '/api/generate_green_report',
    OPERATIONS: '/api/generate_operations_report',
    INFRASTRUCTURE: '/api/generate_infrastructure_report',
    DEFENSE: '/api/generate_defense_report',
    STRATEGIC: '/api/generate_strategic_report'
};

export const fetchIntelligenceReport = async (engineName, lat, lng) => {
    const port = PORTS[engineName.toUpperCase()];
    const endpoint = ENDPOINTS[engineName.toUpperCase()];

    if (!port || !endpoint) {
        throw new Error(`Engine ${engineName} is not recognized or properly configured.`);
    }

    try {
        const response = await fetch(`${BASE_URL}:${port}${endpoint}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ lat, lng })
        });
        
        if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
        return await response.json();
    } catch (error) {
        console.error(`[Xeltis API] Error connecting to ${engineName} engine:`, error);
        return { error: `Failed to connect to ${engineName} Core.` };
    }
};

export const activateSentinel = async (lat, lng, targetType, mode) => {
    try {
        const response = await fetch(`${BASE_URL}:${PORTS.SENTINEL}/api/sentinel/activate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ lat, lng, target_type: targetType, mode })
        });
        return await response.json();
    } catch (error) {
        console.error(`[Xeltis API] Error activating Sentinel:`, error);
        return { error: "Failed to deploy Sentinel Eye." };
    }
};