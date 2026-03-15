// Centralized API Routing for the Xeltis 9-Engine Architecture

// Automatically detect if we are on Railway or Local Mac
const isLocal = window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1';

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

    // Local Mac uses ports. Railway uses the secure Proxy path.
    const url = isLocal ? `http://127.0.0.1:${port}${endpoint}` : endpoint;

    try {
        const response = await fetch(url, {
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
    const endpoint = '/api/sentinel/activate';
    const url = isLocal ? `http://127.0.0.1:${PORTS.SENTINEL}${endpoint}` : endpoint;

    try {
        const response = await fetch(url, {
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