const PORTS = {
    GOLD: 5001,
    JORC: 5002,
    CARBON: 5003,
    GREEN: 5004,
    OPERATIONS: 5005,
    INFRASTRUCTURE: 5006,
    DEFENSE: 5007,
    STRATEGIC: 5008
};

const BASE_URL = "http://localhost"; // Switch to Railway URL in production

export const fetchReport = async (engine, lat, lng) => {
    const port = PORTS[engine.toUpperCase()];
    const endpoints = {
        GOLD: '/api/get_gold_prediction',
        JORC: '/api/generate_jorc_report',
        CARBON: '/api/generate_carbon_report',
        GREEN: '/api/generate_green_report',
        OPERATIONS: '/api/generate_operations_report',
        INFRASTRUCTURE: '/api/generate_infrastructure_report',
        DEFENSE: '/api/generate_defense_report',
        STRATEGIC: '/api/generate_strategic_report'
    };

    try {
        const response = await fetch(`${BASE_URL}:${port}${endpoints[engine.toUpperCase()]}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ lat, lng })
        });
        return await response.json();
    } catch (error) {
        console.error(`Error calling ${engine} engine:`, error);
        return { error: "Engine connection failed" };
    }
};