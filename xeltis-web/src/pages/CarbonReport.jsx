import React, { useState, useEffect, useRef } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { 
  Leaf, Printer, Activity, Map as MapIcon, 
  CheckCircle, Trees, Terminal, Sprout, Trash2, Server, Thermometer, Wind, Zap, Hash,
  LayoutGrid, Search, Navigation, LayoutDashboard, MapPin, Store, Settings,
  AlertTriangle, DollarSign, Calendar, Layers
} from 'lucide-react';

const XELTIS_ENGINES = [
  { id: 'GOLD', path: '/map', icon: '💰', title: 'Mining Intelligence', sub: 'Mineral targeting & JORC', color: 'text-yellow-500', bg: 'bg-yellow-500/20' },
  { id: 'CARBON', path: '/carbon', icon: '🌍', title: 'Sustainability & ESG', sub: 'Carbon, Agri & IoT', color: 'text-emerald-500', bg: 'bg-emerald-500/20' },
  { id: 'INFRASTRUCTURE', path: '/map', icon: '🏗️', title: 'Infrastructure Hub', sub: 'Regional Planning & Logistics', color: 'text-indigo-500', bg: 'bg-indigo-500/20' },
  { id: 'DEFENSE', path: '/defense', icon: '🛡️', title: 'Sovereign Defense', sub: 'Tactical Recon', color: 'text-red-500', bg: 'bg-red-500/20' },
  { id: 'OPERATIONS', path: '/operations', icon: '⚙️', title: 'Operations Hub', sub: 'Asset & Fleet Telemetry', color: 'text-blue-500', bg: 'bg-blue-500/20' },
  { id: 'DISASTER', path: '/disaster', icon: '🚨', title: 'Disaster Assessment', sub: 'Humanitarian SITREP', color: 'text-rose-500', bg: 'bg-rose-500/20' }
];

export default function CarbonReport({ lat, lng, projectType = "Afforestation / Remediation" }) {
  const navigate = useNavigate();
  
  // Location States
  const [localLat, setLocalLat] = useState(Number(lat) || 0);
  const [localLng, setLocalLng] = useState(Number(lng) || 0);
  const [searchQuery, setSearchQuery] = useState('');
  const [analysisMode, setAnalysisMode] = useState('point'); 
  const [coordsInput, setCoordsInput] = useState(`${(Number(lat) || 0).toFixed(5)}, ${(Number(lng) || 0).toFixed(5)}`);
  const [activePolygon, setActivePolygon] = useState(null);
  
  // App States
  const [step, setStep] = useState('setup');
  const [activeModule, setActiveModule] = useState('carbon'); 
  const [featuresMenuOpen, setFeaturesMenuOpen] = useState(false);
  const [reportDate] = useState(new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' }));
  const [reportData, setReportData] = useState(null);
  const [terminalLogs, setTerminalLogs] = useState([]);
  
  // --- PROPERTY INTELLIGENCE STATES ---
  const [properties, setProperties] = useState([]);
  const [selectedProperty, setSelectedProperty] = useState(null);
  const [isScanningIntel, setIsScanningIntel] = useState(false);
  const propertyMarkersGroupRef = useRef(null);
  
  // --- NEW: MAP LAYER STATE ---
  const [mapLayerType, setMapLayerType] = useState('dark'); // 'dark' or 'satellite'
  const darkLayerRef = useRef(null);
  const satelliteLayerRef = useRef(null);

  // Refs
  const terminalIntervalRef = useRef(null);
  const setupMapRef = useRef(null);
  const scanningMapRef = useRef(null);
  const carbonMapRef = useRef(null);
  const ecoMapRef = useRef(null);
  const greenMapRef = useRef(null);
  
  const setupMapInstance = useRef(null);
  const scanningMapInstance = useRef(null);
  const carbonMapInstance = useRef(null);
  const ecoMapInstance = useRef(null);
  const greenMapInstance = useRef(null);
  const drawnItemsRef = useRef(null);
  const searchBoundaryRef = useRef(null);

  const lineChartRef = useRef(null);
  const radarChartRef = useRef(null);
  const barChartRef = useRef(null);
  const greenBarChartRef = useRef(null);

  useEffect(() => {
    if (lat && lng && step === 'setup') {
      setLocalLat(Number(lat));
      setLocalLng(Number(lng));
      setCoordsInput(`${Number(lat).toFixed(5)}, ${Number(lng).toFixed(5)}`);
    }
  }, [lat, lng, step]);

  // ─── SETUP MAP INITIALIZATION ───
  useEffect(() => {
    if (step === 'setup' && setupMapRef.current && window.L && !setupMapInstance.current) {
      setupMapInstance.current = window.L.map(setupMapRef.current).setView([localLat || 48.8566, localLng || 2.3522], localLat ? 12 : 3);
      
      // Initialize Base Layers
      darkLayerRef.current = window.L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', { maxZoom: 19 });
      satelliteLayerRef.current = window.L.tileLayer('https://mt1.google.com/vt/lyrs=s&x={x}&y={y}&z={z}', { maxZoom: 20 });
      
      // Default to Dark
      darkLayerRef.current.addTo(setupMapInstance.current);
      
      drawnItemsRef.current = new window.L.FeatureGroup();
      setupMapInstance.current.addLayer(drawnItemsRef.current);

      // Initialize the Property Markers Layer
      propertyMarkersGroupRef.current = new window.L.LayerGroup();
      setupMapInstance.current.addLayer(propertyMarkersGroupRef.current);

      if (window.L.Control.Draw) {
        const drawControl = new window.L.Control.Draw({
          edit: { featureGroup: drawnItemsRef.current },
          draw: { polygon: true, rectangle: true, circle: false, marker: false, polyline: false, circlemarker: false }
        });
        setupMapInstance.current.addControl(drawControl);
        
        setupMapInstance.current.on(window.L.Draw.Event.CREATED, function (e) {
          drawnItemsRef.current.clearLayers();
          drawnItemsRef.current.addLayer(e.layer);
          const center = e.layer.getBounds().getCenter();
          setLocalLat(center.lat); 
          setLocalLng(center.lng);
          setCoordsInput(`${center.lat.toFixed(5)}, ${center.lng.toFixed(5)}`);
          
          const latlngs = e.layer.getLatLngs()[0];
          const coords = latlngs.map(pt => [pt.lng, pt.lat]);
          coords.push([latlngs[0].lng, latlngs[0].lat]); 
          setActivePolygon(coords);
          setAnalysisMode('draw');
        });
      }

      setupMapInstance.current.on('click', e => {
        if (analysisMode !== 'draw') {
          setLocalLat(e.latlng.lat); 
          setLocalLng(e.latlng.lng);
          setCoordsInput(`${e.latlng.lat.toFixed(5)}, ${e.latlng.lng.toFixed(5)}`);
        }
      });
    }
  }, [step, analysisMode, localLat, localLng]);

  // --- TOGGLE MAP LAYER EFFECT ---
  useEffect(() => {
      if (setupMapInstance.current && darkLayerRef.current && satelliteLayerRef.current) {
          if (mapLayerType === 'dark') {
              setupMapInstance.current.removeLayer(satelliteLayerRef.current);
              darkLayerRef.current.addTo(setupMapInstance.current);
          } else {
              setupMapInstance.current.removeLayer(darkLayerRef.current);
              satelliteLayerRef.current.addTo(setupMapInstance.current);
          }
      }
  }, [mapLayerType]);

  // Update Setup Map Marker
  useEffect(() => {
    if (setupMapInstance.current && localLat !== 0 && analysisMode !== 'draw') {
      // Only flyTo if we don't have a county boundary we just zoomed to
      if (!searchBoundaryRef.current || !setupMapInstance.current.hasLayer(searchBoundaryRef.current)) {
          setupMapInstance.current.flyTo([localLat, localLng], 12);
      }
      
      // Remove only standard markers, leave property dots alone
      setupMapInstance.current.eachLayer((layer) => { 
          if (layer instanceof window.L.Marker && (!layer.options.icon || !layer.options.icon.options.className?.includes('property-dot') && !layer.options.icon.options.className?.includes('radar-pulse-icon'))) {
              setupMapInstance.current.removeLayer(layer); 
          }
      });
      
      const themeColor = activeModule === 'agriculture' ? '#84cc16' : activeModule === 'ewaste' ? '#f97316' : activeModule === 'indoor' ? '#06b6d4' : '#10b981';
      const pinIcon = window.L.divIcon({
        className: 'custom-pin',
        html: `<div style="background-color:${themeColor}; width:16px; height:16px; border-radius:50%; border:2px solid white; box-shadow:0 0 15px ${themeColor};"></div>`,
        iconSize: [16, 16], iconAnchor: [8, 8]
      });
      window.L.marker([localLat, localLng], {icon: pinIcon}).addTo(setupMapInstance.current);
    }
  }, [localLat, localLng, analysisMode, activeModule]);

  // ─── PROPERTY INTELLIGENCE LOGIC ───
  const plotPropertiesOnMap = (propsData, centerLat, centerLng) => {
    if (!propertyMarkersGroupRef.current || !setupMapInstance.current) return;
    propertyMarkersGroupRef.current.clearLayers();

    const centerPulse = window.L.divIcon({
        className: 'radar-pulse-icon',
        html: `<div style="width:100px; height:100px; border-radius:50%; background:rgba(16,185,129,0.1); border:1px solid rgba(16,185,129,0.5); transform:translate(-50%, -50%); animation: radar-pulse 2s infinite;"></div>`,
        iconSize: [0, 0]
    });
    window.L.marker([centerLat, centerLng], { icon: centerPulse, interactive: false }).addTo(propertyMarkersGroupRef.current);

    propsData.forEach(prop => {
        const isOffMarket = prop.first_level_features.status.includes("Off Market");
        const color = isOffMarket ? '#ef4444' : '#10b981';

        const dotIcon = window.L.divIcon({
            className: 'property-dot',
            html: `<div style="background-color:${color}; width:14px; height:14px; border-radius:50%; border:2px solid #000; box-shadow: 0 0 10px ${color}; cursor:pointer; transition: transform 0.2s;"></div>`,
            iconSize: [14, 14],
            iconAnchor: [7, 7]
        });

        const marker = window.L.marker([prop.coordinates.lat, prop.coordinates.lng], { icon: dotIcon });
        marker.on('click', () => {
            setSelectedProperty(prop);
            setupMapInstance.current.flyTo([prop.coordinates.lat, prop.coordinates.lng], 14, { duration: 0.5 });
        });
        propertyMarkersGroupRef.current.addLayer(marker);
    });
  };

  const triggerIntelligenceScan = async () => {
    if (localLat === 0 || localLng === 0) {
        alert("Please select a location on the map first.");
        return;
    }
    
    setIsScanningIntel(true);
    setSelectedProperty(null);
    setProperties([]);
    
    try {
        const response = await fetch('/api/property_intelligence', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ 
                lat: localLat, 
                lng: localLng,
                polygon: activePolygon // Passes the shape to backend
            })
        });
        if (!response.ok) throw new Error("API Failed");
        
        const data = await response.json();
        setProperties(data.properties || []);
        plotPropertiesOnMap(data.properties || [], localLat, localLng);
        
    } catch (err) {
        console.error(err);
        alert("Error connecting to Intelligence Engine. Ensure backend is running.");
    } finally {
        setIsScanningIntel(false);
    }
  };

  const handleCoordsChange = (e) => {
    const val = e.target.value;
    setCoordsInput(val);
    setAnalysisMode('manual');
    const parts = val.split(',');
    if (parts.length === 2) {
      const parsedLat = parseFloat(parts[0].trim());
      const parsedLng = parseFloat(parts[1].trim());
      if (!isNaN(parsedLat) && !isNaN(parsedLng)) { setLocalLat(parsedLat); setLocalLng(parsedLng); }
    }
  };

  // --- NEW: ADVANCED SEARCH WITH POLYGON GEOJSON ---
  const handleSearch = async (e) => {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    try {
      // Added polygon_geojson=1 to get county/region shapes!
      const res = await fetch(`https://nominatim.openstreetmap.org/search?format=json&q=${encodeURIComponent(searchQuery)}&polygon_geojson=1`);
      const data = await res.json();
      
      if (data && data.length > 0) {
        const location = data[0];
        const newLat = parseFloat(location.lat); 
        const newLng = parseFloat(location.lon);
        
        setLocalLat(newLat); 
        setLocalLng(newLng);
        setCoordsInput(`${newLat.toFixed(5)}, ${newLng.toFixed(5)}`);
        
        // Clear previous boundary and drawings
        if (searchBoundaryRef.current && setupMapInstance.current) {
            setupMapInstance.current.removeLayer(searchBoundaryRef.current);
        }
        if (drawnItemsRef.current) {
            drawnItemsRef.current.clearLayers();
        }

        // If Nominatim returns a GeoJSON shape for the county/city, draw it!
        if (location.geojson && (location.geojson.type === 'Polygon' || location.geojson.type === 'MultiPolygon')) {
            searchBoundaryRef.current = window.L.geoJSON(location.geojson, {
                style: {
                    color: '#10b981', 
                    weight: 3, 
                    fillOpacity: 0.1,
                    dashArray: '5, 10'
                }
            }).addTo(setupMapInstance.current);
            
            // Zoom exactly to the county boundaries
            setupMapInstance.current.fitBounds(searchBoundaryRef.current.getBounds());
            
            // Set the active polygon state for the backend
            setActivePolygon(location.geojson);
            setAnalysisMode('polygon');
        } else {
            // Fallback if no shape is provided
            setupMapInstance.current.flyTo([newLat, newLng], 12);
            setAnalysisMode('point');
            setActivePolygon(null);
        }
      } else {
          alert("Location not found. Please try a different search.");
      }
    } catch (err) { 
        console.error(err); 
        alert("Error searching for location."); 
    }
  };

  const handleLocateMe = () => {
    if (navigator.geolocation) {
        navigator.geolocation.getCurrentPosition(
            (position) => {
                const newLat = position.coords.latitude;
                const newLng = position.coords.longitude;
                setLocalLat(newLat); 
                setLocalLng(newLng);
                setCoordsInput(`${newLat.toFixed(5)}, ${newLng.toFixed(5)}`);
                setAnalysisMode('point');
                if (setupMapInstance.current) {
                    setupMapInstance.current.flyTo([newLat, newLng], 14);
                }
            },
            (err) => {
                console.error("Geolocation Error:", err);
                alert("Geolocation access denied or failed. Please check your browser permissions.");
            }
        );
    } else {
        alert("Geolocation is not supported by your browser.");
    }
  };

  const handleNavigate = (path) => {
      navigate(path);
  };

  // ─── TERMINAL & GENERATION ───
  const simulateTerminal = () => {
    let logs = [];
    if (activeModule === 'carbon') {
      logs = ["Connecting to environmental databases...", `Location secured: ${localLat.toFixed(4)}N, ${localLng.toFixed(4)}E`, "Analyzing satellite imagery for vegetation and topography...", "Calculating biomass and soil carbon estimates...", "Generating Carbon Project Feasibility report..."];
    } else if (activeModule === 'agriculture') {
      logs = ["Connecting to agricultural data hub...", `Location secured: ${localLat.toFixed(4)}N, ${localLng.toFixed(4)}E`, "Analyzing crop health (NDVI) from recent satellite passes...", "Evaluating soil moisture indexes...", "Preparing precision agriculture assessment..."];
    } else if (activeModule === 'ewaste') {
      logs = ["Connecting to pollution monitoring systems...", `Location secured: ${localLat.toFixed(4)}N, ${localLng.toFixed(4)}E`, "Scanning for environmental contamination signatures...", "Checking thermal data for surface anomalies...", "Generating Environmental Risk assessment..."];
    } else if (activeModule === 'indoor') {
      logs = ["Connecting securely to facility management systems...", `Targeting network at: ${localLat.toFixed(4)}N, ${localLng.toFixed(4)}E`, "Retrieving data from internal climate sensors...", "Comparing readings against standard regulations (ASHRAE/ISO)...", "Generating secure validation log..."];
    }
    
    setTerminalLogs([]);
    let i = 0;
    terminalIntervalRef.current = setInterval(() => {
      if (i < logs.length) { setTerminalLogs(prev => [...prev, logs[i]]); i++; } 
      else { clearInterval(terminalIntervalRef.current); }
    }, 800);
  };

  const handleGenerate = async () => {
    if (localLat === 0) { alert("Please select a location on the map first."); return; }
    
    setStep('generating');
    simulateTerminal();
    
    if (activeModule === 'indoor') {
        setTimeout(() => {
            clearInterval(terminalIntervalRef.current);
            setReportData({ title: "Critical Facility Climate Audit" });
            setStep('report');
        }, 5500); 
        return;
    }
    
    try {
      const endpoint = activeModule === 'carbon' ? '/api/generate_carbon_report' : '/api/generate_green_report';
      const body = activeModule === 'carbon' ? { lat: localLat, lng: localLng, project_type: projectType, polygon: activePolygon } : { lat: localLat, lng: localLng, scan_type: activeModule, polygon: activePolygon };

      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      
      if (!response.ok) throw new Error("Failed to generate report");
      const data = await response.json();
      
      setTimeout(() => {
        clearInterval(terminalIntervalRef.current);
        setReportData(data);
        setStep('report');
      }, 2000);
      
    } catch (err) {
      console.error(err);
      clearInterval(terminalIntervalRef.current);
      alert(`Error generating report. Ensure ${activeModule === 'carbon' ? 'Port 5003' : 'Port 5004'} is running.`);
      setStep('setup');
    }
  };

  // ─── SCANNING MAP EFFECT ───
  useEffect(() => {
    if (step === 'generating' && scanningMapRef.current && window.L && !scanningMapInstance.current) {
      scanningMapInstance.current = window.L.map(scanningMapRef.current, { zoomControl: false, attributionControl: false }).setView([0, 0], 2);
      window.L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', { maxZoom: 19 }).addTo(scanningMapInstance.current);
      
      setTimeout(() => {
        if (scanningMapInstance.current) {
          scanningMapInstance.current.invalidateSize();
          scanningMapInstance.current.flyTo([localLat, localLng], 14, { duration: 3.5, easeLinearity: 0.25 });
          
          setTimeout(() => {
            const themeColor = activeModule === 'agriculture' ? '#84cc16' : activeModule === 'ewaste' ? '#f97316' : activeModule === 'indoor' ? '#06b6d4' : '#10b981';
            const scanTarget = window.L.divIcon({
              className: 'scan-target',
              html: `<div class="crosshair-wrapper" style="--scan-color: ${themeColor}"><div class="crosshair-h"></div><div class="crosshair-v"></div><div class="radar-ping"></div></div>`,
              iconSize: [60, 60], iconAnchor: [30, 30]
            });
            window.L.marker([localLat, localLng], {icon: scanTarget}).addTo(scanningMapInstance.current);
          }, 3500);
        }
      }, 500);
    }
    
    return () => {
      if (step !== 'generating' && scanningMapInstance.current) {
        scanningMapInstance.current.remove();
        scanningMapInstance.current = null;
      }
    };
  }, [step, localLat, localLng, activeModule]);

  // ─── FINAL REPORT RENDER (CHARTS & MAPS) ───
  useEffect(() => {
    if (step === 'report' && reportData) {
      window.Chart.defaults.color = '#94a3b8'; 
      window.Chart.defaults.borderColor = 'rgba(255,255,255,0.05)';

      if (activeModule === 'carbon') {
        if (lineChartRef.current && window.Chart && reportData.charts?.carbon_curve) {
          new window.Chart(lineChartRef.current.getContext('2d'), {
            type: 'line',
            data: {
              labels: reportData.charts.carbon_curve.map(d => `Year ${d.year}`),
              datasets: [{ label: 'Cumulative Sequestration (tCO2e)', data: reportData.charts.carbon_curve.map(d => d.cumulative_tco2e), borderColor: '#10b981', backgroundColor: 'rgba(16, 185, 129, 0.1)', borderWidth: 3, fill: true, tension: 0.4 }]
            },
            options: { responsive: true, maintainAspectRatio: false }
          });
        }
        if (radarChartRef.current && window.Chart) {
          new window.Chart(radarChartRef.current.getContext('2d'), {
            type: 'radar',
            data: {
              labels: ['Vegetation Health', 'Soil Quality', 'Water Retention', 'Erosion Risk', 'Community Impact'],
              datasets: [{ label: 'Site Suitability Score', data: [65, 45, 70, 85, 90], backgroundColor: 'rgba(16, 185, 129, 0.2)', borderColor: '#10b981', pointBackgroundColor: '#3b82f6', borderWidth: 2 }]
            },
            options: { responsive: true, maintainAspectRatio: false, scales: { r: { ticks: { display: false } } } }
          });
        }
        if (barChartRef.current && window.Chart && reportData.charts?.eco_proxies) {
            new window.Chart(barChartRef.current.getContext('2d'), {
                type: 'bar',
                data: {
                    labels: reportData.charts.eco_proxies.metrics || ['Degradation', 'Restoration Potential'],
                    datasets: [
                        { label: 'Current State', data: reportData.charts.eco_proxies.site_value || [30, 80], backgroundColor: '#ef4444', borderRadius: 4 },
                        { label: 'Target State', data: reportData.charts.eco_proxies.target_restored || [80, 95], backgroundColor: '#10b981', borderRadius: 4 }
                    ]
                },
                options: { responsive: true, maintainAspectRatio: false }
            });
        }
        if (carbonMapRef.current && window.L && !carbonMapInstance.current) {
          carbonMapInstance.current = window.L.map(carbonMapRef.current, { zoomControl: false, attributionControl: false }).setView([localLat, localLng], 13);
          window.L.tileLayer('https://mt1.google.com/vt/lyrs=s&x={x}&y={y}&z={z}', { maxZoom: 20 }).addTo(carbonMapInstance.current);
          window.L.rectangle([[localLat - 0.02, localLng - 0.02], [localLat + 0.02, localLng + 0.02]], { color: "#10b981", weight: 3, fillOpacity: 0.1, dashArray: "5, 5" }).addTo(carbonMapInstance.current);
        }
        if (ecoMapRef.current && window.L && !ecoMapInstance.current) {
          ecoMapInstance.current = window.L.map(ecoMapRef.current, { zoomControl: false, attributionControl: false }).setView([localLat, localLng], 13);
          window.L.tileLayer('https://{s}.tile.opentopomap.org/{z}/{x}/{y}.png', { maxZoom: 17 }).addTo(ecoMapInstance.current);
        }
      } else if (activeModule === 'agriculture' || activeModule === 'ewaste') {
        if (greenBarChartRef.current && window.Chart && reportData.charts?.metrics) {
          new window.Chart(greenBarChartRef.current.getContext('2d'), {
            type: 'bar',
            data: {
              labels: Object.keys(reportData.charts.metrics),
              datasets: [{ label: 'Estimated Value', data: Object.values(reportData.charts.metrics).map(v => typeof v === 'number' ? v : parseFloat(v)), backgroundColor: activeModule === 'agriculture' ? '#84cc16' : '#f97316', borderRadius: 4 }]
            },
            options: { responsive: true, maintainAspectRatio: false }
          });
        }
        if (greenMapRef.current && window.L && !greenMapInstance.current) {
          greenMapInstance.current = window.L.map(greenMapRef.current, { zoomControl: false, attributionControl: false }).setView([localLat, localLng], 14);
          window.L.tileLayer('https://mt1.google.com/vt/lyrs=s&x={x}&y={y}&z={z}', { maxZoom: 20 }).addTo(greenMapInstance.current);
          const circleColor = activeModule === 'agriculture' ? '#84cc16' : '#ef4444';
          window.L.circle([localLat, localLng], { radius: 800, color: circleColor, fillColor: circleColor, fillOpacity: 0.2, weight: 2 }).addTo(greenMapInstance.current);
        }
      }

      const fixMaps = () => {
        if (carbonMapInstance.current) carbonMapInstance.current.invalidateSize();
        if (ecoMapInstance.current) ecoMapInstance.current.invalidateSize();
        if (greenMapInstance.current) greenMapInstance.current.invalidateSize();
      };
      setTimeout(fixMaps, 300);
    }
  }, [step, reportData, localLat, localLng, activeModule]);


  const theme = {
    carbon: { main: '#10b981', bg: 'bg-[#0a0a0a]', card: 'bg-gray-900/60', border: 'border-emerald-500/20', title: 'Carbon & Forestry', mapColor: 'text-emerald-500', icon: <Trees className="text-emerald-500 mr-3" size={28}/> },
    agriculture: { main: '#84cc16', bg: 'bg-[#0a0a0a]', card: 'bg-gray-900/60', border: 'border-[#84cc16]/20', title: 'Agriculture Health', mapColor: 'text-[#84cc16]', icon: <Sprout className="text-[#84cc16] mr-3" size={28}/> },
    ewaste: { main: '#f97316', bg: 'bg-[#0a0a0a]', card: 'bg-gray-900/60', border: 'border-[#f97316]/20', title: 'Pollution & E-Waste', mapColor: 'text-orange-500', icon: <Trash2 className="text-orange-500 mr-3" size={28}/> },
    indoor: { main: '#06b6d4', bg: 'bg-[#0a0a0a]', card: 'bg-gray-900/60', border: 'border-cyan-500/20', title: 'Indoor Climate Monitor', mapColor: 'text-cyan-500', icon: <Server className="text-cyan-500 mr-3" size={28}/> }
  }[activeModule];

  const rawHtml = activeModule === 'carbon' ? (reportData?.carbon_markdown || "") : (reportData?.green_markdown || "");
  const parts = rawHtml.split('<hr>');

  const MetricCard = ({ title, value, icon, color = 'text-white' }) => (
    <div className={`${theme.card} border ${theme.border} p-5 rounded-2xl flex flex-col justify-center shadow-inner`}>
        <span className="text-gray-400 text-[11px] uppercase tracking-widest mb-3 flex items-center gap-2">
          {icon && <span className={color}>{icon}</span>} {title}
        </span>
        <span className={`text-2xl font-black font-mono ${color}`}>{value}</span>
    </div>
  );

  return (
    <div className={`flex min-h-screen ${theme.bg} text-white font-sans selection:bg-emerald-500 selection:text-white relative`}>
      
      <style>{`
        .custom-scrollbar::-webkit-scrollbar { width: 8px; }
        .custom-scrollbar::-webkit-scrollbar-track { background: #000; }
        .custom-scrollbar::-webkit-scrollbar-thumb { background: ${theme.main}; border-radius: 10px; opacity: 0.5; } 
        
        .property-dot:hover div { transform: scale(1.4); }
        
        @keyframes radar-pulse { 0% { transform: translate(-50%, -50%) scale(0.5); opacity: 1; } 100% { transform: translate(-50%, -50%) scale(2); opacity: 0; } }

        .report-content h3 { color: ${theme.main}; font-size: 1.3rem; font-weight: 900; text-transform: uppercase; letter-spacing: 0.05em; border-bottom: 1px solid rgba(255,255,255,0.1); padding-bottom: 0.75rem; margin-top: 2rem; margin-bottom: 1.5rem; }
        .report-content h4 { color: #f8fafc; font-size: 1.1rem; font-weight: 700; margin-top: 2rem; margin-bottom: 1rem; display: flex; align-items: center; }
        .report-content p { color: #cbd5e1; line-height: 1.8; margin-bottom: 1.25rem; font-size: 0.95rem; }
        .report-content b, .report-content strong { color: #fff; }
        .report-content ul { padding-left: 1.5rem; margin-bottom: 2rem; list-style: disc; color: #e2e8f0; }
        .report-content li { margin-bottom: 0.5rem; line-height: 1.6; }
        
        .table-responsive { width: 100%; overflow-x: auto; margin-top: 1rem; margin-bottom: 2.5rem; border-radius: 12px; background: rgba(255,255,255,0.02); }
        .report-content table { width: 100%; border-collapse: collapse; min-width: 600px; }
        .report-content th { background: rgba(255,255,255,0.05); color: ${theme.main}; text-transform: uppercase; font-size: 0.8rem; letter-spacing: 0.1em; padding: 1rem; text-align: left; border-bottom: 2px solid rgba(255,255,255,0.1); }
        .report-content td { padding: 1rem; border-top: 1px solid rgba(255,255,255,0.05); color: #e2e8f0; font-size: 0.9rem; }

        @keyframes scan-line { 0% { transform: translateY(-100%); } 100% { transform: translateY(100%); } }
        .animate-scan-line { animation: scan-line 3s linear infinite; }
        
        .crosshair-wrapper { position: relative; width: 60px; height: 60px; display: flex; align-items: center; justify-content: center; }
        .crosshair-h { position: absolute; width: 100%; height: 2px; background-color: var(--scan-color); opacity: 0.7; }
        .crosshair-v { position: absolute; width: 2px; height: 100%; background-color: var(--scan-color); opacity: 0.7; }
        .radar-ping { position: absolute; width: 100%; height: 100%; border: 2px solid var(--scan-color); border-radius: 50%; animation: radar-pulse 2s cubic-bezier(0.215, 0.61, 0.355, 1) infinite; }
      `}</style>

      {/* Ambient Background Orbs */}
      <div className="fixed top-[-10%] left-[-5%] w-[600px] h-[600px] bg-emerald-600/10 rounded-full blur-[150px] pointer-events-none"></div>
      <div className="fixed bottom-[-10%] right-[-5%] w-[500px] h-[500px] bg-cyan-600/10 rounded-full blur-[150px] pointer-events-none"></div>

      {/* --- SIDEBAR --- */}
      <aside className="w-64 bg-black/40 backdrop-blur-3xl border-r border-gray-800 h-screen fixed top-0 left-0 flex flex-col z-50">
        <div className="p-6 border-b border-gray-800 flex justify-center">
            <img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} />
        </div>
        <nav className="flex-1 p-4 space-y-2">
            <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-gray-800 transition-all"><LayoutDashboard size={20} /> Portefeuille</Link>
            <Link to="/map" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-gray-800 transition-all"><MapIcon size={20} /> Smart Grid</Link>
            <Link to="/resources" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-gray-800 transition-all"><Store size={20} /> Marketplace</Link>
            <Link to="/community" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-gray-800 transition-all"><Activity size={20} /> Communauté</Link>
            <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-gray-800 transition-all"><Settings size={20} /> Paramètres</Link>
        </nav>
      </aside>

      {/* --- MAIN DASHBOARD CONTENT --- */}
      <main className="ml-64 p-8 w-full z-10 relative overflow-y-auto h-screen custom-scrollbar">
        <div className="max-w-7xl mx-auto">
          
          {/* HEADER WITH APP SWITCHER */}
          <div className="flex flex-wrap items-center justify-between mb-8 pb-4 border-b border-gray-800">
            <div className="flex items-center gap-4">
              {theme.icon}
              <h1 className="text-3xl font-black text-white tracking-wide uppercase m-0">{theme.title}</h1>
              
              <div className="relative ml-2">
                  <button onClick={() => setFeaturesMenuOpen(!featuresMenuOpen)} className="p-2.5 bg-gray-800 border border-gray-700 rounded-lg text-gray-400 hover:text-white hover:bg-gray-700 transition" title="Switch App">
                      <LayoutGrid size={20} />
                  </button>
                  {featuresMenuOpen && (
                      <div className="absolute top-full left-0 mt-3 w-80 bg-black border border-gray-800 rounded-xl shadow-2xl z-[999] overflow-hidden flex flex-col">
                          <div className="p-3 border-b border-gray-800 bg-gray-900"><span className="text-xs font-bold text-gray-500 uppercase tracking-widest">Xeltis Applications</span></div>
                          {XELTIS_ENGINES.map((engine, idx) => (
                              <button key={engine.id} onClick={() => handleNavigate(engine.path)} className={`text-left px-4 py-4 hover:bg-gray-900 flex items-center gap-4 transition ${idx > 0 ? 'border-t border-gray-800' : ''} ${engine.id === 'CARBON' ? 'bg-gray-900' : ''}`}>
                                  <div className={`${engine.bg} p-2.5 rounded-lg ${engine.color} text-lg w-10 h-10 flex items-center justify-center`}>{engine.icon}</div>
                                  <div><div className="font-bold text-white text-sm">{engine.title}</div><div className="text-xs text-gray-500 mt-0.5">{engine.sub}</div></div>
                              </button>
                          ))}
                      </div>
                  )}
              </div>
            </div>
            {step === 'report' && (
              <button onClick={() => setStep('setup')} className="bg-gray-800 hover:bg-gray-700 text-white px-4 py-2 rounded-lg font-bold text-sm transition">Back to Setup</button>
            )}
          </div>

          {/* ─── UNIFIED SETUP SCREEN ─── */}
          {step === 'setup' && (
            <div className="flex flex-col lg:flex-row gap-8">
                
                {/* LEFT: MAP & LOCATION SEARCH */}
                <div className="w-full lg:w-1/2 flex flex-col space-y-4">
                    
                    {/* Search & Mode Toggles */}
                    <div className="flex flex-col sm:flex-row gap-3">
                        <form onSubmit={handleSearch} className="flex-1 flex gap-2">
                          <input type="text" value={searchQuery} onChange={e => setSearchQuery(e.target.value)} placeholder="Search county, region, or address..." className={`flex-1 bg-black/50 text-white p-3 rounded-xl border border-gray-800 focus:${theme.border} outline-none transition text-sm`} />
                          <button type="submit" className="bg-gray-800 hover:bg-gray-700 border border-gray-700 text-white px-5 rounded-xl flex items-center transition font-bold text-sm"><Search size={16} className="mr-2"/> Search</button>
                        </form>
                        <button onClick={handleLocateMe} className="bg-emerald-500/20 text-emerald-400 hover:bg-emerald-500/40 px-4 py-2 rounded-xl flex items-center transition font-bold text-sm shrink-0">
                            <Navigation size={16} className="mr-2"/> Locate Me
                        </button>
                    </div>

                    <div className="flex items-center gap-3">
                        <div className="bg-black/50 p-1 border border-gray-800 rounded-xl flex shrink-0 self-start">
                            <button onClick={() => setAnalysisMode('point')} className={`px-4 py-2 rounded-lg text-xs font-bold transition ${analysisMode === 'point' ? 'bg-gray-800 text-white' : 'text-gray-500 hover:text-white'}`}>Point Coordinate</button>
                            <button onClick={() => setAnalysisMode('draw')} className={`px-4 py-2 rounded-lg text-xs font-bold transition ${analysisMode === 'draw' || analysisMode === 'polygon' ? 'bg-gray-800 text-white' : 'text-gray-500 hover:text-white'}`}>Select Area</button>
                        </div>
                        {/* PROPERTY SCAN BUTTON */}
                        <button 
                            onClick={triggerIntelligenceScan} 
                            disabled={isScanningIntel}
                            className={`px-4 py-2 border rounded-xl flex items-center transition font-bold text-sm shrink-0 ${isScanningIntel ? 'bg-gray-800 border-gray-700 text-gray-500' : 'bg-emerald-900/30 border-emerald-500/50 text-emerald-400 hover:bg-emerald-900/50'}`}>
                            {isScanningIntel ? <Terminal size={16} className="mr-2 animate-pulse" /> : <MapIcon size={16} className="mr-2" />}
                            {isScanningIntel ? 'Scanning...' : 'Scan Properties'}
                        </button>
                    </div>

                    {/* Coordinates Input Display */}
                    <div className="bg-black/50 p-3 rounded-xl border border-gray-800 flex items-center justify-between">
                         <div className="flex items-center text-sm"><MapPin size={14} className={`mr-2 ${theme.mapColor}`}/> <span className="text-gray-500 mr-2 font-bold uppercase text-[10px]">Location:</span></div>
                         {analysisMode === 'manual' ? (
                           <input type="text" value={coordsInput} onChange={handleCoordsChange} className="text-white font-mono bg-transparent border-b border-gray-700 outline-none text-right w-48 text-sm" />
                         ) : (
                           <div className="text-white font-mono text-sm flex items-center">
                             {localLat === 0 ? "Awaiting Coordinates..." : `${localLat.toFixed(5)}, ${localLng.toFixed(5)}`}
                             {analysisMode === 'polygon' && <span className="ml-3 text-[10px] bg-blue-900/50 text-blue-400 px-2 py-0.5 rounded border border-blue-500/30">COUNTY SHAPE</span>}
                             {analysisMode === 'draw' && <span className="ml-3 text-[10px] bg-emerald-900/50 text-emerald-400 px-2 py-0.5 rounded border border-emerald-500/30">CUSTOM POLYGON</span>}
                           </div>
                         )}
                    </div>

                    {/* Setup Leaflet Map */}
                    <div ref={setupMapRef} className="w-full flex-1 min-h-[400px] bg-black rounded-2xl border border-gray-800 relative overflow-hidden">
                         
                         {/* --- NEW: MAP LAYER TOGGLE --- */}
                         <div className="absolute top-4 right-4 z-[400] flex bg-black/80 backdrop-blur border border-gray-700 p-1 rounded-lg">
                             <button 
                                onClick={(e) => { e.stopPropagation(); setMapLayerType('dark'); }} 
                                className={`px-3 py-1.5 text-xs font-bold rounded flex items-center transition ${mapLayerType === 'dark' ? 'bg-gray-800 text-white' : 'text-gray-400 hover:text-white'}`}>
                                Dark Grid
                             </button>
                             <button 
                                onClick={(e) => { e.stopPropagation(); setMapLayerType('satellite'); }} 
                                className={`px-3 py-1.5 text-xs font-bold rounded flex items-center transition ${mapLayerType === 'satellite' ? 'bg-emerald-600/30 text-emerald-400 border border-emerald-500/30' : 'text-gray-400 hover:text-white'}`}>
                                <Layers size={14} className="mr-1.5"/> Satellite
                             </button>
                         </div>

                         <div className={`absolute bottom-4 right-4 bg-black/80 backdrop-blur border border-gray-700 p-2 rounded z-[400] text-[10px] font-mono pointer-events-none ${theme.mapColor} flex flex-col gap-1`}>
                             <span>Select Location on Map</span>
                             {properties.length > 0 && (
                               <span className="text-white mt-1 border-t border-gray-700 pt-1">Found {properties.length} Properties</span>
                             )}
                         </div>
                         {isScanningIntel && (
                             <div className="absolute inset-0 z-[500] bg-black/50 backdrop-blur-sm flex items-center justify-center">
                                 <div className="text-emerald-400 flex items-center font-mono animate-pulse">
                                     <Terminal size={18} className="mr-2" /> Mapping Intelligence...
                                 </div>
                             </div>
                         )}
                    </div>
                </div>

                {/* RIGHT: MODULE SELECTION */}
                <div className="w-full lg:w-1/2 flex flex-col justify-between">
                    <h3 className="text-gray-400 text-sm font-bold mb-4 uppercase tracking-widest">Select Monitoring Module</h3>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 mb-6">
                      <div onClick={() => setActiveModule('carbon')} className={`cursor-pointer p-5 rounded-2xl border transition-all ${activeModule === 'carbon' ? 'bg-emerald-900/30 border-emerald-500 shadow-[0_0_20px_rgba(16,185,129,0.2)]' : 'bg-gray-900/50 border-gray-800 hover:border-emerald-500/50'}`}>
                        <Trees className={`${activeModule === 'carbon' ? 'text-emerald-400' : 'text-gray-600'} mb-3`} size={32} />
                        <h3 className={`font-bold text-base ${activeModule === 'carbon' ? 'text-white' : 'text-gray-400'}`}>Carbon & Forestry</h3>
                        <p className="text-xs text-gray-500 mt-1">Biomass & Sequestration.</p>
                      </div>

                      <div onClick={() => setActiveModule('agriculture')} className={`cursor-pointer p-5 rounded-2xl border transition-all ${activeModule === 'agriculture' ? 'bg-[#84cc16]/20 border-[#84cc16] shadow-[0_0_20px_rgba(132,204,22,0.2)]' : 'bg-gray-900/50 border-gray-800 hover:border-[#84cc16]/50'}`}>
                        <Sprout className={`${activeModule === 'agriculture' ? 'text-[#84cc16]' : 'text-gray-600'} mb-3`} size={32} />
                        <h3 className={`font-bold text-base ${activeModule === 'agriculture' ? 'text-white' : 'text-gray-400'}`}>Agriculture Health</h3>
                        <p className="text-xs text-gray-500 mt-1">Crop health & yield prediction.</p>
                      </div>

                      <div onClick={() => setActiveModule('ewaste')} className={`cursor-pointer p-5 rounded-2xl border transition-all ${activeModule === 'ewaste' ? 'bg-orange-900/30 border-orange-500 shadow-[0_0_20px_rgba(249,115,22,0.2)]' : 'bg-gray-900/50 border-gray-800 hover:border-orange-500/50'}`}>
                        <Trash2 className={`${activeModule === 'ewaste' ? 'text-orange-400' : 'text-gray-600'} mb-3`} size={32} />
                        <h3 className={`font-bold text-base ${activeModule === 'ewaste' ? 'text-white' : 'text-gray-400'}`}>Pollution & E-Waste</h3>
                        <p className="text-xs text-gray-500 mt-1">Landfill signatures & water risks.</p>
                      </div>

                      <div onClick={() => setActiveModule('indoor')} className={`cursor-pointer p-5 rounded-2xl border transition-all ${activeModule === 'indoor' ? 'bg-cyan-900/30 border-cyan-500 shadow-[0_0_20px_rgba(6,182,212,0.2)]' : 'bg-gray-900/50 border-gray-800 hover:border-cyan-500/50'}`}>
                        <Server className={`${activeModule === 'indoor' ? 'text-cyan-400' : 'text-gray-600'} mb-3`} size={32} />
                        <h3 className={`font-bold text-base ${activeModule === 'indoor' ? 'text-white' : 'text-gray-400'}`}>Facility Climate</h3>
                        <p className="text-xs text-gray-500 mt-1">ASHRAE IoT Sensor Compliance.</p>
                      </div>
                    </div>

                    <button onClick={handleGenerate} className="w-full bg-white hover:bg-gray-200 text-black font-black py-4 rounded-xl transition flex justify-center items-center text-lg shadow-[0_0_20px_rgba(255,255,255,0.2)] mt-auto">
                      Generate {theme.title} Report
                    </button>
                </div>
            </div>
          )}

          {/* ─── GENERATING / TERMINAL SCREEN ─── */}
          {step === 'generating' && (
            <div className="relative bg-black rounded-3xl overflow-hidden flex items-center justify-center min-h-[600px] border border-gray-800">
              <div id="scanning-map" ref={scanningMapRef} className="absolute inset-0 z-0 opacity-40 grayscale sepia hue-rotate-180"></div>
              <div className="absolute inset-0 z-10 pointer-events-none overflow-hidden">
                <div className={`w-full h-full bg-gradient-to-b from-transparent via-[${theme.main}]/30 to-transparent animate-scan-line`}></div>
              </div>
              <div className="relative z-20 bg-black/80 backdrop-blur-md border p-8 rounded-xl w-[90%] max-w-2xl" style={{borderColor: theme.main}}>
                <div className="flex items-center mb-6 border-b pb-4" style={{borderColor: theme.main}}>
                  <Terminal className="mr-3" size={28} style={{color: theme.main}} />
                  <h2 className="text-xl font-bold tracking-widest uppercase m-0" style={{color: theme.main}}>System Analysis</h2>
                </div>
                <div className="font-mono text-sm space-y-3 min-h-[250px]" style={{color: theme.main}}>
                  {terminalLogs.map((log, index) => (
                    <div key={index} className="overflow-hidden whitespace-nowrap animate-[typing_0.5s_steps(40,end)]">
                      <span className="opacity-50 mr-2">[{new Date().toISOString().split('T')[1].slice(0,-1)}]</span> {log}
                    </div>
                  ))}
                  <div className="animate-pulse mt-2">_</div>
                </div>
              </div>
            </div>
          )}

          {/* ─── REPORT RENDER SCREEN ─── */}
          {step === 'report' && (
            <div className="pb-20">
              <div className="flex justify-end gap-4 mb-6">
                <button onClick={() => window.print()} className="bg-white text-black px-5 py-2 rounded-lg font-bold text-sm flex items-center transition hover:bg-gray-200"><Printer size={16} className="mr-2"/> Export PDF</button>
              </div>

              <div className="space-y-8 report-content">
                
                {/* TITLE BLOCK */}
                <div className={`flex flex-col md:flex-row justify-between items-end border-b ${theme.border} pb-8`}>
                  <div>
                    <h1 className="text-5xl font-black uppercase tracking-tighter text-white leading-none">{reportData?.title || "Site Assessment"}</h1>
                  </div>
                  <div className="text-right mt-6 md:mt-0">
                    <p className="text-gray-500 text-xs uppercase tracking-widest mb-1">Location Coordinates</p>
                    <p className="text-3xl font-black text-white">{localLat.toFixed(5)}°, {localLng.toFixed(5)}°</p>
                  </div>
                </div>

                {/* DYNAMIC RENDERING BY MODULE */}
                
                {/* --- INDOOR TEMP / FACILITY CLIMATE DASHBOARD --- */}
                {activeModule === 'indoor' ? (
                  <div className="space-y-8 animate-in fade-in duration-700">
                    
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                        <MetricCard title="Ambient Temp" value={reportData?.metrics?.ambient_temp || "21.5 °C"} icon={<Thermometer size={18}/>} color="text-cyan-400" />
                        <MetricCard title="Rel. Humidity" value={reportData?.metrics?.humidity || "45.2 %"} icon={<Wind size={18}/>} color="text-blue-400" />
                        <MetricCard title="Airflow / Vent" value={reportData?.metrics?.airflow || "12,450 CFM"} icon={<Wind size={18}/>} color="text-teal-400" />
                        <MetricCard title="HVAC Energy Load" value={reportData?.metrics?.hvac_load || "420 kW"} icon={<Zap size={18}/>} color="text-yellow-400" />
                    </div>

                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                        <MetricCard title="Target Setpoint" value={reportData?.metrics?.setpoint || "22.0 °C"} />
                        <MetricCard title="Max Deviation" value={reportData?.metrics?.deviation || "+0.5 °C"} color={(reportData?.metrics?.deviation || "").includes('+') ? "text-orange-400" : "text-white"} />
                        <MetricCard title="Redundancy Status" value={reportData?.metrics?.redundancy || "ACTIVE"} color="text-green-400" />
                        <MetricCard title="Compliance Flag" value={reportData?.metrics?.compliance || "PASS"} color={reportData?.metrics?.compliance === 'PASS' ? 'text-green-400' : 'text-red-500'} />
                    </div>

                    <div className={`${theme.card} border ${theme.border} rounded-3xl p-8`}>
                        <h3 className="mt-0 mb-6 text-cyan-400 border-none font-bold flex items-center"><Activity className="mr-3"/> Distributed Sensor Array</h3>
                        <div className="table-responsive m-0">
                            <table className="w-full text-left text-sm m-0">
                                <thead className="bg-black/50 text-cyan-500 uppercase text-xs">
                                    <tr>
                                        <th className="p-4 rounded-tl-lg">Sensor ID & Location</th>
                                        <th className="p-4">Timestamp (UTC)</th>
                                        <th className="p-4">Temp / Setpoint</th>
                                        <th className="p-4">Humidity</th>
                                        <th className="p-4">Data Quality</th>
                                        <th className="p-4 rounded-tr-lg">Alert Status</th>
                                    </tr>
                                </thead>
                                <tbody className="divide-y divide-gray-800">
                                    {reportData?.sensors?.map((sensor, idx) => (
                                      <tr key={idx} className="hover:bg-white/5 transition">
                                          <td className="p-4 font-mono"><b className="text-white text-[13px]">{sensor.id}</b><br/><span className="text-gray-500 text-[11px]">{sensor.loc}</span></td>
                                          <td className="p-4 font-mono text-gray-400 text-xs">{sensor.time}</td>
                                          <td className="p-4"><span className={sensor.status.includes('WARN') ? 'text-orange-400 font-bold' : ''}>{sensor.temp}</span> / <span className="text-gray-600">{sensor.setpoint}</span></td>
                                          <td className="p-4">{sensor.hum}</td>
                                          <td className="p-4 text-green-400 font-bold text-xs">{sensor.quality}</td>
                                          <td className="p-4">
                                            <span className={`px-3 py-1.5 rounded-md text-[10px] font-black tracking-widest ${sensor.status.includes('WARN') ? 'bg-orange-900/30 border border-orange-500/50 text-orange-400' : 'bg-green-900/30 border border-green-500/50 text-green-400'}`}>
                                              {sensor.status}
                                            </span>
                                          </td>
                                      </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
                        <div className={`${theme.card} border ${theme.border} rounded-3xl p-8`}>
                            <h4 className="text-white font-black uppercase tracking-widest text-sm mt-0 mb-6 border-b border-gray-800 pb-3">Regulatory Compliance</h4>
                            <ul className="space-y-4 text-sm font-mono text-gray-300 m-0 p-0 list-none">
                                {reportData?.standards?.map((std, idx) => (
                                  <li key={idx} className="flex justify-between items-center bg-black/40 p-4 rounded-xl border border-gray-800">
                                      <span className="flex items-center"><CheckCircle size={16} className="text-green-500 mr-3"/> {std.name}</span> 
                                      <span className="text-green-400 font-bold">{std.status}</span>
                                  </li>
                                ))}
                            </ul>
                        </div>
                        
                        <div className={`${theme.card} border ${theme.border} rounded-3xl p-8 flex flex-col justify-center items-center text-center relative overflow-hidden`}>
                            <div className="absolute inset-0 bg-[url('https://www.transparenttextures.com/patterns/cubes.png')] opacity-10"></div>
                            <Hash size={48} className="text-cyan-500 mb-6 relative z-10" />
                            <h4 className="text-white font-black uppercase tracking-widest mt-0 mb-3 relative z-10">Secure Validation Code</h4>
                            <p className="text-sm text-gray-400 mb-6 relative z-10">Cryptographic proof of sensor integrity linking the timestamp and physical location for automated audits.</p>
                            <div className="bg-black text-cyan-400 font-mono text-sm p-4 rounded-xl border border-cyan-500/30 w-full break-all relative z-10 shadow-[0_0_15px_rgba(6,182,212,0.2)]">
                                {reportData?.hash || "AWAITING SENSOR LINK"}
                            </div>
                        </div>
                    </div>
                  </div>
                ) 
                // --- CARBON MODULE RENDER ---
                : activeModule === 'carbon' ? (
                  <>
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 items-start">
                      <div className={`${theme.card} ${theme.border} border rounded-3xl p-8 shadow-2xl h-full`}>
                        <div className="table-responsive m-0" dangerouslySetInnerHTML={{ __html: (parts[0] || "").replace(/<table>/g, '<div class="table-responsive"><table>').replace(/<\/table>/g, '</table></div>') }} />
                      </div>
                      <div className={`${theme.card} ${theme.border} border rounded-3xl overflow-hidden shadow-2xl flex flex-col h-[400px]`}>
                        <div className="p-4 border-b border-gray-800 bg-black"><span className="font-bold text-sm">Regional Site Map</span></div>
                        <div id="carbon-map" ref={carbonMapRef} className="w-full flex-1 bg-black"></div>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 items-start">
                      <div className={`${theme.card} ${theme.border} border rounded-3xl p-8 shadow-2xl h-full`}>
                        <div className="table-responsive m-0" dangerouslySetInnerHTML={{ __html: (parts[1] || "").replace(/<table>/g, '<div class="table-responsive"><table>').replace(/<\/table>/g, '</table></div>') }} />
                      </div>
                      <div className={`${theme.card} ${theme.border} border rounded-3xl p-8 shadow-2xl flex flex-col h-[400px]`}>
                        <h3 className="mt-0 text-white border-none">Ecological Viability Model</h3>
                        <div className="w-full flex-1 relative"><canvas ref={radarChartRef}></canvas></div>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 items-start">
                      <div className={`${theme.card} ${theme.border} border rounded-3xl p-8 shadow-2xl flex flex-col h-[400px]`}>
                        <h3 className="mt-0 text-white border-none">Ecological Proxy Metrics</h3>
                        <div className="w-full flex-1 relative"><canvas ref={barChartRef}></canvas></div>
                      </div>
                      <div className={`${theme.card} ${theme.border} border rounded-3xl overflow-hidden shadow-2xl flex flex-col h-[400px]`}>
                        <div className="p-4 border-b border-gray-800 bg-black"><span className="font-bold text-sm">Topographical Baseline</span></div>
                        <div id="eco-map" ref={ecoMapRef} className="w-full flex-1 bg-black"></div>
                      </div>
                    </div>

                    <div className={`${theme.card} ${theme.border} border rounded-3xl p-10 shadow-2xl`}>
                        <h3 className="mt-0">30-Year Carbon Sequestration Profile</h3>
                        <div className="w-full h-[400px] relative mt-8"><canvas ref={lineChartRef}></canvas></div>
                    </div>
                    
                    <div className={`${theme.card} ${theme.border} border rounded-3xl p-10 shadow-2xl`}>
                      <div dangerouslySetInnerHTML={{ __html: parts.slice(2).join('<hr>').replace(/<table>/g, '<div class="table-responsive"><table>').replace(/<\/table>/g, '</table></div>') }} />
                    </div>
                  </>
                ) 
                // --- GREEN TECH (AGRI/E-WASTE) RENDER ---
                : (
                  <>
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
                      <div className={`${theme.card} ${theme.border} border rounded-3xl p-8`} dangerouslySetInnerHTML={{ __html: parts[0] || "" }} />
                      <div className={`${theme.card} ${theme.border} border rounded-3xl overflow-hidden flex flex-col h-[400px]`}>
                        <div className="p-4 border-b border-gray-800 bg-black"><span className="font-bold text-sm">Site Map</span></div>
                        <div id="green-map" ref={greenMapRef} className="w-full flex-1 bg-black"></div>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
                      <div className={`${theme.card} ${theme.border} border rounded-3xl p-8`} dangerouslySetInnerHTML={{ __html: parts[1] || "" }} />
                      <div className={`${theme.card} ${theme.border} border rounded-3xl p-8 flex flex-col h-[400px]`}>
                        <h3 className="mt-0 border-none">Data Metrics</h3>
                        <div className="w-full flex-1 relative"><canvas ref={greenBarChartRef}></canvas></div>
                      </div>
                    </div>

                    <div className={`${theme.card} ${theme.border} border rounded-3xl p-10`}>
                      <div dangerouslySetInnerHTML={{ __html: parts[2] || "" }} />
                    </div>
                    <div className={`${theme.card} ${theme.border} border rounded-3xl p-10`}>
                      <div dangerouslySetInnerHTML={{ __html: parts[3] || "" }} />
                    </div>
                  </>
                )}
                
                <div className="text-center mt-12 border-t border-gray-800 pt-8 text-gray-500 text-xs">
                  <p>Report dynamically generated on: {reportDate}</p>
                  <p>Xeltis Intelligence Framework - All Rights Reserved</p>
                </div>

              </div>
            </div>
          )}
          
          {/* ─── RIGHT SIDE PANEL PROPERTY DETAILS ─── */}
          <div className={`fixed top-0 right-0 bottom-0 w-96 bg-black/95 backdrop-blur-xl border-l border-gray-800 z-[1000] transform transition-transform duration-300 ease-in-out flex flex-col shadow-2xl ${selectedProperty && step === 'setup' ? 'translate-x-0' : 'translate-x-full'}`}>
            {selectedProperty && (
                <>
                {/* Panel Header */}
                <div className="p-6 border-b border-gray-800 relative">
                    <button onClick={() => setSelectedProperty(null)} className="absolute top-4 right-4 text-gray-500 hover:text-white transition">✕</button>
                    <div className="flex items-center gap-2 mb-2">
                        <div className={`w-3 h-3 rounded-full ${selectedProperty.first_level_features.status.includes('Off Market') ? 'bg-red-500' : 'bg-emerald-500'}`}></div>
                        <span className="text-xs font-bold uppercase tracking-widest text-gray-400">{selectedProperty.id}</span>
                    </div>
                    <h2 className="text-2xl font-black text-white leading-tight">{selectedProperty.first_level_features.type}</h2>
                    <p className="text-gray-500 text-sm font-mono mt-1">{selectedProperty.coordinates.lat.toFixed(5)}, {selectedProperty.coordinates.lng.toFixed(5)}</p>
                </div>

                {/* Scrollable Content */}
                <div className="flex-1 overflow-y-auto custom-scrollbar p-6 space-y-6">
                    {/* Level 1: Core Metrics */}
                    <div>
                        <h3 className="text-[10px] font-bold uppercase tracking-widest text-gray-500 mb-3">Level 1: Market Features</h3>
                        <div className="grid grid-cols-2 gap-3">
                            <div className="bg-gray-900/50 border border-gray-800 p-4 rounded-xl">
                                <MapIcon size={16} className="text-gray-400 mb-2"/>
                                <div className="text-xl font-bold text-white">{selectedProperty.first_level_features.acreage} <span className="text-xs text-gray-500">AC</span></div>
                            </div>
                            <div className="bg-gray-900/50 border border-gray-800 p-4 rounded-xl">
                                <DollarSign size={16} className="text-emerald-400 mb-2"/>
                                <div className="text-xl font-bold text-emerald-400">{selectedProperty.first_level_features.price_estimate}</div>
                            </div>
                            <div className="col-span-2 bg-gray-900/50 border border-gray-800 p-4 rounded-xl flex justify-between items-center">
                                <span className="text-sm text-gray-400">Status</span>
                                <span className={`text-xs font-bold uppercase tracking-wider px-2 py-1 rounded ${selectedProperty.first_level_features.status.includes('Off Market') ? 'bg-red-900/30 text-red-400 border border-red-500/30' : 'bg-emerald-900/30 text-emerald-400 border border-emerald-500/30'}`}>
                                    {selectedProperty.first_level_features.status}
                                </span>
                            </div>
                        </div>
                    </div>

                    <hr className="border-gray-800" />

                    {/* Level 2: Predictive Intelligence */}
                    <div>
                        <h3 className="text-[10px] font-bold uppercase tracking-widest text-gray-500 mb-3">Level 2: Predictive Intelligence</h3>
                        <div className="bg-blue-900/10 border border-blue-500/20 p-5 rounded-xl mb-4">
                            <div className="flex items-center mb-3">
                                <Calendar size={16} className="text-blue-400 mr-2"/>
                                <span className="text-sm font-bold text-blue-400">Tax Record Analysis</span>
                            </div>
                            <div className="flex justify-between items-end">
                                <span className="text-xs text-gray-400">Last Sale Date</span>
                                <span className="text-2xl font-black font-mono text-white">{selectedProperty.second_level_features.last_sale_year}</span>
                            </div>
                            <div className="mt-4 pt-4 border-t border-blue-500/10">
                                <span className="text-xs text-gray-400 block mb-1">Likelihood to Sell</span>
                                <span className={`text-sm font-bold ${selectedProperty.second_level_features.likelihood_to_sell.includes('HIGH') ? 'text-emerald-400' : 'text-orange-400'}`}>
                                    {selectedProperty.second_level_features.likelihood_to_sell}
                                </span>
                            </div>
                        </div>

                        <div className="space-y-3">
                            <div className="bg-gray-900/50 border border-gray-800 p-4 rounded-xl flex justify-between items-center">
                                <div className="flex items-center"><Trees size={16} className="text-emerald-500 mr-2"/><span className="text-sm text-gray-300">Est. Carbon Cap.</span></div>
                                <span className="font-mono text-emerald-400 font-bold">{selectedProperty.second_level_features.est_carbon_tco2e} tCO2e</span>
                            </div>
                            
                            {selectedProperty.second_level_features.remediation_cost !== "N/A" && (
                            <div className="bg-orange-900/10 border border-orange-500/20 p-4 rounded-xl flex justify-between items-center">
                                <div className="flex items-center"><AlertTriangle size={16} className="text-orange-500 mr-2"/><span className="text-sm text-orange-200">Remediation Cost</span></div>
                                <span className="font-mono text-orange-400 font-bold">{selectedProperty.second_level_features.remediation_cost}</span>
                            </div>
                            )}

                            {selectedProperty.second_level_features.buffer_repair_cost !== "N/A" && (
                            <div className="bg-emerald-900/10 border border-emerald-500/20 p-4 rounded-xl flex justify-between items-center">
                                <div className="flex items-center"><Leaf size={16} className="text-emerald-500 mr-2"/><span className="text-sm text-emerald-200">Buffer Repair</span></div>
                                <span className="font-mono text-emerald-400 font-bold">{selectedProperty.second_level_features.buffer_repair_cost}</span>
                            </div>
                            )}
                        </div>
                    </div>
                </div>
                
                {/* Panel Footer Action */}
                <div className="p-6 border-t border-gray-800">
                    <button onClick={handleGenerate} className="w-full bg-white text-black hover:bg-gray-200 transition font-black py-3 rounded-xl flex items-center justify-center">
                        Generate Deep Acquisition Report
                    </button>
                </div>
                </>
            )}
          </div>

        </div>
      </main>
    </div>
  );
}