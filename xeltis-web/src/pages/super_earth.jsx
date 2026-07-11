import React, { useState, useEffect, useRef, useMemo } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { 
  Search, Layers, Target, Activity, List, BarChart3, X, Cpu, 
  Filter, Trash2, Shield, LayoutDashboard, Map as MapIcon, 
  Store, Settings, UserCircle, LogOut, Grid, Globe, Info, 
  Terminal, Image as ImageIcon, LayoutGrid, Sliders, 
  Send, Bot, Bell, FileText, Crosshair, ChevronLeft, ChevronRight, Sparkles,
  Leaf, Droplets, Trees, Mountain, Users, Navigation as NavigationIcon, 
  Building, Flame, TrendingUp, Waves, Cloud, Zap, HeartPulse, Landmark, Recycle,
  Radar, Plus, Minus
} from 'lucide-react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
import 'leaflet-draw';
import 'leaflet-draw/dist/leaflet.draw.css';

// -------------------------------------------------------------
// CONFIGURATION & DICTIONARIES
// -------------------------------------------------------------
const XELTIS_ENGINES = [
  { id: 'EARTH',       path: '/earth-intel',  icon: '🌌', title: 'Earth Intelligence',     sub: 'Omni-sector satellite analysis',  color: 'text-blue-500',    bg: 'bg-blue-500/20' },
  { id: 'GOLD',        path: '/map',          icon: '💰', title: 'Mining Intelligence',    sub: 'Mineral targeting & JORC',        color: 'text-yellow-500',  bg: 'bg-yellow-500/20' },
  { id: 'AGRI',        path: '/agriculture',  icon: '🌾', title: 'Agriculture Intel',      sub: 'Food security & crop analysis',   color: 'text-green-500',   bg: 'bg-green-500/20' },
  { id: 'CARBON',      path: '/carbon',       icon: '♻️', title: 'Carbon & ESG',           sub: 'Verra/VCS sustainability',        color: 'text-emerald-500', bg: 'bg-emerald-500/20' },
  { id: 'REAL_ESTATE', path: '/real-estate',  icon: '🏢', title: 'Commercial Land Hub',    sub: 'Arbitrage & zoning',              color: 'text-orange-500',  bg: 'bg-orange-500/20' },
  { id: 'STOCKPILE',   path: '/stockpile',    icon: '⛰️', title: 'Inventory Monitor',      sub: 'AI stockpile volumetrics',        color: 'text-amber-500',   bg: 'bg-amber-500/20' },
  { id: 'ROCK_SCAN',   path: '/rock-scanner', icon: '💎', title: 'Rock & Mineral Scanner', sub: 'Live spectrometric analysis',     color: 'text-purple-500',  bg: 'bg-purple-500/20' },
  { id: 'LAND_INTEL',  path: '/land-intel',   icon: '🗺️', title: 'Land Acquisition',       sub: 'Parcel & arbitrage engine',       color: 'text-cyan-500',    bg: 'bg-cyan-500/20' },
  { id: 'DEFENSE',     path: '/defense',      icon: '🛡️', title: 'Sovereign Defense',      sub: 'Tactical GEOINT recon',           color: 'text-red-500',     bg: 'bg-red-500/20' },
  { id: 'OPERATIONS',  path: '/operations',   icon: '⚙️', title: 'Operations Hub',         sub: 'Asset & fleet telemetry',         color: 'text-blue-400',    bg: 'bg-blue-400/20' },
  { id: 'DISASTER',    path: '/disaster',     icon: '🚨', title: 'Disaster Assessment',    sub: 'Humanitarian SITREP',             color: 'text-rose-500',    bg: 'bg-rose-500/20' },
];

const INTELLIGENCE_SECTORS = [
  { id: 'MINING', name: 'Mining / Geology', icon: Mountain },
  { id: 'SOIL', name: 'Soil Pedology', icon: Grid },
  { id: 'DEFENSE', name: 'Tactical Defense', icon: Shield },
  { id: 'SOCIAL', name: 'Social / Population', icon: Users },
  { id: 'AGRI', name: 'Agriculture', icon: Leaf },
  { id: 'WATER', name: 'Water / Hydrology', icon: Droplets },
  { id: 'FOREST', name: 'Forestry', icon: Trees },
  { id: 'TRANSPO', name: 'Transport Hubs', icon: NavigationIcon },
  { id: 'URBAN', name: 'Urban Development', icon: Building },
  { id: 'DISASTER', name: 'Disaster Relief', icon: Flame },
  { id: 'ECON', name: 'Economic Infra', icon: TrendingUp },
  { id: 'AQUA', name: 'Aquaculture', icon: Waves },
  { id: 'CARBON', name: 'Carbon Credits', icon: Cloud },
  { id: 'ENERGY', name: 'Renewables / Energy', icon: Zap },
  { id: 'HEALTH', name: 'Health / Vector', icon: HeartPulse },
  { id: 'HERITAGE', name: 'Archaeology', icon: Landmark },
  { id: 'WASTE', name: 'Waste Management', icon: Recycle },
  { id: 'CUSTOM', name: 'Custom AI Prompt', icon: Terminal }
];

const SCAN_STEPS = [
  "Uplinking to Sentinel-2 Constellation...",
  "Calibrating Multispectral Arrays...",
  "Extracting Regional Coordinates...",
  "Running Environmental Predictive Model...",
  "Evaluating Sector-Specific Physics...",
  "Synthesizing Strategic Intelligence Report..."
];

const baseMaps = {
  satellite: 'https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}',
  dark: 'https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png'
};

export default function SuperEarthIntelligence() {
  const navigate = useNavigate();
  const supabase = window.supabaseClient;

  // --- MAP & DATA STATES ---
  const [localLat, setLocalLat] = useState(38.9072);
  const [localLng, setLocalLng] = useState(-77.0369);
  const [searchQuery, setSearchQuery] = useState('');
  const [dataPoints, setDataPoints] = useState([]);
  const [selectedPoint, setSelectedPoint] = useState(null); 
  const [isScanning, setIsScanning] = useState(false);
  const [scanStep, setScanStep] = useState(0); 
  const [timeLeft, setTimeLeft] = useState(null);
  const [mapLayerType, setMapLayerType] = useState('satellite');
  const [clickedCoord, setClickedCoord] = useState(null); 
  
  const [activePolygon, setActivePolygon] = useState(null);
  const [hasSearchBoundary, setHasSearchBoundary] = useState(false);
  const [activeMonitors, setActiveMonitors] = useState([]); 
  
  const [activeSector, setActiveSector] = useState(INTELLIGENCE_SECTORS[0]);
  const [featuresMenuOpen, setFeaturesMenuOpen] = useState(false);
  const [showMethodologyModal, setShowMethodologyModal] = useState(false);
  const [showFiltersPanel, setShowFiltersPanel] = useState(false);

  // --- FILTERS & AI ---
  const [minConfidence, setMinConfidence] = useState(60); 
  const [aiWeights, setAiWeights] = useState({ optical: 8, sar: 5, history: 4 });
  const [statusFilter, setStatusFilter] = useState('ALL'); 
  const [minAcres, setMinAcres] = useState(10);
  const [maxAcres, setMaxAcres] = useState(5000);
  const [minCarbon, setMinCarbon] = useState(0); 
  const [colorMode, setColorMode] = useState('status');

  // --- UI MODALS ---
  const [areaMetrics, setAreaMetrics] = useState(null);
  const [aiSummary, setAiSummary] = useState(""); 
  const [displayedSummary, setDisplayedSummary] = useState(""); 
  const [showDataView, setShowDataView] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [showMonitoringModal, setShowMonitoringModal] = useState(false);
  const [showReportModal, setShowReportModal] = useState(false);
  const [reportConfig, setReportConfig] = useState({ execSummary: true, mapSnapshot: true, dataMatrix: true });

  // --- CHAT AGENT ---
  const [chatOpen, setChatOpen] = useState(false);
  const [chatInput, setChatInput] = useState('');
  const [isChatLoading, setIsChatLoading] = useState(false);
  const [chatMessages, setChatMessages] = useState([{
    role: 'ai',
    text: "Xeltis Neural Core initialized. Specify an intelligence sector or click the map to begin orbital analysis.",
    suggestions: []
  }]);

  // --- REFS ---
  const mapRef = useRef(null);
  const mapInstance = useRef(null);
  const markersGroupRef = useRef(null);
  const monitorsGroupRef = useRef(null);
  const drawnItemsRef = useRef(null);
  const satelliteLayerRef = useRef(null);
  const darkLayerRef = useRef(null);
  const searchBoundaryRef = useRef(null);
  const targetMarkerRef = useRef(null);
  const chatEndRef = useRef(null);
  const sectorScrollRef = useRef(null);

  // -------------------------------------------------------------
  // UTILITIES
  // -------------------------------------------------------------
  const addChatMessage = (role, text, suggestions = []) => {
    setChatMessages(prev => [...prev, { role, text, suggestions }]);
  };

  const showToast = (msg, type = "error") => {
    const div = document.createElement('div');
    div.className = `fixed bottom-4 left-4 z-[9999] p-4 rounded-xl font-bold text-white shadow-2xl ${type === 'success' ? 'bg-blue-600' : 'bg-red-600'}`;
    div.innerHTML = msg;
    document.body.appendChild(div);
    setTimeout(() => div.remove(), 5000);
  };

  const scrollSectors = (direction) => {
    if (sectorScrollRef.current) {
        const amount = direction === 'left' ? -300 : 300;
        sectorScrollRef.current.scrollBy({ left: amount, behavior: 'smooth' });
    }
  };

  useEffect(() => {
    if (!aiSummary) { setDisplayedSummary(""); return; }
    let i = 0; 
    setDisplayedSummary("");
    const intervalId = setInterval(() => {
      setDisplayedSummary(aiSummary.slice(0, i + 1));
      i++;
      if (i >= aiSummary.length) clearInterval(intervalId);
    }, 20);
    return () => clearInterval(intervalId);
  }, [aiSummary]);

  // -------------------------------------------------------------
  // MAP INITIALIZATION
  // -------------------------------------------------------------
  useEffect(() => {
    if (mapRef.current && !mapInstance.current) {
      mapInstance.current = L.map(mapRef.current, { zoomControl: false, attributionControl: false }).setView([localLat, localLng], 14);
      
      darkLayerRef.current = L.tileLayer(baseMaps.dark, { maxZoom: 19 });
      satelliteLayerRef.current = L.tileLayer(baseMaps.satellite, { maxZoom: 20 });
      satelliteLayerRef.current.addTo(mapInstance.current);
      
      markersGroupRef.current = L.layerGroup().addTo(mapInstance.current);
      monitorsGroupRef.current = L.layerGroup().addTo(mapInstance.current);

      if (L.Control.Draw) {
        drawnItemsRef.current = new L.FeatureGroup();
        mapInstance.current.addLayer(drawnItemsRef.current);
        const drawControl = new L.Control.Draw({
            edit: { featureGroup: drawnItemsRef.current },
            draw: { 
                polygon: { allowIntersection: false, shapeOptions: { color: '#3b82f6', fillOpacity: 0.2 } }, 
                rectangle: { shapeOptions: { color: '#3b82f6' } }, 
                circle: false, marker: false, polyline: false, circlemarker: false 
            }
        });
        mapInstance.current.addControl(drawControl);
      }

      mapInstance.current.on(L.Draw.Event.CREATED, (e) => {
          drawnItemsRef.current.clearLayers();
          drawnItemsRef.current.addLayer(e.layer);
          const latlngs = e.layer.getLatLngs()[0];
          setActivePolygon(latlngs.map(pt => [pt.lng, pt.lat]));
      });

      mapInstance.current.on('click', (e) => {
          const { lat, lng } = e.latlng;
          setLocalLat(lat); setLocalLng(lng);
          setClickedCoord({ lat: lat.toFixed(5), lng: lng.toFixed(5) });
          
          if (targetMarkerRef.current) mapInstance.current.removeLayer(targetMarkerRef.current);
          targetMarkerRef.current = L.marker([lat, lng], {
              icon: L.divIcon({ className: 'bg-transparent', html: '<div class="w-10 h-10 border-[3px] border-blue-500 rounded-full animate-ping shadow-[0_0_15px_rgba(59,130,246,0.8)]"></div>', iconSize: [40, 40], iconAnchor: [20, 20] })
          }).addTo(mapInstance.current);

          setChatOpen(true);
          addChatMessage('ai', `📍 Coordinates locked: ${lat.toFixed(5)}, ${lng.toFixed(5)}. Target Sector: ${activeSector.name}.`, [
              { label: 'Run Area Scan', action: () => triggerScan() },
              { label: 'Create Alert', action: () => setShowMonitoringModal(true) }
          ]);
          setTimeout(() => setClickedCoord(null), 6000);
      });
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeSector]);

  useEffect(() => {
    if (mapInstance.current) setTimeout(() => mapInstance.current.invalidateSize(), 100);
  }, []);

  // -------------------------------------------------------------
  // CORE FUNCTIONS
  // -------------------------------------------------------------
  const triggerScan = async () => {
    setIsScanning(true);
    setScanStep(0);
    setSelectedPoint(null);
    setTimeLeft(15); 
    if (markersGroupRef.current) markersGroupRef.current.clearLayers();

    if (searchBoundaryRef.current && mapInstance.current) {
        searchBoundaryRef.current.setStyle({ className: 'glowing-boundary pulse-on-load' });
    }

    const stepInterval = setInterval(() => {
        setScanStep(prev => (prev < SCAN_STEPS.length - 1 ? prev + 1 : prev));
    }, 2500);

    const timerInterval = setInterval(() => {
        setTimeLeft(prev => Math.max(0, prev - 1));
    }, 1000);
    
    try {
        const response = await fetch('http://localhost:5003/api/earth_intelligence', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ lat: localLat, lng: localLng, sector: activeSector.name, polygon: activePolygon })
        });
        const data = await response.json();
        
        clearInterval(stepInterval);
        clearInterval(timerInterval);
        setScanStep(SCAN_STEPS.length - 1);
        setDataPoints(data.dataPoints || []);
        
        if (data.geo_feature && mapInstance.current) {
            if (searchBoundaryRef.current) mapInstance.current.removeLayer(searchBoundaryRef.current);
             searchBoundaryRef.current = L.geoJSON(data.geo_feature, {
                style: { color: '#3b82f6', weight: 2, fillOpacity: 0.15, className: 'glowing-boundary pulse-on-load' }
            }).addTo(mapInstance.current);
            setHasSearchBoundary(true);
            mapInstance.current.fitBounds(searchBoundaryRef.current.getBounds());
        }

        setAiSummary(data.ai_summary || `Synthesis complete. High-confidence locations identified for ${activeSector.name}.`);
        setAreaMetrics({ total: data.dataPoints?.length || 0, anomalies: data.dataPoints?.filter(p=>p.classification==='ANOMALY').length || 0, score: 94 });
        
        addChatMessage('ai', "Scan complete. Real geographic data extracted and mapped.", [
            { label: 'Export Report', action: () => setShowReportModal(true) },
            { label: 'Data Table', action: () => setShowDataView(true) }
        ]);
    } catch (err) {
        clearInterval(stepInterval);
        clearInterval(timerInterval);
        setErrorMessage("Connection Error: " + err.message);
    } finally {
        setTimeout(() => { setIsScanning(false); setTimeLeft(null); }, 1000); 
        if (searchBoundaryRef.current && mapInstance.current) {
            setTimeout(() => searchBoundaryRef.current.setStyle({ className: 'glowing-boundary' }), 3000);
        }
    }
  };

  const handleSearch = async (e) => {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    try {
      const res = await fetch(`https://nominatim.openstreetmap.org/search?format=json&q=${encodeURIComponent(searchQuery)}&polygon_geojson=1`);
      const data = await res.json();
      if (data?.[0]) {
        const { lat, lon, boundingbox } = data[0];
        setLocalLat(parseFloat(lat)); setLocalLng(parseFloat(lon));
        
        if (mapInstance.current) {
            if (boundingbox) {
                mapInstance.current.fitBounds([[boundingbox[0], boundingbox[2]], [boundingbox[1], boundingbox[3]]]);
            } else {
                mapInstance.current.flyTo([lat, lon], 14);
            }
        }
        
        if (searchBoundaryRef.current) mapInstance.current.removeLayer(searchBoundaryRef.current);
        
        if (data[0].geojson && (data[0].geojson.type === 'Polygon' || data[0].geojson.type === 'MultiPolygon')) {
            let coords;
            if (data[0].geojson.type === 'Polygon') coords = data[0].geojson.coordinates[0];
            else if (data[0].geojson.type === 'MultiPolygon') coords = data[0].geojson.coordinates[0][0];
            setActivePolygon(coords);

            searchBoundaryRef.current = L.geoJSON(data[0].geojson, {
                style: { color: '#3b82f6', weight: 2, fillOpacity: 0.1, className: 'glowing-boundary pulse-on-load' }
            }).addTo(mapInstance.current);
            setHasSearchBoundary(true);
        }
      }
    } catch (err) { showToast("Search Unavailable: " + err.message); }
  };

  const clearSearchBoundary = () => {
    if (searchBoundaryRef.current && mapInstance.current) {
        mapInstance.current.removeLayer(searchBoundaryRef.current);
        searchBoundaryRef.current = null;
        setHasSearchBoundary(false);
        setActivePolygon(null);
    }
  };

  const handleLogout = async () => {
    if (supabase) await supabase.auth.signOut();
    navigate('/login');
  };

  const handleMapChatSubmit = async (e) => {
      e.preventDefault();
      if (!chatInput.trim()) return;
      const userQ = chatInput;
      addChatMessage('user', userQ);
      setChatInput('');
      setIsChatLoading(true);
      
      try {
          const res = await fetch(`/api/chat_map`, {
              method: 'POST', headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ question: userQ, lat: localLat, lng: localLng, sector: activeSector.name })
          });
          const data = await res.json();
          addChatMessage('ai', data.answer, [{ label: 'Run Area Analysis', action: () => triggerScan() }]);
      } catch (err) {
          console.error("Chat error:", err);
          addChatMessage('ai', "Backend link failed. Local processing enabled.", [{ label: 'Run Area Analysis', action: () => triggerScan() }]);
      } finally {
          setIsChatLoading(false);
      }
  };

  useEffect(() => {
    if (mapInstance.current) {
        if (mapLayerType === 'dark') {
            mapInstance.current.removeLayer(satelliteLayerRef.current);
            darkLayerRef.current.addTo(mapInstance.current);
        } else {
            mapInstance.current.removeLayer(darkLayerRef.current);
            satelliteLayerRef.current.addTo(mapInstance.current);
        }
    }
  }, [mapLayerType]);

  const filteredData = useMemo(() => {
      return dataPoints.filter(p => {
          if ((p.calculated_score || p.confidence || 100) < minConfidence) return false;
          if (statusFilter !== 'ALL' && p.status !== statusFilter) return false;
          if (p.acreage && (p.acreage < minAcres || p.acreage > maxAcres)) return false;
          if (p.carbon && p.carbon < minCarbon) return false;
          return true;
      });
  }, [dataPoints, minConfidence, statusFilter, minAcres, maxAcres, minCarbon]);

  // DRAW MARKERS
  useEffect(() => {
    if (!mapInstance.current || !markersGroupRef.current) return;
    markersGroupRef.current.clearLayers();

    filteredData.forEach((point, index) => {
        const staggeredDelay = (index * 0.08).toFixed(2);
        const isAnomaly = point.classification === 'ANOMALY';
        const color = colorMode === 'status' 
            ? (isAnomaly ? '#ef4444' : '#3b82f6') 
            : (point.confidence > 80 ? '#a855f7' : '#3b82f6');

        const htmlContent = `
          <div class="radar-wrapper" style="animation-delay: ${staggeredDelay}s; z-index: 1000;">
            <div class="radar-pulse" style="background-color:${color};"></div>
            <div class="radar-core" style="background-color:${color}; box-shadow: 0 0 10px ${color}; border-radius: 50%"></div>
          </div>
        `;
        
        const dotIcon = L.divIcon({ className: 'custom-radar-marker', html: htmlContent, iconSize: [24, 24] });
        const marker = L.marker([point.lat, point.lng], { icon: dotIcon }).on('click', () => {
            setSelectedPoint(point);
            mapInstance.current.flyTo([point.lat, point.lng], 15, { duration: 1.0 });
        });
        markersGroupRef.current.addLayer(marker);
    });
  }, [filteredData, colorMode]);

  // DRAW ACTIVE MONITORS (Radar Pings)
  useEffect(() => {
      if (!mapInstance.current || !monitorsGroupRef.current) return;
      monitorsGroupRef.current.clearLayers();

      activeMonitors.forEach((monitor) => {
          const htmlContent = `
            <div class="relative flex items-center justify-center w-12 h-12">
              <div class="absolute w-full h-full border-2 border-orange-500 rounded-full animate-ping opacity-75"></div>
              <div class="absolute w-8 h-8 border border-orange-400 rounded-full animate-spin"></div>
              <div class="w-3 h-3 bg-orange-500 rounded-full shadow-[0_0_15px_#f97316]"></div>
            </div>
          `;
          const icon = L.divIcon({ className: 'bg-transparent', html: htmlContent, iconSize: [48, 48] });
          L.marker([monitor.lat, monitor.lng], { icon, interactive: false }).addTo(monitorsGroupRef.current);
      });
  }, [activeMonitors]);

  useEffect(() => chatEndRef.current?.scrollIntoView({ behavior: 'smooth' }), [chatMessages]);

  return (
    <div className="relative w-screen h-screen overflow-hidden bg-gray-100 font-sans text-gray-900">
      <style>{`
        /* Force Leaflet to truly fill the absolute container */
        .leaflet-container { width: 100vw !important; height: 100vh !important; background: #000 !important; outline: none; }
        .custom-scrollbar::-webkit-scrollbar { width: 4px; height: 4px; }
        .custom-scrollbar::-webkit-scrollbar-thumb { background: rgba(156, 163, 175, 0.5); border-radius: 10px; }
        .no-scrollbar::-webkit-scrollbar { display: none; }
        .no-scrollbar { -ms-overflow-style: none; scrollbar-width: none; }
        
        /* Scanning Effects */
        .global-scanner-line {
            position: absolute; top: 0; left: 0; width: 100%; height: 100%;
            background: linear-gradient(to bottom, rgba(59,130,246,0) 0%, rgba(59,130,246,0.15) 50%, rgba(59,130,246,0) 100%);
            background-size: 100% 20%; background-repeat: no-repeat;
            animation: scan-sweep 3s infinite linear; pointer-events: none; z-index: 400;
        }
        @keyframes scan-sweep { 0% { background-position: 0 -100%; } 100% { background-position: 0 500%; } }
        
        .radar-grid-overlay {
            position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%);
            width: 80vh; height: 80vh; border-radius: 50%;
            border: 1px solid rgba(59,130,246,0.2); box-shadow: 0 0 100px rgba(59,130,246,0.1) inset;
            animation: pulse-ring 2s infinite cubic-bezier(0.215, 0.61, 0.355, 1); pointer-events: none; z-index: 399;
        }
        @keyframes pulse-ring { 0% { transform: translate(-50%, -50%) scale(0.5); opacity: 0; } 50% { opacity: 1; } 100% { transform: translate(-50%, -50%) scale(1.5); opacity: 0; } }

        /* Map Shape Animations */
        path.glowing-boundary { filter: drop-shadow(0px 0px 10px rgba(59, 130, 246, 0.6)); transition: all 0.5s ease-in-out; }
        path.pulse-on-load { animation: boundPulse 2.5s ease-in-out infinite; }
        @keyframes boundPulse { 0% { fill-opacity: 0.3; stroke-width: 3; } 50% { fill-opacity: 0.05; stroke-width: 1; } 100% { fill-opacity: 0.3; stroke-width: 3; } }

        /* Radar Marker CSS */
        .radar-wrapper { position: relative; width: 24px; height: 24px; display: flex; align-items: center; justify-content: center; opacity: 0; transform: scale(0); animation: mapPop 0.5s cubic-bezier(0.175, 0.885, 0.32, 1.275) forwards; }
        .radar-core { width: 12px; height: 12px; border-radius: 50%; border: 2px solid white; position: relative; z-index: 2; }
        .radar-pulse { position: absolute; width: 100%; height: 100%; border-radius: 50%; animation: radarPulse 2s infinite; z-index: 1; }
        .radar-wrapper:hover .radar-core { transform: scale(1.3); transition: 0.2s; cursor: pointer; }
        
        @keyframes mapPop { 0% { opacity: 0; transform: scale(0); } 70% { transform: scale(1.3); } 100% { opacity: 1; transform: scale(1); } }
        @keyframes radarPulse { 0% { transform: scale(0.8); opacity: 0.8; } 100% { transform: scale(2.5); opacity: 0; } }
        .blinking-cursor::after { content: '|'; animation: blink 1s step-end infinite; }
        @keyframes blink { 0%, 100% { opacity: 1; } 50% { opacity: 0; } }
      `}</style>

      {/* FULL SCREEN MAP CONTAINER */}
      <div className="absolute inset-0 z-0"><div ref={mapRef} className="w-full h-full" /></div>

      {/* GLOBAL SCANNING OVERLAY */}
      {isScanning && (
          <>
              <div className="global-scanner-line"></div>
              <div className="radar-grid-overlay"></div>
              <div className="fixed bottom-10 left-1/2 transform -translate-x-1/2 bg-black/95 backdrop-blur-xl border border-blue-500/30 p-6 rounded-3xl shadow-[0_0_50px_rgba(59,130,246,0.15)] z-[1000] w-[500px] font-mono pointer-events-auto animate-in slide-in-from-bottom-10">
                 <div className="flex items-center justify-between text-blue-500 mb-4 border-b border-white/10 pb-3">
                    <div className="flex items-center font-bold uppercase tracking-widest text-xs">
                        <Terminal className="mr-3" size={18} /> Deep Area Extraction in Progress
                    </div>
                    {timeLeft !== null && <div className="text-white text-xs font-bold animate-pulse">{timeLeft}s remaining</div>}
                 </div>
                 <div className="space-y-3 mt-2">
                   {SCAN_STEPS.slice(0, scanStep + 1).map((step, idx) => (
                      <div key={idx} className={`flex items-start text-xs ${idx === scanStep ? 'text-white' : 'text-gray-500'}`}>
                        <span className={`mr-3 ${idx === scanStep ? 'text-blue-500' : 'text-blue-900'}`}>{idx === scanStep ? '>' : '✓'}</span>
                        <span className={idx === scanStep ? 'blinking-cursor' : ''}>{step}</span>
                      </div>
                   ))}
                 </div>
              </div>
          </>
      )}

      {/* DARK SIDEBAR */}
      <aside className="fixed top-0 left-0 h-screen w-16 hover:w-64 bg-gray-900 border-r border-gray-800 flex flex-col z-[1000] transition-all duration-300 group overflow-hidden shadow-2xl">
        <div className="p-4 flex justify-center mb-8 border-b border-gray-800"><img src="/xeltis-logo.png" alt="Xeltis" className="h-8 min-w-[32px] brightness-0 invert opacity-90" /></div>
        <nav className="flex-1 px-3 space-y-3">
          <Link to="/dashboard" className="flex items-center gap-4 p-2.5 rounded-xl text-gray-400 hover:bg-gray-800 hover:text-white transition-all"><LayoutDashboard size={22} /><span className="opacity-0 group-hover:opacity-100 font-semibold whitespace-nowrap">Dashboard</span></Link>
          <Link to="/earth-intel" className="flex items-center gap-4 p-2.5 rounded-xl bg-blue-600/20 text-blue-400 transition-all"><Globe size={22} /><span className="opacity-0 group-hover:opacity-100 font-semibold whitespace-nowrap">Intelligence</span></Link>
          <Link to="/resources" className="flex items-center gap-4 p-2.5 rounded-xl text-gray-400 hover:bg-gray-800 hover:text-white transition-all"><Store size={22} /><span className="opacity-0 group-hover:opacity-100 font-semibold whitespace-nowrap">Marketplace</span></Link>
          <Link to="/settings" className="flex items-center gap-4 p-2.5 rounded-xl text-gray-400 hover:bg-gray-800 hover:text-white transition-all"><Settings size={22} /><span className="opacity-0 group-hover:opacity-100 font-semibold whitespace-nowrap">Settings</span></Link>
        </nav>
        <div className="p-3 border-t border-gray-800">
          <button onClick={handleLogout} className="flex items-center gap-4 p-2 w-full rounded-xl text-red-400 hover:bg-red-500/10 transition-all"><LogOut size={22} /><span className="opacity-0 group-hover:opacity-100 font-semibold">Logout</span></button>
        </div>
      </aside>

      <main className="ml-16 flex-1 relative h-screen">
        
        {/* CLICKED COORD PING */}
        {clickedCoord && (
            <div className="absolute top-[20%] left-1/2 transform -translate-x-1/2 z-[500] bg-black/90 border border-blue-500/50 px-6 py-3 rounded-full font-mono text-xs text-blue-400 shadow-[0_0_20px_rgba(59,130,246,0.4)] animate-bounce pointer-events-none flex items-center gap-2">
                <Target size={14}/> LOCK: {clickedCoord.lat}, {clickedCoord.lng}
            </div>
        )}

        {/* ERROR MESSAGE */}
        {errorMessage && (
          <div className="absolute top-24 left-1/2 transform -translate-x-1/2 z-[1000] bg-red-600/90 backdrop-blur text-white px-6 py-3 rounded-2xl shadow-2xl flex items-center gap-3 animate-in slide-in-from-top pointer-events-auto">
            <X size={18} className="cursor-pointer" onClick={() => setErrorMessage("")}/>
            <span className="font-bold text-sm">{errorMessage}</span>
          </div>
        )}

        {/* TOP LEFT GOOGLE MAPS STYLE FLOATING UI */}
        <div className="absolute top-6 left-6 z-[500] flex flex-col gap-3 w-full max-w-3xl pointer-events-none">
            <div className="flex gap-3 pointer-events-auto items-center">
                <form onSubmit={handleSearch} className="flex-1 flex items-center bg-white shadow-[0_10px_40px_rgba(0,0,0,0.2)] rounded-full px-2 py-1 border border-gray-200 transition focus-within:border-blue-500">
                    <div className="px-4 text-gray-500"><Search size={20}/></div>
                    <input type="text" value={searchQuery} onChange={e => setSearchQuery(e.target.value)} placeholder="Search regions or coordinates..." className="flex-1 bg-transparent text-gray-900 outline-none font-semibold h-12 text-[15px] placeholder-gray-400" />
                    <button type="button" onClick={() => setShowFiltersPanel(!showFiltersPanel)} className={`p-2.5 rounded-full transition mr-2 ${showFiltersPanel ? 'bg-blue-50 text-blue-600' : 'text-gray-400 hover:bg-gray-100'}`}><Filter size={18}/></button>
                    <div className="w-[1px] h-6 bg-gray-200 mx-1"></div>
                    <button onClick={triggerScan} disabled={isScanning} type="button" className="text-white bg-blue-600 hover:bg-blue-700 px-6 py-2.5 rounded-full font-bold text-xs transition ml-1 flex items-center gap-2 mr-1">
                        {isScanning ? <Activity size={14} className="animate-spin"/> : <Target size={14}/>} {isScanning ? 'SCANNING' : 'SCAN'}
                    </button>
                </form>
                <div className="relative">
                    <button onClick={() => setFeaturesMenuOpen(!featuresMenuOpen)} className="bg-white p-4 rounded-full shadow-[0_10px_40px_rgba(0,0,0,0.2)] text-gray-700 hover:bg-gray-50 border border-gray-200 transition flex items-center justify-center"><LayoutGrid size={22}/></button>
                    {featuresMenuOpen && (
                        <div className="absolute top-16 right-0 w-72 bg-white border border-gray-200 rounded-3xl shadow-2xl z-[999] overflow-hidden pointer-events-auto animate-in fade-in slide-in-from-top-2">
                            <div className="p-4 border-b border-gray-100 bg-gray-50"><span className="text-[10px] font-bold text-gray-500 uppercase tracking-widest">Earth Engines</span></div>
                            <div className="max-h-[60vh] overflow-y-auto custom-scrollbar flex flex-col">
                                {XELTIS_ENGINES.map((engine, idx) => (
                                    <button key={engine.id} onClick={() => { if (engine.path) navigate(engine.path); setFeaturesMenuOpen(false); }} className={`text-left px-5 py-3.5 hover:bg-gray-50 flex items-center gap-4 transition ${idx > 0 ? 'border-t border-gray-100' : ''}`}>
                                        <div className={`${engine.bg} p-2 rounded-lg ${engine.color} text-lg w-10 h-10 flex items-center justify-center`}>{engine.icon}</div>
                                        <div><div className="font-bold text-gray-800 text-sm">{engine.title}</div><div className="text-[10px] text-gray-500 mt-0.5">{engine.sub}</div></div>
                                    </button>
                                ))}
                            </div>
                        </div>
                    )}
                </div>
            </div>

            {/* Advanced Filters Panel */}
            {showFiltersPanel && (
                <div className="bg-white rounded-3xl shadow-2xl border border-gray-200 p-5 pointer-events-auto flex flex-col gap-5 animate-in fade-in slide-in-from-top-2">
                    <div className="flex items-center gap-6">
                        <div className="flex flex-col gap-1.5 flex-1">
                            <label className="text-[10px] font-bold text-gray-500 uppercase tracking-wider">Status</label>
                            <select value={statusFilter} onChange={e => setStatusFilter(e.target.value)} className="bg-gray-50 border border-gray-200 text-gray-700 text-xs p-2.5 rounded-lg outline-none cursor-pointer font-semibold">
                                <option value="ALL">All Status</option>
                                <option value="ON_MARKET">Listed</option>
                                <option value="OFF_MARKET">Off-Market</option>
                            </select>
                        </div>
                        <div className="flex flex-col gap-1.5 flex-1">
                            <label className="text-[10px] font-bold text-gray-500 uppercase tracking-wider">Acreage</label>
                            <div className="flex items-center gap-2">
                                <input type="number" value={minAcres} onChange={e => setMinAcres(Number(e.target.value))} className="bg-gray-50 border border-gray-200 text-gray-700 text-xs p-2.5 rounded-lg w-16 text-center outline-none font-semibold"/>
                                <span className="text-gray-400">-</span>
                                <input type="number" value={maxAcres} onChange={e => setMaxAcres(Number(e.target.value))} className="bg-gray-50 border border-gray-200 text-gray-700 text-xs p-2.5 rounded-lg w-16 text-center outline-none font-semibold"/>
                            </div>
                        </div>
                        <div className="flex flex-col gap-1.5 flex-1">
                            <label className="text-[10px] font-bold text-gray-500 uppercase tracking-wider">Min Confidence</label>
                            <input type="number" value={minConfidence} onChange={e => setMinConfidence(Number(e.target.value))} className="bg-gray-50 border border-gray-200 text-gray-700 text-xs p-2.5 rounded-lg w-full outline-none font-bold"/>
                        </div>
                        <div className="flex flex-col gap-1.5 flex-1">
                            <label className="text-[10px] font-bold text-gray-500 uppercase tracking-wider">Min Value</label>
                            <input type="number" value={minCarbon} onChange={e => setMinCarbon(Number(e.target.value))} className="bg-gray-50 border border-gray-200 text-gray-700 text-xs p-2.5 rounded-lg w-full outline-none font-bold" placeholder="0"/>
                        </div>
                        <div className="flex flex-col gap-1.5 flex-1">
                            <label className="text-[10px] font-bold text-gray-500 uppercase tracking-wider">Display Mode</label>
                            <div className="flex items-center gap-1 bg-gray-100 border border-gray-200 p-1 rounded-lg">
                                <button onClick={() => setColorMode('status')} className={`flex-1 text-[10px] font-bold px-2 py-1 rounded-md transition ${colorMode === 'status' ? 'bg-white text-gray-900 shadow-sm' : 'text-gray-500 hover:text-gray-700'}`}>Class</button>
                                <button onClick={() => setColorMode('score')} className={`flex-1 text-[10px] font-bold px-2 py-1 rounded-md transition ${colorMode === 'score' ? 'bg-white text-gray-900 shadow-sm' : 'text-gray-500 hover:text-gray-700'}`}>Score</button>
                            </div>
                        </div>
                    </div>
                    <div className="border-t border-gray-100 pt-4 flex items-center gap-5">
                        <span className="text-[10px] font-bold text-gray-500 uppercase tracking-wider w-24">Fusion Weights:</span>
                        <div className="flex-1 flex gap-6 items-center">
                            <div className="flex flex-col w-full"><span className="text-[10px] text-gray-600 font-bold mb-1">Optical</span><input type="range" min="1" max="10" value={aiWeights.optical} onChange={e => setAiWeights({...aiWeights, optical: Number(e.target.value)})} className="w-full accent-blue-500" /></div>
                            <div className="flex flex-col w-full"><span className="text-[10px] text-gray-600 font-bold mb-1">SAR Radar</span><input type="range" min="1" max="10" value={aiWeights.sar} onChange={e => setAiWeights({...aiWeights, sar: Number(e.target.value)})} className="w-full accent-indigo-500" /></div>
                        </div>
                    </div>
                </div>
            )}

            {/* Sector Chips */}
            <div className="relative flex items-center w-full mt-1 pointer-events-auto group">
                <button onClick={() => scrollSectors('left')} className="absolute left-0 z-10 p-1.5 bg-white/90 backdrop-blur shadow-md rounded-full text-gray-600 hover:text-black opacity-0 group-hover:opacity-100 transition-opacity border border-gray-200"><ChevronLeft size={16} /></button>
                <div ref={sectorScrollRef} className="flex gap-2 overflow-x-auto no-scrollbar scroll-smooth px-6 py-1 w-full">
                  {INTELLIGENCE_SECTORS.map((s) => {
                    const isActive = activeSector.id === s.id;
                    return (
                      <button key={s.id} onClick={() => setActiveSector(s)} className={`flex items-center gap-2 px-4 py-2 rounded-full border shadow-sm whitespace-nowrap font-bold text-[11px] uppercase tracking-wider transition-all ${isActive ? 'bg-blue-600 border-blue-600 text-white' : 'bg-white/90 backdrop-blur border-gray-200 text-gray-700 hover:bg-gray-50'}`}>
                        <s.icon size={14} className={isActive ? 'text-white' : 'text-gray-500'}/> {s.name}
                      </button>
                    );
                  })}
                </div>
                <button onClick={() => scrollSectors('right')} className="absolute right-0 z-10 p-1.5 bg-white/90 backdrop-blur shadow-md rounded-full text-gray-600 hover:text-black opacity-0 group-hover:opacity-100 transition-opacity border border-gray-200"><ChevronRight size={16} /></button>
            </div>
            
            {(hasSearchBoundary || activePolygon) && (
                <button onClick={clearSearchBoundary} className="mt-2 ml-6 pointer-events-auto flex items-center gap-2 bg-white/90 backdrop-blur text-red-600 border border-red-100 shadow-md p-2.5 px-4 rounded-full text-[10px] font-bold hover:bg-red-50 transition uppercase tracking-widest w-fit"><Trash2 size={14}/> Clear Map Shapes</button>
            )}
        </div>

        {/* BOTTOM LEFT: GOOGLE MAPS STYLE DETAIL CARD */}
        {areaMetrics && !isScanning && !selectedPoint && (
          <div className="fixed bottom-8 left-24 z-[500] w-[380px] bg-white rounded-3xl shadow-[0_20px_50px_rgba(0,0,0,0.15)] border border-gray-200 pointer-events-auto animate-in slide-in-from-bottom-6">
              <div className="p-6 border-b border-gray-100">
                  <div className="flex justify-between items-start mb-2">
                      <h3 className="font-black text-gray-900 text-lg tracking-tight">{activeSector.name} Insights</h3>
                      <button onClick={() => setShowDataView(true)} className="text-[10px] text-blue-600 font-bold hover:underline uppercase tracking-wider bg-blue-50 px-2.5 py-1.5 rounded-md">Data Log</button>
                  </div>
                  <div className="flex items-center gap-4 mt-5">
                      <div><span className="block text-3xl font-black text-gray-900 leading-none mb-1">{areaMetrics.total}</span><span className="text-[10px] text-gray-500 uppercase font-bold tracking-widest">Nodes</span></div>
                      <div className="w-[1px] h-8 bg-gray-200"></div>
                      <div><span className="block text-3xl font-black text-red-600 leading-none mb-1">{areaMetrics.anomalies}</span><span className="text-[10px] text-gray-500 uppercase font-bold tracking-widest">Alerts</span></div>
                      <div className="w-[1px] h-8 bg-gray-200"></div>
                      <div><span className="block text-3xl font-black text-blue-600 leading-none mb-1">{areaMetrics.score}%</span><span className="text-[10px] text-gray-500 uppercase font-bold tracking-widest">Match</span></div>
                  </div>
              </div>
              <div className="p-6 bg-gray-50/50 max-h-40 overflow-y-auto"><p className="text-sm text-gray-700 leading-relaxed font-mono">{displayedSummary}<span className="blinking-cursor"></span></p></div>
              <div className="p-5 border-t border-gray-100 flex gap-3 bg-white rounded-b-3xl">
                <button onClick={() => setShowReportModal(true)} className="flex-1 bg-white border border-gray-200 text-gray-800 py-3 rounded-xl font-bold text-xs shadow-sm hover:bg-gray-50 transition flex items-center justify-center gap-2"><FileText size={16} className="text-gray-500"/> Export Brief</button>
                <button onClick={() => setShowMonitoringModal(true)} className="bg-white border border-gray-200 text-blue-600 p-3 rounded-xl shadow-sm hover:bg-blue-50 transition"><Bell size={18}/></button>
              </div>
          </div>
        )}

        {/* SELECTED POINT DETAIL CARD (Universal Schema) */}
        {selectedPoint && !showDataView && !isScanning && (
            <div className="fixed bottom-8 left-24 z-[2000] w-[380px] bg-white rounded-3xl shadow-[0_20px_50px_rgba(0,0,0,0.15)] border border-gray-200 pointer-events-auto animate-in slide-in-from-bottom-6 overflow-hidden">
                <button onClick={() => setSelectedPoint(null)} className="absolute top-4 right-4 text-gray-600 hover:text-gray-900 bg-white/90 backdrop-blur shadow-sm rounded-full p-1.5 z-20"><X size={18}/></button>
                
                <div className="h-40 w-full bg-gray-200 relative">
                    <div className="w-full h-full bg-gray-100 flex items-center justify-center"><Crosshair className="text-gray-300" size={48}/></div>
                    <div className="absolute bottom-4 left-5 bg-white/95 backdrop-blur px-3 py-1.5 rounded-lg border border-gray-200 shadow-sm flex items-center gap-2">
                        <div className={`w-2.5 h-2.5 rounded-full ${selectedPoint.classification === 'ANOMALY' ? 'bg-red-500 animate-pulse' : 'bg-blue-500'}`}></div>
                        <span className="text-[10px] font-bold uppercase text-gray-800 tracking-widest">{selectedPoint.classification}</span>
                    </div>
                </div>

                <div className="p-6">
                    <h2 className="text-2xl font-black text-gray-900 mb-1 tracking-tight">{selectedPoint.id}</h2>
                    <p className="text-xs text-gray-500 mb-6 font-mono">{selectedPoint.lat?.toFixed(5)}, {selectedPoint.lng?.toFixed(5)}</p>
                    
                    <div className="space-y-4 mb-8">
                        <div className="flex justify-between items-center border-b border-gray-100 pb-3">
                            <span className="text-[11px] text-gray-500 font-bold uppercase tracking-wider">Confidence</span>
                            <span className="text-sm font-black text-blue-600 bg-blue-50 px-2 py-1 rounded-md">{selectedPoint.confidence}%</span>
                        </div>
                        <div className="flex justify-between items-center border-b border-gray-100 pb-3">
                            <span className="text-[11px] text-gray-500 font-bold uppercase tracking-wider">Area Extent</span>
                            <span className="text-sm font-bold text-gray-800">{selectedPoint.area}</span>
                        </div>
                        <div className="flex justify-between items-center border-b border-gray-100 pb-3">
                            <span className="text-[11px] text-gray-500 font-bold uppercase tracking-wider truncate w-1/2">{selectedPoint.primary_metric_name}</span>
                            <span className="text-sm font-bold text-blue-600 text-right">{selectedPoint.primary_metric_value}</span>
                        </div>
                        <div className="flex justify-between items-center border-b border-gray-100 pb-3">
                            <span className="text-[11px] text-gray-500 font-bold uppercase tracking-wider truncate w-1/2">{selectedPoint.secondary_metric_name}</span>
                            <span className="text-sm font-bold text-emerald-600 text-right">{selectedPoint.secondary_metric_value}</span>
                        </div>
                    </div>
                    <button onClick={() => setShowMonitoringModal(true)} className="w-full bg-gray-900 text-white py-3.5 rounded-xl font-bold text-sm hover:bg-black transition shadow-lg flex items-center justify-center gap-2"><Radar size={16}/> Track Coordinates</button>
                </div>
            </div>
        )}

        {/* DYNAMIC MAP LEGEND */}
        {!isScanning && (
            <div className="fixed bottom-8 right-[120px] z-[500] bg-white/95 backdrop-blur-xl border border-gray-200 p-4 rounded-2xl shadow-xl pointer-events-auto w-52">
                <div className="flex justify-between items-center border-b border-gray-100 pb-2 mb-3">
                    <span className="text-[10px] font-bold text-gray-500 uppercase tracking-widest">Map Legend</span>
                </div>
                {colorMode === 'status' ? (
                    <div className="space-y-2">
                        <div className="flex items-center gap-2">
                            <div className="w-3 h-3 rounded-full bg-red-500 shadow-[0_0_8px_#ef4444]"></div>
                            <span className="text-xs font-bold text-gray-700">Anomaly Target</span>
                        </div>
                        <div className="flex items-center gap-2">
                            <div className="w-3 h-3 rounded-full bg-blue-500 shadow-[0_0_8px_#3b82f6]"></div>
                            <span className="text-xs font-bold text-gray-700">Baseline Pattern</span>
                        </div>
                    </div>
                ) : (
                    <div className="space-y-2">
                        <div className="flex items-center gap-2">
                            <div className="w-3 h-3 rounded-full bg-purple-500 shadow-[0_0_8px_#a855f7]"></div>
                            <span className="text-xs font-bold text-gray-700">High Confidence (&gt;80%)</span>
                        </div>
                        <div className="flex items-center gap-2">
                            <div className="w-3 h-3 rounded-full bg-blue-500 shadow-[0_0_8px_#3b82f6]"></div>
                            <span className="text-xs font-bold text-gray-700">Standard Confidence</span>
                        </div>
                    </div>
                )}
                {activeMonitors.length > 0 && (
                    <div className="mt-3 pt-3 border-t border-gray-100 flex items-center gap-2">
                        <div className="relative flex items-center justify-center w-4 h-4">
                            <div className="absolute w-full h-full border border-orange-500 rounded-full animate-ping opacity-75"></div>
                            <div className="w-2 h-2 bg-orange-500 rounded-full"></div>
                        </div>
                        <span className="text-xs font-bold text-gray-700">Active Sentinel Watch</span>
                    </div>
                )}
            </div>
        )}

        {/* BOTTOM RIGHT CONTROLS */}
        <div className="fixed bottom-8 right-8 z-[500] flex flex-col gap-4 pointer-events-auto items-end">
            
            {/* Active Monitors Badge */}
            {activeMonitors.length > 0 && (
                <div className="bg-white px-4 py-2 rounded-full shadow-lg border border-orange-200 flex items-center gap-2 mb-2 animate-in slide-in-from-right">
                    <div className="w-2 h-2 rounded-full bg-orange-500 animate-ping"></div>
                    <span className="text-xs font-bold text-gray-800">{activeMonitors.length} Active Task{activeMonitors.length > 1 ? 's' : ''}</span>
                </div>
            )}

            <button onClick={() => setChatOpen(true)} className={`bg-gradient-to-br from-blue-600 to-indigo-700 text-white w-16 h-16 rounded-full shadow-[0_10px_30px_rgba(79,70,229,0.4)] hover:scale-105 active:scale-95 transition-all flex items-center justify-center border-2 border-white/20 ${chatOpen ? 'opacity-0 scale-50 pointer-events-none' : 'opacity-100 scale-100'}`}>
                <Sparkles size={28}/>
            </button>
            
            <div className="bg-white rounded-full shadow-2xl flex flex-col border border-gray-200 overflow-hidden mb-1">
                <button onClick={() => mapInstance.current?.zoomIn()} className="p-3 text-gray-600 hover:bg-gray-50 hover:text-blue-600 transition"><Plus size={20}/></button>
                <div className="h-[1px] bg-gray-200 w-full"></div>
                <button onClick={() => mapInstance.current?.zoomOut()} className="p-3 text-gray-600 hover:bg-gray-50 hover:text-blue-600 transition"><Minus size={20}/></button>
            </div>

            <div className="bg-white rounded-3xl shadow-2xl flex flex-col border border-gray-200 overflow-hidden">
              <button onClick={() => setMapLayerType('satellite')} className={`p-4 transition ${mapLayerType === 'satellite' ? 'bg-blue-50 text-blue-600 shadow-inner' : 'text-gray-500 hover:bg-gray-50'}`} title="Satellite"><Layers size={22}/></button>
              <div className="h-[1px] bg-gray-100 w-full"></div>
              <button onClick={() => setMapLayerType('dark')} className={`p-4 transition ${mapLayerType === 'dark' ? 'bg-blue-50 text-blue-600 shadow-inner' : 'text-gray-500 hover:bg-gray-50'}`} title="Map"><MapIcon size={22}/></button>
            </div>
        </div>
      </main>

      {/* CHAT DRAWER (Right Side) */}
      <aside className={`fixed top-0 right-0 w-[420px] h-screen bg-white z-[1100] shadow-[-30px_0_60px_rgba(0,0,0,0.15)] flex flex-col pointer-events-auto transition-transform duration-500 ease-in-out ${chatOpen ? 'translate-x-0' : 'translate-x-full'}`}>
          <div className="p-6 border-b border-gray-100 flex justify-between items-center bg-white/90 backdrop-blur-xl">
              <div className="flex items-center gap-4">
                  <div className="p-2.5 bg-gradient-to-br from-blue-600 to-indigo-600 rounded-xl shadow-md"><Sparkles className="text-white" size={22}/></div>
                  <div>
                    <h2 className="font-black text-gray-900 text-lg tracking-tight">Neural Core</h2>
                    <div className="flex items-center gap-1.5 mt-0.5">
                        <div className="w-1.5 h-1.5 rounded-full bg-blue-500 animate-pulse"></div>
                        <span className="text-[9px] font-bold text-blue-600 uppercase tracking-widest">Active Link</span>
                    </div>
                  </div>
              </div>
              <button onClick={() => setChatOpen(false)} className="p-2.5 hover:bg-gray-100 rounded-full transition text-gray-400 hover:text-gray-700"><X size={20}/></button>
          </div>
          
          <div className="flex-1 overflow-y-auto p-6 space-y-6 custom-scrollbar bg-gray-50/50">
              {chatMessages.map((m, i) => (
                  <div key={i} className={`flex flex-col ${m.role === 'user' ? 'items-end' : 'items-start'} animate-in slide-in-from-bottom-2`}>
                      <div className={`p-4 rounded-2xl max-w-[85%] text-sm leading-relaxed shadow-sm ${m.role === 'user' ? 'bg-gradient-to-br from-blue-600 to-indigo-600 text-white rounded-tr-sm' : 'bg-white border border-gray-200 text-gray-800 rounded-tl-sm'}`} dangerouslySetInnerHTML={{__html: m.text}} />
                      {m.suggestions?.length > 0 && (
                          <div className="flex flex-wrap gap-2 mt-3 ml-1">
                              {m.suggestions.map((s, si) => (
                                  <button key={si} onClick={s.action} className="text-[10px] font-bold border border-blue-200 bg-white text-blue-700 px-3 py-1.5 rounded-full hover:bg-blue-50 hover:border-blue-300 transition shadow-sm">{s.label}</button>
                              ))}
                          </div>
                      )}
                  </div>
              ))}
              {isChatLoading && (
                  <div className="flex justify-start">
                    <div className="bg-white border border-gray-200 p-4 rounded-2xl rounded-tl-sm flex gap-1.5 shadow-sm">
                        <div className="w-1.5 h-1.5 bg-blue-400 rounded-full animate-bounce"></div>
                        <div className="w-1.5 h-1.5 bg-blue-400 rounded-full animate-bounce [animation-delay:0.2s]"></div>
                        <div className="w-1.5 h-1.5 bg-blue-400 rounded-full animate-bounce [animation-delay:0.4s]"></div>
                    </div>
                  </div>
              )}
              <div ref={chatEndRef} className="h-4" />
          </div>

          <div className="p-6 border-t border-gray-100 bg-white">
              <form onSubmit={handleMapChatSubmit} className="relative">
                  <input 
                    type="text" 
                    value={chatInput} 
                    onChange={e => setChatInput(e.target.value)} 
                    placeholder="Enter command or target query..." 
                    className="w-full bg-gray-50 border border-gray-200 rounded-full py-4 pl-5 pr-14 outline-none focus:border-blue-500 focus:bg-white transition text-sm text-gray-800 shadow-inner"
                  />
                  <button type="submit" disabled={isChatLoading || !chatInput.trim()} className="absolute right-2 top-1/2 -translate-y-1/2 p-2.5 bg-blue-600 hover:bg-blue-700 text-white rounded-full transition disabled:opacity-50 shadow-md"><Send size={16}/></button>
              </form>
          </div>
      </aside>

      {/* ---------------- MODALS ---------------- */}
      
      {/* 1. MONITORING MODAL */}
      {showMonitoringModal && (
          <div className="fixed inset-0 z-[2000] bg-black/60 backdrop-blur-sm flex items-center justify-center pointer-events-auto p-4">
              <div className="bg-white rounded-3xl p-8 w-full max-w-md shadow-2xl relative animate-modal border border-gray-200">
                  <button onClick={() => setShowMonitoringModal(false)} className="absolute top-6 right-6 text-gray-400 hover:text-gray-800"><X size={20}/></button>
                  <div className="flex items-center gap-4 mb-6">
                      <div className="p-3 bg-blue-50 text-blue-600 rounded-2xl"><Radar size={24}/></div>
                      <h2 className="text-2xl font-black text-gray-900 tracking-tight">Configure Alert</h2>
                  </div>
                  <p className="text-sm text-gray-600 mb-6 leading-relaxed">Receive automated notifications when orbital scans detect significant changes at this location.</p>
                  
                  <div className="space-y-5">
                      <div>
                          <label className="text-[10px] font-bold text-gray-500 uppercase tracking-widest mb-1.5 block">Frequency</label>
                          <select id="monitor-freq" className="w-full bg-gray-50 border border-gray-200 rounded-xl p-3 text-gray-800 outline-none focus:border-blue-500 text-sm font-semibold cursor-pointer">
                              <option value="daily">Daily Analysis</option>
                              <option value="weekly">Weekly Report</option>
                          </select>
                      </div>
                      <div>
                          <label className="text-[10px] font-bold text-gray-500 uppercase tracking-widest mb-1.5 block">Email Endpoint</label>
                          <input id="monitor-endpoint" type="email" placeholder="your@email.com" className="w-full bg-gray-50 border border-gray-200 rounded-xl p-3 text-gray-800 outline-none focus:border-blue-500 text-sm font-medium" />
                      </div>
                  </div>
                  
                  <button onClick={async () => {
                      try {
                          await fetch('/api/start_monitoring', {
                              method: 'POST', headers: { 'Content-Type': 'application/json' },
                              body: JSON.stringify({ lat: localLat, lng: localLng, frequency: document.getElementById('monitor-freq').value, endpoint: document.getElementById('monitor-endpoint').value, sector: activeSector.id })
                          });
                          setActiveMonitors(prev => [...prev, { lat: localLat, lng: localLng, sector: activeSector.name, id: Date.now() }]);
                          setShowMonitoringModal(false);
                          setChatOpen(true);
                          addChatMessage('ai', `✅ Alert configured for ${localLat.toFixed(4)}. Target added to active watchlist.`);
                      } catch (err) { console.error(err); showToast("Link Error"); }
                  }} className="w-full bg-gray-900 text-white py-3.5 rounded-xl font-bold text-sm mt-8 hover:bg-black transition shadow-lg flex items-center justify-center gap-2"><Radar size={16}/> Start Surveillance</button>
              </div>
          </div>
      )}

      {/* 2. REPORT BUILDER MODAL */}
      {showReportModal && (
          <div className="fixed inset-0 z-[2000] bg-black/60 backdrop-blur-sm flex items-center justify-center animate-modal pointer-events-auto p-4">
              <div className="bg-white rounded-3xl p-8 w-full max-w-md shadow-2xl relative border border-gray-200">
                  <button onClick={() => setShowReportModal(false)} className="absolute top-6 right-6 text-gray-400 hover:text-gray-800"><X size={20}/></button>
                  <div className="flex items-center gap-4 mb-6">
                      <div className="p-3 bg-blue-50 text-blue-600 rounded-2xl"><FileText size={24}/></div>
                      <h2 className="text-2xl font-black text-gray-900 tracking-tight">Export Report</h2>
                  </div>
                  
                  <div className="space-y-3 mb-8">
                      <label className="flex items-center gap-3 p-4 bg-gray-50 border border-gray-200 rounded-xl cursor-pointer hover:bg-gray-100 transition">
                        <input type="checkbox" checked={reportConfig.execSummary} onChange={e=>setReportConfig({...reportConfig, execSummary: e.target.checked})} className="w-4 h-4 accent-blue-600" />
                        <span className="font-semibold text-sm text-gray-800">Executive Summary</span>
                      </label>
                      <label className="flex items-center gap-3 p-4 bg-gray-50 border border-gray-200 rounded-xl cursor-pointer hover:bg-gray-100 transition">
                        <input type="checkbox" checked={reportConfig.dataMatrix} onChange={e=>setReportConfig({...reportConfig, dataMatrix: e.target.checked})} className="w-4 h-4 accent-blue-600" />
                        <span className="font-semibold text-sm text-gray-800">Raw Data Matrix (CSV)</span>
                      </label>
                  </div>
                  
                  <button onClick={() => {
                      showToast("Generating PDF...", "success");
                      setTimeout(() => setShowReportModal(false), 1500);
                  }} className="w-full bg-blue-600 text-white py-3.5 rounded-xl font-bold text-sm hover:bg-blue-700 transition shadow-lg">Download PDF</button>
              </div>
          </div>
      )}

      {/* 3. METHODOLOGY MODAL */}
      {showMethodologyModal && (
          <div className="fixed inset-0 z-[3000] bg-black/60 backdrop-blur-sm flex items-center justify-center animate-in fade-in pointer-events-auto p-4">
              <div className="bg-white rounded-3xl p-10 w-full max-w-2xl shadow-2xl relative max-h-[85vh] overflow-y-auto border border-gray-200">
                  <button onClick={() => setShowMethodologyModal(false)} className="absolute top-6 right-6 text-gray-400 hover:text-gray-800 bg-gray-100 p-2 rounded-full"><X size={20}/></button>
                  <h2 className="text-2xl font-black text-gray-900 mb-2 flex items-center gap-3"><Info className="text-blue-600" size={28}/> Methodology</h2>
                  <p className="text-gray-500 text-sm mb-8 pb-4 border-b border-gray-100 font-mono">Orbital fusion algorithms and data sources.</p>
                  
                  <div className="space-y-6 text-sm text-gray-700 leading-relaxed">
                      <div className="bg-gray-50 p-5 rounded-2xl border border-gray-100">
                          <h3 className="font-bold text-gray-900 mb-2 text-base">Land Use Classification</h3>
                          <p>Processing 10m ESA WorldCover arrays to isolate macro land-use shifts using neural networks to eliminate atmospheric interference.</p>
                      </div>
                      <div className="bg-gray-50 p-5 rounded-2xl border border-gray-100">
                          <h3 className="font-bold text-gray-900 mb-2 text-base">Vegetation Health (NDVI)</h3>
                          <p>Using NIR and Red bands from Sentinel-2 to measure photosynthetic vigor. These indices are calibrated against IPCC Tier 1 defaults to project biomass accumulation.</p>
                      </div>
                  </div>
              </div>
          </div>
      )}

      {/* 4. FULL DATA LOG OVERLAY (Universal Schema) */}
      {showDataView && (
          <div className="fixed inset-0 ml-[64px] z-[1000] bg-white flex flex-col animate-in slide-in-from-bottom duration-300 pointer-events-auto">
              <div className="flex justify-between items-center border-b border-gray-200 bg-white p-6 px-10 shadow-sm z-10">
                  <div>
                      <h2 className="text-3xl font-black text-gray-900 flex items-center gap-3 tracking-tight"><List className="text-blue-600" size={32}/> Intelligence Matrix</h2>
                      <p className="text-gray-500 text-xs font-bold uppercase tracking-widest mt-1">{activeSector.name} • {filteredData.length} Nodes Extracted</p>
                  </div>
                  <button onClick={() => setShowDataView(false)} className="bg-gray-100 hover:bg-gray-200 text-gray-800 px-6 py-2.5 rounded-full font-bold text-sm transition flex items-center gap-2"><X size={16}/> Close View</button>
              </div>
              
              <div className="flex-1 overflow-auto p-10 bg-gray-50">
                  <div className="bg-white border border-gray-200 rounded-3xl shadow-sm overflow-hidden">
                    <table className="w-full text-left text-sm whitespace-nowrap">
                        <thead className="bg-gray-50 text-gray-500 border-b border-gray-200 text-[10px] uppercase font-bold tracking-wider">
                            <tr>
                              <th className="p-5 pl-8">Node ID</th>
                              <th className="p-5">Confidence</th>
                              <th className="p-5">Status</th>
                              <th className="p-5">Area Extent</th>
                              <th className="p-5">Primary Metric</th>
                              <th className="p-5">Target Lat</th>
                              <th className="p-5">Target Lng</th>
                            </tr>
                        </thead>
                        <tbody className="divide-y divide-gray-100">
                            {filteredData.map((p, idx) => (
                                <tr key={idx} className="hover:bg-blue-50/50 cursor-pointer transition-colors" onClick={() => { setSelectedPoint(p); setShowDataView(false); mapInstance.current.flyTo([p.lat, p.lng], 16); }}>
                                    <td className="p-5 pl-8 font-mono text-gray-800 font-semibold">{p.id}</td>
                                    <td className="p-5 font-black text-blue-600">{p.confidence}%</td>
                                    <td className="p-5">
                                        <span className={`text-[10px] font-bold px-2.5 py-1 rounded-md uppercase tracking-wider ${p.classification === 'ANOMALY' ? 'bg-red-50 text-red-600' : 'bg-blue-50 text-blue-600'}`}>
                                          {p.classification}
                                        </span>
                                    </td>
                                    <td className="p-5 text-gray-700 font-medium">{p.area}</td>
                                    <td className="p-5 text-gray-700"><span className="text-gray-400 mr-2 text-xs">{p.primary_metric_name}:</span><span className="font-bold">{p.primary_metric_value}</span></td>
                                    <td className="p-5 font-mono text-xs text-gray-500">{p.lat?.toFixed(5)}</td>
                                    <td className="p-5 font-mono text-xs text-gray-500">{p.lng?.toFixed(5)}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                  </div>
              </div>
          </div>
      )}
    </div>
  );
}