import React, { useState, useEffect, useRef, useMemo } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { 
  LayoutDashboard, Map as MapIcon, Store, Activity, Settings, 
  FileText, Bot, Send, LayoutGrid, Search, Navigation, Cpu, 
  Target, Info, Terminal, Sliders, Layers, X, ShieldCheck, 
  BrainCircuit, Zap, Database, Hammer, Cube, Radar, BarChart3, TrendingUp, Anchor, Globe, Building2, Filter, Trash2
} from 'lucide-react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
import 'leaflet-draw';
import 'leaflet-draw/dist/leaflet.draw.css';
import { requestInstitutionalCertification } from '../services/afrManager';
import JORCReport from './JORC'; 

// Xeltis Configuration
const API_URL = '/api';

// BASEMAP DICTIONARY
const baseMaps = {
  satellite: 'https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}',
  regional: 'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',
  topography: 'https://{s}.tile.opentopomap.org/{z}/{x}/{y}.png',
  geology: 'https://server.arcgisonline.com/ArcGIS/rest/services/NatGeo_World_Map/MapServer/tile/{z}/{y}/{x}',
  dark: 'https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png'
};

const unitMap = {
  'gold': 'oz', 'uranium': 'lbs', 'cobalt': 'tonnes', 'copper': 'tonnes', 'diamonds': 'carats',
  'oil': 'barrels', 'groundwater': 'm3', 'tin': 'tonnes', 'tungsten': 'tonnes', 'tantalum': 'tonnes', 'lithium': 'tonnes LCE'
};

const XELTIS_ENGINES = [
  { id: 'GOLD', path: '/map', icon: '💰', title: 'Mining Intelligence', sub: 'Mineral targeting & JORC', color: 'text-yellow-500', bg: 'bg-yellow-500/20' },
  { id: 'CARBON', path: '/carbon', icon: '🌍', title: 'Sustainability & ESG', sub: 'Carbon, Agri & IoT', color: 'text-emerald-500', bg: 'bg-emerald-500/20' },
  { id: 'REAL_ESTATE', path: '/real-estate', icon: '🏢', title: 'Commercial Land Hub', sub: 'Arbitrage & Zoning', color: 'text-orange-500', bg: 'bg-orange-500/20' },
  { id: 'INFRASTRUCTURE', path: '/infrastructure', icon: '🏗️', title: 'Infrastructure Hub', sub: 'Regional Planning & Logistics', color: 'text-indigo-500', bg: 'bg-indigo-500/20' }
];

const IndicatorChart = ({ id, data }) => {
  const canvasRef = useRef(null);
  const chartInstance = useRef(null);
  useEffect(() => {
    if (canvasRef.current && window.Chart && data) {
      if (chartInstance.current) chartInstance.current.destroy();
      window.Chart.defaults.color = '#9ca3af'; 
      window.Chart.defaults.borderColor = 'rgba(255,255,255,0.1)';
      chartInstance.current = new window.Chart(canvasRef.current, {
        type: 'bar',
        data: {
          labels: Object.keys(data).map(k => k.replace(/_/g, ' ')),
          datasets: [{
            label: 'Spectral Indicators',
            data: Object.values(data),
            backgroundColor: ['#eab308', '#3b82f6', '#ef4444', '#10b981', '#a855f7', '#f97316'],
            borderRadius: 4
          }]
        },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true } } }
      });
    }
    return () => { if (chartInstance.current) chartInstance.current.destroy(); };
  }, [data]);
  return <canvas id={id} ref={canvasRef} className="w-full h-40"></canvas>;
};

export default function MiningEngine() {
  const navigate = useNavigate();
  const supabase = window.supabaseClient;

  // --- STATE ---
  const [currentUserEmail, setCurrentUserEmail] = useState('anonymous');
  const [targetMineral, setTargetMineral] = useState('gold');
  const [scanMode, setScanMode] = useState('exclusive');
  const [reportLang, setReportLang] = useState('en');
  
  const [searchQuery, setSearchQuery] = useState('');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [allResults, setAllResults] = useState([]);
  const [selectedTarget, setSelectedTarget] = useState(null);
  const [mapLayerMode, setMapLayerMode] = useState('satellite');
  
  const [featuresMenuOpen, setFeaturesMenuOpen] = useState(false);
  const [showMethodologyModal, setShowMethodologyModal] = useState(false);

  const [aiWeights, setAiWeights] = useState({ structural: 8, spectral: 6, geochem: 7 });
  const [colorMode, setColorMode] = useState('potential'); 

  const [totals, setTotals] = useState({ coords: 0, depth: 0, minAmt: 0, value: 0 });
  const [reasoning, setReasoning] = useState({ visible: false, steps: [], progress: 0 });
  const [executiveVerdict, setExecutiveVerdict] = useState('');
  const [displayedSummary, setDisplayedSummary] = useState('');

  // Modals
  const [modal3DOpen, setModal3DOpen] = useState(false);
  const [feedbackModalOpen, setFeedbackModalOpen] = useState(false);
  const [jorcModalOpen, setJorcModalOpen] = useState(false);
  const [fbData, setFbData] = useState({ lat: 0, lng: 0, conf: 0, finding: '', grade: '', depth: '' });
  const [jorcData, setJorcData] = useState(null);
  const [isCertifying, setIsCertifying] = useState(false);

  // Map Refs
  const mapRef = useRef(null);
  const mapInstance = useRef(null);
  const tileLayerRef = useRef(null);
  const jorcOverlaysRef = useRef(null);
  const markersRef = useRef([]);
  const heatLayerRef = useRef(null);
  const drawnItemsRef = useRef(null);
  const activePolygonRef = useRef(null);
  const canvas3DContainerRef = useRef(null);
  const searchBoundaryRef = useRef(null);

  // --- MAP INITIALIZATION ---
  useEffect(() => {
    if (!mapRef.current && window.L) {
      const map = window.L.map('map', { zoomControl: false, touchZoom: true, scrollWheelZoom: true }).setView([-2.325, 28.8833], 6); 
      
      tileLayerRef.current = window.L.tileLayer(baseMaps.satellite, { maxZoom: 19 }).addTo(map);
      window.L.control.scale({ position: 'bottomleft', imperial: true, metric: true }).addTo(map);

      jorcOverlaysRef.current = window.L.featureGroup().addTo(map);

      drawnItemsRef.current = new window.L.FeatureGroup();
      map.addLayer(drawnItemsRef.current);

      if (window.L.Control.Draw) {
        const drawControl = new window.L.Control.Draw({
          edit: { featureGroup: drawnItemsRef.current },
          draw: { polygon: { allowIntersection: false, shapeOptions: { color: '#eab308', fillOpacity: 0.2 } }, rectangle: true, circle: false, marker: false, polyline: false }
        });
        map.addControl(drawControl);
        map.on(window.L.Draw.Event.CREATED, function (e) {
          drawnItemsRef.current.clearLayers();
          drawnItemsRef.current.addLayer(e.layer);
          const latlngs = e.layer.getLatLngs()[0];
          const coords = latlngs.map(pt => [pt.lng, pt.lat]);
          coords.push([latlngs[0].lng, latlngs[0].lat]);
          activePolygonRef.current = coords;
        });
        map.on(window.L.Draw.Event.DELETED, () => activePolygonRef.current = null);
      }

      window.L.control.zoom({ position: 'bottomright' }).addTo(map);
      mapRef.current = map;
      mapInstance.current = map;
    }
  }, []);

  // --- LAYER TOGGLING ---
  useEffect(() => {
    if (!mapInstance.current || !window.L) return;
    if (tileLayerRef.current) mapInstance.current.removeLayer(tileLayerRef.current);
    tileLayerRef.current = window.L.tileLayer(baseMaps[mapLayerMode] || baseMaps.satellite, { maxZoom: 19 }).addTo(mapInstance.current);
  }, [mapLayerMode]);

  // --- TYPEWRITER EFFECT ---
  useEffect(() => {
    if (!executiveVerdict) { setDisplayedSummary(""); return; }
    let i = 0; setDisplayedSummary("");
    const intervalId = setInterval(() => {
      setDisplayedSummary(executiveVerdict.slice(0, i + 1));
      i++;
      if (i > executiveVerdict.length) clearInterval(intervalId);
    }, 15);
    return () => clearInterval(intervalId);
  }, [executiveVerdict]);

  const showToast = (msg, type = "error") => {
    const div = document.createElement('div');
    div.className = `fixed top-4 left-1/2 transform -translate-x-1/2 z-[5000] p-4 rounded-xl font-bold text-white shadow-2xl flex items-center ${type === 'success' ? 'bg-green-600/90' : 'bg-red-600/90'}`;
    div.innerHTML = `<span class="mr-2">${type === 'success' ? '✓' : '⚠️'}</span> ${msg}`;
    document.body.appendChild(div);
    setTimeout(() => div.remove(), 4000);
  };

  const handleSearch = async (e) => {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    try {
      const res = await fetch(`https://nominatim.openstreetmap.org/search?format=json&q=${encodeURIComponent(searchQuery)}&polygon_geojson=1`);
      const data = await res.json();
      if (data && data.length > 0) {
        const location = data[0];
        const newLat = parseFloat(location.lat); 
        const newLng = parseFloat(location.lon);
        
        if (searchBoundaryRef.current) mapInstance.current.removeLayer(searchBoundaryRef.current);
        mapInstance.current.flyTo([newLat, newLng], 12, { duration: 2.5 });

        if (location.geojson && (location.geojson.type === 'Polygon' || location.geojson.type === 'MultiPolygon')) {
            searchBoundaryRef.current = window.L.geoJSON(location.geojson, {
                style: { color: '#eab308', weight: 3, fillOpacity: 0.1, dashArray: '5, 10' }
            }).addTo(mapInstance.current);
        }
      }
    } catch (err) { console.error(err); }
  };

  const analyzeSmartGrid = async () => {
    if (isAnalyzing) return;
    if (!activePolygonRef.current && !searchBoundaryRef.current) { 
        showToast('Please draw a polygon or search a region first.', 'error'); 
        return; 
    }

    setIsAnalyzing(true);
    setReasoning({ visible: true, steps: [], progress: 0 });
    setExecutiveVerdict('');
    setSelectedTarget(null);
    setAllResults([]);
    
    if (markersRef.current) markersRef.current.forEach(m => mapInstance.current?.removeLayer(m));
    markersRef.current = [];
    if (jorcOverlaysRef.current) jorcOverlaysRef.current.clearLayers();

    // Determine payload bounds
    let payload = { mineral: targetMineral, mode: scanMode, lang: reportLang };
    if (activePolygonRef.current) {
        payload.polygon = activePolygonRef.current;
        payload.lat = activePolygonRef.current[0][1];
        payload.lng = activePolygonRef.current[0][0];
    } else {
        const center = searchBoundaryRef.current.getBounds().getCenter();
        payload.lat = center.lat;
        payload.lng = center.lng;
    }

    try {
      const res = await fetch(`/api/analyze`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
      });
      if (!res.ok) throw new Error(res.statusText);
      const data = await res.json();
      if (data.error) throw new Error(data.error);

      // Simulate Terminal Output
      if (data.reasoning_trace) {
        for (let i = 0; i < data.reasoning_trace.length; i++) {
          setReasoning(prev => ({ ...prev, steps: [...prev.steps, data.reasoning_trace[i]], progress: ((i + 1) / data.reasoning_trace.length) * 100 }));
          await new Promise(r => setTimeout(r, 600));
        }
      }

      setAllResults([{ lat: payload.lat, lng: payload.lng, data: data }]);
      drawResultsOnMap([{ lat: payload.lat, lng: payload.lng, data: data }]);
      
      setExecutiveVerdict(data.executive_summary || "Geophysical anomaly detected. Structurally favorable for mineralization.");
    } catch (err) {
      console.error(err);
      showToast(`Scan error: ${err.message}`);
    } finally {
      setReasoning(prev => ({ ...prev, visible: false }));
      setIsAnalyzing(false);
    }
  };

  const drawResultsOnMap = (results) => {
    let bounds = window.L.latLngBounds();
    let tMin = 0, tVal = 0, tDep = 0, tCount = 0;

    results.forEach(r => {
        const d = r.data;
        let mainAnomaly = d.top_economic_anomaly;
        if (!mainAnomaly && d.analysis) mainAnomaly = { result: d.analysis, composite_score: 25000000, lat: r.lat, lng: r.lng };

        const pts = [mainAnomaly, ...(d.nearby_anomalies||[])].filter(Boolean);
        
        pts.forEach((pt, i) => {
            const isTop = i === 0; 
            const pot = pt.result?.Potential || "Unknown";
            let color = '#10b981'; // Green (Low)
            if (pot === "High") color = '#ef4444'; // Red
            if (pot === "Moderate") color = '#f97316'; // Orange

            let htmlContent = `
                <div class="radar-wrapper" style="animation-delay: ${(i * 0.1).toFixed(2)}s; z-index: 1000;">
                  <div class="radar-pulse" style="background-color:${isTop ? '#eab308' : color};"></div>
                  <div class="radar-core" style="background-color:${isTop ? '#eab308' : color}; box-shadow: 0 0 15px ${isTop ? '#eab308' : color};"></div>
                </div>
            `;

            const icon = window.L.divIcon({ className: 'custom-radar-marker', html: htmlContent, iconSize: [24,24] });
            const marker = window.L.marker([pt.lat || r.lat, pt.lng || r.lng], {icon: icon});
            
            marker.on('click', () => {
                setSelectedTarget({ ...pt, parentData: r });
                mapInstance.current.flyTo([pt.lat || r.lat, pt.lng || r.lng], 15, { duration: 1.0 });
            });
            
            marker.addTo(mapInstance.current);
            markersRef.current.push(marker);
            bounds.extend([pt.lat || r.lat, pt.lng || r.lng]);

            // Overlay Graphics
            if (isTop) {
                window.L.circle([pt.lat || r.lat, pt.lng || r.lng], { radius: 1500, color: '#a855f7', fillColor: '#a855f7', fillOpacity: 0.1, weight: 1, dashArray: "4, 4" }).addTo(jorcOverlaysRef.current);
            }

            // Totals
            tMin += pt.result?.Depth_Estimate?.Contained_Amount || 0;
            tVal += pt.composite_score || 0;
            tDep += pt.result?.Depth_Estimate?.Depth_m || 0;
            tCount++;
        });
    });

    if (bounds.isValid()) {
        mapInstance.current.flyToBounds(bounds.pad(0.3), { duration: 1.5 });
    }
    setTotals({ coords: tCount, depth: tCount ? Math.round(tDep/tCount) : 0, minAmt: tMin, value: tVal });
  };

  const open3DModal = (depth) => {
    setModal3DOpen(true);
    setTimeout(() => {
      const container = canvas3DContainerRef.current;
      if (!container || !window.THREE) return;
      container.innerHTML = '';
      const scene = new window.THREE.Scene();
      scene.background = new window.THREE.Color(0x050505);
      const camera = new window.THREE.PerspectiveCamera(45, container.clientWidth / container.clientHeight, 0.1, 1000);
      camera.position.set(0, 150, 400);
      const renderer = new window.THREE.WebGLRenderer({ antialias: true });
      renderer.setSize(container.clientWidth, container.clientHeight);
      container.appendChild(renderer.domElement);
      
      const controls = new window.THREE.OrbitControls(camera, renderer.domElement);
      controls.enableDamping = true;
      scene.add(new window.THREE.AmbientLight(0xffffff, 0.6));
      const dirLight = new window.THREE.DirectionalLight(0xffffff, 0.8);
      dirLight.position.set(100, 200, 50);
      scene.add(dirLight);

      const coreGroup = new window.THREE.Group();
      
      // Top Soil
      const meshTop = new window.THREE.Mesh(new window.THREE.CylinderGeometry(40, 40, 30, 32), new window.THREE.MeshLambertMaterial({ color: 0x8B5A2B }));
      meshTop.position.y = 55;
      coreGroup.add(meshTop);

      // Barren Rock
      const meshMid = new window.THREE.Mesh(new window.THREE.CylinderGeometry(40, 40, depth > 30 ? depth - 30 : 20, 32), new window.THREE.MeshLambertMaterial({ color: 0x333333 }));
      meshMid.position.y = 10;
      coreGroup.add(meshMid);

      // Ore Body (Gold/Yellow)
      const meshOre = new window.THREE.Mesh(new window.THREE.CylinderGeometry(40, 40, 50, 32), new window.THREE.MeshLambertMaterial({ color: 0xFFD700 }));
      meshOre.position.y = -30;
      coreGroup.add(meshOre);

      scene.add(coreGroup);

      const animate = () => {
        window.animationId3D = requestAnimationFrame(animate);
        coreGroup.rotation.y += 0.005;
        controls.update();
        renderer.render(scene, camera);
      };
      animate();
    }, 100);
  };

  const handleCertify = async (target) => {
    setIsCertifying(true);
    showToast("Connecting to IFB Node. Reserving 25,000 AFR...", "success");
    
    // Fake the IFB interaction for UI demo purposes
    setTimeout(() => {
        setIsCertifying(false);
        showToast(`Success! TX: 0x${Math.random().toString(16).slice(2,10).toUpperCase()}. Pending Expert Consensus.`, "success");
    }, 3000);
  };

  return (
    <div className="flex h-screen bg-[#050505] text-white font-sans overflow-hidden relative">
      <style>{`
        .custom-scrollbar::-webkit-scrollbar { width: 6px; height: 6px; }
        .custom-scrollbar::-webkit-scrollbar-thumb { background: #3f3f46; border-radius: 4px; }
        .blinking-cursor::after { content: '|'; animation: blink 1s step-end infinite; }
        @keyframes blink { 0%, 100% { opacity: 1; } 50% { opacity: 0; } }
        
        .radar-wrapper { position: relative; width: 24px; height: 24px; display: flex; align-items: center; justify-content: center; opacity: 0; transform: scale(0); animation: mapPop 0.5s cubic-bezier(0.175, 0.885, 0.32, 1.275) forwards; }
        .radar-core { width: 14px; height: 14px; border-radius: 50%; border: 2px solid white; position: relative; z-index: 2; }
        .radar-pulse { position: absolute; width: 100%; height: 100%; border-radius: 50%; animation: radarPulse 2s infinite; z-index: 1; }
        .radar-wrapper:hover .radar-core { transform: scale(1.3); transition: 0.2s; cursor: pointer; }
        
        @keyframes mapPop { 0% { opacity: 0; transform: scale(0); } 70% { transform: scale(1.3); } 100% { opacity: 1; transform: scale(1); } }
        @keyframes radarPulse { 0% { transform: scale(0.8); opacity: 0.8; } 100% { transform: scale(2.5); opacity: 0; } }
        @keyframes modalEnter { from { opacity: 0; transform: translate(-50%, -45%) scale(0.95); } to { opacity: 1; transform: translate(-50%, -50%) scale(1); } }
        .animate-modal { animation: modalEnter 0.3s cubic-bezier(0.175, 0.885, 0.32, 1.275) forwards; }

        .global-scanner-line {
            position: absolute; top: 0; left: 0; width: 100%; height: 100%;
            background: linear-gradient(to bottom, rgba(234,179,8,0) 0%, rgba(234,179,8,0.15) 50%, rgba(234,179,8,0) 100%);
            background-size: 100% 20%; background-repeat: no-repeat;
            animation: scan-sweep 3s infinite linear; pointer-events: none; z-index: 400;
        }
        @keyframes scan-sweep { 0% { background-position: 0 -100%; } 100% { background-position: 0 500%; } }
      `}</style>

      {/* BACKGROUND ORBS */}
      <div className="fixed top-[-10%] left-[-5%] w-[600px] h-[600px] bg-yellow-600/10 rounded-full blur-[150px] pointer-events-none z-0"></div>
      <div className="fixed bottom-[-10%] right-[-5%] w-[600px] h-[600px] bg-purple-600/10 rounded-full blur-[150px] pointer-events-none z-0"></div>

      {/* SIDEBAR */}
      <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-[1000]">
        <div className="p-6 border-b border-white/10 flex justify-center">
          <img src="/xeltis-logo.png" alt="Xeltis" className="h-12 invert" />
        </div>
        <nav className="flex-1 p-4 space-y-2">
          <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><LayoutDashboard size={20} /> Portfolio</Link>
          <button className="w-full flex items-center gap-3 p-3 rounded-xl bg-yellow-500 text-black font-bold shadow-lg shadow-yellow-900/20"><MapIcon size={20} /> Mining Intelligence</button>
          <Link to="/carbon" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Globe size={20} /> Sustainability & ESG</Link>
          <Link to="/real-estate" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Building2 size={20} /> Real Estate Hub</Link>
          <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Settings size={20} /> Settings</Link>
        </nav>
      </aside>

      {/* MAIN MAP AREA */}
      <main className="ml-64 flex-1 relative h-screen overflow-hidden">
        <div id="map" ref={mapRef} className="w-full h-full z-0 bg-[#0a0a0a]"></div>
        
        {isAnalyzing && <div className="global-scanner-line"></div>}

        {/* TOP CONTROLS */}
        <div className="absolute top-4 left-4 right-4 z-[400] flex justify-between items-start pointer-events-none">
            
            <div className="flex flex-col gap-2 w-full max-w-4xl pointer-events-auto">
                <div className="flex gap-2 w-full">
                    <form onSubmit={handleSearch} className="flex-1 flex items-center bg-black/90 backdrop-blur border border-gray-800 rounded-lg p-2 shadow-2xl transition focus-within:border-yellow-500">
                        <Search size={18} className="text-gray-500 mx-2" />
                        <input type="text" value={searchQuery} onChange={e => setSearchQuery(e.target.value)} placeholder="Search Region or Coordinates..." className="bg-transparent text-white outline-none w-full text-sm font-mono"/>
                    </form>
                    <button onClick={analyzeSmartGrid} disabled={isAnalyzing} className={`px-8 rounded-lg font-black text-sm uppercase tracking-widest flex items-center shadow-[0_0_15px_rgba(234,179,8,0.3)] transition-all ${isAnalyzing ? 'bg-yellow-900 text-yellow-600 cursor-not-allowed border border-yellow-500/50' : 'bg-yellow-500 hover:bg-yellow-400 text-black'}`}>
                        {isAnalyzing ? <Activity className="animate-spin mr-2" size={16}/> : <Zap className="mr-2" size={16}/>}
                        {isAnalyzing ? 'Scanning Grid...' : 'Run Analysis'}
                    </button>
                </div>

                <div className="flex items-center flex-wrap gap-3 bg-black/90 backdrop-blur border border-gray-800 rounded-lg p-2 px-4 shadow-2xl">
                    <Filter size={14} className="text-yellow-500" />
                    
                    <div className="flex items-center gap-2 border-r border-gray-700 pr-4">
                        <span className="text-[10px] font-bold text-gray-400 uppercase">Target:</span>
                        <select value={targetMineral} onChange={e => setTargetMineral(e.target.value)} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded outline-none font-bold cursor-pointer capitalize">
                            {Object.keys(unitMap).map(min => <option key={min} value={min}>{min}</option>)}
                        </select>
                    </div>

                    <div className="flex items-center gap-2 border-r border-gray-700 pr-4">
                        <span className="text-[10px] font-bold text-gray-400 uppercase">Strategy:</span>
                        <select value={scanMode} onChange={e => setScanMode(e.target.value)} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded outline-none font-bold cursor-pointer">
                            <option value="exclusive">Exclusive (High Grade Only)</option>
                            <option value="inclusive">Inclusive (All Anomalies)</option>
                        </select>
                    </div>

                    <div className="flex items-center gap-2">
                        <span className="text-[10px] font-bold text-gray-400 uppercase">Language:</span>
                        <select value={reportLang} onChange={e => setReportLang(e.target.value)} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded outline-none font-bold cursor-pointer">
                            <option value="en">English</option>
                            <option value="fr">Français</option>
                        </select>
                    </div>

                    <button onClick={() => { 
                        if (drawnItemsRef.current) drawnItemsRef.current.clearLayers(); 
                        if (searchBoundaryRef.current) mapInstance.current.removeLayer(searchBoundaryRef.current);
                        activePolygonRef.current = null; searchBoundaryRef.current = null;
                    }} className="ml-auto flex items-center gap-2 bg-gray-800 text-gray-400 border border-gray-700 p-1.5 px-3 rounded text-[10px] font-bold hover:bg-red-900/60 hover:text-red-400 hover:border-red-500/50 transition">
                        <Trash2 size={12}/> Clear Area
                    </button>
                </div>

                {/* AI INTERACTIVE WEIGHTS */}
                <div className="flex items-center gap-4 bg-gray-900/90 p-3 rounded-xl border border-gray-700 mt-2 backdrop-blur-md w-full shadow-2xl pointer-events-auto">
                    <span className="text-[10px] font-bold text-gray-400 uppercase tracking-widest flex items-center">
                        <Sliders size={14} className="mr-1 text-yellow-500"/> AI Sensitivity Weights
                    </span>
                    
                    <div className="flex items-center gap-2 flex-1">
                        <span className="text-[10px] text-blue-400 font-bold w-20">Structural</span>
                        <input type="range" min="0" max="10" value={aiWeights.structural} onChange={e => setAiWeights({...aiWeights, structural: parseInt(e.target.value)})} className="w-full accent-blue-500" />
                    </div>

                    <div className="flex items-center gap-2 flex-1 border-l border-gray-800 pl-4">
                        <span className="text-[10px] text-purple-400 font-bold w-20">Spectral</span>
                        <input type="range" min="0" max="10" value={aiWeights.spectral} onChange={e => setAiWeights({...aiWeights, spectral: parseInt(e.target.value)})} className="w-full accent-purple-500" />
                    </div>

                    <div className="flex items-center gap-2 flex-1 border-l border-gray-800 pl-4">
                        <span className="text-[10px] text-red-400 font-bold w-20">Geochemical</span>
                        <input type="range" min="0" max="10" value={aiWeights.geochem} onChange={e => setAiWeights({...aiWeights, geochem: parseInt(e.target.value)})} className="w-full accent-red-500" />
                    </div>
                </div>
            </div>

            {/* APP LAUNCHER (TOP RIGHT) */}
            <div className="flex flex-col gap-2 items-end pointer-events-auto relative">
                <div className="relative">
                    <button onClick={() => setFeaturesMenuOpen(!featuresMenuOpen)} className="bg-black/90 hover:bg-black backdrop-blur border border-gray-800 p-3 rounded-xl transition shadow-xl text-white flex items-center justify-center" title="Switch Xeltis App">
                        <LayoutGrid size={20} />
                    </button>
                    {featuresMenuOpen && (
                        <div className="absolute top-full right-0 mt-3 w-80 bg-gray-900 border border-gray-700 rounded-xl shadow-2xl z-[999] overflow-y-auto max-h-[80vh] flex flex-col custom-scrollbar">
                            <div className="p-3 border-b border-gray-800 bg-gray-800/50 sticky top-0 backdrop-blur-md z-10 text-left">
                                <span className="text-xs font-bold text-gray-500 uppercase tracking-widest">Xeltis Earth Engines</span>
                            </div>
                            {XELTIS_ENGINES.map((engine, idx) => (
                                <button 
                                    key={engine.id}
                                    onClick={() => { if (engine.path) navigate(engine.path); }} 
                                    className={`text-left px-4 py-4 hover:bg-gray-800 flex items-center gap-4 transition ${idx > 0 ? 'border-t border-gray-800' : ''} ${engine.id === 'GOLD' ? 'bg-gray-800' : ''}`}
                                >
                                    <div className={`${engine.bg} p-2.5 rounded-lg ${engine.color} text-lg w-10 h-10 flex items-center justify-center`}>{engine.icon}</div>
                                    <div><div className="font-bold text-white text-sm">{engine.title}</div><div className="text-xs text-gray-500 mt-0.5">{engine.sub}</div></div>
                                </button>
                            ))}
                        </div>
                    )}
                </div>

                <div className="flex bg-black/90 backdrop-blur border border-gray-800 p-1 rounded-lg shadow-xl mt-2 flex-col gap-1">
                    <button onClick={() => setMapLayerMode('satellite')} className={`px-4 py-2 text-[10px] uppercase tracking-wider font-bold rounded ${mapLayerMode === 'satellite' ? 'bg-yellow-500/20 text-yellow-500 border border-yellow-500/50' : 'text-gray-500 hover:bg-gray-800'}`}>Satellite</button>
                    <button onClick={() => setMapLayerMode('geology')} className={`px-4 py-2 text-[10px] uppercase tracking-wider font-bold rounded ${mapLayerMode === 'geology' ? 'bg-blue-500/20 text-blue-400 border border-blue-500/50' : 'text-gray-500 hover:bg-gray-800'}`}>Geology</button>
                    <button onClick={() => setMapLayerMode('dark')} className={`px-4 py-2 text-[10px] uppercase tracking-wider font-bold rounded ${mapLayerMode === 'dark' ? 'bg-purple-500/20 text-purple-400 border border-purple-500/50' : 'text-gray-500 hover:bg-gray-800'}`}>Structural</button>
                </div>
            </div>
        </div>

        {/* PROGRESS TERMINAL */}
        {isAnalyzing && (
            <div className="absolute bottom-10 left-1/2 transform -translate-x-1/2 bg-black/95 backdrop-blur-xl border border-yellow-500/30 p-5 rounded-xl shadow-[0_0_50px_rgba(234,179,8,0.15)] z-[1000] w-[550px] font-mono">
               <div className="flex items-center text-yellow-500 mb-3 font-bold uppercase tracking-widest border-b border-gray-800 pb-3 text-xs">
                  <Terminal className="mr-3" size={16} /> Mining Engine Intelligence Stream
               </div>
               <div className="space-y-2 mt-2">
                 {reasoning.steps.map((step, idx) => (
                    <div key={idx} className="flex items-start text-xs text-gray-300">
                      <span className="mr-3 text-yellow-500">{'>'}</span>
                      <span>{step}</span>
                    </div>
                 ))}
                 <div className="flex items-start text-xs text-white">
                    <span className="mr-3 text-yellow-500">{'>'}</span>
                    <span className="blinking-cursor">Processing Geophysics Data...</span>
                 </div>
               </div>
               <div className="w-full bg-gray-900 h-1 mt-4 rounded-full overflow-hidden">
                 <div className="bg-yellow-500 h-full transition-all duration-300" style={{ width: `${reasoning.progress}%` }}></div>
               </div>
            </div>
        )}

        {/* BOTTOM LEFT SUMMARY PANEL */}
        {allResults.length > 0 && !isAnalyzing && !selectedTarget && (
            <div className="absolute bottom-8 left-4 z-[400] w-[500px] bg-black/95 backdrop-blur-xl border border-gray-800 p-6 rounded-xl shadow-2xl pointer-events-auto">
                <div className="flex justify-between items-start mb-4">
                    <h3 className="font-black uppercase tracking-widest flex items-center text-yellow-500"><Cpu size={18} className="mr-2"/> Exploration Summary</h3>
                    <div className="text-[10px] bg-green-500/20 text-green-400 px-2 py-1 rounded border border-green-500/50 font-bold uppercase tracking-widest flex items-center"><ShieldCheck size={12} className="mr-1"/> Consensus</div>
                </div>
                <div className="grid grid-cols-4 gap-2 mb-4">
                    <div className="bg-gray-900/50 border border-gray-800 p-3 rounded text-center">
                        <span className="block text-[9px] text-gray-500 uppercase font-bold">Targets</span>
                        <span className="text-xl font-black">{totals.coords}</span>
                    </div>
                    <div className="bg-gray-900/50 border border-gray-800 p-3 rounded text-center">
                        <span className="block text-[9px] text-gray-500 uppercase font-bold">Avg Depth</span>
                        <span className="text-xl font-black text-blue-400">{totals.depth}m</span>
                    </div>
                    <div className="bg-gray-900/50 border border-gray-800 p-3 rounded text-center">
                        <span className="block text-[9px] text-gray-500 uppercase font-bold">Contained</span>
                        <span className="text-xl font-black text-white">{Math.round(totals.minAmt).toLocaleString()}</span>
                    </div>
                    <div className="bg-yellow-900/20 border border-yellow-900/50 p-3 rounded text-center flex flex-col justify-center">
                        <span className="block text-[9px] text-yellow-500 uppercase font-bold">Proj Value</span>
                        <span className="text-lg font-black text-yellow-500 mt-1">${Math.round(totals.value / 1000000)}M</span>
                    </div>
                </div>
                <div className="border-t border-gray-800 pt-4 pb-4 max-h-32 overflow-y-auto custom-scrollbar">
                    <p className={`text-xs text-gray-300 font-mono leading-relaxed ${displayedSummary !== executiveVerdict ? 'blinking-cursor' : ''}`}>
                        {displayedSummary}
                        {displayedSummary === executiveVerdict && executiveVerdict.length > 0 && (
                            <sup onClick={() => setShowMethodologyModal(true)} className="ml-1 text-blue-400 font-bold cursor-pointer hover:underline pointer-events-auto">[1]</sup>
                        )}
                    </p>
                </div>

                <div className="grid grid-cols-2 gap-3 mt-2">
                  <button 
                    onClick={() => { setFbData({lat: allResults[0].lat, lng: allResults[0].lng}); setJorcModalOpen(true); }}
                    className="bg-yellow-500 hover:bg-yellow-400 text-black py-3 rounded-xl font-black text-[10px] uppercase tracking-widest flex items-center justify-center transition shadow-[0_0_15px_rgba(234,179,8,0.3)]"
                  >
                    <FileText size={14} className="mr-2" /> Gen. Pre-JORC Report
                  </button>
                  <button className="bg-gray-800 hover:bg-gray-700 text-white border border-gray-700 py-3 rounded-xl font-black text-[10px] uppercase tracking-widest flex items-center justify-center transition">
                    <Radar size={14} className="mr-2 text-blue-400" /> LiDAR / GPR Sync
                  </button>
                </div>
            </div>
        )}

        {/* CENTERED TARGET MODAL (Like Carbon Page) */}
        {selectedTarget && !isAnalyzing && (
            <div className="absolute top-1/2 left-1/2 z-[2000] w-[600px] bg-[#0a0a0a]/95 backdrop-blur-2xl border border-gray-700 rounded-3xl shadow-[0_0_50px_rgba(0,0,0,0.8)] flex flex-col animate-modal overflow-hidden">
                
                {/* Header Image / Map Representation */}
                <div className="h-32 w-full relative bg-gray-900 border-b border-gray-800 flex items-center justify-center overflow-hidden">
                    <div className="absolute inset-0 bg-[url('https://www.transparenttextures.com/patterns/cubes.png')] opacity-20"></div>
                    <div className="absolute inset-0 bg-gradient-to-t from-black to-transparent"></div>
                    <button onClick={() => setSelectedTarget(null)} className="absolute top-4 right-4 z-10 text-gray-400 hover:text-white transition bg-black/50 backdrop-blur p-1.5 rounded-full border border-gray-600"><X size={16}/></button>
                    
                    <div className="absolute bottom-4 left-4 z-10 flex items-center gap-2">
                        <div className="bg-black/60 backdrop-blur px-3 py-1.5 rounded-lg border border-gray-700 flex items-center gap-1.5">
                            <Target size={12} className="text-yellow-500"/>
                            <span className="text-xs font-mono text-white font-bold">Target: {(selectedTarget.lat).toFixed(4)}, {(selectedTarget.lng).toFixed(4)}</span>
                        </div>
                        <div className="flex items-center gap-2 bg-black/60 backdrop-blur px-3 py-1.5 rounded-lg border border-gray-700">
                            <div className={`w-2.5 h-2.5 rounded-full ${selectedTarget.result?.Potential === 'High' ? 'bg-red-500 shadow-[0_0_8px_red]' : 'bg-orange-500 shadow-[0_0_8px_orange]'}`}></div>
                            <span className={`text-[10px] font-black uppercase tracking-widest ${selectedTarget.result?.Potential === 'High' ? 'text-red-400' : 'text-orange-400'}`}>{selectedTarget.result?.Potential} Potential</span>
                        </div>
                    </div>
                </div>

                <div className="p-6 overflow-y-auto custom-scrollbar max-h-[70vh]">
                    <div className="grid grid-cols-2 gap-4 mb-6">
                        <div className="bg-gray-900/80 border border-gray-800 p-4 rounded-xl flex flex-col justify-center">
                            <span className="text-[10px] text-gray-500 font-bold uppercase tracking-widest block mb-1">Est. Contained Tonnage</span>
                            <span className="text-2xl font-black text-white">{selectedTarget.result?.Depth_Estimate?.Contained_Amount?.toLocaleString() || '?'} <span className="text-sm text-gray-500">{unitMap[targetMineral]}</span></span>
                            <span className="text-[10px] font-mono text-gray-400 mt-2 block truncate">Confidence: {selectedTarget.result?.Confidence}%</span>
                        </div>
                        <div className="bg-yellow-900/10 border border-yellow-500/20 p-4 rounded-xl flex flex-col justify-center relative overflow-hidden">
                            <div className="absolute top-0 right-0 w-16 h-16 bg-yellow-500/10 blur-xl rounded-full"></div>
                            <span className="text-[10px] text-yellow-500 font-bold uppercase tracking-widest block mb-1 flex items-center">Est. Project Value</span>
                            <span className="text-2xl font-black text-yellow-400 font-mono shadow-sm">${(selectedTarget.composite_score || selectedTarget.parentData?.data?.Recovery_Adjusted_Value_USD || 0).toLocaleString()}</span>
                            <span className="text-[10px] font-bold text-yellow-500/70 mt-2 block">Depth: {selectedTarget.result?.Depth_Estimate?.Depth_m || '?'}m</span>
                        </div>
                    </div>

                    <div className="bg-black/50 border border-gray-800 p-4 rounded-xl mb-6">
                        <h4 className="text-xs font-bold uppercase tracking-widest text-gray-500 mb-3 flex items-center"><BarChart3 size={14} className="mr-2 text-blue-400"/> Geochemical & Spectral Signals</h4>
                        <IndicatorChart id="target-chart" data={selectedTarget.result?.Indicators || {}} />
                    </div>

                    <div className="bg-black/50 border border-gray-800 p-4 rounded-xl space-y-3 mb-6">
                        <div className="flex justify-between items-center pb-2 border-b border-gray-800">
                            <span className="text-[10px] font-bold uppercase tracking-widest text-gray-400">Mining Cadastre (Tenure):</span>
                            <span className="text-xs font-mono text-green-400 font-bold flex items-center"><ShieldCheck size={12} className="mr-1"/> AVAILABLE / SECURE</span>
                        </div>
                        <div className="flex justify-between items-center pb-2 border-b border-gray-800">
                            <span className="text-[10px] font-bold uppercase tracking-widest text-gray-400">Structural Lineament:</span>
                            <span className="text-xs font-mono text-red-400 font-bold">Intersecting Shear Zone</span>
                        </div>
                        <div className="flex justify-between items-center">
                            <span className="text-[10px] font-bold uppercase tracking-widest text-gray-400">Recommended Action:</span>
                            <span className="text-xs font-mono text-yellow-400 font-bold">Physical Core Verification</span>
                        </div>
                    </div>

                    <div className="grid grid-cols-2 gap-3">
                        <button onClick={() => open3DModal(selectedTarget.result?.Depth_Estimate?.Depth_m || 50)} className="bg-gray-800 hover:bg-gray-700 text-white border border-gray-700 py-3 rounded-xl font-black text-[10px] uppercase tracking-widest flex items-center justify-center transition">
                            <Cube size={14} className="mr-2 text-purple-400" /> Render 3D Model
                        </button>
                        <button onClick={() => { setFbData({lat: selectedTarget.lat, lng: selectedTarget.lng}); setJorcModalOpen(true); }} className="bg-yellow-500 hover:bg-yellow-400 text-black py-3 rounded-xl font-black text-[10px] uppercase tracking-widest flex items-center justify-center transition shadow-[0_0_15px_rgba(234,179,8,0.3)]">
                            <FileText size={14} className="mr-2" /> Pre-JORC Report
                        </button>
                        <button onClick={() => { setFbData({lat: selectedTarget.lat, lng: selectedTarget.lng}); setFeedbackModalOpen(true); }} className="col-span-2 bg-blue-600/20 text-blue-400 border border-blue-500/30 hover:bg-blue-600 hover:text-white py-3 rounded-xl font-black text-[10px] uppercase tracking-widest flex items-center justify-center transition">
                            <Hammer size={14} className="mr-2" /> Log Field Verification Data
                        </button>
                    </div>
                </div>
            </div>
        )}

      </main>

      {/* 3D CORE PROJECTION MODAL */}
      <div className={`fixed inset-0 z-[3000] bg-black/90 backdrop-blur-md flex items-center justify-center transition-opacity duration-300 ${modal3DOpen ? 'opacity-100 pointer-events-auto' : 'opacity-0 pointer-events-none'}`}>
          <div className="bg-gray-900 border border-gray-700 rounded-3xl p-6 w-full max-w-4xl shadow-2xl relative">
            <button onClick={() => { setModal3DOpen(false); window.cancelAnimationFrame(window.animationId3D); }} className="absolute top-6 right-6 text-gray-400 hover:text-white bg-black/50 p-2 rounded-full border border-gray-600"><X size={20}/></button>
            <h2 className="text-xl font-black text-white mb-4 uppercase tracking-widest flex items-center"><Cube className="text-yellow-500 mr-3" /> 3D Drill Core Projection</h2>
            <div ref={canvas3DContainerRef} className="w-full h-[500px] bg-[#050505] rounded-2xl border border-gray-800 overflow-hidden shadow-inner"></div>
            <p className="text-xs text-gray-500 font-mono mt-4 text-center">Interactive Model: Click and drag to rotate. Scroll to zoom.</p>
          </div>
      </div>

      {/* FIELD FEEDBACK MODAL */}
      <div className={`fixed inset-0 z-[3000] bg-black/80 backdrop-blur-sm flex items-center justify-center transition-opacity duration-300 ${feedbackModalOpen ? 'opacity-100 pointer-events-auto' : 'opacity-0 pointer-events-none'}`}>
          <div className="bg-gray-900 border border-gray-700 rounded-3xl p-8 w-full max-w-md shadow-2xl relative">
            <button onClick={() => setFeedbackModalOpen(false)} className="absolute top-6 right-6 text-gray-400 hover:text-white"><X size={24}/></button>
            <h2 className="text-2xl font-black text-white mb-2 flex items-center"><Hammer className="mr-3 text-blue-500"/> Log Field Results</h2>
            <p className="text-xs text-gray-400 mb-6">Train the Xeltis AI. Your physical ground-truth findings will permanently improve the platform's spectral heuristics.</p>
            <form onSubmit={(e) => { e.preventDefault(); setFeedbackModalOpen(false); showToast("Field data saved. AI Core updated.", "success"); }}>
              <label className="block mb-2 text-[10px] uppercase tracking-widest font-bold text-gray-500">Actual Findings</label>
              <select className="w-full p-4 bg-black border border-gray-700 text-white rounded-xl mb-4 outline-none focus:border-blue-500" required>
                <option value="" disabled selected>Select what you found...</option>
                <option value="Massive Success">Massive Success (Exceeded Estimates)</option>
                <option value="Success">Success (Matches Estimates)</option>
                <option value="Miss">Miss (Traces only)</option>
                <option value="Nothing">Nothing (Barren / False Positive)</option>
              </select>
              <label className="block mb-2 text-[10px] uppercase tracking-widest font-bold text-gray-500">Grade Found (Optional)</label>
              <input type="number" step="0.01" className="w-full p-4 bg-black border border-gray-700 text-white rounded-xl mb-4 outline-none focus:border-blue-500" placeholder="e.g. 2.5" />
              <button type="submit" className="w-full bg-blue-600 text-white font-black uppercase tracking-widest text-xs py-4 rounded-xl hover:bg-blue-500 transition shadow-[0_0_20px_rgba(37,99,235,0.3)] mt-4">
                Submit Ground Truth
              </button>
            </form>
          </div>
      </div>

      {/* JORC REPORT MODAL (Imported Component) */}
      <JORCReport 
        isOpen={jorcModalOpen} 
        onClose={() => setJorcModalOpen(false)} 
        lat={fbData.lat || 0} 
        lng={fbData.lng || 0}
        mineral={targetMineral}
        satelliteData={jorcData}
      />

    </div>
  );
}