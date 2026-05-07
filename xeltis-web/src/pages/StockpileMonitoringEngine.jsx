import React, { useState, useEffect, useRef, useMemo } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import {
  Search, Target, Activity, List, X, Cpu,
  Filter, LayoutDashboard, Map as MapIcon, Store, Settings,
  Globe, Info, Image as ImageIcon, LayoutGrid, Sliders, Building2, TrendingUp, Shield, Layers, Mountain, AlertTriangle, Box
} from 'lucide-react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
 
// Universal Xeltis App Directory
const XELTIS_ENGINES = [
  { id: 'GOLD', path: '/map', icon: '💰', title: 'Mining Intelligence', sub: 'Mineral targeting & JORC', color: 'text-yellow-500', bg: 'bg-yellow-500/20' },
  { id: 'CARBON', path: '/carbon', icon: '🌍', title: 'Sustainability & ESG', sub: 'Carbon, Agri & IoT', color: 'text-emerald-500', bg: 'bg-emerald-500/20' },
  { id: 'REAL_ESTATE', path: '/real-estate', icon: '🏢', title: 'Commercial Land Hub', sub: 'Arbitrage & Zoning', color: 'text-orange-500', bg: 'bg-orange-500/20' },
  { id: 'INFRASTRUCTURE', path: '/infrastructure', icon: '🏗️', title: 'Infrastructure Hub', sub: 'Regional Planning & Logistics', color: 'text-indigo-500', bg: 'bg-indigo-500/20' },
  { id: 'DEFENSE', path: '/defense', icon: '🛡️', title: 'Sovereign Defense', sub: 'Tactical Recon', color: 'text-red-500', bg: 'bg-red-500/20' },
  { id: 'OPERATIONS', path: '/operations', icon: '⚙️', title: 'Operations Hub', sub: 'Asset & Fleet Telemetry', color: 'text-blue-500', bg: 'bg-blue-500/20' }
];
 
const SCAN_STEPS = [
  "Connecting to Sentinel-2 & SRTM DEM APIs...",
  "Applying Bare-Earth & Slope Geomatic Masks...",
  "Auto-detecting and vectorizing industrial stockpiles...",
  "Calculating exact Area (m²) and Elevation anomalies...",
  "Applying Angle of Repose physics for Volumetrics...",
  "Deriving Mass (Tons) from Commodity Density..."
];
 
export default function StockpileMonitoringEngine() {
  const navigate = useNavigate();
 
  const [localLat, setLocalLat] = useState(-22.385); // Default: Pilbara Region
  const [localLng, setLocalLng] = useState(119.865);
  const [searchQuery, setSearchQuery] = useState('');
 
  const [stockpiles, setStockpiles] = useState([]);
  const [selectedPile, setSelectedPile] = useState(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanStep, setScanStep] = useState(0);
  const [mapLayerType, setMapLayerType] = useState('satellite');
 
  const [featuresMenuOpen, setFeaturesMenuOpen] = useState(false);
  const [showMethodologyModal, setShowMethodologyModal] = useState(false);
 
  // Filters
  const [oreFilter, setOreFilter] = useState('Iron Ore');
  const [minMass, setMinMass] = useState(0);
 
  // AI Metric Weights
  const [aiWeights, setAiWeights] = useState({ volume: 8, grade: 6, risk: 4 });
  const [colorMode, setColorMode] = useState('quality');
 
  const [inventoryMetrics, setInventoryMetrics] = useState(null);
  const [aiSummary, setAiSummary] = useState("");
  const [displayedSummary, setDisplayedSummary] = useState("");
  const [showDataView, setShowDataView] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
 
  const mapRef = useRef(null);
  const mapInstance = useRef(null);
  const markersGroupRef = useRef(null);
  const polygonsGroupRef = useRef(null);
  const darkLayerRef = useRef(null);
  const satelliteLayerRef = useRef(null);
 
  // -------------------------------------------------------------
  // INITIALIZE MAP
  // -------------------------------------------------------------
  useEffect(() => {
    if (mapRef.current && !mapInstance.current) {
      mapInstance.current = L.map(mapRef.current, { zoomControl: false, touchZoom: true, scrollWheelZoom: true }).setView([localLat, localLng], 14);
 
      darkLayerRef.current = L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', { maxZoom: 19 });
      satelliteLayerRef.current = L.tileLayer('https://mt1.google.com/vt/lyrs=s&x={x}&y={y}&z={z}', { maxZoom: 20 });
      satelliteLayerRef.current.addTo(mapInstance.current);
 
      L.control.scale({ position: 'bottomleft', imperial: true, metric: true }).addTo(mapInstance.current);
 
      polygonsGroupRef.current = L.layerGroup().addTo(mapInstance.current);
      markersGroupRef.current = L.layerGroup().addTo(mapInstance.current);
      L.control.zoom({ position: 'bottomright' }).addTo(mapInstance.current);
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
 
  useEffect(() => {
    if (!aiSummary) { setDisplayedSummary(""); return; }
    let i = 0; setDisplayedSummary("");
    const intervalId = setInterval(() => { setDisplayedSummary(aiSummary.slice(0, i + 1)); i++; if (i > aiSummary.length) clearInterval(intervalId); }, 25);
    return () => clearInterval(intervalId);
  }, [aiSummary]);
 
  useEffect(() => { if (mapInstance.current && localLat && localLng) mapInstance.current.flyTo([localLat, localLng], 14); }, [localLat, localLng]);
 
  useEffect(() => {
      if (mapInstance.current) {
          if (mapLayerType === 'dark') { mapInstance.current.removeLayer(satelliteLayerRef.current); darkLayerRef.current.addTo(mapInstance.current); }
          else { mapInstance.current.removeLayer(darkLayerRef.current); satelliteLayerRef.current.addTo(mapInstance.current); }
      }
  }, [mapLayerType]);
 
  const filteredPiles = useMemo(() => {
      return stockpiles.filter(p => {
          if (p.volumetrics.mass_tons < minMass) return false;
          return true;
      });
  }, [stockpiles, minMass]);
 
  const filteredIds = useMemo(() => new Set(filteredPiles.map(p => p.id)), [filteredPiles]);
 
  // -------------------------------------------------------------
  // RENDER AUTO-DETECTED POLYGONS & MARKERS
  // -------------------------------------------------------------
  useEffect(() => {
      if (!mapInstance.current || !markersGroupRef.current || !polygonsGroupRef.current) return;
      markersGroupRef.current.clearLayers();
      polygonsGroupRef.current.clearLayers();
 
      if (stockpiles.length === 0) { setInventoryMetrics(null); return; }
 
      let totalMass = 0; let totalValue = 0; let atRisk = 0;
 
      stockpiles.forEach((pile) => {
          totalMass += pile.volumetrics.mass_tons;
          totalValue += pile.financials.est_value_usd;
      });
 
      stockpiles.forEach((pile, index) => {
          const isFiltered = filteredIds.has(pile.id);
          if (!isFiltered) return;
 
          const isWaste = pile.quality_zone.includes('Waste');
          const isHigh = pile.quality_zone.includes('High');
 
          const normMass = Math.min(pile.volumetrics.mass_tons / 50000, 1) * 100;
          const gradeScore = isHigh ? 100 : (isWaste ? 0 : 50);
          const riskScore = (pile.ageing.moisture_percent / 15) * 100;
 
          if (riskScore > 75 || pile.risk_flags[0] !== "Stable") atRisk++;
 
          const totalWeight = aiWeights.volume + aiWeights.grade + aiWeights.risk;
          const aiScore = ((normMass * aiWeights.volume) + (gradeScore * aiWeights.grade) + (riskScore * aiWeights.risk)) / totalWeight;
          pile.ai_priority_score = Math.round(aiScore);
 
          let color = '';
          if (colorMode === 'quality') { color = isHigh ? '#10b981' : (isWaste ? '#6b7280' : '#f59e0b'); }
          else { color = riskScore > 75 ? '#ef4444' : (riskScore > 40 ? '#f59e0b' : '#3b82f6'); }
 
          // Draw the actual Polygon generated by Python/GEE
          if (pile.geometry) {
              const geoJsonLayer = L.geoJSON(pile.geometry, {
                  style: { color: color, weight: 2, fillOpacity: 0.2, dashArray: '4' }
              });
              geoJsonLayer.on('click', () => {
                  setSelectedPile(pile);
                  mapInstance.current.flyTo([pile.lat, pile.lng], 16, { duration: 1.0 });
              });
              polygonsGroupRef.current.addLayer(geoJsonLayer);
          }
 
          // Draw the Centroid Marker
          const staggeredDelay = (index * 0.08).toFixed(2);
          const htmlContent = `
            <div class="radar-wrapper" style="animation-delay: ${staggeredDelay}s; z-index: 1000;">
              <div class="radar-pulse" style="border-color:${color};"></div>
              <div class="radar-core" style="background-color:${color}; box-shadow: 0 0 15px ${color}; border-radius: 2px; transform: rotate(45deg);"></div>
            </div>
          `;
 
          const icon = L.divIcon({ className: 'custom-radar-marker', html: htmlContent, iconSize: [24, 24] });
          const marker = L.marker([pile.lat, pile.lng], { icon });
          marker.on('click', () => { setSelectedPile(pile); mapInstance.current.flyTo([pile.lat, pile.lng], 16, { duration: 1.0 }); });
          markersGroupRef.current.addLayer(marker);
      });
 
      setInventoryMetrics({
          total: stockpiles.length,
          filtered: filteredPiles.length,
          mass: (totalMass / 1000).toFixed(1) + 'k',
          value: '$' + (totalValue / 1000000).toFixed(1) + 'M',
          atRisk
      });
 
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stockpiles, filteredPiles, filteredIds, aiWeights, colorMode]);
 
  const handleSearch = async (e) => {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    try {
      const res = await fetch(`https://nominatim.openstreetmap.org/search?format=json&q=${encodeURIComponent(searchQuery)}`);
      const data = await res.json();
      if (data && data.length > 0) {
        const location = data[0];
        setLocalLat(parseFloat(location.lat));
        setLocalLng(parseFloat(location.lon));
        if (mapInstance.current) mapInstance.current.flyTo([parseFloat(location.lat), parseFloat(location.lon)], 14, { duration: 2.5 });
      }
    } catch (err) { console.error("Search error:", err); }
  };
 
  const triggerAutoScan = async () => {
    setIsScanning(true); setScanStep(0); setSelectedPile(null); setInventoryMetrics(null); setAiSummary(""); setShowDataView(false); setErrorMessage(""); setStockpiles([]);
    if (markersGroupRef.current) markersGroupRef.current.clearLayers();
    if (polygonsGroupRef.current) polygonsGroupRef.current.clearLayers();
 
    const stepInterval = setInterval(() => { setScanStep(prev => (prev < SCAN_STEPS.length - 1 ? prev + 1 : prev)); }, 1800);
 
    try {
        const response = await fetch('http://localhost:5004/api/stockpile_intelligence', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ lat: localLat, lng: localLng, oreType: oreFilter })
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.message || "Failed to analyze area");
 
        clearInterval(stepInterval); setScanStep(SCAN_STEPS.length);
        setStockpiles(data.stockpiles || []);
        if (data.stockpiles.length === 0) setErrorMessage("No stockpiles detected in this 2km radius.");
        setAiSummary(data.ai_summary || "Auto-detection scan complete.");
    } catch (err) {
        clearInterval(stepInterval); setErrorMessage(err.message || "Connection to Volumetric Engine Failed.");
    } finally { setTimeout(() => setIsScanning(false), 500); }
  };
 
  return (
    <div className="flex h-screen bg-black text-white font-sans overflow-hidden relative">
      <style>{`
        .custom-scrollbar::-webkit-scrollbar { width: 6px; height: 6px; }
        .custom-scrollbar::-webkit-scrollbar-thumb { background: #3f3f46; border-radius: 4px; }
        .table-row:hover td { background-color: rgba(245, 158, 11, 0.1); }
        .blinking-cursor::after { content: '|'; animation: blink 1s step-end infinite; }
        @keyframes blink { 0%, 100% { opacity: 1; } 50% { opacity: 0; } }
 
        .radar-wrapper { position: relative; width: 24px; height: 24px; display: flex; align-items: center; justify-content: center; opacity: 0; transform: scale(0); animation: mapPop 0.5s cubic-bezier(0.175, 0.885, 0.32, 1.275) forwards; }
        .radar-core { width: 14px; height: 14px; position: relative; z-index: 2; transition: 0.2s; cursor: pointer; }
        .radar-pulse { position: absolute; width: 100%; height: 100%; border: 2px solid; animation: radarPulse 2s infinite; z-index: 1; transform: rotate(45deg); }
        .radar-wrapper:hover .radar-core { transform: scale(1.3) rotate(45deg); }
 
        @keyframes mapPop { 0% { opacity: 0; transform: scale(0); } 70% { transform: scale(1.3); } 100% { opacity: 1; transform: scale(1); } }
        @keyframes radarPulse { 0% { transform: scale(0.8) rotate(45deg); opacity: 0.8; } 100% { transform: scale(2.5) rotate(45deg); opacity: 0; } }
        @keyframes modalEnter { from { opacity: 0; transform: translate(-50%, -45%) scale(0.95); } to { opacity: 1; transform: translate(-50%, -50%) scale(1); } }
        .animate-modal { animation: modalEnter 0.3s cubic-bezier(0.175, 0.885, 0.32, 1.275) forwards; }
 
        .global-scanner-line {
            position: absolute; top: 0; left: 0; width: 100%; height: 100%;
            background: linear-gradient(to bottom, rgba(245,158,11,0) 0%, rgba(245,158,11,0.15) 50%, rgba(245,158,11,0) 100%);
            background-size: 100% 20%; background-repeat: no-repeat;
            animation: scan-sweep 3s infinite linear; pointer-events: none; z-index: 400;
        }
        @keyframes scan-sweep { 0% { background-position: 0 -100%; } 100% { background-position: 0 500%; } }
 
        .radar-grid-overlay {
            position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%);
            width: 80vh; height: 80vh; border-radius: 50%;
            border: 1px solid rgba(245,158,11,0.2); box-shadow: 0 0 100px rgba(245,158,11,0.1) inset;
            animation: pulse-ring 2s infinite cubic-bezier(0.215, 0.61, 0.355, 1); pointer-events: none; z-index: 399;
        }
        @keyframes pulse-ring { 0% { transform: translate(-50%, -50%) scale(0.5); opacity: 0; } 50% { opacity: 1; } 100% { transform: translate(-50%, -50%) scale(1.5); opacity: 0; } }
      `}</style>
 
      <div className="fixed top-[-10%] left-[-5%] w-[500px] h-[500px] bg-amber-600/10 rounded-full blur-[150px] pointer-events-none z-0"></div>
      <div className="fixed bottom-[-10%] right-[-5%] w-[600px] h-[600px] bg-orange-600/10 rounded-full blur-[150px] pointer-events-none z-0"></div>
 
      <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-[1000]">
        <div className="p-6 border-b border-white/10 flex justify-center">
          <img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} />
        </div>
        <nav className="flex-1 p-4 space-y-2">
          <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><LayoutDashboard size={20} /> Portfolio</Link>
          <Link to="/stockpile" className="flex items-center gap-3 p-3 rounded-xl bg-amber-600 text-black font-bold shadow-lg shadow-amber-900/20"><Mountain size={20} /> Inventory Monitor</Link>
          <Link to="/carbon" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Globe size={20} /> Sustainability & ESG</Link>
          <Link to="/real-estate" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Building2 size={20} /> Commercial Land Hub</Link>
        </nav>
      </aside>
 
      <main className="lg:ml-64 page-main flex-1 relative h-screen overflow-hidden">
        <div ref={mapRef} className="w-full h-full z-0"></div>
 
        {isScanning && (
            <>
                <div className="global-scanner-line"></div>
                <div className="radar-grid-overlay"></div>
            </>
        )}
 
        {errorMessage && (
          <div className="absolute top-4 left-1/2 transform -translate-x-1/2 z-[500] bg-red-600/90 text-white px-6 py-3 rounded-xl shadow-2xl flex items-center gap-3">
            <X size={18} />
            <span className="font-medium">{errorMessage}</span>
            <button onClick={() => setErrorMessage("")} className="ml-auto text-xs underline">Dismiss</button>
          </div>
        )}
 
        {/* TOP CONTROLS */}
        <div className="absolute top-4 left-4 right-4 z-[400] flex justify-between items-start pointer-events-none">
 
            <div className="flex flex-col gap-2 w-full max-w-4xl pointer-events-auto">
                <div className="flex gap-2 w-full">
                    <form onSubmit={handleSearch} className="flex-1 flex items-center bg-black/90 backdrop-blur border border-gray-800 rounded-lg p-2 shadow-2xl transition focus-within:border-amber-500">
                        <Search size={18} className="text-gray-500 mx-2" />
                        <input type="text" value={searchQuery} onChange={e => setSearchQuery(e.target.value)} placeholder="Search Region to Scan (e.g., Pilbara, Australia)..." className="bg-transparent text-white outline-none w-full text-sm font-mono"/>
                    </form>
                    <button onClick={triggerAutoScan} disabled={isScanning} className={`px-6 rounded-lg font-black text-sm uppercase tracking-widest flex items-center shadow-[0_0_15px_rgba(245,158,11,0.3)] transition-all ${isScanning ? 'bg-amber-900 text-amber-500 cursor-not-allowed border border-amber-500/50' : 'bg-amber-600 hover:bg-amber-500 text-black'}`}>
                        {isScanning ? <Activity className="animate-spin mr-2" size={16}/> : <Target className="mr-2" size={16}/>}
                        {isScanning ? 'Running Auto-Detection...' : 'Run AI Detection'}
                    </button>
                </div>
 
                <div className="flex items-center flex-wrap gap-3 bg-black/90 backdrop-blur border border-gray-800 rounded-lg p-2 px-4 shadow-2xl">
                    <Filter size={14} className="text-amber-500" />
 
                    <div className="flex items-center gap-2 border-r border-gray-700 pr-3">
                        <span className="text-[10px] font-bold text-gray-400 uppercase">Target Ore:</span>
                        <select value={oreFilter} onChange={e => setOreFilter(e.target.value)} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded outline-none font-bold cursor-pointer">
                            <option value="Iron Ore">Iron Ore</option>
                            <option value="Bauxite">Bauxite</option>
                            <option value="Copper Concentrate">Copper Concentrate</option>
                            <option value="Waste/Tailings">Waste/Tailings</option>
                        </select>
                    </div>
 
                    <div className="flex items-center gap-1 border-r border-gray-700 pr-3">
                        <span className="text-[10px] font-bold text-gray-400 uppercase">Min Mass:</span>
                        <input type="number" value={minMass} onChange={e => setMinMass(Number(e.target.value))} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded w-20 text-center outline-none"/>
                        <span className="text-[10px] text-gray-500">Tons</span>
                    </div>
 
                    <div className="ml-auto flex items-center gap-2">
                        <span className="text-[10px] font-bold text-emerald-400 border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 rounded">SYSTEM AUTO-DRAW ENABLED</span>
                    </div>
                </div>
 
                {/* AI INTERACTIVE PARAMETER CONTROLS */}
                {stockpiles.length > 0 && (
                    <div className="flex items-center gap-4 bg-gray-900/90 p-3 rounded-xl border border-gray-700 mt-2 backdrop-blur-md w-full shadow-2xl pointer-events-auto">
                        <span className="text-[10px] font-bold text-gray-400 uppercase tracking-widest flex items-center">
                            <Sliders size={14} className="mr-1 text-purple-400"/> AI Metric Weights
                        </span>
 
                        <div className="flex items-center gap-2 flex-1">
                            <span className="text-[10px] text-amber-400 font-bold w-16">Volume</span>
                            <input type="range" min="0" max="10" value={aiWeights.volume} onChange={e => setAiWeights({...aiWeights, volume: parseInt(e.target.value)})} className="w-full accent-amber-500" />
                        </div>
 
                        <div className="flex items-center gap-2 flex-1 border-l border-gray-800 pl-4">
                            <span className="text-[10px] text-emerald-400 font-bold w-16">Grade</span>
                            <input type="range" min="0" max="10" value={aiWeights.grade} onChange={e => setAiWeights({...aiWeights, grade: parseInt(e.target.value)})} className="w-full accent-emerald-500" />
                        </div>
 
                        <div className="flex items-center gap-2 flex-1 border-l border-gray-800 pl-4">
                            <span className="text-[10px] text-red-400 font-bold w-16">Risk</span>
                            <input type="range" min="0" max="10" value={aiWeights.risk} onChange={e => setAiWeights({...aiWeights, risk: parseInt(e.target.value)})} className="w-full accent-red-500" />
                        </div>
 
                        <div className="flex items-center gap-2 border-l border-gray-700 pl-4 ml-2">
                            <span className="text-[10px] font-bold text-gray-400 uppercase mr-1">Display:</span>
                            <button onClick={() => setColorMode('quality')} className={`text-[10px] font-bold px-2 py-1 rounded transition ${colorMode === 'quality' ? 'bg-amber-600 text-black' : 'text-gray-500 hover:text-white'}`}>Quality</button>
                            <button onClick={() => setColorMode('risk')} className={`text-[10px] font-bold px-2 py-1 rounded transition ${colorMode === 'risk' ? 'bg-red-600 text-white' : 'text-gray-500 hover:text-white'}`}>Risk Level</button>
                        </div>
                    </div>
                )}
            </div>
 
            <div className="flex flex-col gap-2 items-end pointer-events-auto relative">
                <div className="flex gap-2">
                    <button onClick={() => setShowMethodologyModal(true)} className="bg-amber-900/30 hover:bg-amber-900/60 backdrop-blur border border-amber-500/50 p-3 rounded-xl transition shadow-xl text-amber-400 flex items-center justify-center" title="Scientific Methodology">
                        <Info size={20} />
                    </button>
 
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
                                        onClick={() => {
                                            if (engine.path) navigate(engine.path);
                                            setFeaturesMenuOpen(false);
                                        }}
                                        className={`text-left px-4 py-4 hover:bg-gray-800 flex items-center gap-4 transition ${idx > 0 ? 'border-t border-gray-800' : ''} ${engine.id === 'STOCKPILE' ? 'bg-gray-800' : ''}`}
                                    >
                                        <div className={`${engine.bg} p-2.5 rounded-lg ${engine.color} text-lg w-10 h-10 flex items-center justify-center`}>{engine.icon}</div>
                                        <div>
                                            <div className="font-bold text-white text-sm">{engine.title}</div>
                                            <div className="text-xs text-gray-500 mt-0.5">{engine.sub}</div>
                                        </div>
                                    </button>
                                ))}
                            </div>
                        )}
                    </div>
                </div>
 
                <div className="flex bg-black/90 backdrop-blur border border-gray-800 p-1 rounded-lg shadow-xl mt-2">
                    <button onClick={() => setMapLayerType('dark')} className={`px-4 py-2 text-xs font-bold rounded ${mapLayerType === 'dark' ? 'bg-gray-800 text-white' : 'text-gray-500'}`}>Dark Grid</button>
                    <button onClick={() => setMapLayerType('satellite')} className={`px-4 py-2 text-xs font-bold rounded flex items-center ${mapLayerType === 'satellite' ? 'bg-amber-900/50 text-amber-400' : 'text-gray-500'}`}><Layers size={14} className="mr-2"/> Satellite</button>
                </div>
            </div>
        </div>
 
        {/* METHODOLOGY MODAL */}
        {showMethodologyModal && (
            <div className="fixed inset-0 z-[3000] bg-black/90 backdrop-blur-sm flex items-center justify-center animate-in fade-in duration-200">
                <div className="bg-gray-900 border border-gray-700 rounded-2xl p-8 w-full max-w-2xl shadow-2xl relative max-h-[90vh] overflow-y-auto custom-scrollbar">
                    <button onClick={() => setShowMethodologyModal(false)} className="absolute top-4 right-4 text-gray-400 hover:text-white transition"><X size={24}/></button>
                    <h2 className="text-2xl font-black text-white mb-2 flex items-center"><Mountain className="mr-3 text-amber-500"/> Auto-Detection Methodology</h2>
                    <p className="text-gray-400 text-sm mb-6 pb-4 border-b border-gray-800">Geomatic segmentation and 3D volumetric proxies derived from Satellite Imagery.</p>
 
                    <div className="space-y-6 text-sm text-gray-300">
                        <div>
                            <h3 className="font-bold text-amber-400 mb-1">Tier 1: Geomatic Masking</h3>
                            <p>We process a 2km radius using <strong>Sentinel-2 (NDVI)</strong> to filter out vegetation and <strong>USGS SRTM DEM</strong> to detect unnatural topographical slopes. This isolates exact pixels that represent industrial stockpiles or pits.</p>
                        </div>
                        <div>
                            <h3 className="font-bold text-amber-400 mb-1">Tier 2: Vectorization & Area Math</h3>
                            <p>The engine converts those pixels into precise GeoJSON polygons. We calculate the exact Area ($m^2$) of the bounding shape directly from the Earth Engine feature count.</p>
                        </div>
                        <div>
                            <h3 className="font-bold text-amber-400 mb-1">Tier 3: Conical Physics & Value</h3>
                            <p>Using the specific <em>Angle of Repose</em> for the selected commodity (e.g., 35° for Iron Ore), we calculate the geometrical Height and Cone Volume. Volume is then multiplied by bulk density (t/m³) to establish the physical Mass and USD Valuation.</p>
                        </div>
                    </div>
                </div>
            </div>
        )}
 
        {/* DYNAMIC LEGEND BASED ON COLOR MODE */}
        {!isScanning && (
            <div className="absolute bottom-[30px] right-[50px] bg-black/80 backdrop-blur border border-gray-800 p-4 rounded-xl pointer-events-auto z-[400] shadow-lg flex flex-col gap-3">
                <span className="text-[10px] font-bold text-gray-500 uppercase tracking-widest border-b border-gray-800 pb-2">Map Legend (Click to Toggle)</span>
 
                {colorMode === 'quality' ? (
                    <>
                        <div className="flex items-center gap-2 cursor-pointer">
                            <div className="w-3 h-3 bg-emerald-500 transform rotate-45"></div><span className="text-xs font-mono text-gray-300 select-none">High Grade (HG)</span>
                        </div>
                        <div className="flex items-center gap-2 cursor-pointer">
                            <div className="w-3 h-3 bg-amber-500 transform rotate-45"></div><span className="text-xs font-mono text-gray-300 select-none">Low Grade / ROM</span>
                        </div>
                        <div className="flex items-center gap-2 cursor-pointer">
                            <div className="w-3 h-3 bg-gray-500 transform rotate-45"></div><span className="text-xs font-mono text-gray-300 select-none">Waste / Tailings</span>
                        </div>
                    </>
                ) : (
                    <>
                        <div className="flex items-center gap-2">
                            <div className="w-3 h-3 bg-red-500 transform rotate-45"></div><span className="text-xs font-mono text-gray-300 select-none">High Risk</span>
                        </div>
                        <div className="flex items-center gap-2">
                            <div className="w-3 h-3 bg-amber-500 transform rotate-45"></div><span className="text-xs font-mono text-gray-300 select-none">Moderate Risk</span>
                        </div>
                        <div className="flex items-center gap-2">
                            <div className="w-3 h-3 bg-blue-500 transform rotate-45"></div><span className="text-xs font-mono text-gray-300 select-none">Stable</span>
                        </div>
                    </>
                )}
            </div>
        )}
 
        {isScanning && (
            <div className="absolute bottom-10 left-1/2 transform -translate-x-1/2 bg-black/95 backdrop-blur-xl border border-amber-500/30 p-5 rounded-xl shadow-[0_0_50px_rgba(245,158,11,0.1)] z-[1000] w-[500px] font-mono">
               <div className="flex items-center text-amber-500 mb-3 font-bold uppercase tracking-widest border-b border-gray-800 pb-3 text-xs">
                  <Terminal className="mr-3" size={16} /> Scanning Stockpile Profiles
               </div>
               <div className="space-y-2 mt-2">
                 {SCAN_STEPS.slice(0, scanStep + 1).map((step, idx) => (
                    <div key={idx} className={`flex items-start text-xs ${idx === scanStep ? 'text-white' : 'text-gray-600'}`}>
                      <span className={`mr-3 ${idx === scanStep ? 'text-amber-500' : 'text-amber-900'}`}>{idx === scanStep ? '>' : '✓'}</span>
                      <span className={idx === scanStep ? 'blinking-cursor' : ''}>{step}</span>
                    </div>
                 ))}
               </div>
            </div>
        )}
 
        {inventoryMetrics && !showDataView && !selectedPile && !isScanning && (
            <div className="absolute bottom-8 left-4 z-[400] w-[500px] bg-black/95 backdrop-blur-xl border border-gray-800 p-6 rounded-xl shadow-2xl pointer-events-auto">
                <div className="flex justify-between items-start mb-4">
                    <h3 className="font-black uppercase tracking-widest flex items-center text-amber-400"><Cpu size={18} className="mr-2"/> Inventory Summary</h3>
                    <button onClick={() => setShowDataView(true)} className="flex items-center text-xs bg-gray-800 hover:bg-gray-700 px-3 py-1.5 rounded font-bold transition"><List size={14} className="mr-1"/> View Ledger</button>
                </div>
                <div className="grid grid-cols-3 gap-3 mb-4">
                    <div className="bg-gray-900/50 border border-gray-800 p-3 rounded text-center">
                        <span className="block text-[10px] text-gray-500 uppercase font-bold">Calculated Piles</span>
                        <span className="text-xl font-black">{inventoryMetrics.total}</span>
                    </div>
                    <div className="bg-gray-900/50 border border-gray-800 p-3 rounded text-center">
                        <span className="block text-[10px] text-gray-500 uppercase font-bold">Total Mass</span>
                        <span className="text-xl font-black text-amber-400">{inventoryMetrics.mass}</span>
                    </div>
                    <div className="bg-red-900/20 border border-red-900 p-3 rounded text-center flex flex-col justify-center">
                        <span className="block text-[10px] text-red-400 uppercase font-bold">Risk Alerts</span>
                        <span className="text-xl font-black text-red-400 mt-1">{inventoryMetrics.atRisk}</span>
                    </div>
                </div>
                <div className="border-t border-gray-800 pt-4 max-h-32 overflow-y-auto custom-scrollbar">
                    <p className={`text-xs text-amber-400/90 font-mono leading-relaxed ${displayedSummary !== aiSummary ? 'blinking-cursor' : ''}`}>
                        {displayedSummary}
                        {displayedSummary === aiSummary && aiSummary.length > 0 && (
                            <sup onClick={() => setShowMethodologyModal(true)} className="ml-1 text-blue-400 font-bold cursor-pointer hover:underline hover:text-blue-300 pointer-events-auto select-none">[1]</sup>
                        )}
                    </p>
                </div>
            </div>
        )}
 
        {/* SPECIFIC PILE MODAL */}
        {selectedPile && !showDataView && !isScanning && (
            <div className="absolute top-1/2 left-1/2 z-[2000] w-[500px] bg-[#0a0a0a]/95 backdrop-blur-2xl border border-gray-700 rounded-2xl shadow-[0_0_50px_rgba(0,0,0,0.8)] flex flex-col animate-modal overflow-hidden">
 
                <div className="h-40 w-full relative bg-gray-900 border-b border-gray-800 flex items-center justify-center overflow-hidden">
                    <div className="absolute inset-0 opacity-40 bg-[url('https://upload.wikimedia.org/wikipedia/commons/thumb/c/c5/Bingham_Canyon_Mine_1.jpg/1024px-Bingham_Canyon_Mine_1.jpg')] bg-cover bg-center mix-blend-luminosity"></div>
                    <button onClick={() => setSelectedPile(null)} className="absolute top-4 right-4 z-10 text-gray-400 hover:text-white transition bg-black/50 backdrop-blur p-1.5 rounded-full border border-gray-600"><X size={16}/></button>
 
                    <div className="absolute bottom-4 left-4 z-10 flex items-center gap-2">
                        <div className="bg-black/60 backdrop-blur px-3 py-1.5 rounded-lg border border-gray-700 flex items-center gap-1.5">
                            <Target size={10} className="text-gray-400"/>
                            <span className="text-[10px] font-mono text-gray-300">{(selectedPile.lat || 0).toFixed(5)}, {(selectedPile.lng || 0).toFixed(5)}</span>
                        </div>
                    </div>
                </div>
 
                <div className="p-5 space-y-5">
                    <div className="flex justify-between items-start -mt-2">
                        <h2 className="text-lg font-black text-white truncate font-mono">{selectedPile.id}</h2>
                        {selectedPile.ai_priority_score !== undefined && (
                            <div className="bg-purple-900/30 border border-purple-500/50 px-2 py-1 rounded text-[10px] font-black text-purple-400 uppercase tracking-widest">
                                AI Priority: {selectedPile.ai_priority_score}%
                            </div>
                        )}
                    </div>
 
                    <div className="grid grid-cols-2 gap-4">
                        <div className="bg-gray-900/80 border border-gray-800 p-4 rounded-xl flex flex-col justify-center">
                            <span className="text-[10px] text-gray-500 font-bold uppercase tracking-widest block mb-1">Est. Mass</span>
                            <span className="text-2xl font-black text-white">{selectedPile.volumetrics.mass_tons.toLocaleString()} <span className="text-sm text-gray-500">T</span></span>
                            <span className="text-[10px] font-mono text-gray-400 mt-2 block truncate">Vol: {selectedPile.volumetrics.volume_m3.toLocaleString()} m³</span>
                        </div>
                        <div className="bg-emerald-900/20 border border-emerald-500/30 p-4 rounded-xl flex flex-col justify-center relative overflow-hidden">
                            <div className="absolute top-0 right-0 w-16 h-16 bg-emerald-500/10 blur-xl rounded-full"></div>
                            <span className="text-[10px] text-emerald-500 font-bold uppercase tracking-widest flex items-center mb-1"><DollarSign size={12} className="mr-1"/> Inventory Value</span>
                            <span className="text-2xl font-black text-emerald-400 font-mono shadow-sm">${selectedPile.financials.est_value_usd.toLocaleString()}</span>
                            <span className="text-[10px] font-bold text-emerald-500/70 mt-2 block">{selectedPile.ore_type}</span>
                        </div>
                    </div>
 
                    <div className="bg-black/50 border border-gray-800 p-4 rounded-xl space-y-4">
                        <div>
                            <div className="flex justify-between text-[10px] font-bold uppercase tracking-widest text-gray-400 mb-1">
                                <span>Moisture Proxy (NDMI)</span>
                                <span className="text-blue-400 font-mono">{selectedPile.ageing.moisture_percent}%</span>
                            </div>
                            <div className="w-full bg-gray-800 rounded-full h-1.5">
                                <div className="bg-blue-500 h-1.5 rounded-full" style={{ width: `${Math.min((selectedPile.ageing.moisture_percent / 15) * 100, 100)}%` }}></div>
                            </div>
                        </div>
                    </div>
 
                    <div className="grid grid-cols-2 gap-3">
                        <div className="bg-gray-900 border border-gray-800 p-3 rounded-lg flex items-center justify-between">
                            <span className="text-[9px] text-gray-500 font-bold uppercase tracking-widest">Est Area</span>
                            <span className="text-[9px] font-black text-white">{selectedPile.volumetrics.area_m2.toLocaleString()} m²</span>
                        </div>
                        <div className="bg-gray-900 border border-gray-800 p-3 rounded-lg flex items-center justify-between">
                            <span className="text-[9px] text-gray-500 font-bold uppercase tracking-widest">Est Height</span>
                            <span className="text-[9px] font-black text-white">{selectedPile.volumetrics.est_height_m} m</span>
                        </div>
                    </div>
 
                    {selectedPile.risk_flags[0] !== "Stable" && (
                        <div className="bg-red-900/20 border border-red-500/30 p-3 rounded-lg flex items-center mt-2">
                            <AlertTriangle size={14} className="text-red-500 mr-2"/>
                            <span className="text-[10px] font-bold text-red-400 uppercase tracking-widest">{selectedPile.risk_flags.join(" | ")}</span>
                        </div>
                    )}
                </div>
            </div>
        )}
      </main>
 
      {/* ---------------- FULL DATA TABLE & CHARTS OVERLAY ---------------- */}
      {showDataView && (
          <div className="fixed inset-0 lg:ml-64 page-main z-[1000] bg-black/95 backdrop-blur-xl flex flex-col p-8 animate-in slide-in-from-bottom duration-500">
              <div className="flex justify-between items-center border-b border-gray-800 pb-4 mb-6">
                  <div>
                      <h2 className="text-3xl font-black uppercase tracking-widest flex items-center"><Box className="mr-3 text-amber-500"/> Inventory Ledger</h2>
                      <p className="text-gray-500 font-mono text-sm mt-1">{stockpiles.length} Auto-Detected Piles Extracted</p>
                  </div>
                  <button onClick={() => setShowDataView(false)} className="bg-gray-800 hover:bg-gray-700 px-4 py-2 rounded font-bold text-sm flex items-center transition">
                      <X size={16} className="mr-2"/> Close View
                  </button>
              </div>
 
              <div className="flex-1 overflow-auto border border-gray-800 rounded-xl custom-scrollbar">
                  <table className="w-full text-left text-sm whitespace-nowrap">
                      <thead className="bg-gray-900 text-gray-400 sticky top-0 uppercase tracking-wider text-[10px] z-10">
                          <tr>
                              <th className="p-4 font-bold">Asset ID</th>
                              <th className="p-4 font-bold">Commodity</th>
                              <th className="p-4 font-bold">Volume (m³)</th>
                              <th className="p-4 font-bold">Mass (T)</th>
                              <th className="p-4 font-bold">Est. Value</th>
                              <th className="p-4 font-bold">Moisture</th>
                              <th className="p-4 font-bold">Risk Flags</th>
                          </tr>
                      </thead>
                      <tbody className="divide-y divide-gray-800 bg-[#050505]">
                          {stockpiles.map((pile, idx) => {
                              const isMatch = filteredIds.has(pile.id);
                              return (
                                  <tr key={idx} className={`table-row transition hover:bg-gray-900/50 cursor-pointer ${isMatch ? '' : 'opacity-40 grayscale'}`} onClick={() => { setSelectedPile(pile); setShowDataView(false); mapInstance.current.flyTo([pile.lat, pile.lng], 16, {duration: 1.0}); }}>
                                      <td className="p-4 font-mono text-xs text-gray-300">{pile.id}</td>
                                      <td className="p-4 font-bold text-amber-400">{pile.ore_type}</td>
                                      <td className="p-4 font-mono">{pile.volumetrics.volume_m3.toLocaleString()}</td>
                                      <td className="p-4 font-black text-white font-mono">{pile.volumetrics.mass_tons.toLocaleString()} T</td>
                                      <td className="p-4 text-emerald-400 font-mono font-bold">${pile.financials.est_value_usd.toLocaleString()}</td>
                                      <td className="p-4 text-blue-400 font-mono">{pile.ageing.moisture_percent}%</td>
                                      <td className="p-4">
                                          {pile.risk_flags[0] !== "Stable" ? (
                                            <span className="text-red-400 text-[10px] font-bold uppercase tracking-widest">{pile.risk_flags.join(', ')}</span>
                                          ) : (
                                            <span className="text-gray-500 text-[10px] font-bold uppercase tracking-widest">Stable</span>
                                          )}
                                      </td>
                                  </tr>
                              );
                          })}
                      </tbody>
                  </table>
              </div>
          </div>
      )}
    </div>
  );
}