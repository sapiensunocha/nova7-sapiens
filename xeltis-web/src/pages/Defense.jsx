import React, { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  LayoutGrid, ShieldAlert, Radar, AlertTriangle, Target, Crosshair,
  Radio, Eye, ShieldCheck, Cpu, Database, Search, Bell, Ship, Users, Bomb, Rocket, Activity
} from 'lucide-react';
import AppSidebar from '../components/AppSidebar';

// ===================================================================
// TYPEWRITER COMPONENT (Tactical Briefing Animation)
// ===================================================================
const TypewriterHTML = ({ html, speed = 15, className = '' }) => {
  const [displayedHtml, setDisplayedHtml] = useState('');
  
  useEffect(() => {
    if (!html) return;
    setDisplayedHtml('');
    let i = 0;
    let currentHtml = '';
    
    const type = () => {
      if (i >= html.length) return;
      let char = html[i];
      
      if (char === '<') {
        let tag = '';
        while (html[i] !== '>' && i < html.length) {
          tag += html[i];
          i++;
        }
        tag += '>';
        currentHtml += tag;
        setDisplayedHtml(currentHtml);
        i++;
        setTimeout(type, 0);
      } else {
        currentHtml += char;
        setDisplayedHtml(currentHtml);
        i++;
        setTimeout(type, speed);
      }
    };
    type();
  }, [html, speed]);

  return <div className={`prose-defense leading-relaxed ${className}`} dangerouslySetInnerHTML={{ __html: displayedHtml }} />;
};

// ===================================================================
// CONSTANTS
// ===================================================================
const XELTIS_ENGINES = [
  { id: 'GOLD',        path: '/map',          icon: '💰', title: 'Mining Intelligence',    sub: 'Mineral targeting & JORC',        color: 'text-yellow-500',  bg: 'bg-yellow-500/20' },
  { id: 'EARTH',       path: '/earth-intel',  icon: '🌌', title: 'Earth Intelligence',     sub: 'Omni-sector satellite analysis',  color: 'text-blue-500',    bg: 'bg-blue-500/20' },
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

export default function Defense() {
  const navigate = useNavigate();
  
  // Dashboard States
  const [lat, setLat] = useState(0);
  const [lng, setLng] = useState(0);
  const [coordsInput, setCoordsInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [analysisMode, setAnalysisMode] = useState('point'); 
  const [targetType, setTargetType] = useState('bunker');
  
  // Temporal States (For Deep Dives)
  const today = new Date().toISOString().split('T')[0];
  const lastMonth = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString().split('T')[0];
  const [startDate, setStartDate] = useState(lastMonth);
  const [endDate, setEndDate] = useState(today);
  
  const [isScanning, setIsScanning] = useState(false);
  const [intelData, setIntelData] = useState(null);
  const [deepDiveData, setDeepDiveData] = useState(null);
  
  // UI States
  const [featuresMenuOpen, setFeaturesMenuOpen] = useState(false);
  const [scanStatus, setScanStatus] = useState('IDLE');

  // Refs
  const mapRef = useRef(null);
  const mapInstance = useRef(null);
  const drawnItemsRef = useRef(null);
  const searchBoundaryRef = useRef(null);

  // 1. Initialize Map & Draw Tools
  useEffect(() => {
    if (mapRef.current && window.L && !mapInstance.current) {
      // Default strategic view
      mapInstance.current = window.L.map(mapRef.current).setView([48.8566, 2.3522], 3);
      
      window.L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', { 
          maxZoom: 19,
          attribution: 'Xeltis Tactical GEOINT'
      }).addTo(mapInstance.current);

      drawnItemsRef.current = new window.L.FeatureGroup();
      mapInstance.current.addLayer(drawnItemsRef.current);

      if (window.L.Control.Draw) {
        const drawControl = new window.L.Control.Draw({
          edit: { featureGroup: drawnItemsRef.current },
          draw: { polygon: true, rectangle: true, circle: false, marker: false, polyline: false, circlemarker: false }
        });
        mapInstance.current.addControl(drawControl);
        
        mapInstance.current.on(window.L.Draw.Event.CREATED, function (e) {
          drawnItemsRef.current.clearLayers();
          drawnItemsRef.current.addLayer(e.layer);
          
          const center = e.layer.getBounds().getCenter();
          setLat(center.lat); 
          setLng(center.lng);
          setCoordsInput(`${center.lat.toFixed(5)}, ${center.lng.toFixed(5)}`);
          setAnalysisMode('draw');
        });
      }

      // Map Click logic
      mapInstance.current.on('click', e => {
        if (analysisMode !== 'draw') {
          setLat(e.latlng.lat); 
          setLng(e.latlng.lng);
          setCoordsInput(`${e.latlng.lat.toFixed(5)}, ${e.latlng.lng.toFixed(5)}`);
        }
      });
    }
  }, [analysisMode]);

  // Update marker when lat/lng change
  useEffect(() => {
    if (mapInstance.current && lat !== 0 && analysisMode !== 'draw') {
      mapInstance.current.flyTo([lat, lng], 12);
      
      mapInstance.current.eachLayer((layer) => {
        if (layer instanceof window.L.Marker) mapInstance.current.removeLayer(layer);
      });
      
      const targetIcon = window.L.divIcon({
        className: 'tactical-target-pin',
        html: `
          <div style="position:relative; display:flex; align-items:center; justify-content:center;">
            <div style="position:absolute; width:40px; height:40px; border:1px solid #ef4444; border-radius:50%; animation: ping 2s infinite;"></div>
            <div style="width:12px; height:12px; background-color:#ef4444; border:2px solid white; transform: rotate(45deg);"></div>
          </div>
          <style>@keyframes ping { 0% { transform: scale(0.5); opacity: 1; } 100% { transform: scale(1.5); opacity: 0; } }</style>
        `,
        iconSize: [40, 40], iconAnchor: [20, 20]
      });
      
      window.L.marker([lat, lng], {icon: targetIcon}).addTo(mapInstance.current);
    }
  }, [lat, lng, analysisMode]);

  const handleCoordsChange = (e) => {
    const val = e.target.value;
    setCoordsInput(val);
    setAnalysisMode('manual');
    const parts = val.split(',');
    if (parts.length === 2) {
      const parsedLat = parseFloat(parts[0].trim());
      const parsedLng = parseFloat(parts[1].trim());
      if (!isNaN(parsedLat) && !isNaN(parsedLng)) {
        setLat(parsedLat);
        setLng(parsedLng);
      }
    }
  };

  const handleSearch = async (e) => {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    
    try {
      const res = await fetch(`https://nominatim.openstreetmap.org/search?format=json&q=${encodeURIComponent(searchQuery)}`);
      const data = await res.json();
      
      if (data && data.length > 0) {
        const location = data[0];
        const newLat = parseFloat(location.lat); 
        const newLng = parseFloat(location.lon);
        
        setLat(newLat); 
        setLng(newLng);
        setCoordsInput(`${newLat.toFixed(5)}, ${newLng.toFixed(5)}`);
        setAnalysisMode('point');

        if (searchBoundaryRef.current) mapInstance.current.removeLayer(searchBoundaryRef.current);
        if (drawnItemsRef.current) drawnItemsRef.current.clearLayers();

        mapInstance.current.flyTo([newLat, newLng], 12);

        if (location.boundingbox) {
          const bounds = [[location.boundingbox[0], location.boundingbox[2]], [location.boundingbox[1], location.boundingbox[3]]];
          searchBoundaryRef.current = window.L.rectangle(bounds, { color: "#ef4444", weight: 2, fillOpacity: 0.1, dashArray: "5, 5" }).addTo(mapInstance.current);
          mapInstance.current.fitBounds(bounds);
        }
      } else alert("Location not found. Please try a different query.");
    } catch (err) {
      console.error("Search API Error:", err);
      alert("Error searching for location."); 
    }
  };

  // 2. Fetch Data from Defense API (Port 5007)
  const runRecon = async () => {
    if (lat === 0) {
        alert("Please select target coordinates on the map.");
        return;
    }
    
    setIsScanning(true);
    setScanStatus('UPLINKING SENSORS...');
    setIntelData(null);
    setDeepDiveData(null);

    try {
      const response = await fetch('/api/recon', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ lat, lng, target: targetType })
      });
      
      const data = await response.json();
      
      if (data.error) {
          alert(`Defense Command Error: ${data.error}`);
          setScanStatus('IDLE');
      } else {
          setIntelData(data);
          setScanStatus('TARGET LOCK ACQUIRED');
      }
    } catch (err) {
      console.error("Recon Scan Error:", err);
      alert("Error reaching Defense Engine on Port 5007. Ensure defense_reporter.py is running.");
      setScanStatus('CONNECTION FAILED');
    } finally {
      setIsScanning(false);
    }
  };

  const runDeepDive = async (type) => {
    if (lat === 0) { alert("Select coordinates first."); return; }
    setScanStatus(`ANALYZING ${type.toUpperCase()} ANOMALIES...`);
    setDeepDiveData(null);
    
    try {
      const response = await fetch('/api/deep_recon', {
        method: 'POST', 
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ lat, lng, target: type, start_date: startDate, end_date: endDate })
      });
      const data = await response.json();
      
      if (data.error) {
          alert(`Deep Dive Error: ${data.error}`);
          setScanStatus('IDLE');
      } else {
          setDeepDiveData(data.deep_dive_report);
          setScanStatus('ANALYSIS COMPLETE');
      }
    } catch (err) { 
        console.error("Deep Dive Error:", err);
        setScanStatus('DEEP DIVE FAILED'); 
    }
  };

  const handleSentinelDeployment = () => {
    if (!intelData) {
        alert("Run a Recon Scan first to acquire a target.");
        return;
    }
    alert(`🛰️ High-Resolution Tasking Command sent to LEO Constellation for coordinates: [${lat.toFixed(4)}, ${lng.toFixed(4)}]. Time to target: 45 minutes.`);
  };

  const TacticalCard = ({ title, value, highlight = false }) => (
    <div className={`bg-black/60 border ${highlight ? 'border-red-500/50 shadow-[0_0_15px_rgba(239,68,68,0.2)]' : 'border-gray-800'} p-4 rounded-lg flex flex-col justify-center`}>
        <span className="text-gray-500 text-[10px] uppercase tracking-widest mb-1 font-bold">{title}</span>
        <span className={`text-sm font-mono ${highlight ? 'text-red-400 font-bold' : 'text-gray-300'}`}>
            {value !== undefined && value !== null ? value.toString() : 'N/A'}
        </span>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[#0a0a0a] text-white font-sans selection:bg-red-500 selection:text-white">
      <style>{`
        .backdrop-blur-3xl { backdrop-filter: blur(60px); }
        .backdrop-blur-2xl { backdrop-filter: blur(40px); }
        .custom-scrollbar::-webkit-scrollbar { width: 6px; }
        .custom-scrollbar::-webkit-scrollbar-track { background: #000; }
        .custom-scrollbar::-webkit-scrollbar-thumb { background: #ef4444; border-radius: 10px; } 
        
        .typing-cursor::after { content: '█'; animation: blink 1s step-start infinite; color: #ef4444; margin-left: 4px; }
        @keyframes blink { 50% { opacity: 0; } }
        
        input[type="date"]::-webkit-calendar-picker-indicator { filter: invert(1); cursor: pointer; opacity: 0.8; }
        
        .prose-defense h2 { color: #ef4444; font-size: 1.1rem; font-weight: 900; text-transform: uppercase; letter-spacing: 0.1em; margin-bottom: 0.5rem; }
        .prose-defense h3 { color: #3b82f6; font-size: 1rem; font-weight: 900; text-transform: uppercase; margin-top: 1rem; margin-bottom: 0.5rem; }
        .prose-defense p { color: #d1d5db; line-height: 1.6; font-size: 0.95rem; margin-bottom: 1rem; font-family: monospace; }
        .prose-defense ul { list-style-type: square; padding-left: 1.5rem; color: #9ca3af; font-family: monospace; }
        .prose-defense li { margin-bottom: 0.25rem; }
      `}</style>

      {/* Deep Red Tactical Ambient Glow */}
      <div className="fixed top-[-10%] left-[-5%] w-[600px] h-[600px] bg-red-600/10 rounded-full blur-[150px] pointer-events-none"></div>
      <div className="fixed bottom-[-10%] right-[-5%] w-[500px] h-[500px] bg-orange-600/5 rounded-full blur-[150px] pointer-events-none"></div>

      <AppSidebar active="map" />

      {/* --- MAIN DASHBOARD --- */}
      <main className="lg:ml-64 page-main p-8 w-full z-10 relative">
        <div className="max-w-7xl mx-auto bg-gray-900/40 backdrop-blur-2xl border border-gray-800 rounded-3xl p-8 shadow-2xl mt-4">
          
          {/* HEADER & APP SWITCHER */}
          <div className="flex flex-wrap items-center justify-between mb-8 pb-4 border-b border-gray-800">
            <div className="flex items-center gap-4">
                <ShieldAlert className="text-red-500" size={32} />
                <h1 className="text-3xl font-black text-white tracking-widest uppercase m-0">Sovereign Defense</h1>
                
                <div className="relative ml-2">
                    <button onClick={() => setFeaturesMenuOpen(!featuresMenuOpen)} className="p-2.5 bg-gray-800 border border-gray-700 rounded-lg text-gray-400 hover:text-white hover:bg-gray-700 transition" title="Switch Xeltis App">
                        <LayoutGrid size={20} />
                    </button>
                    {featuresMenuOpen && (
                        <div className="absolute top-full left-0 mt-3 w-80 bg-black border border-gray-800 rounded-xl shadow-2xl z-[999] overflow-hidden flex flex-col">
                            <div className="p-3 border-b border-gray-800 bg-gray-900"><span className="text-xs font-bold text-gray-500 uppercase tracking-widest">Xeltis Earth Engines</span></div>
                            {XELTIS_ENGINES.map((engine, idx) => (
                                <button key={engine.id} onClick={() => navigate(engine.path)} className={`text-left px-4 py-4 hover:bg-gray-900 flex items-center gap-4 transition ${idx > 0 ? 'border-t border-gray-800' : ''} ${engine.id === 'DEFENSE' ? 'bg-gray-900' : ''}`}>
                                    <div className={`${engine.bg} p-2.5 rounded-lg ${engine.color} text-lg w-10 h-10 flex items-center justify-center`}>{engine.icon}</div>
                                    <div><div className="font-bold text-white text-sm">{engine.title}</div><div className="text-xs text-gray-500 mt-0.5">{engine.sub}</div></div>
                                </button>
                            ))}
                        </div>
                    )}
                </div>
            </div>
            
            <div className="flex items-center gap-4">
                <button className="bg-gray-800 hover:bg-gray-700 text-white px-4 py-1.5 rounded flex items-center text-xs font-bold tracking-widest transition">
                    <Bell size={14} className="mr-2"/> Threat Alerts
                </button>
                <div className="bg-red-900/20 border border-red-500/50 text-red-500 px-4 py-1.5 rounded text-xs font-mono font-bold tracking-widest uppercase flex items-center shadow-[0_0_10px_rgba(239,68,68,0.2)]">
                    <Radio size={14} className="mr-2 animate-pulse" /> TOP-SECRET
                </div>
            </div>
          </div>

          {/* Location Search & Mode Bar */}
          <div className="flex flex-wrap gap-4 mb-6">
            <form onSubmit={handleSearch} className="flex-1 flex gap-2">
              <input type="text" value={searchQuery} onChange={e => setSearchQuery(e.target.value)} placeholder="Search location, base, or coordinates..." className="flex-1 bg-black/50 text-white p-3 rounded-xl border border-gray-800 focus:border-red-500 outline-none transition font-mono" />
              <button type="submit" className="bg-red-900/20 hover:bg-red-900/40 border border-red-500/50 text-red-400 px-6 rounded-xl flex items-center transition font-bold font-mono tracking-widest">
                <Search size={18} className="mr-2"/> Search
              </button>
            </form>
            <div className="bg-black/50 p-1 border border-gray-800 rounded-xl flex">
              <button onClick={() => setAnalysisMode('point')} className={`px-4 py-2 rounded-lg text-sm font-bold font-mono transition ${analysisMode === 'point' ? 'bg-gray-800 text-white' : 'text-gray-500 hover:text-white'}`}>Point</button>
              <button onClick={() => setAnalysisMode('draw')} className={`px-4 py-2 rounded-lg text-sm font-bold font-mono transition ${analysisMode === 'draw' ? 'bg-gray-800 text-white' : 'text-gray-500 hover:text-white'}`}>Area</button>
            </div>
          </div>

          {/* TOP SECTION: MAP & CONTROLS */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 mb-8">
             
             {/* LEFT: MAP */}
             <div className="lg:col-span-8">
                <div ref={mapRef} className="w-full h-[450px] bg-black rounded-2xl border border-gray-800 relative overflow-hidden">
                    <div className="absolute top-4 left-4 bg-black/80 backdrop-blur border border-gray-700 px-3 py-1.5 rounded z-[400] text-xs font-mono text-green-400 flex items-center">
                        <Crosshair size={14} className="mr-2"/> SATCOM LINK ACTIVE
                    </div>
                </div>
             </div>

             {/* RIGHT: CONTROLS */}
             <div className="lg:col-span-4 flex flex-col space-y-4">
                <div className="bg-black/40 border border-gray-800 p-5 rounded-2xl flex-1 flex flex-col">
                    <h3 className="text-gray-400 text-xs font-bold uppercase tracking-widest mb-4 flex items-center border-b border-gray-800 pb-2"><Target className="mr-2" size={14}/> Targeting Parameters</h3>
                    
                    <div className="mb-3">
                        <label className="block text-gray-500 text-[10px] uppercase font-bold mb-1">Target Coordinates (Lat, Lng)</label>
                        <input type="text" value={coordsInput} onChange={handleCoordsChange} placeholder="Click map..." className="w-full text-green-400 font-mono text-sm bg-[#0a0a0a] p-2.5 rounded border border-gray-800 outline-none focus:border-red-500 transition" />
                    </div>

                    <div className="grid grid-cols-2 gap-2 mb-3">
                        <div>
                            <label className="block text-gray-500 text-[10px] uppercase font-bold mb-1">Baseline (T-1)</label>
                            <input type="date" value={startDate} onChange={e=>setStartDate(e.target.value)} className="w-full bg-[#0a0a0a] text-gray-300 font-mono text-sm p-2.5 rounded border border-gray-800 outline-none focus:border-red-500"/>
                        </div>
                        <div>
                            <label className="block text-gray-500 text-[10px] uppercase font-bold mb-1">Current (T-0)</label>
                            <input type="date" value={endDate} onChange={e=>setEndDate(e.target.value)} className="w-full bg-[#0a0a0a] text-gray-300 font-mono text-sm p-2.5 rounded border border-gray-800 outline-none focus:border-red-500"/>
                        </div>
                    </div>

                    <div className="mb-6">
                        <label className="block text-gray-500 text-[10px] uppercase font-bold mb-1">Suspected Target Profile</label>
                        <select value={targetType} onChange={e=>setTargetType(e.target.value)} className="w-full bg-[#0a0a0a] text-white font-mono text-sm p-2.5 rounded border border-gray-800 outline-none cursor-pointer focus:border-red-500 transition">
                            <option value="bunker">Subterranean Bunker</option>
                            <option value="artillery">Artillery / SAM Battery</option>
                            <option value="convoy">Armored Convoy</option>
                            <option value="airbase">Clandestine Airfield</option>
                            <option value="troops">Troop Concentration</option>
                        </select>
                    </div>

                    <div className="mt-auto">
                        <div className="flex justify-between items-center mb-3">
                            <span className="text-[10px] text-gray-500 font-mono uppercase">Engine Status</span>
                            <span className={`text-[10px] font-mono font-bold uppercase tracking-widest ${scanStatus === 'IDLE' ? 'text-gray-600' : 'text-red-500 animate-pulse'}`}>{scanStatus}</span>
                        </div>
                        
                        <button onClick={runRecon} disabled={isScanning} className="w-full bg-red-600 hover:bg-red-500 text-white font-black font-mono tracking-widest py-3 rounded mb-3 disabled:opacity-50 transition shadow-[0_0_15px_rgba(239,68,68,0.3)]">
                            {isScanning ? 'EXECUTING SCAN...' : 'INITIATE TACTICAL RECON'}
                        </button>
                        
                        <button onClick={handleSentinelDeployment} disabled={isScanning || !intelData} className="w-full bg-transparent border border-gray-700 hover:border-blue-500 text-blue-400 hover:text-blue-300 font-bold font-mono tracking-widest py-3 rounded disabled:opacity-30 transition flex items-center justify-center text-xs">
                            <Eye size={14} className="mr-2" /> TASK SENTINEL SATELLITE
                        </button>
                        <button onClick={() => navigate('/cuas')} className="w-full bg-transparent border border-orange-700 hover:border-orange-500 text-orange-400 hover:text-orange-300 font-bold font-mono tracking-widest py-3 rounded transition flex items-center justify-center text-xs">
                            <Radio size={14} className="mr-2" /> C-UAS COUNTER-DRONE MODE
                        </button>
                    </div>
                </div>
             </div>
          </div>

          {/* ========================================================= */}
          {/* TARGET DEEP DIVE PANEL                                    */}
          {/* ========================================================= */}
          {intelData && (
              <div className="mb-8 bg-blue-900/10 border border-blue-500/20 rounded-2xl p-6 relative overflow-hidden">
                  <h3 className="text-blue-400 font-black uppercase tracking-widest text-sm mb-4 flex items-center"><Activity size={16} className="mr-2"/> Temporal Target Deep Dives</h3>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                      <button onClick={() => runDeepDive('ships')} className="bg-black/50 border border-gray-800 hover:border-blue-500 hover:bg-blue-900/20 text-gray-300 transition p-4 rounded-xl flex flex-col items-center justify-center gap-2 font-mono text-xs">
                          <Ship size={24} className="text-blue-400"/> Detect Ship Movement
                      </button>
                      <button onClick={() => runDeepDive('troops')} className="bg-black/50 border border-gray-800 hover:border-green-500 hover:bg-green-900/20 text-gray-300 transition p-4 rounded-xl flex flex-col items-center justify-center gap-2 font-mono text-xs">
                          <Users size={24} className="text-green-400"/> Identify Troop Buildup
                      </button>
                      <button onClick={() => runDeepDive('munitions')} className="bg-black/50 border border-gray-800 hover:border-orange-500 hover:bg-orange-900/20 text-gray-300 transition p-4 rounded-xl flex flex-col items-center justify-center gap-2 font-mono text-xs">
                          <Bomb size={24} className="text-orange-400"/> Munitions / Artillery
                      </button>
                      <button onClick={() => runDeepDive('ovni')} className="bg-black/50 border border-gray-800 hover:border-purple-500 hover:bg-purple-900/20 text-gray-300 transition p-4 rounded-xl flex flex-col items-center justify-center gap-2 font-mono text-xs">
                          <Rocket size={24} className="text-purple-400"/> Detect UAP / OVNI
                      </button>
                  </div>
                  
                  {deepDiveData && (
                      <div className="mt-6 bg-[#0a0a0a] border border-blue-500/30 p-6 rounded-xl animate-in fade-in duration-500">
                          <TypewriterHTML html={deepDiveData} speed={10} />
                      </div>
                  )}
              </div>
          )}

          {/* ========================================================= */}
          {/* INTELLIGENCE RESULTS RENDERING                            */}
          {/* ========================================================= */}
          {intelData && (
              <div className="animate-in fade-in duration-500">
                  
                  {/* EXECUTIVE BRIEFING */}
                  <div className="bg-gray-900/50 border-l-4 border-red-500 p-6 rounded-r-2xl mb-8 relative overflow-hidden">
                      <ShieldCheck className="absolute top-[-20px] right-[-20px] text-red-500/10" size={150} />
                      <TypewriterHTML html={intelData.briefing} speed={15} />
                      <div className="mt-4 pt-4 border-t border-gray-800 flex justify-between items-center">
                          <span className="text-gray-500 text-xs font-mono uppercase">Recommended Action Protocol:</span>
                          <span className="text-red-400 font-bold font-mono uppercase text-sm bg-red-900/20 px-3 py-1 rounded">{intelData.action_protocol}</span>
                      </div>
                  </div>

                  <div className="grid grid-cols-1 xl:grid-cols-2 gap-8">
                      {/* TIER 1: RAW SENSORS */}
                      <div>
                          <h3 className="text-white font-black uppercase tracking-widest text-sm mb-4 flex items-center border-b border-gray-800 pb-2"><Database size={16} className="mr-2 text-gray-500"/> Tier 1: Raw Indicators</h3>
                          <div className="grid grid-cols-2 gap-3">
                              <TacticalCard title="Optical (VHR)" value={intelData.tier1_indicators?.optical_imagery_vhr} />
                              <TacticalCard title="SAR Backscatter" value={intelData.tier1_indicators?.sar_backscatter} />
                              <TacticalCard title="InSAR Displace (mm)" value={intelData.tier1_indicators?.insar_displacement_mm} />
                              <TacticalCard title="Canopy (NDVI)" value={intelData.tier1_indicators?.ndvi} />
                              <TacticalCard title="Elevation" value={`${intelData.tier1_indicators?.elevation_m}m`} />
                              <TacticalCard title="Thermal Anomaly" value={intelData.tier1_indicators?.thermal_anomaly} highlight={true} />
                              <TacticalCard title="Civilian Pop" value={intelData.tier1_indicators?.population_estimate} />
                              <TacticalCard title="GNSS Deviation" value={intelData.tier1_indicators?.gnss_signal_deviation} />
                          </div>
                      </div>

                      {/* TIER 2: DERIVED ANALYTICS */}
                      <div>
                          <h3 className="text-white font-black uppercase tracking-widest text-sm mb-4 flex items-center border-b border-gray-800 pb-2"><Cpu size={16} className="mr-2 text-blue-500"/> Tier 2: Tactical Fusion</h3>
                          <div className="grid grid-cols-2 gap-3">
                              <TacticalCard title="XC Mobility Index" value={intelData.tier2_analytics?.cross_country_mobility_index} />
                              <TacticalCard title="Supply Rte Viability" value={intelData.tier2_analytics?.supply_route_viability_score} />
                              <TacticalCard title="Subsurface Excavation" value={intelData.tier2_analytics?.subsurface_excavate_likelihood} highlight={targetType === 'bunker'} />
                              <TacticalCard title="Dark Vessel Anomaly" value={intelData.tier2_analytics?.dark_vessel_anomaly_score} />
                              <TacticalCard title="Terrain Trafficability" value={intelData.tier2_analytics?.terrain_trafficability_class} />
                              <TacticalCard title="GPS Interference" value={intelData.tier2_analytics?.gps_interference_index} />
                              <TacticalCard title="Pop. Displacement Risk" value={intelData.tier2_analytics?.population_displacement_risk} />
                              <TacticalCard title="Post-Strike BDA" value={intelData.tier2_analytics?.post_strike_damage_score} />
                          </div>
                      </div>

                      {/* TIER 3: STRATEGIC */}
                      <div>
                          <h3 className="text-white font-black uppercase tracking-widest text-sm mb-4 flex items-center border-b border-gray-800 pb-2"><Radar size={16} className="mr-2 text-purple-500"/> Tier 3: Strategic AI Foresight</h3>
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                              <TacticalCard title="Enemy Resupply Prob." value={intelData.tier3_strategic?.enemy_resupply_route_prob} />
                              <TacticalCard title="Mission Path Rec." value={intelData.tier3_strategic?.mission_path_recommendation} />
                              <TacticalCard title="Civilian Safe Vector" value={intelData.tier3_strategic?.civilian_safe_zone_vector} />
                              <TacticalCard title="Evacuation Timing" value={intelData.tier3_strategic?.evacuation_timing_estimate} />
                              <TacticalCard title="Power Grid Risk" value={intelData.tier3_strategic?.power_grid_failure_risk} />
                              <TacticalCard title="Terrain Sustainment" value={intelData.tier3_strategic?.terrain_sustainability_score} />
                          </div>
                      </div>

                      {/* TIER 4: ACTIONABLE C2 */}
                      <div>
                          <h3 className="text-white font-black uppercase tracking-widest text-sm mb-4 flex items-center border-b border-gray-800 pb-2"><AlertTriangle size={16} className="mr-2 text-red-500"/> Tier 4: Decision Aids (C2)</h3>
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                              <TacticalCard title="Command Alert Intel" value={intelData.tier4_tactical?.command_alert_intel_score} highlight={true} />
                              <TacticalCard title="Mission Effectiveness" value={intelData.tier4_tactical?.mission_effectiveness_estimate} />
                              <TacticalCard title="Satellite Task Queue" value={intelData.tier4_tactical?.real_time_satellite_task_queue} />
                              <TacticalCard title="Mobile Unit Tracking" value={intelData.tier4_tactical?.mobile_unit_tracking_estimate} />
                              <TacticalCard title="RF Interference Map" value={intelData.tier4_tactical?.rf_signal_interference_map} />
                              <TacticalCard title="Contested Zone Map" value={intelData.tier4_tactical?.contested_zone_heatmap} />
                          </div>
                      </div>

                  </div>
              </div>
          )}

        </div>
      </main>
    </div>
  );
}