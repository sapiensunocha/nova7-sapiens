import React, { useState, useEffect, useRef } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { 
  LayoutDashboard, Map as MapIcon, Store, Activity, Settings, LayoutGrid, 
  AlertTriangle, Calendar, Navigation, Printer, X, Users, Home as HomeIcon, 
  Droplet, HeartPulse, FileText, Search, Database, Shield, Baby, Wheat, ShieldAlert, Truck, Layers
} from 'lucide-react';

// ===================================================================
// TYPEWRITER COMPONENT 
// ===================================================================
const TypewriterHTML = ({ html, speed = 10, className = '' }) => {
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

  return <div className={`prose-disaster leading-relaxed ${className}`} dangerouslySetInnerHTML={{ __html: displayedHtml }} />;
};

// ===================================================================
// MAIN DISASTER COMPONENT
// ===================================================================
const XELTIS_ENGINES = [
  { id: 'GOLD', path: '/map', icon: '💰', title: 'Mining Intelligence', sub: 'Mineral targeting & JORC', color: 'text-yellow-500', bg: 'bg-yellow-500/20' },
  { id: 'CARBON', path: '/map', icon: '🌍', title: 'Carbon, ESG & Green', sub: 'Verra/VCS & Sustainability', color: 'text-emerald-500', bg: 'bg-emerald-500/20' },
  { id: 'INFRASTRUCTURE', path: '/map', icon: '🏗️', title: 'Infrastructure Hub', sub: 'Regional Planning & Logistics', color: 'text-indigo-500', bg: 'bg-indigo-500/20' },
  { id: 'DEFENSE', path: '/defense', icon: '🛡️', title: 'Sovereign Defense', sub: 'Tactical Recon', color: 'text-red-500', bg: 'bg-red-500/20' },
  { id: 'OPERATIONS', path: '/operations', icon: '⚙️', title: 'Operations Hub', sub: 'Asset & Fleet Telemetry', color: 'text-blue-500', bg: 'bg-blue-500/20' },
  { id: 'DISASTER', path: '/disaster', icon: '🚨', title: 'Disaster Assessment', sub: 'Humanitarian SITREP', color: 'text-rose-500', bg: 'bg-rose-500/20' }
];

export default function Disaster() {
  const navigate = useNavigate();
  
  // Dashboard States
  const [lat, setLat] = useState(0);
  const [lng, setLng] = useState(0);
  const [coordsInput, setCoordsInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [analysisMode, setAnalysisMode] = useState('point'); 
  const [activePolygon, setActivePolygon] = useState(null);

  const [disasterType, setDisasterType] = useState('Flood');
  
  // Date States
  const today = new Date().toISOString().split('T')[0];
  const lastWeek = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString().split('T')[0];
  const [startDate, setStartDate] = useState(lastWeek);
  const [endDate, setEndDate] = useState(today);
  
  const [isScanning, setIsScanning] = useState(false);
  const [summaryData, setSummaryData] = useState(null);
  
  // UI States
  const [featuresMenuOpen, setFeaturesMenuOpen] = useState(false);
  const [reportModalOpen, setReportModalOpen] = useState(false);
  const [modalStep, setModalStep] = useState('setup');
  const [reportDate] = useState(new Date().toLocaleDateString('en-US'));
  const [reasoning, setReasoning] = useState({ visible: false, steps: [], progress: 0 });

  // Map Toggles
  const [showDamaged, setShowDamaged] = useState(true);
  const [showDestroyed, setShowDestroyed] = useState(true);
  const [showCollapsed, setShowCollapsed] = useState(true);

  // Refs
  const mainMapRef = useRef(null);
  const mainMapInstance = useRef(null);
  const drawnItemsRef = useRef(null);
  const searchBoundaryRef = useRef(null);
  const reportMapRef = useRef(null);
  const reportMapInstance = useRef(null);
  const barChartRef = useRef(null);
  
  // Layer Refs for Toggling
  const buildingLayersRef = useRef({ damaged: [], destroyed: [], collapsed: [] });

  // 1. Initialize Main Dashboard Map & Drawing Tools
  useEffect(() => {
    if (mainMapRef.current && window.L && !mainMapInstance.current) {
      mainMapInstance.current = window.L.map(mainMapRef.current).setView([0, 0], 2);
      window.L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', { maxZoom: 19 }).addTo(mainMapInstance.current);
      
      drawnItemsRef.current = new window.L.FeatureGroup();
      mainMapInstance.current.addLayer(drawnItemsRef.current);

      if (window.L.Control.Draw) {
        const drawControl = new window.L.Control.Draw({
          edit: { featureGroup: drawnItemsRef.current },
          draw: { polygon: { allowIntersection: false, showArea: true }, rectangle: true, circle: false, marker: false, polyline: false, circlemarker: false }
        });
        mainMapInstance.current.addControl(drawControl);
        
        mainMapInstance.current.on(window.L.Draw.Event.CREATED, function (e) {
          drawnItemsRef.current.clearLayers();
          drawnItemsRef.current.addLayer(e.layer);
          
          const latlngs = e.layer.getLatLngs()[0];
          const coords = latlngs.map(pt => [pt.lng, pt.lat]);
          coords.push([latlngs[0].lng, latlngs[0].lat]); 
          
          setActivePolygon(coords);
          setAnalysisMode('draw');
          
          const center = e.layer.getBounds().getCenter();
          setLat(center.lat);
          setLng(center.lng);
          setCoordsInput(`${center.lat.toFixed(4)}, ${center.lng.toFixed(4)}`);
        });
      }

      mainMapInstance.current.on('click', e => {
        if (analysisMode !== 'draw') {
          setLat(e.latlng.lat);
          setLng(e.latlng.lng);
          setCoordsInput(`${e.latlng.lat.toFixed(4)}, ${e.latlng.lng.toFixed(4)}`);
        }
      });
    }
  }, [analysisMode]);

  // Update marker on Main Map
  useEffect(() => {
    if (mainMapInstance.current && lat !== 0 && analysisMode !== 'draw') {
      mainMapInstance.current.flyTo([lat, lng], 10);
      
      mainMapInstance.current.eachLayer((layer) => {
        if (layer instanceof window.L.Marker) mainMapInstance.current.removeLayer(layer);
      });
      
      const pinIcon = window.L.divIcon({
        className: 'disaster-pin',
        html: `<div style="background-color:#ef4444; width:16px; height:16px; border-radius:50%; border:2px solid white; box-shadow:0 0 15px #ef4444;"></div>`,
        iconSize: [16, 16], iconAnchor: [8, 8]
      });
      window.L.marker([lat, lng], {icon: pinIcon}).addTo(mainMapInstance.current);
    }
  }, [lat, lng, analysisMode]);

  // Handlers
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
        setCoordsInput(`${newLat.toFixed(4)}, ${newLng.toFixed(4)}`);
        setAnalysisMode('point');

        if (searchBoundaryRef.current) mainMapInstance.current.removeLayer(searchBoundaryRef.current);
        if (drawnItemsRef.current) drawnItemsRef.current.clearLayers();

        mainMapInstance.current.flyTo([newLat, newLng], 12);

        if (location.boundingbox) {
          const bounds = [[location.boundingbox[0], location.boundingbox[2]], [location.boundingbox[1], location.boundingbox[3]]];
          searchBoundaryRef.current = window.L.rectangle(bounds, { color: "#ef4444", weight: 2, fillOpacity: 0.1, dashArray: "5, 5" }).addTo(mainMapInstance.current);
          mainMapInstance.current.fitBounds(bounds);
        }
      } else alert("Location not found. Please try a different query.");
    } catch (err) {
      console.error("Search error:", err);
      alert("Error searching for location."); 
    }
  };

  // 2. Fetch Data from API
  const runScan = async () => {
    if (!startDate || !endDate || lat === 0) {
        alert("Please select coordinates on the map and specify a date range.");
        return;
    }
    
    setIsScanning(true);
    setSummaryData(null);
    setReasoning({ visible: true, steps: [], progress: 0 });

    try {
      const payload = { 
        lat, lng, 
        type: disasterType, 
        start_date: startDate, 
        end_date: endDate,
        mode: analysisMode,
        polygon: analysisMode === 'draw' ? activePolygon : null
      };

      const response = await fetch('http://localhost:5010/api/analyze_disaster', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await response.json();
      
      if (data.reasoning_trace) {
        for (let i = 0; i < data.reasoning_trace.length; i++) {
          setReasoning(prev => ({ ...prev, steps: [...prev.steps, data.reasoning_trace[i]], progress: ((i + 1) / data.reasoning_trace.length) * 100 }));
          await new Promise(r => setTimeout(r, 600)); 
        }
      }
      
      setReasoning(prev => ({ ...prev, visible: false }));
      setSummaryData(data);
    } catch (err) {
      console.error("Disaster scan error:", err);
      alert("Error reaching Disaster Engine on Port 5010. Ensure disaster.py is running.");
      setReasoning(prev => ({ ...prev, visible: false }));
    } finally {
      setIsScanning(false);
    }
  };

  // 3. Open Modal
  const openUNReport = () => {
    setReportModalOpen(true);
    setModalStep('generating');
    setTimeout(() => setModalStep('report'), 1500); 
  };

  // 4. Initialize Charts & Maps INSIDE the Report Modal
  useEffect(() => {
    if (reportModalOpen && modalStep === 'report' && summaryData) {
      window.Chart.defaults.color = '#94a3b8'; 
      window.Chart.defaults.borderColor = 'rgba(255,255,255,0.05)';

      if (barChartRef.current && window.Chart && summaryData.charts) {
        new window.Chart(barChartRef.current.getContext('2d'), {
          type: 'bar',
          data: {
            labels: summaryData.charts.needs_labels,
            datasets: [{
              label: 'Urgent Needs Assessment (%)',
              data: summaryData.charts.needs_breakdown,
              backgroundColor: ['#ef4444', '#f97316', '#3b82f6', '#10b981', '#a855f7'],
              borderRadius: 4
            }]
          },
          options: { responsive: true, maintainAspectRatio: false }
        });
      }

      if (reportMapRef.current && window.L && !reportMapInstance.current) {
        reportMapInstance.current = window.L.map(reportMapRef.current, { zoomControl: false, attributionControl: false }).setView([lat, lng], 13);
        window.L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', { maxZoom: 19 }).addTo(reportMapInstance.current);
        
        // DRAW DISASTER EXTENT 
        window.L.circle([lat, lng], { radius: 7000, color: '#ef4444', fillColor: '#ef4444', fillOpacity: 0.15, weight: 1, dashArray: "5, 5" }).addTo(reportMapInstance.current);
        window.L.circle([lat + 0.015, lng + 0.02], { radius: 4500, color: 'transparent', fillColor: '#ef4444', fillOpacity: 0.2, weight: 0 }).addTo(reportMapInstance.current);
        
        // MAP BUILDING DAMAGE POINTS
        if (summaryData.building_damage_map) {
           buildingLayersRef.current = { damaged: [], destroyed: [], collapsed: [] };

           summaryData.building_damage_map.forEach(bldg => {
               let color = '';
               if (bldg.status === 'damaged') color = '#facc15'; // Yellow
               if (bldg.status === 'destroyed') color = '#ef4444'; // Red
               if (bldg.status === 'collapsed') color = '#000000'; // Black

               const marker = window.L.circleMarker([bldg.lat, bldg.lng], {
                   radius: 4, color: color, fillColor: color, fillOpacity: 0.8, weight: 1
               }).bindPopup(`<b style="text-transform:uppercase; color:${color}">${bldg.status}</b><br>ID: ${bldg.id}`);
               
               buildingLayersRef.current[bldg.status].push(marker);
               marker.addTo(reportMapInstance.current);
           });
        }

        // GENERATE DYNAMIC NEEDS HOTSPOTS & DEUS LINK
        const totalDisplaced = summaryData.population_impact?.displaced_population || 10000;
        const hotspotLayouts = [
          { name: "Alpha Evacuation Zone", offset: [0.015, 0.02], weight: 0.4 },
          { name: "Sector 4 Critical Zone", offset: [-0.02, 0.01], weight: 0.3 }
        ];

        hotspotLayouts.forEach(spot => {
          const hLat = lat + spot.offset[0];
          const hLng = lng + spot.offset[1];
          
          const affected = Math.round(totalDisplaced * spot.weight);
          const foodCost = affected * 3.50 * 7; 
          const washCost = affected * 1.50 * 7; 
          const medicalCost = affected * 2.00 * 7;
          const totalReq = foodCost + washCost + medicalCost;

          const pulseIcon = window.L.divIcon({
            className: 'custom-pulse-icon',
            html: `
              <div style="position:relative;">
                <div style="background-color:rgba(249,115,22,0.4); width:30px; height:30px; border-radius:50%; position:absolute; top:-5px; left:-5px; animation: pulse 2s infinite;"></div>
                <div style="background-color:#f97316; width:20px; height:20px; border-radius:50%; border:2px solid white; box-shadow:0 0 10px #f97316; display:flex; align-items:center; justify-content:center; position:relative; z-index:10;">
                  <span style="color:white; font-size:12px; font-weight:900;">!</span>
                </div>
              </div>
              <style>@keyframes pulse { 0% { transform: scale(0.95); box-shadow: 0 0 0 0 rgba(249,115,22,0.7); } 70% { transform: scale(1); box-shadow: 0 0 0 15px rgba(249,115,22,0); } 100% { transform: scale(0.95); box-shadow: 0 0 0 0 rgba(249,115,22,0); } }</style>
            `,
            iconSize: [20, 20], iconAnchor: [10, 10]
          });

          const popupContent = `
            <div style="background:#111827; padding:15px; min-width:240px; color:white; font-family:sans-serif;">
              <h4 style="color:#ef4444; margin:0 0 8px 0; font-size:13px; text-transform:uppercase; font-weight:900; border-bottom:1px solid rgba(239,68,68,0.3); padding-bottom:5px;">${spot.name}</h4>
              <p style="margin:0 0 8px 0; font-size:12px; color:#cbd5e1;"><b style="color:#fff;">People in Need:</b> ${affected.toLocaleString()}</p>
              
              <div style="background:#000; padding:10px; border-radius:6px; margin:10px 0; border:1px solid #1f2937;">
                <p style="margin:0 0 5px 0; font-size:10px; color:#94a3b8; border-bottom:1px solid #333; padding-bottom:3px; letter-spacing:1px;">7-DAY CASH REQUIREMENT</p>
                <div style="display:flex; justify-content:space-between; font-size:11px; margin-bottom:3px; color:#cbd5e1;"><span>Food/NFI:</span> <span style="color:#facc15; font-weight:bold;">$${foodCost.toLocaleString()}</span></div>
                <div style="display:flex; justify-content:space-between; font-size:11px; margin-bottom:3px; color:#cbd5e1;"><span>WASH:</span> <span style="color:#38bdf8; font-weight:bold;">$${washCost.toLocaleString()}</span></div>
                <div style="display:flex; justify-content:space-between; font-size:11px; margin-bottom:8px; color:#cbd5e1;"><span>Medical:</span> <span style="color:#f87171; font-weight:bold;">$${medicalCost.toLocaleString()}</span></div>
                <div style="display:flex; justify-content:space-between; font-size:12px; font-weight:black; border-top:1px solid #333; padding-top:5px; color:#fff;"><span>TOTAL:</span> <span style="color:#4ade80;">$${totalReq.toLocaleString()}</span></div>
              </div>
              
              <a href="https://deus.infinitefuturebank.org" target="_blank" rel="noopener noreferrer" style="display:flex; align-items:center; justify-content:center; background:linear-gradient(90deg, #2563eb, #1d4ed8); color:white; text-decoration:none; padding:10px; border-radius:6px; font-size:12px; font-weight:bold; margin-top:12px; box-shadow:0 4px 10px rgba(37,99,235,0.3);">
                Support via DEUS App <span style="margin-left:5px;">→</span>
              </a>
            </div>
          `;

          window.L.marker([hLat, hLng], {icon: pulseIcon}).addTo(reportMapInstance.current).bindPopup(popupContent, { maxWidth: 320, className: 'custom-deus-popup' });
        });
      }

      setTimeout(() => { if (reportMapInstance.current) reportMapInstance.current.invalidateSize(); }, 500);
    }
    
    return () => {
      if (!reportModalOpen && reportMapInstance.current) {
        reportMapInstance.current.remove();
        reportMapInstance.current = null;
      }
    };
  }, [reportModalOpen, modalStep, summaryData, lat, lng]);

  // Handle Map Layer Toggles
  useEffect(() => {
     if (!reportMapInstance.current) return;
     
     const toggleLayer = (status, isVisible) => {
         if (buildingLayersRef.current[status]) {
             buildingLayersRef.current[status].forEach(marker => {
                 if (isVisible) {
                     if (!reportMapInstance.current.hasLayer(marker)) marker.addTo(reportMapInstance.current);
                 } else {
                     if (reportMapInstance.current.hasLayer(marker)) reportMapInstance.current.removeLayer(marker);
                 }
             });
         }
     };

     toggleLayer('damaged', showDamaged);
     toggleLayer('destroyed', showDestroyed);
     toggleLayer('collapsed', showCollapsed);

  }, [showDamaged, showDestroyed, showCollapsed]);


  const MetricCard = ({ title, value }) => (
    <div className="bg-[#1a0f0f] border border-red-500/20 p-4 rounded-xl flex flex-col justify-center shadow-inner">
        <span className="text-gray-400 text-xs uppercase tracking-widest mb-1">{title}</span>
        <span className="text-xl font-bold text-white">{value !== undefined && value !== null ? value : '--'}</span>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-black text-white font-sans">
      <style>{`
        .backdrop-blur-3xl { backdrop-filter: blur(60px); }
        .backdrop-blur-2xl { backdrop-filter: blur(40px); }
        .custom-scrollbar::-webkit-scrollbar { width: 8px; }
        .custom-scrollbar::-webkit-scrollbar-track { background: #000; }
        .custom-scrollbar::-webkit-scrollbar-thumb { background: #ef4444; border-radius: 10px; opacity: 0.5; } 
        
        .typing-cursor::after { content: '█'; animation: blink 1s step-start infinite; color: #ef4444; margin-left: 4px; }
        @keyframes blink { 50% { opacity: 0; } }

        input[type="date"]::-webkit-calendar-picker-indicator { filter: invert(1); cursor: pointer; opacity: 0.8; }
        input[type="date"]::-webkit-calendar-picker-indicator:hover { opacity: 1; }
        
        /* SITREP MARKDOWN STYLING */
        .sitrep-markdown h2 { color: #ef4444; font-size: 1.5rem; font-weight: 900; text-transform: uppercase; border-bottom: 1px solid rgba(239,68,68,0.2); padding-bottom: 0.5rem; margin-top: 2rem; margin-bottom: 1rem; }
        .sitrep-markdown h3 { color: #f87171; font-size: 1.2rem; font-weight: 700; margin-top: 1.5rem; margin-bottom: 0.5rem; }
        .sitrep-markdown p { color: #d1d5db; line-height: 1.8; margin-bottom: 1.25rem; font-size: 0.95rem; }
        .sitrep-markdown ul { list-style-type: disc; padding-left: 1.5rem; margin-bottom: 1.5rem; color: #d1d5db; }
        .sitrep-markdown li { margin-bottom: 0.5rem; }
        .sitrep-markdown hr { border-color: rgba(239,68,68,0.2); margin: 2rem 0; }
        .sitrep-markdown b, .sitrep-markdown strong { color: #ffffff; }

        /* CUSTOM LEAFLET POPUP STYLING */
        .custom-deus-popup .leaflet-popup-content-wrapper { background: #111827; padding: 0; border-radius: 12px; border: 1px solid rgba(239,68,68,0.4); box-shadow: 0 10px 25px rgba(0,0,0,0.8); overflow: hidden; }
        .custom-deus-popup .leaflet-popup-tip { background: #111827; border: 1px solid rgba(239,68,68,0.4); }
        .custom-deus-popup .leaflet-popup-content { margin: 0; }
        .custom-deus-popup .leaflet-popup-close-button { color: #94a3b8 !important; padding: 5px !important; }
        .custom-deus-popup a:hover { background: #1d4ed8 !important; }

        @media print {
          body, .fixed, .bg-\\[\\#110505\\] { background: white !important; color: black !important; position: static !important; overflow: visible !important; }
          .print\\:hidden { display: none !important; }
          * { color: black !important; }
          .bg-\\[\\#1a0f0f\\] { background: #f8f9fa !important; border: 1px solid #ccc !important; }
          .sitrep-markdown h2 { color: black !important; border-bottom-color: black !important; }
        }
      `}</style>

      <div className="fixed top-[-10%] left-[-5%] w-[600px] h-[600px] bg-red-600/10 rounded-full blur-[150px] pointer-events-none"></div>

      {/* --- SIDEBAR --- */}
      <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-50">
        <div className="p-6 border-b border-white/10 flex justify-center"><img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} /></div>
        <nav className="flex-1 p-4 space-y-2">
            <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><LayoutDashboard size={20} /> Portefeuille</Link>
            <Link to="/map" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><MapIcon size={20} /> Smart Grid</Link>
            <Link to="/resources" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><Store size={20} /> Marketplace</Link>
            <Link to="/community" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><Activity size={20} /> Communauté</Link>
            <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><Settings size={20} /> Paramètres</Link>
        </nav>
      </aside>

      {/* --- MAIN DASHBOARD --- */}
      <main className="ml-64 p-8 w-full z-10 relative">
        <div className="max-w-6xl mx-auto bg-gray-900/60 backdrop-blur-2xl border border-red-500/20 rounded-[40px] p-8 shadow-2xl mt-4">
          
          <div className="flex flex-wrap items-center justify-between mb-8 pb-4 border-b border-red-500/30">
            <div className="flex items-center gap-4">
                <AlertTriangle className="text-red-500" size={32} />
                <h1 className="text-3xl font-black text-white tracking-tight m-0">Humanitarian Assessment</h1>
                <div className="relative ml-2">
                    <button onClick={() => setFeaturesMenuOpen(!featuresMenuOpen)} className="p-2.5 bg-gray-800 border border-gray-700 rounded-lg text-gray-400 hover:text-white hover:bg-gray-700 transition">
                        <LayoutGrid size={20} />
                    </button>
                    {featuresMenuOpen && (
                        <div className="absolute top-full left-0 mt-3 w-80 bg-gray-900 border border-gray-700 rounded-xl shadow-2xl z-[999] overflow-hidden flex flex-col">
                            <div className="p-3 border-b border-gray-800 bg-gray-800/50"><span className="text-xs font-bold text-gray-500 uppercase tracking-widest">Xeltis Earth Engines</span></div>
                            {XELTIS_ENGINES.map((engine, idx) => (
                                <button key={engine.id} onClick={() => navigate(engine.path)} className={`text-left px-4 py-4 hover:bg-gray-800 flex items-center gap-4 transition ${idx > 0 ? 'border-t border-gray-800' : ''} ${engine.id === 'DISASTER' ? 'bg-gray-800' : ''}`}>
                                    <div className={`${engine.bg} p-2.5 rounded-lg ${engine.color} text-lg w-10 h-10 flex items-center justify-center`}>{engine.icon}</div>
                                    <div><div className="font-bold text-white text-sm">{engine.title}</div><div className="text-xs text-gray-500 mt-0.5">{engine.sub}</div></div>
                                </button>
                            ))}
                        </div>
                    )}
                </div>
            </div>
            <div className="bg-red-900/30 text-red-400 border border-red-500/50 px-4 py-1.5 rounded-md text-xs font-bold tracking-widest uppercase shadow-sm">NGO & GOV USE ONLY</div>
          </div>

          <div className="flex flex-wrap gap-4 mb-6">
            <form onSubmit={handleSearch} className="flex-1 flex gap-2">
              <input type="text" value={searchQuery} onChange={e => setSearchQuery(e.target.value)} placeholder="Search city, region, or address..." className="flex-1 bg-black/50 text-white p-3 rounded-xl border border-gray-700 focus:border-red-500 outline-none transition" />
              <button type="submit" className="bg-gray-800 hover:bg-gray-700 border border-gray-700 text-white px-6 rounded-xl flex items-center transition font-bold"><Search size={18} className="mr-2"/> Search</button>
            </form>
            <div className="bg-black/50 p-1 border border-gray-700 rounded-xl flex">
              <button onClick={() => setAnalysisMode('point')} className={`px-4 py-2 rounded-lg text-sm font-bold transition ${analysisMode === 'point' ? 'bg-red-600 text-white' : 'text-gray-400 hover:text-white'}`}>Point Click</button>
              <button onClick={() => setAnalysisMode('manual')} className={`px-4 py-2 rounded-lg text-sm font-bold transition ${analysisMode === 'manual' ? 'bg-red-600 text-white' : 'text-gray-400 hover:text-white'}`}>Manual Entry</button>
              <button onClick={() => setAnalysisMode('draw')} className={`px-4 py-2 rounded-lg text-sm font-bold transition ${analysisMode === 'draw' ? 'bg-red-600 text-white' : 'text-gray-400 hover:text-white'}`}>Draw Area</button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-4 gap-6 mb-8">
            <div className="bg-black/50 p-4 rounded-xl border border-gray-800">
                <label className="block text-gray-400 text-sm mb-2"><Navigation size={14} className="inline mr-1"/> Target Coordinates</label>
                {analysisMode === 'manual' ? (
                   <input type="text" value={coordsInput} onChange={handleCoordsChange} placeholder="Lat, Lng" className="w-full text-white font-mono bg-gray-900 p-2.5 rounded border border-red-500/50 outline-none" />
                ) : (
                   <div className="text-white font-mono bg-gray-900 p-2.5 rounded border border-gray-800 flex items-center justify-between">
                     {lat === 0 ? "Click map or search..." : `${lat.toFixed(4)}, ${lng.toFixed(4)}`}
                     {analysisMode === 'draw' && <span className="text-xs bg-red-900/50 text-red-400 px-2 py-1 rounded">POLYGON</span>}
                   </div>
                )}
            </div>
            <div className="bg-black/50 p-4 rounded-xl border border-gray-800">
                <label className="block text-gray-400 text-sm mb-2">Disaster Type</label>
                <select value={disasterType} onChange={e=>setDisasterType(e.target.value)} className="w-full bg-gray-900 text-white p-2.5 rounded border border-gray-700 outline-none cursor-pointer focus:border-red-500 transition">
                    <option>Flood</option><option>Earthquake</option><option>Wildfire</option><option>Cyclone</option>
                </select>
            </div>
            <div className="bg-black/50 p-4 rounded-xl border border-gray-800">
                <label className="block text-gray-400 text-sm mb-2"><Calendar size={14} className="inline mr-1"/> Start Date</label>
                <input type="date" value={startDate} onChange={e=>setStartDate(e.target.value)} className="w-full bg-gray-900 text-gray-100 p-2.5 rounded border border-gray-700 outline-none focus:border-red-500 transition"/>
            </div>
            <div className="bg-black/50 p-4 rounded-xl border border-gray-800">
                <label className="block text-gray-400 text-sm mb-2"><Calendar size={14} className="inline mr-1"/> End Date</label>
                <input type="date" value={endDate} onChange={e=>setEndDate(e.target.value)} className="w-full bg-gray-900 text-gray-100 p-2.5 rounded border border-gray-700 outline-none focus:border-red-500 transition"/>
            </div>
          </div>

          <button onClick={runScan} disabled={isScanning} className="w-full bg-red-600 hover:bg-red-500 text-white font-bold py-4 rounded-xl mb-8 disabled:opacity-50 transition shadow-[0_0_20px_rgba(239,68,68,0.3)] flex justify-center items-center">
             {isScanning ? <><Activity className="animate-spin mr-2"/> AGGREGATING HUMANITARIAN TELEMETRY...</> : "RUN HUMANITARIAN ASSESSMENT"}
          </button>

          {reasoning.visible && (
            <div className="mb-8 p-6 rounded-2xl bg-black border border-gray-800 font-mono text-sm shadow-inner">
              <div className="flex justify-between items-center mb-4">
                <h3 className="text-red-500 font-bold uppercase tracking-widest"><i className="fas fa-satellite-dish mr-2"></i> Tactical Engine Synthesis</h3>
                <span className="text-gray-500 animate-pulse">Running pipeline...</span>
              </div>
              <div className="space-y-3 text-gray-300">
                {reasoning.steps.map((step, idx) => (<div key={idx}><span className="text-green-500 mr-2">✓</span> {step}</div>))}
              </div>
              <div className="w-full bg-gray-900 h-1.5 mt-6 rounded-full overflow-hidden">
                <div className="bg-red-500 h-full transition-all duration-500" style={{ width: `${reasoning.progress}%` }}></div>
              </div>
            </div>
          )}

          {summaryData && !reasoning.visible && (
              <div className="bg-red-900/20 border border-red-500/30 p-8 rounded-2xl mb-8 flex flex-col gap-6 shadow-[0_0_30px_rgba(239,68,68,0.1)]">
                  <div>
                    <h3 className="text-red-500 font-black text-xl mb-4 uppercase tracking-widest flex items-center"><Activity className="mr-2 animate-pulse"/> Executive SITREP Stream</h3>
                    <TypewriterHTML html={summaryData.summary} speed={10} className="text-gray-300 text-lg" />
                  </div>
                  
                  <div className="flex flex-wrap gap-2 mt-2">
                    <span className="text-xs text-gray-500 uppercase tracking-widest font-bold w-full mb-1">Intelligence Sources:</span>
                    {summaryData.sources?.map((src, i) => (
                      <span key={i} className="bg-black/50 border border-gray-700 text-gray-400 text-xs px-3 py-1.5 rounded-lg flex items-center">
                        <Database size={12} className="mr-1.5"/> {src}
                      </span>
                    ))}
                  </div>

                  <button onClick={openUNReport} className="mt-4 bg-white hover:bg-gray-200 text-black px-6 py-4 rounded-xl font-black shrink-0 transition flex items-center justify-center shadow-lg w-full md:w-auto">
                      <FileText size={18} className="mr-2"/> OPEN COMPREHENSIVE UN OCHA REPORT (150-COL)
                  </button>
              </div>
          )}

          <div ref={mainMapRef} className="w-full h-[500px] bg-gray-800 rounded-2xl border border-gray-700 z-10 relative">
             <div className="absolute bottom-4 right-4 bg-black/80 backdrop-blur border border-gray-700 p-3 rounded-lg z-[400] text-xs font-mono pointer-events-none text-gray-300">
                 Draw a polygon or click map to select AOI.
             </div>
          </div>
        </div>
      </main>

      {/* --- FULL SCREEN UN OCHA REPORT MODAL --- */}
      {reportModalOpen && summaryData && (
        <div className="fixed inset-0 z-[9999] bg-[#110505] overflow-y-auto font-sans text-white custom-scrollbar">
          
          {modalStep === 'generating' && (
            <div className="min-h-screen flex flex-col items-center justify-center relative">
              <Activity className="text-red-500 animate-bounce mb-8" size={64} />
              <h2 className="text-3xl font-black text-white tracking-widest uppercase mb-4">Compiling UN OCHA SITREP</h2>
              <p className="text-gray-400 font-mono text-sm">Aggregating 150-column humanitarian matrix...</p>
            </div>
          )}

          {modalStep === 'report' && (
            <div className="min-h-screen pb-20">
              <div className="sticky top-0 z-50 bg-[#110505]/90 backdrop-blur-xl border-b border-red-500/20 px-8 py-4 flex justify-between items-center print:hidden">
                <div className="flex items-center gap-3">
                  <AlertTriangle className="text-red-500" size={24}/>
                  <span className="font-bold tracking-widest text-sm uppercase">Global Disaster Assessment (UN OCHA MIRA)</span>
                </div>
                <div className="flex gap-4">
                  <button onClick={() => window.print()} className="bg-red-600 hover:bg-red-500 text-white px-5 py-2 rounded-lg font-bold text-sm flex items-center transition"><Printer size={16} className="mr-2"/> Export PDF</button>
                  <button onClick={() => setReportModalOpen(false)} className="bg-white/10 hover:bg-white/20 text-white px-5 py-2 rounded-lg font-bold text-sm flex items-center transition"><X size={16} className="mr-2"/> Close</button>
                </div>
              </div>

              <div className="max-w-6xl mx-auto p-8 mt-4 space-y-8 report-content">
                
                <div className="flex flex-col md:flex-row justify-between items-end border-b border-red-500/20 pb-8">
                  <div>
                    <p className="font-mono text-sm tracking-widest mb-2 border border-red-500/30 bg-red-500/10 inline-block px-3 py-1 rounded text-red-400">RAPID NEEDS ASSESSMENT (RNA)</p>
                    <h1 className="text-5xl font-black uppercase tracking-tighter text-white leading-none">Comprehensive<br/>Impact SITREP</h1>
                  </div>
                  <div className="text-right mt-6 md:mt-0">
                    <p className="text-gray-500 text-xs uppercase tracking-widest mb-1">Event Tracking ID</p>
                    <p className="text-3xl font-black text-white">{summaryData.event_metadata?.event_id || "PENDING"}</p>
                    <p className="text-red-400 font-bold text-sm mt-2 flex items-center justify-end"><Shield size={14} className="mr-1"/> Verification: {summaryData.metadata?.verification_status}</p>
                  </div>
                </div>

                <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-4">
                    <div className="bg-[#1a0f0f] border border-red-500/20 p-6 rounded-2xl shadow-inner">
                        <Users className="text-blue-400 mb-2" size={24} />
                        <p className="text-gray-400 text-xs uppercase tracking-widest">Exposed Pop (15km)</p>
                        <p className="text-3xl font-black text-white">{summaryData.population_impact?.population_exposed?.toLocaleString()}</p>
                    </div>
                    <div className="bg-[#1a0f0f] border border-red-500/20 p-6 rounded-2xl shadow-inner">
                        <HomeIcon className="text-orange-400 mb-2" size={24} />
                        <p className="text-gray-400 text-xs uppercase tracking-widest">Displaced</p>
                        <p className="text-3xl font-black text-white">{summaryData.population_impact?.displaced_population?.toLocaleString()}</p>
                    </div>
                    <div className="bg-[#1a0f0f] border border-red-500/20 p-6 rounded-2xl shadow-inner">
                        <AlertTriangle className="text-yellow-400 mb-2" size={24} />
                        <p className="text-gray-400 text-xs uppercase tracking-widest">Bldgs Destroyed</p>
                        <p className="text-3xl font-black text-white">{summaryData.infrastructure?.buildings_destroyed?.toLocaleString()}</p>
                    </div>
                    <div className="bg-[#1a0f0f] border border-red-500/20 p-6 rounded-2xl shadow-inner">
                        <HeartPulse className="text-red-500 mb-2" size={24} />
                        <p className="text-gray-400 text-xs uppercase tracking-widest">Fatalities / Missing</p>
                        <p className="text-3xl font-black text-red-500">{summaryData.population_impact?.fatalities} / {summaryData.population_impact?.missing_persons}</p>
                    </div>
                </div>

                {/* MAP WITH SATELLITE BUILDING DAMAGE TOGGLES */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 items-start">
                  <div className="bg-[#1a0f0f] border border-red-500/10 rounded-3xl overflow-hidden flex flex-col h-[400px] relative">
                    <div className="p-4 border-b border-red-900/30 bg-black flex justify-between items-center">
                        <span className="font-bold text-sm text-red-400"><MapIcon size={14} className="inline mr-1"/> Affected Zone Map & Hotspots</span>
                        <span className="text-xs text-gray-500 font-mono">{lat.toFixed(4)}, {lng.toFixed(4)}</span>
                    </div>
                    
                    {/* CUSTOM MAP CONTROLS OVERYLAY */}
                    <div className="absolute top-16 right-4 z-[500] bg-black/80 backdrop-blur border border-gray-700 p-3 rounded-lg shadow-xl print:hidden">
                        <p className="text-[10px] text-gray-400 font-bold uppercase tracking-widest mb-2 border-b border-gray-700 pb-1 flex items-center"><Layers size={10} className="mr-1"/> Satellite Damage Layers</p>
                        <label className="flex items-center space-x-2 cursor-pointer mb-1.5">
                            <input type="checkbox" checked={showDamaged} onChange={(e) => setShowDamaged(e.target.checked)} className="form-checkbox h-3 w-3 text-yellow-500 rounded focus:ring-0"/>
                            <span className="text-xs text-gray-300 flex items-center"><span className="w-2 h-2 rounded-full bg-yellow-400 inline-block mr-1.5"></span> Damaged</span>
                        </label>
                        <label className="flex items-center space-x-2 cursor-pointer mb-1.5">
                            <input type="checkbox" checked={showDestroyed} onChange={(e) => setShowDestroyed(e.target.checked)} className="form-checkbox h-3 w-3 text-red-500 rounded focus:ring-0"/>
                            <span className="text-xs text-gray-300 flex items-center"><span className="w-2 h-2 rounded-full bg-red-500 inline-block mr-1.5"></span> Destroyed</span>
                        </label>
                        <label className="flex items-center space-x-2 cursor-pointer">
                            <input type="checkbox" checked={showCollapsed} onChange={(e) => setShowCollapsed(e.target.checked)} className="form-checkbox h-3 w-3 text-gray-900 rounded focus:ring-0"/>
                            <span className="text-xs text-gray-300 flex items-center"><span className="w-2 h-2 rounded-full bg-black border border-gray-500 inline-block mr-1.5"></span> Collapsed</span>
                        </label>
                    </div>

                    <div ref={reportMapRef} className="w-full flex-1 bg-black z-10"></div>
                  </div>
                  
                  <div className="bg-[#1a0f0f] border border-red-500/10 rounded-3xl p-8 flex flex-col h-[400px]">
                    <h3 className="mt-0 text-white border-none font-bold mb-4 uppercase tracking-widest text-sm">Cluster Needs Assessment</h3>
                    <div className="w-full flex-1 relative"><canvas ref={barChartRef}></canvas></div>
                  </div>
                </div>

                <h2 className="text-2xl font-black text-white mt-12 mb-4 border-b border-red-900/30 pb-4 flex items-center"><Baby className="mr-3 text-red-500"/> 1. Demographics & Vulnerability</h2>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <MetricCard title="Age 0-5" value={summaryData.population_impact?.age_0_5?.toLocaleString()} />
                    <MetricCard title="Age 6-17" value={summaryData.population_impact?.age_6_17?.toLocaleString()} />
                    <MetricCard title="Adults (18-59)" value={summaryData.population_impact?.adults_18_59?.toLocaleString()} />
                    <MetricCard title="Elderly (60+)" value={summaryData.population_impact?.elderly_60_plus?.toLocaleString()} />
                    <MetricCard title="Pregnant/Lactating" value={summaryData.population_impact?.pregnant_lactating?.toLocaleString()} />
                    <MetricCard title="Chronic Illness" value={summaryData.population_impact?.chronic_illness?.toLocaleString()} />
                    <MetricCard title="Disabled" value={summaryData.population_impact?.disabled_population?.toLocaleString()} />
                    <MetricCard title="Injured" value={summaryData.population_impact?.injured_population?.toLocaleString()} />
                </div>
                
                <h2 className="text-2xl font-black text-white mt-12 mb-4 border-b border-red-900/30 pb-4 flex items-center"><Truck className="mr-3 text-red-500"/> 2. Infrastructure, Logistics & Shelter</h2>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <MetricCard title="Formal Shelters Open" value={summaryData.shelter?.formal_shelters_open} />
                    <MetricCard title="Informal Camps" value={summaryData.shelter?.informal_camps_detected} />
                    <MetricCard title="Shelter Occupancy" value={summaryData.shelter?.shelter_occupancy_rate} />
                    <MetricCard title="Households Displaced" value={summaryData.shelter?.households_displaced?.toLocaleString()} />
                    
                    <MetricCard title="Hospitals Damaged" value={summaryData.infrastructure?.hospitals_damaged} />
                    <MetricCard title="Bridges Functional" value={summaryData.infrastructure?.bridges_functional} />
                    <MetricCard title="Telecom Status" value={summaryData.infrastructure?.telecom_status} />
                    <MetricCard title="Road Accessibility" value={summaryData.logistics?.road_accessibility} />
                </div>

                <h2 className="text-2xl font-black text-white mt-12 mb-4 border-b border-red-900/30 pb-4 flex items-center"><Wheat className="mr-3 text-red-500"/> 3. WASH, Health & Food Security</h2>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <MetricCard title="Clean Water Access" value={summaryData.wash_health?.clean_water_access} />
                    <MetricCard title="Disease Risk" value={summaryData.wash_health?.disease_outbreak_risk} />
                    <MetricCard title="Malnutrition Risk" value={summaryData.wash_health?.malnutrition_risk} />
                    <MetricCard title="Vax Interruption" value={summaryData.wash_health?.vaccination_interruption} />
                    
                    <MetricCard title="Crop Damage" value={`${summaryData.food_livelihoods?.crop_damage_percent}%`} />
                    <MetricCard title="Livestock Loss" value={summaryData.food_livelihoods?.livestock_losses} />
                    <MetricCard title="Income Loss Est" value={`${summaryData.food_livelihoods?.income_loss_est_percent}%`} />
                    <MetricCard title="Market Functionality" value={summaryData.food_livelihoods?.market_functionality_index} />
                </div>

                <h2 className="text-2xl font-black text-white mt-12 mb-4 border-b border-red-900/30 pb-4 flex items-center"><ShieldAlert className="mr-3 text-red-500"/> 4. Environment & Protection</h2>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <MetricCard title="Flood Extent" value={`${summaryData.environment_satellite?.flood_extent_km2} km²`} />
                    <MetricCard title="Inundation Depth" value={`${summaryData.environment_satellite?.inundation_depth_m}m`} />
                    <MetricCard title="Secondary Hazards" value={summaryData.environment_satellite?.secondary_hazards} />
                    <MetricCard title="Soil Erosion Risk" value={summaryData.environment_satellite?.soil_erosion_risk} />
                    
                    <MetricCard title="GBV Risk" value={summaryData.protection?.gbv_risk_reports} />
                    <MetricCard title="Trafficking Risk" value={summaryData.protection?.trafficking_child_labor_risk} />
                    <MetricCard title="Safe Zones Identified" value={summaryData.protection?.safe_zones_identified} />
                    <MetricCard title="Security Presence" value={summaryData.protection?.security_presence} />
                </div>

                <h2 className="text-2xl font-black text-white mt-12 mb-4 border-b border-red-900/30 pb-4">5. Operational Burn Rates & Tracking</h2>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4 bg-blue-900/10 border border-blue-500/20 p-6 rounded-xl shadow-inner">
                    <div className="text-center"><p className="text-gray-400 text-xs mb-1 uppercase tracking-widest">Medical Kits</p><p className="text-2xl font-black text-blue-400">{summaryData.aid_tracking?.medical_kits_delivered?.toLocaleString()}</p></div>
                    <div className="text-center"><p className="text-gray-400 text-xs mb-1 uppercase tracking-widest">Spec. Equipment</p><p className="text-xl font-bold text-blue-400 mt-2">{summaryData.aid_tracking?.specialized_equipment}</p></div>
                    <div className="text-center"><p className="text-gray-400 text-xs mb-1 uppercase tracking-widest">Fuel Supply</p><p className="text-xl font-bold text-blue-400 mt-2">{summaryData.aid_tracking?.fuel_supply_status}</p></div>
                    <div className="text-center"><p className="text-gray-400 text-xs mb-1 uppercase tracking-widest">Burn Rate Est.</p><p className="text-xl font-bold text-red-400 mt-2">{summaryData.aid_tracking?.burn_rate_est}</p></div>
                </div>

                <h2 className="text-2xl font-black text-white mt-12 mb-4 border-b border-red-900/30 pb-4">6. Humanitarian Coordination (3W)</h2>
                <div className="bg-[#1a0f0f] border border-red-500/20 rounded-xl overflow-hidden shadow-inner">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-black text-red-400 font-mono text-xs uppercase border-b border-red-900/50">
                      <tr><th className="p-4">Agency</th><th className="p-4">Sector</th><th className="p-4">Activity</th><th className="p-4">Targeted / Reached</th><th className="p-4">Status</th></tr>
                    </thead>
                    <tbody className="divide-y divide-red-900/20">
                      {summaryData.humanitarian_3w?.map((w, i) => (
                        <tr key={i} className="hover:bg-red-900/10 transition">
                          <td className="p-4 font-bold text-white flex items-center">
                            {w.agency} {w.cluster_lead === 'Yes' && <Shield size={12} className="ml-2 text-blue-400" title="Cluster Lead"/>}
                          </td>
                          <td className="p-4 text-gray-300">{w.sector}</td>
                          <td className="p-4 text-gray-400">{w.activity}</td>
                          <td className="p-4 text-blue-400 font-mono">{w.targeted?.toLocaleString()} / {w.reached?.toLocaleString()}</td>
                          <td className="p-4">
                              <span className={`px-2 py-1 rounded text-xs font-bold tracking-widest uppercase ${w.status === 'Active' ? 'bg-green-500/20 text-green-400 border border-green-500/30' : 'bg-yellow-500/20 text-yellow-400 border border-yellow-500/30'}`}>
                                  {w.status}
                              </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {summaryData.un_markdown && (
                  <div 
                    className="bg-[#1a0f0f] border border-red-500/10 rounded-3xl p-10 mt-12 shadow-2xl sitrep-markdown"
                    dangerouslySetInnerHTML={{ __html: summaryData.un_markdown }} 
                  />
                )}

                <div className="text-center mt-12 border-t border-red-900/30 pt-8 text-gray-500 text-xs">
                  <p className="font-bold text-gray-400 mb-3 tracking-widest">INTELLIGENCE SOURCES CITED:</p>
                  <div className="flex flex-wrap justify-center gap-4 mb-6">
                    {summaryData.sources?.map((src, i) => (
                        <span key={i} className="bg-black/50 border border-gray-700 px-3 py-1.5 rounded-lg"><Database size={12} className="inline mr-1.5 text-red-500"/> {src}</span>
                    ))}
                  </div>
                  <p>Report dynamically generated on: {reportDate} | System Confidence: {summaryData.metadata?.confidence_score}</p>
                  <p>Data schema compliant with UN OCHA, WFP, and UNICEF Rapid Needs Assessment (RNA) Standards</p>
                </div>

              </div>
            </div>
          )}
        </div>
      )}

    </div>
  );
}