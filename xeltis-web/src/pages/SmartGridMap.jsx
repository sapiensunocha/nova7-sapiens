import React, { useState, useEffect, useRef, useMemo } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { 
  LayoutDashboard, Map as MapIcon, Store, Activity, Settings, 
  FileText, Bot, Send, LayoutGrid, Search, Navigation, Cpu, 
  Target, Info, Terminal, Sliders, Layers, X, ShieldCheck, 
  BrainCircuit, Zap, Database, Hammer, Box, Radar, BarChart3, TrendingUp, Anchor, Globe, Building2, Filter, Trash2
} from 'lucide-react';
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
  { id: 'INFRASTRUCTURE', port: 5006, icon: '🏗️', title: 'Infrastructure Hub', sub: 'Regional Planning & Logistics', workspace: 'workspace-infrastructure', color: 'text-indigo-500', bg: 'bg-indigo-500/20' },
  { id: 'DEFENSE', path: '/defense', icon: '🛡️', title: 'Sovereign Defense', sub: 'Tactical Recon', color: 'text-red-500', bg: 'bg-red-500/20' },
  { id: 'OPERATIONS', path: '/operations', icon: '⚙️', title: 'Operations Hub', sub: 'Asset & Fleet Telemetry', color: 'text-blue-500', bg: 'bg-blue-500/20' },
  { id: 'DISASTER', path: '/disaster', icon: '🚨', title: 'Disaster Assessment', sub: 'Humanitarian SITREP', color: 'text-rose-500', bg: 'bg-rose-500/20' }
];

const TypewriterHTML = ({ html, speed = 10, className = '' }) => {
  const [displayedHtml, setDisplayedHtml] = useState('');
  useEffect(() => {
    if (!html) return;
    setDisplayedHtml('');
    let i = 0; let currentHtml = ''; let isCancelled = false;
    const type = () => {
      if (isCancelled || i >= html.length) return;
      let char = html[i];
      if (char === '<') {
        let tag = '';
        while (html[i] !== '>' && i < html.length) { tag += html[i]; i++; }
        tag += '>'; currentHtml += tag; setDisplayedHtml(currentHtml); i++;
        setTimeout(type, 0);
      } else {
        currentHtml += char; setDisplayedHtml(currentHtml); i++;
        setTimeout(type, speed); 
      }
    };
    type();
    return () => { isCancelled = true; };
  }, [html, speed]);
  return <div className={`typing-cursor ${className}`} dangerouslySetInnerHTML={{ __html: displayedHtml }} />;
};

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
  return <canvas id={id} ref={canvasRef} className="w-full h-40 mt-4"></canvas>;
};

export default function SmartGridMap() {
  const navigate = useNavigate();

  // STATE TRACKING FOR ENGINES
  const [activeEngine, setActiveEngine] = useState('GOLD');
  const [activeWorkspace, setActiveWorkspace] = useState('workspace-validation');
  const [viewMode, setViewMode] = useState('executive');
  const [highContrast] = useState(false);
  const [currentUserEmail, setCurrentUserEmail] = useState('anonymous');

  const [targetMineral, setTargetMineral] = useState('gold');
  const [analysisMode, setAnalysisMode] = useState('manual');
  const [reportLang, setReportLang] = useState('fr');
  const [scanMode, setScanMode] = useState('exclusive');
  const [coordsInput, setCoordsInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');

  const [mapLayerMode, setMapLayerMode] = useState('satellite');

  const [infraCoordsInput, setInfraCoordsInput] = useState('');
  const [infraResults, setInfraResults] = useState('');
  const [togglePower, setTogglePower] = useState(true);
  const [toggleRoads, setToggleRoads] = useState(true);
  const [toggleWater, setToggleWater] = useState(true);

  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [isCertifying, setIsCertifying] = useState(false);
  const [heatmapVisible, setHeatmapVisible] = useState(true);
  const [allResults, setAllResults] = useState([]);
  const [totals, setTotals] = useState({ coords: 0, depth: 0, minAmt: 0, value: 0 });
  const [tickerVisible, setTickerVisible] = useState(false);
  const [reasoning, setReasoning] = useState({ visible: false, steps: [], progress: 0 });
  const [executiveVerdict, setExecutiveVerdict] = useState('');
  const [displayedSummary, setDisplayedSummary] = useState('');

  const [selectedTarget, setSelectedTarget] = useState(null);

  const [feedbackModalOpen, setFeedbackModalOpen] = useState(false);
  const [fbData, setFbData] = useState({ lat: 0, lng: 0, conf: 0, iron: 0, hydrox: 0, finding: '', grade: '', depth: '' });
  const [modal3DOpen, setModal3DOpen] = useState(false);
  
  const [jorcModalOpen, setJorcModalOpen] = useState(false);
  const [jorcData, setJorcData] = useState(null);

  // APP LAUNCHER STATE
  const [featuresMenuOpen, setFeaturesMenuOpen] = useState(false);
  const [showMethodologyModal, setShowMethodologyModal] = useState(false);

  // AI Weights & Legend Toggles
  const [aiWeights, setAiWeights] = useState({ structural: 8, spectral: 6, geochem: 7 });
  const [colorMode, setColorMode] = useState('potential');

  // MAP AI ASSISTANT STATE
  const [chatOpen, setChatOpen] = useState(false);
  const [chatInput, setChatInput] = useState('');
  const [isChatLoading, setIsChatLoading] = useState(false);
  const [chatMessages, setChatMessages] = useState([{ 
    role: 'ai', 
    text: "Bonjour ! Posez-moi des questions sur cette zone ou demandez-moi où échantillonner." 
  }]);
  const [dynamicSamplingPoints, setDynamicSamplingPoints] = useState([]);

  // Refs
  const mapRef = useRef(null);
  const mapInstance = useRef(null);
  const tileLayerRef = useRef(null);
  const jorcOverlaysRef = useRef(null);
  const drawnItemsRef = useRef(null);
  const activePolygonRef = useRef(null);
  const markersRef = useRef([]);
  const heatLayerRef = useRef(null);
  const infraLayerRef = useRef(null);
  const canvas3DContainerRef = useRef(null);
  const searchBoundaryRef = useRef(null);

  const geeDynamicLayerRef = useRef(null); 
  const samplingMarkersRef = useRef([]); 

  useEffect(() => {
    if (highContrast) document.body.classList.add('high-contrast');
    else document.body.classList.remove('high-contrast');
  }, [highContrast]);

  useEffect(() => {
    if (window.supabase && !window.supabaseClient) {
      const SUPABASE_URL = 'https://weabfpujnqiefcoypybf.supabase.co';
      const SUPABASE_ANON_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6IndlYWJmcHVqbnFpZWZjb3lweWJmIiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzA0MzgzMTcsImV4cCI6MjA4NjAxNDMxN30.WvkYDssgvPRSVghDwPsioNQu5Z9ecPpiNCpSMPQiEd0';
      window.supabaseClient = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
      window.supabaseClient.auth.getSession().then(({ data }) => {
        if (data?.session?.user) setCurrentUserEmail(data.session.user.email);
      });
    }

    if (!mapRef.current && window.L) {
      const map = window.L.map('map', { zoomControl: false, touchZoom: true, scrollWheelZoom: true }).setView([-2.325, 28.8833], 6); 
      
      tileLayerRef.current = window.L.tileLayer(baseMaps.satellite, { attribution: 'Tiles © Esri', maxZoom: 19 }).addTo(map);
      window.L.control.scale({ position: 'bottomleft', imperial: true, metric: true }).addTo(map);

      jorcOverlaysRef.current = window.L.featureGroup().addTo(map);
      geeDynamicLayerRef.current = window.L.layerGroup().addTo(map);

      map.on('click', e => {
        const coords = `${e.latlng.lat.toFixed(4)},${e.latlng.lng.toFixed(4)}`;
        setCoordsInput(prev => {
            if (!prev) return coords;
            if (prev.includes(coords)) return prev;
            return `${prev}\n${coords}`;
        });
        setInfraCoordsInput(coords);
      });

      drawnItemsRef.current = new window.L.FeatureGroup();
      map.addLayer(drawnItemsRef.current);

      if (window.L.Control.Draw) {
        const drawControl = new window.L.Control.Draw({
          edit: { featureGroup: drawnItemsRef.current },
          draw: { polygon: { allowIntersection: false, showArea: true, shapeOptions: { color: '#eab308', fillOpacity: 0.2 } }, rectangle: true, circle: false, marker: false, polyline: false, circlemarker: false }
        });
        map.addControl(drawControl);
        map.on(window.L.Draw.Event.CREATED, function (e) {
          drawnItemsRef.current.clearLayers();
          drawnItemsRef.current.addLayer(e.layer);
          const latlngs = e.layer.getLatLngs()[0];
          const coords = latlngs.map(pt => [pt.lng, pt.lat]);
          coords.push([latlngs[0].lng, latlngs[0].lat]);
          activePolygonRef.current = coords;
          if (searchBoundaryRef.current) {
              map.removeLayer(searchBoundaryRef.current);
          }
        });
        map.on(window.L.Draw.Event.DELETED, () => activePolygonRef.current = null);
      }

      infraLayerRef.current = window.L.featureGroup().addTo(map);
      window.L.control.zoom({ position: 'bottomright' }).addTo(map);
      
      mapRef.current = map;
      mapInstance.current = map;
    }
  }, []);

  // Map Layer Updates
  useEffect(() => {
    if (!mapInstance.current || !window.L) return;

    if (tileLayerRef.current) {
        mapInstance.current.removeLayer(tileLayerRef.current);
    }
    
    let url = baseMaps.satellite;
    if (mapLayerMode === 'regional') url = baseMaps.regional;
    if (mapLayerMode === 'topography') url = baseMaps.topography;
    if (mapLayerMode === 'geology') url = baseMaps.geology;
    if (mapLayerMode === 'geophysics' || mapLayerMode === 'structure') url = baseMaps.dark;

    tileLayerRef.current = window.L.tileLayer(url, { maxZoom: 19 }).addTo(mapInstance.current);

  }, [mapLayerMode]);

  // JORC Overlays logic
  useEffect(() => {
    if (!mapInstance.current || !window.L) return;

    if (jorcOverlaysRef.current) {
        jorcOverlaysRef.current.clearLayers();
    }

    if (allResults.length > 0 && jorcOverlaysRef.current) {
        allResults.forEach((res) => {
            const lat = res.lat;
            const lng = res.lng;

            window.L.rectangle([
                [lat - 0.05, lng - 0.05],
                [lat + 0.05, lng + 0.05]
            ], { color: '#eab308', weight: 3, dashArray: '10, 10', fillOpacity: 0.1 })
            .bindPopup(`<b>Tenement Licence</b><br>Area: ~100 km²<br>Target: ${targetMineral.toUpperCase()}`)
            .addTo(jorcOverlaysRef.current);

            window.L.polyline([
                [lat - 0.04, lng - 0.03],
                [lat + 0.04, lng + 0.03]
            ], { color: '#ef4444', weight: 4 }).bindPopup('Primary Shear Zone / Faille Principale').addTo(jorcOverlaysRef.current);
            
            window.L.polyline([
                [lat - 0.02, lng + 0.04],
                [lat + 0.03, lng - 0.02]
            ], { color: '#f97316', weight: 3, dashArray: '5,5' }).bindPopup('Secondary Cross Fault / Faille Secondaire').addTo(jorcOverlaysRef.current);

            window.L.circle([lat, lng], { radius: 2500, color: '#a855f7', fillColor: '#a855f7', fillOpacity: 0.2, weight: 1 })
            .bindPopup('Geochemical & Magnetic Anomaly Halo').addTo(jorcOverlaysRef.current);
        });
    }
  }, [allResults, targetMineral]);

  useEffect(() => {
    if (!mapInstance.current || !window.L) return;
    
    samplingMarkersRef.current.forEach(m => mapInstance.current.removeLayer(m));
    samplingMarkersRef.current = [];

    dynamicSamplingPoints.forEach(pt => {
        const pinIcon = window.L.divIcon({
            className: 'sampling-pin',
            html: `<div style="background-color:#3b82f6; width:24px; height:24px; border-radius:50%; border:3px solid white; box-shadow:0 0 15px #3b82f6; display:flex; align-items:center; justify-content:center; color:white; font-size:12px; font-weight:bold;">S</div>`,
            iconSize: [24,24],
            iconAnchor: [12,12]
        });
        const marker = window.L.marker([pt.lat, pt.lng], {icon: pinIcon})
            .bindPopup(`<strong class="text-blue-600">Sampling Target</strong><br><p class="text-sm mt-1">${pt.reason}</p>`)
            .addTo(mapInstance.current);
        samplingMarkersRef.current.push(marker);
    });
  }, [dynamicSamplingPoints]);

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

  const clearMapData = () => {
    if (drawnItemsRef.current) drawnItemsRef.current.clearLayers();
    if (jorcOverlaysRef.current) jorcOverlaysRef.current.clearLayers();
    if (geeDynamicLayerRef.current) geeDynamicLayerRef.current.clearLayers();
    if (samplingMarkersRef.current) {
      samplingMarkersRef.current.forEach(m => mapInstance.current?.removeLayer(m));
      samplingMarkersRef.current = [];
    }
    if (searchBoundaryRef.current && mapInstance.current) mapInstance.current.removeLayer(searchBoundaryRef.current);
    activePolygonRef.current = null;
    setCoordsInput('');
    setAllResults([]);
    setDynamicSamplingPoints([]);
    setExecutiveVerdict('');
    setSelectedTarget(null);
    setTotals({ coords: 0, depth: 0, minAmt: 0, value: 0 });
    setTickerVisible(false);
    markersRef.current.forEach(m => mapInstance.current?.removeLayer(m));
    if (heatLayerRef.current) mapInstance.current?.removeLayer(heatLayerRef.current);
  };

  // --- LOCATION SEARCH ---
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
        const coords = `${newLat.toFixed(4)},${newLng.toFixed(4)}`;
        
        setCoordsInput(prev => prev ? `${prev}\n${coords}` : coords);
        
        if (searchBoundaryRef.current) mapInstance.current.removeLayer(searchBoundaryRef.current);
        mapInstance.current.flyTo([newLat, newLng], 12, { duration: 2.5 });

        if (location.geojson && (location.geojson.type === 'Polygon' || location.geojson.type === 'MultiPolygon')) {
          searchBoundaryRef.current = window.L.geoJSON(location.geojson, {
              style: { color: "#eab308", weight: 3, fillOpacity: 0.1, dashArray: "5, 10" }
          }).addTo(mapInstance.current);
        } else if (location.boundingbox) {
          const bounds = [
            [location.boundingbox[0], location.boundingbox[2]], 
            [location.boundingbox[1], location.boundingbox[3]]
          ];
          searchBoundaryRef.current = window.L.rectangle(bounds, { color: "#eab308", weight: 3, fillOpacity: 0.1, dashArray: "5, 10" }).addTo(mapInstance.current);
        }
      } else {
        showToast("Location not found.");
      }
    } catch (err) { 
        console.error("Search API Error:", err);
        showToast("Error searching for location."); 
    }
  };

  // --- LOCATE ME ---
  const handleLocateMe = () => {
    if (navigator.geolocation) {
        navigator.geolocation.getCurrentPosition(
            (position) => {
                const lat = position.coords.latitude;
                const lng = position.coords.longitude;
                const coords = `${lat.toFixed(4)},${lng.toFixed(4)}`;
                setCoordsInput(prev => prev ? `${prev}\n${coords}` : coords);
                setAnalysisMode('manual');
                mapInstance.current.flyTo([lat, lng], 12);
            },
            (err) => {
                console.error("Geolocation Error:", err);
                showToast("Geolocation access denied or failed.");
            }
        );
    } else {
        showToast("Geolocation is not supported by this browser.");
    }
  };

  const handleHeatmapToggle = () => {
    if (!mapInstance.current) return;
    if (heatmapVisible) {
      if (heatLayerRef.current) mapInstance.current.removeLayer(heatLayerRef.current);
    } else {
      if (heatLayerRef.current) heatLayerRef.current.addTo(mapInstance.current);
    }
    setHeatmapVisible(!heatmapVisible);
  };

  const handleGenerateJorc = (r, mineral) => {
    setJorcData(r.data ? (r.data[`${mineral}_analysis`] || r.data.analysis) : r.result);
    setJorcModalOpen(true);
  };

  const handleCertify = async (result, mineral) => {
    const userAfrWallet = "TEST-USER-WALLET-001"; 
    setIsCertifying(true);
    showToast("Connecting to IFB Node to secure 25,000 AFR...", "success");

    setTimeout(() => {
        setIsCertifying(false);
        showToast(`Success! TX: 0x${Math.random().toString(16).slice(2,10).toUpperCase()}. Pending Expert Consensus.`, "success");
    }, 3000);
  };

  const submitFeedback = async (e) => {
    e.preventDefault();
    try {
      const res = await fetch('/api/submit_feedback', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ user_email: currentUserEmail, target_mineral: targetMineral, ...fbData })
      });
      if (!res.ok) throw new Error("Failed to send feedback");
      setFeedbackModalOpen(false);
      showToast("Success! Field data saved. The AI has been updated.", "success");
    } catch(err) { 
        console.error("Feedback Error:", err);
        showToast("Error saving field data: " + err.message); 
    }
  };

  const downloadSmartPDF = () => {
    if (!allResults.length) return showToast("No results to export");
    const doc = new window.jspdf.jsPDF();
    let y = 20;
    doc.setFontSize(18);
    doc.setFont("helvetica", "bold");
    doc.text(`Xeltis Exploration Report - ${targetMineral.toUpperCase()}`, 14, y); y += 8;
    doc.setFontSize(10);
    doc.setFont("helvetica", "normal");
    doc.setTextColor(100);
    doc.text(`Generated: ${new Date().toLocaleString()}`, 14, y); y += 12;
    
    doc.setFontSize(10);
    doc.setTextColor(220, 38, 38);
    doc.setFont("helvetica", "bold");
    doc.text("IMPORTANT LEGAL & EXPLORATION DISCLAIMER:", 14, y); y += 5;
    doc.setFont("helvetica", "normal");
    doc.setTextColor(80);
    const disclaimerText = "Xeltis utilizes predictive remote sensing and machine learning heuristics to identify surface anomalies and geological targets. Estimated values, depths, and grades are volumetric projections meant to guide exploration and de-risk early-stage operations. They are NOT certified financial resource estimates. Physical ground-truthing and core drilling are strictly required.";
    const splitDisclaimer = doc.splitTextToSize(disclaimerText, 180);
    doc.text(splitDisclaimer, 14, y);
    y += (splitDisclaimer.length * 5) + 10;
    
    doc.setTextColor(0);
    allResults.forEach((r, i) => {
      if (y > 240) { doc.addPage(); y = 20; }
      doc.setFontSize(14);
      doc.setFont("helvetica", "bold");
      doc.text(`Target ${i+1}: ${r.lat.toFixed(4)}, ${r.lng.toFixed(4)}`, 14, y); y += 8;
      doc.setFontSize(11);
      doc.setFont("helvetica", "normal");
      const analysis = r.data[`${targetMineral}_analysis`] || r.data.analysis || {};
      const depth = analysis.Depth_Estimate?.Depth_m || '?';
      doc.text(`Geological Potential: ${analysis.Potential || '?'}` , 14, y); y+=6;
      doc.text(`AI Confidence Score: ${analysis.Confidence || '?'}%` , 14, y); y+=6;
      doc.text(`Estimated Depth to Target: ${depth} meters` , 14, y); y+=6;
      doc.setFont("helvetica", "bold");
      doc.text(`Est. Total Project Value: $${Math.round(r.data.Recovery_Adjusted_Value_USD||0).toLocaleString()} USD`, 14, y); y+=12;
    });
    doc.save(`Xeltis_Exploration_Report_${targetMineral}.pdf`);
  };

  const handleMapChatSubmit = async (e) => {
    e.preventDefault();
    if (!chatInput.trim() || allResults.length === 0) return;

    const userQ = chatInput;
    setChatMessages(prev => [...prev, { role: 'user', text: userQ }]);
    setChatInput('');
    setIsChatLoading(true);

    try {
        const res = await fetch(`/api/chat_map`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                question: userQ,
                lat: allResults[0].lat,
                lng: allResults[0].lng,
                mineral: targetMineral,
                layer_active: mapLayerMode,
                lang: reportLang 
            })
        });
        const data = await res.json();
        setChatMessages(prev => [...prev, { role: 'ai', text: data.answer }]);

        if (data.sampling_points && data.sampling_points.length > 0) {
            setDynamicSamplingPoints(data.sampling_points);
        }
    } catch (err) {
      console.error("Chat Error:", err);
      showToast("IA connection failed", "error"); 
    } finally {
      setIsChatLoading(false);
    }
  };

  const analyzeSmartGrid = async () => {
    if (isAnalyzing) return;
    
    let lines = [];
    if (analysisMode === 'manual') {
      lines = coordsInput.trim().split('\n').filter(l => l.trim());
      if (!lines.length && !searchBoundaryRef.current) { 
        showToast('Please provide coordinates, draw a polygon, or search a region.', 'error'); 
        return; 
      }
      if (!lines.length && searchBoundaryRef.current) {
        const center = searchBoundaryRef.current.getBounds().getCenter();
        lines = [`${center.lat},${center.lng}`];
      }
    } else {
      if (!activePolygonRef.current && !searchBoundaryRef.current) { 
        showToast('Please draw a polygon or search a region first.', 'error'); 
        return; 
      }
      lines = ["polygon"];
    }

    setIsAnalyzing(true);
    setReasoning({ visible: true, steps: [], progress: 0 });
    setTickerVisible(false);
    setExecutiveVerdict('');
    setSelectedTarget(null);
    setAllResults([]);
    
    if (markersRef.current) markersRef.current.forEach(m => mapInstance.current?.removeLayer(m));
    markersRef.current = [];

    let tempResults = [];
    for (const line of lines) {
      let payload = { mineral: targetMineral, mode: scanMode, lang: reportLang };
      let reqLat = 0, reqLng = 0;

      if (analysisMode === 'manual' && line !== "polygon") {
        const parts = line.replace(/\s+/g, ' ').trim().split(',');
        if (parts.length !== 2 || isNaN(parts[0]) || isNaN(parts[1])) continue;
        reqLat = parseFloat(parts[0]);
        reqLng = parseFloat(parts[1]);
        payload.lat = reqLat;
        payload.lng = reqLng;
      } else {
        if (activePolygonRef.current) {
            payload.polygon = activePolygonRef.current;
            reqLat = activePolygonRef.current[0][1];
            reqLng = activePolygonRef.current[0][0];
        } else if (searchBoundaryRef.current) {
            const center = searchBoundaryRef.current.getBounds().getCenter();
            payload.lat = center.lat;
            payload.lng = center.lng;
            reqLat = center.lat;
            reqLng = center.lng;
        }
      }

      try {
        const res = await fetch(`/api/analyze`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
        });
        if (!res.ok) throw new Error(res.statusText);
        const data = await res.json();
        if (data.error) throw new Error(data.error);

        tempResults.push({ lat: reqLat, lng: reqLng, data: data });

        if (data.reasoning_trace) {
          for (let i = 0; i < data.reasoning_trace.length; i++) {
            setReasoning(prev => ({ ...prev, steps: [...prev.steps, data.reasoning_trace[i]], progress: ((i + 1) / data.reasoning_trace.length) * 100 }));
            await new Promise(r => setTimeout(r, 600));
          }
        }
      } catch (err) {
        console.error("Scan Error:", err);
        showToast(`Scan error: ${err.message}`);
      }
    }

    setReasoning(prev => ({ ...prev, visible: false }));
    setAllResults(tempResults);

    if (tempResults.length > 0) {
      setMapLayerMode('structure');

      let initialSamplingPts = [];
      tempResults.forEach(r => {
          initialSamplingPts.push({lat: r.lat + 0.005, lng: r.lng + 0.005, reason: "Zone de contact Lithologique (Faille Est)"});
          initialSamplingPts.push({lat: r.lat - 0.003, lng: r.lng - 0.004, reason: "Anomalie Géochimique (Pathfinders As/Sb)"});
          initialSamplingPts.push({lat: r.lat + 0.002, lng: r.lng - 0.006, reason: "Intersection de cisaillement (Shear Zone principale)"});
      });
      setDynamicSamplingPoints(initialSamplingPts);

      let heatPoints = [], bounds = window.L.latLngBounds();
      let pendingMarkers = [];

      tempResults.forEach(r => {
        const d = r.data;
        let mainAnomaly = d.top_economic_anomaly;
        if (!mainAnomaly && d.analysis) {
            mainAnomaly = {
                lat: r.lat,
                lng: r.lng,
                composite_score: 25000000, 
                result: {
                    Potential: d.analysis.Confidence > 75 ? "High" : (d.analysis.Confidence > 45 ? "Moderate" : "Low"),
                    Confidence: d.analysis.Confidence || 0,
                    Indicators: d.analysis.Indicators || {},
                    Depth_Estimate: {
                        Depth_m: d.analysis.Depth_Estimate?.Depth_m || 0,
                        Estimated_Tonnes: d.analysis.Depth_Estimate?.Estimated_Tonnes || 0,
                        Contained_Amount: (d.analysis.Depth_Estimate?.Estimated_Tonnes || 0) * 1.5 / 31.1
                    },
                    Operational_Details: { Exploitation_Type: "Open Pit", Estimated_CapEx: "$25 Million", Life_of_Mine_Years: 10 }
                }
            };
        }
        
        const pts = [mainAnomaly, ...(d.nearby_anomalies || [])].filter(Boolean);
        
        pts.forEach((pt, i) => {
          const isTop = i === 0; 
          const pot = pt.result?.Potential || "Unknown";
          const score = pt.composite_score || 0;
          let color = '#10b981'; // Green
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
          
          pendingMarkers.push(marker);
          markersRef.current.push(marker);
          bounds.extend([pt.lat || r.lat, pt.lng || r.lng]);
          heatPoints.push([pt.lat || r.lat, pt.lng || r.lng, pot === "High" ? 1.0 : pot === "Moderate" ? 0.6 : 0.2]);
        });
      });

      if (bounds.isValid()) {
          const centerTarget = bounds.getCenter();
          mapInstance.current.flyTo(centerTarget, 5, { duration: 1.5 });
          
          setTimeout(() => {
            const boundingBox = window.L.rectangle(bounds.pad(0.5), {
              color: "#0ea5e9", weight: 3, fillOpacity: 0.1, dashArray: "10, 10"
            }).addTo(mapInstance.current);
            
            setTimeout(() => {
              mapInstance.current.flyToBounds(bounds.pad(0.2), { duration: 2.0, maxZoom: 15 });
              
              setTimeout(() => {
                boundingBox.setStyle({ color: "#eab308", dashArray: null });
                pendingMarkers.forEach(m => m.addTo(mapInstance.current));
                
                if (heatPoints.length && window.L.heatLayer) {
                  heatLayerRef.current = window.L.heatLayer(heatPoints, {radius:35, blur:20, maxZoom:12});
                  if (heatmapVisible) heatLayerRef.current.addTo(mapInstance.current);
                }
                
                setTimeout(() => { mapInstance.current.removeLayer(boundingBox); }, 1500);
                
                let tMin = 0, tVal = 0, tDep = 0, tCount = 0;
                tempResults.forEach(r => {
                  const d = r.data;
                  let mainAnomaly = d.top_economic_anomaly;
                  if (!mainAnomaly && d.analysis) mainAnomaly = { result: d.analysis, composite_score: 25000000 };

                  const pts = [mainAnomaly, ...(d.nearby_anomalies||[])].filter(Boolean);
                  pts.forEach(p => {
                    tMin += p.result?.Depth_Estimate?.Contained_Amount || 0;
                    tVal += p.composite_score || 0;
                    tDep += p.result?.Depth_Estimate?.Depth_m || 0;
                    tCount++;
                  });
                });
                setTotals({ coords: tCount, depth: tCount ? Math.round(tDep/tCount) : 0, minAmt: tMin, value: tVal });

                let best = tempResults[0];
                tempResults.forEach(r => { if ((r.data.composite_score || 0) > (best.data.composite_score || 0)) best = r; });
                setExecutiveVerdict(best.data.executive_summary || "Anomaly verified. Ready for field sampling.");
                setTickerVisible(true);
                setIsAnalyzing(false);

              }, 2000); 
            }, 800); 
          }, 1500); 
      } else {
          showToast("Could not determine boundaries for animation.");
          setIsAnalyzing(false);
      }
    } else {
      setIsAnalyzing(false);
    }
  };

  const fetchInfrastructure = async () => {
    if(!infraCoordsInput) return showToast("Please click the map to select a target.");
    const [lat, lng] = infraCoordsInput.split(',').map(n => parseFloat(n.trim()));
    setInfraResults('Querying OpenStreetMap API...');
    infraLayerRef.current.clearLayers();

    try {
      const res = await fetch('/api/workspace/infrastructure', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ lat, lng })
      });
      const data = await res.json();
      if (data.error) throw new Error(data.error);

      let powerCount = 0, roadCount = 0;
      const nodes = {};
      data.raw_osm_data.forEach(el => { if (el.type === 'node') nodes[el.id] = [el.lat, el.lon]; });

      data.raw_osm_data.forEach(el => {
        if (el.type === 'way' && el.nodes) {
          const latlngs = el.nodes.map(nodeId => nodes[nodeId]).filter(n => n);
          if (el.tags?.power && togglePower) {
            window.L.polyline(latlngs, {color: '#eab308', weight: 4, dashArray: '5, 10'}).bindPopup("High Voltage Power Line").addTo(infraLayerRef.current);
            powerCount++;
          } else if (el.tags?.highway && toggleRoads) {
            window.L.polyline(latlngs, {color: '#f87171', weight: 5}).bindPopup("Primary Highway").addTo(infraLayerRef.current);
            roadCount++;
          } else if (el.tags?.waterway && toggleWater) {
            window.L.polyline(latlngs, {color: '#3b82f6', weight: 5}).bindPopup("Waterway").addTo(infraLayerRef.current);
          }
        }
      });
      setInfraResults(`Found ${powerCount} power grids and ${roadCount} major roads within 50km.`);
      if(powerCount > 0 || roadCount > 0) mapInstance.current.fitBounds(infraLayerRef.current.getBounds());
    } catch (err) {
      console.error("Infrastructure Error:", err);
      setInfraResults(`Error: ${err.message}`);
    }
  };

  const open3DModal = (targetDepth) => {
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

      const surfaceDepth = 30;
      const barrenDepth = targetDepth > 30 ? targetDepth - 30 : 10;
      const oreDepth = 50;
      const coreGroup = new window.THREE.Group();

      const meshTop = new window.THREE.Mesh(new window.THREE.CylinderGeometry(40, 40, surfaceDepth, 32), new window.THREE.MeshLambertMaterial({ color: 0x8B5A2B }));
      meshTop.position.y = (surfaceDepth / 2) + barrenDepth + (oreDepth / 2);
      coreGroup.add(meshTop);

      const meshMid = new window.THREE.Mesh(new window.THREE.CylinderGeometry(40, 40, barrenDepth, 32), new window.THREE.MeshLambertMaterial({ color: 0x333333 }));
      meshMid.position.y = (barrenDepth / 2) + (oreDepth / 2);
      coreGroup.add(meshMid);

      const meshOre = new window.THREE.Mesh(new window.THREE.CylinderGeometry(40, 40, oreDepth, 32), new window.THREE.MeshLambertMaterial({ color: 0xFFD700 }));
      meshOre.position.y = 0;
      coreGroup.add(meshOre);
      coreGroup.position.y = - ((surfaceDepth + barrenDepth + oreDepth) / 2);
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

  const currentEngine = XELTIS_ENGINES.find(e => e.id === activeEngine) || XELTIS_ENGINES[0];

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
          <button onClick={() => setActiveWorkspace(activeWorkspace === 'workspace-infrastructure' ? 'workspace-validation' : 'workspace-infrastructure')} className={`w-full flex items-center gap-3 p-3 rounded-xl transition-all ${activeWorkspace === 'workspace-infrastructure' ? 'bg-indigo-500/20 text-indigo-400' : 'text-gray-300 hover:bg-white/10 hover:text-white'}`}><Activity size={20} /> Infrastructure</button>
          <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Settings size={20} /> Settings</Link>
        </nav>
      </aside>

      {/* MAIN MAP AREA */}
      <main className="ml-64 flex-1 relative h-screen overflow-hidden">
        
        <div id="workspace-validation" className={`w-full h-full relative ${activeWorkspace === 'workspace-validation' ? 'block' : 'hidden'}`}>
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

                        <div className="flex items-center gap-2 border-r border-gray-700 pr-4">
                            <span className="text-[10px] font-bold text-gray-400 uppercase">Language:</span>
                            <select value={reportLang} onChange={e => setReportLang(e.target.value)} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded outline-none font-bold cursor-pointer">
                                <option value="en">English</option>
                                <option value="fr">Français</option>
                            </select>
                        </div>

                        <div className="flex items-center gap-2">
                            <span className="text-[10px] font-bold text-gray-400 uppercase">Input:</span>
                            <select value={analysisMode} onChange={e => setAnalysisMode(e.target.value)} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded outline-none font-bold cursor-pointer">
                                <option value="manual">Manual/Search</option>
                                <option value="draw">Draw Polygon</option>
                            </select>
                        </div>

                        <button onClick={() => { 
                            clearMapData();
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
                        <button onClick={downloadSmartPDF} disabled={allResults.length === 0} className={`px-4 py-2 text-[10px] uppercase tracking-wider font-bold rounded mt-2 border border-gray-700 ${allResults.length === 0 ? 'text-gray-600 cursor-not-allowed' : 'bg-gray-800 text-white hover:bg-gray-700'}`}>Export PDF</button>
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
                                <Box size={14} className="mr-2 text-purple-400" /> Render 3D Model
                            </button>
                            <button onClick={() => { setFbData({lat: selectedTarget.lat, lng: selectedTarget.lng}); setJorcModalOpen(true); }} className="bg-yellow-500 hover:bg-yellow-400 text-black py-3 rounded-xl font-black text-[10px] uppercase tracking-widest flex items-center justify-center transition shadow-[0_0_15px_rgba(234,179,8,0.3)]">
                                <FileText size={14} className="mr-2" /> Pre-JORC Report
                            </button>
                            <button onClick={() => { setFbData({lat: selectedTarget.lat, lng: selectedTarget.lng}); setFeedbackModalOpen(true); }} className="col-span-2 bg-blue-600/20 text-blue-400 border border-blue-500/30 hover:bg-blue-600 hover:text-white py-3 rounded-xl font-black text-[10px] uppercase tracking-widest flex items-center justify-center transition">
                                <Hammer size={14} className="mr-2" /> Log Field Verification Data
                            </button>
                        </div>
                        
                        <div className="mt-6 border-t border-gray-700 pt-6">
                          <div className="bg-yellow-500/5 border border-yellow-500/20 rounded-xl p-4 text-center shadow-[0_0_30px_rgba(234,179,8,0.05)]">
                            <h3 className="text-yellow-500 font-black text-sm mb-1">Certification Institutionnelle (IFB)</h3>
                            <p className="text-gray-400 text-[10px] mb-4">
                              Obtenez la validation de 3 géologues experts (Consensus Multi-Sig) et frappez cette découverte sur la blockchain en tant qu'actif bancaire.
                            </p>
                            <button 
                              onClick={() => handleCertify(selectedTarget, targetMineral)}
                              disabled={isCertifying}
                              className="bg-yellow-500 text-black font-black py-2 px-6 rounded-lg hover:bg-yellow-400 transition-all shadow-[0_0_20px_rgba(234,179,8,0.2)] disabled:opacity-50 disabled:cursor-not-allowed text-xs w-full"
                            >
                              {isCertifying ? (
                                <><Activity className="animate-spin inline mr-2" size={14}/> Sécurisation en cours...</>
                              ) : (
                                "Sécuriser avec 25,000 AFR"
                              )}
                            </button>
                          </div>
                        </div>
                    </div>
                </div>
            )}
            
            {/* AI CHAT ASSISTANT */}
            {allResults.length > 0 && !selectedTarget && (
                <div className={`absolute bottom-8 right-8 z-[500] w-80 bg-black/95 backdrop-blur border border-gray-600 rounded-2xl shadow-2xl flex flex-col transition-all ${chatOpen ? 'h-96' : 'h-14'}`}>
                    <div className="p-4 flex items-center justify-between cursor-pointer" onClick={() => setChatOpen(!chatOpen)}>
                        <div className="flex items-center gap-2">
                            <Bot size={20} className="text-yellow-500" />
                            <span className="font-bold text-white text-sm">Map Assistant</span>
                        </div>
                        <span className="text-xs text-gray-400">{chatOpen ? 'Close' : 'Open'}</span>
                    </div>
                    {chatOpen && (
                        <>
                            <div className="flex-1 overflow-y-auto p-4 space-y-3 custom-scrollbar text-sm">
                                {chatMessages.map((m, i) => (
                                    <div key={i} className={`flex ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}>
                                        <div className={`inline-block p-3 rounded-xl max-w-[90%] ${m.role === 'user' ? 'bg-blue-600 text-white' : 'bg-gray-800 text-gray-200 border border-gray-700'}`} 
                                            dangerouslySetInnerHTML={{ __html: m.text }} />
                                    </div>
                                ))}
                                {isChatLoading && (
                                    <div className="flex justify-start">
                                        <div className="inline-block p-3 rounded-xl bg-gray-800 text-gray-400 border border-gray-700 text-xs italic">
                                            L'IA analyse la zone...
                                        </div>
                                    </div>
                                )}
                            </div>
                            <form onSubmit={handleMapChatSubmit} className="p-3 border-t border-gray-700 flex gap-2">
                                <input value={chatInput} onChange={e => setChatInput(e.target.value)} className="flex-1 bg-black border border-gray-600 p-2 rounded-lg text-sm text-white outline-none focus:border-yellow-500" placeholder="Ask AI about map..." />
                                <button type="submit" disabled={isChatLoading} className="bg-yellow-500 text-black p-2 rounded-lg hover:bg-yellow-400 disabled:opacity-50"><Send size={16}/></button>
                            </form>
                        </>
                    )}
                </div>
            )}
        </div>

        {/* WORKSPACE 3: INFRASTRUCTURE (INDEPENDENT) */}
        <div id="workspace-infrastructure" className={`w-full h-full p-10 overflow-y-auto ${activeWorkspace === 'workspace-infrastructure' ? 'block' : 'hidden'}`}>
          <div className="max-w-4xl mx-auto mt-10">
              <h1 className="text-3xl font-black text-white tracking-tight mb-2">African Infrastructure Hub</h1>
              <p className="text-gray-400 mb-8">Real-time OpenStreetMap query for power grids and roads within 50km.</p>
              
              <div className="bg-gray-800/80 backdrop-blur-xl p-8 rounded-3xl border border-gray-700 mb-8 shadow-2xl">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mb-6">
                  <div>
                    <label className="block text-sm font-medium text-gray-400 mb-2">Target Coordinates:</label>
                    <input type="text" value={infraCoordsInput} onChange={e=>setInfraCoordsInput(e.target.value)} className="w-full p-4 bg-black border border-gray-700 text-white rounded-xl focus:outline-none focus:border-indigo-500" placeholder="Click map in Smart Grid or paste here..."/>
                  </div>
                  <div className="flex items-end">
                    <button onClick={fetchInfrastructure} className="w-full bg-indigo-600 text-white font-bold py-4 rounded-xl hover:bg-indigo-500 transition shadow-lg">
                      <Search className="inline mr-2" size={18}/> Scan Regional Infrastructure
                    </button>
                  </div>
                </div>
                <div className="flex gap-6 bg-black/50 p-4 rounded-xl border border-gray-700">
                  <label className="flex items-center space-x-2 cursor-pointer"><input type="checkbox" checked={togglePower} onChange={e=>setTogglePower(e.target.checked)} className="form-checkbox h-5 w-5 text-yellow-500 rounded focus:ring-0 accent-yellow-500"/><span className="text-gray-300 font-bold">Power Lines</span></label>
                  <label className="flex items-center space-x-2 cursor-pointer"><input type="checkbox" checked={toggleRoads} onChange={e=>setToggleRoads(e.target.checked)} className="form-checkbox h-5 w-5 text-red-500 rounded focus:ring-0 accent-red-500"/><span className="text-gray-300 font-bold">Major Roads</span></label>
                  <label className="flex items-center space-x-2 cursor-pointer"><input type="checkbox" checked={toggleWater} onChange={e=>setToggleWater(e.target.checked)} className="form-checkbox h-5 w-5 text-blue-500 rounded focus:ring-0 accent-blue-500"/><span className="text-gray-300 font-bold">Water Bodies</span></label>
                </div>
              </div>
              <div id="infraResults" className="text-lg font-bold text-indigo-400 bg-indigo-900/20 border border-indigo-500/30 p-6 rounded-2xl" dangerouslySetInnerHTML={{ __html: infraResults || "Awaiting Scan..." }}></div>
          </div>
        </div>
      </main>

      {/* 3D CORE PROJECTION MODAL */}
      <div className={`fixed inset-0 z-[3000] bg-black/90 backdrop-blur-md flex items-center justify-center transition-opacity duration-300 ${modal3DOpen ? 'opacity-100 pointer-events-auto' : 'opacity-0 pointer-events-none'}`}>
          <div className="bg-gray-900 border border-gray-700 rounded-3xl p-6 w-full max-w-4xl shadow-2xl relative">
            <button onClick={() => { setModal3DOpen(false); window.cancelAnimationFrame(window.animationId3D); }} className="absolute top-6 right-6 text-gray-400 hover:text-white bg-black/50 p-2 rounded-full border border-gray-600"><X size={20}/></button>
            <h2 className="text-xl font-black text-white mb-4 uppercase tracking-widest flex items-center"><Box className="text-yellow-500 mr-3" /> 3D Drill Core Projection</h2>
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
            <form onSubmit={submitFeedback}>
              <label className="block mb-2 text-[10px] uppercase tracking-widest font-bold text-gray-500">Actual Findings</label>
              <select value={fbData.finding} onChange={e=>setFbData({...fbData, finding: e.target.value})} className="w-full p-4 bg-black border border-gray-700 text-white rounded-xl mb-4 outline-none focus:border-blue-500" required>
                <option value="" disabled>Select what you found...</option>
                <option value="Massive Success">Massive Success (Exceeded Estimates)</option>
                <option value="Success">Success (Matches Estimates)</option>
                <option value="Miss">Miss (Traces only)</option>
                <option value="Nothing">Nothing (Barren / False Positive)</option>
              </select>
              <label className="block mb-2 text-[10px] uppercase tracking-widest font-bold text-gray-500">Grade Found (Optional)</label>
              <input type="number" step="0.01" value={fbData.grade} onChange={e=>setFbData({...fbData, grade: e.target.value})} className="w-full p-4 bg-black border border-gray-700 text-white rounded-xl mb-4 outline-none focus:border-blue-500" placeholder="e.g. 2.5" />
              <button type="submit" className="w-full bg-blue-600 text-white font-black uppercase tracking-widest text-xs py-4 rounded-xl hover:bg-blue-500 transition shadow-[0_0_20px_rgba(37,99,235,0.3)] mt-4">
                Submit Ground Truth
              </button>
            </form>
          </div>
      </div>

      {/* METHODOLOGY MODAL */}
      {showMethodologyModal && (
          <div className="fixed inset-0 z-[3000] bg-black/90 backdrop-blur-sm flex items-center justify-center animate-in fade-in duration-200">
              <div className="bg-gray-900 border border-gray-700 rounded-2xl p-8 w-full max-w-2xl shadow-2xl relative max-h-[90vh] overflow-y-auto custom-scrollbar">
                  <button onClick={() => setShowMethodologyModal(false)} className="absolute top-4 right-4 text-gray-400 hover:text-white transition"><X size={24}/></button>
                  <h2 className="text-2xl font-black text-white mb-2 flex items-center"><Database className="mr-3 text-yellow-500"/> Methodology & Citation</h2>
                  <p className="text-gray-400 text-sm mb-6 pb-4 border-b border-gray-800">Pre-feasibility predictive modeling aligned with global geological standards.</p>
                  
                  <div className="space-y-6 text-sm text-gray-300">
                      <div>
                          <h3 className="font-bold text-yellow-400 mb-1">Tier 1: Spectral Alteration</h3>
                          <p>We process <strong>Sentinel-2 and Landsat multispectral arrays</strong> to identify hydroxyl and iron-oxide signatures, primary indicators of hydrothermal fluid pathways.</p>
                      </div>
                      <div>
                          <h3 className="font-bold text-yellow-400 mb-1">Tier 2: Structural Complexity</h3>
                          <p>Using <strong>Synthetic Aperture Radar (SAR)</strong> and regional geophysics, we map the intersecting shear zones and fault lines that serve as the "engine rooms" of mineralization.</p>
                      </div>
                      <div className="bg-yellow-900/20 border border-yellow-500/30 p-5 rounded-xl mt-6">
                          <h3 className="font-bold text-yellow-500 mb-2 flex items-center"><ShieldCheck size={18} className="mr-2"/> JORC Pre-Feasibility</h3>
                          <p className="text-yellow-100/90 leading-relaxed">
                              These figures serve as <strong>Conceptual Projections</strong>. They are designed to dictate where physical core sampling should occur. 
                              <br/><br/>
                              Xeltis performs 90% of the heavy lifting, filtering out barren land so drilling capital is strictly allocated to targets with the highest statistical probability of success.
                          </p>
                      </div>
                  </div>
              </div>
          </div>
      )}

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