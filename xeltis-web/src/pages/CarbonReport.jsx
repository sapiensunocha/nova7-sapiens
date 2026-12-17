import React, { useState, useEffect, useRef, useMemo } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { 
  Search, Layers, Target, Activity, Crosshair, List, BarChart3, X, Cpu, 
  Filter, Trash2, Shield, HardHat, TreePine, LineChart, LayoutDashboard, 
  Map as MapIcon, Store, Settings, UserCircle, LogOut, Grid, Globe, DollarSign, Info, Terminal, Image as ImageIcon, LayoutGrid, Sliders
} from 'lucide-react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
import 'leaflet-draw';
import 'leaflet-draw/dist/leaflet.draw.css';

// Universal Xeltis App Directory
const XELTIS_ENGINES = [
  { id: 'GOLD', path: '/map', icon: '💰', title: 'Mining Intelligence', sub: 'Mineral targeting & JORC', color: 'text-yellow-500', bg: 'bg-yellow-500/20' },
  { id: 'CARBON', path: '/carbon', icon: '🌍', title: 'Sustainability & ESG', sub: 'Carbon, Agri & IoT', color: 'text-emerald-500', bg: 'bg-emerald-500/20' },
  { id: 'INFRASTRUCTURE', path: '/infrastructure', icon: '🏗️', title: 'Infrastructure Hub', sub: 'Regional Planning & Logistics', color: 'text-indigo-500', bg: 'bg-indigo-500/20' },
  { id: 'DEFENSE', path: '/defense', icon: '🛡️', title: 'Sovereign Defense', sub: 'Tactical Recon', color: 'text-red-500', bg: 'bg-red-500/20' },
  { id: 'OPERATIONS', path: '/operations', icon: '⚙️', title: 'Operations Hub', sub: 'Asset & Fleet Telemetry', color: 'text-blue-500', bg: 'bg-blue-500/20' },
  { id: 'DISASTER', path: '/disaster', icon: '🚨', title: 'Disaster Assessment', sub: 'Humanitarian SITREP', color: 'text-rose-500', bg: 'bg-rose-500/20' }
];

const SCAN_STEPS = [
  "Connecting to Google Earth Engine...",
  "Loading ESA WorldCover 10m land classification data...",
  "Identifying unlisted forest and farmland parcels...",
  "Retrieving active market listings...",
  "Matching market data with parcel boundaries...",
  "Checking proximity to EPA Superfund and Brownfield sites...",
  "Estimating 30-year carbon yield potential...",
  "Generating final data summary..."
];

export default function LandAcquisitionEngine() {
  const navigate = useNavigate();
  const supabase = window.supabaseClient;

  // Map & API States
  const [localLat, setLocalLat] = useState(38.9072);
  const [localLng, setLocalLng] = useState(-77.0369);
  const [searchQuery, setSearchQuery] = useState('');
  const [properties, setProperties] = useState([]);
  const [selectedProperty, setSelectedProperty] = useState(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanStep, setScanStep] = useState(0); 
  const [mapLayerType, setMapLayerType] = useState('dark');
  const [clickedCoord, setClickedCoord] = useState(null); 
  
  const [activePolygon, setActivePolygon] = useState(null);
  const [hasSearchBoundary, setHasSearchBoundary] = useState(false);
  
  // App Launcher & Modal State
  const [featuresMenuOpen, setFeaturesMenuOpen] = useState(false);
  const [showMethodologyModal, setShowMethodologyModal] = useState(false);

  // Map Legend Visibility Toggles
  const [showOffMarket, setShowOffMarket] = useState(true);
  const [showOnMarket, setShowOnMarket] = useState(true);
  const [showExcluded, setShowExcluded] = useState(true);

  // INTERACTIVE AI WEIGHTS
  const [aiWeights, setAiWeights] = useState({ carbon: 8, ndvi: 5, slope: 3 });
  const [colorMode, setColorMode] = useState('status'); // 'status' or 'score'

  // DYNAMIC ADVANCED FILTERS
  const [minAcres, setMinAcres] = useState(10);
  const [maxAcres, setMaxAcres] = useState(5000);
  const [statusFilter, setStatusFilter] = useState('ALL'); 
  const [minCarbon, setMinCarbon] = useState(0);
  
  const [areaMetrics, setAreaMetrics] = useState(null);
  const [aiSummary, setAiSummary] = useState("");
  const [displayedSummary, setDisplayedSummary] = useState("");
  const [showDataView, setShowDataView] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  
  const mapRef = useRef(null);
  const mapInstance = useRef(null);
  const propertyMarkersGroupRef = useRef(null);
  const searchBoundaryRef = useRef(null);
  const drawnItemsRef = useRef(null);
  const darkLayerRef = useRef(null);
  const satelliteLayerRef = useRef(null);

  // -------------------------------------------------------------
  // INITIALIZE MAP
  // -------------------------------------------------------------
  useEffect(() => {
    if (mapRef.current && !mapInstance.current) {
      mapInstance.current = L.map(mapRef.current, { 
          zoomControl: false,
          touchZoom: true,
          scrollWheelZoom: true
      }).setView([localLat, localLng], 12);
      
      darkLayerRef.current = L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', { maxZoom: 19 });
      satelliteLayerRef.current = L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}', { maxZoom: 20 });
      darkLayerRef.current.addTo(mapInstance.current);

      L.control.scale({ position: 'bottomleft', imperial: true, metric: true }).addTo(mapInstance.current);

      if (L.Control.Draw) {
        drawnItemsRef.current = new L.FeatureGroup();
        mapInstance.current.addLayer(drawnItemsRef.current);

        const drawControl = new L.Control.Draw({
            edit: { featureGroup: drawnItemsRef.current },
            draw: {
                polygon: { allowIntersection: false, shapeOptions: { color: '#10b981', fillOpacity: 0.2 } },
                rectangle: { shapeOptions: { color: '#10b981' } },
                circle: false, circlemarker: false, marker: false, polyline: false
            }
        });
        mapInstance.current.addControl(drawControl);
      }

      mapInstance.current.on(L.Draw.Event.CREATED, (e) => {
          drawnItemsRef.current.clearLayers(); 
          const layer = e.layer;
          drawnItemsRef.current.addLayer(layer);
          const latlngs = layer.getLatLngs()[0];
          const coords = latlngs.map(pt => [pt.lng, pt.lat]);
          coords.push([latlngs[0].lng, latlngs[0].lat]); 
          setActivePolygon(coords);
          if (searchBoundaryRef.current) {
              mapInstance.current.removeLayer(searchBoundaryRef.current);
              setHasSearchBoundary(false);
          }
      });

      mapInstance.current.on(L.Draw.Event.DELETED, () => setActivePolygon(null));
      
      mapInstance.current.on('click', (e) => {
          setClickedCoord({ lat: e.latlng.lat.toFixed(5), lng: e.latlng.lng.toFixed(5) });
          setTimeout(() => setClickedCoord(null), 4000);
      });

      propertyMarkersGroupRef.current = L.layerGroup().addTo(mapInstance.current);
      L.control.zoom({ position: 'bottomright' }).addTo(mapInstance.current);
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!aiSummary) { setDisplayedSummary(""); return; }
    let i = 0; setDisplayedSummary("");
    const intervalId = setInterval(() => {
      setDisplayedSummary(aiSummary.slice(0, i + 1));
      i++;
      if (i > aiSummary.length) clearInterval(intervalId);
    }, 25);
    return () => clearInterval(intervalId);
  }, [aiSummary]);

  useEffect(() => {
    if (mapInstance.current && localLat && localLng && !searchBoundaryRef.current && !activePolygon) {
      mapInstance.current.flyTo([localLat, localLng], 12);
    }
  }, [localLat, localLng, activePolygon]);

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

  const dataRanges = useMemo(() => {
      if (!properties || properties.length === 0) return null;
      let minA = Infinity, maxA = 0, minC = Infinity, maxC = 0, minY = Infinity, maxY = 0;
      
      properties.forEach(p => {
         const acres = parseFloat(p.acreage) || 0;
         if (acres < minA && acres > 0) minA = acres;
         if (acres > maxA) maxA = acres;
         const c = p.esg?.carbon_yield_30yr_tons || 0;
         if (c < minC) minC = c;
         if (c > maxC) maxC = c;
         let y = new Date().getFullYear();
         if (typeof p.last_sale_year === 'string' && !p.last_sale_year.includes('ACTIVE')) {
             const match = p.last_sale_year.match(/\d{4}/);
             if (match) y = parseInt(match[0], 10);
         }
         if (y < minY) minY = y;
         if (y > maxY) maxY = y;
      });
      
      return { 
          minA: minA === Infinity ? 0 : Math.floor(minA), maxA: Math.ceil(maxA), 
          minC: minC === Infinity ? 0 : Math.floor(minC), maxC: Math.ceil(maxC), 
          minY: minY === Infinity ? 1970 : minY, maxY 
      };
  }, [properties]);

  const filteredProperties = useMemo(() => {
      return properties.filter(p => {
          const acres = parseFloat(p.acreage);
          if (!isNaN(acres) && (acres < minAcres || acres > maxAcres)) return false;
          
          const isOffMarket = p.status.toUpperCase().includes('OFF');
          const isOnMarket = !isOffMarket;

          if (statusFilter === 'ON_MARKET' && !isOnMarket) return false;
          if (statusFilter === 'OFF_MARKET' && isOnMarket) return false;
          
          const carbon = parseFloat(p.esg?.carbon_yield_30yr_tons) || 0;
          if (carbon < minCarbon) return false;
          
          return true;
      });
  }, [properties, minAcres, maxAcres, statusFilter, minCarbon]);

  const filteredIds = useMemo(() => new Set(filteredProperties.map(p => p.id)), [filteredProperties]);

  // -------------------------------------------------------------
  // MARKER LOGIC: CUSTOM AI CALCULATION & TOGGLES
  // -------------------------------------------------------------
  useEffect(() => {
      if (!mapInstance.current || !propertyMarkersGroupRef.current) return;
      propertyMarkersGroupRef.current.clearLayers();

      if (properties.length === 0) {
          setAreaMetrics(null);
          return;
      }

      let totalAcres = 0; let onMarket = 0; let highLikelihood = 0;
      
      const maxCarbon = dataRanges ? dataRanges.maxC : 1;

      properties.forEach((prop) => {
          totalAcres += (typeof prop.acreage === 'number' ? prop.acreage : 0);
          const isOffMarket = prop.status.toUpperCase().includes('OFF');
          if (!isOffMarket) onMarket++;
      });
      
      properties.forEach((prop, index) => {
          const isFiltered = filteredIds.has(prop.id);
          const isOffMarket = prop.status.toUpperCase().includes('OFF');
          
          // --- VISIBILITY CHECKS ---
          if (isFiltered && isOffMarket && !showOffMarket) return;
          if (isFiltered && !isOffMarket && !showOnMarket) return;
          if (!isFiltered && !showExcluded) return;

          // --- CUSTOM AI SCORE CALCULATION ---
          const normCarbon = ((prop.esg?.carbon_yield_30yr_tons || 0) / (maxCarbon || 1)) * 100;
          const normNDVI = (prop.esg?.ndvi_score || prop.ndvi || 0) * 100;
          const slopeDeg = prop.infrastructure?.terrain_slope_degrees || 0;
          const normSlope = Math.max(0, 100 - (slopeDeg / 45) * 100); 

          const totalWeight = (aiWeights.carbon + aiWeights.ndvi + aiWeights.slope) || 1;
          const aiScore = ((normCarbon * aiWeights.carbon) + (normNDVI * aiWeights.ndvi) + (normSlope * aiWeights.slope)) / totalWeight;
          
          prop.custom_ai_score = Math.round(aiScore);
          if (prop.custom_ai_score > 75) highLikelihood++;

          let htmlContent = '';
          
          if (isFiltered) {
              let color = '';
              if (colorMode === 'status') {
                  color = isOffMarket ? '#10b981' : '#ef4444'; 
              } else {
                  if (aiScore >= 75) color = '#a855f7'; 
                  else if (aiScore >= 50) color = '#3b82f6'; 
                  else color = '#f59e0b'; 
              }

              const staggeredDelay = (index * 0.08).toFixed(2);
              htmlContent = `
                <div class="radar-wrapper" style="animation-delay: ${staggeredDelay}s; z-index: 1000;">
                  <div class="radar-pulse" style="background-color:${color};"></div>
                  <div class="radar-core" style="background-color:${color}; box-shadow: 0 0 15px ${color};"></div>
                </div>
              `;
          } else {
              htmlContent = `
                <div style="width: 12px; height: 12px; background-color: #6b7280; border: 2px solid #d1d5db; border-radius: 50%; opacity: 0.9; cursor: pointer; transition: all 0.2s; box-shadow: 0 0 8px rgba(0,0,0,0.8);" 
                     onmouseover="this.style.opacity='1'; this.style.backgroundColor='#9ca3af'; this.style.transform='scale(1.2)';" 
                     onmouseout="this.style.opacity='0.9'; this.style.backgroundColor='#6b7280'; this.style.transform='scale(1)';">
                </div>
              `;
          }
          
          const dotIcon = L.divIcon({
              className: isFiltered ? 'custom-radar-marker' : 'custom-ghost-marker',
              html: htmlContent,
              iconSize: isFiltered ? [24, 24] : [12, 12],
          });
          
          const marker = L.marker([prop.lat, prop.lng], { icon: dotIcon });
          marker.on('click', () => {
              setSelectedProperty(prop);
              mapInstance.current.flyTo([prop.lat, prop.lng], 16, { duration: 1.0 });
          });
          propertyMarkersGroupRef.current.addLayer(marker);
      });

      setAreaMetrics({ 
          total: properties.length, 
          filtered: filteredProperties.length,
          acres: totalAcres.toFixed(1), 
          onMarket, 
          offMarket: properties.length - onMarket, 
          highLikelihood 
      });

  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [properties, filteredProperties, filteredIds, showOffMarket, showOnMarket, showExcluded, aiWeights, colorMode]);

  const handleSearch = async (e) => {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    try {
      const res = await fetch(`https://nominatim.openstreetmap.org/search?format=json&q=${encodeURIComponent(searchQuery)}&polygon_geojson=1`);
      const data = await res.json();
      if (data && data.length > 0) {
        const location = data[0];
        setLocalLat(parseFloat(location.lat));
        setLocalLng(parseFloat(location.lon));
        
        if (mapInstance.current) {
            mapInstance.current.flyTo([parseFloat(location.lat), parseFloat(location.lon)], 12, {
                duration: 2.5, easeLinearity: 0.25
            });
        }
        if (searchBoundaryRef.current) {
            mapInstance.current.removeLayer(searchBoundaryRef.current);
            setHasSearchBoundary(false);
        }
        if (location.geojson && (location.geojson.type === 'Polygon' || location.geojson.type === 'MultiPolygon')) {
            searchBoundaryRef.current = L.geoJSON(location.geojson, {
                style: { color: '#10b981', weight: 3, fillOpacity: 0.1, dashArray: '5, 10' }
            }).addTo(mapInstance.current);
            setHasSearchBoundary(true);
        }
      }
    } catch (err) { console.error("Search error:", err); }
  };

  const clearSearchBoundary = () => {
      if (searchBoundaryRef.current && mapInstance.current) {
          mapInstance.current.removeLayer(searchBoundaryRef.current);
          searchBoundaryRef.current = null;
          setHasSearchBoundary(false);
      }
  };

  const triggerScan = async () => {
    if (activePolygon) {
        const lats = activePolygon.map(p => p[1]);
        const lngs = activePolygon.map(p => p[0]);
        const sizeEstimate = (Math.max(...lats) - Math.min(...lats)) * (Math.max(...lngs) - Math.min(...lngs));
        if (sizeEstimate > 0.05) {
            setErrorMessage("The selected area is too large for detailed analysis. Please draw a smaller boundary.");
            return;
        }
    }
    
    setIsScanning(true);
    setScanStep(0); 
    setSelectedProperty(null);
    setAreaMetrics(null);
    setAiSummary("");
    setShowDataView(false);
    setErrorMessage(""); 
    setProperties([]); 
    if (propertyMarkersGroupRef.current) propertyMarkersGroupRef.current.clearLayers();
    
    const stepInterval = setInterval(() => {
        setScanStep(prev => (prev < SCAN_STEPS.length - 1 ? prev + 1 : prev));
    }, 1800); 

    try {
        const response = await fetch('/api/property_intelligence', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                lat: localLat, lng: localLng, minAcres: 0, maxAcres: 100000, polygon: activePolygon
            })
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.message || "Failed to analyze area");
        
        clearInterval(stepInterval);
        setScanStep(SCAN_STEPS.length); 
        
        setProperties(data.properties || []);
        setAiSummary(data.ai_summary || "Analysis complete. Adjust parameters to filter results.");
    } catch (err) {
        clearInterval(stepInterval);
        setErrorMessage(err.message.includes("AREA_TOO_LARGE") ? "Target area is too large." : err.message || "Connection Failed.");
    } finally {
        setTimeout(() => setIsScanning(false), 500); 
    }
  };

  const handleLogout = async () => {
    if (supabase) await supabase.auth.signOut();
    navigate('/login');
  };

  const getNdviPercentage = (ndvi) => {
      const val = parseFloat(ndvi) || 0;
      return Math.min(Math.max(((val + 1) / 2) * 100, 0), 100);
  };

  return (
    <div className="flex h-screen bg-black text-white font-sans overflow-hidden relative">
      <style>{`
        .custom-scrollbar::-webkit-scrollbar { width: 6px; height: 6px; }
        .custom-scrollbar::-webkit-scrollbar-thumb { background: #3f3f46; border-radius: 4px; }
        .table-row:hover td { background-color: rgba(16, 185, 129, 0.1); }
        .leaflet-draw-toolbar a { background-color: #111 !important; color: #10b981 !important; border-color: #333 !important; }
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
            background: linear-gradient(to bottom, rgba(16,185,129,0) 0%, rgba(16,185,129,0.15) 50%, rgba(16,185,129,0) 100%);
            background-size: 100% 20%; background-repeat: no-repeat;
            animation: scan-sweep 3s infinite linear; pointer-events: none; z-index: 400;
        }
        @keyframes scan-sweep { 0% { background-position: 0 -100%; } 100% { background-position: 0 500%; } }
        
        .radar-grid-overlay {
            position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%);
            width: 80vh; height: 80vh; border-radius: 50%;
            border: 1px solid rgba(16,185,129,0.2); box-shadow: 0 0 100px rgba(16,185,129,0.1) inset;
            animation: pulse-ring 2s infinite cubic-bezier(0.215, 0.61, 0.355, 1); pointer-events: none; z-index: 399;
        }
        @keyframes pulse-ring { 0% { transform: translate(-50%, -50%) scale(0.5); opacity: 0; } 50% { opacity: 1; } 100% { transform: translate(-50%, -50%) scale(1.5); opacity: 0; } }
      `}</style>

      <div className="fixed top-[-10%] left-[-5%] w-[500px] h-[500px] bg-blue-600/10 rounded-full blur-[150px] pointer-events-none z-0"></div>
      <div className="fixed bottom-[-10%] right-[-5%] w-[600px] h-[600px] bg-emerald-600/10 rounded-full blur-[150px] pointer-events-none z-0"></div>

      <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-[1000]">
        <div className="p-6 border-b border-white/10 flex justify-center">
          <img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} />
        </div>
        <nav className="flex-1 p-4 space-y-2">
          <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><LayoutDashboard size={20} /> Portfolio</Link>
          <Link to="/carbon" className="flex items-center gap-3 p-3 rounded-xl bg-emerald-600 text-white font-bold shadow-lg shadow-emerald-900/20"><Globe size={20} /> Sustainability & ESG</Link>
          <Link to="/resources" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Store size={20} /> Marketplace</Link>
          <Link to="/community" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Activity size={20} /> Community</Link>
          <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Settings size={20} /> Settings</Link>
        </nav>
        <div className="p-4 border-t border-white/10 space-y-2">
          <Link to="/profile" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 transition-all"><UserCircle size={20} /> Profile</Link>
          <button onClick={handleLogout} className="flex items-center gap-3 p-3 w-full rounded-xl text-red-400 hover:bg-red-500/10 transition-all"><LogOut size={20} /> Logout</button>
        </div>
      </aside>

      <main className="lg:ml-64 page-main flex-1 relative h-screen overflow-hidden">
        <div ref={mapRef} className="w-full h-full z-0"></div>
        
        {isScanning && (
            <>
                <div className="global-scanner-line"></div>
                <div className="radar-grid-overlay"></div>
            </>
        )}

        {clickedCoord && (
            <div className="absolute bottom-[20%] left-1/2 transform -translate-x-1/2 bg-black/80 backdrop-blur border border-emerald-500/50 text-emerald-400 font-mono text-[10px] px-4 py-2 rounded-full z-[1000] shadow-lg flex items-center gap-2 animate-pulse">
                <Target size={12}/> LAT: {clickedCoord.lat} | LNG: {clickedCoord.lng}
            </div>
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
                    <form onSubmit={handleSearch} className="flex-1 flex items-center bg-black/90 backdrop-blur border border-gray-800 rounded-lg p-2 shadow-2xl transition focus-within:border-emerald-500">
                        <Search size={18} className="text-gray-500 mx-2" />
                        <input type="text" value={searchQuery} onChange={e => setSearchQuery(e.target.value)} placeholder="Search Region..." className="bg-transparent text-white outline-none w-full text-sm font-mono"/>
                    </form>
                    <button onClick={triggerScan} disabled={isScanning} className={`px-6 rounded-lg font-black text-sm uppercase tracking-widest flex items-center shadow-[0_0_15px_rgba(16,185,129,0.3)] transition-all ${isScanning ? 'bg-emerald-900 text-emerald-500 cursor-not-allowed border border-emerald-500/50' : 'bg-emerald-600 hover:bg-emerald-500 text-white'}`}>
                        {isScanning ? <Activity className="animate-spin mr-2" size={16}/> : <Target className="mr-2" size={16}/>}
                        {isScanning ? 'Running Analysis...' : 'Run Analysis'}
                    </button>
                </div>

                <div className="flex items-center flex-wrap gap-3 bg-black/90 backdrop-blur border border-gray-800 rounded-lg p-2 px-4 shadow-2xl">
                    <Filter size={14} className="text-emerald-500" />
                    
                    <div className="flex items-center gap-2 border-r border-gray-700 pr-3">
                        <span className="text-[10px] font-bold text-gray-400 uppercase">Status:</span>
                        <select value={statusFilter} onChange={e => setStatusFilter(e.target.value)} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded outline-none font-bold cursor-pointer">
                            <option value="ALL">All Assets</option>
                            <option value="ON_MARKET">Zillow (Listed)</option>
                            <option value="OFF_MARKET">Off-Market</option>
                        </select>
                    </div>

                    <div className="flex items-center gap-1 border-r border-gray-700 pr-3">
                        <span className="text-[10px] font-bold text-gray-400 uppercase">Acres:</span>
                        <input type="number" value={minAcres} onChange={e => setMinAcres(Number(e.target.value))} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded w-14 text-center outline-none"/>
                        <span className="text-gray-500">-</span>
                        <input type="number" value={maxAcres} onChange={e => setMaxAcres(Number(e.target.value))} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded w-14 text-center outline-none"/>
                    </div>

                    <div className="flex items-center gap-1 border-r border-gray-700 pr-3">
                        <span className="text-[10px] font-bold text-gray-400 uppercase" title="Minimum 30-Year Carbon Yield">Min Carbon:</span>
                        <input type="number" value={minCarbon} onChange={e => setMinCarbon(Number(e.target.value))} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded w-16 text-center outline-none"/>
                        <span className="text-[10px] text-gray-500">Tons</span>
                    </div>

                    {(hasSearchBoundary || activePolygon) && (
                        <button onClick={() => { 
                            clearSearchBoundary();
                            if (drawnItemsRef.current) drawnItemsRef.current.clearLayers(); 
                            setActivePolygon(null); 
                        }} className="ml-auto flex items-center gap-2 bg-red-900/40 text-red-400 border border-red-500/50 p-1.5 px-3 rounded text-[10px] font-bold hover:bg-red-900/60 transition">
                            <Trash2 size={12}/> Clear Area
                        </button>
                    )}
                </div>

                {/* AI INTERACTIVE PARAMETER CONTROLS */}
                {properties.length > 0 && (
                    <div className="flex items-center gap-4 bg-gray-900/90 p-3 rounded-xl border border-gray-700 mt-2 backdrop-blur-md w-full shadow-2xl pointer-events-auto">
                        <span className="text-[10px] font-bold text-gray-400 uppercase tracking-widest flex items-center">
                            <Sliders size={14} className="mr-1 text-purple-400"/> AI Metric Weights
                        </span>
                        
                        <div className="flex items-center gap-2 flex-1">
                            <span className="text-[10px] text-emerald-400 font-bold w-20">Carbon Yield</span>
                            <input type="range" min="0" max="10" value={aiWeights.carbon} onChange={e => setAiWeights({...aiWeights, carbon: parseInt(e.target.value)})} className="w-full accent-emerald-500" />
                        </div>

                        <div className="flex items-center gap-2 flex-1 border-l border-gray-800 pl-4">
                            <span className="text-[10px] text-blue-400 font-bold w-16">Vegetation</span>
                            <input type="range" min="0" max="10" value={aiWeights.ndvi} onChange={e => setAiWeights({...aiWeights, ndvi: parseInt(e.target.value)})} className="w-full accent-blue-500" />
                        </div>

                        <div className="flex items-center gap-2 flex-1 border-l border-gray-800 pl-4">
                            <span className="text-[10px] text-orange-400 font-bold w-16">Flat Terrain</span>
                            <input type="range" min="0" max="10" value={aiWeights.slope} onChange={e => setAiWeights({...aiWeights, slope: parseInt(e.target.value)})} className="w-full accent-orange-500" />
                        </div>

                        <div className="flex items-center gap-2 border-l border-gray-700 pl-4 ml-2">
                            <span className="text-[10px] font-bold text-gray-400 uppercase mr-1">Display:</span>
                            <button onClick={() => setColorMode('status')} className={`text-[10px] font-bold px-2 py-1 rounded transition ${colorMode === 'status' ? 'bg-gray-700 text-white' : 'text-gray-500 hover:text-white'}`}>Market Status</button>
                            <button onClick={() => setColorMode('score')} className={`text-[10px] font-bold px-2 py-1 rounded transition ${colorMode === 'score' ? 'bg-purple-600 text-white' : 'text-gray-500 hover:text-white'}`}>AI Custom Score</button>
                        </div>
                    </div>
                )}
            </div>

            <div className="flex flex-col gap-2 items-end pointer-events-auto relative">
                <div className="flex gap-2">
                    <button onClick={() => setShowMethodologyModal(true)} className="bg-emerald-900/30 hover:bg-emerald-900/60 backdrop-blur border border-emerald-500/50 p-3 rounded-xl transition shadow-xl text-emerald-400 flex items-center justify-center" title="Scientific Methodology">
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
                                        className={`text-left px-4 py-4 hover:bg-gray-800 flex items-center gap-4 transition ${idx > 0 ? 'border-t border-gray-800' : ''} ${engine.id === 'CARBON' ? 'bg-gray-800' : ''}`}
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
                    <button onClick={() => setMapLayerType('satellite')} className={`px-4 py-2 text-xs font-bold rounded flex items-center ${mapLayerType === 'satellite' ? 'bg-emerald-900/50 text-emerald-400' : 'text-gray-500'}`}><Layers size={14} className="mr-2"/> Satellite</button>
                </div>
            </div>
        </div>

        {/* METHODOLOGY MODAL */}
        {showMethodologyModal && (
            <div className="fixed inset-0 z-[3000] bg-black/90 backdrop-blur-sm flex items-center justify-center animate-in fade-in duration-200">
                <div className="bg-gray-900 border border-gray-700 rounded-2xl p-8 w-full max-w-2xl shadow-2xl relative max-h-[90vh] overflow-y-auto custom-scrollbar">
                    <button onClick={() => setShowMethodologyModal(false)} className="absolute top-4 right-4 text-gray-400 hover:text-white transition"><X size={24}/></button>
                    <h2 className="text-2xl font-black text-white mb-2 flex items-center"><TreePine className="mr-3 text-emerald-500"/> ESG & Carbon Methodology</h2>
                    <p className="text-gray-400 text-sm mb-6 pb-4 border-b border-gray-800">Pre-feasibility predictive modeling aligned with IPCC 2006 Guidelines and Verra/VCS standards.</p>
                    
                    <div className="space-y-6 text-sm text-gray-300">
                        <div>
                            <h3 className="font-bold text-emerald-400 mb-1">Tier 1: Land Classification (Baseline)</h3>
                            <p>We process <strong>ESA WorldCover 10m topological arrays</strong> to identify macro land-use (Forests, Shrublands, Grasslands, Farmland). Global Default Emission Factors are applied based on these categories to establish baseline biomass potential.</p>
                        </div>
                        <div>
                            <h3 className="font-bold text-emerald-400 mb-1">Tier 2: Vegetation Health (NDVI)</h3>
                            <p>Using <strong>Sentinel-2 multispectral imagery</strong>, we calculate the Normalized Difference Vegetation Index (NDVI). Photosynthetic activity directly correlates to biomass accumulation, allowing us to adjust global averages to site-specific yields via allometric regression.</p>
                        </div>
                        <div>
                            <h3 className="font-bold text-emerald-400 mb-1">Tier 3: Environmental Risk & Stability</h3>
                            <p>To ensure <em>permanence</em> (a strict requirement for carbon credits), we overlay <strong>EPA Superfund/Brownfield data</strong> and <strong>USGS Terrain Slope</strong>. High slopes or contaminated soils increase the risk of reversal (carbon release), which discounts the theoretical yield.</p>
                        </div>
                        <div className="bg-emerald-900/20 border border-emerald-500/30 p-5 rounded-xl mt-6">
                            <h3 className="font-bold text-emerald-500 mb-2 flex items-center"><Shield size={18} className="mr-2"/> Xeltis Certification & Bankability</h3>
                            <p className="text-emerald-100/90 leading-relaxed">
                                These figures serve as <strong>Institutional Pre-Feasibility Projections</strong>. They are designed for market arbitrage—identifying undervalued carbon sinks before capital deployment. 
                                <br/><br/>
                                <strong>Is it official?</strong> To issue bankable Verra VM0042 credits, a physical site visit by a Verification and Validation Body (VVB) is legally required. Xeltis performs 90% of the heavy lifting, filtering out high-risk parcels so ground-truthing capital is strictly allocated to top-tier targets.
                            </p>
                        </div>
                    </div>
                </div>
            </div>
        )}

        {/* DYNAMIC LEGEND BASED ON COLOR MODE */}
        {!isScanning && (
            <div className="absolute bottom-[30px] right-[50px] bg-black/80 backdrop-blur border border-gray-800 p-4 rounded-xl pointer-events-auto z-[400] shadow-lg flex flex-col gap-3">
                <span className="text-[10px] font-bold text-gray-500 uppercase tracking-widest border-b border-gray-800 pb-2">Map Legend (Click to Toggle)</span>
                
                {colorMode === 'status' ? (
                    <>
                        <div className={`flex items-center gap-2 cursor-pointer transition ${!showOffMarket ? 'opacity-40 grayscale' : ''}`} onClick={() => setShowOffMarket(!showOffMarket)}>
                            <div className="w-3 h-3 rounded-full bg-emerald-500 shadow-[0_0_8px_#10b981]"></div>
                            <span className="text-xs font-mono text-gray-300 select-none">Off-Market / Natural (Matches)</span>
                        </div>
                        <div className={`flex items-center gap-2 cursor-pointer transition ${!showOnMarket ? 'opacity-40 grayscale' : ''}`} onClick={() => setShowOnMarket(!showOnMarket)}>
                            <div className="w-3 h-3 rounded-full bg-red-500 shadow-[0_0_8px_#ef4444]"></div>
                            <span className="text-xs font-mono text-gray-300 select-none">On-Market / Listed (Matches)</span>
                        </div>
                    </>
                ) : (
                    <>
                        <div className={`flex items-center gap-2 cursor-pointer transition ${!showOffMarket ? 'opacity-40 grayscale' : ''}`} onClick={() => setShowOffMarket(!showOffMarket)}>
                            <div className="w-3 h-3 rounded-full bg-purple-500 shadow-[0_0_8px_#a855f7]"></div>
                            <span className="text-xs font-mono text-gray-300 select-none">High AI Score (&gt;75%)</span>
                        </div>
                        <div className={`flex items-center gap-2 cursor-pointer transition ${!showOnMarket ? 'opacity-40 grayscale' : ''}`} onClick={() => setShowOnMarket(!showOnMarket)}>
                            <div className="w-3 h-3 rounded-full bg-blue-500 shadow-[0_0_8px_#3b82f6]"></div>
                            <span className="text-xs font-mono text-gray-300 select-none">Mid AI Score (50-75%)</span>
                        </div>
                        <div className="flex items-center gap-2">
                            <div className="w-3 h-3 rounded-full bg-orange-500 shadow-[0_0_8px_#f59e0b]"></div>
                            <span className="text-xs font-mono text-gray-300 select-none">Low AI Score (&lt;50%)</span>
                        </div>
                    </>
                )}
                
                <div className={`flex items-center gap-2 pt-1 cursor-pointer transition ${!showExcluded ? 'opacity-40' : ''}`} onClick={() => setShowExcluded(!showExcluded)}>
                    <div className="w-3 h-3 rounded-full bg-gray-500 border border-gray-300 shadow-[0_0_5px_rgba(0,0,0,0.8)]"></div>
                    <span className="text-xs font-mono text-gray-500 select-none">Filtered Out / Excluded</span>
                </div>
            </div>
        )}

        {isScanning && (
            <div className="absolute bottom-10 left-1/2 transform -translate-x-1/2 bg-black/95 backdrop-blur-xl border border-emerald-500/30 p-5 rounded-xl shadow-[0_0_50px_rgba(16,185,129,0.1)] z-[1000] w-[500px] font-mono">
               <div className="flex items-center text-emerald-500 mb-3 font-bold uppercase tracking-widest border-b border-gray-800 pb-3 text-xs">
                  <Terminal className="mr-3" size={16} /> Data Collection in Progress
               </div>
               <div className="space-y-2 mt-2">
                 {SCAN_STEPS.slice(0, scanStep + 1).map((step, idx) => (
                    <div key={idx} className={`flex items-start text-xs ${idx === scanStep ? 'text-white' : 'text-gray-600'}`}>
                      <span className={`mr-3 ${idx === scanStep ? 'text-emerald-500' : 'text-emerald-900'}`}>{idx === scanStep ? '>' : '✓'}</span>
                      <span className={idx === scanStep ? 'blinking-cursor' : ''}>{step}</span>
                    </div>
                 ))}
               </div>
            </div>
        )}

        {areaMetrics && !showDataView && !selectedProperty && !isScanning && (
            <div className="absolute bottom-8 left-4 z-[400] w-[500px] bg-black/95 backdrop-blur-xl border border-gray-800 p-6 rounded-xl shadow-2xl pointer-events-auto">
                <div className="flex justify-between items-start mb-4">
                    <h3 className="font-black uppercase tracking-widest flex items-center text-emerald-400"><Cpu size={18} className="mr-2"/> Data Summary</h3>
                    <button onClick={() => setShowDataView(true)} className="flex items-center text-xs bg-gray-800 hover:bg-gray-700 px-3 py-1.5 rounded font-bold transition"><List size={14} className="mr-1"/> View Table</button>
                </div>
                <div className="grid grid-cols-3 gap-3 mb-4">
                    <div className="bg-gray-900/50 border border-gray-800 p-3 rounded text-center">
                        <span className="block text-[10px] text-gray-500 uppercase font-bold">Total Parcels</span>
                        <span className="text-xl font-black">{areaMetrics.total} <span className="text-[10px] text-gray-500 font-normal block tracking-widest mt-1">({areaMetrics.filtered} MATCHES)</span></span>
                    </div>
                    <div className="bg-gray-900/50 border border-gray-800 p-3 rounded text-center">
                        <span className="block text-[10px] text-gray-500 uppercase font-bold">Total Acres</span>
                        <span className="text-xl font-black text-emerald-400">{areaMetrics.acres} <span className="text-[10px] text-gray-500 font-normal block tracking-widest mt-1">(ALL)</span></span>
                    </div>
                    <div className="bg-blue-900/20 border border-blue-900 p-3 rounded text-center flex flex-col justify-center">
                        <span className="block text-[10px] text-blue-400 uppercase font-bold">Priority Target</span>
                        <span className="text-xl font-black text-blue-400 mt-1">{areaMetrics.highLikelihood}</span>
                    </div>
                </div>
                <div className="border-t border-gray-800 pt-4 max-h-32 overflow-y-auto custom-scrollbar">
                    {/* WIKIPEDIA-STYLE CITATION */}
                    <p className={`text-xs text-emerald-400/90 font-mono leading-relaxed ${displayedSummary !== aiSummary ? 'blinking-cursor' : ''}`}>
                        {displayedSummary}
                        {displayedSummary === aiSummary && aiSummary.length > 0 && (
                            <sup 
                                onClick={() => setShowMethodologyModal(true)} 
                                className="ml-1 text-blue-400 font-bold cursor-pointer hover:underline hover:text-blue-300 pointer-events-auto select-none"
                                title="View Methodology & Data Sources"
                            >
                                [1]
                            </sup>
                        )}
                    </p>
                </div>
            </div>
        )}

        {/* VISUAL MODAL WITH SATELLITE/LISTING IMAGE */}
        {selectedProperty && !showDataView && !isScanning && (
            <div className="absolute top-1/2 left-1/2 z-[2000] w-[500px] bg-[#0a0a0a]/95 backdrop-blur-2xl border border-gray-700 rounded-2xl shadow-[0_0_50px_rgba(0,0,0,0.8)] flex flex-col animate-modal overflow-hidden">
                
                <div className="h-40 w-full relative bg-gray-900 border-b border-gray-800 flex items-center justify-center overflow-hidden">
                    {selectedProperty.image_url && !selectedProperty.image_url.includes("Unavailable") ? (
                        <img src={selectedProperty.image_url} alt="Property" className="w-full h-full object-cover opacity-60 mix-blend-luminosity" />
                    ) : (
                        <ImageIcon size={40} className="text-gray-700" />
                    )}
                    <button onClick={() => setSelectedProperty(null)} className="absolute top-4 right-4 z-10 text-gray-400 hover:text-white transition bg-black/50 backdrop-blur p-1.5 rounded-full border border-gray-600"><X size={16}/></button>
                    
                    <div className="absolute bottom-4 left-4 z-10 flex items-center gap-2">
                        <div className="flex items-center gap-2 bg-black/60 backdrop-blur px-3 py-1.5 rounded-lg border border-gray-700">
                            <div className={`w-2.5 h-2.5 rounded-full ${selectedProperty.status.toUpperCase().includes('OFF') ? 'bg-emerald-500 shadow-[0_0_8px_#10b981]' : 'bg-red-500 shadow-[0_0_8px_red]'}`}></div>
                            <span className={`text-[10px] font-black uppercase tracking-widest ${selectedProperty.status.toUpperCase().includes('OFF') ? 'text-emerald-400' : 'text-red-400'}`}>{selectedProperty.status}</span>
                        </div>
                        <div className="bg-black/60 backdrop-blur px-3 py-1.5 rounded-lg border border-gray-700 flex items-center gap-1.5">
                            <Target size={10} className="text-gray-400"/>
                            <span className="text-[10px] font-mono text-gray-300">{(selectedProperty.lat || 0).toFixed(5)}, {(selectedProperty.lng || 0).toFixed(5)}</span>
                        </div>
                    </div>
                </div>

                <div className="p-5 space-y-5">
                    <div className="flex justify-between items-start -mt-2">
                        <h2 className="text-lg font-black text-white truncate font-mono">{selectedProperty.id}</h2>
                        {selectedProperty.custom_ai_score !== undefined && (
                            <div className="bg-purple-900/30 border border-purple-500/50 px-2 py-1 rounded text-[10px] font-black text-purple-400 uppercase tracking-widest">
                                AI Score: {selectedProperty.custom_ai_score}%
                            </div>
                        )}
                    </div>
                    
                    <div className="grid grid-cols-2 gap-4">
                        <div className="bg-gray-900/80 border border-gray-800 p-4 rounded-xl flex flex-col justify-center">
                            <span className="text-[10px] text-gray-500 font-bold uppercase tracking-widest block mb-1">Acreage</span>
                            <span className="text-2xl font-black text-white">{selectedProperty.acreage} <span className="text-sm text-gray-500">AC</span></span>
                            <span className="text-[10px] font-mono text-gray-400 mt-2 block truncate">Owner: {selectedProperty.owner}</span>
                        </div>
                        <div className="bg-emerald-900/20 border border-emerald-500/30 p-4 rounded-xl flex flex-col justify-center relative overflow-hidden">
                            <div className="absolute top-0 right-0 w-16 h-16 bg-emerald-500/10 blur-xl rounded-full"></div>
                            <span className="text-[10px] text-emerald-500 font-bold uppercase tracking-widest flex items-center mb-1"><DollarSign size={12} className="mr-1"/> Est. Carbon Value</span>
                            <span className="text-2xl font-black text-emerald-400 font-mono shadow-sm">{selectedProperty.esg?.est_carbon_value || 'N/A'}</span>
                            <span className="text-[10px] font-bold text-emerald-500/70 mt-2 block">{selectedProperty.esg?.carbon_yield_30yr_tons || '0'} Tons (30-Yr Yield)</span>
                        </div>
                    </div>

                    <div className="bg-black/50 border border-gray-800 p-4 rounded-xl space-y-4">
                        <div>
                            <div className="flex justify-between text-[10px] font-bold uppercase tracking-widest text-gray-400 mb-1">
                                <span>Vegetation Health (NDVI)</span>
                                <span className="text-emerald-400 font-mono">{selectedProperty.esg?.ndvi_score || selectedProperty.ndvi || 0}</span>
                            </div>
                            <div className="w-full bg-gray-800 rounded-full h-1.5">
                                <div className="bg-emerald-500 h-1.5 rounded-full" style={{ width: `${getNdviPercentage(selectedProperty.esg?.ndvi_score || selectedProperty.ndvi)}%` }}></div>
                            </div>
                        </div>
                        <div>
                            <div className="flex justify-between text-[10px] font-bold uppercase tracking-widest text-gray-400 mb-1">
                                <span>Terrain Slope</span>
                                <span className="text-orange-400 font-mono">{selectedProperty.infrastructure?.terrain_slope_degrees || 0}°</span>
                            </div>
                            <div className="w-full bg-gray-800 rounded-full h-1.5">
                                <div className="bg-orange-500 h-1.5 rounded-full" style={{ width: `${Math.min(((selectedProperty.infrastructure?.terrain_slope_degrees || 0) / 45) * 100, 100)}%` }}></div>
                            </div>
                        </div>
                        <div className="border-t border-gray-800 pt-3 flex justify-between items-center mt-2">
                            <span className="text-[10px] font-bold uppercase tracking-widest text-gray-400">Last Sale / Listed:</span>
                            <span className="text-xs font-mono text-gray-300 bg-gray-900 px-2 py-1 rounded border border-gray-700">{selectedProperty.last_sale_year}</span>
                        </div>
                    </div>

                    <div className="grid grid-cols-2 gap-3">
                        <div className="bg-gray-900 border border-gray-800 p-3 rounded-lg flex items-center justify-between">
                            <span className="text-[9px] text-gray-500 font-bold uppercase tracking-widest">Buildability</span>
                            <span className={`text-[9px] font-black px-2 py-1 rounded ${selectedProperty.infrastructure?.buildability_score?.includes('POOR') ? 'bg-red-500/20 text-red-400' : 'bg-emerald-500/20 text-emerald-400'}`}>
                                {selectedProperty.infrastructure?.buildability_score || 'MODERATE'}
                            </span>
                        </div>
                        <div className="bg-gray-900 border border-gray-800 p-3 rounded-lg flex items-center justify-between">
                            <span className="text-[9px] text-gray-500 font-bold uppercase tracking-widest">Valuation</span>
                            <span className={`text-[9px] font-black px-2 py-1 rounded ${selectedProperty.valuation_flag === 'UNDERVALUED' ? 'bg-emerald-500/20 text-emerald-400' : 'bg-gray-800 text-gray-400'}`}>
                                {selectedProperty.valuation_flag}
                            </span>
                        </div>
                        <div className="bg-gray-900 border border-gray-800 p-3 rounded-lg flex items-center justify-between">
                            <span className="text-[9px] text-gray-500 font-bold uppercase tracking-widest">Flood Risk</span>
                            <span className={`text-[9px] font-black px-2 py-1 rounded ${selectedProperty.risk_compliance?.fema_flood_proxy === 'HIGH' ? 'bg-red-500/20 text-red-400' : 'bg-blue-500/20 text-blue-400'}`}>
                                {selectedProperty.risk_compliance?.fema_flood_proxy || 'LOW'}
                            </span>
                        </div>
                        <div className="bg-gray-900 border border-gray-800 p-3 rounded-lg flex items-center justify-between">
                            <span className="text-[9px] text-gray-500 font-bold uppercase tracking-widest">Priority</span>
                            <span className="text-[9px] font-black text-blue-400 truncate ml-2 text-right">
                                {selectedProperty.predictive_layer?.acquisition_priority || 'STANDARD'}
                            </span>
                        </div>
                    </div>
                </div>
            </div>
        )}
      </main>

      {/* ---------------- FULL DATA TABLE & CHARTS OVERLAY ---------------- */}
      {showDataView && (
          <div className="fixed inset-0 lg:ml-64 page-main z-[1000] bg-black/95 backdrop-blur-xl flex flex-col p-8 animate-in slide-in-from-bottom duration-500">
              <div className="flex justify-between items-center border-b border-gray-800 pb-4 mb-6">
                  <div>
                      <h2 className="text-3xl font-black uppercase tracking-widest flex items-center"><BarChart3 className="mr-3 text-emerald-500"/> Property Data Table</h2>
                      <p className="text-gray-500 font-mono text-sm mt-1">{properties.length} Parcels Extracted</p>
                  </div>
                  <button onClick={() => setShowDataView(false)} className="bg-gray-800 hover:bg-gray-700 px-4 py-2 rounded font-bold text-sm flex items-center transition">
                      <X size={16} className="mr-2"/> Close View
                  </button>
              </div>
              
              {areaMetrics && (
                <div className="grid grid-cols-3 gap-6 mb-8">
                    <div className="bg-gray-900/50 border border-gray-800 p-6 rounded-xl">
                        <h4 className="text-xs text-gray-500 uppercase tracking-widest font-bold mb-4">Market Status (All Data)</h4>
                        <div className="flex h-4 bg-gray-800 rounded overflow-hidden">
                            <div style={{width: `${(areaMetrics.onMarket / areaMetrics.total) * 100}%`}} className="bg-red-500 h-full"></div>
                            <div style={{width: `${(areaMetrics.offMarket / areaMetrics.total) * 100}%`}} className="bg-emerald-500 h-full"></div>
                        </div>
                        <div className="flex justify-between text-xs mt-2 font-bold">
                            <span className="text-red-400">Listed: {areaMetrics.onMarket}</span>
                            <span className="text-emerald-400">Off-Market: {areaMetrics.offMarket}</span>
                        </div>
                    </div>
                    <div className="bg-gray-900/50 border border-gray-800 p-6 rounded-xl">
                        <h4 className="text-xs text-gray-500 uppercase tracking-widest font-bold mb-4">Acquisition Likelihood</h4>
                        <div className="flex h-4 bg-gray-800 rounded overflow-hidden">
                            <div style={{width: `${(areaMetrics.highLikelihood / areaMetrics.total) * 100}%`}} className="bg-blue-500 h-full"></div>
                            <div style={{width: `${100 - ((areaMetrics.highLikelihood / areaMetrics.total) * 100)}%`}} className="bg-gray-600 h-full"></div>
                        </div>
                        <div className="flex justify-between text-xs mt-2 font-bold">
                            <span className="text-blue-400">High: {areaMetrics.highLikelihood}</span>
                            <span className="text-gray-400">Med/Low: {areaMetrics.total - areaMetrics.highLikelihood}</span>
                        </div>
                    </div>
                    <div className="bg-gray-900/50 border border-gray-800 p-6 rounded-xl flex flex-col justify-center items-center text-center">
                        <span className="text-xs text-gray-500 uppercase tracking-widest font-bold mb-1">Total Target Acreage</span>
                        <span className="text-4xl font-black text-white">{areaMetrics.acres}</span>
                    </div>
                </div>
              )}
              
              <div className="flex-1 overflow-auto border border-gray-800 rounded-xl custom-scrollbar">
                  <table className="w-full text-left text-sm whitespace-nowrap">
                      <thead className="bg-gray-900 text-gray-400 sticky top-0 uppercase tracking-wider text-[10px] z-10">
                          <tr>
                              <th className="p-4 font-bold">Asset ID</th>
                              <th className="p-4 font-bold">AI Score</th>
                              <th className="p-4 font-bold">Status</th>
                              <th className="p-4 font-bold">Acreage</th>
                              <th className="p-4 font-bold">Est. Acq Cost</th>
                              <th className="p-4 font-bold">Est. Carbon Value</th>
                              <th className="p-4 font-bold">30Yr Carbon Yield</th>
                              <th className="p-4 font-bold">Buildability</th>
                          </tr>
                      </thead>
                      <tbody className="divide-y divide-gray-800 bg-[#050505]">
                          {properties.map((prop, idx) => {
                              const isMatch = filteredIds.has(prop.id);
                              return (
                                  <tr key={idx} className={`table-row transition hover:bg-gray-900/50 cursor-pointer ${isMatch ? '' : 'opacity-40 grayscale'}`} onClick={() => { setSelectedProperty(prop); setShowDataView(false); mapInstance.current.flyTo([prop.lat, prop.lng], 16, {duration: 1.0}); }}>
                                      <td className="p-4 font-mono text-xs text-gray-300">{prop.id} {isMatch ? '' : <span className="ml-2 text-[9px] bg-gray-800 px-1 rounded">FILTERED</span>}</td>
                                      <td className="p-4 text-purple-400 font-black text-xs">{prop.custom_ai_score !== undefined ? `${prop.custom_ai_score}%` : 'N/A'}</td>
                                      <td className="p-4">
                                          <span className={`text-[10px] font-black px-2 py-1 rounded ${prop.status.toUpperCase().includes('OFF') ? 'bg-emerald-500/20 text-emerald-400' : 'bg-red-500/20 text-red-400'}`}>{prop.status}</span>
                                      </td>
                                      <td className="p-4 font-bold">{prop.acreage}</td>
                                      <td className="p-4 text-yellow-400 font-mono">{prop.financials?.est_acquisition_cost || prop.price}</td>
                                      <td className="p-4 text-emerald-400 font-mono font-bold">{prop.esg?.est_carbon_value || 'N/A'}</td>
                                      <td className="p-4 text-emerald-500/70 font-mono">{prop.esg?.carbon_yield_30yr_tons || 'N/A'} T</td>
                                      <td className="p-4 text-xs font-bold text-gray-300">{prop.infrastructure?.buildability_score || 'N/A'}</td>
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