import React, { useState, useEffect, useRef, useMemo } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { 
  Search, Target, Activity, List, X, 
  Filter, LayoutDashboard, Map as MapIcon, Store, Settings, 
  Globe, Info, Image as ImageIcon, LayoutGrid, Sliders, Building2, TrendingUp, Shield
} from 'lucide-react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
import 'leaflet-draw';
import 'leaflet-draw/dist/leaflet.draw.css';

// Universal Xeltis App Directory (Now includes REAL ESTATE)
const XELTIS_ENGINES = [
  { id: 'GOLD', path: '/map', icon: '💰', title: 'Mining Intelligence', sub: 'Mineral targeting & JORC', color: 'text-yellow-500', bg: 'bg-yellow-500/20' },
  { id: 'CARBON', path: '/carbon', icon: '🌍', title: 'Sustainability & ESG', sub: 'Carbon, Agri & IoT', color: 'text-emerald-500', bg: 'bg-emerald-500/20' },
  { id: 'REAL_ESTATE', path: '/real-estate', icon: '🏢', title: 'Commercial Land Hub', sub: 'Arbitrage & Zoning', color: 'text-orange-500', bg: 'bg-orange-500/20' },
  { id: 'INFRASTRUCTURE', path: '/infrastructure', icon: '🏗️', title: 'Infrastructure Hub', sub: 'Regional Planning & Logistics', color: 'text-indigo-500', bg: 'bg-indigo-500/20' },
  { id: 'DEFENSE', path: '/defense', icon: '🛡️', title: 'Sovereign Defense', sub: 'Tactical Recon', color: 'text-red-500', bg: 'bg-red-500/20' },
  { id: 'OPERATIONS', path: '/operations', icon: '⚙️', title: 'Operations Hub', sub: 'Asset & Fleet Telemetry', color: 'text-blue-500', bg: 'bg-blue-500/20' }
];

export default function RealEstateEngine() {
  const navigate = useNavigate();

  const [localLat, setLocalLat] = useState(38.9072);
  const [localLng, setLocalLng] = useState(-77.0369);
  const [searchQuery, setSearchQuery] = useState('');
  const [properties, setProperties] = useState([]);
  const [selectedProperty, setSelectedProperty] = useState(null);
  const [isScanning, setIsScanning] = useState(false);
  
  const [activePolygon, setActivePolygon] = useState(null);
  const [featuresMenuOpen, setFeaturesMenuOpen] = useState(false);

  const [showOffMarket, setShowOffMarket] = useState(true);
  const [showOnMarket, setShowOnMarket] = useState(true);

  // CRE Specific Weights
  const [aiWeights, setAiWeights] = useState({ arbitrage: 8, buildability: 6, size: 4 });
  const [colorMode, setColorMode] = useState('status'); 

  // CRE Specific Filters
  const [minAcres, setMinAcres] = useState(1);
  const [maxAcres, setMaxAcres] = useState(5000);
  const [statusFilter, setStatusFilter] = useState('ALL'); 
  const [maxPrice, setMaxPrice] = useState(5000000);
  
  const [areaMetrics, setAreaMetrics] = useState(null);
  const [aiSummary, setAiSummary] = useState("");
  const [displayedSummary, setDisplayedSummary] = useState("");
  const [showDataView, setShowDataView] = useState(false);
  
  const mapRef = useRef(null);
  const mapInstance = useRef(null);
  const propertyMarkersGroupRef = useRef(null);
  const searchBoundaryRef = useRef(null);
  const drawnItemsRef = useRef(null);
  const darkLayerRef = useRef(null);
  const satelliteLayerRef = useRef(null);

  useEffect(() => {
    if (mapRef.current && !mapInstance.current) {
      mapInstance.current = L.map(mapRef.current, { zoomControl: false, touchZoom: true, scrollWheelZoom: true }).setView([localLat, localLng], 12);
      
      darkLayerRef.current = L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', { maxZoom: 19 });
      satelliteLayerRef.current = L.tileLayer('https://mt1.google.com/vt/lyrs=s&x={x}&y={y}&z={z}', { maxZoom: 20 });
      darkLayerRef.current.addTo(mapInstance.current);

      L.control.scale({ position: 'bottomleft', imperial: true, metric: true }).addTo(mapInstance.current);

      if (L.Control.Draw) {
        drawnItemsRef.current = new L.FeatureGroup();
        mapInstance.current.addLayer(drawnItemsRef.current);
        const drawControl = new L.Control.Draw({
            edit: { featureGroup: drawnItemsRef.current },
            draw: { polygon: { allowIntersection: false, shapeOptions: { color: '#f59e0b', fillOpacity: 0.2 } }, rectangle: { shapeOptions: { color: '#f59e0b' } }, circle: false, circlemarker: false, marker: false, polyline: false }
        });
        mapInstance.current.addControl(drawControl);
      }

      mapInstance.current.on(L.Draw.Event.CREATED, (e) => {
          drawnItemsRef.current.clearLayers(); 
          drawnItemsRef.current.addLayer(e.layer);
          const latlngs = e.layer.getLatLngs()[0];
          const coords = latlngs.map(pt => [pt.lng, pt.lat]);
          coords.push([latlngs[0].lng, latlngs[0].lat]); 
          setActivePolygon(coords);
          if (searchBoundaryRef.current) { 
              mapInstance.current.removeLayer(searchBoundaryRef.current); 
          }
      });
      mapInstance.current.on(L.Draw.Event.DELETED, () => setActivePolygon(null));
      propertyMarkersGroupRef.current = L.layerGroup().addTo(mapInstance.current);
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

  useEffect(() => { if (mapInstance.current && localLat && localLng && !searchBoundaryRef.current && !activePolygon) mapInstance.current.flyTo([localLat, localLng], 12); }, [localLat, localLng, activePolygon]);

  // Clean numbers for real estate prices
  const parsePrice = (priceStr) => {
      if (!priceStr || priceStr === "OFF MARKET" || priceStr === "UNKNOWN") return 0;
      return parseFloat(priceStr.replace(/[^0-9.]/g, ''));
  };

  const filteredProperties = useMemo(() => {
      return properties.filter(p => {
          const acres = parseFloat(p.acreage);
          if (!isNaN(acres) && (acres < minAcres || acres > maxAcres)) return false;
          
          const isOffMarket = p.status.toUpperCase().includes('OFF');
          const isOnMarket = !isOffMarket;

          if (statusFilter === 'ON_MARKET' && !isOnMarket) return false;
          if (statusFilter === 'OFF_MARKET' && isOnMarket) return false;
          
          const numericPrice = parsePrice(p.price);
          if (numericPrice > maxPrice && numericPrice > 0) return false;
          
          return true;
      });
  }, [properties, minAcres, maxAcres, statusFilter, maxPrice]);

  const filteredIds = useMemo(() => new Set(filteredProperties.map(p => p.id)), [filteredProperties]);

  useEffect(() => {
      if (!mapInstance.current || !propertyMarkersGroupRef.current) return;
      propertyMarkersGroupRef.current.clearLayers();

      if (properties.length === 0) { setAreaMetrics(null); return; }

      let totalAcres = 0; let onMarket = 0; let undervalued = 0;
      
      properties.forEach((prop) => {
          totalAcres += (typeof prop.acreage === 'number' ? prop.acreage : 0);
          if (!prop.status.toUpperCase().includes('OFF')) onMarket++;
      });
      
      properties.forEach((prop, index) => {
          const isFiltered = filteredIds.has(prop.id);
          const isOffMarket = prop.status.toUpperCase().includes('OFF');
          
          if (isFiltered && isOffMarket && !showOffMarket) return;
          if (isFiltered && !isOffMarket && !showOnMarket) return;
          if (!isFiltered) return;

          // REAL ESTATE AI SCORE
          const isUndervalued = prop.valuation_flag === "UNDERVALUED" ? 100 : 50;
          const slopeDeg = prop.infrastructure?.terrain_slope_degrees || 0;
          const normSlope = Math.max(0, 100 - (slopeDeg / 45) * 100); 
          const normSize = Math.min((parseFloat(prop.acreage) / 100) * 100, 100);

          const totalWeight = (aiWeights.arbitrage + aiWeights.buildability + aiWeights.size) || 1;
          const aiScore = ((isUndervalued * aiWeights.arbitrage) + (normSlope * aiWeights.buildability) + (normSize * aiWeights.size)) / totalWeight;
          
          prop.custom_ai_score = Math.round(aiScore);
          if (prop.custom_ai_score > 75) undervalued++;

          let htmlContent = '';
          
          let color = '';
          if (colorMode === 'status') { color = isOffMarket ? '#10b981' : '#ef4444'; } 
          else {
              if (aiScore >= 75) color = '#f59e0b'; // Orange for Top RE Target
              else if (aiScore >= 50) color = '#3b82f6'; 
              else color = '#9ca3af'; 
          }

          const staggeredDelay = (index * 0.08).toFixed(2);
          htmlContent = `
            <div class="radar-wrapper" style="animation-delay: ${staggeredDelay}s; z-index: 1000;">
              <div class="radar-pulse" style="background-color:${color};"></div>
              <div class="radar-core" style="background-color:${color}; box-shadow: 0 0 15px ${color};"></div>
            </div>
          `;
          
          const dotIcon = L.divIcon({ className: 'custom-radar-marker', html: htmlContent, iconSize: [24, 24] });
          const marker = L.marker([prop.lat, prop.lng], { icon: dotIcon });
          marker.on('click', () => { setSelectedProperty(prop); mapInstance.current.flyTo([prop.lat, prop.lng], 16, { duration: 1.0 }); });
          propertyMarkersGroupRef.current.addLayer(marker);
      });

      setAreaMetrics({ total: properties.length, filtered: filteredProperties.length, acres: totalAcres.toFixed(1), onMarket, offMarket: properties.length - onMarket, undervalued });
  }, [properties, filteredProperties, filteredIds, showOffMarket, showOnMarket, aiWeights, colorMode]);

  const handleSearch = async (e) => {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    try {
      const res = await fetch(`https://nominatim.openstreetmap.org/search?format=json&q=${encodeURIComponent(searchQuery)}&polygon_geojson=1`);
      const data = await res.json();
      if (data && data.length > 0) {
        const location = data[0];
        setLocalLat(parseFloat(location.lat)); setLocalLng(parseFloat(location.lon));
        if (mapInstance.current) mapInstance.current.flyTo([parseFloat(location.lat), parseFloat(location.lon)], 12, { duration: 2.5, easeLinearity: 0.25 });
        if (searchBoundaryRef.current) { 
            mapInstance.current.removeLayer(searchBoundaryRef.current); 
        }
        if (location.geojson && (location.geojson.type === 'Polygon' || location.geojson.type === 'MultiPolygon')) {
            searchBoundaryRef.current = L.geoJSON(location.geojson, { style: { color: '#f59e0b', weight: 3, fillOpacity: 0.1, dashArray: '5, 10' } }).addTo(mapInstance.current);
        }
      }
    } catch (err) { console.error(err); }
  };

  const triggerScan = async () => {
    setIsScanning(true); 
    setSelectedProperty(null); 
    setAreaMetrics(null); 
    setAiSummary(""); 
    setShowDataView(false); 
    setProperties([]); 
    if (propertyMarkersGroupRef.current) propertyMarkersGroupRef.current.clearLayers();

    try {
        const response = await fetch('/api/property_intelligence', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ lat: localLat, lng: localLng, minAcres: 0, maxAcres: 100000, polygon: activePolygon })
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.message || "Failed to analyze area");
        
        setProperties(data.properties || []);
        setAiSummary(data.ai_summary || "Commercial acquisition scan complete. Review target demographics and buildability.");
    } catch (err) {
        console.error(err.message || "Connection Failed.");
    } finally { 
        setIsScanning(false); 
    }
  };

  return (
    <div className="flex h-screen bg-[#050505] text-white font-sans overflow-hidden relative">
      <style>{`
        .custom-scrollbar::-webkit-scrollbar { width: 6px; height: 6px; }
        .custom-scrollbar::-webkit-scrollbar-thumb { background: #3f3f46; border-radius: 4px; }
        .table-row:hover td { background-color: rgba(245, 158, 11, 0.1); }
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
        .global-scanner-line { position: absolute; top: 0; left: 0; width: 100%; height: 100%; background: linear-gradient(to bottom, rgba(245,158,11,0) 0%, rgba(245,158,11,0.15) 50%, rgba(245,158,11,0) 100%); background-size: 100% 20%; background-repeat: no-repeat; animation: scan-sweep 3s infinite linear; pointer-events: none; z-index: 400; }
        @keyframes scan-sweep { 0% { background-position: 0 -100%; } 100% { background-position: 0 500%; } }
      `}</style>

      <div className="fixed top-[-10%] left-[-5%] w-[500px] h-[500px] bg-orange-600/10 rounded-full blur-[150px] pointer-events-none z-0"></div>

      {/* SIDEBAR */}
      <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-[1000]">
        <div className="p-6 border-b border-white/10 flex justify-center"><img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} /></div>
        <nav className="flex-1 p-4 space-y-2">
          <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><LayoutDashboard size={20} /> Portfolio</Link>
          <Link to="/real-estate" className="flex items-center gap-3 p-3 rounded-xl bg-orange-600 text-white font-bold shadow-lg shadow-orange-900/20"><Building2 size={20} /> Commercial Land Hub</Link>
          <Link to="/carbon" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Globe size={20} /> Sustainability & ESG</Link>
          <Link to="/resources" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Store size={20} /> Marketplace</Link>
        </nav>
      </aside>

      <main className="lg:ml-64 page-main flex-1 relative h-screen overflow-hidden">
        <div ref={mapRef} className="w-full h-full z-0"></div>
        {isScanning && <div className="global-scanner-line"></div>}

        {/* TOP CONTROLS */}
        <div className="absolute top-4 left-4 right-4 z-[400] flex justify-between items-start pointer-events-none">
            <div className="flex flex-col gap-2 w-full max-w-4xl pointer-events-auto">
                <div className="flex gap-2 w-full">
                    <form onSubmit={handleSearch} className="flex-1 flex items-center bg-black/90 backdrop-blur border border-gray-800 rounded-lg p-2 shadow-2xl transition focus-within:border-orange-500">
                        <Search size={18} className="text-gray-500 mx-2" />
                        <input type="text" value={searchQuery} onChange={e => setSearchQuery(e.target.value)} placeholder="Search Region (e.g., Dallas, TX)..." className="bg-transparent text-white outline-none w-full text-sm font-mono"/>
                    </form>
                    <button onClick={triggerScan} disabled={isScanning} className={`px-6 rounded-lg font-black text-sm uppercase tracking-widest flex items-center shadow-[0_0_15px_rgba(245,158,11,0.3)] transition-all ${isScanning ? 'bg-orange-900 text-orange-500 cursor-not-allowed border border-orange-500/50' : 'bg-orange-600 hover:bg-orange-500 text-white'}`}>
                        {isScanning ? <Activity className="animate-spin mr-2" size={16}/> : <Target className="mr-2" size={16}/>}
                        {isScanning ? 'Sourcing Data...' : 'Run CRE Scan'}
                    </button>
                </div>

                <div className="flex items-center flex-wrap gap-3 bg-black/90 backdrop-blur border border-gray-800 rounded-lg p-2 px-4 shadow-2xl">
                    <Filter size={14} className="text-orange-500" />
                    
                    <div className="flex items-center gap-2 border-r border-gray-700 pr-3">
                        <span className="text-[10px] font-bold text-gray-400 uppercase">Status:</span>
                        <select value={statusFilter} onChange={e => setStatusFilter(e.target.value)} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded outline-none font-bold cursor-pointer">
                            <option value="ALL">All Assets</option>
                            <option value="ON_MARKET">On-Market</option>
                            <option value="OFF_MARKET">Off-Market Only</option>
                        </select>
                    </div>

                    <div className="flex items-center gap-1 border-r border-gray-700 pr-3">
                        <span className="text-[10px] font-bold text-gray-400 uppercase">Acres:</span>
                        <input type="number" value={minAcres} onChange={e => setMinAcres(Number(e.target.value))} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded w-14 text-center outline-none"/>
                        <span className="text-gray-500">-</span>
                        <input type="number" value={maxAcres} onChange={e => setMaxAcres(Number(e.target.value))} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded w-14 text-center outline-none"/>
                    </div>

                    <div className="flex items-center gap-1 border-r border-gray-700 pr-3">
                        <span className="text-[10px] font-bold text-gray-400 uppercase">Max Price:</span>
                        <span className="text-gray-500">$</span>
                        <input type="number" value={maxPrice} onChange={e => setMaxPrice(Number(e.target.value))} className="bg-gray-900 border border-gray-700 text-white text-xs p-1 rounded w-20 text-center outline-none"/>
                    </div>
                </div>

                {/* AI INTERACTIVE PARAMETER CONTROLS */}
                {properties.length > 0 && (
                    <div className="flex items-center gap-4 bg-gray-900/90 p-3 rounded-xl border border-gray-700 mt-2 backdrop-blur-md w-full shadow-2xl pointer-events-auto">
                        <span className="text-[10px] font-bold text-gray-400 uppercase tracking-widest flex items-center">
                            <Sliders size={14} className="mr-1 text-orange-400"/> AI CRE Weights
                        </span>
                        
                        <div className="flex items-center gap-2 flex-1">
                            <span className="text-[10px] text-green-400 font-bold w-20">Arbitrage / Price</span>
                            <input type="range" min="0" max="10" value={aiWeights.arbitrage} onChange={e => setAiWeights({...aiWeights, arbitrage: parseInt(e.target.value)})} className="w-full accent-green-500" />
                        </div>

                        <div className="flex items-center gap-2 flex-1 border-l border-gray-800 pl-4">
                            <span className="text-[10px] text-blue-400 font-bold w-20">Buildability (Slope)</span>
                            <input type="range" min="0" max="10" value={aiWeights.buildability} onChange={e => setAiWeights({...aiWeights, buildability: parseInt(e.target.value)})} className="w-full accent-blue-500" />
                        </div>

                        <div className="flex items-center gap-2 border-l border-gray-700 pl-4 ml-2">
                            <span className="text-[10px] font-bold text-gray-400 uppercase mr-1">Display:</span>
                            <button onClick={() => setColorMode('status')} className={`text-[10px] font-bold px-2 py-1 rounded transition ${colorMode === 'status' ? 'bg-gray-700 text-white' : 'text-gray-500 hover:text-white'}`}>Market Status</button>
                            <button onClick={() => setColorMode('score')} className={`text-[10px] font-bold px-2 py-1 rounded transition ${colorMode === 'score' ? 'bg-orange-600 text-white' : 'text-gray-500 hover:text-white'}`}>AI Custom Score</button>
                        </div>
                    </div>
                )}
            </div>

            {/* LAUNCHER */}
            <div className="flex flex-col gap-2 items-end pointer-events-auto absolute top-4 right-4 z-[400]">
                <div className="flex gap-2">
                    <button onClick={() => {}} className="bg-orange-900/30 hover:bg-orange-900/60 backdrop-blur border border-orange-500/50 p-3 rounded-xl transition shadow-xl text-orange-400 flex items-center justify-center">
                        <Info size={20} />
                    </button>
                    <div className="relative">
                        <button onClick={() => setFeaturesMenuOpen(!featuresMenuOpen)} className="bg-black/90 hover:bg-black backdrop-blur border border-gray-800 p-3 rounded-xl transition shadow-xl text-white flex items-center justify-center">
                            <LayoutGrid size={20} />
                        </button>
                        {featuresMenuOpen && (
                            <div className="absolute top-full right-0 mt-3 w-80 bg-gray-900 border border-gray-700 rounded-xl shadow-2xl z-[999] overflow-hidden flex flex-col">
                                {XELTIS_ENGINES.map((engine) => (
                                    <button key={engine.id} onClick={() => { if (engine.path) navigate(engine.path); }} className={`text-left px-4 py-4 hover:bg-gray-800 flex items-center gap-4 ${engine.id === 'REAL_ESTATE' ? 'bg-gray-800' : ''}`}>
                                        <div className={`${engine.bg} p-2.5 rounded-lg ${engine.color} text-lg w-10 h-10 flex items-center justify-center`}>{engine.icon}</div>
                                        <div><div className="font-bold text-white text-sm">{engine.title}</div><div className="text-xs text-gray-500">{engine.sub}</div></div>
                                    </button>
                                ))}
                            </div>
                        )}
                    </div>
                </div>
            </div>
        </div>

        {/* MAP LEGEND */}
        {!isScanning && (
            <div className="absolute bottom-[30px] right-[50px] bg-black/80 backdrop-blur border border-gray-800 p-4 rounded-xl pointer-events-auto z-[400] shadow-lg flex flex-col gap-3">
                <span className="text-[10px] font-bold text-gray-500 uppercase tracking-widest border-b border-gray-800 pb-2">Map Legend</span>
                {colorMode === 'status' ? (
                    <>
                        <div className={`flex items-center gap-2 cursor-pointer transition ${!showOffMarket ? 'opacity-40 grayscale' : ''}`} onClick={() => setShowOffMarket(!showOffMarket)}>
                            <div className="w-3 h-3 rounded-full bg-emerald-500 shadow-[0_0_8px_#10b981]"></div>
                            <span className="text-xs font-mono text-gray-300">Off-Market Land</span>
                        </div>
                        <div className={`flex items-center gap-2 cursor-pointer transition ${!showOnMarket ? 'opacity-40 grayscale' : ''}`} onClick={() => setShowOnMarket(!showOnMarket)}>
                            <div className="w-3 h-3 rounded-full bg-red-500 shadow-[0_0_8px_#ef4444]"></div>
                            <span className="text-xs font-mono text-gray-300">Active Listings</span>
                        </div>
                    </>
                ) : (
                    <>
                        <div className="flex items-center gap-2 cursor-pointer" onClick={() => setShowOffMarket(!showOffMarket)}>
                            <div className="w-3 h-3 rounded-full bg-orange-500 shadow-[0_0_8px_#f59e0b]"></div>
                            <span className="text-xs font-mono text-gray-300">Top Arbitrage Target</span>
                        </div>
                    </>
                )}
            </div>
        )}

        {/* BOTTOM LEFT SUMMARY */}
        {areaMetrics && !showDataView && !selectedProperty && !isScanning && (
            <div className="absolute bottom-8 left-4 z-[400] w-[500px] bg-black/95 backdrop-blur-xl border border-gray-800 p-6 rounded-xl shadow-2xl pointer-events-auto">
                <div className="flex justify-between items-start mb-4">
                    <h3 className="font-black uppercase tracking-widest flex items-center text-orange-400"><Building2 size={18} className="mr-2"/> Real Estate Summary</h3>
                    <button onClick={() => setShowDataView(true)} className="flex items-center text-xs bg-gray-800 hover:bg-gray-700 px-3 py-1.5 rounded font-bold transition"><List size={14} className="mr-1"/> View Ledger</button>
                </div>
                <div className="grid grid-cols-3 gap-3 mb-4">
                    <div className="bg-gray-900/50 border border-gray-800 p-3 rounded text-center">
                        <span className="block text-[10px] text-gray-500 uppercase font-bold">Total Parcels</span>
                        <span className="text-xl font-black">{areaMetrics.total} <span className="text-[10px] text-gray-500 font-normal block tracking-widest mt-1">({areaMetrics.filtered} MATCHES)</span></span>
                    </div>
                    <div className="bg-gray-900/50 border border-gray-800 p-3 rounded text-center">
                        <span className="block text-[10px] text-gray-500 uppercase font-bold">Total Acres</span>
                        <span className="text-xl font-black text-orange-400">{areaMetrics.acres}</span>
                    </div>
                    <div className="bg-green-900/20 border border-green-900 p-3 rounded text-center flex flex-col justify-center">
                        <span className="block text-[10px] text-green-400 uppercase font-bold">Undervalued</span>
                        <span className="text-xl font-black text-green-400 mt-1">{areaMetrics.undervalued}</span>
                    </div>
                </div>
                <div className="border-t border-gray-800 pt-4 text-xs text-orange-400/90 font-mono leading-relaxed">
                    {displayedSummary}
                    {displayedSummary === aiSummary && aiSummary.length > 0 && (
                        <sup onClick={() => {}} className="ml-1 text-blue-400 font-bold cursor-pointer hover:underline">[1]</sup>
                    )}
                </div>
            </div>
        )}

        {/* CRE PROPERTY MODAL */}
        {selectedProperty && !showDataView && !isScanning && (
            <div className="absolute top-1/2 left-1/2 z-[2000] w-[550px] bg-[#0a0a0a]/95 backdrop-blur-2xl border border-gray-700 rounded-2xl shadow-[0_0_50px_rgba(0,0,0,0.8)] flex flex-col animate-modal overflow-hidden">
                <div className="h-40 w-full relative bg-gray-900 border-b border-gray-800 flex items-center justify-center overflow-hidden">
                    {selectedProperty.image_url ? <img src={selectedProperty.image_url} alt="Property" className="w-full h-full object-cover opacity-60 mix-blend-luminosity" /> : <ImageIcon size={40} className="text-gray-700" />}
                    <button onClick={() => setSelectedProperty(null)} className="absolute top-4 right-4 z-10 text-gray-400 hover:text-white transition bg-black/50 backdrop-blur p-1.5 rounded-full border border-gray-600"><X size={16}/></button>
                    
                    <div className="absolute bottom-4 left-4 z-10 flex items-center gap-2">
                        <div className="flex items-center gap-2 bg-black/60 backdrop-blur px-3 py-1.5 rounded-lg border border-gray-700">
                            <div className={`w-2.5 h-2.5 rounded-full ${selectedProperty.status.toUpperCase().includes('OFF') ? 'bg-emerald-500' : 'bg-red-500'}`}></div>
                            <span className={`text-[10px] font-black uppercase tracking-widest ${selectedProperty.status.toUpperCase().includes('OFF') ? 'text-emerald-400' : 'text-red-400'}`}>{selectedProperty.status}</span>
                        </div>
                        <div className="bg-black/60 backdrop-blur px-3 py-1.5 rounded-lg border border-gray-700 flex items-center gap-1.5">
                            <MapIcon size={10} className="text-gray-400"/>
                            <span className="text-[10px] font-mono text-gray-300">{(selectedProperty.lat || 0).toFixed(5)}, {(selectedProperty.lng || 0).toFixed(5)}</span>
                        </div>
                    </div>
                </div>

                <div className="p-5 space-y-5">
                    <div className="flex justify-between items-start -mt-2">
                        <h2 className="text-lg font-black text-white truncate font-mono">{selectedProperty.id}</h2>
                        {selectedProperty.custom_ai_score !== undefined && (
                            <div className="bg-orange-900/30 border border-orange-500/50 px-2 py-1 rounded text-[10px] font-black text-orange-400 uppercase tracking-widest">
                                AI CRE Score: {selectedProperty.custom_ai_score}%
                            </div>
                        )}
                    </div>
                    
                    <div className="grid grid-cols-2 gap-4">
                        <div className="bg-gray-900/80 border border-gray-800 p-4 rounded-xl flex flex-col justify-center">
                            <span className="text-[10px] text-gray-500 font-bold uppercase tracking-widest block mb-1">Acreage & Cost</span>
                            <span className="text-2xl font-black text-white">{selectedProperty.acreage} <span className="text-sm text-gray-500">AC</span></span>
                            <span className="text-[10px] font-mono text-gray-400 mt-2 block truncate">Listing: {selectedProperty.financials?.est_acquisition_cost || selectedProperty.price}</span>
                        </div>
                        <div className="bg-green-900/20 border border-green-500/30 p-4 rounded-xl flex flex-col justify-center relative overflow-hidden">
                            <div className="absolute top-0 right-0 w-16 h-16 bg-green-500/10 blur-xl rounded-full"></div>
                            <span className="text-[10px] text-green-500 font-bold uppercase tracking-widest flex items-center mb-1"><TrendingUp size={12} className="mr-1"/> Valuation Flag</span>
                            <span className="text-lg font-black text-green-400 font-mono shadow-sm">{selectedProperty.valuation_flag || 'FAIR VALUE'}</span>
                            <span className="text-[10px] font-bold text-green-500/70 mt-2 block">Owner: {selectedProperty.owner}</span>
                        </div>
                    </div>

                    <div className="bg-black/50 border border-gray-800 p-4 rounded-xl space-y-3">
                        <div className="flex justify-between items-center pb-2 border-b border-gray-800">
                            <span className="text-[10px] font-bold uppercase tracking-widest text-gray-400">Est. Zoning Code:</span>
                            <span className="text-xs font-mono text-blue-400 font-bold">R-1 / Ag (Mixed)</span>
                        </div>
                        <div className="flex justify-between items-center pb-2 border-b border-gray-800">
                            <span className="text-[10px] font-bold uppercase tracking-widest text-gray-400">Opportunity Zone:</span>
                            <span className="text-xs font-mono text-green-400 font-bold flex items-center"><Shield size={12} className="mr-1"/> YES</span>
                        </div>
                        <div>
                            <div className="flex justify-between text-[10px] font-bold uppercase tracking-widest text-gray-400 mb-1">
                                <span>Buildability (Slope)</span>
                                <span className="text-orange-400 font-mono">{selectedProperty.infrastructure?.terrain_slope_degrees || 0}°</span>
                            </div>
                            <div className="w-full bg-gray-800 rounded-full h-1.5">
                                <div className="bg-orange-500 h-1.5 rounded-full" style={{ width: `${Math.min(((selectedProperty.infrastructure?.terrain_slope_degrees || 0) / 45) * 100, 100)}%` }}></div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        )}
      </main>
    </div>
  );
}