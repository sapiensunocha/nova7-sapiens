import React, { useState, useEffect, useRef } from 'react';
import { Search, MapPin, Layers, Target, AlertTriangle, DollarSign, Calendar, Trees, Activity, Crosshair } from 'lucide-react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';

export default function LandAcquisitionEngine() {
  const [localLat, setLocalLat] = useState(38.9072);
  const [localLng, setLocalLng] = useState(-77.0369);
  const [searchQuery, setSearchQuery] = useState('');
  const [properties, setProperties] = useState([]);
  const [selectedProperty, setSelectedProperty] = useState(null);
  const [isScanning, setIsScanning] = useState(false);
  const [mapLayerType, setMapLayerType] = useState('dark');
  
  const mapRef = useRef(null);
  const mapInstance = useRef(null);
  const propertyMarkersGroupRef = useRef(null);
  const searchBoundaryRef = useRef(null);
  const darkLayerRef = useRef(null);
  const satelliteLayerRef = useRef(null);

  // Initialize Map
  useEffect(() => {
    if (mapRef.current && !mapInstance.current) {
      mapInstance.current = L.map(mapRef.current, { zoomControl: false }).setView([localLat, localLng], 12);
      darkLayerRef.current = L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', { maxZoom: 19 });
      satelliteLayerRef.current = L.tileLayer('https://mt1.google.com/vt/lyrs=s&x={x}&y={y}&z={z}', { maxZoom: 20 });
      darkLayerRef.current.addTo(mapInstance.current);
      
      propertyMarkersGroupRef.current = L.layerGroup().addTo(mapInstance.current);
      L.control.zoom({ position: 'bottomright' }).addTo(mapInstance.current);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Handle map view updates when coordinates change
  useEffect(() => {
    if (mapInstance.current && localLat && localLng) {
      mapInstance.current.flyTo([localLat, localLng], 12);
    }
  }, [localLat, localLng]);

  // Toggle Map Layers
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
        
        if (searchBoundaryRef.current) mapInstance.current.removeLayer(searchBoundaryRef.current);

        if (location.geojson && (location.geojson.type === 'Polygon' || location.geojson.type === 'MultiPolygon')) {
            searchBoundaryRef.current = L.geoJSON(location.geojson, {
                style: { color: '#10b981', weight: 3, fillOpacity: 0.1, dashArray: '5, 10' }
            }).addTo(mapInstance.current);
            mapInstance.current.fitBounds(searchBoundaryRef.current.getBounds());
        }
      }
    } catch (e) { console.error("Search error:", e); }
  };

  const triggerScan = async () => {
    setIsScanning(true);
    setSelectedProperty(null);
    propertyMarkersGroupRef.current.clearLayers();
    
    try {
        const response = await fetch('/api/property_intelligence', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ lat: localLat, lng: localLng })
        });
        const data = await response.json();
        const foundProps = data.properties || [];
        setProperties(foundProps);
        
        foundProps.forEach(prop => {
            const color = prop.status === "ON MARKET" ? '#ef4444' : '#000000';
            const border = prop.status === "ON MARKET" ? '#ef4444' : '#ffffff';

            const dotIcon = L.divIcon({
                className: 'property-dot',
                html: `<div style="background-color:${color}; width:16px; height:16px; border-radius:50%; border:2px solid ${border}; box-shadow: 0 0 10px ${color};"></div>`,
                iconSize: [16, 16],
            });

            const marker = L.marker([prop.lat, prop.lng], { icon: dotIcon });
            marker.on('click', () => {
                setSelectedProperty(prop);
                mapInstance.current.flyTo([prop.lat, prop.lng], 15, { duration: 0.5 });
            });
            propertyMarkersGroupRef.current.addLayer(marker);
        });
    } catch (e) { 
        console.error(e);
        alert("API Connection Failed. Ensure Backend is running."); 
    } finally { 
        setIsScanning(false); 
    }
  };

  return (
    <div className="flex h-screen bg-[#050505] text-white font-sans overflow-hidden">
      <style>{`.property-dot:hover div { transform: scale(1.3); transition: 0.2s; }`}</style>
      {/* MAP AREA */}
      <div className="flex-1 relative">
        <div ref={mapRef} className="w-full h-full z-0"></div>

        {/* TOP SEARCH BAR */}
        <div className="absolute top-4 left-4 z-[400] flex gap-2 w-full max-w-2xl">
            <form onSubmit={handleSearch} className="flex-1 flex items-center bg-black/90 backdrop-blur border border-gray-800 rounded-lg p-2 shadow-2xl">
                <Search size={18} className="text-gray-500 mx-2" />
                <input 
                    type="text" value={searchQuery} onChange={e => setSearchQuery(e.target.value)} 
                    placeholder="Search County or Coordinates..." 
                    className="bg-transparent text-white outline-none w-full text-sm font-mono"
                />
            </form>
            <button 
                onClick={triggerScan} 
                disabled={isScanning}
                className="bg-emerald-600 hover:bg-emerald-500 text-white px-6 rounded-lg font-black text-sm uppercase tracking-widest flex items-center shadow-[0_0_15px_rgba(16,185,129,0.3)]">
                {isScanning ? <Activity className="animate-spin mr-2" size={16}/> : <Target className="mr-2" size={16}/>}
                {isScanning ? 'Scanning...' : 'Execute Scan'}
            </button>
        </div>

        {/* MAP CONTROLS & PARCEL COUNT */}
        <div className="absolute top-4 right-[400px] z-[400] flex gap-4">
            {properties.length > 0 && (
                <div className="bg-black/90 backdrop-blur border border-gray-800 px-4 py-2 rounded-lg font-bold text-emerald-400 text-sm">
                    {properties.length} Parcels Found
                </div>
            )}
            <div className="flex bg-black/90 backdrop-blur border border-gray-800 p-1 rounded-lg">
                <button onClick={() => setMapLayerType('dark')} className={`px-4 py-2 text-xs font-bold rounded ${mapLayerType === 'dark' ? 'bg-gray-800 text-white' : 'text-gray-500'}`}>Dark Grid</button>
                <button onClick={() => setMapLayerType('satellite')} className={`px-4 py-2 text-xs font-bold rounded flex items-center ${mapLayerType === 'satellite' ? 'bg-emerald-900/50 text-emerald-400' : 'text-gray-500'}`}><Layers size={14} className="mr-2"/> Satellite</button>
            </div>
        </div>

        {/* LEGEND */}
        <div className="absolute bottom-8 left-4 z-[400] bg-black/90 border border-gray-800 p-4 rounded-xl shadow-2xl">
            <h4 className="text-xs font-black uppercase text-gray-500 mb-3 tracking-widest">Asset Status</h4>
            <div className="flex flex-col gap-3 text-sm font-bold">
                <span className="flex items-center gap-3"><div className="w-4 h-4 rounded-full bg-red-500 shadow-[0_0_10px_#ef4444]"></div> ON MARKET</span>
                <span className="flex items-center gap-3"><div className="w-4 h-4 rounded-full bg-black border-2 border-white shadow-[0_0_10px_#000]"></div> OFF MARKET (Tax Target)</span>
            </div>
        </div>
      </div>

      {/* RIGHT PANEL - DECISION ENGINE */}
      <div className={`w-[400px] bg-[#0a0a0a] border-l border-gray-800 z-[500] flex flex-col shadow-2xl transition-transform duration-300 ${selectedProperty ? 'translate-x-0' : 'translate-x-full absolute right-0 h-full'}`}>
        {selectedProperty && (
            <div className="h-full flex flex-col">
                {/* HEADER */}
                <div className="p-6 border-b border-gray-800 relative bg-black">
                    <button onClick={() => setSelectedProperty(null)} className="absolute top-4 right-4 text-gray-600 hover:text-white">✕</button>
                    <div className="flex items-center gap-2 mb-2">
                        <div className={`w-3 h-3 rounded-full ${selectedProperty.status === 'ON MARKET' ? 'bg-red-500' : 'bg-black border border-white'}`}></div>
                        <span className={`text-xs font-black uppercase tracking-widest ${selectedProperty.status === 'ON MARKET' ? 'text-red-400' : 'text-white'}`}>{selectedProperty.status}</span>
                    </div>
                    <h2 className="text-2xl font-black text-white">{selectedProperty.id}</h2>
                    <p className="text-gray-500 text-xs font-mono mt-1 flex items-center"><MapPin size={12} className="mr-1"/> {selectedProperty.lat.toFixed(5)}, {selectedProperty.lng.toFixed(5)}</p>
                </div>

                {/* DECISION DATA */}
                <div className="flex-1 overflow-y-auto p-6 space-y-6 custom-scrollbar">
                    
                    <div className="grid grid-cols-2 gap-3">
                        <div className="bg-gray-900/50 border border-gray-800 p-4 rounded-lg">
                            <span className="text-[10px] text-gray-500 font-bold uppercase tracking-widest block mb-1">Acreage</span>
                            <span className="text-xl font-black">{selectedProperty.acreage} <span className="text-sm text-gray-500">AC</span></span>
                        </div>
                        <div className="bg-gray-900/50 border border-gray-800 p-4 rounded-lg">
                            <span className="text-[10px] text-gray-500 font-bold uppercase tracking-widest block mb-1">Listing Price</span>
                            <span className="text-xl font-black text-emerald-400">{selectedProperty.price}</span>
                        </div>
                        <div className="col-span-2 bg-gray-900/50 border border-gray-800 p-4 rounded-lg flex justify-between items-center">
                            <span className="text-[10px] text-gray-500 font-bold uppercase tracking-widest">Owner</span>
                            <span className="text-sm font-mono font-bold text-right">{selectedProperty.owner}</span>
                        </div>
                    </div>

                    <div>
                        <h3 className="text-xs font-black text-white uppercase tracking-widest mb-3 flex items-center"><Crosshair size={14} className="mr-2 text-blue-500"/> Seller Intelligence</h3>
                        <div className="bg-blue-900/10 border border-blue-500/30 p-4 rounded-lg">
                            <div className="flex justify-between items-end mb-4">
                                <span className="text-xs text-gray-400 font-bold">Last Sale</span>
                                <span className="text-lg font-black font-mono">{selectedProperty.last_sale_year}</span>
                            </div>
                            <div className="flex justify-between items-center border-t border-blue-500/20 pt-3">
                                <span className="text-xs text-gray-400 font-bold">Likelihood to Sell</span>
                                <span className={`text-xs font-black px-2 py-1 rounded ${
                                    selectedProperty.likelihood_score === 'HIGH' ? 'bg-emerald-500/20 text-emerald-400' : 
                                    selectedProperty.likelihood_score === 'VERY LOW' ? 'bg-gray-800 text-gray-500' : 'bg-orange-500/20 text-orange-400'
                                }`}>
                                    {selectedProperty.likelihood_score}
                                </span>
                            </div>
                        </div>
                    </div>

                    <div>
                        <h3 className="text-xs font-black text-white uppercase tracking-widest mb-3 flex items-center"><DollarSign size={14} className="mr-2 text-yellow-500"/> Deal Valuation</h3>
                        <div className="bg-gray-900/50 border border-gray-800 p-4 rounded-lg flex justify-between items-center">
                            <span className="text-xs text-gray-400 font-bold">Price vs Value</span>
                            <span className={`text-xs font-black px-2 py-1 rounded ${
                                selectedProperty.valuation_flag === 'UNDERVALUED' ? 'bg-emerald-500/20 text-emerald-400' : 
                                selectedProperty.valuation_flag === 'OVERPRICED' ? 'bg-red-500/20 text-red-400' : 'bg-gray-800 text-gray-300'
                            }`}>
                                {selectedProperty.valuation_flag}
                            </span>
                        </div>
                    </div>

                    <div>
                        <h3 className="text-xs font-black text-white uppercase tracking-widest mb-3 flex items-center"><Trees size={14} className="mr-2 text-emerald-500"/> ESG & Risk Layer</h3>
                        <div className="space-y-2">
                            <div className="bg-gray-900/50 border border-gray-800 p-3 rounded-lg flex justify-between items-center">
                                <span className="text-xs text-gray-400 font-bold">Carbon Potential</span>
                                <span className="text-xs font-black text-emerald-400">{selectedProperty.carbon_potential}</span>
                            </div>
                            <div className="bg-gray-900/50 border border-gray-800 p-3 rounded-lg flex justify-between items-center">
                                <span className="text-xs text-gray-400 font-bold">Tree Health (NDVI)</span>
                                <span className="text-xs font-mono">{selectedProperty.ndvi}</span>
                            </div>
                            <div className="bg-gray-900/50 border border-gray-800 p-3 rounded-lg flex justify-between items-center">
                                <span className="text-xs text-gray-400 font-bold">EPA Risk Flags</span>
                                <span className={`text-xs font-black ${selectedProperty.risk_flags === 'NO VERIFIED DATA' ? 'text-gray-500' : 'text-red-500'}`}>
                                    {selectedProperty.risk_flags}
                                </span>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        )}
      </div>
    </div>
  );
}