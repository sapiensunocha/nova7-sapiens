import React, { useState, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Camera, Scan, Gem, MapPin, DollarSign, Network,
  Layers, BookOpen, Wallet, X, Globe, Mountain, Store,
  UploadCloud, ChevronRight, Link as LinkIcon, LayoutGrid
} from 'lucide-react';
import AppSidebar from '../components/AppSidebar';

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

export default function RockScannerEngine() {
  const navigate = useNavigate();
  const fileInputRef = useRef(null);
  const [featuresMenuOpen, setFeaturesMenuOpen] = useState(false);

  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [scanStatus, setScanStatus] = useState("Awaiting Sample...");
  const [rockData, setRockData] = useState(null);
  const [errorMessage, setErrorMessage] = useState("");
  
  const [selectedImageBase64, setSelectedImageBase64] = useState(null);

  const handleFileChange = (e) => {
    const file = e.target.files[0];
    if (!file) return;

    if (!file.type.startsWith('image/')) {
        setErrorMessage("Please upload a valid image file.");
        return;
    }

    const reader = new FileReader();
    reader.onloadend = () => {
        setSelectedImageBase64(reader.result); 
        setRockData(null); 
        setErrorMessage("");
    };
    reader.readAsDataURL(file);
  };

  const triggerScan = async () => {
    if (!selectedImageBase64) {
        setErrorMessage("Please upload or capture an image of a mineral first.");
        return;
    }

    setIsScanning(true);
    setRockData(null);
    setErrorMessage("");
    setScanProgress(0);

    const statuses = [
      "Uploading to Cloud Vision Engine...",
      "Running spectroscopic pixel analysis...",
      "Extracting physical morphology parameters...",
      "Cross-referencing global geological databases...",
      "Calculating Real-World Asset (RWA) valuation..."
    ];

    let currentStep = 0;
    const interval = setInterval(() => {
      setScanProgress(prev => Math.min(prev + 20, 95));
      if (currentStep < statuses.length) {
        setScanStatus(statuses[currentStep]);
        currentStep++;
      }
    }, 800); 

    try {
        const response = await fetch('/api/scan_rock', {
            method: 'POST', 
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ 
                lat: 38.907, 
                lng: -77.036, 
                image_base64: selectedImageBase64 
            })
        });
        
        const res = await response.json();
        
        if (!response.ok) throw new Error(res.message || "Failed to analyze image.");
        
        clearInterval(interval);
        setScanProgress(100);
        setScanStatus("Scan Complete. Live Data Extracted.");
        
        setTimeout(() => {
            setIsScanning(false);
            setRockData(res.data);
        }, 800);

    } catch (err) {
        clearInterval(interval);
        setIsScanning(false);
        setErrorMessage(err.message || "Connection to Cloud Vision Engine Failed. Is the Python backend running?");
    }
  };

  return (
    <div className="flex h-screen bg-[#030305] text-white font-sans overflow-hidden relative">
      <style>{`
        .custom-scrollbar::-webkit-scrollbar { width: 4px; }
        .custom-scrollbar::-webkit-scrollbar-thumb { background: #8b5cf6; border-radius: 4px; }
        .scanner-laser {
            position: absolute; left: 0; width: 100%; height: 3px;
            background: #a855f7; box-shadow: 0 0 20px 5px rgba(168,85,247,0.6);
            animation: laserScan 2s ease-in-out infinite alternate; z-index: 10;
        }
        @keyframes laserScan { 0% { top: 0%; } 100% { top: 100%; } }
      `}</style>

      {/* BACKGROUND GLOW */}
      <div className="fixed top-[-10%] left-[-5%] w-[500px] h-[500px] bg-purple-600/10 rounded-full blur-[150px] pointer-events-none z-0"></div>
      <div className="fixed bottom-[-10%] right-[-5%] w-[600px] h-[600px] bg-fuchsia-600/10 rounded-full blur-[150px] pointer-events-none z-0"></div>

      <AppSidebar active="map" />

      {/* MAIN CONTENT */}
      <main className="lg:ml-64 page-main flex-1 relative h-screen overflow-y-auto custom-scrollbar p-8 z-10 flex gap-8">
        
        {/* LEFT COLUMN: SCANNER UI */}
        <div className="w-[400px] flex flex-col gap-6 shrink-0">
            <div className="bg-black/40 backdrop-blur-xl border border-purple-500/30 rounded-2xl p-6 shadow-2xl relative overflow-hidden">
                <div className="flex justify-between items-center mb-4">
                    <h2 className="text-sm font-black uppercase tracking-widest flex items-center text-purple-400"><Scan className="mr-2" size={16}/> Live Spectrometer Input</h2>
                    <div className="relative">
                        <button onClick={() => setFeaturesMenuOpen(!featuresMenuOpen)} className="p-2 bg-gray-800 border border-gray-700 rounded-lg text-gray-400 hover:text-white hover:bg-gray-700 transition" title="Switch Engine">
                            <LayoutGrid size={16} />
                        </button>
                        {featuresMenuOpen && (
                            <div className="absolute top-full right-0 mt-2 w-72 bg-gray-900 border border-gray-700 rounded-xl shadow-2xl z-[999] overflow-hidden flex flex-col">
                                <div className="p-3 border-b border-gray-800 bg-gray-800/50">
                                    <span className="text-xs font-bold text-gray-500 uppercase tracking-widest">Xeltis Earth Engines</span>
                                </div>
                                {XELTIS_ENGINES.map((eng, i) => (
                                    <button key={eng.id} onClick={() => { navigate(eng.path); setFeaturesMenuOpen(false); }}
                                        className={`text-left px-4 py-3 hover:bg-gray-800 flex items-center gap-3 transition ${i > 0 ? 'border-t border-gray-800' : ''} ${eng.id === 'ROCK_SCAN' ? 'bg-gray-800' : ''}`}>
                                        <div className={`${eng.bg} p-2 rounded-lg ${eng.color} w-8 h-8 flex items-center justify-center text-sm`}>{eng.icon}</div>
                                        <div>
                                            <div className="font-bold text-white text-xs">{eng.title}</div>
                                            <div className="text-[10px] text-gray-500 mt-0.5">{eng.sub}</div>
                                        </div>
                                    </button>
                                ))}
                            </div>
                        )}
                    </div>
                </div>
                
                <input type="file" accept="image/*" capture="environment" ref={fileInputRef} onChange={handleFileChange} className="hidden" />

                <div 
                    onClick={() => !isScanning && fileInputRef.current.click()}
                    className="relative w-full h-[300px] bg-gray-900/50 border-2 border-dashed border-gray-700 hover:border-purple-500/50 rounded-xl overflow-hidden group flex flex-col items-center justify-center cursor-pointer transition-all"
                >
                    {isScanning && <div className="scanner-laser"></div>}
                    
                    {selectedImageBase64 ? (
                        <>
                            <img src={selectedImageBase64} alt="Live Sample" className={`w-full h-full object-cover transition-all ${isScanning ? 'opacity-50 grayscale contrast-150' : 'opacity-100'}`} />
                            {!isScanning && (
                                <div className="absolute inset-0 bg-black/60 flex flex-col items-center justify-center opacity-0 group-hover:opacity-100 transition-opacity">
                                    <UploadCloud size={32} className="text-purple-400 mb-2"/>
                                    <span className="text-xs font-bold text-white uppercase tracking-widest">Replace Image</span>
                                </div>
                            )}
                        </>
                    ) : (
                        <div className="flex flex-col items-center text-gray-500 group-hover:text-purple-400 transition-colors">
                            <Camera size={40} className="mb-3"/>
                            <span className="text-xs font-bold uppercase tracking-widest">Tap to Camera / Upload</span>
                        </div>
                    )}
                </div>

                {/* Scan Button & Status */}
                <div className="mt-6">
                    {isScanning ? (
                        <div className="space-y-3">
                            <div className="flex justify-between text-xs font-mono text-purple-400"><span>{scanStatus}</span><span>{scanProgress}%</span></div>
                            <div className="w-full bg-gray-800 rounded-full h-2 overflow-hidden"><div className="bg-purple-500 h-full transition-all duration-300" style={{width: `${scanProgress}%`}}></div></div>
                        </div>
                    ) : (
                        <button onClick={triggerScan} disabled={!selectedImageBase64} className={`w-full font-black text-sm uppercase tracking-widest py-4 rounded-xl flex items-center justify-center transition ${selectedImageBase64 ? 'bg-purple-600 hover:bg-purple-500 text-white shadow-[0_0_20px_rgba(147,51,234,0.4)]' : 'bg-gray-800 text-gray-500 cursor-not-allowed'}`}>
                            <Camera className="mr-2" size={18}/> {selectedImageBase64 ? 'Analyze Live Sample' : 'Awaiting Image'}
                        </button>
                    )}
                </div>
            </div>

            {/* QUICK ACTIONS */}
            {rockData && (
                <div className="bg-black/40 backdrop-blur-xl border border-purple-500/30 rounded-2xl p-6 shadow-2xl flex flex-col gap-3">
                    <button onClick={() => navigate('/marketplace')} className="w-full bg-emerald-600/20 border border-emerald-500/50 hover:bg-emerald-600/40 text-emerald-400 font-black text-xs uppercase tracking-widest py-3 rounded-lg flex items-center justify-between px-4 transition">
                        <span className="flex items-center"><Store size={14} className="mr-2"/> Sell to Nearby Dealer</span><ChevronRight size={14}/>
                    </button>
                    <button disabled title="RWA tokenization coming soon" className="w-full bg-blue-600/20 border border-blue-500/50 text-blue-400/50 font-black text-xs uppercase tracking-widest py-3 rounded-lg flex items-center justify-between px-4 cursor-not-allowed">
                        <span className="flex items-center"><LinkIcon size={14} className="mr-2"/> Mint RWA Token (Coming Soon)</span><ChevronRight size={14}/>
                    </button>
                    <button disabled title="Collateral loans coming soon" className="w-full bg-orange-600/20 border border-orange-500/50 text-orange-400/50 font-black text-xs uppercase tracking-widest py-3 rounded-lg flex items-center justify-between px-4 cursor-not-allowed">
                        <span className="flex items-center"><Wallet size={14} className="mr-2"/> Request Collateral Loan (Coming Soon)</span><ChevronRight size={14}/>
                    </button>
                </div>
            )}
        </div>

        {/* RIGHT COLUMN: INTELLIGENCE DOSSIER */}
        <div className="flex-1">
            {errorMessage && (
                <div className="bg-red-900/50 border border-red-500 text-white px-6 py-4 rounded-xl mb-6 flex items-center justify-between">
                    <span className="font-medium text-sm flex items-center"><X size={18} className="mr-2"/> {errorMessage}</span>
                </div>
            )}

            {!rockData && !isScanning && (
                <div className="h-full flex flex-col items-center justify-center opacity-30">
                    <Gem size={80} className="mb-4 text-purple-500"/>
                    <h2 className="text-xl font-bold uppercase tracking-widest">Awaiting Geological Sample</h2>
                    <p className="text-sm font-mono mt-2">Upload or capture an image to extract 11-layer live intelligence.</p>
                </div>
            )}

            {rockData && (
                <div className="space-y-6 animate-in fade-in slide-in-from-bottom-8 duration-700 pb-10">
                    
                    {/* TOP HEADER */}
                    <div className="flex justify-between items-end border-b border-gray-800 pb-4">
                        <div>
                            <div className="flex items-center gap-3 mb-1">
                                <span className="bg-purple-500/20 text-purple-400 border border-purple-500/50 px-2 py-0.5 rounded text-[10px] font-black uppercase tracking-widest">{rockData.identification.category}</span>
                                <span className="bg-emerald-500/20 text-emerald-400 border border-emerald-500/50 px-2 py-0.5 rounded text-[10px] font-black uppercase tracking-widest">AUTH: {rockData.authenticity.real_vs_fake_probability}% Real</span>
                            </div>
                            <h1 className="text-4xl font-black text-white">{rockData.identification.rock_name}</h1>
                            <p className="text-sm text-gray-400 font-mono mt-1">AKA: {rockData.identification.alternative_names.join(", ") || "None"}</p>
                        </div>
                        <div className="text-right">
                            <span className="block text-[10px] text-gray-500 font-bold uppercase tracking-widest mb-1">Estimated Market Value</span>
                            <span className="text-3xl font-black text-emerald-400 font-mono">{rockData.market.estimated_price_range_usd}</span>
                            <span className="block text-[10px] text-gray-400 font-mono mt-1">Unit Price: {rockData.market.price_per_unit_usd}</span>
                        </div>
                    </div>

                    <div className="grid grid-cols-2 xl:grid-cols-3 gap-4">
                        
                        {/* Physical & Composition */}
                        <div className="bg-gray-900/50 border border-gray-800 p-5 rounded-xl col-span-2">
                            <h3 className="text-xs font-black uppercase tracking-widest text-purple-400 mb-4 flex items-center"><Layers size={14} className="mr-2"/> Geological Properties</h3>
                            <div className="grid grid-cols-3 gap-x-6 gap-y-3">
                                <div><span className="block text-[9px] text-gray-500 uppercase">Chemical Formula</span><span className="text-xs font-mono text-white">{rockData.composition.chemical_formula}</span></div>
                                <div><span className="block text-[9px] text-gray-500 uppercase">Hardness (Mohs)</span><span className="text-xs font-mono text-white">{rockData.physical.hardness}</span></div>
                                <div><span className="block text-[9px] text-gray-500 uppercase">Density (g/cm³)</span><span className="text-xs font-mono text-white">{rockData.physical.density}</span></div>
                                <div><span className="block text-[9px] text-gray-500 uppercase">Crystal Structure</span><span className="text-xs font-mono text-white">{rockData.physical.crystal_structure}</span></div>
                                <div><span className="block text-[9px] text-gray-500 uppercase">Luster / Color</span><span className="text-xs font-mono text-white">{rockData.physical.luster} / {rockData.physical.color}</span></div>
                                <div><span className="block text-[9px] text-gray-500 uppercase">Primary Minerals</span><span className="text-xs font-mono text-white">{rockData.composition.primary_minerals.join(", ")}</span></div>
                            </div>
                        </div>

                        {/* Origin & Map */}
                        <div className="bg-gray-900/50 border border-gray-800 p-5 rounded-xl relative overflow-hidden">
                            <Mountain size={100} className="absolute -bottom-4 -right-4 text-gray-800 opacity-20 pointer-events-none"/>
                            <h3 className="text-xs font-black uppercase tracking-widest text-purple-400 mb-4 flex items-center"><Globe size={14} className="mr-2"/> Origin Context</h3>
                            <div className="space-y-3">
                                <div><span className="block text-[9px] text-gray-500 uppercase">Formation</span><span className="text-xs font-bold text-white">{rockData.origin.formation_process}</span></div>
                                <div><span className="block text-[9px] text-gray-500 uppercase">Global Presence</span><span className="text-xs font-bold text-white">{rockData.origin.countries_found.join(", ")}</span></div>
                                <div><span className="block text-[9px] text-gray-500 uppercase">Scan Coord</span><span className="text-xs font-mono text-blue-400">{rockData.origin.gps_coordinates_found}</span></div>
                            </div>
                        </div>

                        {/* Market, Auth, Nearby Dealers */}
                        <div className="bg-gray-900/50 border border-emerald-500/30 p-5 rounded-xl col-span-2 row-span-2 flex flex-col relative overflow-hidden">
                            <div className="absolute top-0 right-0 w-32 h-32 bg-emerald-500/5 blur-3xl rounded-full pointer-events-none"></div>
                            <h3 className="text-xs font-black uppercase tracking-widest text-emerald-400 mb-4 flex items-center"><DollarSign size={14} className="mr-2"/> Market & Liquidity Intelligence</h3>
                            
                            <div className="grid grid-cols-2 gap-6 flex-1">
                                <div className="space-y-4">
                                    <div>
                                        <span className="block text-[9px] text-gray-500 uppercase mb-1">Market Trend</span>
                                        <span className={`text-xs font-black px-2 py-1 rounded ${rockData.market.market_trend.includes('Inc') ? 'bg-emerald-500/20 text-emerald-400' : 'bg-gray-800 text-gray-300'}`}>{rockData.market.market_trend}</span>
                                    </div>
                                    <div><span className="block text-[9px] text-gray-500 uppercase">Rarity Level</span><span className="text-sm font-black text-white">{rockData.market.rarity_level}</span></div>
                                    <div><span className="block text-[9px] text-gray-500 uppercase">Purity / Grade</span><span className="text-sm font-black text-white">{rockData.composition.purity_score}% / {rockData.authenticity.grade_quality_level}</span></div>
                                </div>
                                
                                <div className="bg-black/40 border border-gray-800 rounded-lg p-4">
                                    <span className="block text-[10px] text-gray-400 font-bold uppercase tracking-widest mb-3 flex items-center"><MapPin size={12} className="mr-1 text-blue-400"/> Nearby Verified Buyers</span>
                                    <div className="space-y-3">
                                        {rockData.location_selling.nearby_verified_dealers.map((dealer, i) => (
                                            <div key={i} className="flex justify-between items-center border-b border-gray-800 pb-2 last:border-0 last:pb-0">
                                                <div>
                                                    <span className="block text-xs font-bold text-white">{dealer.name}</span>
                                                    <span className="block text-[9px] text-gray-500 font-mono">{dealer.distance_km} km away</span>
                                                </div>
                                                <button className="bg-emerald-600 hover:bg-emerald-500 text-black text-[9px] font-black px-3 py-1 rounded uppercase transition">
                                                    Accept {dealer.offer_price}
                                                </button>
                                            </div>
                                        ))}
                                    </div>
                                </div>
                            </div>
                        </div>

                        {/* Transaction & Blockchain */}
                        <div className="bg-blue-900/10 border border-blue-500/30 p-5 rounded-xl">
                            <h3 className="text-xs font-black uppercase tracking-widest text-blue-400 mb-4 flex items-center"><Network size={14} className="mr-2"/> On-Chain Asset Data</h3>
                            <div className="space-y-3">
                                <div><span className="block text-[9px] text-gray-500 uppercase">Ownership ID</span><span className="text-xs font-mono text-white">{rockData.transaction.ownership_id}</span></div>
                                <div><span className="block text-[9px] text-gray-500 uppercase">Token Contract</span><span className="text-[10px] font-mono text-blue-400 truncate block">{rockData.transaction.blockchain_token_id}</span></div>
                                <div><span className="block text-[9px] text-gray-500 uppercase">Fractional Ownership</span><span className="text-xs font-bold text-white">{rockData.financial.fractional_ownership_enabled ? "Enabled (Liquid)" : "Disabled"}</span></div>
                                <div className="pt-2"><span className="block text-[9px] text-gray-500 uppercase">Collateral Value</span><span className="text-sm font-black text-amber-400 font-mono">{rockData.financial.collateral_value_usd || "Pending Appraisal"}</span></div>
                            </div>
                        </div>

                        {/* Educational */}
                        <div className="bg-gray-900/50 border border-gray-800 p-5 rounded-xl col-span-full">
                            <h3 className="text-xs font-black uppercase tracking-widest text-purple-400 mb-3 flex items-center"><BookOpen size={14} className="mr-2"/> Archival Data & Use Cases</h3>
                            <div className="grid grid-cols-2 gap-6">
                                <div>
                                    <span className="block text-[9px] text-gray-500 uppercase mb-1">Geological Description</span>
                                    <p className="text-[11px] text-gray-300 leading-relaxed">{rockData.educational.description}</p>
                                </div>
                                <div>
                                    <span className="block text-[9px] text-gray-500 uppercase mb-1">Industrial Application</span>
                                    <p className="text-[11px] text-gray-300 leading-relaxed">{rockData.educational.industrial_use}</p>
                                </div>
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