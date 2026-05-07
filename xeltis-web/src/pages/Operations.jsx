import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { LayoutDashboard, Map as MapIcon, Store, Activity, Settings, LayoutGrid, Wrench, Truck, Thermometer, Wind, AlertCircle } from 'lucide-react';
import { fetchIntelligenceReport } from '../services/XeltisAPI';

// Consistent App Switcher Array
const XELTIS_ENGINES = [
  { id: 'GOLD', path: '/map', icon: '💰', title: 'Mining Intelligence', sub: 'Mineral targeting & JORC', color: 'text-yellow-500', bg: 'bg-yellow-500/20' },
  { id: 'CARBON', path: '/map', icon: '🌍', title: 'Carbon, ESG & Green', sub: 'Verra/VCS & Sustainability', color: 'text-emerald-500', bg: 'bg-emerald-500/20' },
  { id: 'INFRASTRUCTURE', path: '/map', icon: '🏗️', title: 'Infrastructure Hub', sub: 'Regional Planning & Logistics', color: 'text-indigo-500', bg: 'bg-indigo-500/20' },
  { id: 'DEFENSE', path: '/defense', icon: '🛡️', title: 'Sovereign Defense', sub: 'Tactical Recon', color: 'text-red-500', bg: 'bg-red-500/20' },
  { id: 'OPERATIONS', path: '/operations', icon: '⚙️', title: 'Operations Hub', sub: 'Asset & Fleet Telemetry', color: 'text-blue-500', bg: 'bg-blue-500/20' }
];

export default function Operations() {
    const navigate = useNavigate();
    const [data, setData] = useState(null);
    const [scanning, setScanning] = useState(false);
    const [featuresMenuOpen, setFeaturesMenuOpen] = useState(false);

    const pullOpsTelemetry = async () => {
        setScanning(true);
        // Targets the Operations Engine on Port 5005
        const result = await fetchIntelligenceReport('OPERATIONS', -1.94, 30.06);
        setData(result);
        setScanning(false);
    };

    return (
        <div className="flex min-h-screen bg-black text-white relative font-sans theme-operations">
            <style>{`
                .backdrop-blur-3xl { backdrop-filter: blur(60px); }
                .backdrop-blur-2xl { backdrop-filter: blur(40px); }
                ::-webkit-scrollbar { width: 6px; height: 6px; }
                ::-webkit-scrollbar-track { background: transparent; }
                ::-webkit-scrollbar-thumb { background: rgba(255, 255, 255, 0.2); border-radius: 10px; }
                .glass-orb { position: fixed; border-radius: 50%; filter: blur(150px); pointer-events: none; z-index: 0; }
            `}</style>
            
            {/* Industrial Blue Ambient Glow */}
            <div className="glass-orb top-[-10%] left-[-5%] w-[600px] h-[600px] bg-blue-600/10"></div>
            <div className="glass-orb bottom-[-10%] right-[-5%] w-[500px] h-[500px] bg-cyan-600/10"></div>

            {/* SIDEBAR (Keeps UI consistent across the platform) */}
            <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-50">
                <div className="p-6 border-b border-white/10 flex justify-center">
                    <img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} />
                </div>
                <nav className="flex-1 p-4 space-y-2">
                    <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><LayoutDashboard size={20} /> Portefeuille</Link>
                    <Link to="/map" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><MapIcon size={20} /> Smart Grid</Link>
                    <Link to="/resources" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><Store size={20} /> Marketplace</Link>
                    <Link to="/community" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><Activity size={20} /> Communauté</Link>
                    <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl text-gray-400 hover:bg-white/10 transition-all"><Settings size={20} /> Paramètres</Link>
                </nav>
            </aside>

            <main className="lg:ml-64 page-main p-8 w-full relative z-10 overflow-y-auto min-h-screen">
                <div className="max-w-6xl mx-auto bg-gray-900/60 backdrop-blur-2xl border border-blue-500/20 rounded-[40px] p-8 shadow-2xl mt-4">
                    
                    {/* APP LAUNCHER & HEADER */}
                    <div className="flex flex-wrap items-center justify-between mb-8 pb-4 border-b border-blue-500/30">
                        <div className="flex items-center gap-4">
                            <h1 className="text-3xl font-black text-white tracking-tight flex items-center">
                                <Wrench className="text-blue-500 mr-3" size={32} /> 
                                Operations Hub
                            </h1>
                            
                            {/* MULTI-APP LAUNCHER */}
                            <div className="relative">
                                <button onClick={() => setFeaturesMenuOpen(!featuresMenuOpen)} className="p-2.5 bg-gray-800 border border-gray-700 rounded-lg text-gray-400 hover:text-white hover:bg-gray-700 transition" title="Switch Xeltis App">
                                    <LayoutGrid size={20} />
                                </button>
                                
                                {featuresMenuOpen && (
                                    <div className="absolute top-full left-0 mt-3 w-80 bg-gray-900 border border-gray-700 rounded-xl shadow-2xl z-[999] overflow-hidden flex flex-col">
                                        <div className="p-3 border-b border-gray-800 bg-gray-800/50">
                                            <span className="text-xs font-bold text-gray-500 uppercase tracking-widest">Xeltis Earth Engines</span>
                                        </div>
                                        
                                        {XELTIS_ENGINES.map((engine, idx) => (
                                            <button 
                                                key={engine.id}
                                                onClick={() => navigate(engine.path)} 
                                                className={`text-left px-4 py-4 hover:bg-gray-800 flex items-center gap-4 transition ${idx > 0 ? 'border-t border-gray-800' : ''} ${engine.id === 'OPERATIONS' ? 'bg-gray-800' : ''}`}
                                            >
                                                <div className={`${engine.bg} p-2.5 rounded-lg ${engine.color} text-lg w-10 h-10 flex items-center justify-center`}>
                                                    {engine.icon}
                                                </div>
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

                        <button 
                            onClick={pullOpsTelemetry}
                            disabled={scanning}
                            className="bg-blue-600 hover:bg-blue-500 text-white px-6 py-3 rounded-xl font-bold flex items-center transition-all disabled:opacity-50 disabled:cursor-not-allowed shadow-[0_0_15px_rgba(37,99,235,0.4)]"
                        >
                            {scanning ? <><i className="fas fa-spinner fa-spin mr-2"></i> PULLING TELEMETRY...</> : <><Activity className="mr-2" size={18} /> REFRESH OPS DATA</>}
                        </button>
                    </div>

                    {/* OPERATIONS CONTENT GRID */}
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
                        
                        {/* Fleet Status Card */}
                        <div className="bg-black/50 border border-gray-800 p-6 rounded-2xl relative overflow-hidden">
                            <div className="absolute top-0 right-0 w-24 h-24 bg-emerald-500/10 rounded-full filter blur-[40px] pointer-events-none"></div>
                            <h4 className="text-gray-400 font-bold mb-2 flex items-center"><Truck className="mr-2 text-emerald-500" size={18} /> Fleet Status</h4>
                            <p className={`text-3xl font-black ${data ? 'text-white' : 'text-gray-600'}`}>{data ? "ACTIVE" : "---"}</p>
                            <p className="text-emerald-400 text-sm mt-2 font-mono bg-emerald-900/20 inline-block px-2 py-1 rounded">
                                {data?.haul_road_health || "Awaiting sensor handshake"}
                            </p>
                        </div>

                        {/* Thermal Monitoring Card */}
                        <div className="bg-black/50 border border-gray-800 p-6 rounded-2xl relative overflow-hidden">
                            <div className="absolute top-0 right-0 w-24 h-24 bg-orange-500/10 rounded-full filter blur-[40px] pointer-events-none"></div>
                            <h4 className="text-gray-400 font-bold mb-2 flex items-center"><Thermometer className="mr-2 text-orange-500" size={18} /> Asset Thermal Integrity</h4>
                            <p className={`text-sm leading-relaxed font-mono ${data ? 'text-gray-300' : 'text-gray-600'}`}>
                                {data?.asset_thermal_integrity || "Sensors standby..."}
                            </p>
                        </div>

                        {/* Critical Maintenance Card */}
                        <div className="bg-black/50 border border-gray-800 border-l-4 border-l-yellow-500 p-6 rounded-2xl relative overflow-hidden shadow-[inset_4px_0_0_rgba(234,179,8,1)]">
                            <h4 className="text-yellow-500 font-bold mb-2 flex items-center"><AlertCircle className="mr-2" size={18} /> Critical Maintenance</h4>
                            <p className={`font-bold ${data ? 'text-white' : 'text-gray-600'}`}>
                                {data?.actionable_recommendation || "System Check Required"}
                            </p>
                        </div>

                    </div>

                    {/* DUST SUPPRESSION & FULL LOGS */}
                    {data ? (
                        <div className="bg-gray-900/80 border border-gray-800 p-6 rounded-2xl font-mono relative overflow-hidden">
                            <div className="flex justify-between items-center mb-4 border-b border-gray-800 pb-3">
                                <h4 className="text-blue-400 font-bold flex items-center"><Wind className="mr-2" size={18} /> Environmental & Audit Logs</h4>
                                <span className="text-xs text-gray-500 tracking-widest uppercase">Standard: {data.metadata?.standard}</span>
                            </div>
                            <div className="bg-black p-4 rounded-xl border border-gray-800 text-gray-300 text-sm leading-relaxed">
                                <span className="text-blue-500 font-bold block mb-1">DUST SUPPRESSION AUDIT:</span>
                                {data.dust_suppression_audit}
                            </div>
                        </div>
                    ) : (
                        <div className="bg-gray-900/40 border border-gray-800 border-dashed p-10 rounded-2xl flex flex-col items-center justify-center text-gray-600">
                            <Wrench size={48} className="mb-4 opacity-20" />
                            <p>No operational telemetry loaded. Click "Refresh Ops Data" to initiate handshake.</p>
                        </div>
                    )}

                </div>
            </main>
        </div>
    );
}