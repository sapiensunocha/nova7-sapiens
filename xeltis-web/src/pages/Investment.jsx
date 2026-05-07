import React from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { 
  LayoutDashboard, Map as MapIcon, Store, Activity, Settings, 
  UserCircle, LogOut, TrendingUp, PieChart, Landmark, ShieldCheck, ArrowUpRight
} from 'lucide-react';

export default function Investment() {
  const navigate = useNavigate();
  const handleLogout = async () => {
    if (window.supabaseClient) await window.supabaseClient.auth.signOut();
    navigate('/login');
  };

  return (
    <div className="flex min-h-screen bg-black text-white relative overflow-hidden font-sans">
      {/* Apple Glass Background Orbs */}
      <div className="fixed top-0 left-1/2 w-[600px] h-[600px] bg-yellow-500/10 rounded-full blur-[150px] pointer-events-none"></div>

      {/* Sidebar */}
      <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-50">
        <div className="p-6 border-b border-white/10 flex justify-center">
          <img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} />
        </div>
        <nav className="flex-1 p-4 space-y-2">
          <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 transition-all"><LayoutDashboard size={20} /> Portefeuille</Link>
          <Link to="/map" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 transition-all"><MapIcon size={20} /> Smart Grid</Link>
          <Link to="/investment" className="flex items-center gap-3 p-3 rounded-xl bg-yellow-400 text-black font-bold shadow-lg"><TrendingUp size={20} /> Investissement</Link>
          <Link to="/community" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 transition-all"><Activity size={20} /> Communauté</Link>
        </nav>
        <div className="p-4 border-t border-white/10">
          <button onClick={handleLogout} className="flex items-center gap-3 p-3 w-full rounded-xl text-red-400 hover:bg-red-500/10 transition-all"><LogOut size={20} /> Déconnexion</button>
        </div>
      </aside>

      <main className="lg:ml-64 page-main p-8 w-full relative z-10 overflow-y-auto">
        <div className="max-w-6xl mx-auto">
          <h1 className="text-4xl font-bold mb-8 tracking-tight">Portail d'Investissement <span className="text-yellow-400">Nova7</span></h1>

          {/* Investment Stats */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-12">
            <div className="bg-white/5 backdrop-blur-2xl border border-white/10 p-8 rounded-3xl shadow-2xl">
              <p className="text-gray-400 text-sm uppercase font-bold tracking-widest mb-2">Capital Déployé</p>
              <p className="text-4xl font-bold text-white">$1.2M <span className="text-sm text-green-400 ml-2">+12%</span></p>
            </div>
            <div className="bg-white/5 backdrop-blur-2xl border border-white/10 p-8 rounded-3xl shadow-2xl">
              <p className="text-gray-400 text-sm uppercase font-bold tracking-widest mb-2">Rendement Annuel</p>
              <p className="text-4xl font-bold text-yellow-400">18.4%</p>
            </div>
            <div className="bg-white/5 backdrop-blur-2xl border border-white/10 p-8 rounded-3xl shadow-2xl">
              <p className="text-gray-400 text-sm uppercase font-bold tracking-widest mb-2">Projets Actifs</p>
              <p className="text-4xl font-bold text-white">04</p>
            </div>
          </div>

          <h2 className="text-2xl font-bold mb-6 flex items-center"><Landmark className="mr-3 text-yellow-400"/> Opportunités de Financement</h2>
          
          {/* Investment Opportunities */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
            {[
              { name: "Expansion Lithium Manono", type: "Equity", goal: "$500k", roi: "22%", risk: "Modéré" },
              { name: "Raffinerie d'Or Kinshasa", type: "Debt", goal: "$250k", roi: "14%", risk: "Faible" }
            ].map((op, i) => (
              <div key={i} className="bg-white/5 backdrop-blur-xl border border-white/10 rounded-3xl p-8 hover:border-yellow-400/50 transition-all group">
                <div className="flex justify-between items-start mb-6">
                  <div>
                    <h3 className="text-2xl font-bold text-white group-hover:text-yellow-400 transition-colors">{op.name}</h3>
                    <span className="text-xs bg-white/10 text-gray-300 px-3 py-1 rounded-full uppercase font-black mt-2 inline-block">{op.type}</span>
                  </div>
                  <div className="text-right">
                    <p className="text-3xl font-bold text-white">{op.roi}</p>
                    <p className="text-xs text-gray-500 uppercase font-bold">ROI Estimé</p>
                  </div>
                </div>
                <div className="flex justify-between items-center pt-6 border-t border-white/5">
                  <div>
                    <p className="text-gray-500 text-xs font-bold uppercase">Objectif</p>
                    <p className="font-bold">{op.goal}</p>
                  </div>
                  <button className="bg-yellow-400 text-black font-bold px-6 py-2 rounded-full flex items-center hover:bg-yellow-500 transition-all">
                    Investir <ArrowUpRight className="ml-2" size={16}/>
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </main>
    </div>
  );
}