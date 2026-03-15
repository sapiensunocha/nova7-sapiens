import React from 'react';
import { Satellite, Zap, Plane, LineChart, LayoutDashboard, Store, TrendingUp, Settings, UserCircle, LogOut, Contrast } from 'lucide-react';

export default function Sidebar({ activeWorkspace, setActiveWorkspace, toggleHighContrast }) {
  const workspaces = [
    { id: 'validation', label: 'Resource Validation', icon: Satellite },
    { id: 'infrastructure', label: 'Infrastructure Hub', icon: Zap },
    { id: 'operations', label: 'Mine Operations', icon: Plane },
    { id: 'intelligence', label: 'Market Intelligence', icon: LineChart },
  ];

  return (
    <aside className="w-64 bg-xeltis-dark text-white h-screen fixed top-0 left-0 flex flex-col shadow-2xl z-50 overflow-y-auto">
      {/* Logo Header */}
      <div className="p-4 border-b border-xeltis-gold flex justify-center items-center">
        <a href="/dashboard.html" className="flex justify-center w-full">
          <img 
            src="/xeltis-logo.png" 
            alt="Xeltis Logo" 
            className="max-h-20 w-auto object-contain"
            onError={(e) => e.target.src='https://placehold.co/120x60/333333/FFD700?text=Xeltis'}
          />
        </a>
      </div>
      
      {/* Main Navigation */}
      <nav className="flex-1 flex flex-col p-4 gap-1">
        <div className="text-xs font-bold text-gray-500 uppercase tracking-widest mb-2 mt-2 px-2">Navigation</div>
        <a href="/dashboard.html" className="flex items-center gap-3 p-2 rounded-lg hover:bg-gray-800 text-gray-300 hover:text-white transition-all text-sm font-medium"><LayoutDashboard size={18} /> Tableau de bord</a>
        <a href="/resources.html" className="flex items-center gap-3 p-2 rounded-lg hover:bg-gray-800 text-gray-300 hover:text-white transition-all text-sm font-medium"><Store size={18} /> Marketplace</a>
        <a href="/investment.html" className="flex items-center gap-3 p-2 rounded-lg hover:bg-gray-800 text-gray-300 hover:text-white transition-all text-sm font-medium"><TrendingUp size={18} /> Investment</a>
        
        <div className="text-xs font-bold text-xeltis-gold uppercase tracking-widest mb-2 mt-6 px-2">Workspaces (Smart Grid)</div>
        {workspaces.map((item) => {
          const Icon = item.icon;
          const isActive = activeWorkspace === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setActiveWorkspace(item.id)}
              className={`flex items-center gap-3 p-2 rounded-lg transition-all text-sm font-medium ${
                isActive 
                  ? 'bg-xeltis-gold text-black font-bold translate-x-2 shadow-md' 
                  : 'hover:bg-gray-800 text-gray-300 hover:text-white'
              }`}
            >
              <Icon size={18} />
              {item.label}
            </button>
          );
        })}
      </nav>

      {/* Footer Navigation */}
      <div className="p-4 border-t border-gray-800 flex flex-col gap-1">
        <a href="/settings.html" className="flex items-center gap-3 p-2 rounded-lg hover:bg-gray-800 text-gray-300 transition-all text-sm"><Settings size={18} /> Paramètres</a>
        <a href="/profile.html" className="flex items-center gap-3 p-2 rounded-lg hover:bg-gray-800 text-gray-300 transition-all text-sm"><UserCircle size={18} /> Profil</a>
        <button onClick={toggleHighContrast} className="flex items-center gap-3 p-2 rounded-lg hover:bg-gray-800 text-gray-300 transition-all text-sm text-left"><Contrast size={18} /> High Contrast</button>
        <a href="#" className="flex items-center gap-3 p-2 rounded-lg hover:bg-red-900/50 text-red-400 transition-all text-sm mt-2"><LogOut size={18} /> Déconnexion</a>
      </div>
    </aside>
  );
}