import React from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard, Map as MapIcon, Store, Pickaxe,
  Users, Settings, UserCircle, LogOut
} from 'lucide-react';

const NAV = [
  { id: 'dashboard', label: 'Dashboard',      icon: LayoutDashboard, to: '/dashboard' },
  { id: 'map',       label: 'Smart Grid',     icon: MapIcon,         to: '/map' },
  { id: 'marketplace', label: 'Marketplace',  icon: Store,           to: '/marketplace' },
  { id: 'projects',  label: 'Mining Projects',icon: Pickaxe,         to: '/projects' },
  { id: 'community', label: 'Community',      icon: Users,           to: '/community' },
  { id: 'settings',  label: 'Settings',       icon: Settings,        to: '/settings' },
];

export default function AppSidebar({ active }) {
  const navigate = useNavigate();
  const handleLogout = async () => {
    if (window.supabaseClient) await window.supabaseClient.auth.signOut();
    navigate('/login');
  };

  return (
    <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-50 shrink-0">
      <div className="p-6 border-b border-white/10 flex justify-center">
        <img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} />
      </div>

      <nav className="flex-1 p-4 space-y-1 overflow-y-auto">
        {NAV.map(({ id, label, icon: Icon, to }) => {
          const isActive = active === id;
          return (
            <Link
              key={id}
              to={to}
              className={`flex items-center gap-3 p-3 rounded-xl text-sm font-medium transition-all ${
                isActive
                  ? 'bg-yellow-400 text-black font-bold shadow-md'
                  : 'text-gray-400 hover:bg-white/10 hover:text-white'
              }`}
            >
              <Icon size={18} />
              {label}
            </Link>
          );
        })}
      </nav>

      <div className="p-4 border-t border-white/10 space-y-1">
        <Link
          to="/profile"
          className={`flex items-center gap-3 p-3 rounded-xl text-sm font-medium transition-all ${
            active === 'profile'
              ? 'bg-yellow-400 text-black font-bold'
              : 'text-gray-400 hover:bg-white/10 hover:text-white'
          }`}
        >
          <UserCircle size={18} /> Profile
        </Link>
        <button
          onClick={handleLogout}
          className="flex items-center gap-3 p-3 w-full rounded-xl text-sm text-red-400 hover:bg-red-500/10 transition-all"
        >
          <LogOut size={18} /> Sign Out
        </button>
      </div>
    </aside>
  );
}
