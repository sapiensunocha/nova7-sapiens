import React, { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard, Map as MapIcon, Store, Pickaxe,
  Users, Settings, LogOut, Menu, X, GraduationCap,
  Compass, Box, ShieldCheck, Cpu
} from 'lucide-react';
import { useTranslation } from 'react-i18next';

const NAV_IDS = [
  { id: 'map',         labelKey: 'nav.smartGrid',  icon: MapIcon,         to: '/map' },
  { id: 'dashboard',   labelKey: 'nav.dashboard',  icon: LayoutDashboard, to: '/dashboard' },
  { id: 'field',       labelKey: 'nav.field',      icon: Compass,         to: '/field' },
  { id: 'twin',        labelKey: 'nav.twin',       icon: Box,             to: '/twin' },
  { id: 'chain',       labelKey: 'nav.chain',      icon: ShieldCheck,     to: '/chain' },
  { id: 'devices',     labelKey: 'nav.devices',    icon: Cpu,             to: '/devices' },
  { id: 'training',    labelKey: 'nav.learning',   icon: GraduationCap,   to: '/training' },
  { id: 'marketplace', labelKey: 'nav.marketplace',icon: Store,           to: '/marketplace' },
  { id: 'projects',    labelKey: 'nav.projects',   icon: Pickaxe,         to: '/projects' },
  { id: 'community',   labelKey: 'nav.community',  icon: Users,           to: '/community' },
  { id: 'settings',    labelKey: 'nav.settings',   icon: Settings,        to: '/settings' },
];

export default function AppSidebar({ active }) {
  const navigate = useNavigate();
  const { t, i18n } = useTranslation();
  const supabase = window.supabaseClient;
  const [profile, setProfile] = useState(null);
  const [userEmail, setUserEmail] = useState('');
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    if (!supabase) return;
    supabase.auth.getUser().then(({ data }) => {
      const u = data?.user;
      if (!u) return;
      setUserEmail(u.email || '');
      supabase
        .from('user_profiles_extended')
        .select('display_name, avatar_url, role, is_verified')
        .eq('id', u.id)
        .maybeSingle()
        .then(({ data: p }) => setProfile(p));
    });
  }, [supabase]);

  // Close drawer when route changes
  useEffect(() => { setMobileOpen(false); }, [active]);

  const handleLogout = async () => {
    if (supabase) await supabase.auth.signOut();
    navigate('/login');
  };

  const displayName = profile?.display_name || userEmail.split('@')[0] || 'User';
  const initial = displayName[0]?.toUpperCase() || 'X';
  const role = profile?.role || 'member';

  const SidebarContent = () => (
    <>
      {/* Logo */}
      <div className="px-6 py-5 border-b border-white/10 flex justify-between items-center">
        <img src="/xeltis-logo.png" alt="Xeltis" className="h-10" style={{ filter: 'brightness(0) invert(1)' }} />
        {/* Close button mobile only */}
        <button
          className="lg:hidden text-gray-400 hover:text-white p-1"
          onClick={() => setMobileOpen(false)}
        >
          <X size={20} />
        </button>
      </div>

      {/* Profile card */}
      <Link
        to="/profile"
        onClick={() => setMobileOpen(false)}
        className={`flex items-center gap-3 px-4 py-4 border-b border-white/10 hover:bg-white/5 transition-colors group ${active === 'profile' ? 'bg-white/5' : ''}`}
      >
        <div className="relative flex-shrink-0">
          {profile?.avatar_url ? (
            <img
              src={profile.avatar_url}
              alt={displayName}
              className="w-11 h-11 rounded-full object-cover border-2 border-yellow-400/60 group-hover:border-yellow-400 transition-colors"
              onError={e => { e.target.style.display = 'none'; e.target.nextSibling.style.display = 'flex'; }}
            />
          ) : null}
          <div
            className="w-11 h-11 rounded-full bg-gradient-to-br from-yellow-400/30 to-yellow-600/30 border-2 border-yellow-400/60 group-hover:border-yellow-400 flex items-center justify-center text-yellow-400 font-black text-lg transition-colors"
            style={{ display: profile?.avatar_url ? 'none' : 'flex' }}
          >
            {initial}
          </div>
          <span className="absolute bottom-0 right-0 w-3 h-3 bg-emerald-400 rounded-full border-2 border-black" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <p className="text-white text-sm font-bold truncate group-hover:text-yellow-400 transition-colors">
              {displayName}
            </p>
            {profile?.is_verified && (
              <span className="text-emerald-400 text-[10px] font-black bg-emerald-400/10 px-1 rounded shrink-0">✓</span>
            )}
          </div>
          <p className="text-gray-500 text-xs capitalize truncate mt-0.5">{role}</p>
          <p className="text-gray-600 text-[10px] truncate mt-0.5">View profile</p>
        </div>
      </Link>

      {/* Nav */}
      <nav className="flex-1 p-4 space-y-1 overflow-y-auto">

        {NAV_IDS.map(({ id, labelKey, icon: Icon, to }) => {
          const isActive = active === id;
          return (
            <Link
              key={id}
              to={to}
              onClick={() => setMobileOpen(false)}
              className={`flex items-center gap-3 p-3 rounded-xl text-sm font-medium transition-all ${
                isActive
                  ? 'bg-yellow-400 text-black font-bold shadow-md'
                  : 'text-gray-400 hover:bg-white/10 hover:text-white'
              }`}
            >
              <Icon size={18} />
              {t(labelKey)}
            </Link>
          );
        })}
      </nav>

      {/* Sign out */}
      <div className="p-4 border-t border-white/10">
        <button
          onClick={handleLogout}
          className="flex items-center gap-3 p-3 w-full rounded-xl text-sm text-red-400 hover:bg-red-500/10 transition-all"
        >
          <LogOut size={18} /> {i18n.language === 'fr' ? 'Déconnexion' : 'Sign Out'}
        </button>
      </div>
    </>
  );

  return (
    <>
      {/* ── Mobile top bar ── */}
      <div className="lg:hidden fixed top-0 left-0 right-0 h-14 z-50 bg-black/95 backdrop-blur border-b border-white/10 flex items-center justify-between px-4">
        <button
          onClick={() => setMobileOpen(true)}
          className="text-gray-400 hover:text-white p-2 rounded-lg hover:bg-white/10 transition-colors"
        >
          <Menu size={22} />
        </button>
        <img src="/xeltis-logo.png" alt="Xeltis" className="h-7" style={{ filter: 'brightness(0) invert(1)' }} />
        {/* Avatar shortcut */}
        <Link to="/profile" className="w-8 h-8 rounded-full bg-yellow-400/20 border border-yellow-400/50 flex items-center justify-center text-yellow-400 font-bold text-sm">
          {initial}
        </Link>
      </div>

      {/* ── Mobile overlay ── */}
      {mobileOpen && (
        <div
          className="lg:hidden fixed inset-0 bg-black/60 z-40 backdrop-blur-sm"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* ── Sidebar (desktop: always visible | mobile: slide-in drawer) ── */}
      <aside
        className={`
          w-64 bg-black border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-50 shrink-0
          transition-transform duration-300
          ${mobileOpen ? 'translate-x-0' : '-translate-x-full'}
          lg:translate-x-0
        `}
      >
        <SidebarContent />
      </aside>
    </>
  );
}
