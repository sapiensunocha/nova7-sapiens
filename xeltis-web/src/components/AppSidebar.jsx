import React, { useState, useEffect } from 'react';
import { Link, useNavigate, useLocation } from 'react-router-dom';
import {
  LayoutDashboard, Map as MapIcon, Store, Pickaxe, Users, Settings,
  LogOut, Menu, X, GraduationCap, Compass, Box, ShieldCheck, Cpu,
  FileText, Satellite, Shield, Zap, TrendingUp, Leaf, Building,
  ChevronDown, ChevronRight, Brain, AlertTriangle, Factory, Globe,
  BarChart3, Package, Layers, Flame, Camera, UserCircle, Radar,
  HeartHandshake, Sprout, Link2
} from 'lucide-react';
import { useTranslation } from 'react-i18next';

// Always-visible quick-access items
const NAV_QUICK = [
  { id: 'project-intelligence', label: 'Projects',   icon: Layers, to: '/project-intelligence' },
  { id: 'map',           label: 'Smart Grid',    icon: MapIcon,         to: '/map' },
  { id: 'map-catalogue', label: 'Map Catalogue', icon: Satellite,       to: '/map-catalogue' },
  { id: 'dashboard',     label: 'Dashboard',     icon: LayoutDashboard, to: '/dashboard' },
];

// Grouped engine navigation
const NAV_GROUPS = [
  {
    id: 'assess',
    label: 'Assess & Report',
    icon: FileText,
    items: [
      { id: 'jorc',            label: 'JORC Report',       icon: FileText,   to: '/jorc' },
      { id: 'ni43101',         label: 'NI 43-101',         icon: FileText,   to: '/ni43101' },
      { id: 'xeltis-standard', label: 'XELTIS Standard',   icon: BarChart3,  to: '/xeltis-standard' },
    ],
  },
  {
    id: 'ai-engines',
    label: 'XELTIS AI',
    icon: Brain,
    items: [
      { id: 'xeltis-ai', label: 'XELTIS AI', icon: Brain,    to: '/xeltis-ai' },
      { id: 'geo-ai',    label: 'Geo AI',     icon: Satellite, to: '/geo-ai' },
    ],
  },
  {
    id: 'field',
    label: 'Field Work',
    icon: Compass,
    items: [
      { id: 'field',        label: 'Field Intelligence', icon: Compass,     to: '/field' },
      { id: 'rock-scanner', label: 'Rock Scanner',       icon: Camera,      to: '/rock-scanner' },
      { id: 'twin',         label: 'Digital Twin 3D',    icon: Box,         to: '/twin' },
      { id: 'devices',      label: 'Devices',            icon: Cpu,         to: '/devices' },
    ],
  },
  {
    id: 'operations',
    label: 'Operations',
    icon: Factory,
    items: [
      { id: 'operations',  label: 'Mine Operations',    icon: Factory,  to: '/operations' },
      { id: 'stockpile',   label: 'Stockpile Monitor',  icon: Layers,   to: '/stockpile' },
      { id: 'land-intel',  label: 'Land Intelligence',  icon: MapIcon,  to: '/land-intel' },
      { id: 'agriculture', label: 'Agriculture',        icon: Leaf,     to: '/agriculture' },
      { id: 'earth-intel', label: 'Earth Intelligence', icon: Globe,    to: '/earth-intel' },
    ],
  },
  {
    id: 'investment',
    label: 'Investment & Risk',
    icon: TrendingUp,
    items: [
      { id: 'projects',    label: 'Mining Projects', icon: Pickaxe,    to: '/projects' },
      { id: 'investment',  label: 'Investment',      icon: TrendingUp, to: '/investment' },
      { id: 'real-estate', label: 'Real Estate',     icon: Building,   to: '/real-estate' },
      { id: 'deals',       label: 'Commodity Deals', icon: Package,    to: '/deals' },
    ],
  },
  {
    id: 'responsibility',
    label: 'Responsible Mining',
    icon: HeartHandshake,
    items: [
      { id: 'carbon',   label: 'Environmental Intel', icon: Sprout,        to: '/carbon' },
      { id: 'chain',    label: 'Mineral Traceability', icon: Link2,        to: '/chain' },
      { id: 'disaster', label: 'Disaster Response',   icon: AlertTriangle, to: '/disaster' },
    ],
  },
  {
    id: 'security',
    label: 'Security & Intelligence',
    icon: Radar,
    items: [
      { id: 'defense', label: 'Defense',  icon: Shield, to: '/defense' },
      { id: 'cuas',    label: 'C-UAS',    icon: Zap,    to: '/cuas' },
    ],
  },
  {
    id: 'community',
    label: 'Marketplace & Community',
    icon: Store,
    items: [
      { id: 'marketplace',          label: 'Marketplace',    icon: Store,         to: '/marketplace' },
      { id: 'community',            label: 'Community',      icon: Users,         to: '/community' },
      { id: 'training',             label: 'Training',       icon: GraduationCap, to: '/training' },
      { id: 'representatives-admin', label: 'Representatives', icon: UserCircle,   to: '/representatives/admin' },
    ],
  },
];

// All item IDs to group ID, for auto-expand
const ITEM_TO_GROUP = {};
NAV_GROUPS.forEach(g => g.items.forEach(i => { ITEM_TO_GROUP[i.id] = g.id; }));

// Derive active id from pathname
function pathToActiveId(pathname) {
  if (pathname === '/map') return 'map';
  if (pathname === '/dashboard') return 'dashboard';
  const seg = pathname.replace(/^\//, '').split('/')[0];
  return seg || 'map';
}

export default function AppSidebar({ active: activeProp }) {
  const navigate = useNavigate();
  const location = useLocation();
  const { i18n } = useTranslation();
  const supabase = window.supabaseClient;
  const [profile, setProfile] = useState(null);
  const [userEmail, setUserEmail] = useState('');
  const [mobileOpen, setMobileOpen] = useState(false);

  const active = activeProp || pathToActiveId(location.pathname);
  const activeGroup = ITEM_TO_GROUP[active];

  // Which groups are open
  const [openGroups, setOpenGroups] = useState(() => {
    const stored = {};
    try { Object.assign(stored, JSON.parse(localStorage.getItem('nova7_sidebar_groups') || '{}')); } catch {}
    // Auto-open the group containing the current active route
    if (activeGroup) stored[activeGroup] = true;
    return stored;
  });

  // Auto-expand the active group when route changes
  useEffect(() => {
    if (activeGroup) {
      setOpenGroups(prev => {
        const next = { ...prev, [activeGroup]: true };
        try { localStorage.setItem('nova7_sidebar_groups', JSON.stringify(next)); } catch {}
        return next;
      });
    }
  }, [activeGroup]);

  const toggleGroup = (groupId) => {
    setOpenGroups(prev => {
      const next = { ...prev, [groupId]: !prev[groupId] };
      try { localStorage.setItem('nova7_sidebar_groups', JSON.stringify(next)); } catch {}
      return next;
    });
  };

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

  useEffect(() => { setMobileOpen(false); }, [location.pathname]);

  const handleLogout = async () => {
    if (supabase) await supabase.auth.signOut();
    navigate('/login');
  };

  const displayName = profile?.display_name || userEmail.split('@')[0] || 'User';
  const initial = displayName[0]?.toUpperCase() || 'X';
  const role = profile?.role || 'member';

  const NavItem = ({ item, indent = false }) => {
    const Icon = item.icon;
    const isActive = active === item.id;
    return (
      <Link
        to={item.to}
        onClick={() => setMobileOpen(false)}
        className={`flex items-center gap-3 py-2.5 rounded-xl text-sm font-medium transition-all ${
          indent ? 'pl-4 pr-3' : 'px-3'
        } ${
          isActive
            ? 'bg-[#F5C842] text-[#060D1A] font-bold shadow-md'
            : 'text-gray-400 hover:bg-white/10 hover:text-white'
        }`}
      >
        {Icon && <Icon size={16} className="shrink-0" />}
        <span className="truncate">{item.label}</span>
      </Link>
    );
  };

  const SidebarContent = () => (
    <>
      {/* Logo */}
      <div className="px-5 py-4 border-b border-white/10 flex justify-between items-center shrink-0">
        <img src="/xeltis-logo.png" alt="Xeltis" className="h-9" style={{ filter: 'brightness(0) invert(1)' }} />
        <button
          className="lg:hidden text-gray-400 hover:text-white p-1"
          onClick={() => setMobileOpen(false)}
          aria-label="Close navigation"
        >
          <X size={20} />
        </button>
      </div>

      {/* Profile card */}
      <Link
        to="/profile"
        onClick={() => setMobileOpen(false)}
        className={`flex items-center gap-3 px-4 py-3.5 border-b border-white/10 hover:bg-white/5 transition-colors group shrink-0 ${active === 'profile' ? 'bg-white/5' : ''}`}
      >
        <div className="relative shrink-0">
          {profile?.avatar_url ? (
            <img
              src={profile.avatar_url}
              alt={displayName}
              className="w-10 h-10 rounded-full object-cover border-2 border-[#F5C842]/60 group-hover:border-[#F5C842] transition-colors"
              onError={e => { e.target.style.display = 'none'; e.target.nextSibling.style.display = 'flex'; }}
            />
          ) : null}
          <div
            className="w-10 h-10 rounded-full bg-gradient-to-br from-[#F5C842]/30 to-[#F5C842]/10 border-2 border-[#F5C842]/60 group-hover:border-[#F5C842] flex items-center justify-center text-[#F5C842] font-black text-base transition-colors"
            style={{ display: profile?.avatar_url ? 'none' : 'flex' }}
          >
            {initial}
          </div>
          <span className="absolute bottom-0 right-0 w-2.5 h-2.5 bg-emerald-400 rounded-full border-2 border-black" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <p className="text-white text-sm font-bold truncate group-hover:text-[#F5C842] transition-colors">
              {displayName}
            </p>
            {profile?.is_verified && (
              <span className="text-emerald-400 text-[10px] font-black bg-emerald-400/10 px-1 rounded shrink-0">✓</span>
            )}
          </div>
          <p className="text-gray-500 text-xs capitalize truncate mt-0.5">{role}</p>
        </div>
      </Link>

      {/* Scrollable nav */}
      <nav className="flex-1 p-3 overflow-y-auto space-y-0.5">

        {/* Quick access */}
        {NAV_QUICK.map(item => <NavItem key={item.id} item={item} />)}

        <div className="border-t border-white/10 my-2" />

        {/* Grouped sections */}
        {NAV_GROUPS.map(group => {
          const GroupIcon = group.icon;
          const isOpen = !!openGroups[group.id];
          const hasActive = group.items.some(i => i.id === active);

          return (
            <div key={group.id}>
              <button
                onClick={() => toggleGroup(group.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-sm font-semibold transition-all ${
                  hasActive
                    ? 'text-[#F5C842] bg-[#F5C842]/10'
                    : 'text-gray-400 hover:bg-white/10 hover:text-white'
                }`}
              >
                <GroupIcon size={16} className="shrink-0" />
                <span className="flex-1 text-left truncate">{group.label}</span>
                {isOpen
                  ? <ChevronDown size={14} className="shrink-0 opacity-60" />
                  : <ChevronRight size={14} className="shrink-0 opacity-60" />
                }
              </button>

              {isOpen && (
                <div className="ml-2 mt-0.5 space-y-0.5 border-l border-white/10 pl-2">
                  {group.items.map(item => <NavItem key={item.id} item={item} indent />)}
                </div>
              )}
            </div>
          );
        })}

        <div className="border-t border-white/10 my-2" />

        {/* Account */}
        <Link
          to="/profile"
          onClick={() => setMobileOpen(false)}
          className={`flex items-center gap-3 px-3 py-2.5 rounded-xl text-sm font-medium transition-all ${
            active === 'profile'
              ? 'bg-[#F5C842] text-[#060D1A] font-bold shadow-md'
              : 'text-gray-400 hover:bg-white/10 hover:text-white'
          }`}
        >
          <UserCircle size={16} className="shrink-0" />
          <span>Profile</span>
        </Link>
        <Link
          to="/settings"
          onClick={() => setMobileOpen(false)}
          className={`flex items-center gap-3 px-3 py-2.5 rounded-xl text-sm font-medium transition-all ${
            active === 'settings'
              ? 'bg-[#F5C842] text-[#060D1A] font-bold shadow-md'
              : 'text-gray-400 hover:bg-white/10 hover:text-white'
          }`}
        >
          <Settings size={16} className="shrink-0" />
          <span>Settings</span>
        </Link>
      </nav>

      {/* Sign out */}
      <div className="p-3 border-t border-white/10 shrink-0">
        <button
          onClick={handleLogout}
          className="flex items-center gap-3 px-3 py-2.5 w-full rounded-xl text-sm text-red-400 hover:bg-red-500/10 transition-all font-medium"
        >
          <LogOut size={16} />
          {i18n.language === 'fr' ? 'Déconnexion' : 'Sign Out'}
        </button>
      </div>
    </>
  );

  return (
    <>
      {/* Mobile top bar */}
      <div className="lg:hidden fixed top-0 left-0 right-0 h-14 z-50 bg-black/95 backdrop-blur border-b border-white/10 flex items-center justify-between px-4">
        <button
          onClick={() => setMobileOpen(true)}
          className="text-gray-400 hover:text-white p-2 rounded-lg hover:bg-white/10 transition-colors"
          aria-label="Open navigation"
        >
          <Menu size={22} />
        </button>
        <img src="/xeltis-logo.png" alt="Xeltis" className="h-7" style={{ filter: 'brightness(0) invert(1)' }} />
        <Link to="/profile" aria-label="Profile" className="w-8 h-8 rounded-full bg-[#F5C842]/20 border border-[#F5C842]/50 flex items-center justify-center text-[#F5C842] font-bold text-sm">
          {initial}
        </Link>
      </div>

      {/* Mobile overlay */}
      {mobileOpen && (
        <div
          className="lg:hidden fixed inset-0 bg-black/60 z-40 backdrop-blur-sm"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`
          w-64 bg-[#060D1A] border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-50 shrink-0
          transition-transform duration-300
          ${mobileOpen ? 'translate-x-0' : '-translate-x-full'}
          lg:translate-x-0
        `}
        aria-label="Main navigation"
      >
        <SidebarContent />
      </aside>
    </>
  );
}
