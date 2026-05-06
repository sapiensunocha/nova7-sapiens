import React, { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard, Map as MapIcon, Store, Settings, UserCircle,
  LogOut, Plus, Filter, ChevronRight, Globe, Activity, Users,
  Pickaxe, TrendingUp, FolderOpen
} from 'lucide-react';

// ─── CONSTANTS ───────────────────────────────────────────────────────────────
const STAGE_LABELS = [
  'Exploration Target',
  'Initial Survey',
  'Sampling Design',
  'Field Sampling',
  'Chemical Analysis',
  'Resource Estimation',
  'Pre-Feasibility',
  'Environmental Impact',
  'Permitting',
  'Reserve Declaration',
  'Mine Plan',
  'First Extraction',
  'Processing',
  'Commercial Sale',
];

const MINERAL_COLORS = {
  gold: { bg: 'bg-yellow-400/20', text: 'text-yellow-400', border: 'border-yellow-400/30' },
  copper: { bg: 'bg-orange-400/20', text: 'text-orange-400', border: 'border-orange-400/30' },
  cobalt: { bg: 'bg-blue-400/20', text: 'text-blue-400', border: 'border-blue-400/30' },
  lithium: { bg: 'bg-purple-400/20', text: 'text-purple-400', border: 'border-purple-400/30' },
  diamond: { bg: 'bg-cyan-400/20', text: 'text-cyan-400', border: 'border-cyan-400/30' },
  iron: { bg: 'bg-gray-400/20', text: 'text-gray-400', border: 'border-gray-400/30' },
  default: { bg: 'bg-emerald-400/20', text: 'text-emerald-400', border: 'border-emerald-400/30' },
};

const STATUS_STYLES = {
  proposed: { bg: 'bg-blue-500/20', text: 'text-blue-400', border: 'border-blue-500/30', label: 'Proposed' },
  under_review: { bg: 'bg-yellow-500/20', text: 'text-yellow-400', border: 'border-yellow-500/30', label: 'Under Review' },
  approved: { bg: 'bg-green-500/20', text: 'text-green-400', border: 'border-green-500/30', label: 'Approved' },
  rejected: { bg: 'bg-red-500/20', text: 'text-red-400', border: 'border-red-500/30', label: 'Rejected' },
  completed: { bg: 'bg-purple-500/20', text: 'text-purple-400', border: 'border-purple-500/30', label: 'Completed' },
};

// ─── STAGE PROGRESS BAR ──────────────────────────────────────────────────────
function StageProgressBar({ currentStage, totalStages = 14 }) {
  return (
    <div className="flex gap-0.5 w-full h-2 rounded-full overflow-hidden">
      {Array.from({ length: totalStages }).map((_, i) => {
        let color = 'bg-white/10';
        if (i < currentStage - 1) color = 'bg-green-500';
        else if (i === currentStage - 1) color = 'bg-yellow-400';
        return <div key={i} className={`flex-1 ${color} transition-colors`} />;
      })}
    </div>
  );
}

// ─── PROJECT CARD ────────────────────────────────────────────────────────────
function ProjectCard({ project, members }) {
  const mineralKey = (project.mineral_type || '').toLowerCase();
  const mc = MINERAL_COLORS[mineralKey] || MINERAL_COLORS.default;
  const sc = STATUS_STYLES[project.status] || STATUS_STYLES.proposed;
  const stage = project.current_stage || 1;
  const proposerInitial = (project.proposer_name || project.proposer_email || 'U')[0].toUpperCase();

  return (
    <div className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-5 hover:bg-white/8 hover:border-white/20 transition-all group">
      {/* Top row */}
      <div className="flex items-start justify-between mb-3">
        <div className="flex items-center gap-2 flex-wrap">
          <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold border uppercase tracking-wider ${mc.bg} ${mc.text} ${mc.border}`}>
            {project.mineral_type || 'Unknown'}
          </span>
          <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold border ${sc.bg} ${sc.text} ${sc.border}`}>
            {sc.label}
          </span>
        </div>
        <Link
          to={`/projects/${project.id}`}
          className="text-yellow-400 hover:text-yellow-300 text-sm font-bold flex items-center gap-1 opacity-0 group-hover:opacity-100 transition-opacity"
        >
          View <ChevronRight size={14} />
        </Link>
      </div>

      {/* Title + location */}
      <h3 className="font-bold text-white text-base mb-0.5 truncate">{project.title}</h3>
      <p className="text-gray-400 text-xs mb-3 flex items-center gap-1">
        <MapIcon size={11} />
        {project.location_name || 'Location TBD'}
      </p>

      {/* Stage progress */}
      <div className="mb-2">
        <div className="flex justify-between text-xs text-gray-400 mb-1">
          <span>Stage {stage} / 14</span>
          <span className="text-yellow-400 font-medium">{STAGE_LABELS[stage - 1]}</span>
        </div>
        <StageProgressBar currentStage={stage} />
      </div>

      {/* Bottom row */}
      <div className="flex items-center justify-between mt-3">
        <div className="flex items-center gap-1.5">
          {/* Proposer avatar */}
          <div className="w-6 h-6 rounded-full bg-yellow-400/20 border border-yellow-400/40 flex items-center justify-center text-yellow-400 text-xs font-bold">
            {proposerInitial}
          </div>
          {/* Member avatars (up to 3) */}
          {(members || []).slice(0, 3).map((m, i) => (
            <div
              key={i}
              className="w-6 h-6 rounded-full bg-white/10 border border-white/20 flex items-center justify-center text-gray-300 text-xs font-bold -ml-1"
            >
              {(m.user_email || 'M')[0].toUpperCase()}
            </div>
          ))}
          {(members || []).length > 3 && (
            <div className="w-6 h-6 rounded-full bg-white/10 border border-white/20 flex items-center justify-center text-gray-400 text-[10px] -ml-1">
              +{members.length - 3}
            </div>
          )}
        </div>
        <span className="text-xs text-gray-500">
          by {project.proposer_name || project.proposer_email || 'Unknown'}
        </span>
      </div>

      {/* View button */}
      <Link
        to={`/projects/${project.id}`}
        className="mt-3 w-full flex items-center justify-center gap-2 bg-yellow-400/10 hover:bg-yellow-400/20 border border-yellow-400/30 text-yellow-400 text-sm font-bold py-2 rounded-xl transition-all"
      >
        View Project <ChevronRight size={14} />
      </Link>
    </div>
  );
}

// ─── MAIN COMPONENT ──────────────────────────────────────────────────────────
export default function MiningProjects() {
  const navigate = useNavigate();
  const supabase = window.supabaseClient;

  const [loading, setLoading] = useState(true);
  const [user, setUser] = useState(null);
  const [projects, setProjects] = useState([]);
  const [members, setMembers] = useState({});   // projectId → members[]
  const [activeTab, setActiveTab] = useState('my');
  const [filterMineral, setFilterMineral] = useState('');
  const [filterStatus, setFilterStatus] = useState('');
  const [filterStage, setFilterStage] = useState('');

  // ── Fetch ────────────────────────────────────────────────────────────────
  useEffect(() => {
    const load = async () => {
      if (!supabase) return;
      const { data: { session } } = await supabase.auth.getSession();
      if (!session) { navigate('/login'); return; }
      setUser(session.user);

      // Fetch all projects
      const { data: projs } = await supabase
        .from('mining_projects')
        .select('*')
        .order('created_at', { ascending: false });

      if (projs) setProjects(projs);

      // Fetch all members for these projects
      if (projs && projs.length > 0) {
        const ids = projs.map(p => p.id);
        const { data: mem } = await supabase
          .from('project_members')
          .select('*')
          .in('project_id', ids);

        if (mem) {
          const grouped = mem.reduce((acc, m) => {
            acc[m.project_id] = acc[m.project_id] || [];
            acc[m.project_id].push(m);
            return acc;
          }, {});
          setMembers(grouped);
        }
      }

      setLoading(false);
    };
    load();
  }, [navigate, supabase]);

  // ── Derived lists ────────────────────────────────────────────────────────
  const filteredProjects = projects.filter(p => {
    // Tab filter
    if (activeTab === 'my') {
      const isMember = (members[p.id] || []).some(m => m.user_id === user?.id);
      const isProposer = p.proposer_id === user?.id;
      if (!isMember && !isProposer) return false;
    }
    if (activeTab === 'validated') {
      if (p.status !== 'approved' || (p.current_stage || 1) < 9) return false;
    }
    // Column filters
    if (filterMineral && (p.mineral_type || '').toLowerCase() !== filterMineral.toLowerCase()) return false;
    if (filterStatus && p.status !== filterStatus) return false;
    if (filterStage && String(p.current_stage) !== filterStage) return false;
    return true;
  });

  const uniqueMinerals = [...new Set(projects.map(p => p.mineral_type).filter(Boolean))];
  const uniqueStatuses = [...new Set(projects.map(p => p.status).filter(Boolean))];

  const handleLogout = async () => {
    if (supabase) await supabase.auth.signOut();
    navigate('/login');
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-black flex flex-col items-center justify-center text-yellow-400 font-bold">
        <div className="animate-spin rounded-full h-12 w-12 border-t-2 border-b-2 border-yellow-400 mb-4" />
        Loading Mining Projects...
      </div>
    );
  }

  return (
    <div className="flex min-h-screen bg-black text-white overflow-hidden relative font-sans">
      {/* Ambient orbs */}
      <div className="fixed top-[-10%] left-[-5%] w-[500px] h-[500px] bg-yellow-600/8 rounded-full blur-[150px] pointer-events-none" />
      <div className="fixed bottom-[-10%] right-[-5%] w-[600px] h-[600px] bg-emerald-600/8 rounded-full blur-[150px] pointer-events-none" />

      {/* Sidebar */}
      <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-50">
        <div className="p-6 border-b border-white/10 flex justify-center">
          <img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} />
        </div>
        <nav className="flex-1 p-4 space-y-2">
          <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><LayoutDashboard size={20} /> Dashboard</Link>
          <Link to="/map" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><MapIcon size={20} /> Smart Grid</Link>
          <Link to="/marketplace" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Store size={20} /> Marketplace</Link>
          <Link to="/projects" className="flex items-center gap-3 p-3 rounded-xl bg-yellow-400/10 text-yellow-400 border border-yellow-400/30 font-bold"><Pickaxe size={20} /> Mining Projects</Link>
          <Link to="/community" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Activity size={20} /> Community</Link>
          <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Settings size={20} /> Settings</Link>
        </nav>
        <div className="p-4 border-t border-white/10 space-y-2">
          <Link to="/profile" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 transition-all"><UserCircle size={20} /> Profile</Link>
          <button onClick={handleLogout} className="flex items-center gap-3 p-3 w-full rounded-xl text-red-400 hover:bg-red-500/10 transition-all"><LogOut size={20} /> Logout</button>
        </div>
      </aside>

      {/* Main */}
      <main className="ml-64 p-8 w-full relative z-10 overflow-y-auto h-screen">
        <style>{`.custom-scrollbar::-webkit-scrollbar{width:6px}.custom-scrollbar::-webkit-scrollbar-track{background:transparent}.custom-scrollbar::-webkit-scrollbar-thumb{background:rgba(255,255,255,0.2);border-radius:10px}`}</style>

        {/* Header */}
        <div className="flex items-start justify-between mb-8">
          <div>
            <h1 className="text-3xl font-bold text-white mb-1">Mining Projects</h1>
            <p className="text-gray-400 text-sm">Full cycle from exploration to commercial sale</p>
          </div>
          <Link
            to="/projects/new"
            className="flex items-center gap-2 bg-yellow-400 hover:bg-yellow-300 text-black font-bold px-5 py-3 rounded-xl transition-all shadow-lg shadow-yellow-400/20"
          >
            <Plus size={18} /> Propose Project
          </Link>
        </div>

        {/* Tabs */}
        <div className="flex gap-2 mb-6 bg-white/5 border border-white/10 rounded-xl p-1 w-fit">
          {[
            { id: 'my', label: 'My Projects' },
            { id: 'all', label: 'All Active Projects' },
            { id: 'validated', label: 'Browse Validated Sites' },
          ].map(tab => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`px-4 py-2 rounded-lg text-sm font-semibold transition-all ${
                activeTab === tab.id
                  ? 'bg-yellow-400 text-black shadow'
                  : 'text-gray-400 hover:text-white'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {/* Filters */}
        <div className="flex flex-wrap gap-3 mb-6 items-center">
          <Filter size={16} className="text-gray-500" />
          <select
            value={filterMineral}
            onChange={e => setFilterMineral(e.target.value)}
            className="bg-white/5 border border-white/10 rounded-xl px-3 py-2 text-sm text-gray-300 focus:outline-none focus:border-yellow-400/50"
          >
            <option value="">All Minerals</option>
            {uniqueMinerals.map(m => <option key={m} value={m}>{m}</option>)}
          </select>
          <select
            value={filterStatus}
            onChange={e => setFilterStatus(e.target.value)}
            className="bg-white/5 border border-white/10 rounded-xl px-3 py-2 text-sm text-gray-300 focus:outline-none focus:border-yellow-400/50"
          >
            <option value="">All Statuses</option>
            {uniqueStatuses.map(s => <option key={s} value={s}>{STATUS_STYLES[s]?.label || s}</option>)}
          </select>
          <select
            value={filterStage}
            onChange={e => setFilterStage(e.target.value)}
            className="bg-white/5 border border-white/10 rounded-xl px-3 py-2 text-sm text-gray-300 focus:outline-none focus:border-yellow-400/50"
          >
            <option value="">All Stages</option>
            {STAGE_LABELS.map((lbl, i) => <option key={i} value={String(i + 1)}>Stage {i + 1}: {lbl}</option>)}
          </select>
          {(filterMineral || filterStatus || filterStage) && (
            <button
              onClick={() => { setFilterMineral(''); setFilterStatus(''); setFilterStage(''); }}
              className="text-xs text-gray-500 hover:text-white border border-white/10 rounded-xl px-3 py-2"
            >
              Clear Filters
            </button>
          )}
        </div>

        {/* Project grid */}
        {filteredProjects.length === 0 ? (
          <div className="bg-white/5 border border-white/10 rounded-2xl p-16 text-center">
            <FolderOpen size={40} className="text-gray-600 mx-auto mb-4" />
            <p className="text-gray-400 text-lg font-semibold mb-2">No projects found</p>
            {activeTab === 'my' && (
              <p className="text-gray-600 text-sm mb-6">You haven't proposed or joined any projects yet.</p>
            )}
            <Link
              to="/projects/new"
              className="inline-flex items-center gap-2 bg-yellow-400 text-black font-bold px-5 py-2.5 rounded-xl"
            >
              <Plus size={16} /> Propose Your First Project
            </Link>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
            {filteredProjects.map(project => (
              <ProjectCard
                key={project.id}
                project={project}
                members={members[project.id] || []}
              />
            ))}
          </div>
        )}
      </main>
    </div>
  );
}
