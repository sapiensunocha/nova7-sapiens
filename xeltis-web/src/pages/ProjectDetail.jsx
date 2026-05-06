import React, { useState, useEffect, useCallback } from 'react';
import { Link, useParams, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard, Map as MapIcon, Store, Settings, UserCircle,
  LogOut, ChevronLeft, Lock, RefreshCw, Clock, CheckCircle2,
  XCircle, Upload, Send, ShieldCheck, Users, FileText,
  Activity, Pickaxe, AlertTriangle, Link2, ExternalLink
} from 'lucide-react';

// ─── CONSTANTS ───────────────────────────────────────────────────────────────
const STAGES = [
  { num: 1, type: 'EXPLORATION_TARGET', label: 'Exploration Target', requiresSuperuser: true },
  { num: 2, type: 'INITIAL_SURVEY', label: 'Initial Survey', requiresSuperuser: false },
  { num: 3, type: 'SAMPLING_DESIGN', label: 'Sampling Design', requiresSuperuser: false },
  { num: 4, type: 'FIELD_SAMPLING', label: 'Field Sampling', requiresSuperuser: false },
  { num: 5, type: 'CHEMICAL_ANALYSIS', label: 'Chemical Analysis', requiresSuperuser: false },
  { num: 6, type: 'RESOURCE_ESTIMATION', label: 'Resource Estimation', requiresSuperuser: true },
  { num: 7, type: 'PREFEASIBILITY', label: 'Pre-Feasibility Study', requiresSuperuser: false },
  { num: 8, type: 'ENVIRONMENTAL_IMPACT', label: 'Environmental Impact', requiresSuperuser: false },
  { num: 9, type: 'PERMITTING', label: 'Permitting', requiresSuperuser: true },
  { num: 10, type: 'RESERVE_DECLARATION', label: 'Reserve Declaration', requiresSuperuser: true },
  { num: 11, type: 'MINE_PLAN', label: 'Mine Plan', requiresSuperuser: true },
  { num: 12, type: 'FIRST_EXTRACTION', label: 'First Extraction', requiresSuperuser: false },
  { num: 13, type: 'PROCESSING', label: 'Processing', requiresSuperuser: false },
  { num: 14, type: 'COMMERCIAL_SALE', label: 'Commercial Sale', requiresSuperuser: true },
];

const STAGE_FIELDS = {
  EXPLORATION_TARGET: ['target_mineral', 'estimated_area_ha', 'geological_basis', 'confidence_level'],
  INITIAL_SURVEY: ['survey_method', 'satellite_data_source', 'lidar_used', 'observations'],
  SAMPLING_DESIGN: ['sample_count', 'sample_type', 'grid_spacing_m', 'depth_m'],
  FIELD_SAMPLING: ['samples_collected', 'collection_date', 'chain_of_custody_doc', 'lab_name'],
  CHEMICAL_ANALYSIS: ['au_grade_gpt', 'cu_pct', 'co_pct', 'other_elements', 'lab_cert_url', 'analysis_method'],
  RESOURCE_ESTIMATION: ['resource_class', 'tonnage_mt', 'grade', 'contained_metal', 'competent_person'],
  PREFEASIBILITY: ['capex_musd', 'opex_per_ton', 'irr_pct', 'payback_years', 'mining_method'],
  ENVIRONMENTAL_IMPACT: ['eia_consultant', 'water_impact', 'biodiversity_impact', 'community_impact', 'mitigation_plan'],
  PERMITTING: ['permit_number', 'issuing_authority', 'permit_type', 'valid_from', 'valid_to', 'permit_doc_url'],
  RESERVE_DECLARATION: ['reserve_class', 'reserve_tonnage_mt', 'reserve_grade', 'jorc_compliant'],
  MINE_PLAN: ['production_rate_tpd', 'mine_life_years', 'equipment_list', 'workforce_count'],
  FIRST_EXTRACTION: ['extraction_date', 'initial_tonnes', 'initial_grade', 'extraction_method'],
  PROCESSING: ['processing_method', 'recovery_rate_pct', 'product_form', 'processing_plant'],
  COMMERCIAL_SALE: ['buyer_name', 'sale_price_per_unit', 'sale_quantity', 'unit', 'total_value_usd', 'sale_date'],
};

const STATUS_STYLES = {
  proposed: { bg: 'bg-blue-500/20', text: 'text-blue-400', label: 'Proposed' },
  under_review: { bg: 'bg-yellow-500/20', text: 'text-yellow-400', label: 'Under Review' },
  approved: { bg: 'bg-green-500/20', text: 'text-green-400', label: 'Approved' },
  rejected: { bg: 'bg-red-500/20', text: 'text-red-400', label: 'Rejected' },
  completed: { bg: 'bg-purple-500/20', text: 'text-purple-400', label: 'Completed' },
};

// ─── HELPERS ─────────────────────────────────────────────────────────────────
function fieldLabel(key) {
  return key.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
}

function truncateHash(hash) {
  if (!hash) return '-';
  return `${hash.slice(0, 10)}...${hash.slice(-8)}`;
}

function formatDate(d) {
  if (!d) return '-';
  return new Date(d).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
}

// ─── STAGE STATUS ICON ───────────────────────────────────────────────────────
function StageStatusBadge({ status }) {
  const map = {
    locked: { icon: <Lock size={14} />, label: 'Locked', cls: 'text-gray-500 bg-gray-800 border-gray-700' },
    in_progress: { icon: <RefreshCw size={14} className="animate-spin-slow" />, label: 'In Progress', cls: 'text-yellow-400 bg-yellow-400/10 border-yellow-400/30' },
    pending_validation: { icon: <Clock size={14} />, label: 'Pending Validation', cls: 'text-blue-400 bg-blue-400/10 border-blue-400/30' },
    validated: { icon: <CheckCircle2 size={14} />, label: 'Validated', cls: 'text-green-400 bg-green-400/10 border-green-400/30' },
    rejected: { icon: <XCircle size={14} />, label: 'Rejected', cls: 'text-red-400 bg-red-400/10 border-red-400/30' },
  };
  const s = map[status] || map.locked;
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-bold border ${s.cls}`}>
      {s.icon} {s.label}
    </span>
  );
}

// ─── STAGE DATA DISPLAY ──────────────────────────────────────────────────────
function StageDataDisplay({ stageType, data }) {
  if (!data) return null;
  const fields = STAGE_FIELDS[stageType] || [];
  const relevantData = fields.filter(f => data[f] !== undefined && data[f] !== null && data[f] !== '');
  if (relevantData.length === 0) return null;
  return (
    <div className="mt-3 grid grid-cols-2 gap-2">
      {relevantData.map(f => (
        <div key={f} className="bg-black/30 rounded-xl p-2.5">
          <p className="text-gray-500 text-[10px] uppercase tracking-wider mb-0.5">{fieldLabel(f)}</p>
          <p className="text-white text-xs font-semibold">
            {typeof data[f] === 'boolean' ? (data[f] ? 'Yes' : 'No') : String(data[f])}
          </p>
        </div>
      ))}
    </div>
  );
}

// ─── STAGE CARD ──────────────────────────────────────────────────────────────
function StageCard({ stage, stageData, isSuperuser, onSubmit, onValidate, onReject, onUpload }) {
  const [notes, setNotes] = useState('');
  const [rejectNotes, setRejectNotes] = useState('');
  const [showReject, setShowReject] = useState(false);

  const status = stageData?.status || 'locked';
  const isActive = status !== 'locked';

  return (
    <div className={`rounded-2xl border p-5 transition-all ${
      isActive ? 'bg-white/5 border-white/10' : 'bg-black/20 border-white/5 opacity-60'
    }`}>
      {/* Header */}
      <div className="flex items-start justify-between mb-3 flex-wrap gap-2">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="text-yellow-400 font-black text-sm w-6 h-6 bg-yellow-400/10 rounded-lg flex items-center justify-center">
              {stage.num}
            </span>
            <span className="text-gray-500 text-xs font-mono">{stage.type}</span>
            {stage.requiresSuperuser && (
              <span className="px-2 py-0.5 rounded-full bg-purple-500/20 text-purple-400 border border-purple-500/30 text-[10px] font-bold">
                Requires Superuser
              </span>
            )}
          </div>
          <h4 className="font-bold text-white">{stage.label}</h4>
        </div>
        <StageStatusBadge status={status} />
      </div>

      {/* Stage data */}
      {stageData && <StageDataDisplay stageType={stage.type} data={stageData.stage_data} />}

      {/* Documents */}
      {stageData?.documents?.length > 0 && (
        <div className="mt-3">
          <p className="text-gray-500 text-xs font-semibold uppercase tracking-wider mb-2">Documents</p>
          <div className="space-y-1.5">
            {stageData.documents.map((doc, i) => (
              <a
                key={i}
                href={doc.url}
                target="_blank"
                rel="noreferrer"
                className="flex items-center gap-2 text-blue-400 hover:text-blue-300 text-xs"
              >
                <FileText size={12} /> {doc.name || `Document ${i + 1}`} <ExternalLink size={10} />
              </a>
            ))}
          </div>
        </div>
      )}

      {/* Blockchain hash */}
      {stageData?.block_hash && (
        <div className="mt-3 bg-black/40 rounded-xl p-2.5 font-mono text-xs text-green-400 flex items-center gap-2">
          <Link2 size={12} />
          <span className="truncate">{truncateHash(stageData.block_hash)}</span>
          <span className="text-gray-600 ml-auto">Block #{stageData.block_number}</span>
        </div>
      )}

      {/* Validation notes */}
      {stageData?.validation_notes && (
        <div className="mt-3 bg-white/5 border border-white/10 rounded-xl p-3">
          <p className="text-gray-500 text-xs font-semibold uppercase mb-1">Validator Notes</p>
          <p className="text-gray-300 text-sm">{stageData.validation_notes}</p>
        </div>
      )}

      {/* In-progress actions */}
      {status === 'in_progress' && (
        <div className="mt-4 flex flex-wrap gap-2">
          <button
            onClick={() => onUpload(stage.num)}
            className="flex items-center gap-1.5 bg-white/5 hover:bg-white/10 border border-white/10 text-gray-300 text-xs font-semibold px-3 py-2 rounded-xl transition-all"
          >
            <Upload size={13} /> Upload Documents
          </button>
          <button
            onClick={() => onSubmit(stage.num)}
            className="flex items-center gap-1.5 bg-yellow-400/10 hover:bg-yellow-400/20 border border-yellow-400/30 text-yellow-400 text-xs font-semibold px-3 py-2 rounded-xl transition-all"
          >
            <Send size={13} /> Submit for Validation
          </button>
        </div>
      )}

      {/* Superuser validation actions */}
      {status === 'pending_validation' && isSuperuser && (
        <div className="mt-4 space-y-2">
          <textarea
            value={notes}
            onChange={e => setNotes(e.target.value)}
            placeholder="Validation notes (optional)..."
            rows={2}
            className="w-full bg-white/5 border border-white/10 rounded-xl px-3 py-2 text-sm text-gray-300 placeholder-gray-600 focus:outline-none focus:border-yellow-400/50 resize-none"
          />
          <div className="flex gap-2">
            <button
              onClick={() => onValidate(stage.num, notes)}
              className="flex items-center gap-1.5 bg-green-500/10 hover:bg-green-500/20 border border-green-500/30 text-green-400 text-xs font-bold px-4 py-2 rounded-xl transition-all"
            >
              <CheckCircle2 size={13} /> Validate Stage
            </button>
            <button
              onClick={() => setShowReject(v => !v)}
              className="flex items-center gap-1.5 bg-red-500/10 hover:bg-red-500/20 border border-red-500/30 text-red-400 text-xs font-bold px-4 py-2 rounded-xl transition-all"
            >
              <XCircle size={13} /> Reject Stage
            </button>
          </div>
          {showReject && (
            <div className="space-y-2">
              <textarea
                value={rejectNotes}
                onChange={e => setRejectNotes(e.target.value)}
                placeholder="Reason for rejection (required)..."
                rows={2}
                className="w-full bg-white/5 border border-red-500/30 rounded-xl px-3 py-2 text-sm text-gray-300 placeholder-gray-600 focus:outline-none resize-none"
              />
              <button
                onClick={() => { onReject(stage.num, rejectNotes); setShowReject(false); }}
                className="bg-red-500/20 hover:bg-red-500/30 border border-red-500/40 text-red-400 text-xs font-bold px-4 py-2 rounded-xl"
              >
                Confirm Rejection
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ─── BLOCKCHAIN PANEL ────────────────────────────────────────────────────────
function BlockchainPanel({ projectId, blocks }) {
  const [verifyResult, setVerifyResult] = useState(null);
  const [verifying, setVerifying] = useState(false);

  const verifyChain = async () => {
    setVerifying(true);
    setVerifyResult(null);
    try {
      let intact = true;
      let brokenAt = null;
      for (let i = 1; i < blocks.length; i++) {
        if (blocks[i].previous_hash !== blocks[i - 1].block_hash) {
          intact = false;
          brokenAt = blocks[i].block_number;
          break;
        }
      }
      await new Promise(r => setTimeout(r, 800)); // simulate check
      setVerifyResult({ intact, brokenAt });
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="bg-white/5 border border-white/10 rounded-2xl p-5">
      <div className="flex items-center justify-between mb-4">
        <h4 className="font-bold text-white flex items-center gap-2"><ShieldCheck size={16} className="text-green-400" /> Blockchain Integrity</h4>
        <button
          onClick={verifyChain}
          disabled={verifying}
          className="flex items-center gap-1.5 bg-green-500/10 hover:bg-green-500/20 border border-green-500/30 text-green-400 text-xs font-bold px-3 py-1.5 rounded-xl transition-all disabled:opacity-50"
        >
          {verifying ? <RefreshCw size={12} className="animate-spin" /> : <ShieldCheck size={12} />}
          Verify Chain
        </button>
      </div>
      {verifyResult && (
        <div className={`rounded-xl px-4 py-3 text-sm font-bold ${verifyResult.intact ? 'bg-green-500/10 text-green-400 border border-green-500/30' : 'bg-red-500/10 text-red-400 border border-red-500/30'}`}>
          {verifyResult.intact ? '✅ Chain Intact — all blocks verified' : `❌ Block #${verifyResult.brokenAt} broken — chain compromised`}
        </div>
      )}
      <p className="text-gray-500 text-xs mt-3">{blocks.length} block{blocks.length !== 1 ? 's' : ''} on chain</p>
    </div>
  );
}

// ─── MAIN COMPONENT ──────────────────────────────────────────────────────────
export default function ProjectDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const supabase = window.supabaseClient;

  const [loading, setLoading] = useState(true);
  const [user, setUser] = useState(null);
  const [isSuperuser, setIsSuperuser] = useState(false);
  const [project, setProject] = useState(null);
  const [stageRecords, setStageRecords] = useState({});
  const [blocks, setBlocks] = useState([]);
  const [members, setMembers] = useState([]);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviting, setInviting] = useState(false);
  const [actionMsg, setActionMsg] = useState(null);

  const showMsg = (text, type = 'success') => {
    setActionMsg({ text, type });
    setTimeout(() => setActionMsg(null), 4000);
  };

  // ── Fetch ────────────────────────────────────────────────────────────────
  const load = useCallback(async () => {
    if (!supabase) return;
    const { data: { session } } = await supabase.auth.getSession();
    if (!session) { navigate('/login'); return; }
    setUser(session.user);

    // Check superuser
    const { data: profile } = await supabase
      .from('profiles')
      .select('role, is_superuser')
      .eq('id', session.user.id)
      .maybeSingle();
    setIsSuperuser(profile?.is_superuser || profile?.role === 'superuser');

    // Fetch project
    const { data: proj } = await supabase
      .from('mining_projects')
      .select('*')
      .eq('id', id)
      .maybeSingle();
    if (!proj) { navigate('/projects'); return; }
    setProject(proj);

    // Fetch stages
    const { data: stages } = await supabase
      .from('project_stages')
      .select('*')
      .eq('project_id', id);
    if (stages) {
      const byNum = stages.reduce((acc, s) => { acc[s.stage_number] = s; return acc; }, {});
      setStageRecords(byNum);
    }

    // Fetch blocks
    const { data: blks } = await supabase
      .from('blockchain_blocks')
      .select('*')
      .eq('project_id', id)
      .order('block_number', { ascending: true });
    setBlocks(blks || []);

    // Fetch members
    const { data: mem } = await supabase
      .from('project_members')
      .select('*')
      .eq('project_id', id);
    setMembers(mem || []);

    setLoading(false);
  }, [id, navigate, supabase]);

  useEffect(() => { load(); }, [load]);

  // ── Actions ──────────────────────────────────────────────────────────────
  const handleSubmitForValidation = async (stageNum) => {
    const { error } = await supabase
      .from('project_stages')
      .update({ status: 'pending_validation' })
      .eq('project_id', id)
      .eq('stage_number', stageNum);
    if (error) { showMsg('Failed to submit: ' + error.message, 'error'); return; }
    showMsg('Stage submitted for validation!');
    load();
  };

  const handleValidateStage = async (stageNum, notes) => {
    const blockHash = 'bk_' + Math.random().toString(36).slice(2, 18) + Date.now().toString(36);
    const { error } = await supabase
      .from('project_stages')
      .update({
        status: 'validated',
        validated_by: user?.id,
        validated_at: new Date().toISOString(),
        validation_notes: notes,
        block_hash: blockHash,
        block_number: blocks.length + 1,
      })
      .eq('project_id', id)
      .eq('stage_number', stageNum);
    if (error) { showMsg('Validation failed: ' + error.message, 'error'); return; }

    // Unlock next stage
    if (stageNum < 14) {
      await supabase.from('project_stages').upsert({
        project_id: id,
        stage_number: stageNum + 1,
        stage_type: STAGES[stageNum].type,
        status: 'in_progress',
      });
      await supabase.from('mining_projects').update({ current_stage: stageNum + 1 }).eq('id', id);
    } else {
      await supabase.from('mining_projects').update({ status: 'completed' }).eq('id', id);
    }

    showMsg('Stage validated and blockchain block recorded!');
    load();
  };

  const handleRejectStage = async (stageNum, notes) => {
    const { error } = await supabase
      .from('project_stages')
      .update({ status: 'rejected', validation_notes: notes })
      .eq('project_id', id)
      .eq('stage_number', stageNum);
    if (error) { showMsg('Rejection failed: ' + error.message, 'error'); return; }
    showMsg('Stage rejected.', 'warning');
    load();
  };

  const handleUpload = (stageNum) => {
    showMsg(`Upload dialog for Stage ${stageNum} (integrate file upload here)`, 'info');
  };

  const handleInvite = async () => {
    if (!inviteEmail.trim()) return;
    setInviting(true);
    const { error } = await supabase.from('project_members').insert({
      project_id: id,
      user_email: inviteEmail.trim(),
      role: 'member',
      invited_by: user?.id,
    });
    if (error) { showMsg('Invite failed: ' + error.message, 'error'); }
    else { showMsg('Member invited!'); setInviteEmail(''); load(); }
    setInviting(false);
  };

  const handleLogout = async () => {
    if (supabase) await supabase.auth.signOut();
    navigate('/login');
  };

  // ── Computed ─────────────────────────────────────────────────────────────
  const daysActive = project
    ? Math.floor((Date.now() - new Date(project.created_at)) / 86400000)
    : 0;
  const stagesCompleted = Object.values(stageRecords).filter(s => s.status === 'validated').length;
  const pendingActions = STAGES.filter(s => {
    const sr = stageRecords[s.num];
    return sr?.status === 'in_progress' || sr?.status === 'pending_validation';
  });

  if (loading) {
    return (
      <div className="min-h-screen bg-black flex flex-col items-center justify-center text-yellow-400 font-bold">
        <div className="animate-spin rounded-full h-12 w-12 border-t-2 border-b-2 border-yellow-400 mb-4" />
        Loading Project...
      </div>
    );
  }

  const sc = STATUS_STYLES[project.status] || STATUS_STYLES.proposed;

  return (
    <div className="flex min-h-screen bg-black text-white overflow-hidden font-sans">
      {/* Ambient */}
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
        {/* Toast */}
        {actionMsg && (
          <div className={`fixed top-6 right-6 z-50 px-5 py-3 rounded-2xl text-sm font-bold shadow-xl border transition-all ${
            actionMsg.type === 'error' ? 'bg-red-500/20 border-red-500/40 text-red-400' :
            actionMsg.type === 'warning' ? 'bg-yellow-500/20 border-yellow-500/40 text-yellow-400' :
            actionMsg.type === 'info' ? 'bg-blue-500/20 border-blue-500/40 text-blue-400' :
            'bg-green-500/20 border-green-500/40 text-green-400'
          }`}>
            {actionMsg.text}
          </div>
        )}

        {/* Back */}
        <Link to="/projects" className="inline-flex items-center gap-2 text-gray-400 hover:text-white text-sm mb-6 transition-colors">
          <ChevronLeft size={16} /> Back to Projects
        </Link>

        {/* Project header */}
        <div className="bg-white/5 border border-white/10 rounded-2xl p-6 mb-6">
          <div className="flex items-start justify-between flex-wrap gap-4">
            <div>
              <div className="flex items-center gap-3 mb-2 flex-wrap">
                <span className="px-3 py-1 rounded-full bg-yellow-400/20 text-yellow-400 border border-yellow-400/30 text-xs font-bold uppercase">
                  {project.mineral_type}
                </span>
                <span className={`px-3 py-1 rounded-full text-xs font-bold ${sc.bg} ${sc.text}`}>
                  {sc.label}
                </span>
                {project.validator_name && (
                  <span className="px-3 py-1 rounded-full bg-green-500/10 text-green-400 border border-green-500/30 text-xs font-bold">
                    Validated by {project.validator_name}
                  </span>
                )}
              </div>
              <h1 className="text-2xl font-bold text-white mb-1">{project.title}</h1>
              <p className="text-gray-400 text-sm flex items-center gap-1"><MapIcon size={13} /> {project.location_name}</p>
            </div>
            <div className="text-right">
              <p className="text-gray-500 text-xs">Stage</p>
              <p className="text-yellow-400 text-3xl font-black">{project.current_stage || 1}<span className="text-gray-600 text-lg">/14</span></p>
            </div>
          </div>
          {project.description && (
            <p className="text-gray-400 text-sm mt-4 leading-relaxed">{project.description}</p>
          )}
        </div>

        {/* Two-column layout */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Left: Stage pipeline */}
          <div className="lg:col-span-2 space-y-4">
            <h2 className="font-bold text-white text-lg">Stage Pipeline</h2>
            {STAGES.map(stage => (
              <StageCard
                key={stage.num}
                stage={stage}
                stageData={stageRecords[stage.num]}
                isSuperuser={isSuperuser}
                onSubmit={handleSubmitForValidation}
                onValidate={handleValidateStage}
                onReject={handleRejectStage}
                onUpload={handleUpload}
              />
            ))}
          </div>

          {/* Right column */}
          <div className="space-y-5">
            {/* Team panel */}
            <div className="bg-white/5 border border-white/10 rounded-2xl p-5">
              <h4 className="font-bold text-white mb-4 flex items-center gap-2"><Users size={16} className="text-yellow-400" /> Team</h4>
              <div className="space-y-2 mb-4">
                {/* Proposer */}
                <div className="flex items-center gap-3">
                  <div className="w-8 h-8 rounded-full bg-yellow-400/20 border border-yellow-400/40 flex items-center justify-center text-yellow-400 text-sm font-bold">
                    {(project.proposer_name || project.proposer_email || 'P')[0].toUpperCase()}
                  </div>
                  <div>
                    <p className="text-white text-sm font-semibold">{project.proposer_name || project.proposer_email || 'Proposer'}</p>
                    <p className="text-gray-500 text-xs">Proposer</p>
                  </div>
                </div>
                {members.map((m, i) => (
                  <div key={i} className="flex items-center gap-3">
                    <div className="w-8 h-8 rounded-full bg-white/10 border border-white/20 flex items-center justify-center text-gray-300 text-sm font-bold">
                      {(m.user_email || 'M')[0].toUpperCase()}
                    </div>
                    <div>
                      <p className="text-white text-sm font-semibold">{m.user_email}</p>
                      <p className="text-gray-500 text-xs capitalize">{m.role || 'Member'}</p>
                    </div>
                  </div>
                ))}
              </div>
              {/* Invite */}
              <div className="flex gap-2">
                <input
                  type="email"
                  value={inviteEmail}
                  onChange={e => setInviteEmail(e.target.value)}
                  placeholder="Email address..."
                  className="flex-1 bg-black/30 border border-white/10 rounded-xl px-3 py-2 text-sm text-gray-300 placeholder-gray-600 focus:outline-none focus:border-yellow-400/50"
                />
                <button
                  onClick={handleInvite}
                  disabled={inviting}
                  className="bg-yellow-400/10 hover:bg-yellow-400/20 border border-yellow-400/30 text-yellow-400 text-xs font-bold px-3 py-2 rounded-xl transition-all disabled:opacity-50"
                >
                  {inviting ? '...' : 'Invite'}
                </button>
              </div>
            </div>

            {/* Project stats */}
            <div className="bg-white/5 border border-white/10 rounded-2xl p-5">
              <h4 className="font-bold text-white mb-4">Project Stats</h4>
              <div className="space-y-3">
                <div className="flex justify-between">
                  <span className="text-gray-400 text-sm">Days Active</span>
                  <span className="text-white font-bold">{daysActive}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-gray-400 text-sm">Stages Completed</span>
                  <span className="text-green-400 font-bold">{stagesCompleted} / 14</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-gray-400 text-sm">Team Members</span>
                  <span className="text-white font-bold">{members.length + 1}</span>
                </div>
                {pendingActions.length > 0 && (
                  <div className="mt-3 pt-3 border-t border-white/10">
                    <p className="text-yellow-400 text-xs font-bold uppercase tracking-wider mb-2">Next Required Action</p>
                    <p className="text-white text-sm">
                      Stage {pendingActions[0].num}: {pendingActions[0].label}
                    </p>
                    <StageStatusBadge status={stageRecords[pendingActions[0].num]?.status || 'in_progress'} />
                  </div>
                )}
              </div>
            </div>

            {/* Blockchain integrity */}
            <BlockchainPanel projectId={id} blocks={blocks} />

            {/* Documents */}
            <div className="bg-white/5 border border-white/10 rounded-2xl p-5">
              <h4 className="font-bold text-white mb-4 flex items-center gap-2"><FileText size={16} className="text-blue-400" /> All Documents</h4>
              {Object.values(stageRecords).every(s => !s.documents?.length) ? (
                <p className="text-gray-500 text-sm">No documents uploaded yet.</p>
              ) : (
                <div className="space-y-3">
                  {STAGES.map(stage => {
                    const sr = stageRecords[stage.num];
                    if (!sr?.documents?.length) return null;
                    return (
                      <div key={stage.num}>
                        <p className="text-gray-400 text-xs font-bold mb-1">Stage {stage.num}: {stage.label}</p>
                        {sr.documents.map((doc, i) => (
                          <a key={i} href={doc.url} target="_blank" rel="noreferrer"
                            className="flex items-center gap-2 text-blue-400 text-xs hover:text-blue-300 py-0.5">
                            <FileText size={11} /> {doc.name}
                          </a>
                        ))}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Propose to Marketplace */}
            {(project.current_stage === 14 || project.status === 'completed') && (
              <Link
                to="/marketplace/create"
                className="w-full flex items-center justify-center gap-2 bg-yellow-400 hover:bg-yellow-300 text-black font-bold py-3 rounded-xl transition-all shadow-lg shadow-yellow-400/20"
              >
                <Store size={18} /> Propose to Marketplace
              </Link>
            )}
          </div>
        </div>

        {/* Blockchain explorer */}
        <div className="mt-8 bg-white/5 border border-white/10 rounded-2xl p-6">
          <h3 className="font-bold text-white text-lg mb-4 flex items-center gap-2">
            <Link2 size={18} className="text-green-400" /> Blockchain Explorer
          </h3>
          {blocks.length === 0 ? (
            <p className="text-gray-500 text-sm">No blocks recorded yet. Validate a stage to create the first block.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-white/10 text-gray-400 text-xs uppercase tracking-wider">
                    <th className="pb-3 pr-4">Block #</th>
                    <th className="pb-3 pr-4">Type</th>
                    <th className="pb-3 pr-4">Timestamp</th>
                    <th className="pb-3 pr-4">Hash</th>
                    <th className="pb-3">Verified By</th>
                  </tr>
                </thead>
                <tbody>
                  {blocks.map((blk, i) => (
                    <tr key={i} className="border-b border-white/5 hover:bg-white/5 transition-colors">
                      <td className="py-3 pr-4 font-mono text-yellow-400 font-bold">#{blk.block_number}</td>
                      <td className="py-3 pr-4 text-gray-300">{blk.block_type || 'PROJECT_STAGE'}</td>
                      <td className="py-3 pr-4 text-gray-400">{formatDate(blk.created_at)}</td>
                      <td className="py-3 pr-4 font-mono text-green-400 text-xs">{truncateHash(blk.block_hash)}</td>
                      <td className="py-3 text-gray-400 text-xs">{blk.verified_by || 'System'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
