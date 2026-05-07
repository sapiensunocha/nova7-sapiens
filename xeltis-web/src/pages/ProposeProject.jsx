import React, { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard, Map as MapIcon, Store, Settings, UserCircle,
  LogOut, ChevronLeft, ChevronRight, Crosshair, Plus, Trash2,
  CheckCircle2, Pickaxe, Activity
} from 'lucide-react';

// ─── CONSTANTS ───────────────────────────────────────────────────────────────
const TOTAL_STEPS = 5;
const MINERALS = ['Gold', 'Copper', 'Cobalt', 'Lithium', 'Diamond', 'Iron', 'Manganese', 'Zinc', 'Lead', 'Nickel', 'Silver', 'Platinum', 'Other'];
const CONFIDENCE_LEVELS = ['Low', 'Medium', 'High'];
const MEMBER_ROLES = ['Geologist', 'Engineer', 'Investor', 'Legal', 'Operations', 'Environmental', 'Finance', 'Other'];

const STEP_LABELS = [
  'Basic Info',
  'Link Scan',
  'Exploration Target',
  'Invite Team',
  'Review & Submit',
];

// ─── STEP INDICATOR ──────────────────────────────────────────────────────────
function StepIndicator({ currentStep }) {
  return (
    <div className="flex items-center gap-0 mb-8">
      {STEP_LABELS.map((label, i) => {
        const step = i + 1;
        const done = step < currentStep;
        const active = step === currentStep;
        return (
          <React.Fragment key={step}>
            <div className="flex flex-col items-center">
              <div className={`w-9 h-9 rounded-full flex items-center justify-center text-sm font-bold border-2 transition-all ${
                done ? 'bg-green-500 border-green-500 text-white' :
                active ? 'bg-yellow-400 border-yellow-400 text-black' :
                'bg-white/5 border-white/20 text-gray-500'
              }`}>
                {done ? <CheckCircle2 size={16} /> : step}
              </div>
              <span className={`text-[10px] mt-1 font-medium text-center w-16 ${active ? 'text-yellow-400' : done ? 'text-green-400' : 'text-gray-600'}`}>
                {label}
              </span>
            </div>
            {i < TOTAL_STEPS - 1 && (
              <div className={`flex-1 h-0.5 mb-4 transition-colors ${done ? 'bg-green-500' : 'bg-white/10'}`} />
            )}
          </React.Fragment>
        );
      })}
    </div>
  );
}

// ─── FORM FIELD COMPONENTS ───────────────────────────────────────────────────
function FormField({ label, required, children, hint }) {
  return (
    <div className="mb-4">
      <label className="block text-sm font-semibold text-gray-300 mb-1.5">
        {label} {required && <span className="text-yellow-400">*</span>}
      </label>
      {children}
      {hint && <p className="text-gray-600 text-xs mt-1">{hint}</p>}
    </div>
  );
}

function TextInput({ value, onChange, placeholder, type = 'text', required }) {
  return (
    <input
      type={type}
      value={value}
      onChange={e => onChange(e.target.value)}
      placeholder={placeholder}
      required={required}
      className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:border-yellow-400/50 transition-colors"
    />
  );
}

function TextArea({ value, onChange, placeholder, rows = 3 }) {
  return (
    <textarea
      value={value}
      onChange={e => onChange(e.target.value)}
      placeholder={placeholder}
      rows={rows}
      className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:border-yellow-400/50 transition-colors resize-none"
    />
  );
}

function SelectInput({ value, onChange, options, placeholder }) {
  return (
    <select
      value={value}
      onChange={e => onChange(e.target.value)}
      className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white focus:outline-none focus:border-yellow-400/50 transition-colors"
    >
      {placeholder && <option value="">{placeholder}</option>}
      {options.map(opt => (
        <option key={opt} value={opt} className="bg-gray-900">{opt}</option>
      ))}
    </select>
  );
}

// ─── STEP 1: BASIC INFO ──────────────────────────────────────────────────────
function Step1({ data, setData }) {
  const getGPS = () => {
    if (!navigator.geolocation) { alert('GPS not available'); return; }
    navigator.geolocation.getCurrentPosition(pos => {
      setData(d => ({ ...d, lat: pos.coords.latitude.toFixed(6), lng: pos.coords.longitude.toFixed(6) }));
    });
  };

  return (
    <div>
      <h2 className="text-xl font-bold text-white mb-1">Basic Information</h2>
      <p className="text-gray-400 text-sm mb-6">Tell us about your mining project</p>

      <FormField label="Project Title" required>
        <TextInput value={data.title} onChange={v => setData(d => ({ ...d, title: v }))} placeholder="e.g. Kibali Gold North Extension" required />
      </FormField>

      <FormField label="Description" hint="Briefly describe the project scope and goals">
        <TextArea value={data.description} onChange={v => setData(d => ({ ...d, description: v }))} placeholder="Describe the project..." />
      </FormField>

      <FormField label="Mineral Type" required>
        <SelectInput value={data.mineral_type} onChange={v => setData(d => ({ ...d, mineral_type: v }))} options={MINERALS} placeholder="Select mineral..." />
      </FormField>

      <FormField label="Location Name" required>
        <TextInput value={data.location_name} onChange={v => setData(d => ({ ...d, location_name: v }))} placeholder="e.g. Ituri Province, DRC" required />
      </FormField>

      <div className="grid grid-cols-2 gap-4">
        <FormField label="Latitude">
          <TextInput type="number" value={data.lat} onChange={v => setData(d => ({ ...d, lat: v }))} placeholder="e.g. 2.9456" />
        </FormField>
        <FormField label="Longitude">
          <TextInput type="number" value={data.lng} onChange={v => setData(d => ({ ...d, lng: v }))} placeholder="e.g. 30.0843" />
        </FormField>
      </div>

      <button
        type="button"
        onClick={getGPS}
        className="flex items-center gap-2 text-sm text-yellow-400 hover:text-yellow-300 bg-yellow-400/10 border border-yellow-400/30 px-4 py-2 rounded-xl mb-4 transition-all"
      >
        <Crosshair size={14} /> Use My GPS Location
      </button>

      <FormField label="Area (hectares)">
        <TextInput type="number" value={data.area_hectares} onChange={v => setData(d => ({ ...d, area_hectares: v }))} placeholder="e.g. 150" />
      </FormField>
    </div>
  );
}

// ─── STEP 2: LINK SCAN ───────────────────────────────────────────────────────
function Step2({ data, setData, userEmail }) {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(false);
  const [searchEngine, setSearchEngine] = useState('');
  const supabase = window.supabaseClient;

  const fetchScans = async () => {
    if (!supabase) return;
    setLoading(true);
    let q = supabase.from('search_history').select('*').eq('user_email', userEmail).order('created_at', { ascending: false }).limit(20);
    if (searchEngine) q = q.eq('engine', searchEngine);
    const { data: rows } = await q;
    setScans(rows || []);
    setLoading(false);
  };

  useEffect(() => { if (userEmail) fetchScans(); }, [userEmail, searchEngine]);

  return (
    <div>
      <h2 className="text-xl font-bold text-white mb-1">Link to Scan</h2>
      <p className="text-gray-400 text-sm mb-6">Optionally link an existing scan from your history</p>

      {data.linked_scan_id && (
        <div className="bg-green-500/10 border border-green-500/30 rounded-2xl p-4 mb-4 flex items-center justify-between">
          <p className="text-green-400 text-sm font-semibold">Scan linked: {data.linked_scan_id}</p>
          <button onClick={() => setData(d => ({ ...d, linked_scan_id: null }))} className="text-red-400 hover:text-red-300">
            <Trash2 size={14} />
          </button>
        </div>
      )}

      <div className="flex gap-3 mb-4">
        <select
          value={searchEngine}
          onChange={e => setSearchEngine(e.target.value)}
          className="bg-white/5 border border-white/10 rounded-xl px-3 py-2 text-sm text-gray-300 focus:outline-none flex-1"
        >
          <option value="">All Engines</option>
          {['MINING', 'JORC', 'ROCK_SCANNER', 'LAND_INTEL'].map(e => (
            <option key={e} value={e} className="bg-gray-900">{e}</option>
          ))}
        </select>
        <button
          onClick={fetchScans}
          className="bg-white/5 border border-white/10 text-gray-300 text-sm px-4 py-2 rounded-xl hover:bg-white/10"
        >
          Refresh
        </button>
      </div>

      {loading ? (
        <div className="text-gray-500 text-sm text-center py-8">Loading scans...</div>
      ) : scans.length === 0 ? (
        <div className="text-gray-500 text-sm text-center py-8 bg-white/5 border border-white/10 rounded-2xl">
          No scans found. You can skip this step.
        </div>
      ) : (
        <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
          {scans.map(scan => (
            <button
              key={scan.id}
              onClick={() => setData(d => ({ ...d, linked_scan_id: scan.id }))}
              className={`w-full text-left p-4 rounded-xl border transition-all ${
                data.linked_scan_id === scan.id
                  ? 'bg-yellow-400/10 border-yellow-400/40'
                  : 'bg-white/5 border-white/10 hover:bg-white/8'
              }`}
            >
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-white text-sm font-semibold">{scan.engine || 'Unknown Engine'}</p>
                  <p className="text-gray-400 text-xs">{scan.target_mineral || scan.target_type || scan.scan_type || 'Standard Scan'}</p>
                </div>
                <p className="text-gray-500 text-xs">{new Date(scan.created_at).toLocaleDateString()}</p>
              </div>
            </button>
          ))}
        </div>
      )}

      <p className="text-gray-600 text-xs mt-4">Linking a scan is optional. You can skip to the next step.</p>
    </div>
  );
}

// ─── STEP 3: EXPLORATION TARGET ──────────────────────────────────────────────
function Step3({ data, setData }) {
  return (
    <div>
      <h2 className="text-xl font-bold text-white mb-1">Exploration Target Data</h2>
      <p className="text-gray-400 text-sm mb-6">Stage 1 data — required for project approval</p>

      <FormField label="Target Mineral" required hint="Primary mineral being explored">
        <TextInput value={data.target_mineral} onChange={v => setData(d => ({ ...d, target_mineral: v }))} placeholder="e.g. Gold (Au)" required />
      </FormField>

      <FormField label="Estimated Area (hectares)" required>
        <TextInput type="number" value={data.estimated_area_ha} onChange={v => setData(d => ({ ...d, estimated_area_ha: v }))} placeholder="e.g. 120" required />
      </FormField>

      <FormField label="Geological Basis" required hint="Scientific reasoning for targeting this area">
        <TextArea
          value={data.geological_basis}
          onChange={v => setData(d => ({ ...d, geological_basis: v }))}
          placeholder="Describe geological evidence, structural controls, historical data..."
          rows={4}
        />
      </FormField>

      <FormField label="Confidence Level" required hint="Based on quality of available geological data">
        <div className="flex gap-3">
          {CONFIDENCE_LEVELS.map(level => (
            <button
              key={level}
              type="button"
              onClick={() => setData(d => ({ ...d, confidence_level: level }))}
              className={`flex-1 py-3 rounded-xl text-sm font-bold border transition-all ${
                data.confidence_level === level
                  ? level === 'Low' ? 'bg-red-500/20 border-red-500/40 text-red-400' :
                    level === 'Medium' ? 'bg-yellow-500/20 border-yellow-500/40 text-yellow-400' :
                    'bg-green-500/20 border-green-500/40 text-green-400'
                  : 'bg-white/5 border-white/10 text-gray-400 hover:bg-white/10'
              }`}
            >
              {level}
            </button>
          ))}
        </div>
      </FormField>
    </div>
  );
}

// ─── STEP 4: INVITE TEAM ─────────────────────────────────────────────────────
function Step4({ data, setData }) {
  const [email, setEmail] = useState('');
  const [role, setRole] = useState('Geologist');

  const addMember = () => {
    if (!email.trim()) return;
    setData(d => ({ ...d, team: [...(d.team || []), { email: email.trim(), role }] }));
    setEmail('');
  };

  const removeMember = (i) => {
    setData(d => ({ ...d, team: (d.team || []).filter((_, idx) => idx !== i) }));
  };

  return (
    <div>
      <h2 className="text-xl font-bold text-white mb-1">Invite Team Members</h2>
      <p className="text-gray-400 text-sm mb-6">Build your project team — you can also do this later</p>

      <div className="flex gap-3 mb-4">
        <input
          type="email"
          value={email}
          onChange={e => setEmail(e.target.value)}
          placeholder="teammate@company.com"
          onKeyDown={e => e.key === 'Enter' && addMember()}
          className="flex-1 bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:border-yellow-400/50"
        />
        <select
          value={role}
          onChange={e => setRole(e.target.value)}
          className="bg-white/5 border border-white/10 rounded-xl px-3 py-3 text-white focus:outline-none w-36"
        >
          {MEMBER_ROLES.map(r => <option key={r} value={r} className="bg-gray-900">{r}</option>)}
        </select>
        <button
          type="button"
          onClick={addMember}
          className="bg-yellow-400/10 hover:bg-yellow-400/20 border border-yellow-400/30 text-yellow-400 font-bold px-4 py-3 rounded-xl transition-all"
        >
          <Plus size={18} />
        </button>
      </div>

      {(data.team || []).length === 0 ? (
        <div className="bg-white/5 border border-white/10 rounded-2xl p-8 text-center text-gray-500 text-sm">
          No team members added. You can skip this step and invite later.
        </div>
      ) : (
        <div className="space-y-2">
          {(data.team || []).map((m, i) => (
            <div key={i} className="flex items-center justify-between bg-white/5 border border-white/10 rounded-xl px-4 py-3">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-full bg-white/10 flex items-center justify-center text-gray-300 text-sm font-bold">
                  {m.email[0].toUpperCase()}
                </div>
                <div>
                  <p className="text-white text-sm font-semibold">{m.email}</p>
                  <p className="text-gray-500 text-xs">{m.role}</p>
                </div>
              </div>
              <button onClick={() => removeMember(i)} className="text-red-400 hover:text-red-300 p-1">
                <Trash2 size={14} />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

// ─── STEP 5: REVIEW ──────────────────────────────────────────────────────────
function Step5({ basicData, explorationData, linkedScanId, team }) {
  const Section = ({ title, children }) => (
    <div className="bg-white/5 border border-white/10 rounded-2xl p-5 mb-4">
      <h4 className="font-bold text-yellow-400 text-sm uppercase tracking-wider mb-3">{title}</h4>
      {children}
    </div>
  );

  const Row = ({ label, value }) => (
    <div className="flex justify-between py-1.5 border-b border-white/5 last:border-0">
      <span className="text-gray-400 text-sm">{label}</span>
      <span className="text-white text-sm font-semibold text-right max-w-[60%] truncate">{value || '-'}</span>
    </div>
  );

  return (
    <div>
      <h2 className="text-xl font-bold text-white mb-1">Review & Submit</h2>
      <p className="text-gray-400 text-sm mb-6">Please review your project details before submitting</p>

      <Section title="Basic Info">
        <Row label="Title" value={basicData.title} />
        <Row label="Mineral" value={basicData.mineral_type} />
        <Row label="Location" value={basicData.location_name} />
        <Row label="Coordinates" value={basicData.lat && basicData.lng ? `${basicData.lat}, ${basicData.lng}` : 'Not set'} />
        <Row label="Area" value={basicData.area_hectares ? `${basicData.area_hectares} ha` : 'Not set'} />
      </Section>

      <Section title="Linked Scan">
        <Row label="Scan ID" value={linkedScanId || 'None'} />
      </Section>

      <Section title="Exploration Target">
        <Row label="Target Mineral" value={explorationData.target_mineral} />
        <Row label="Estimated Area" value={explorationData.estimated_area_ha ? `${explorationData.estimated_area_ha} ha` : '-'} />
        <Row label="Confidence" value={explorationData.confidence_level} />
        {explorationData.geological_basis && (
          <div className="mt-2">
            <p className="text-gray-400 text-xs mb-1">Geological Basis</p>
            <p className="text-white text-sm leading-relaxed">{explorationData.geological_basis}</p>
          </div>
        )}
      </Section>

      <Section title={`Team (${(team || []).length} members)`}>
        {(team || []).length === 0
          ? <p className="text-gray-500 text-sm">No team members invited</p>
          : (team || []).map((m, i) => <Row key={i} label={m.role} value={m.email} />)}
      </Section>

      <div className="bg-yellow-400/10 border border-yellow-400/30 rounded-2xl p-4">
        <p className="text-yellow-400 text-sm font-semibold mb-1">What happens next?</p>
        <ul className="text-gray-300 text-xs space-y-1 list-disc list-inside">
          <li>Your project will be created with status "Proposed"</li>
          <li>Stage 1 (Exploration Target) will be created with your data</li>
          <li>A blockchain block will be recorded for the initial submission</li>
          <li>A superuser will review and approve your project</li>
          <li>Once approved, subsequent stages will unlock</li>
        </ul>
      </div>
    </div>
  );
}

// ─── MAIN COMPONENT ──────────────────────────────────────────────────────────
export default function ProposeProject() {
  const navigate = useNavigate();
  const supabase = window.supabaseClient;

  const [step, setStep] = useState(1);
  const [user, setUser] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  const [basicData, setBasicData] = useState({
    title: '', description: '', mineral_type: '', location_name: '', lat: '', lng: '', area_hectares: ''
  });
  const [linkedScanId, setLinkedScan] = useState({ linked_scan_id: null });
  const [explorationData, setExplorationData] = useState({
    target_mineral: '', estimated_area_ha: '', geological_basis: '', confidence_level: 'Medium'
  });
  const [teamData, setTeamData] = useState({ team: [] });

  useEffect(() => {
    const init = async () => {
      if (!supabase) return;
      const { data: { session } } = await supabase.auth.getSession();
      if (!session) { navigate('/login'); return; }
      setUser(session.user);
    };
    init();
  }, [navigate, supabase]);

  const canNext = () => {
    if (step === 1) return basicData.title && basicData.mineral_type && basicData.location_name;
    if (step === 3) return explorationData.target_mineral && explorationData.geological_basis;
    return true;
  };

  const handleSubmit = async () => {
    if (!supabase || !user) return;
    setSubmitting(true);
    setError(null);

    try {
      // 1. Create mining project
      const { data: project, error: projErr } = await supabase
        .from('mining_projects')
        .insert({
          title: basicData.title,
          description: basicData.description,
          mineral_type: basicData.mineral_type,
          location_name: basicData.location_name,
          lat: parseFloat(basicData.lat) || null,
          lng: parseFloat(basicData.lng) || null,
          area_hectares: parseFloat(basicData.area_hectares) || null,
          status: 'proposed',
          current_stage: 1,
          proposer_id: user.id,
          proposer_email: user.email,
          proposer_name: user.user_metadata?.full_name || user.email.split('@')[0],
          linked_scan_id: linkedScanId.linked_scan_id || null,
        })
        .select()
        .single();

      if (projErr) throw projErr;

      // 2. Create Stage 1 record
      const blockHash = 'bk_' + Math.random().toString(36).slice(2, 18) + Date.now().toString(36);
      await supabase.from('project_stages').insert({
        project_id: project.id,
        stage_number: 1,
        stage_type: 'EXPLORATION_TARGET',
        status: 'pending_validation',
        stage_data: {
          target_mineral: explorationData.target_mineral,
          estimated_area_ha: parseFloat(explorationData.estimated_area_ha) || null,
          geological_basis: explorationData.geological_basis,
          confidence_level: explorationData.confidence_level,
        },
        submitted_by: user.id,
        submitted_at: new Date().toISOString(),
      });

      // 3. Create blockchain block
      await supabase.from('blockchain_blocks').insert({
        project_id: project.id,
        block_number: 1,
        block_type: 'PROJECT_STAGE',
        block_hash: blockHash,
        previous_hash: '0000000000000000',
        data: { stage: 1, type: 'EXPLORATION_TARGET', proposer: user.email },
        created_by: user.id,
      });

      // 4. Invite team members
      if (teamData.team.length > 0) {
        await supabase.from('project_members').insert(
          teamData.team.map(m => ({
            project_id: project.id,
            user_email: m.email,
            role: m.role,
            invited_by: user.id,
          }))
        );
      }

      navigate(`/projects/${project.id}`);
    } catch (err) {
      setError(err.message || 'Submission failed. Please try again.');
      setSubmitting(false);
    }
  };

  const handleLogout = async () => {
    if (supabase) await supabase.auth.signOut();
    navigate('/login');
  };

  return (
    <div className="flex min-h-screen bg-black text-white overflow-hidden font-sans">
      {/* Ambient */}
      <div className="fixed top-[-10%] left-[-5%] w-[500px] h-[500px] bg-yellow-600/8 rounded-full blur-[150px] pointer-events-none" />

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
      <main className="lg:ml-64 page-main p-8 w-full relative z-10 overflow-y-auto h-screen">
        {/* Back */}
        <Link to="/projects" className="inline-flex items-center gap-2 text-gray-400 hover:text-white text-sm mb-6 transition-colors">
          <ChevronLeft size={16} /> Back to Projects
        </Link>

        {/* Page header */}
        <div className="mb-8">
          <h1 className="text-3xl font-bold text-white mb-1">Propose a Mining Project</h1>
          <p className="text-gray-400 text-sm">Submit a new project for superuser review and blockchain registration</p>
        </div>

        {/* Form card */}
        <div className="max-w-2xl mx-auto">
          <div className="bg-white/5 border border-white/10 rounded-3xl p-8">
            <StepIndicator currentStep={step} />

            {/* Step content */}
            {step === 1 && <Step1 data={basicData} setData={setBasicData} />}
            {step === 2 && <Step2 data={linkedScanId} setData={setLinkedScan} userEmail={user?.email} />}
            {step === 3 && <Step3 data={explorationData} setData={setExplorationData} />}
            {step === 4 && <Step4 data={teamData} setData={setTeamData} />}
            {step === 5 && (
              <Step5
                basicData={basicData}
                explorationData={explorationData}
                linkedScanId={linkedScanId.linked_scan_id}
                team={teamData.team}
              />
            )}

            {/* Error */}
            {error && (
              <div className="mt-4 bg-red-500/10 border border-red-500/30 rounded-xl px-4 py-3 text-red-400 text-sm">
                {error}
              </div>
            )}

            {/* Navigation buttons */}
            <div className="flex items-center justify-between mt-8 pt-6 border-t border-white/10">
              <button
                type="button"
                onClick={() => step > 1 && setStep(s => s - 1)}
                disabled={step === 1}
                className="flex items-center gap-2 text-gray-400 hover:text-white disabled:opacity-30 transition-all"
              >
                <ChevronLeft size={18} /> Previous
              </button>

              {step < TOTAL_STEPS ? (
                <button
                  type="button"
                  onClick={() => canNext() && setStep(s => s + 1)}
                  disabled={!canNext()}
                  className="flex items-center gap-2 bg-yellow-400 hover:bg-yellow-300 text-black font-bold px-6 py-3 rounded-xl transition-all disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  Next <ChevronRight size={18} />
                </button>
              ) : (
                <button
                  type="button"
                  onClick={handleSubmit}
                  disabled={submitting}
                  className="flex items-center gap-2 bg-yellow-400 hover:bg-yellow-300 text-black font-bold px-8 py-3 rounded-xl transition-all disabled:opacity-50"
                >
                  {submitting ? (
                    <>
                      <div className="w-4 h-4 border-2 border-black/30 border-t-black rounded-full animate-spin" />
                      Submitting...
                    </>
                  ) : (
                    <>
                      <CheckCircle2 size={18} /> Submit Project
                    </>
                  )}
                </button>
              )}
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
