import React, { useState, useEffect, useRef, useCallback } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import AppSidebar from '../components/AppSidebar';
import {
  FolderOpen, Plus, ChevronRight, ChevronLeft, Layers, Target,
  Globe, Mountain, Gem, FileText, BarChart2, TrendingUp, Zap,
  MapPin, Activity, Leaf, Building2, DollarSign, Shield, CheckCircle,
  AlertTriangle, Clock, RefreshCw, Download, Upload, Search,
  X as XIcon, Loader2, Play, Eye, Map, List, ChevronDown, ChevronUp,
} from 'lucide-react';

const BACKEND = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';
const GOOGLE_MAPS_KEY = import.meta.env.VITE_GOOGLE_MAPS_KEY || '';

// ── Commodity list from registry ──────────────────────────────────────────────
const COMMODITY_OPTIONS = [
  'gold','copper','silver','zinc_lead','iron','manganese','chromium',
  'nickel','cobalt','tin_tungsten','lithium','graphite','bauxite',
  'platinum','palladium','diamonds','uranium','phosphate','potash',
];

const TIER_COLORS = {
  1: '#fbbf24', 2: '#60a5fa', 3: '#34d399', 4: '#a78bfa', 5: '#f87171',
  TIER_1: '#fbbf24', TIER_2: '#60a5fa', TIER_3: '#34d399', TIER_4: '#a78bfa', TIER_5: '#f87171',
};

function tierNum(tier) {
  if (!tier) return '';
  if (typeof tier === 'number') return `T${tier}`;
  const m = String(tier).match(/(\d)/);
  return m ? `T${m[1]}` : tier;
}

// ── 17 workspace sections ─────────────────────────────────────────────────────
const SECTIONS = [
  { id: 'overview',    label: 'Overview',            icon: <BarChart2 size={16} /> },
  { id: 'licence',     label: 'Licence',             icon: <MapPin size={16} /> },
  { id: 'reg_geology', label: 'Regional Geology',    icon: <Globe size={16} /> },
  { id: 'loc_geology', label: 'Local Geology',       icon: <Mountain size={16} /> },
  { id: 'commodity',   label: 'Commodity Intel',     icon: <Gem size={16} /> },
  { id: 'prospect',    label: 'Prospectivity',       icon: <TrendingUp size={16} /> },
  { id: 'historical',  label: 'Historical Data',     icon: <Clock size={16} /> },
  { id: 'geophysics',  label: 'Geophysics',          icon: <Activity size={16} /> },
  { id: 'geochem',     label: 'Geochemistry',        icon: <Zap size={16} /> },
  { id: 'targets',     label: 'Exploration Targets', icon: <Target size={16} /> },
  { id: 'infra',       label: 'Infrastructure',      icon: <Building2 size={16} /> },
  { id: 'environment', label: 'Environment',         icon: <Leaf size={16} /> },
  { id: 'planning',    label: 'Work Planning',       icon: <List size={16} /> },
  { id: 'commercial',  label: 'Commercial',          icon: <DollarSign size={16} /> },
  { id: 'evidence',    label: 'Evidence Chain',      icon: <Shield size={16} /> },
  { id: 'reports',     label: 'Reports',             icon: <FileText size={16} /> },
  { id: 'geoai',       label: 'GeoAI Chat',          icon: <Zap size={16} /> },
];

// ── Helpers ───────────────────────────────────────────────────────────────────
function StatusBadge({ status }) {
  const map = {
    pending:  { color: '#6b7280', label: 'Pending' },
    running:  { color: '#fbbf24', label: 'Analysing…' },
    complete: { color: '#34d399', label: 'Complete' },
    failed:   { color: '#f87171', label: 'Failed' },
  };
  const s = map[status] || map.pending;
  return (
    <span style={{ background: s.color + '22', color: s.color, border: `1px solid ${s.color}44`,
                   borderRadius: 4, padding: '2px 8px', fontSize: 11, fontWeight: 600 }}>
      {status === 'running' && <Loader2 size={10} style={{ marginRight: 4, display: 'inline' }} />}
      {s.label}
    </span>
  );
}

function InfoRow({ label, value, mono }) {
  if (!value && value !== 0) return null;
  return (
    <div style={{ display: 'flex', gap: 12, marginBottom: 6 }}>
      <span style={{ color: '#6b7280', minWidth: 160, fontSize: 13 }}>{label}</span>
      <span style={{ color: '#e5e7eb', fontSize: 13, fontFamily: mono ? 'monospace' : 'inherit' }}>{value}</span>
    </div>
  );
}

function SectionCard({ title, children, accent = '#fbbf24' }) {
  return (
    <div style={{ background: '#0d0d0d', border: `1px solid #1f1f1f`, borderRadius: 8,
                  padding: 20, marginBottom: 16 }}>
      <h3 style={{ color: accent, fontSize: 13, fontWeight: 700, letterSpacing: 1,
                   textTransform: 'uppercase', marginBottom: 14 }}>{title}</h3>
      {children}
    </div>
  );
}

// ── Map thumbnail component ───────────────────────────────────────────────────
function MapThumbnail({ mapData, label }) {
  const [expanded, setExpanded] = useState(false);
  if (!mapData) return null;
  const { url, status } = mapData;
  return (
    <div style={{ border: '1px solid #1f1f1f', borderRadius: 6, overflow: 'hidden', marginBottom: 8 }}>
      <div style={{ background: '#111', padding: '8px 12px', display: 'flex',
                    justifyContent: 'space-between', alignItems: 'center' }}>
        <span style={{ color: '#9ca3af', fontSize: 12 }}>{label}</span>
        {url && (
          <button onClick={() => setExpanded(e => !e)}
            style={{ background: 'none', border: 'none', color: '#fbbf24', cursor: 'pointer', fontSize: 11 }}>
            {expanded ? 'Hide' : 'Show'}
          </button>
        )}
        {!url && <span style={{ color: '#4b5563', fontSize: 11 }}>{status || 'unavailable'}</span>}
      </div>
      {expanded && url && (
        <div style={{ padding: 8, background: '#0a0a0a' }}>
          <img src={url} alt={label}
            style={{ width: '100%', borderRadius: 4, display: 'block' }}
            onError={e => { e.target.style.display = 'none'; }}
          />
          <a href={url} target="_blank" rel="noreferrer"
            style={{ color: '#fbbf24', fontSize: 11, display: 'block', marginTop: 4 }}>
            Open full size ↗
          </a>
        </div>
      )}
    </div>
  );
}

// ── Create project form ───────────────────────────────────────────────────────
function CreateProjectForm({ onCreated, onCancel }) {
  const [name, setName] = useState('');
  const [lat, setLat] = useState('');
  const [lng, setLng] = useState('');
  const [selectedCommodities, setSelectedCommodities] = useState(['gold']);
  const [notes, setNotes] = useState('');
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState('');

  const toggleCommodity = (c) => {
    setSelectedCommodities(prev =>
      prev.includes(c) ? prev.filter(x => x !== c) : [...prev, c]
    );
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!name.trim()) { setError('Project name is required'); return; }
    setCreating(true); setError('');
    try {
      const sb = window.supabaseClient;
      const { data: { session } } = await sb.auth.getSession();
      const headers = {
        'Content-Type': 'application/json',
        ...(session ? { Authorization: `Bearer ${session.access_token}` } : {}),
      };
      let geometry = null;
      if (lat && lng) {
        const flatLat = parseFloat(lat);
        const flatLng = parseFloat(lng);
        const halfDeg = 0.045; // ~5 km box
        geometry = {
          type: 'Polygon',
          coordinates: [[
            [flatLng - halfDeg, flatLat - halfDeg],
            [flatLng + halfDeg, flatLat - halfDeg],
            [flatLng + halfDeg, flatLat + halfDeg],
            [flatLng - halfDeg, flatLat + halfDeg],
            [flatLng - halfDeg, flatLat - halfDeg],
          ]],
        };
      }
      const res = await fetch(`${BACKEND}/api/project`, {
        method: 'POST', headers,
        body: JSON.stringify({
          name: name.trim(),
          commodities: selectedCommodities,
          geometry,
          notes: notes.trim(),
          user_id: session?.user?.id || 'anonymous',
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Create failed');
      onCreated(data.project);
    } catch (err) {
      setError(err.message);
    } finally {
      setCreating(false);
    }
  };

  const inputStyle = {
    width: '100%', background: '#111', border: '1px solid #2a2a2a', borderRadius: 6,
    color: '#e5e7eb', padding: '10px 12px', fontSize: 14, outline: 'none', boxSizing: 'border-box',
  };
  const labelStyle = { color: '#9ca3af', fontSize: 12, marginBottom: 4, display: 'block' };

  return (
    <form onSubmit={handleSubmit} style={{ maxWidth: 540 }}>
      <div style={{ marginBottom: 16 }}>
        <label style={labelStyle}>Project Name *</label>
        <input style={inputStyle} value={name} onChange={e => setName(e.target.value)}
          placeholder="e.g. Ashanti Block A Exploration" />
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginBottom: 16 }}>
        <div>
          <label style={labelStyle}>Latitude (optional)</label>
          <input style={inputStyle} value={lat} onChange={e => setLat(e.target.value)}
            placeholder="e.g. -14.26" type="number" step="any" />
        </div>
        <div>
          <label style={labelStyle}>Longitude (optional)</label>
          <input style={inputStyle} value={lng} onChange={e => setLng(e.target.value)}
            placeholder="e.g. 35.27" type="number" step="any" />
        </div>
      </div>
      <div style={{ marginBottom: 16 }}>
        <label style={labelStyle}>Target Commodities</label>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          {COMMODITY_OPTIONS.map(c => (
            <button key={c} type="button" onClick={() => toggleCommodity(c)}
              style={{
                padding: '4px 10px', borderRadius: 20, fontSize: 12, cursor: 'pointer',
                border: `1px solid ${selectedCommodities.includes(c) ? '#fbbf24' : '#2a2a2a'}`,
                background: selectedCommodities.includes(c) ? '#fbbf2422' : '#111',
                color: selectedCommodities.includes(c) ? '#fbbf24' : '#6b7280',
              }}>
              {c}
            </button>
          ))}
        </div>
      </div>
      <div style={{ marginBottom: 20 }}>
        <label style={labelStyle}>Notes / Context</label>
        <textarea style={{ ...inputStyle, minHeight: 80, resize: 'vertical' }}
          value={notes} onChange={e => setNotes(e.target.value)}
          placeholder="Licence number, previous work, geological targets…" />
      </div>
      {error && <p style={{ color: '#f87171', fontSize: 13, marginBottom: 12 }}>{error}</p>}
      <div style={{ display: 'flex', gap: 10 }}>
        <button type="submit" disabled={creating}
          style={{ background: '#fbbf24', color: '#000', border: 'none', borderRadius: 6,
                   padding: '10px 20px', fontWeight: 700, cursor: creating ? 'not-allowed' : 'pointer',
                   opacity: creating ? 0.7 : 1 }}>
          {creating ? <Loader2 size={14} style={{ display: 'inline' }} /> : null}
          {creating ? ' Creating…' : 'Create Project'}
        </button>
        <button type="button" onClick={onCancel}
          style={{ background: '#1a1a1a', color: '#9ca3af', border: '1px solid #2a2a2a',
                   borderRadius: 6, padding: '10px 20px', cursor: 'pointer' }}>
          Cancel
        </button>
      </div>
    </form>
  );
}

// ── GeoAI chat panel ──────────────────────────────────────────────────────────
function GeoAIPanel({ messages, input, loading, onInputChange, onSend }) {
  const endRef = useRef(null);
  useEffect(() => { endRef.current?.scrollIntoView({ behavior: 'smooth' }); }, [messages]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <SectionCard title="GeoAI — Project-Grounded Geological Assistant">
        <p style={{ color: '#6b7280', fontSize: 12, marginBottom: 0, lineHeight: 1.6 }}>
          Answers are grounded in this project's evidence (spectral analysis, commodity data,
          historical records). Evidence class: <strong style={{ color: '#fbbf24' }}>E0</strong> —
          satellite only. No grade/tonnage claims will be made.
        </p>
      </SectionCard>
      <div style={{ overflowY: 'auto', maxHeight: 420, border: '1px solid #1a1a1a',
                    borderRadius: 8, marginBottom: 12 }}>
        {messages.length === 0 && (
          <div style={{ padding: 24, textAlign: 'center' }}>
            <Zap size={28} color="#1f1f1f" style={{ marginBottom: 8, display: 'block', margin: '0 auto 8px' }} />
            <p style={{ color: '#4b5563', fontSize: 13 }}>
              Ask anything about this project — geology, commodities, targets, next steps.
            </p>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, justifyContent: 'center', marginTop: 12 }}>
              {[
                'What commodities are most prospective here?',
                'What do the spectral indicators suggest?',
                'What field work should I do next?',
                'Summarise the evidence for this project',
              ].map(q => (
                <button key={q} onClick={() => onInputChange(q)}
                  style={{ background: '#111', border: '1px solid #2a2a2a', borderRadius: 20,
                           color: '#9ca3af', fontSize: 11, padding: '4px 10px', cursor: 'pointer' }}>
                  {q}
                </button>
              ))}
            </div>
          </div>
        )}
        {messages.map((m, i) => (
          <div key={i} style={{ padding: '10px 16px', borderBottom: '1px solid #111',
                                background: m.role === 'assistant' ? '#080808' : 'transparent' }}>
            <div style={{ color: m.role === 'assistant' ? '#fbbf24' : '#60a5fa',
                          fontSize: 11, fontWeight: 700, marginBottom: 4 }}>
              {m.role === 'assistant' ? 'GeoAI' : 'You'}
            </div>
            <div style={{ color: '#d1d5db', fontSize: 13, lineHeight: 1.6, whiteSpace: 'pre-wrap' }}>
              {m.content}
            </div>
          </div>
        ))}
        {loading && (
          <div style={{ padding: '10px 16px', background: '#080808' }}>
            <div style={{ color: '#fbbf24', fontSize: 11, fontWeight: 700, marginBottom: 4 }}>GeoAI</div>
            <Loader2 size={14} color="#fbbf24" style={{ display: 'inline' }} />
            <span style={{ color: '#4b5563', fontSize: 12, marginLeft: 6 }}>Analysing project evidence…</span>
          </div>
        )}
        <div ref={endRef} />
      </div>
      <div style={{ display: 'flex', gap: 8 }}>
        <input
          value={input}
          onChange={e => onInputChange(e.target.value)}
          onKeyDown={e => e.key === 'Enter' && !e.shiftKey && onSend()}
          placeholder="Ask about geology, commodities, targets, next steps…"
          disabled={loading}
          style={{ flex: 1, background: '#111', border: '1px solid #2a2a2a', borderRadius: 6,
                   color: '#e5e7eb', padding: '10px 14px', fontSize: 13, outline: 'none' }}
        />
        <button onClick={onSend} disabled={loading || !input.trim()}
          style={{ background: '#fbbf24', color: '#000', border: 'none', borderRadius: 6,
                   padding: '10px 16px', fontWeight: 700, cursor: 'pointer',
                   opacity: (loading || !input.trim()) ? 0.5 : 1 }}>
          Send
        </button>
      </div>
    </div>
  );
}

// ── Main workspace component ──────────────────────────────────────────────────
export default function ProjectIntelligence() {
  const navigate = useNavigate();
  const { projectId: urlProjectId } = useParams();

  const [userInfo,     setUserInfo]     = useState(null);
  const [projects,     setProjects]     = useState([]);
  const [loading,      setLoading]      = useState(true);
  const [activeProject, setActiveProject] = useState(null);
  const [activeSection, setActiveSection] = useState('overview');
  const [showCreate,   setShowCreate]   = useState(false);
  const [analyzing,         setAnalyzing]         = useState(false);
  const [maps,              setMaps]              = useState({});
  const [mapsLoading,       setMapsLoading]       = useState(false);
  const [sidebarCollapsed,  setSidebarCollapsed]  = useState(false);
  const [pollTimer,         setPollTimer]         = useState(null);
  const [historicalRecords, setHistoricalRecords] = useState([]);
  const [historicalLoading, setHistoricalLoading] = useState(false);
  const [generatingTargets, setGeneratingTargets] = useState(false);
  const [geoaiMessages,     setGeoaiMessages]     = useState([]);
  const [geoaiInput,        setGeoaiInput]        = useState('');
  const [geoaiLoading,      setGeoaiLoading]      = useState(false);

  const mapRef    = useRef(null);
  const mapObjRef = useRef(null);

  // ── Auth ──────────────────────────────────────────────────────────────────
  useEffect(() => {
    const sb = window.supabaseClient;
    if (!sb) return;
    sb.auth.getSession().then(({ data }) => {
      if (!data?.session) { navigate('/login'); return; }
      const u = data.session.user;
      setUserInfo({ name: u.user_metadata?.full_name || u.email?.split('@')[0] || 'Explorer',
                    email: u.email, token: data.session.access_token });
      loadProjects(data.session.access_token);
    });
  }, []);

  // ── Load project from URL param ───────────────────────────────────────────
  useEffect(() => {
    if (urlProjectId && projects.length > 0) {
      const p = projects.find(x => x.id === urlProjectId);
      if (p) selectProject(p.id);
    }
  }, [urlProjectId, projects.length]);

  // ── Cleanup poll on unmount ───────────────────────────────────────────────
  useEffect(() => () => { if (pollTimer) clearInterval(pollTimer); }, [pollTimer]);

  const authHeaders = useCallback(() => ({
    'Content-Type': 'application/json',
    ...(userInfo?.token ? { Authorization: `Bearer ${userInfo.token}` } : {}),
  }), [userInfo]);

  // ── Load projects ─────────────────────────────────────────────────────────
  const loadProjects = async (token) => {
    setLoading(true);
    try {
      const res = await fetch(`${BACKEND}/api/projects`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = await res.json();
      setProjects(data.projects || []);
    } catch (e) {
      console.error('loadProjects:', e);
    } finally {
      setLoading(false);
    }
  };

  // ── Select and load full project ──────────────────────────────────────────
  const selectProject = async (id) => {
    try {
      const res = await fetch(`${BACKEND}/api/project/${id}`, {
        headers: authHeaders(),
      });
      const data = await res.json();
      if (data.project) {
        setActiveProject(data.project);
        setActiveSection('overview');
        setMaps({});
        setHistoricalRecords([]);
        setGeoaiMessages([]);
        setGeoaiInput('');
        navigate(`/project-intelligence/${id}`, { replace: true });
      }
    } catch (e) {
      console.error('selectProject:', e);
    }
  };

  // ── Trigger analysis ──────────────────────────────────────────────────────
  const triggerAnalysis = async () => {
    if (!activeProject) return;
    setAnalyzing(true);
    try {
      const res = await fetch(`${BACKEND}/api/project/${activeProject.id}/analyze`, {
        method: 'POST', headers: authHeaders(),
        body: JSON.stringify({ email: userInfo?.email || '' }),
      });
      const data = await res.json();
      setActiveProject(p => ({ ...p, analysis_status: 'running' }));
      // Poll for completion
      const timer = setInterval(async () => {
        const r2 = await fetch(`${BACKEND}/api/project/${activeProject.id}/status`,
          { headers: authHeaders() });
        const d2 = await r2.json();
        if (d2.analysis_status !== 'running') {
          clearInterval(timer);
          setPollTimer(null);
          selectProject(activeProject.id);
          setAnalyzing(false);
        }
      }, 5000);
      setPollTimer(timer);
    } catch (e) {
      console.error('triggerAnalysis:', e);
      setAnalyzing(false);
    }
  };

  // ── Load maps ─────────────────────────────────────────────────────────────
  const loadMaps = async () => {
    if (!activeProject) return;
    setMapsLoading(true);
    try {
      const payload = activeProject.geometry
        ? { geometry: activeProject.geometry }
        : activeProject.centroid
          ? { centroid: activeProject.centroid }
          : null;
      if (!payload) { setMapsLoading(false); return; }

      const lastScan = activeProject.scan_results?.slice(-1)[0];
      const confidence = lastScan?.result?.analysis?.Confidence;
      if (confidence) payload.confidence = confidence;

      const res = await fetch(`${BACKEND}/api/maps/generate`, {
        method: 'POST', headers: authHeaders(), body: JSON.stringify(payload),
      });
      const data = await res.json();
      setMaps(data.maps || {});
    } catch (e) {
      console.error('loadMaps:', e);
    } finally {
      setMapsLoading(false);
    }
  };

  // ── Load historical MRDS records ──────────────────────────────────────────
  const loadHistoricalRecords = async () => {
    if (!activeProject) return;
    setHistoricalLoading(true);
    try {
      const payload = activeProject.centroid
        ? {
            bbox: {
              min_lat: activeProject.centroid.lat - 0.5,
              max_lat: activeProject.centroid.lat + 0.5,
              min_lng: activeProject.centroid.lng - 0.5,
              max_lng: activeProject.centroid.lng + 0.5,
            },
            commodities: activeProject.commodities,
            max_records: 50,
          }
        : null;
      if (!payload) { setHistoricalLoading(false); return; }
      const res = await fetch(`${BACKEND}/api/historical/records`, {
        method: 'POST', headers: authHeaders(), body: JSON.stringify(payload),
      });
      const data = await res.json();
      setHistoricalRecords(data.records || []);
    } catch (e) {
      console.error('loadHistoricalRecords:', e);
    } finally {
      setHistoricalLoading(false);
    }
  };

  // ── Generate exploration targets ──────────────────────────────────────────
  const generateTargets = async () => {
    if (!activeProject) return;
    setGeneratingTargets(true);
    try {
      const res = await fetch(`${BACKEND}/api/targets/generate`, {
        method: 'POST', headers: authHeaders(),
        body: JSON.stringify({ project: activeProject }),
      });
      const data = await res.json();
      if (data.targets?.length > 0) {
        await fetch(`${BACKEND}/api/project/${activeProject.id}/targets`, {
          method: 'PUT', headers: authHeaders(),
          body: JSON.stringify({ targets: data.targets }),
        });
        setActiveProject(p => ({ ...p, targets: data.targets }));
      }
    } catch (e) {
      console.error('generateTargets:', e);
    } finally {
      setGeneratingTargets(false);
    }
  };

  // ── GeoAI chat ────────────────────────────────────────────────────────────
  const sendGeoAIMessage = async () => {
    const msg = geoaiInput.trim();
    if (!msg || geoaiLoading || !activeProject) return;
    const userTurn = { role: 'user', content: msg };
    setGeoaiMessages(prev => [...prev, userTurn]);
    setGeoaiInput('');
    setGeoaiLoading(true);
    try {
      const res = await fetch(`${BACKEND}/api/geoai/project-chat`, {
        method: 'POST', headers: authHeaders(),
        body: JSON.stringify({
          project_id: activeProject.id,
          message: msg,
          conversation: geoaiMessages.slice(-10),
        }),
      });
      const data = await res.json();
      setGeoaiMessages(prev => [...prev, { role: 'assistant', content: data.reply || data.error || 'No response.' }]);
    } catch (e) {
      setGeoaiMessages(prev => [...prev, { role: 'assistant', content: `Error: ${e.message}` }]);
    } finally {
      setGeoaiLoading(false);
    }
  };

  // ── Create project callback ───────────────────────────────────────────────
  const handleProjectCreated = async (project) => {
    setProjects(prev => [project, ...prev]);
    setShowCreate(false);
    setActiveProject(project);
    setActiveSection('overview');
    navigate(`/project-intelligence/${project.id}`, { replace: true });
  };

  // ── Render section content ────────────────────────────────────────────────
  const p = activeProject;
  const geo = p?.geo_context || {};
  const lastScan = p?.scan_results?.slice(-1)[0];
  const analysis = lastScan?.result?.analysis || {};
  const indicators = analysis.Indicators || {};

  const renderSection = () => {
    if (!p) return null;

    switch (activeSection) {

      case 'overview':
        return (
          <div>
            <SectionCard title="Project Summary">
              <InfoRow label="Project Name"   value={p.name} />
              <InfoRow label="Status"         value={<StatusBadge status={p.analysis_status} />} />
              <InfoRow label="Area"           value={p.area_km2 ? `${p.area_km2.toFixed(2)} km²` : 'Unknown'} />
              <InfoRow label="Country"        value={geo.country_name} />
              <InfoRow label="Commodities"    value={(p.commodities || []).join(', ')} />
              <InfoRow label="Geological Env" value={geo.geological_environment} />
              <InfoRow label="Created"        value={p.created_at?.split('T')[0]} />
              <InfoRow label="Last Updated"   value={p.updated_at?.split('T')[0]} />
            </SectionCard>

            {lastScan && (
              <SectionCard title="Latest Analysis Result">
                <InfoRow label="Confidence Score"   value={analysis.Confidence !== undefined ? `${analysis.Confidence}%` : '—'} />
                <InfoRow label="Iron Oxide Index"   value={indicators.Iron?.toFixed(4)} />
                <InfoRow label="Silica Index"       value={indicators.Silica?.toFixed(4)} />
                <InfoRow label="Structure Index"    value={indicators.Structure?.toFixed(4)} />
                <InfoRow label="Deposit Type"       value={indicators.Deposit_Type} />
                <InfoRow label="ML Rank Score"      value={analysis.ML_Rank_Score_Uncalibrated !== undefined
                  ? `${(analysis.ML_Rank_Score_Uncalibrated * 100).toFixed(1)}% (rank only — uncalibrated)` : '—'} />
                {analysis.Depth_Estimate && (
                  <InfoRow label="Depth Estimate"
                    value={`${analysis.Depth_Estimate.Depth_m} m / ${analysis.Depth_Estimate.Estimated_Tonnes} t`} />
                )}
              </SectionCard>
            )}

            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
              <button onClick={triggerAnalysis} disabled={analyzing || p.analysis_status === 'running'}
                style={{ background: '#fbbf24', color: '#000', border: 'none', borderRadius: 6,
                         padding: '10px 18px', fontWeight: 700, cursor: 'pointer',
                         opacity: (analyzing || p.analysis_status === 'running') ? 0.6 : 1 }}>
                {analyzing ? <Loader2 size={14} style={{ display: 'inline', marginRight: 4 }} /> : <Play size={14} style={{ display: 'inline', marginRight: 4 }} />}
                {analyzing ? 'Analysing…' : 'Run Analysis'}
              </button>
              <button onClick={loadMaps} disabled={mapsLoading}
                style={{ background: '#1a1a1a', color: '#fbbf24', border: '1px solid #fbbf2444',
                         borderRadius: 6, padding: '10px 18px', fontWeight: 600, cursor: 'pointer' }}>
                {mapsLoading ? <Loader2 size={14} style={{ display: 'inline', marginRight: 4 }} /> : <Map size={14} style={{ display: 'inline', marginRight: 4 }} />}
                Generate Maps
              </button>
              <button onClick={() => setActiveSection('reports')}
                style={{ background: '#1a1a1a', color: '#60a5fa', border: '1px solid #60a5fa44',
                         borderRadius: 6, padding: '10px 18px', fontWeight: 600, cursor: 'pointer' }}>
                <FileText size={14} style={{ display: 'inline', marginRight: 4 }} />
                Generate Reports
              </button>
            </div>
          </div>
        );

      case 'licence':
        return (
          <div>
            <SectionCard title="Concession Geometry">
              <InfoRow label="Area (estimated)" value={p.area_km2 ? `${p.area_km2.toFixed(2)} km²` : 'No geometry'} />
              {p.centroid && <>
                <InfoRow label="Centroid Lat" value={p.centroid.lat?.toFixed(6)} mono />
                <InfoRow label="Centroid Lng" value={p.centroid.lng?.toFixed(6)} mono />
              </>}
              <InfoRow label="Geometry Type" value={p.geometry?.type || 'None'} />
            </SectionCard>
            {p.geometry && (
              <SectionCard title="GeoJSON Export">
                <pre style={{ background: '#080808', padding: 12, borderRadius: 6,
                              color: '#6ee7b7', fontSize: 11, overflow: 'auto', maxHeight: 240 }}>
                  {JSON.stringify(p.geometry, null, 2)}
                </pre>
              </SectionCard>
            )}
            {!p.geometry && (
              <div style={{ color: '#6b7280', fontSize: 14, padding: 20, textAlign: 'center',
                            border: '1px dashed #2a2a2a', borderRadius: 8 }}>
                No concession geometry set. Enter coordinates when creating or editing a project.
              </div>
            )}
          </div>
        );

      case 'reg_geology':
        return (
          <div>
            <SectionCard title="Geographical Context">
              <InfoRow label="Country"             value={geo.country_name} />
              <InfoRow label="ISO Code"            value={geo.country_iso2} />
              <InfoRow label="Geological Environment" value={geo.geological_environment} />
              <InfoRow label="Coordinate System"   value={geo.coordinate_reference_system} />
              <InfoRow label="Continental Block"   value={geo.continental_block} />
            </SectionCard>
            {geo.metallogenic_belts?.length > 0 && (
              <SectionCard title="Metallogenic Belts">
                {geo.metallogenic_belts.map((b, i) => (
                  <div key={i} style={{ padding: '8px 0', borderBottom: '1px solid #1a1a1a' }}>
                    <div style={{ color: '#fbbf24', fontWeight: 600, fontSize: 13 }}>{b.name}</div>
                    <div style={{ color: '#9ca3af', fontSize: 12 }}>{b.geological_environment}</div>
                    <div style={{ color: '#6b7280', fontSize: 12 }}>Commodities: {(b.commodities || []).join(', ')}</div>
                  </div>
                ))}
              </SectionCard>
            )}
            {geo.applicable_data_sources?.length > 0 && (
              <SectionCard title="Applicable Data Sources">
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                  {geo.applicable_data_sources.slice(0, 8).map((s, i) => (
                    <div key={i} style={{ background: '#0a0a0a', borderRadius: 6, padding: 10,
                                         border: '1px solid #1f1f1f' }}>
                      <div style={{ color: '#e5e7eb', fontSize: 12, fontWeight: 600 }}>{s.name}</div>
                      <div style={{ color: '#6b7280', fontSize: 11 }}>{s.provider} · {s.data_type}</div>
                    </div>
                  ))}
                </div>
              </SectionCard>
            )}
          </div>
        );

      case 'loc_geology':
        return (
          <div>
            <SectionCard title="Spectral Indices (E0 Satellite)">
              <InfoRow label="Iron Oxide Index"      value={indicators.Iron?.toFixed(4) || '—'} mono />
              <InfoRow label="Hydroxyl Index"        value={indicators.Hydroxyl?.toFixed(4) || '—'} mono />
              <InfoRow label="Silica Index"          value={indicators.Silica?.toFixed(4) || '—'} mono />
              <InfoRow label="SAR Structure Index"   value={indicators.Structure?.toFixed(4) || '—'} mono />
              <InfoRow label="Thermal Anomaly"       value={indicators.Thermal_Anomaly?.toFixed(4) || '—'} mono />
              <InfoRow label="NDVI Anomaly"          value={indicators.NDVI_Anomaly?.toFixed(4) || '—'} mono />
            </SectionCard>
            <SectionCard title="Deposit Model">
              <InfoRow label="Interpreted Deposit Type" value={indicators.Deposit_Type || '—'} />
              <InfoRow label="Geological Environment"   value={geo.geological_environment || '—'} />
              <p style={{ color: '#6b7280', fontSize: 12, marginTop: 10 }}>
                Evidence class: <strong style={{ color: '#fbbf24' }}>E0</strong> — satellite remote sensing only.
                No field data, geochemistry, or geological maps included.
              </p>
            </SectionCard>
            <SectionCard title="Maps — Local Geology">
              {Object.keys(maps).length === 0 && (
                <p style={{ color: '#4b5563', fontSize: 13 }}>
                  No maps generated yet.{' '}
                  <button onClick={loadMaps} style={{ background: 'none', border: 'none', color: '#fbbf24',
                    cursor: 'pointer', textDecoration: 'underline' }}>Generate Maps</button>
                </p>
              )}
              {maps.M08_geology && <MapThumbnail mapData={maps.M08_geology} label="Pseudo-Lithology Composite" />}
              {maps.M03_iron_oxide && <MapThumbnail mapData={maps.M03_iron_oxide} label="Iron Oxide Anomaly" />}
              {maps.M04_hydroxyl && <MapThumbnail mapData={maps.M04_hydroxyl} label="Hydroxyl / Alteration" />}
            </SectionCard>
          </div>
        );

      case 'commodity':
        return (
          <div>
            <SectionCard title="Commodity Analysis">
              {Object.entries(p.commodity_tiers || {}).map(([commodity, info]) => (
                <div key={commodity} style={{ padding: '10px 0', borderBottom: '1px solid #1a1a1a' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ color: '#e5e7eb', fontWeight: 600, textTransform: 'capitalize' }}>
                      {commodity.replace('_', ' ')}
                    </span>
                    {info.tier && (
                      <span style={{ background: (TIER_COLORS[info.tier] || '#6b7280') + '22',
                                     color: TIER_COLORS[info.tier] || '#6b7280',
                                     border: `1px solid ${TIER_COLORS[info.tier] || '#6b7280'}44`,
                                     borderRadius: 4, padding: '2px 8px', fontSize: 11, fontWeight: 700 }}>
                        {tierNum(info.tier)}
                      </span>
                    )}
                  </div>
                  <div style={{ color: '#6b7280', fontSize: 12, marginTop: 4 }}>
                    {info.ml_model && info.ml_model !== 'MCDA_only' && info.ml_model !== null
                      ? '✓ ML model supported — ROC-AUC 0.826'
                      : info.ml_model === 'MCDA_only'
                        ? 'MCDA scoring only'
                        : 'Not supported by current ML model'}
                  </div>
                  {info.limitations && <div style={{ color: '#4b5563', fontSize: 11, marginTop: 2 }}>{info.limitations}</div>}
                  {info.deposit_types?.length > 0 && (
                    <div style={{ color: '#374151', fontSize: 11, marginTop: 2 }}>
                      Deposit types: {info.deposit_types.join(', ')}
                    </div>
                  )}
                </div>
              ))}
              {Object.keys(p.commodity_tiers || {}).length === 0 && (
                <p style={{ color: '#4b5563' }}>No commodity analysis available yet. Run analysis first.</p>
              )}
            </SectionCard>
          </div>
        );

      case 'prospect':
        return (
          <div>
            <SectionCard title="Prospectivity Assessment">
              <InfoRow label="MCDA Confidence"
                value={analysis.Confidence !== undefined ? `${analysis.Confidence}%` : '—'} />
              <InfoRow label="ML Rank Score (uncalibrated)"
                value={analysis.ML_Rank_Score_Uncalibrated !== undefined
                  ? `${(analysis.ML_Rank_Score_Uncalibrated * 100).toFixed(1)}%` : '—'} />
              <InfoRow label="Lineament Density"    value={indicators.Lineament_Density?.toFixed(4)} mono />
              <InfoRow label="Drainage Density"     value={indicators.Drainage_Density?.toFixed(4)} mono />
              <p style={{ color: '#6b7280', fontSize: 12, marginTop: 12, lineHeight: 1.6 }}>
                <strong style={{ color: '#fbbf24' }}>Scientific note:</strong> ML scores are rank scores (0–1),
                not calibrated probabilities. CV ROC-AUC = 0.826 on geographic holdout.
                FPR = 26.7% at current operating threshold (12:1 class imbalance).
                Do not interpret as absolute probability of mineralisation.
              </p>
            </SectionCard>
            <SectionCard title="Prospectivity Map">
              {maps.M07_prospectivity
                ? <MapThumbnail mapData={maps.M07_prospectivity} label="Prospectivity Heatmap" />
                : <p style={{ color: '#4b5563', fontSize: 13 }}>
                    <button onClick={loadMaps} style={{ background: 'none', border: 'none', color: '#fbbf24',
                      cursor: 'pointer', textDecoration: 'underline' }}>Generate Maps</button> to view prospectivity heatmap.
                  </p>
              }
            </SectionCard>
          </div>
        );

      case 'historical': {
        const inside = historicalRecords.filter(r => r.relationship === 'inside_concession');
        const nearby = historicalRecords.filter(r => r.relationship === 'neighbouring');
        return (
          <div>
            <SectionCard title="USGS MRDS Historical Records">
              <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 12 }}>
                <button onClick={loadHistoricalRecords} disabled={historicalLoading || !activeProject?.centroid}
                  style={{ background: '#fbbf24', color: '#000', border: 'none', borderRadius: 6,
                           padding: '8px 14px', fontWeight: 700, cursor: 'pointer',
                           opacity: historicalLoading ? 0.6 : 1, fontSize: 12 }}>
                  {historicalLoading
                    ? <><Loader2 size={12} style={{ display: 'inline', marginRight: 4 }} />Loading…</>
                    : <><Search size={12} style={{ display: 'inline', marginRight: 4 }} />Load MRDS Records</>}
                </button>
                {historicalRecords.length > 0 && (
                  <span style={{ color: '#9ca3af', fontSize: 12 }}>
                    {historicalRecords.length} records — {inside.length} inside concession, {nearby.length} neighbouring
                  </span>
                )}
                {!activeProject?.centroid && (
                  <span style={{ color: '#4b5563', fontSize: 12 }}>Set geometry first</span>
                )}
              </div>
              {inside.length > 0 && (
                <div style={{ marginBottom: 12 }}>
                  <div style={{ color: '#34d399', fontWeight: 700, fontSize: 12, marginBottom: 6 }}>
                    INSIDE CONCESSION ({inside.length})
                  </div>
                  {inside.map((r, i) => (
                    <div key={i} style={{ padding: '8px 10px', borderBottom: '1px solid #1a1a1a',
                                         background: '#34d39908', borderRadius: 4, marginBottom: 4 }}>
                      <div style={{ color: '#e5e7eb', fontWeight: 600, fontSize: 13 }}>{r.name || 'Unknown'}</div>
                      <div style={{ color: '#9ca3af', fontSize: 12 }}>
                        {r.commodity || '—'} · {r.deposit_type || '—'}
                      </div>
                      <div style={{ color: '#4b5563', fontSize: 11 }}>
                        {r.development_status || ''} {r.country && `· ${r.country}`}
                      </div>
                    </div>
                  ))}
                </div>
              )}
              {nearby.length > 0 && (
                <div>
                  <div style={{ color: '#fbbf24', fontWeight: 700, fontSize: 12, marginBottom: 6 }}>
                    NEIGHBOURING ({nearby.length})
                  </div>
                  {nearby.slice(0, 10).map((r, i) => (
                    <div key={i} style={{ padding: '6px 10px', borderBottom: '1px solid #111',
                                         marginBottom: 2 }}>
                      <div style={{ color: '#d1d5db', fontWeight: 600, fontSize: 12 }}>{r.name || 'Unknown'}</div>
                      <div style={{ color: '#6b7280', fontSize: 11 }}>
                        {r.commodity || '—'} · {r.deposit_type || '—'} · {r.distance_km ? `${r.distance_km.toFixed(1)} km` : ''}
                      </div>
                    </div>
                  ))}
                </div>
              )}
              {historicalRecords.length === 0 && !historicalLoading && (
                <p style={{ color: '#4b5563', fontSize: 13 }}>
                  Click "Load MRDS Records" to retrieve USGS historical mineral occurrence data for this region.
                </p>
              )}
            </SectionCard>
            <SectionCard title="Applicable Data Sources" accent="#60a5fa">
              {(geo.applicable_data_sources || []).slice(0, 8).map((s, i) => (
                <div key={i} style={{ padding: '6px 0', borderBottom: '1px solid #1a1a1a' }}>
                  <div style={{ color: '#e5e7eb', fontWeight: 600, fontSize: 12 }}>{s.name}</div>
                  <div style={{ color: '#6b7280', fontSize: 11 }}>{s.provider} · {s.access_mechanism}</div>
                </div>
              ))}
              {!geo.applicable_data_sources?.length && (
                <p style={{ color: '#4b5563', fontSize: 13 }}>Run analysis to load applicable data sources.</p>
              )}
            </SectionCard>
          </div>
        );
      }

      case 'geophysics':
        return (
          <div>
            <SectionCard title="Structural / Geophysical Indicators">
              <InfoRow label="SAR Structure Index"   value={indicators.Structure?.toFixed(4) || '—'} mono />
              <InfoRow label="Lineament Density"     value={indicators.Lineament_Density?.toFixed(4) || '—'} mono />
              <InfoRow label="TRI (Terrain Roughness)" value={indicators.TRI?.toFixed(4) || '—'} mono />
              <InfoRow label="Topographic Position"  value={indicators.TPI_Ridge?.toFixed(4) || '—'} mono />
              <InfoRow label="Terrain Wetness (TWI)" value={indicators.TWI?.toFixed(4) || '—'} mono />
              <InfoRow label="Curvature"             value={indicators.Curvature?.toFixed(4) || '—'} mono />
              <InfoRow label="Aspect Northness"      value={indicators.Northness?.toFixed(4) || '—'} mono />
            </SectionCard>
            <SectionCard title="SAR Backscatter Map">
              {maps.M05_sar
                ? <MapThumbnail mapData={maps.M05_sar} label="Sentinel-1 SAR Structure" />
                : <p style={{ color: '#4b5563', fontSize: 13 }}>Generate maps to view SAR structural overlay.</p>
              }
            </SectionCard>
          </div>
        );

      case 'geochem':
        return (
          <div>
            <SectionCard title="Spectral / Geochemical Proxies">
              <InfoRow label="Iron Oxide Index"       value={indicators.Iron?.toFixed(4) || '—'} mono />
              <InfoRow label="Hydroxyl Index"         value={indicators.Hydroxyl?.toFixed(4) || '—'} mono />
              <InfoRow label="Silica Index"           value={indicators.Silica?.toFixed(4) || '—'} mono />
              <InfoRow label="ASTER Silica (TIR)"     value={indicators.ASTER_Silica_TIR?.toFixed(4) || '—'} mono />
              <InfoRow label="ASTER Carbonate (TIR)"  value={indicators.ASTER_Carbonate_TIR?.toFixed(4) || '—'} mono />
              <InfoRow label="ASTER Mafic (TIR)"      value={indicators.ASTER_Mafic_TIR?.toFixed(4) || '—'} mono />
              <InfoRow label="Thermal Anomaly"        value={indicators.Thermal_Anomaly?.toFixed(4) || '—'} mono />
            </SectionCard>
            <p style={{ color: '#4b5563', fontSize: 12, padding: '0 0 12px' }}>
              All values are satellite-derived spectral proxies (E0). Physical geochemical sampling has not been performed.
            </p>
          </div>
        );

      case 'targets': {
        const allTargets = p.targets || [];
        const highTargets = allTargets.filter(t => t.priority === 'HIGH');
        const medTargets  = allTargets.filter(t => t.priority === 'MEDIUM');
        const lowTargets  = allTargets.filter(t => t.priority === 'LOW');
        const priorityColor = { HIGH: '#f87171', MEDIUM: '#fbbf24', LOW: '#60a5fa' };
        return (
          <div>
            <SectionCard title="Exploration Targets">
              <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 14 }}>
                <button onClick={generateTargets}
                  disabled={generatingTargets || p.analysis_status !== 'complete'}
                  style={{ background: '#fbbf24', color: '#000', border: 'none', borderRadius: 6,
                           padding: '8px 14px', fontWeight: 700, cursor: 'pointer',
                           opacity: (generatingTargets || p.analysis_status !== 'complete') ? 0.6 : 1,
                           fontSize: 12 }}>
                  {generatingTargets
                    ? <><Loader2 size={12} style={{ display: 'inline', marginRight: 4 }} />Generating…</>
                    : <><Target size={12} style={{ display: 'inline', marginRight: 4 }} />Generate Targets</>}
                </button>
                {allTargets.length > 0 && (
                  <span style={{ color: '#9ca3af', fontSize: 12 }}>
                    {allTargets.length} targets — {highTargets.length} HIGH · {medTargets.length} MEDIUM · {lowTargets.length} LOW
                  </span>
                )}
                {p.analysis_status !== 'complete' && (
                  <span style={{ color: '#4b5563', fontSize: 12 }}>Run analysis first</span>
                )}
              </div>
              {allTargets.length === 0 && (
                <div style={{ color: '#4b5563', fontSize: 13, textAlign: 'center', padding: 20,
                              border: '1px dashed #2a2a2a', borderRadius: 8 }}>
                  No targets identified. Click "Generate Targets" after completing analysis.
                </div>
              )}
              {allTargets.map((t, i) => (
                <div key={t.id || i} style={{ padding: '12px 0', borderBottom: '1px solid #1a1a1a' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                    <span style={{ color: '#e5e7eb', fontWeight: 700, fontSize: 13 }}>
                      {t.id || `TGT-${String(i + 1).padStart(2, '0')}`}
                    </span>
                    <span style={{
                      background: (priorityColor[t.priority] || '#6b7280') + '22',
                      color: priorityColor[t.priority] || '#6b7280',
                      border: `1px solid ${priorityColor[t.priority] || '#6b7280'}44`,
                      borderRadius: 4, padding: '2px 8px', fontSize: 11, fontWeight: 700,
                    }}>{t.priority || '—'}</span>
                  </div>
                  <InfoRow label="Commodity"      value={t.commodity} />
                  <InfoRow label="Geological Setting" value={t.geological_setting} />
                  <InfoRow label="Evidence Class" value={t.evidence_quality || 'E0'} />
                  {t.centroid && (
                    <InfoRow label="Location"
                      value={`${t.centroid.lat?.toFixed(5)}, ${t.centroid.lng?.toFixed(5)}`} mono />
                  )}
                  {(t.supporting_observations || []).length > 0 && (
                    <div style={{ color: '#6b7280', fontSize: 11, marginTop: 4 }}>
                      Evidence: {t.supporting_observations.slice(0, 3).join(' · ')}
                    </div>
                  )}
                </div>
              ))}
            </SectionCard>
            <SectionCard title="Prospectivity Map">
              {maps.M07_prospectivity
                ? <MapThumbnail mapData={maps.M07_prospectivity} label="Prospectivity Heatmap" />
                : <p style={{ color: '#4b5563', fontSize: 13 }}>Generate maps to view target zones visually.</p>
              }
            </SectionCard>
          </div>
        );
      }

      case 'infra':
        return (
          <div>
            <SectionCard title="Infrastructure Assessment">
              <InfoRow label="Nearest Road"       value={indicators.Road_Distance_km !== undefined ? `${indicators.Road_Distance_km?.toFixed(1)} km` : '—'} />
              <InfoRow label="Nearest Airport"    value={indicators.Airport_Distance_km !== undefined ? `${indicators.Airport_Distance_km?.toFixed(0)} km` : '—'} />
              <InfoRow label="Power Infrastructure" value={indicators.Power_Grid === 1 ? 'Within 50 km' : indicators.Power_Grid === 0 ? 'Remote' : '—'} />
              <InfoRow label="Country"             value={geo.country_name} />
              {!lastScan && <p style={{ color: '#4b5563', fontSize: 13 }}>Run analysis to load infrastructure data.</p>}
            </SectionCard>
          </div>
        );

      case 'environment':
        return (
          <div>
            <SectionCard title="Land Cover & Environment">
              <InfoRow label="Dense Vegetation Fraction"  value={indicators.Dense_Vegetation_Fraction?.toFixed(3)} mono />
              <InfoRow label="Arid/Bare Fraction"         value={indicators.Arid_Bare_Fraction?.toFixed(3)} mono />
              <InfoRow label="Water Fraction"             value={indicators.Water_Fraction?.toFixed(3)} mono />
              <InfoRow label="Tree Cover Fraction (WC)"   value={indicators.WC_Tree_Fraction?.toFixed(3)} mono />
              <InfoRow label="Cropland Fraction (WC)"     value={indicators.WC_Cropland_Fraction?.toFixed(3)} mono />
              <InfoRow label="Urban Fraction (WC)"        value={indicators.WC_Urban_Fraction?.toFixed(3)} mono />
              <InfoRow label="Grassland Fraction (WC)"    value={indicators.WC_Grassland_Fraction?.toFixed(3)} mono />
            </SectionCard>
            <SectionCard title="Land Cover Map">
              {maps.M06_land_cover
                ? <MapThumbnail mapData={maps.M06_land_cover} label="ESA WorldCover v2" />
                : <p style={{ color: '#4b5563', fontSize: 13 }}>Generate maps to view land cover layer.</p>
              }
            </SectionCard>
            {(indicators.Dense_Vegetation_Fraction || 0) > 0.5 && (
              <div style={{ background: '#fbbf2411', border: '1px solid #fbbf2433', borderRadius: 8, padding: 12 }}>
                <AlertTriangle size={14} style={{ color: '#fbbf24', display: 'inline', marginRight: 6 }} />
                <span style={{ color: '#fbbf24', fontSize: 13 }}>
                  High vegetation fraction ({((indicators.Dense_Vegetation_Fraction || 0) * 100).toFixed(0)}%) —
                  elevated false-positive risk in tropical/woodland terrain. Field verification recommended.
                </span>
              </div>
            )}
          </div>
        );

      case 'planning':
        return (
          <div>
            <SectionCard title="Recommended Work Programme">
              {!lastScan && <p style={{ color: '#4b5563' }}>Run analysis to generate work programme recommendations.</p>}
              {lastScan && (
                <div>
                  <div style={{ padding: '8px 0', borderBottom: '1px solid #1a1a1a' }}>
                    <div style={{ color: '#34d399', fontWeight: 600, fontSize: 13 }}>Phase 1 — Desktop Study (E0)</div>
                    <div style={{ color: '#9ca3af', fontSize: 12 }}>✓ Complete — satellite analysis done. MCDA + ML rank scores available.</div>
                  </div>
                  <div style={{ padding: '8px 0', borderBottom: '1px solid #1a1a1a' }}>
                    <div style={{ color: '#fbbf24', fontWeight: 600, fontSize: 13 }}>Phase 2 — Geophysical Survey (E1)</div>
                    <div style={{ color: '#9ca3af', fontSize: 12 }}>Airborne magnetic/radiometric; ground IP if warranted by Phase 1 anomalies.</div>
                  </div>
                  <div style={{ padding: '8px 0', borderBottom: '1px solid #1a1a1a' }}>
                    <div style={{ color: '#60a5fa', fontWeight: 600, fontSize: 13 }}>Phase 3 — Geochemical Sampling (E2)</div>
                    <div style={{ color: '#9ca3af', fontSize: 12 }}>Stream sediment, soil sampling, rock chip sampling over anomaly zones.</div>
                  </div>
                  <div style={{ padding: '8px 0' }}>
                    <div style={{ color: '#a78bfa', fontWeight: 600, fontSize: 13 }}>Phase 4 — Drilling Programme (E3)</div>
                    <div style={{ color: '#9ca3af', fontSize: 12 }}>RC/diamond drilling to test priority targets from Phase 2–3.</div>
                  </div>
                </div>
              )}
            </SectionCard>
          </div>
        );

      case 'commercial':
        return (
          <div>
            <SectionCard title="Commercial Assessment">
              <InfoRow label="Primary Commodity" value={(p.commodities || [])[0] || '—'} />
              <InfoRow label="Deposit Type"       value={indicators.Deposit_Type || '—'} />
              {analysis.Depth_Estimate && <>
                <InfoRow label="Depth Estimate"     value={`${analysis.Depth_Estimate.Depth_m} m`} />
                <InfoRow label="Estimated Tonnes"   value={analysis.Depth_Estimate.Estimated_Tonnes} />
              </>}
              <p style={{ color: '#4b5563', fontSize: 12, marginTop: 12, lineHeight: 1.6 }}>
                Resource estimates require JORC 2012 / NI 43-101 compliant drilling and geological modelling.
                Satellite-derived estimates are for exploration targeting only and do not constitute a Mineral Resource.
              </p>
            </SectionCard>
          </div>
        );

      case 'evidence':
        return (
          <div>
            <SectionCard title="Evidence Classification">
              <div style={{ background: '#0a0a0a', borderRadius: 8, padding: 12, marginBottom: 12 }}>
                <div style={{ color: '#fbbf24', fontWeight: 700, fontSize: 15 }}>E0 — Remote Sensing</div>
                <div style={{ color: '#9ca3af', fontSize: 13, marginTop: 4 }}>
                  All data in this workspace is derived from satellite remote sensing.
                  No field data, geochemistry, geophysics, or drilling has been incorporated.
                </div>
              </div>
              <InfoRow label="Sentinel-2 SR"    value="✓ Optical spectral indices" />
              <InfoRow label="Sentinel-1 GRD"   value="✓ SAR structural index" />
              <InfoRow label="SRTM DEM"         value="✓ Terrain derivatives (TRI, TWI, Curvature, Aspect_N)" />
              <InfoRow label="Landsat-9 TIRS"   value="✓ Thermal anomaly" />
              <InfoRow label="ASTER GED"         value="✓ TIR silica/carbonate/mafic" />
              <InfoRow label="ESA WorldCover v2" value="✓ Land cover fractions" />
              <InfoRow label="MERIT Hydro"       value="✓ TWI, Drainage Density" />
            </SectionCard>
            <SectionCard title="Model Evidence">
              <InfoRow label="ML Model"           value="Ensemble_Top3 (LR + ExtraTrees + XGBoost)" />
              <InfoRow label="Training Data"       value="USGS MRDS global mine database (598 samples)" />
              <InfoRow label="CV ROC-AUC"          value="0.826 (Geographic LOCBO)" />
              <InfoRow label="Calibration Status"  value="UNCALIBRATED — rank scores only" />
              <InfoRow label="Promoted"            value="2026-12-17 (conditional)" />
            </SectionCard>
          </div>
        );

      case 'reports':
        return (
          <div>
            <SectionCard title="Generate Reports">
              <p style={{ color: '#9ca3af', fontSize: 13, marginBottom: 16 }}>
                Generate professional mining reports from the current project analysis.
                Reports require a completed analysis (run analysis first).
              </p>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                {[
                  { label: 'JORC 2012 Report',   path: '/jorc',   color: '#fbbf24', desc: 'Joint Ore Reserves Committee compliant reporting' },
                  { label: 'NI 43-101 Report',   path: '/ni43101', color: '#60a5fa', desc: 'Canadian National Instrument 43-101 Technical Report' },
                  { label: 'XELTIS STANDARD',    path: '/xeltis-standard', color: '#34d399', desc: '90-chapter E0–E5 evidence chain report' },
                  { label: 'GeoAI Analysis',      path: '/geo-ai',  color: '#a78bfa', desc: 'Interactive AI geological assistant' },
                ].map(r => (
                  <button key={r.path} onClick={() => navigate(r.path)}
                    style={{ background: '#0d0d0d', border: `1px solid ${r.color}44`, borderRadius: 8,
                             padding: 16, cursor: 'pointer', textAlign: 'left' }}>
                    <div style={{ color: r.color, fontWeight: 700, fontSize: 14 }}>{r.label}</div>
                    <div style={{ color: '#6b7280', fontSize: 12, marginTop: 4 }}>{r.desc}</div>
                  </button>
                ))}
              </div>
            </SectionCard>
            <SectionCard title="GIS Exports">
              {p.geometry ? (
                <div>
                  <button onClick={() => {
                    const blob = new Blob([JSON.stringify({ type: 'Feature', geometry: p.geometry,
                      properties: { name: p.name, commodities: p.commodities }}, null, 2)],
                      { type: 'application/json' });
                    const a = document.createElement('a');
                    a.href = URL.createObjectURL(blob);
                    a.download = `${p.name.replace(/\s+/g, '_')}.geojson`;
                    a.click();
                  }}
                    style={{ background: '#1a1a1a', color: '#34d399', border: '1px solid #34d39944',
                             borderRadius: 6, padding: '8px 16px', cursor: 'pointer', marginRight: 8 }}>
                    <Download size={13} style={{ display: 'inline', marginRight: 4 }} />
                    Export GeoJSON
                  </button>
                </div>
              ) : (
                <p style={{ color: '#4b5563', fontSize: 13 }}>No geometry to export.</p>
              )}
            </SectionCard>
          </div>
        );

      case 'geoai':
        return (
          <GeoAIPanel
            messages={geoaiMessages}
            input={geoaiInput}
            loading={geoaiLoading}
            onInputChange={setGeoaiInput}
            onSend={sendGeoAIMessage}
          />
        );

      default:
        return <div style={{ color: '#4b5563', padding: 20 }}>Section coming soon.</div>;
    }
  };

  // ── All maps panel ────────────────────────────────────────────────────────
  const renderAllMaps = () => {
    if (activeSection !== 'loc_geology' && activeSection !== 'prospect' && activeSection !== 'geophysics') return null;
    return null; // Maps are rendered inline per section
  };

  // ── Render ────────────────────────────────────────────────────────────────
  return (
    <div style={{ display: 'flex', height: '100vh', background: '#080808', color: '#e5e7eb',
                  fontFamily: 'Inter, system-ui, sans-serif', overflow: 'hidden' }}>
      <AppSidebar userInfo={userInfo} activePage="project-intelligence" />

      {/* ── Project list sidebar ── */}
      <div style={{ width: sidebarCollapsed ? 0 : 260, minWidth: sidebarCollapsed ? 0 : 260,
                    borderRight: '1px solid #1a1a1a', display: 'flex', flexDirection: 'column',
                    overflow: 'hidden', transition: 'width 0.2s ease' }}>
        {!sidebarCollapsed && (
          <>
            <div style={{ padding: '16px 16px 12px', borderBottom: '1px solid #1a1a1a',
                          display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ color: '#fbbf24', fontWeight: 700, fontSize: 13, letterSpacing: 1 }}>
                PROJECTS
              </span>
              <button onClick={() => setShowCreate(true)}
                style={{ background: '#fbbf24', color: '#000', border: 'none', borderRadius: 4,
                         padding: '4px 8px', cursor: 'pointer', fontSize: 12, fontWeight: 700 }}>
                <Plus size={12} style={{ display: 'inline' }} /> New
              </button>
            </div>
            <div style={{ flex: 1, overflowY: 'auto', padding: '8px 0' }}>
              {loading && <div style={{ padding: 20, color: '#4b5563', textAlign: 'center', fontSize: 13 }}>
                <Loader2 size={16} style={{ display: 'inline' }} /> Loading…
              </div>}
              {!loading && projects.length === 0 && (
                <div style={{ padding: 20, color: '#4b5563', fontSize: 13, textAlign: 'center' }}>
                  No projects yet.<br />
                  <button onClick={() => setShowCreate(true)}
                    style={{ background: 'none', border: 'none', color: '#fbbf24', cursor: 'pointer',
                             textDecoration: 'underline', fontSize: 13, marginTop: 8 }}>
                    Create your first project
                  </button>
                </div>
              )}
              {projects.map(proj => (
                <button key={proj.id} onClick={() => selectProject(proj.id)}
                  style={{ width: '100%', textAlign: 'left', padding: '10px 16px', background: 'none',
                           border: 'none', borderBottom: '1px solid #111', cursor: 'pointer',
                           background: activeProject?.id === proj.id ? '#fbbf2411' : 'transparent' }}>
                  <div style={{ color: activeProject?.id === proj.id ? '#fbbf24' : '#e5e7eb',
                                fontSize: 13, fontWeight: 600, marginBottom: 2 }}>{proj.name}</div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ color: '#4b5563', fontSize: 11 }}>
                      {proj.geo_context?.country_name || '—'}
                    </span>
                    <StatusBadge status={proj.analysis_status} />
                  </div>
                  {proj.area_km2 && (
                    <div style={{ color: '#374151', fontSize: 11, marginTop: 2 }}>
                      {proj.area_km2.toFixed(1)} km²
                    </div>
                  )}
                </button>
              ))}
            </div>
          </>
        )}
      </div>

      {/* ── Collapse toggle ── */}
      <button onClick={() => setSidebarCollapsed(c => !c)}
        style={{ position: 'absolute', left: sidebarCollapsed ? 56 : 316, top: '50%',
                 transform: 'translateY(-50%)', zIndex: 10,
                 background: '#1a1a1a', border: '1px solid #2a2a2a', borderRadius: 4,
                 color: '#6b7280', cursor: 'pointer', padding: '4px 2px' }}>
        {sidebarCollapsed ? <ChevronRight size={14} /> : <ChevronLeft size={14} />}
      </button>

      {/* ── Main workspace ── */}
      <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>

        {/* Top bar */}
        <div style={{ padding: '12px 20px', borderBottom: '1px solid #1a1a1a',
                      display: 'flex', alignItems: 'center', gap: 12, flexShrink: 0 }}>
          <FolderOpen size={18} color="#fbbf24" />
          <span style={{ color: '#fbbf24', fontWeight: 700, fontSize: 15 }}>
            {p ? p.name : 'Project Intelligence'}
          </span>
          {p && <StatusBadge status={p.analysis_status} />}
          {p?.area_km2 && (
            <span style={{ color: '#4b5563', fontSize: 12 }}>
              {p.area_km2.toFixed(2)} km²
            </span>
          )}
          {p?.geo_context?.country_name && (
            <span style={{ color: '#4b5563', fontSize: 12 }}>
              {p.geo_context.country_name}
            </span>
          )}
          <div style={{ flex: 1 }} />
          {p && (
            <button onClick={() => loadProjects(userInfo?.token)}
              style={{ background: 'none', border: 'none', color: '#6b7280', cursor: 'pointer' }}>
              <RefreshCw size={14} />
            </button>
          )}
        </div>

        {/* Body */}
        <div style={{ flex: 1, display: 'flex', overflow: 'hidden' }}>

          {/* Create project modal */}
          {showCreate && (
            <div style={{ position: 'fixed', inset: 0, background: '#000000cc', zIndex: 100,
                          display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
              <div style={{ background: '#0d0d0d', border: '1px solid #2a2a2a', borderRadius: 12,
                            padding: 28, maxWidth: 580, width: '90%', maxHeight: '90vh', overflowY: 'auto' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 20 }}>
                  <h2 style={{ color: '#fbbf24', fontWeight: 700, fontSize: 18 }}>New Project</h2>
                  <button onClick={() => setShowCreate(false)}
                    style={{ background: 'none', border: 'none', color: '#6b7280', cursor: 'pointer' }}>
                    <XIcon size={18} />
                  </button>
                </div>
                <CreateProjectForm onCreated={handleProjectCreated} onCancel={() => setShowCreate(false)} />
              </div>
            </div>
          )}

          {/* No project selected */}
          {!p && !showCreate && (
            <div style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center',
                          justifyContent: 'center', gap: 16 }}>
              <Globe size={48} color="#1f1f1f" />
              <p style={{ color: '#4b5563', fontSize: 15, textAlign: 'center', maxWidth: 320 }}>
                Select a project from the list, or create a new one to begin your exploration intelligence workspace.
              </p>
              <button onClick={() => setShowCreate(true)}
                style={{ background: '#fbbf24', color: '#000', border: 'none', borderRadius: 8,
                         padding: '12px 24px', fontWeight: 700, cursor: 'pointer', fontSize: 15 }}>
                <Plus size={16} style={{ display: 'inline', marginRight: 6 }} />
                Create New Project
              </button>
            </div>
          )}

          {/* Section tabs + content */}
          {p && (
            <>
              {/* Section tabs */}
              <div style={{ width: 200, borderRight: '1px solid #1a1a1a', overflowY: 'auto',
                            flexShrink: 0, padding: '8px 0' }}>
                {SECTIONS.map(s => (
                  <button key={s.id} onClick={() => setActiveSection(s.id)}
                    style={{ width: '100%', textAlign: 'left', padding: '9px 14px', background: 'none',
                             border: 'none', borderLeft: `2px solid ${activeSection === s.id ? '#fbbf24' : 'transparent'}`,
                             cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 8,
                             background: activeSection === s.id ? '#fbbf2411' : 'transparent' }}>
                    <span style={{ color: activeSection === s.id ? '#fbbf24' : '#4b5563' }}>{s.icon}</span>
                    <span style={{ color: activeSection === s.id ? '#fbbf24' : '#6b7280', fontSize: 12 }}>
                      {s.label}
                    </span>
                  </button>
                ))}
              </div>

              {/* Section content */}
              <div style={{ flex: 1, overflowY: 'auto', padding: 20 }}>
                <h2 style={{ color: '#9ca3af', fontSize: 12, fontWeight: 700, letterSpacing: 1,
                              textTransform: 'uppercase', marginBottom: 16 }}>
                  {SECTIONS.find(s => s.id === activeSection)?.label}
                </h2>
                {renderSection()}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
