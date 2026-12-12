import React, { useState, useEffect, useCallback } from 'react';
import { Link } from 'react-router-dom';
import {
  MapPin, Navigation, Clipboard, CheckCircle, Clock, AlertCircle,
  XCircle, Upload, Wifi, WifiOff, ChevronDown, ChevronUp, ArrowUpDown,
  Layers, Camera, FileText, Send, Download, Plus, RefreshCw
} from 'lucide-react';
import AppSidebar from '../components/AppSidebar';

const API_BASE = import.meta.env.VITE_API_URL || 'https://nova7-backend-382117221028.us-central1.run.app';

const WORKFLOW_STAGES = [
  { id: 'remote_assessment',  label: 'Remote Assessment',   icon: Layers },
  { id: 'waypoint_planning',  label: 'Waypoint Planning',   icon: MapPin },
  { id: 'field_observation',  label: 'Field Observation',   icon: Clipboard },
  { id: 'sample_collection',  label: 'Sample Collection',   icon: CheckCircle },
  { id: 'lab_submission',     label: 'Lab Submission',       icon: Send },
  { id: 'report_generation',  label: 'Report Generation',   icon: FileText },
];

const OBS_TYPES = [
  { value: 'rock',          label: 'Rock' },
  { value: 'soil',          label: 'Soil' },
  { value: 'channel',       label: 'Channel' },
  { value: 'trench',        label: 'Trench' },
  { value: 'pan_concentrate',label: 'Pan Concentrate' },
  { value: 'grab',          label: 'Grab' },
  { value: 'chip',          label: 'Chip' },
  { value: 'channel_chip',  label: 'Channel Chip' },
];

const OBS_FIELDS = {
  rock:            ['weathering', 'hardness', 'color', 'mineralogy', 'fracture_density'],
  soil:            ['horizon', 'color', 'texture', 'ph', 'moisture'],
  channel:         ['width_m', 'length_m', 'depth_m', 'sample_interval_m'],
  trench:          ['width_m', 'depth_m', 'length_m', 'bearing_deg'],
  pan_concentrate: ['pan_weight_g', 'concentrate_weight_g', 'gold_specks'],
  grab:            ['weight_g', 'alteration'],
  chip:            ['interval_m', 'bearing_deg', 'weight_g'],
  channel_chip:    ['channel_width_m', 'interval_m', 'weight_g'],
};

function haversineKm(lat1, lng1, lat2, lng2) {
  const R = 6371;
  const dLat = ((lat2 - lat1) * Math.PI) / 180;
  const dLng = ((lng2 - lng1) * Math.PI) / 180;
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos((lat1 * Math.PI) / 180) *
      Math.cos((lat2 * Math.PI) / 180) *
      Math.sin(dLng / 2) ** 2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function StageBar({ stages, currentStage }) {
  const stageIds = stages.map(s => s.id);
  const currentIdx = stageIds.indexOf(currentStage);
  return (
    <div className="flex items-center gap-0 overflow-x-auto pb-2">
      {stages.map((stage, i) => {
        const Icon = stage.icon;
        const status =
          i < currentIdx ? 'complete' :
          i === currentIdx ? 'in-progress' :
          'not-started';
        const colors = {
          complete:    'bg-emerald-500 text-white border-emerald-500',
          'in-progress': 'bg-yellow-400 text-black border-yellow-400',
          'not-started': 'bg-gray-800 text-gray-500 border-gray-700',
        };
        return (
          <React.Fragment key={stage.id}>
            <div className={`flex flex-col items-center px-3 py-2 rounded-lg border ${colors[status]} shrink-0`} style={{ minWidth: 90 }}>
              <Icon size={15} />
              <span className="text-[10px] font-semibold mt-1 text-center leading-tight">{stage.label}</span>
            </div>
            {i < stages.length - 1 && (
              <div className={`h-0.5 w-4 shrink-0 ${i < currentIdx ? 'bg-emerald-500' : 'bg-gray-700'}`} />
            )}
          </React.Fragment>
        );
      })}
    </div>
  );
}

export default function FieldIntelligence() {
  const [projectId, setProjectId]       = useState('');
  const [inputId, setInputId]           = useState('');
  const [currentStage, setCurrentStage] = useState('remote_assessment');
  const [waypoints, setWaypoints]       = useState([]);
  const [observations, setObservations] = useState([]);
  const [activeWaypoint, setActiveWaypoint] = useState(null);
  const [navInfo, setNavInfo]           = useState(null);
  const [userPos, setUserPos]           = useState(null);
  const [isOnline, setIsOnline]         = useState(navigator.onLine);
  const [loading, setLoading]           = useState(false);
  const [error, setError]               = useState('');
  const [showObsForm, setShowObsForm]   = useState(false);
  const [waypointsSortedByDist, setWaypointsSortedByDist] = useState(false);

  // Observation form state
  const [obsType, setObsType]       = useState('rock');
  const [obsFields, setObsFields]   = useState({});
  const [obsGps, setObsGps]         = useState({ lat: '', lng: '' });
  const [obsGpsAuto, setObsGpsAuto] = useState(false);
  const [obsNotes, setObsNotes]     = useState('');
  const [obsPhotos, setObsPhotos]   = useState([]);
  const [obsSubmitting, setObsSubmitting] = useState(false);
  const [obsError, setObsError]     = useState('');
  const [obsSuccess, setObsSuccess] = useState('');

  // Online/offline listener
  useEffect(() => {
    const on  = () => setIsOnline(true);
    const off = () => setIsOnline(false);
    window.addEventListener('online', on);
    window.addEventListener('offline', off);
    return () => { window.removeEventListener('online', on); window.removeEventListener('offline', off); };
  }, []);

  // GPS watch
  useEffect(() => {
    if (!navigator.geolocation) return;
    const id = navigator.geolocation.watchPosition(
      pos => setUserPos({ lat: pos.coords.latitude, lng: pos.coords.longitude }),
      () => {},
      { enableHighAccuracy: true }
    );
    return () => navigator.geolocation.clearWatch(id);
  }, []);

  // Auto-fill GPS in obs form
  const autoFillGps = useCallback(() => {
    if (!navigator.geolocation) { setObsError('Geolocation not supported'); return; }
    setObsGpsAuto(true);
    navigator.geolocation.getCurrentPosition(
      pos => {
        setObsGps({ lat: pos.coords.latitude.toFixed(6), lng: pos.coords.longitude.toFixed(6) });
        setObsGpsAuto(false);
      },
      err => { setObsError('GPS error: ' + err.message); setObsGpsAuto(false); }
    );
  }, []);

  const loadProject = async () => {
    if (!inputId.trim()) return;
    setLoading(true); setError('');
    try {
      const [wpRes, obsRes] = await Promise.all([
        fetch(`${API_BASE}/api/field/waypoints/${inputId.trim()}`),
        fetch(`${API_BASE}/api/field/observations/${inputId.trim()}`),
      ]);
      const wpData  = wpRes.ok  ? await wpRes.json()  : { waypoints: [] };
      const obsData = obsRes.ok ? await obsRes.json() : { observations: [] };
      setProjectId(inputId.trim());
      setWaypoints(wpData.waypoints || []);
      setObservations(obsData.observations || []);
      setCurrentStage(wpData.workflow_stage || 'waypoint_planning');
    } catch (e) {
      setError('Failed to load project: ' + e.message);
    } finally {
      setLoading(false);
    }
  };

  const downloadOfflinePackage = async () => {
    if (!projectId) return;
    try {
      const res = await fetch(`${API_BASE}/api/field/offline-package/${projectId}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = `offline_${projectId}.zip`; a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError('Download failed: ' + e.message);
    }
  };

  const loadNavigation = async (waypointId) => {
    if (!projectId) return;
    try {
      const res = await fetch(`${API_BASE}/api/field/nav/${projectId}/${waypointId}`);
      if (res.ok) setNavInfo(await res.json());
    } catch {}
  };

  const sortedWaypoints = () => {
    if (!waypointsSortedByDist || !userPos) return waypoints;
    return [...waypoints].sort((a, b) => {
      const da = haversineKm(userPos.lat, userPos.lng, a.lat, a.lng);
      const db = haversineKm(userPos.lat, userPos.lng, b.lat, b.lng);
      return da - db;
    });
  };

  const submitObservation = async () => {
    setObsError(''); setObsSuccess('');
    // Mandatory: GPS must be captured
    if (!obsGps.lat || !obsGps.lng) {
      setObsError('GPS coordinates are required. Click "Auto-fill GPS" before submitting.');
      return;
    }
    setObsSubmitting(true);
    try {
      const formData = new FormData();
      formData.append('project_id', projectId);
      if (activeWaypoint?.id) formData.append('waypoint_id', activeWaypoint.id);
      formData.append('observation_type', obsType);
      formData.append('lat', obsGps.lat);
      formData.append('lng', obsGps.lng);
      formData.append('notes', obsNotes);
      formData.append('fields', JSON.stringify(obsFields));
      obsPhotos.forEach(f => formData.append('photos', f));

      const res = await fetch(`${API_BASE}/api/field/observation`, { method: 'POST', body: formData });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || `HTTP ${res.status}`);
      }
      setObsSuccess('Observation submitted successfully.');
      setObsFields({}); setObsNotes(''); setObsPhotos([]); setObsGps({ lat: '', lng: '' });
      // Refresh observations
      const obsRes = await fetch(`${API_BASE}/api/field/observations/${projectId}`);
      if (obsRes.ok) { const d = await obsRes.json(); setObservations(d.observations || []); }
    } catch (e) {
      setObsError(e.message);
    } finally {
      setObsSubmitting(false);
    }
  };

  const googleMapsUrl = (lat, lng) =>
    `https://www.google.com/maps/dir/?api=1&destination=${lat},${lng}&travelmode=walking`;

  return (
    <div className="flex h-screen bg-black text-white overflow-hidden">
      <AppSidebar active="field" />

      <div className="flex-1 flex flex-col lg:ml-64 overflow-hidden">
        {/* Top bar */}
        <div className="shrink-0 px-4 pt-16 pb-3 lg:pt-4 border-b border-white/10 bg-gray-950">
          <div className="flex items-center justify-between gap-3 flex-wrap">
            <div>
              <h1 className="text-lg font-bold text-yellow-400">Field Intelligence</h1>
              <p className="text-xs text-gray-400">Guided exploration workflow</p>
            </div>
            <div className="flex items-center gap-2">
              {isOnline
                ? <span className="flex items-center gap-1 text-xs text-emerald-400"><Wifi size={13} /> Online</span>
                : <span className="flex items-center gap-1 text-xs text-red-400 bg-red-900/30 px-2 py-1 rounded-full"><WifiOff size={13} /> OFFLINE MODE — data will sync when connected</span>
              }
            </div>
          </div>

          {/* Project selector */}
          <div className="mt-3 flex gap-2 flex-wrap">
            <input
              className="flex-1 min-w-0 bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-yellow-400"
              placeholder="Enter Project ID…"
              value={inputId}
              onChange={e => setInputId(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && loadProject()}
            />
            <button
              onClick={loadProject}
              className="bg-yellow-400 text-black font-bold px-4 py-2 rounded-lg text-sm hover:bg-yellow-300 transition-colors"
              disabled={loading}
            >
              {loading ? <RefreshCw size={14} className="animate-spin" /> : 'Load'}
            </button>
            {projectId && (
              <button
                onClick={downloadOfflinePackage}
                className="flex items-center gap-1 bg-gray-800 hover:bg-gray-700 text-gray-300 px-3 py-2 rounded-lg text-sm transition-colors"
                title="Download offline package"
              >
                <Download size={14} /> Offline
              </button>
            )}
          </div>
          {error && <p className="mt-2 text-xs text-red-400">{error}</p>}
        </div>

        {projectId ? (
          <div className="flex-1 flex flex-col lg:flex-row overflow-hidden">
            {/* ── LEFT PANEL ── */}
            <div className="lg:w-96 shrink-0 flex flex-col border-r border-white/10 overflow-y-auto bg-gray-950">
              <div className="p-4 border-b border-white/10">
                <p className="text-xs text-gray-400 mb-2 font-semibold uppercase tracking-widest">Workflow</p>
                <StageBar stages={WORKFLOW_STAGES} currentStage={currentStage} />
              </div>

              {/* Current task card */}
              {activeWaypoint ? (
                <div className="p-4 border-b border-white/10">
                  <p className="text-xs text-gray-400 mb-2 font-semibold uppercase tracking-widest">Current Task</p>
                  <div className="bg-gray-900 rounded-xl p-4 space-y-3">
                    <p className="text-white font-bold">{activeWaypoint.name || 'Waypoint'}</p>
                    <div className="flex items-center gap-2 text-sm text-gray-300">
                      <MapPin size={13} className="text-yellow-400" />
                      <span>lat: {activeWaypoint.lat?.toFixed(5)}, lng: {activeWaypoint.lng?.toFixed(5)}</span>
                      <a
                        href={googleMapsUrl(activeWaypoint.lat, activeWaypoint.lng)}
                        target="_blank" rel="noopener noreferrer"
                        className="ml-auto flex items-center gap-1 text-xs bg-yellow-400 text-black font-bold px-2 py-1 rounded-lg hover:bg-yellow-300 transition-colors"
                      >
                        <Navigation size={11} /> Navigate
                      </a>
                    </div>
                    {activeWaypoint.equipment && (
                      <div>
                        <p className="text-[10px] text-gray-500 uppercase tracking-wider mb-1">Equipment</p>
                        <p className="text-xs text-gray-300">{activeWaypoint.equipment}</p>
                      </div>
                    )}
                    {activeWaypoint.method && (
                      <div>
                        <p className="text-[10px] text-gray-500 uppercase tracking-wider mb-1">Method</p>
                        <ol className="list-decimal list-inside space-y-1">
                          {(Array.isArray(activeWaypoint.method) ? activeWaypoint.method : [activeWaypoint.method]).map((s, i) => (
                            <li key={i} className="text-xs text-gray-300">{s}</li>
                          ))}
                        </ol>
                      </div>
                    )}
                    {activeWaypoint.acceptance_criteria && (
                      <div>
                        <p className="text-[10px] text-gray-500 uppercase tracking-wider mb-1">Acceptance Criteria</p>
                        <p className="text-xs text-gray-300">{activeWaypoint.acceptance_criteria}</p>
                      </div>
                    )}
                    {navInfo && (
                      <div className="text-xs text-gray-400 flex gap-3">
                        <span>Bearing: <span className="text-white font-bold">{navInfo.bearing_deg?.toFixed(0)}°</span></span>
                        <span>Distance: <span className="text-white font-bold">{navInfo.distance_km?.toFixed(2)} km</span></span>
                      </div>
                    )}
                    <div className="flex gap-2 pt-1">
                      <button
                        onClick={() => { setShowObsForm(true); setObsError(''); setObsSuccess(''); }}
                        className="flex-1 bg-yellow-400 text-black font-bold py-2 rounded-lg text-xs hover:bg-yellow-300 transition-colors"
                      >
                        Record Observation
                      </button>
                      <button
                        onClick={() => { setActiveWaypoint(null); setNavInfo(null); setShowObsForm(false); }}
                        className="bg-gray-800 text-gray-400 hover:text-white px-3 rounded-lg text-xs transition-colors"
                      >
                        Clear
                      </button>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="p-4 border-b border-white/10">
                  <div className="bg-gray-900 rounded-xl p-4 text-center text-gray-500 text-sm">
                    Select a waypoint to begin the current task
                  </div>
                </div>
              )}

              {/* Waypoints list */}
              <div className="p-4 flex-1">
                <div className="flex items-center justify-between mb-2">
                  <p className="text-xs text-gray-400 font-semibold uppercase tracking-widest">
                    Waypoints ({waypoints.length})
                  </p>
                  <button
                    onClick={() => setWaypointsSortedByDist(v => !v)}
                    className={`flex items-center gap-1 text-xs px-2 py-1 rounded-lg transition-colors ${waypointsSortedByDist ? 'bg-yellow-400/20 text-yellow-400' : 'bg-gray-800 text-gray-400 hover:text-white'}`}
                  >
                    <ArrowUpDown size={11} /> By Distance
                  </button>
                </div>
                <div className="space-y-2">
                  {sortedWaypoints().map(wp => {
                    const dist = userPos ? haversineKm(userPos.lat, userPos.lng, wp.lat, wp.lng) : null;
                    return (
                      <button
                        key={wp.id || wp.name}
                        onClick={() => { setActiveWaypoint(wp); loadNavigation(wp.id); setShowObsForm(false); }}
                        className={`w-full text-left p-3 rounded-xl border transition-all ${activeWaypoint?.id === wp.id ? 'border-yellow-400 bg-yellow-400/10' : 'border-gray-800 bg-gray-900 hover:border-gray-600'}`}
                      >
                        <div className="flex items-center justify-between">
                          <span className="text-sm font-medium text-white truncate">{wp.name || wp.id}</span>
                          {dist !== null && <span className="text-xs text-gray-500 ml-2 shrink-0">{dist.toFixed(1)} km</span>}
                        </div>
                        <span className="text-[10px] text-gray-500">
                          {wp.lat?.toFixed(5)}, {wp.lng?.toFixed(5)}
                        </span>
                        {wp.status && (
                          <span className={`ml-2 text-[10px] font-bold px-1.5 py-0.5 rounded ${wp.status === 'complete' ? 'bg-emerald-500/20 text-emerald-400' : wp.status === 'in-progress' ? 'bg-yellow-400/20 text-yellow-400' : 'bg-gray-700 text-gray-400'}`}>
                            {wp.status}
                          </span>
                        )}
                      </button>
                    );
                  })}
                  {waypoints.length === 0 && (
                    <p className="text-xs text-gray-600 text-center py-4">No waypoints loaded</p>
                  )}
                </div>
              </div>

              {/* Observations summary */}
              <div className="p-4 border-t border-white/10">
                <p className="text-xs text-gray-400 font-semibold uppercase tracking-widest mb-2">
                  Observations ({observations.length})
                </p>
                <div className="space-y-1 max-h-32 overflow-y-auto">
                  {observations.slice(0, 10).map((obs, i) => (
                    <div key={obs.id || i} className="flex items-center gap-2 text-xs text-gray-300">
                      <CheckCircle size={11} className="text-emerald-400 shrink-0" />
                      <span className="truncate">{obs.observation_type || obs.type} — {obs.sample_id || obs.id}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* ── RIGHT PANEL ── */}
            <div className="flex-1 overflow-y-auto p-4 bg-gray-950">
              {showObsForm && activeWaypoint ? (
                <div className="max-w-2xl mx-auto">
                  <div className="flex items-center justify-between mb-4">
                    <h2 className="text-base font-bold text-white">Observation Form</h2>
                    <button onClick={() => setShowObsForm(false)} className="text-gray-400 hover:text-white">
                      <XCircle size={20} />
                    </button>
                  </div>

                  {obsSuccess && (
                    <div className="mb-4 p-3 bg-emerald-900/30 border border-emerald-500/30 rounded-lg text-emerald-400 text-sm">
                      {obsSuccess}
                    </div>
                  )}
                  {obsError && (
                    <div className="mb-4 p-3 bg-red-900/30 border border-red-500/30 rounded-lg text-red-400 text-sm flex items-start gap-2">
                      <AlertCircle size={15} className="mt-0.5 shrink-0" /> {obsError}
                    </div>
                  )}

                  <div className="space-y-4">
                    {/* Observation type */}
                    <div>
                      <label className="block text-xs text-gray-400 mb-1 uppercase tracking-wider">Observation Type</label>
                      <select
                        value={obsType}
                        onChange={e => { setObsType(e.target.value); setObsFields({}); }}
                        className="w-full bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-yellow-400"
                      >
                        {OBS_TYPES.map(t => <option key={t.value} value={t.value}>{t.label}</option>)}
                      </select>
                    </div>

                    {/* Dynamic measurement fields */}
                    {(OBS_FIELDS[obsType] || []).length > 0 && (
                      <div>
                        <label className="block text-xs text-gray-400 mb-2 uppercase tracking-wider">Measurements</label>
                        <div className="grid grid-cols-2 gap-3">
                          {(OBS_FIELDS[obsType] || []).map(field => (
                            <div key={field}>
                              <label className="block text-[10px] text-gray-500 mb-1 capitalize">{field.replace(/_/g, ' ')}</label>
                              <input
                                type="text"
                                value={obsFields[field] || ''}
                                onChange={e => setObsFields(f => ({ ...f, [field]: e.target.value }))}
                                className="w-full bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-yellow-400"
                                placeholder={field.replace(/_/g, ' ')}
                              />
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* GPS */}
                    <div>
                      <label className="block text-xs text-gray-400 mb-1 uppercase tracking-wider">
                        GPS Coordinates <span className="text-red-400">*</span>
                      </label>
                      <div className="flex gap-2">
                        <input
                          type="text"
                          value={obsGps.lat}
                          onChange={e => setObsGps(g => ({ ...g, lat: e.target.value }))}
                          placeholder="Latitude"
                          className="flex-1 bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-yellow-400"
                        />
                        <input
                          type="text"
                          value={obsGps.lng}
                          onChange={e => setObsGps(g => ({ ...g, lng: e.target.value }))}
                          placeholder="Longitude"
                          className="flex-1 bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-yellow-400"
                        />
                        <button
                          onClick={autoFillGps}
                          disabled={obsGpsAuto}
                          className="bg-yellow-400 text-black font-bold px-3 py-2 rounded-lg text-xs hover:bg-yellow-300 transition-colors disabled:opacity-50 shrink-0"
                        >
                          {obsGpsAuto ? <RefreshCw size={13} className="animate-spin" /> : 'Auto-fill GPS'}
                        </button>
                      </div>
                      {!obsGps.lat && <p className="text-[10px] text-red-400 mt-1">GPS is required before submission</p>}
                    </div>

                    {/* Photos */}
                    <div>
                      <label className="block text-xs text-gray-400 mb-1 uppercase tracking-wider">Photos</label>
                      <label className="flex items-center gap-2 cursor-pointer bg-gray-900 border border-dashed border-gray-600 hover:border-yellow-400 rounded-lg p-3 transition-colors">
                        <Camera size={16} className="text-gray-400" />
                        <span className="text-sm text-gray-400">
                          {obsPhotos.length > 0 ? `${obsPhotos.length} file(s) selected` : 'Upload photos (multiple)'}
                        </span>
                        <input
                          type="file" multiple accept="image/*" className="hidden"
                          onChange={e => setObsPhotos(Array.from(e.target.files))}
                        />
                      </label>
                    </div>

                    {/* Notes */}
                    <div>
                      <label className="block text-xs text-gray-400 mb-1 uppercase tracking-wider">Field Notes</label>
                      <textarea
                        rows={4}
                        value={obsNotes}
                        onChange={e => setObsNotes(e.target.value)}
                        className="w-full bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-yellow-400 resize-none"
                        placeholder="Describe what you observe…"
                      />
                    </div>

                    <button
                      onClick={submitObservation}
                      disabled={obsSubmitting}
                      className="w-full bg-yellow-400 text-black font-bold py-3 rounded-xl text-sm hover:bg-yellow-300 transition-colors disabled:opacity-50 flex items-center justify-center gap-2"
                    >
                      {obsSubmitting ? <RefreshCw size={14} className="animate-spin" /> : <Send size={14} />}
                      Submit Observation
                    </button>
                  </div>
                </div>
              ) : (
                <div className="max-w-2xl mx-auto">
                  <div className="bg-gray-900 rounded-2xl p-6 text-center space-y-4">
                    <div className="w-16 h-16 rounded-full bg-yellow-400/10 flex items-center justify-center mx-auto">
                      <MapPin size={28} className="text-yellow-400" />
                    </div>
                    <h2 className="text-white font-bold text-lg">
                      {projectId ? 'Select a waypoint to begin' : 'Load a project to start'}
                    </h2>
                    <p className="text-gray-500 text-sm">
                      {projectId
                        ? 'Choose a waypoint from the list on the left. The current task card will show equipment, method, and acceptance criteria.'
                        : 'Enter a Project ID above and click Load to fetch waypoints and observations for this site.'}
                    </p>
                    {userPos && (
                      <p className="text-xs text-emerald-400">
                        GPS: {userPos.lat.toFixed(6)}, {userPos.lng.toFixed(6)}
                      </p>
                    )}
                  </div>

                  {/* Observations table */}
                  {observations.length > 0 && (
                    <div className="mt-6">
                      <h3 className="text-sm font-bold text-white mb-3">Recorded Observations</h3>
                      <div className="overflow-x-auto rounded-xl border border-white/10">
                        <table className="w-full text-xs">
                          <thead className="bg-gray-900">
                            <tr>
                              {['ID', 'Type', 'Lat', 'Lng', 'Date'].map(h => (
                                <th key={h} className="px-3 py-2 text-left text-gray-400 font-semibold">{h}</th>
                              ))}
                            </tr>
                          </thead>
                          <tbody>
                            {observations.map((obs, i) => (
                              <tr key={obs.id || i} className="border-t border-white/5 hover:bg-white/5">
                                <td className="px-3 py-2 text-gray-300 font-mono">{(obs.sample_id || obs.id || '—').toString().slice(0, 10)}</td>
                                <td className="px-3 py-2 text-white capitalize">{obs.observation_type || obs.type}</td>
                                <td className="px-3 py-2 text-gray-300">{obs.lat?.toFixed ? obs.lat.toFixed(5) : obs.lat || '—'}</td>
                                <td className="px-3 py-2 text-gray-300">{obs.lng?.toFixed ? obs.lng.toFixed(5) : obs.lng || '—'}</td>
                                <td className="px-3 py-2 text-gray-500">{obs.created_at ? new Date(obs.created_at).toLocaleDateString() : '—'}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        ) : (
          <div className="flex-1 flex items-center justify-center">
            <div className="text-center space-y-4 max-w-sm px-4">
              <div className="w-20 h-20 rounded-full bg-yellow-400/10 flex items-center justify-center mx-auto">
                <Clipboard size={32} className="text-yellow-400" />
              </div>
              <h2 className="text-white font-bold text-xl">Field Intelligence</h2>
              <p className="text-gray-500 text-sm">
                Enter a Project ID above to load waypoints, observations, and begin guided field work.
              </p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
