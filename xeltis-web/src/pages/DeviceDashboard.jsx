import React, { useState, useEffect, useRef } from 'react';
import {
  Bluetooth, Usb, Radio, Network, Server, CheckCircle, AlertCircle, XCircle,
  RefreshCw, Upload, Send, Activity, Thermometer, Droplets, Zap, Wind,
  FlaskConical, ChevronDown, ChevronUp
} from 'lucide-react';
import AppSidebar from '../components/AppSidebar';

const API_BASE = import.meta.env.VITE_API_URL || 'https://nova7-backend-382117221028.us-central1.run.app';

const ADAPTER_META = {
  ble:    { label: 'BLE (Bluetooth LE)',   Icon: Bluetooth },
  serial: { label: 'Serial / USB',         Icon: Usb },
  mqtt:   { label: 'MQTT Broker',          Icon: Radio },
  opcua:  { label: 'OPC-UA',              Icon: Network },
  modbus: { label: 'Modbus TCP/RTU',      Icon: Server },
};

const SENSOR_ICONS = {
  ph:           Droplets,
  temperature:  Thermometer,
  conductivity: Zap,
  do:           Wind,
  flow_rate:    Activity,
};

function StatusBadge({ status }) {
  if (status === 'available' || status === 'connected') {
    return <span className="flex items-center gap-1 text-xs text-emerald-400"><CheckCircle size={12} /> Available</span>;
  }
  if (status === 'unavailable' || status === 'error') {
    return <span className="flex items-center gap-1 text-xs text-red-400"><XCircle size={12} /> Unavailable</span>;
  }
  return <span className="flex items-center gap-1 text-xs text-gray-500"><AlertCircle size={12} /> Not configured</span>;
}

function ValidationBadge({ valid }) {
  if (valid === true)  return <span className="text-[10px] font-bold bg-emerald-500/20 text-emerald-400 px-1.5 py-0.5 rounded">PASS</span>;
  if (valid === false) return <span className="text-[10px] font-bold bg-red-500/20 text-red-400 px-1.5 py-0.5 rounded">FAIL</span>;
  return <span className="text-[10px] font-bold bg-gray-700/50 text-gray-500 px-1.5 py-0.5 rounded">—</span>;
}

function ReadingCard({ sensor }) {
  const SensorIcon = SENSOR_ICONS[sensor.sensor_type?.toLowerCase()] || Activity;
  const isOld = sensor.timestamp && (Date.now() - new Date(sensor.timestamp).getTime()) > 60_000;
  return (
    <div className={`bg-gray-900 rounded-xl p-4 border ${isOld ? 'border-gray-700' : 'border-white/10'} hover:border-white/20 transition-colors`}>
      <div className="flex items-center justify-between mb-2">
        <div className="flex items-center gap-2">
          <SensorIcon size={16} className="text-yellow-400" />
          <span className="text-xs font-semibold text-gray-300 uppercase tracking-wide">{sensor.sensor_type}</span>
        </div>
        <ValidationBadge valid={sensor.valid} />
      </div>
      <div className="flex items-baseline gap-1">
        <span className="text-2xl font-black text-white">{sensor.value ?? '—'}</span>
        <span className="text-sm text-gray-400">{sensor.unit || ''}</span>
      </div>
      <div className="mt-2 flex items-center justify-between">
        <span className="text-[10px] text-gray-600 font-mono">{sensor.device_id || '—'}</span>
        <span className="text-[10px] text-gray-600">{sensor.timestamp ? new Date(sensor.timestamp).toLocaleTimeString() : '—'}</span>
      </div>
    </div>
  );
}

export default function DeviceDashboard() {
  const [adapters, setAdapters]       = useState({});
  const [readings, setReadings]       = useState([]);
  const [qaqcResult, setQaqcResult]   = useState(null);
  const [loadingAdapters, setLoadingAdapters] = useState(false);
  const [labUploading, setLabUploading]       = useState(false);
  const [labFile, setLabFile]                 = useState(null);
  const [manualForm, setManualForm]           = useState({ device_id: '', sensor_type: '', value: '', unit: '' });
  const [manualError, setManualError]         = useState('');
  const [manualSuccess, setManualSuccess]     = useState('');
  const [manualSubmitting, setManualSubmitting] = useState(false);
  const [showManual, setShowManual]           = useState(false);
  const [labError, setLabError]               = useState('');
  const [labSuccess, setLabSuccess]           = useState('');
  const fileRef = useRef(null);

  const loadAdapters = async () => {
    setLoadingAdapters(true);
    try {
      const res = await fetch(`${API_BASE}/api/adapters/status`);
      if (res.ok) {
        const data = await res.json();
        setAdapters(data.adapters || data || {});
      }
    } catch {}
    finally { setLoadingAdapters(false); }
  };

  useEffect(() => { loadAdapters(); }, []);

  // Poll MQTT readings every 5 s when page is visible
  useEffect(() => {
    const poll = async () => {
      try {
        const res = await fetch(`${API_BASE}/api/adapters/readings`);
        if (res.ok) {
          const data = await res.json();
          setReadings(data.readings || []);
        }
      } catch {}
    };
    poll();
    const interval = setInterval(poll, 5000);
    return () => clearInterval(interval);
  }, []);

  const submitManualReading = async () => {
    setManualError(''); setManualSuccess('');
    if (!manualForm.device_id || !manualForm.sensor_type || manualForm.value === '') {
      setManualError('Device ID, sensor type, and value are required.');
      return;
    }
    setManualSubmitting(true);
    try {
      const payload = { ...manualForm, value: parseFloat(manualForm.value) };
      const valRes = await fetch(`${API_BASE}/api/adapters/validate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!valRes.ok) {
        const err = await valRes.json().catch(() => ({}));
        throw new Error(err.error || `Validation failed (${valRes.status})`);
      }
      await fetch(`${API_BASE}/api/adapters/mqtt/subscribe`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      setManualSuccess('Reading submitted and validated.');
      setManualForm({ device_id: '', sensor_type: '', value: '', unit: '' });
    } catch (e) {
      setManualError(e.message);
    } finally {
      setManualSubmitting(false);
    }
  };

  const uploadLabData = async () => {
    if (!labFile) { setLabError('Select a file first.'); return; }
    setLabError(''); setLabSuccess(''); setLabUploading(true); setQaqcResult(null);
    try {
      const form = new FormData();
      form.append('file', labFile);
      const res = await fetch(`${API_BASE}/api/adapters/lab/ingest`, { method: 'POST', body: form });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || `HTTP ${res.status}`);
      }
      const data = await res.json();
      setLabSuccess('Lab data ingested successfully.');
      setQaqcResult(data.qaqc || data.report || null);
      setLabFile(null);
      if (fileRef.current) fileRef.current.value = '';
    } catch (e) {
      setLabError(e.message);
    } finally {
      setLabUploading(false);
    }
  };

  return (
    <div className="flex h-screen bg-black text-white overflow-hidden">
      <AppSidebar active="devices" />

      <div className="flex-1 flex flex-col lg:ml-64 overflow-hidden">
        {/* Top bar */}
        <div className="shrink-0 px-4 pt-16 pb-3 lg:pt-4 border-b border-white/10 bg-gray-950">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h1 className="text-lg font-bold text-yellow-400">Device Dashboard</h1>
              <p className="text-xs text-gray-400">Real-time instrument monitoring &amp; lab data</p>
            </div>
            <button
              onClick={loadAdapters}
              disabled={loadingAdapters}
              className="flex items-center gap-1 bg-gray-800 hover:bg-gray-700 text-gray-300 px-3 py-2 rounded-lg text-sm transition-colors"
            >
              <RefreshCw size={13} className={loadingAdapters ? 'animate-spin' : ''} />
              Refresh
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-6">

          {/* ── Adapter status ── */}
          <section>
            <h2 className="text-sm font-bold text-white mb-3">Adapter Status</h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-3">
              {Object.entries(ADAPTER_META).map(([key, { label, Icon }]) => {
                const info = adapters[key] || {};
                return (
                  <div key={key} className="bg-gray-900 rounded-xl p-4 border border-white/5 hover:border-white/10 transition-colors">
                    <div className="flex items-center gap-2 mb-2">
                      <Icon size={16} className="text-yellow-400" />
                      <span className="text-xs font-semibold text-white">{label}</span>
                    </div>
                    <StatusBadge status={info.status} />
                    {info.tested_against && (
                      <p className="text-[10px] text-gray-600 mt-1 capitalize">
                        {info.tested_against.replace(/_/g, ' ')}
                      </p>
                    )}
                    {info.host && <p className="text-[10px] text-gray-600 font-mono mt-0.5">{info.host}</p>}
                  </div>
                );
              })}
            </div>
            {Object.keys(adapters).length === 0 && !loadingAdapters && (
              <p className="text-xs text-gray-600 text-center py-4">No adapter data — click Refresh to load</p>
            )}
          </section>

          {/* ── Live readings ── */}
          <section>
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-sm font-bold text-white">Live Readings</h2>
              <span className="text-[10px] text-gray-600 flex items-center gap-1">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                Auto-refreshing every 5 s
              </span>
            </div>
            {readings.length > 0 ? (
              <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-3">
                {readings.map((r, i) => <ReadingCard key={r.id || i} sensor={r} />)}
              </div>
            ) : (
              <div className="bg-gray-900 rounded-xl p-6 text-center text-gray-600 text-sm border border-white/5">
                No live readings — connect an MQTT adapter or submit a reading manually below.
              </div>
            )}
          </section>

          {/* ── Manual reading form ── */}
          <section>
            <button
              onClick={() => setShowManual(v => !v)}
              className="flex items-center gap-2 text-sm font-bold text-white mb-0 hover:text-yellow-400 transition-colors"
            >
              {showManual ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
              Submit Manual Reading
            </button>

            {showManual && (
              <div className="mt-3 bg-gray-900 rounded-xl p-4 border border-white/5 max-w-xl">
                {manualSuccess && (
                  <div className="mb-3 p-3 bg-emerald-900/30 border border-emerald-500/30 rounded-lg text-emerald-400 text-xs flex items-center gap-2">
                    <CheckCircle size={13} /> {manualSuccess}
                  </div>
                )}
                {manualError && (
                  <div className="mb-3 p-3 bg-red-900/30 border border-red-500/30 rounded-lg text-red-400 text-xs flex items-center gap-2">
                    <AlertCircle size={13} /> {manualError}
                  </div>
                )}

                <div className="grid grid-cols-2 gap-3">
                  {[
                    { key: 'device_id',   label: 'Device ID',    placeholder: 'e.g. FIELD-001' },
                    { key: 'sensor_type', label: 'Sensor Type',  placeholder: 'e.g. pH, temperature' },
                    { key: 'value',       label: 'Value',         placeholder: '7.2', type: 'number' },
                    { key: 'unit',        label: 'Unit',           placeholder: 'e.g. pH, °C, mg/L' },
                  ].map(({ key, label, placeholder, type = 'text' }) => (
                    <div key={key}>
                      <label className="block text-[10px] text-gray-500 mb-1 uppercase tracking-wider">{label}</label>
                      <input
                        type={type}
                        value={manualForm[key]}
                        onChange={e => setManualForm(f => ({ ...f, [key]: e.target.value }))}
                        placeholder={placeholder}
                        className="w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-yellow-400"
                      />
                    </div>
                  ))}
                </div>

                <button
                  onClick={submitManualReading}
                  disabled={manualSubmitting}
                  className="mt-3 w-full bg-yellow-400 text-black font-bold py-2.5 rounded-xl text-sm hover:bg-yellow-300 transition-colors disabled:opacity-50 flex items-center justify-center gap-2"
                >
                  {manualSubmitting ? <RefreshCw size={13} className="animate-spin" /> : <Send size={13} />}
                  Validate &amp; Submit
                </button>
              </div>
            )}
          </section>

          {/* ── Lab data upload ── */}
          <section>
            <h2 className="text-sm font-bold text-white mb-3">Lab Data Upload</h2>
            <div className="bg-gray-900 rounded-xl p-4 border border-white/5 max-w-xl">
              {labSuccess && (
                <div className="mb-3 p-3 bg-emerald-900/30 border border-emerald-500/30 rounded-lg text-emerald-400 text-xs flex items-center gap-2">
                  <CheckCircle size={13} /> {labSuccess}
                </div>
              )}
              {labError && (
                <div className="mb-3 p-3 bg-red-900/30 border border-red-500/30 rounded-lg text-red-400 text-xs flex items-center gap-2">
                  <AlertCircle size={13} /> {labError}
                </div>
              )}

              <label className="flex items-center gap-3 cursor-pointer bg-gray-800 border border-dashed border-gray-600 hover:border-yellow-400 rounded-xl p-4 transition-colors mb-3">
                <FlaskConical size={20} className="text-gray-400 shrink-0" />
                <span className="text-sm text-gray-400">
                  {labFile ? labFile.name : 'Upload lab results file (CSV, XLSX, JSON)'}
                </span>
                <input
                  ref={fileRef}
                  type="file"
                  accept=".csv,.xlsx,.json,.txt"
                  className="hidden"
                  onChange={e => { setLabFile(e.target.files[0] || null); setLabError(''); setLabSuccess(''); }}
                />
              </label>

              <button
                onClick={uploadLabData}
                disabled={labUploading || !labFile}
                className="w-full bg-yellow-400 text-black font-bold py-2.5 rounded-xl text-sm hover:bg-yellow-300 transition-colors disabled:opacity-50 flex items-center justify-center gap-2"
              >
                {labUploading ? <RefreshCw size={13} className="animate-spin" /> : <Upload size={13} />}
                Ingest Lab Data
              </button>
            </div>
          </section>

          {/* ── QAQC report ── */}
          {qaqcResult && (
            <section>
              <h2 className="text-sm font-bold text-white mb-3 flex items-center gap-2">
                <FlaskConical size={15} className="text-yellow-400" /> QAQC Report
              </h2>
              <div className="bg-gray-900 rounded-xl p-4 border border-white/5 max-w-3xl">
                {typeof qaqcResult === 'string' ? (
                  <pre className="text-xs text-gray-300 whitespace-pre-wrap">{qaqcResult}</pre>
                ) : (
                  <div className="space-y-3">
                    {qaqcResult.summary && (
                      <p className="text-sm text-gray-300">{qaqcResult.summary}</p>
                    )}
                    {qaqcResult.issues && qaqcResult.issues.length > 0 && (
                      <div>
                        <p className="text-xs text-gray-500 uppercase tracking-wider mb-1">Issues</p>
                        <ul className="space-y-1">
                          {qaqcResult.issues.map((iss, i) => (
                            <li key={i} className="flex items-start gap-2 text-xs text-red-400">
                              <AlertCircle size={11} className="mt-0.5 shrink-0" /> {iss}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {qaqcResult.passed_checks && (
                      <div>
                        <p className="text-xs text-gray-500 uppercase tracking-wider mb-1">Passed Checks</p>
                        <ul className="space-y-1">
                          {qaqcResult.passed_checks.map((c, i) => (
                            <li key={i} className="flex items-center gap-2 text-xs text-emerald-400">
                              <CheckCircle size={11} className="shrink-0" /> {c}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {/* Fallback: render raw JSON */}
                    {!qaqcResult.summary && !qaqcResult.issues && (
                      <pre className="text-xs text-gray-400 whitespace-pre-wrap overflow-x-auto">
                        {JSON.stringify(qaqcResult, null, 2)}
                      </pre>
                    )}
                  </div>
                )}
              </div>
            </section>
          )}

        </div>
      </div>
    </div>
  );
}
