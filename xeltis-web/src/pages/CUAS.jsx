import React, { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ShieldAlert, Crosshair, Radio, AlertTriangle, Zap, Target,
  Eye, Activity, Cpu, Database, LayoutGrid, ChevronRight,
  Navigation, Wind, Wifi, Package, BookOpen, Radar
} from 'lucide-react';
import AppSidebar from '../components/AppSidebar';

const API = import.meta.env.VITE_API_URL || 'https://nova7-backend-382117221028.us-central1.run.app';

// ─── Threat level config ───────────────────────────────────────────
const THREAT_CONFIG = {
  CRITICAL: { color: 'text-red-400',    bg: 'bg-red-900/30',    border: 'border-red-500',    glow: 'shadow-[0_0_20px_rgba(239,68,68,0.4)]',  dot: '#ef4444' },
  HIGH:     { color: 'text-orange-400', bg: 'bg-orange-900/20', border: 'border-orange-500', glow: 'shadow-[0_0_15px_rgba(249,115,22,0.3)]', dot: '#f97316' },
  MEDIUM:   { color: 'text-yellow-400', bg: 'bg-yellow-900/20', border: 'border-yellow-600', glow: '',                                         dot: '#eab308' },
  LOW:      { color: 'text-green-400',  bg: 'bg-green-900/20',  border: 'border-green-700',  glow: '',                                         dot: '#22c55e' },
  UNKNOWN:  { color: 'text-gray-400',   bg: 'bg-gray-900/20',   border: 'border-gray-700',   glow: '',                                         dot: '#6b7280' },
};

const ZONE_CONFIG = {
  RED:   { label: 'ZONE RED — HOSTILE CONTACT',  cls: 'text-red-400 border-red-500 bg-red-900/20 animate-pulse' },
  AMBER: { label: 'ZONE AMBER — PROBABLE THREAT', cls: 'text-orange-400 border-orange-500 bg-orange-900/20' },
  GREEN: { label: 'ZONE GREEN — AIRSPACE CLEAR',  cls: 'text-green-400 border-green-600 bg-green-900/10' },
};

// ─── Hardware kit for first real test ─────────────────────────────
const HARDWARE_KIT = {
  tier1: {
    label: 'MVP Field Kit (~$500)',
    desc: 'Detect commercial drones within 500m. Enough for a first live RF test.',
    items: [
      { name: 'RTL-SDR V4 Dongle', qty: 2, price: '$35 each', purpose: 'Detect 433MHz / 868MHz / 915MHz ELRS signals + 1.7GHz band', buy: 'rtl-sdr.com' },
      { name: 'HackRF One (or NooElec NESDR)', qty: 1, price: '$50–$350', purpose: 'Full 1MHz–6GHz sweep — captures 2.4GHz and 5.8GHz DJI/OcuSync signals', buy: 'greatscottgadgets.com' },
      { name: '2.4GHz Patch Antenna (15dBi)', qty: 1, price: '$25', purpose: 'Directional RF detection for bearing estimation', buy: 'Amazon' },
      { name: '433MHz Yagi Antenna', qty: 1, price: '$20', purpose: 'Long-range ELRS / custom FPV link detection', buy: 'Amazon' },
      { name: 'Raspberry Pi 5 (8GB) + SD Card', qty: 1, price: '$80', purpose: 'Edge compute: runs SDR software + feeds data to Sentinel-X API', buy: 'rpilocator.com' },
      { name: 'Test Target Drone (Syma X5C or Holy Stone HS110D)', qty: 1, price: '$50–$80', purpose: 'Cheap 2.4GHz test drone — generates real RF signatures for detection validation', buy: 'Amazon' },
    ]
  },
  tier2: {
    label: 'Full Test Kit (~$3,500)',
    desc: 'Multi-sensor fusion: RF + radar + thermal + visual AI. Covers 1.5km radius.',
    items: [
      { name: 'HackRF One', qty: 1, price: '$350', purpose: '1MHz–6GHz SDR — full spectrum sweep for all known drone protocols', buy: 'greatscottgadgets.com' },
      { name: 'RTL-SDR V4', qty: 3, price: '$35 each', purpose: '3-unit array for TDOA direction finding (triangulates drone position)', buy: 'rtl-sdr.com' },
      { name: 'NVIDIA Jetson Orin Nano 8GB', qty: 1, price: '$499', purpose: 'Runs YOLOv8 drone detection model at 30fps — onboard AI inference', buy: 'NVIDIA store' },
      { name: 'OmniPreSense OPS243-A Radar Module', qty: 1, price: '$299', purpose: '24GHz FMCW radar — detects speed, range, and motion of drone rotors', buy: 'omnipresense.com' },
      { name: 'FLIR Lepton 3.5 + PureThermal 3 Board', qty: 1, price: '$250', purpose: 'Thermal camera — detects drone motor heat signatures at night / in cloud cover', buy: 'groupgets.com' },
      { name: 'DJI Mini 4 Pro', qty: 1, price: '$759', purpose: 'Realistic OcuSync 3.0 test target — mirrors actual threat RF signature', buy: 'DJI store' },
      { name: 'LoRa HAT for Raspberry Pi (SX1276)', qty: 3, price: '$25 each', purpose: 'Mesh radio — links distributed sensors across field without WiFi', buy: 'Amazon' },
      { name: 'Raspberry Pi 5 per sensor node', qty: 3, price: '$80 each', purpose: 'One per sensor cluster: handles local SDR + feeds data over LoRa', buy: 'rpilocator.com' },
      { name: 'Outdoor 5GHz WiFi AP (Ubiquiti UniFi U6 Mesh)', qty: 1, price: '$179', purpose: 'Backhaul from field sensors to command laptop running Sentinel-X', buy: 'ui.com' },
      { name: '12V / 20Ah LiFePO4 Field Battery', qty: 2, price: '$85 each', purpose: 'Powers full sensor cluster for 6+ hours in field without mains power', buy: 'Amazon' },
      { name: 'Pelican 1510 Carry-On Case', qty: 1, price: '$180', purpose: 'Ruggedized transport for the full kit', buy: 'pelican.com' },
    ]
  },
  software: {
    label: 'Free Software Stack',
    items: [
      { name: 'SDR++', purpose: 'RF spectrum visualizer — see drone signals in real time' },
      { name: 'GNU Radio', purpose: 'Signal processing pipeline — decode and classify RF bursts' },
      { name: 'DragonOS (Debian-based)', purpose: 'Pre-built OS image with all SDR tools for Raspberry Pi' },
      { name: 'YOLOv8 (Ultralytics)', purpose: 'Visual drone detection model — run on Jetson Orin' },
      { name: 'Kismet', purpose: 'WiFi/Bluetooth scanner — catches 2.4GHz drone mesh signals' },
      { name: 'retracker / kalman filter', purpose: 'Multi-sensor fusion — combines RF + radar + visual for one track' },
    ]
  }
};

// ─── TypewriterHTML component ─────────────────────────────────────
const TypewriterHTML = ({ html, speed = 12, className = '' }) => {
  const [displayed, setDisplayed] = useState('');
  useEffect(() => {
    if (!html) return;
    setDisplayed('');
    let i = 0;
    let current = '';
    const type = () => {
      if (i >= html.length) return;
      if (html[i] === '<') {
        let tag = '';
        while (html[i] !== '>' && i < html.length) { tag += html[i]; i++; }
        tag += '>'; current += tag; setDisplayed(current); i++; setTimeout(type, 0);
      } else {
        current += html[i]; setDisplayed(current); i++; setTimeout(type, speed);
      }
    };
    type();
  }, [html, speed]);
  return <div className={`prose-cuas leading-relaxed ${className}`} dangerouslySetInnerHTML={{ __html: displayed }} />;
};

// ─── ContactCard ──────────────────────────────────────────────────
const ContactCard = ({ contact, onIntercept, selected, onSelect }) => {
  const lvl = contact.ai_classification?.threat_level || 'UNKNOWN';
  const cfg = THREAT_CONFIG[lvl] || THREAT_CONFIG.UNKNOWN;
  const cls = contact.ai_classification || {};

  return (
    <div
      onClick={() => onSelect(contact)}
      className={`border ${cfg.border} ${cfg.bg} ${cfg.glow} rounded-xl p-4 cursor-pointer transition hover:brightness-110 ${selected ? 'ring-2 ring-white/20' : ''}`}
    >
      <div className="flex items-center justify-between mb-2">
        <span className="font-mono text-xs font-black text-white tracking-widest">{contact.contact_id}</span>
        <span className={`text-[10px] font-black font-mono tracking-widest px-2 py-0.5 rounded ${cfg.color} ${cfg.bg} border ${cfg.border}`}>{lvl}</span>
      </div>

      <div className="text-[11px] text-gray-400 font-mono space-y-0.5 mb-3">
        <div><span className="text-gray-600">TYPE</span> {contact.manufacturer} {contact.model}</div>
        <div><span className="text-gray-600">FREQ</span> {contact.rf_freq_mhz} MHz · {contact.protocol}</div>
        <div><span className="text-gray-600">ALT</span> {contact.altitude_m_agl}m AGL · {contact.speed_kmh} km/h · {contact.bearing_deg}°</div>
        <div><span className="text-gray-600">RANGE</span> {contact.distance_m}m · RSSI {contact.rssi_dbm} dBm</div>
        <div><span className="text-gray-600">INTENT</span> {cls.estimated_intent || '—'}</div>
      </div>

      <p className="text-[10px] text-gray-500 italic font-mono mb-3">{cls.tactical_note}</p>

      <div className="flex gap-2">
        <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border ${
          cls.intercept_priority === 'IMMEDIATE' ? 'text-red-400 border-red-500 bg-red-900/20' :
          cls.intercept_priority === 'HIGH'      ? 'text-orange-400 border-orange-500 bg-orange-900/20' :
          'text-gray-500 border-gray-700'
        }`}>{cls.intercept_priority || 'MONITOR'}</span>

        <button
          onClick={e => { e.stopPropagation(); onIntercept(contact, cls); }}
          className="ml-auto text-[10px] font-mono font-black px-3 py-0.5 rounded bg-red-600 hover:bg-red-500 text-white transition"
        >
          INTERCEPT
        </button>
      </div>
    </div>
  );
};

// ─── Main Component ───────────────────────────────────────────────
export default function CUAS() {
  const navigate = useNavigate();
  const mapRef = useRef(null);
  const mapInstance = useRef(null);
  const markersRef = useRef([]);

  const [tab, setTab] = useState('ops');
  const [lat, setLat] = useState(48.8566);
  const [lng, setLng] = useState(2.3522);
  const [coordsInput, setCoordsInput] = useState('48.8566, 2.3522');
  const [radiusM, setRadiusM] = useState(1500);
  const [isScanning, setIsScanning] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [selectedContact, setSelectedContact] = useState(null);
  const [interceptOrder, setInterceptOrder] = useState(null);
  const [interceptLoading, setInterceptLoading] = useState(false);
  const [scanStatus, setScanStatus] = useState('IDLE');

  // Init map
  useEffect(() => {
    if (mapRef.current && window.L && !mapInstance.current) {
      mapInstance.current = window.L.map(mapRef.current).setView([lat, lng], 12);
      window.L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
        maxZoom: 19, attribution: 'Sentinel-X C-UAS'
      }).addTo(mapInstance.current);

      mapInstance.current.on('click', e => {
        setLat(e.latlng.lat);
        setLng(e.latlng.lng);
        setCoordsInput(`${e.latlng.lat.toFixed(6)}, ${e.latlng.lng.toFixed(6)}`);
      });
    }
  }, []);

  // Update map markers when contacts change
  useEffect(() => {
    if (!mapInstance.current || !scanResult) return;
    markersRef.current.forEach(m => m.remove());
    markersRef.current = [];

    // Center marker
    const center = window.L.circleMarker([lat, lng], { radius: 8, color: '#3b82f6', fillColor: '#3b82f6', fillOpacity: 0.5 })
      .bindPopup('<b>SWEEP CENTER</b>').addTo(mapInstance.current);
    markersRef.current.push(center);

    // Radius circle
    const circle = window.L.circle([lat, lng], { radius: radiusM, color: '#3b82f6', fillColor: '#1d4ed8', fillOpacity: 0.05, dashArray: '6 4' })
      .addTo(mapInstance.current);
    markersRef.current.push(circle);

    // Contact markers
    scanResult.contacts.forEach(c => {
      const lvl = c.ai_classification?.threat_level || 'UNKNOWN';
      const dotColor = THREAT_CONFIG[lvl]?.dot || '#6b7280';
      const marker = window.L.circleMarker([c.lat, c.lng], {
        radius: lvl === 'CRITICAL' ? 12 : 9,
        color: dotColor,
        fillColor: dotColor,
        fillOpacity: 0.7,
        weight: 2
      }).bindPopup(`
        <div style="font-family:monospace;font-size:12px;color:#fff;background:#111;padding:8px;border-radius:4px">
          <b style="color:${dotColor}">${c.contact_id}</b><br/>
          ${c.manufacturer} ${c.model}<br/>
          ${c.rf_freq_mhz} MHz · ${c.altitude_m_agl}m AGL<br/>
          <b>INTENT:</b> ${c.ai_classification?.estimated_intent || '?'}<br/>
          <b>PRIORITY:</b> ${c.ai_classification?.intercept_priority || '?'}
        </div>
      `).addTo(mapInstance.current);
      markersRef.current.push(marker);
    });

    mapInstance.current.setView([lat, lng], 13);
  }, [scanResult]);

  const handleCoordsChange = e => {
    setCoordsInput(e.target.value);
    const parts = e.target.value.split(',').map(s => parseFloat(s.trim()));
    if (parts.length === 2 && !isNaN(parts[0]) && !isNaN(parts[1])) {
      setLat(parts[0]); setLng(parts[1]);
    }
  };

  const runSweep = async () => {
    setIsScanning(true);
    setInterceptOrder(null);
    setSelectedContact(null);
    const statuses = ['INITIALIZING RF SWEEP...', 'SCANNING 433MHz / 868MHz / 915MHz...', 'SCANNING 2.4GHz / 5.8GHz...', 'CLASSIFYING CONTACTS...', 'GENERATING THREAT MATRIX...'];
    let si = 0;
    const iv = setInterval(() => { setScanStatus(statuses[si % statuses.length]); si++; }, 900);

    try {
      const res = await fetch(`${API}/api/cuas/simulate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ lat, lng, radius_m: radiusM })
      });
      const data = await res.json();
      setScanResult(data);
      setScanStatus('SWEEP COMPLETE');
    } catch (err) {
      console.error(err);
      setScanStatus('SWEEP FAILED');
    } finally {
      clearInterval(iv);
      setIsScanning(false);
    }
  };

  const requestIntercept = async (contact, classification) => {
    setInterceptLoading(true);
    setInterceptOrder(null);
    setSelectedContact(contact);
    try {
      const res = await fetch(`${API}/api/cuas/intercept`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ contact, classification })
      });
      const data = await res.json();
      setInterceptOrder(data);
    } catch (err) {
      console.error(err);
    } finally {
      setInterceptLoading(false);
    }
  };

  const zone = scanResult?.zone_status || 'GREEN';
  const zoneCfg = ZONE_CONFIG[zone];
  const summary = scanResult?.threat_summary || {};

  return (
    <div className="flex min-h-screen bg-[#080808] text-white font-sans">
      <style>{`
        .prose-cuas h3 { color: #f97316; font-size: 1rem; font-weight: 900; text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: 0.5rem; }
        .prose-cuas p  { color: #d1d5db; line-height: 1.6; font-size: 0.88rem; margin-bottom: 0.75rem; font-family: monospace; }
        .prose-cuas ul { list-style-type: square; padding-left: 1.5rem; color: #9ca3af; font-family: monospace; font-size: 0.85rem; }
        .prose-cuas li { margin-bottom: 0.2rem; }
        input[type=range]::-webkit-slider-thumb { background: #ef4444; }
        input[type=range]::-webkit-slider-runnable-track { background: #1f2937; }
      `}</style>

      {/* Ambient glows */}
      <div className="fixed top-0 left-0 w-[500px] h-[500px] bg-red-700/8 rounded-full blur-[180px] pointer-events-none" />
      <div className="fixed bottom-0 right-0 w-[400px] h-[400px] bg-blue-700/6 rounded-full blur-[150px] pointer-events-none" />

      <AppSidebar active="map" />

      <main className="lg:ml-64 page-main p-6 w-full z-10 relative">
        <div className="max-w-7xl mx-auto">

          {/* ── HEADER ── */}
          <div className="flex flex-wrap items-center justify-between mb-6 pb-4 border-b border-gray-800">
            <div className="flex items-center gap-3">
              <Radar className="text-orange-500" size={30} />
              <div>
                <h1 className="text-2xl font-black text-white tracking-widest uppercase m-0">C-UAS Command Center</h1>
                <p className="text-gray-600 text-xs font-mono tracking-widest m-0">Counter-Unmanned Aircraft Systems · Sentinel-X</p>
              </div>
            </div>
            <div className="flex items-center gap-3">
              <button onClick={() => navigate('/defense')} className="text-xs font-mono text-gray-500 hover:text-white flex items-center gap-1 transition">
                <ShieldAlert size={14}/> Back to GEOINT
              </button>
              <div className={`border px-4 py-1.5 rounded text-xs font-mono font-black tracking-widest ${zoneCfg.cls}`}>
                <Radio size={12} className="inline mr-1.5" />{zoneCfg.label}
              </div>
            </div>
          </div>

          {/* ── TABS ── */}
          <div className="flex gap-1 mb-6 bg-black/40 p-1 rounded-xl border border-gray-800 w-fit">
            {[
              { id: 'ops',        label: 'Operations', icon: <Activity size={13}/> },
              { id: 'catalog',    label: 'Threat DB',  icon: <Database size={13}/> },
              { id: 'hardware',   label: 'Field Kit',  icon: <Package size={13}/> },
            ].map(t => (
              <button key={t.id} onClick={() => setTab(t.id)}
                className={`flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-bold font-mono tracking-widest transition ${tab === t.id ? 'bg-gray-800 text-white' : 'text-gray-500 hover:text-white'}`}>
                {t.icon}{t.label}
              </button>
            ))}
          </div>

          {/* ════════════════════════════════════════════════════════
              TAB: OPS
          ════════════════════════════════════════════════════════ */}
          {tab === 'ops' && (
            <div className="space-y-6">

              {/* Summary bar */}
              {scanResult && (
                <div className="grid grid-cols-5 gap-3">
                  {[
                    { label: 'Total Contacts', val: summary.total,    color: 'text-white' },
                    { label: 'CRITICAL',        val: summary.CRITICAL, color: 'text-red-400' },
                    { label: 'HIGH',            val: summary.HIGH,     color: 'text-orange-400' },
                    { label: 'MEDIUM',          val: summary.MEDIUM,   color: 'text-yellow-400' },
                    { label: 'LOW',             val: summary.LOW,      color: 'text-green-400' },
                  ].map(s => (
                    <div key={s.label} className="bg-black/60 border border-gray-800 rounded-xl p-3 text-center">
                      <div className={`text-2xl font-black font-mono ${s.color}`}>{s.val ?? 0}</div>
                      <div className="text-[10px] text-gray-600 uppercase font-bold tracking-widest mt-0.5">{s.label}</div>
                    </div>
                  ))}
                </div>
              )}

              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">

                {/* MAP */}
                <div className="lg:col-span-8">
                  <div ref={mapRef} className="w-full h-[420px] bg-black rounded-2xl border border-gray-800 relative overflow-hidden">
                    <div className="absolute top-3 left-3 bg-black/80 border border-gray-700 px-2.5 py-1 rounded z-[400] text-[10px] font-mono text-green-400 flex items-center">
                      <Crosshair size={11} className="mr-1.5" /> RF SENSOR LINK ACTIVE
                    </div>
                  </div>
                </div>

                {/* CONTROLS */}
                <div className="lg:col-span-4 flex flex-col gap-4">
                  <div className="bg-black/40 border border-gray-800 rounded-2xl p-5 flex-1">
                    <h3 className="text-gray-400 text-[10px] font-black uppercase tracking-widest mb-4 flex items-center border-b border-gray-800 pb-2">
                      <Target className="mr-2" size={12}/> Sweep Parameters
                    </h3>

                    <div className="mb-3">
                      <label className="block text-gray-600 text-[10px] uppercase font-bold mb-1">Center Coordinates</label>
                      <input type="text" value={coordsInput} onChange={handleCoordsChange}
                        placeholder="Click map or enter lat, lng"
                        className="w-full text-green-400 font-mono text-xs bg-[#0a0a0a] p-2.5 rounded border border-gray-800 outline-none focus:border-orange-500 transition" />
                    </div>

                    <div className="mb-5">
                      <label className="block text-gray-600 text-[10px] uppercase font-bold mb-1">
                        Detection Radius: <span className="text-white">{radiusM}m</span>
                      </label>
                      <input type="range" min="300" max="5000" step="100" value={radiusM}
                        onChange={e => setRadiusM(parseInt(e.target.value))}
                        className="w-full accent-orange-500" />
                      <div className="flex justify-between text-[9px] text-gray-700 font-mono mt-0.5">
                        <span>300m</span><span>5km</span>
                      </div>
                    </div>

                    <div className="mt-auto space-y-2">
                      <div className="flex justify-between text-[10px] font-mono mb-2">
                        <span className="text-gray-600 uppercase">Sweep Status</span>
                        <span className={`font-black uppercase tracking-wider ${isScanning ? 'text-orange-400 animate-pulse' : scanStatus === 'SWEEP COMPLETE' ? 'text-green-400' : 'text-gray-600'}`}>
                          {scanStatus}
                        </span>
                      </div>
                      <button onClick={runSweep} disabled={isScanning}
                        className="w-full bg-orange-600 hover:bg-orange-500 text-white font-black font-mono tracking-widest py-3 rounded transition disabled:opacity-50 shadow-[0_0_15px_rgba(249,115,22,0.3)] text-sm">
                        {isScanning ? 'SWEEPING...' : 'INITIATE RF SWEEP'}
                      </button>
                      <button onClick={() => navigate('/defense')}
                        className="w-full border border-gray-700 hover:border-red-500 text-red-400 hover:text-red-300 font-bold font-mono tracking-widest py-2 rounded transition text-xs flex items-center justify-center gap-1.5">
                        <ShieldAlert size={12}/> GEOINT RECON MODE
                      </button>
                    </div>
                  </div>
                </div>
              </div>

              {/* CONTACTS */}
              {scanResult && scanResult.contacts.length > 0 && (
                <div>
                  <h3 className="text-white font-black uppercase tracking-widest text-xs mb-3 flex items-center gap-2 border-b border-gray-800 pb-2">
                    <Eye size={14} className="text-orange-500"/> Detected Contacts ({scanResult.contacts.length})
                    <span className="text-gray-600 font-mono text-[10px]">· {scanResult.sweep_time}</span>
                  </h3>
                  <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                    {scanResult.contacts.map(c => (
                      <ContactCard
                        key={c.contact_id}
                        contact={c}
                        selected={selectedContact?.contact_id === c.contact_id}
                        onSelect={setSelectedContact}
                        onIntercept={requestIntercept}
                      />
                    ))}
                  </div>
                </div>
              )}

              {scanResult && scanResult.contacts.length === 0 && (
                <div className="text-center py-10 text-green-400 font-mono text-sm border border-green-800 rounded-xl bg-green-900/10">
                  ✓ NO CONTACTS DETECTED · Airspace Clear Within {radiusM}m Radius
                </div>
              )}

              {/* INTERCEPT ORDER */}
              {(interceptLoading || interceptOrder) && (
                <div className="bg-red-900/10 border border-red-500/30 rounded-2xl p-6">
                  <h3 className="text-red-400 font-black uppercase tracking-widest text-xs mb-4 flex items-center gap-2">
                    <Zap size={14}/> Intercept Order — {selectedContact?.contact_id}
                  </h3>
                  {interceptLoading && <p className="text-gray-500 font-mono text-xs animate-pulse">Generating intercept order...</p>}
                  {interceptOrder && !interceptLoading && (
                    <div className="space-y-4">
                      <TypewriterHTML html={interceptOrder.intercept_order_html} speed={8} />
                      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mt-4">
                        {[
                          { label: 'Primary Method',   val: interceptOrder.primary_method },
                          { label: 'Authorization',    val: interceptOrder.engagement_authorization },
                          { label: 'Success Est.',     val: `${interceptOrder.success_probability_pct}%` },
                          { label: 'Collateral Risk',  val: interceptOrder.collateral_risk },
                        ].map(item => (
                          <div key={item.label} className="bg-black/50 border border-gray-800 rounded-lg p-3">
                            <div className="text-gray-600 text-[10px] uppercase font-bold tracking-widest mb-1">{item.label}</div>
                            <div className="text-white font-mono text-xs font-bold">{item.val || '—'}</div>
                          </div>
                        ))}
                      </div>
                      {interceptOrder.assets_required?.length > 0 && (
                        <div className="text-[11px] font-mono text-gray-500">
                          <span className="text-gray-600 uppercase font-bold">Assets Required: </span>
                          {interceptOrder.assets_required.join(' · ')}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

            </div>
          )}

          {/* ════════════════════════════════════════════════════════
              TAB: THREAT CATALOG
          ════════════════════════════════════════════════════════ */}
          {tab === 'catalog' && (
            <div className="space-y-4">
              <p className="text-gray-500 text-xs font-mono">Known drone RF fingerprints — used by the sweep engine for automatic classification.</p>
              {Object.entries({
                dji_mavic: null, dji_fpv: null, autel_evo: null,
                fpv_custom_elrs: null, fixed_wing_male: null, swarm_micro: null
              }).map(([key]) => {
                const catalog = {
                  dji_mavic: { manufacturer: 'DJI', model: 'Mavic / Mini Series', rf_freq_mhz: [2400, 5800], protocol: 'OcuSync 3.0', rcs_sqm: 0.01, threat_class: 'Commercial-Weaponized', max_payload_kg: 0.3, max_range_km: 10, max_speed_kmh: 68, rf_signature: 'Dual-band 2.4/5.8GHz hopping, 10ms burst pattern, video downlink on 5.8GHz', countermeasure: 'RF Jamming (2.4/5.8GHz) | GPS Spoofing | Net Capture Drone' },
                  dji_fpv: { manufacturer: 'DJI', model: 'FPV / Avata Racing', rf_freq_mhz: [5800], protocol: 'OcuSync 3.0 / Raw FPV', rcs_sqm: 0.005, threat_class: 'Fast-Attack', max_payload_kg: 0.2, max_range_km: 4, max_speed_kmh: 140, rf_signature: '5.8GHz continuous high-rate control, low latency — speed anomaly', countermeasure: 'Kinetic Intercept Drone | RF Jamming 5.8GHz broadband' },
                  autel_evo: { manufacturer: 'Autel Robotics', model: 'EVO II Series', rf_freq_mhz: [2400, 5800, 900], protocol: 'SkyLink', rcs_sqm: 0.015, threat_class: 'Commercial-ISR', max_payload_kg: 0.5, max_range_km: 9, max_speed_kmh: 72, rf_signature: 'Tri-band hopping with 900MHz fallback, 15ms burst', countermeasure: 'RF Jamming (900/2.4/5.8GHz) | GPS Denial' },
                  fpv_custom_elrs: { manufacturer: 'Unknown / DIY', model: 'Custom FPV / Loitering Munition', rf_freq_mhz: [433, 868, 915], protocol: 'ExpressLRS (ELRS)', rcs_sqm: 0.003, threat_class: 'CRITICAL-Loitering-Munition', max_payload_kg: 1.5, max_range_km: 30, max_speed_kmh: 160, rf_signature: 'Sub-GHz FHSS — irregular burst, spread-spectrum. High jamming resistance.', countermeasure: 'Kinetic Intercept Priority | Interceptor Swarm | High-Power RF Denial sub-GHz' },
                  fixed_wing_male: { manufacturer: 'Unknown / State Actor', model: 'Fixed-Wing MALE UAS', rf_freq_mhz: [900, 1800], protocol: 'Proprietary / SATCOM', rcs_sqm: 0.1, threat_class: 'Military-ISR', max_payload_kg: 5.0, max_range_km: 200, max_speed_kmh: 220, rf_signature: 'Low-frequency SATCOM uplink, minimal ground RF — SIGINT + radar required', countermeasure: 'SAM Engagement | EW Suppression | Interceptor Scramble' },
                  swarm_micro: { manufacturer: 'Unknown', model: 'Micro Swarm Unit', rf_freq_mhz: [2400, 5800], protocol: 'Mesh / Ad-hoc WiFi', rcs_sqm: 0.001, threat_class: 'CRITICAL-Swarm', max_payload_kg: 0.05, max_range_km: 2, max_speed_kmh: 60, rf_signature: 'Dense 2.4GHz mesh — multiple simultaneous low-power nodes, swarm coordination signature', countermeasure: 'Directed Energy (HPM) | Wide-Area RF Denial | Interceptor Swarm' },
                };
                const d = catalog[key];
                const isCritical = d.threat_class.startsWith('CRITICAL');
                return (
                  <div key={key} className={`border ${isCritical ? 'border-red-500/40 bg-red-900/10' : 'border-gray-800 bg-black/40'} rounded-xl p-5`}>
                    <div className="flex flex-wrap items-start justify-between gap-3 mb-3">
                      <div>
                        <span className="font-black text-white font-mono">{d.manufacturer} {d.model}</span>
                        <span className={`ml-3 text-[10px] font-bold font-mono px-2 py-0.5 rounded ${isCritical ? 'text-red-400 bg-red-900/30 border border-red-500/50' : 'text-gray-400 bg-gray-800 border border-gray-700'}`}>{d.threat_class}</span>
                      </div>
                      <div className="text-right text-[10px] font-mono text-gray-600">
                        <div>RCS: {d.rcs_sqm} m²</div>
                        <div>Max {d.max_speed_kmh} km/h · {d.max_range_km} km range · {d.max_payload_kg}kg payload</div>
                      </div>
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-[11px] font-mono">
                      <div><span className="text-gray-600 uppercase font-bold">RF Freqs: </span><span className="text-blue-400">{d.rf_freq_mhz.join(', ')} MHz</span></div>
                      <div><span className="text-gray-600 uppercase font-bold">Protocol: </span><span className="text-gray-300">{d.protocol}</span></div>
                      <div><span className="text-gray-600 uppercase font-bold">Countermeasure: </span><span className="text-orange-400">{d.countermeasure}</span></div>
                    </div>
                    <div className="mt-2 text-[10px] font-mono text-gray-500 italic">{d.rf_signature}</div>
                  </div>
                );
              })}
            </div>
          )}

          {/* ════════════════════════════════════════════════════════
              TAB: FIELD KIT (Physical Hardware)
          ════════════════════════════════════════════════════════ */}
          {tab === 'hardware' && (
            <div className="space-y-8">
              <div className="bg-orange-900/10 border border-orange-500/30 rounded-xl p-4 text-[11px] font-mono text-orange-300">
                ⚠ Legal note: RF jamming without government authorization is illegal in most jurisdictions. The Tier 2 kit is for detection and classification only. Active countermeasures (jamming, kinetic) require military or law enforcement authorization.
              </div>

              {/* Tier 1 */}
              <div>
                <h3 className="text-white font-black uppercase tracking-widest text-sm mb-1 flex items-center gap-2">
                  <Zap size={14} className="text-green-400"/> {HARDWARE_KIT.tier1.label}
                </h3>
                <p className="text-gray-500 text-xs font-mono mb-4">{HARDWARE_KIT.tier1.desc}</p>
                <div className="space-y-2">
                  {HARDWARE_KIT.tier1.items.map((item, i) => (
                    <div key={i} className="bg-black/50 border border-gray-800 rounded-xl p-4 flex flex-wrap gap-4 items-start">
                      <div className="w-5 h-5 rounded-full bg-green-900/50 border border-green-600 text-green-400 text-[10px] font-black flex items-center justify-center flex-shrink-0">{i+1}</div>
                      <div className="flex-1">
                        <div className="flex items-center gap-3 mb-0.5">
                          <span className="font-bold text-white text-sm">{item.name}</span>
                          {item.qty > 1 && <span className="text-[10px] text-gray-500 font-mono">×{item.qty}</span>}
                          <span className="text-green-400 font-mono font-bold text-sm ml-auto">{item.price}</span>
                        </div>
                        <p className="text-gray-500 text-xs font-mono">{item.purpose}</p>
                        <span className="text-[10px] text-blue-400 font-mono">{item.buy}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Tier 2 */}
              <div>
                <h3 className="text-white font-black uppercase tracking-widest text-sm mb-1 flex items-center gap-2">
                  <Cpu size={14} className="text-orange-400"/> {HARDWARE_KIT.tier2.label}
                </h3>
                <p className="text-gray-500 text-xs font-mono mb-4">{HARDWARE_KIT.tier2.desc}</p>
                <div className="space-y-2">
                  {HARDWARE_KIT.tier2.items.map((item, i) => (
                    <div key={i} className="bg-black/50 border border-gray-800 rounded-xl p-4 flex flex-wrap gap-4 items-start">
                      <div className="w-5 h-5 rounded-full bg-orange-900/50 border border-orange-600 text-orange-400 text-[10px] font-black flex items-center justify-center flex-shrink-0">{i+1}</div>
                      <div className="flex-1">
                        <div className="flex items-center gap-3 mb-0.5">
                          <span className="font-bold text-white text-sm">{item.name}</span>
                          {item.qty > 1 && <span className="text-[10px] text-gray-500 font-mono">×{item.qty}</span>}
                          <span className="text-orange-400 font-mono font-bold text-sm ml-auto">{item.price}</span>
                        </div>
                        <p className="text-gray-500 text-xs font-mono">{item.purpose}</p>
                        <span className="text-[10px] text-blue-400 font-mono">{item.buy}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Software */}
              <div>
                <h3 className="text-white font-black uppercase tracking-widest text-sm mb-1 flex items-center gap-2">
                  <BookOpen size={14} className="text-blue-400"/> Free Software Stack
                </h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                  {HARDWARE_KIT.software.items.map((item, i) => (
                    <div key={i} className="bg-black/50 border border-gray-800 rounded-lg p-3">
                      <div className="font-bold text-white text-xs font-mono">{item.name}</div>
                      <div className="text-gray-500 text-[10px] font-mono mt-0.5">{item.purpose}</div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Test protocol */}
              <div className="bg-blue-900/10 border border-blue-500/20 rounded-xl p-5">
                <h3 className="text-blue-400 font-black uppercase text-xs tracking-widest mb-3">First Test Protocol</h3>
                <ol className="space-y-2 text-[11px] font-mono text-gray-400 list-decimal pl-4">
                  <li>Set up RTL-SDR + HackRF on a laptop with SDR++ running. Confirm you can see the 2.4GHz band.</li>
                  <li>Power up the test drone (Syma X5C) 50m away. You will see a clear RF spike at 2.4GHz on the spectrum.</li>
                  <li>Point the 2.4GHz patch antenna at the drone. Note the RSSI increase — this confirms directional bearing works.</li>
                  <li>Enter the coordinates of your field location into Sentinel-X C-UAS, set radius to 300m, and run a simulated sweep to verify the UI renders correctly alongside your real hardware readings.</li>
                  <li>Log the drone's RF burst pattern (burst interval, RSSI at known distances) — use this to calibrate the classification engine.</li>
                  <li>With Tier 2 kit: add the OmniPreSense radar module and confirm motor rotor doppler signature appears alongside the RF trace for the same drone.</li>
                </ol>
              </div>

            </div>
          )}

        </div>
      </main>
    </div>
  );
}
