import React, { useState, useEffect, useRef, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import AppSidebar from '../components/AppSidebar';
import { Sparkles, Send, Paperclip, Loader2, X as XIcon, RotateCcw, MapPin, Zap, ChevronRight, ChevronLeft, Layers, Target, TrendingUp, Radio } from 'lucide-react';

const BACKEND = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';
const GOOGLE_MAPS_KEY = import.meta.env.VITE_GOOGLE_MAPS_KEY || '';

const DARK_MAP_STYLE = [
  { elementType: 'geometry', stylers: [{ color: '#0a0a0a' }] },
  { elementType: 'labels.text.stroke', stylers: [{ color: '#0a0a0a' }] },
  { elementType: 'labels.text.fill', stylers: [{ color: '#3a3a3a' }] },
  { featureType: 'administrative', elementType: 'geometry', stylers: [{ color: '#1a1a1a' }] },
  { featureType: 'administrative.country', elementType: 'labels.text.fill', stylers: [{ color: '#555' }] },
  { featureType: 'administrative.locality', elementType: 'labels.text.fill', stylers: [{ color: '#444' }] },
  { featureType: 'poi', elementType: 'labels.text.fill', stylers: [{ color: '#3a3a3a' }] },
  { featureType: 'poi.park', elementType: 'geometry', stylers: [{ color: '#0d1a0d' }] },
  { featureType: 'road', elementType: 'geometry', stylers: [{ color: '#1a1a1a' }] },
  { featureType: 'road', elementType: 'geometry.stroke', stylers: [{ color: '#111' }] },
  { featureType: 'road.highway', elementType: 'geometry', stylers: [{ color: '#1f1f1f' }] },
  { featureType: 'road.highway', elementType: 'geometry.stroke', stylers: [{ color: '#181818' }] },
  { featureType: 'road.highway', elementType: 'labels.text.fill', stylers: [{ color: '#3a3a3a' }] },
  { featureType: 'transit', elementType: 'geometry', stylers: [{ color: '#111' }] },
  { featureType: 'transit.station', elementType: 'labels.text.fill', stylers: [{ color: '#3a3a3a' }] },
  { featureType: 'water', elementType: 'geometry', stylers: [{ color: '#050d12' }] },
  { featureType: 'water', elementType: 'labels.text.fill', stylers: [{ color: '#1a2a35' }] },
  { featureType: 'water', elementType: 'labels.text.stroke', stylers: [{ color: '#050d12' }] },
];

export default function GeoAI() {
  const navigate = useNavigate();
  const mapRef      = useRef(null);
  const mapObjRef   = useRef(null);
  const markerRef   = useRef(null);
  const drawingRef  = useRef(null);
  const aiBottomRef = useRef(null);
  const aiInputRef  = useRef(null);
  const fileRef     = useRef(null);

  const [mapReady,     setMapReady]     = useState(false);
  const [panelOpen,    setPanelOpen]    = useState(true);
  const [messages,     setMessages]     = useState([]);
  const [input,        setInput]        = useState('');
  const [sending,      setSending]      = useState(false);
  const [attachments,  setAttachments]  = useState([]);
  const [uploading,    setUploading]    = useState(false);
  const [geoCtx,       setGeoCtx]       = useState(null);   // { lat, lng, name }
  const [scanResult,   setScanResult]   = useState(null);
  const [scanning,     setScanning]     = useState(false);
  const [drawMode,     setDrawMode]     = useState(false);
  const [userInfo,     setUserInfo]     = useState(null);
  const [pins,         setPins]         = useState([]);      // saved AI session pins on map
  const [mapPins,      setMapPins]      = useState([]);      // google.maps.Marker refs
  const [livePrice,    setLivePrice]    = useState(null);

  /* ── Load Google Maps ── */
  useEffect(() => {
    if (window.google?.maps) { initMap(); return; }
    if (document.getElementById('gmap-script')) return;
    const s = document.createElement('script');
    s.id = 'gmap-script';
    s.src = `https://maps.googleapis.com/maps/api/js?key=${GOOGLE_MAPS_KEY}&libraries=drawing,places,geometry`;
    s.async = true;
    s.onload = initMap;
    document.head.appendChild(s);
  }, []);

  /* ── Load user session ── */
  useEffect(() => {
    const sb = window.supabaseClient;
    if (!sb) return;
    sb.auth.getSession().then(({ data }) => {
      if (!data?.session) { navigate('/login'); return; }
      const u = data.session.user;
      const m = u.user_metadata || {};
      setUserInfo({
        name: m.full_name || m.display_name || u.email?.split('@')[0] || 'Explorer',
        email: u.email,
        country: m.country || '',
      });
    });
  }, [navigate]);

  /* ── Fetch live gold price ── */
  useEffect(() => {
    fetch(`${BACKEND}/api/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ lat: -2.325, lng: 28.883, target_mineral: 'gold', mode: 'price_only' })
    }).catch(() => {});
  }, []);

  function initMap() {
    if (!mapRef.current || mapObjRef.current) return;
    const map = new window.google.maps.Map(mapRef.current, {
      center: { lat: -2.325, lng: 28.883 },
      zoom: 5,
      styles: DARK_MAP_STYLE,
      disableDefaultUI: false,
      zoomControl: true,
      mapTypeControl: false,
      streetViewControl: false,
      fullscreenControl: false,
      gestureHandling: 'greedy',
    });
    mapObjRef.current = map;

    // Click to set geo context
    map.addListener('click', (e) => {
      const lat = e.latLng.lat();
      const lng = e.latLng.lng();
      placeMarker(lat, lng);
      reverseGeocode(lat, lng);
    });

    // Drawing manager for polygon scan
    const dm = new window.google.maps.drawing.DrawingManager({
      drawingMode: null,
      drawingControl: false,
      polygonOptions: {
        fillColor: '#FFD700', fillOpacity: 0.15,
        strokeColor: '#FFD700', strokeWeight: 2, editable: false,
      },
      rectangleOptions: {
        fillColor: '#FFD700', fillOpacity: 0.15,
        strokeColor: '#FFD700', strokeWeight: 2, editable: false,
      },
    });
    dm.setMap(map);
    drawingRef.current = dm;

    window.google.maps.event.addListener(dm, 'overlaycomplete', (e) => {
      dm.setDrawingMode(null);
      setDrawMode(false);
      let lat, lng;
      if (e.type === 'polygon') {
        const path = e.overlay.getPath().getArray();
        lat = path.reduce((s, p) => s + p.lat(), 0) / path.length;
        lng = path.reduce((s, p) => s + p.lng(), 0) / path.length;
      } else if (e.type === 'rectangle') {
        const b = e.overlay.getBounds();
        lat = (b.getNorthEast().lat() + b.getSouthWest().lat()) / 2;
        lng = (b.getNorthEast().lng() + b.getSouthWest().lng()) / 2;
      }
      placeMarker(lat, lng);
      reverseGeocode(lat, lng, true);
    });

    setMapReady(true);
  }

  function placeMarker(lat, lng) {
    if (markerRef.current) markerRef.current.setMap(null);
    markerRef.current = new window.google.maps.Marker({
      position: { lat, lng },
      map: mapObjRef.current,
      icon: {
        path: window.google.maps.SymbolPath.CIRCLE,
        scale: 10,
        fillColor: '#FFD700',
        fillOpacity: 1,
        strokeColor: '#fff',
        strokeWeight: 2,
      },
      animation: window.google.maps.Animation.DROP,
    });
    // Pulsing ring
    new window.google.maps.Circle({
      map: mapObjRef.current,
      center: { lat, lng },
      radius: 50000,
      strokeColor: '#FFD700',
      strokeOpacity: 0.3,
      strokeWeight: 1,
      fillColor: '#FFD700',
      fillOpacity: 0.04,
    });
  }

  function reverseGeocode(lat, lng, autoScan = false) {
    const gc = new window.google.maps.Geocoder();
    gc.geocode({ location: { lat, lng } }, (results, status) => {
      const name = status === 'OK' && results[0]
        ? results[0].formatted_address
        : `${lat.toFixed(4)}, ${lng.toFixed(4)}`;
      setGeoCtx({ lat, lng, name });
      if (autoScan) runScan(lat, lng, name);
    });
  }

  async function runScan(lat, lng, locationName) {
    setScanning(true);
    setScanResult(null);
    try {
      const res = await fetch(`${BACKEND}/api/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ lat, lng, target_mineral: 'gold', mode: 'full' }),
      });
      const data = await res.json();
      const an = data.analysis || data.gold_analysis || {};
      const result = {
        confidence: parseFloat(an.Confidence || 0),
        depth_m: parseFloat(an.Depth_Estimate?.Depth_m || 0),
        tonnes: parseInt(an.Depth_Estimate?.Estimated_Tonnes || 0),
        iron: parseFloat(an.Indicators?.Iron || 0),
        silica: parseFloat(an.Indicators?.Silica || 0),
        deposit_type: an.Indicators?.Deposit_Type || 'Unknown',
        location: locationName,
        lat, lng,
      };
      setScanResult(result);
      // Auto-inject into AI
      const summary = `🛰️ SmartGrid Scan — ${locationName}\n• Confidence: ${result.confidence}%\n• Depth: ${result.depth_m}m\n• Est. Tonnes: ${result.tonnes.toLocaleString()}\n• Iron index: ${result.iron} | Silica: ${result.silica}\n• Deposit type: ${result.deposit_type}`;
      sendMessage(`I just scanned this zone. Here are the results:\n\n${summary}\n\nWhat does this mean and what should I do next?`, result);
    } catch {
      setScanResult({ error: true });
    } finally {
      setScanning(false);
    }
  }

  /* ── File upload ── */
  async function handleFile(e) {
    const files = Array.from(e.target.files || []);
    if (!files.length) return;
    setUploading(true);
    const added = [];
    for (const file of files) {
      const ext = file.name.split('.').pop().toLowerCase();
      const isImage = ['jpg','jpeg','png','gif','webp'].includes(ext);
      if (isImage) {
        const base64 = await new Promise(r => { const fr = new FileReader(); fr.onload = ev => r(ev.target.result.split(',')[1]); fr.readAsDataURL(file); });
        added.push({ id: Date.now()+Math.random(), name: file.name, kind: 'image', base64, mediaType: file.type, preview: URL.createObjectURL(file) });
      } else {
        const form = new FormData(); form.append('file', file);
        try {
          const res = await fetch(`${BACKEND}/api/ai/extract-file`, { method: 'POST', body: form });
          const d = await res.json();
          added.push({ id: Date.now()+Math.random(), name: file.name, kind: 'doc', text: d.text || d.error });
        } catch { added.push({ id: Date.now()+Math.random(), name: file.name, kind: 'error' }); }
      }
    }
    setAttachments(p => [...p, ...added]);
    setUploading(false);
    if (fileRef.current) fileRef.current.value = '';
  }

  /* ── Send message ── */
  const sendMessage = useCallback(async (textOverride, scanCtx) => {
    const typed = (textOverride || input).trim();
    const snap = textOverride ? [] : [...attachments];
    if (!typed && snap.length === 0) return;
    if (!textOverride) { setInput(''); setAttachments([]); }

    let userContent = [];
    for (const a of snap) {
      if (a.kind === 'image') userContent.push({ type: 'image', source: { type: 'base64', media_type: a.mediaType, data: a.base64 } });
      else if (a.kind === 'doc') userContent.push({ type: 'text', text: `📎 ${a.name}\n\n${a.text}` });
    }
    if (typed) userContent.push({ type: 'text', text: typed });
    if (userContent.length === 1 && userContent[0].type === 'text') userContent = userContent[0].text;

    const userMsg = { role: 'user', content: userContent, _display: typed, _attachments: snap };
    const history = [...messages, userMsg];
    setMessages(history);
    setSending(true);

    // Build geo system context
    const ctx = scanCtx || scanResult;
    const geoNote = geoCtx
      ? `\n\nCURRENT GEO CONTEXT — The user is focused on: ${geoCtx.name} (${geoCtx.lat.toFixed(4)}, ${geoCtx.lng.toFixed(4)}).`
      : '';
    const scanNote = ctx
      ? `\n\nLATEST SMARTGRID SCAN RESULTS:\n- Location: ${ctx.location}\n- Confidence: ${ctx.confidence}%\n- Depth: ${ctx.depth_m}m\n- Estimated Tonnes: ${ctx.tonnes.toLocaleString()}\n- Iron Index: ${ctx.iron}\n- Silica Index: ${ctx.silica}\n- Deposit Type: ${ctx.deposit_type}`
      : '';
    const userNote = userInfo ? `\n\nUSER: ${userInfo.name} (${userInfo.email}${userInfo.country ? ', ' + userInfo.country : ''})` : '';

    try {
      const res = await fetch(`${BACKEND}/api/ai/chat-json`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          messages: history.map(m => ({ role: m.role, content: m.content })),
          session_context: `You are Xeltis GeoAI — the world's first geo-located AI for the mining and humanitarian sector. You have direct access to real satellite scan data via the Xeltis SmartGrid.${geoNote}${scanNote}${userNote}\n\nYou can: analyze geological zones, interpret spectral indices (Iron, Silica, SAR), estimate mineral potential, generate JORC/NI43-101 summaries, advise on field operations, and cross-reference humanitarian data with geographic context. Always be specific, cite coordinates and scan values, and give actionable recommendations.`,
        }),
      });
      const d = await res.json();
      if (res.status === 503) {
        setMessages(p => [...p, { role: 'assistant', content: '⚠️ AI service temporarily unavailable. Please retry in a moment.' }]);
      } else {
        setMessages(p => [...p, { role: 'assistant', content: d.content || d.error || 'No response received.' }]);
      }
    } catch {
      setMessages(p => [...p, { role: 'assistant', content: '⚠️ Connection error. Please check your network and retry.' }]);
    } finally {
      setSending(false);
      setTimeout(() => aiInputRef.current?.focus(), 50);
    }
  }, [input, attachments, messages, geoCtx, scanResult, userInfo]);

  /* ── Scroll to bottom ── */
  useEffect(() => { aiBottomRef.current?.scrollIntoView({ behavior: 'smooth' }); }, [messages, sending]);

  /* ── Toggle draw mode ── */
  function toggleDraw() {
    if (!drawingRef.current) return;
    const next = !drawMode;
    setDrawMode(next);
    drawingRef.current.setDrawingMode(next ? window.google.maps.drawing.OverlayType.RECTANGLE : null);
  }

  /* ── Save pin on map ── */
  function savePin() {
    if (!geoCtx || messages.length === 0) return;
    const pin = { ...geoCtx, id: Date.now(), messages: [...messages] };
    setPins(p => [...p, pin]);
    // Add glow marker
    if (mapObjRef.current) {
      const m = new window.google.maps.Marker({
        position: { lat: pin.lat, lng: pin.lng },
        map: mapObjRef.current,
        icon: {
          path: window.google.maps.SymbolPath.CIRCLE,
          scale: 8,
          fillColor: '#009EDB',
          fillOpacity: 1,
          strokeColor: '#fff',
          strokeWeight: 1.5,
        },
        title: pin.name,
      });
      m.addListener('click', () => {
        setGeoCtx({ lat: pin.lat, lng: pin.lng, name: pin.name });
        setMessages(pin.messages);
        setPanelOpen(true);
      });
      setMapPins(p => [...p, m]);
    }
  }

  const greeting = userInfo ? `How can I help you, ${userInfo.name.split(' ')[0]}?` : 'How can I help you?';

  return (
    <div style={{ display: 'flex', height: '100vh', overflow: 'hidden', background: '#000', fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif' }}>
      <AppSidebar active="geo-ai" />
      <div className="flex-1 page-main relative overflow-hidden" style={{ position: 'relative' }}>

      {/* ── GOOGLE MAP (fills content area) ── */}
      <div ref={mapRef} style={{ position: 'absolute', inset: 0, zIndex: 0 }} />

      {/* ── TOP BAR ── */}
      <div style={{ position: 'absolute', top: 0, left: 0, right: 0, zIndex: 10, padding: '12px 16px', display: 'flex', alignItems: 'center', gap: 12, background: 'linear-gradient(to bottom, rgba(0,0,0,0.8) 0%, transparent 100%)' }}>
        {/* Logo */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer' }} onClick={() => navigate('/map')}>
          <div style={{ width: 32, height: 32, borderRadius: 9, background: 'linear-gradient(135deg,#FFD700,#F0A500)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <Sparkles size={16} color="#1a1200" />
          </div>
          <span style={{ fontWeight: 800, fontSize: 16, color: '#fff', letterSpacing: '-0.3px' }}>Xeltis <span style={{ color: '#FFD700' }}>GeoAI</span></span>
        </div>

        {/* Geo context pill */}
        {geoCtx && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, padding: '5px 12px', borderRadius: 100, background: 'rgba(255,215,0,0.12)', border: '1px solid rgba(255,215,0,0.25)', backdropFilter: 'blur(8px)' }}>
            <MapPin size={12} color="#FFD700" />
            <span style={{ fontSize: 12, color: '#FFD700', fontWeight: 600, maxWidth: 300, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{geoCtx.name}</span>
          </div>
        )}

        {/* Live indicator */}
        <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 6, padding: '5px 12px', borderRadius: 100, background: 'rgba(0,0,0,0.5)', backdropFilter: 'blur(8px)', border: '1px solid rgba(255,255,255,0.08)' }}>
          <div style={{ width: 7, height: 7, borderRadius: '50%', background: '#22c55e', boxShadow: '0 0 6px #22c55e', animation: 'pulse 2s infinite' }} />
          <span style={{ fontSize: 11, color: 'rgba(255,255,255,0.6)', fontWeight: 600 }}>SmartGrid Live</span>
        </div>

        {/* Back */}
        <button onClick={() => navigate('/map')} style={{ padding: '7px 14px', borderRadius: 100, border: '1px solid rgba(255,255,255,0.12)', background: 'rgba(0,0,0,0.5)', color: 'rgba(255,255,255,0.6)', fontSize: 12, fontWeight: 600, cursor: 'pointer', backdropFilter: 'blur(8px)' }}>
          ← Map
        </button>
      </div>

      {/* ── LEFT TOOLBAR ── */}
      <div style={{ position: 'absolute', left: 16, top: '50%', transform: 'translateY(-50%)', zIndex: 10, display: 'flex', flexDirection: 'column', gap: 8 }}>
        {[
          { icon: <Target size={16} />, label: 'Click to scan', action: () => {}, active: false, tip: 'Click anywhere on the map to scan' },
          { icon: <Layers size={16} />, label: 'Draw zone', action: toggleDraw, active: drawMode, tip: 'Draw a rectangle to scan a zone' },
          { icon: <MapPin size={16} />, label: 'Save pin', action: savePin, active: false, tip: 'Pin this AI session to the map' },
          { icon: <Radio size={16} />, label: 'SmartGrid', action: () => geoCtx && runScan(geoCtx.lat, geoCtx.lng, geoCtx.name), active: scanning, tip: 'Run SmartGrid scan on current location' },
        ].map(({ icon, label, action, active, tip }) => (
          <button key={label} onClick={action} title={tip}
            style={{ width: 42, height: 42, borderRadius: 12, border: `1px solid ${active ? 'rgba(255,215,0,0.5)' : 'rgba(255,255,255,0.1)'}`, background: active ? 'rgba(255,215,0,0.15)' : 'rgba(0,0,0,0.6)', color: active ? '#FFD700' : 'rgba(255,255,255,0.5)', display: 'flex', alignItems: 'center', justifyContent: 'center', cursor: 'pointer', backdropFilter: 'blur(8px)', transition: 'all 0.2s' }}
            onMouseOver={e => { e.currentTarget.style.borderColor = 'rgba(255,215,0,0.4)'; e.currentTarget.style.color = '#FFD700'; }}
            onMouseOut={e => { if (!active) { e.currentTarget.style.borderColor = 'rgba(255,255,255,0.1)'; e.currentTarget.style.color = 'rgba(255,255,255,0.5)'; } }}>
            {icon}
          </button>
        ))}
      </div>

      {/* ── SCAN RESULT CARD (bottom-left) ── */}
      {scanResult && !scanResult.error && (
        <div style={{ position: 'absolute', bottom: 24, left: 70, zIndex: 10, background: 'rgba(0,0,0,0.85)', backdropFilter: 'blur(20px)', border: '1px solid rgba(255,215,0,0.2)', borderRadius: 16, padding: '14px 18px', minWidth: 240, maxWidth: 300 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
            <Zap size={14} color="#FFD700" />
            <span style={{ fontSize: 11, fontWeight: 700, color: '#FFD700', textTransform: 'uppercase', letterSpacing: '0.08em' }}>SmartGrid Result</span>
          </div>
          <div style={{ fontSize: 11, color: 'rgba(255,255,255,0.5)', marginBottom: 6, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{scanResult.location}</div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
            {[
              { label: 'Confidence', value: `${scanResult.confidence}%`, color: scanResult.confidence > 70 ? '#22c55e' : scanResult.confidence > 50 ? '#FFD700' : '#ef4444' },
              { label: 'Depth', value: `${scanResult.depth_m}m`, color: '#fff' },
              { label: 'Est. Tonnes', value: scanResult.tonnes > 0 ? scanResult.tonnes.toLocaleString() : '—', color: '#fff' },
              { label: 'Deposit', value: scanResult.deposit_type, color: '#009EDB' },
            ].map(({ label, value, color }) => (
              <div key={label} style={{ background: 'rgba(255,255,255,0.04)', borderRadius: 8, padding: '8px 10px' }}>
                <div style={{ fontSize: 9, color: 'rgba(255,255,255,0.35)', textTransform: 'uppercase', marginBottom: 3 }}>{label}</div>
                <div style={{ fontSize: 13, fontWeight: 700, color }}>{value}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ── SCANNING INDICATOR ── */}
      {scanning && (
        <div style={{ position: 'absolute', bottom: 24, left: 70, zIndex: 10, background: 'rgba(0,0,0,0.85)', backdropFilter: 'blur(20px)', border: '1px solid rgba(255,215,0,0.2)', borderRadius: 16, padding: '14px 18px', display: 'flex', alignItems: 'center', gap: 10 }}>
          <Loader2 size={16} color="#FFD700" style={{ animation: 'spin 1s linear infinite' }} />
          <span style={{ fontSize: 13, color: '#FFD700', fontWeight: 600 }}>SmartGrid scanning…</span>
        </div>
      )}

      {/* ── HINT (no location yet) ── */}
      {!geoCtx && mapReady && (
        <div style={{ position: 'absolute', bottom: 24, left: '50%', transform: 'translateX(-50%)', zIndex: 10, background: 'rgba(0,0,0,0.75)', backdropFilter: 'blur(12px)', border: '1px solid rgba(255,255,255,0.1)', borderRadius: 100, padding: '10px 20px', display: 'flex', alignItems: 'center', gap: 8 }}>
          <MapPin size={14} color="#FFD700" />
          <span style={{ fontSize: 13, color: 'rgba(255,255,255,0.7)', fontWeight: 500 }}>Click anywhere on the map to start a geo-located AI session</span>
        </div>
      )}

      {/* ── PANEL TOGGLE ── */}
      <button
        onClick={() => setPanelOpen(p => !p)}
        style={{ position: 'absolute', right: panelOpen ? 400 : 0, top: '50%', transform: 'translateY(-50%)', zIndex: 20, width: 28, height: 56, borderRadius: panelOpen ? '8px 0 0 8px' : '8px', background: 'rgba(0,0,0,0.8)', border: '1px solid rgba(255,255,255,0.1)', borderRight: panelOpen ? 'none' : undefined, color: 'rgba(255,255,255,0.5)', display: 'flex', alignItems: 'center', justifyContent: 'center', cursor: 'pointer', backdropFilter: 'blur(8px)', transition: 'right 0.3s ease' }}>
        {panelOpen ? <ChevronRight size={14} /> : <ChevronLeft size={14} />}
      </button>

      {/* ── AI PANEL (right drawer) ── */}
      <div style={{
        position: 'absolute', top: 0, right: 0, bottom: 0, width: 400,
        transform: panelOpen ? 'translateX(0)' : 'translateX(100%)',
        transition: 'transform 0.3s ease',
        zIndex: 15, display: 'flex', flexDirection: 'column',
        background: 'rgba(10,10,10,0.95)', backdropFilter: 'blur(24px)',
        borderLeft: '1px solid rgba(255,255,255,0.08)',
      }}>
        {/* Panel header */}
        <div style={{ padding: '14px 16px', borderBottom: '1px solid rgba(255,255,255,0.08)', display: 'flex', alignItems: 'center', gap: 10, flexShrink: 0 }}>
          <div style={{ width: 28, height: 28, borderRadius: 8, background: 'linear-gradient(135deg,#FFD700,#F0A500)', display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
            <Sparkles size={13} color="#1a1200" />
          </div>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ fontSize: 13, fontWeight: 700, color: '#fff' }}>Xeltis GeoAI</div>
            {geoCtx
              ? <div style={{ fontSize: 10, color: '#FFD700', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>📍 {geoCtx.name}</div>
              : <div style={{ fontSize: 10, color: 'rgba(255,255,255,0.3)' }}>Click map to set location</div>}
          </div>
          {messages.length > 0 && (
            <button onClick={() => { setMessages([]); setScanResult(null); }} title="New conversation"
              style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'rgba(255,255,255,0.3)', padding: 4, borderRadius: 6, display: 'flex' }}
              onMouseOver={e => e.currentTarget.style.color = '#fff'} onMouseOut={e => e.currentTarget.style.color = 'rgba(255,255,255,0.3)'}>
              <RotateCcw size={14} />
            </button>
          )}
        </div>

        {/* Messages */}
        <div style={{ flex: 1, overflowY: 'auto', padding: '16px' }}>
          {messages.length === 0 ? (
            <div style={{ paddingTop: 20 }}>
              <div style={{ textAlign: 'center', marginBottom: 28 }}>
                <div style={{ width: 56, height: 56, borderRadius: 16, margin: '0 auto 12px', background: 'linear-gradient(135deg,rgba(255,215,0,0.15),rgba(240,165,0,0.08))', border: '1px solid rgba(255,215,0,0.2)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                  <Sparkles size={24} color="#FFD700" />
                </div>
                <div style={{ fontSize: 16, fontWeight: 700, color: '#fff', marginBottom: 6 }}>{greeting}</div>
                <div style={{ fontSize: 12, color: 'rgba(255,255,255,0.35)', lineHeight: 1.6 }}>Click anywhere on the map to get instant geo-located AI analysis of that zone.</div>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {[
                  { icon: '🛰️', text: 'What minerals are likely here?', prompt: 'Based on the geo context, what minerals are most likely present in this zone and why?' },
                  { icon: '📊', text: 'Generate a JORC summary', prompt: 'Generate a preliminary JORC compliant summary for this location based on the SmartGrid scan data.' },
                  { icon: '💰', text: 'Estimate the economic value', prompt: 'Based on the scan results, estimate the economic value of this zone. Include commodity prices and tonnage.' },
                  { icon: '🌍', text: 'What are the field risks?', prompt: 'What are the main field operational risks for this location? Consider geography, logistics, security and environment.' },
                ].map(({ icon, text, prompt }) => (
                  <button key={text} onClick={() => sendMessage(prompt)}
                    style={{ padding: '11px 14px', borderRadius: 10, border: '1px solid rgba(255,255,255,0.08)', background: 'rgba(255,255,255,0.03)', color: 'rgba(255,255,255,0.7)', fontSize: 12, cursor: 'pointer', textAlign: 'left', display: 'flex', alignItems: 'center', gap: 10, transition: 'all 0.15s' }}
                    onMouseOver={e => { e.currentTarget.style.background = 'rgba(255,215,0,0.06)'; e.currentTarget.style.borderColor = 'rgba(255,215,0,0.2)'; }}
                    onMouseOut={e => { e.currentTarget.style.background = 'rgba(255,255,255,0.03)'; e.currentTarget.style.borderColor = 'rgba(255,255,255,0.08)'; }}>
                    <span style={{ fontSize: 16, flexShrink: 0 }}>{icon}</span>
                    <span style={{ lineHeight: 1.4 }}>{text}</span>
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <>
              {messages.map((msg, i) => (
                <div key={i} style={{ marginBottom: 20 }}>
                  <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10, flexDirection: msg.role === 'user' ? 'row-reverse' : 'row' }}>
                    <div style={{ width: 28, height: 28, borderRadius: '50%', flexShrink: 0,
                      background: msg.role === 'user' ? '#FFD700' : 'linear-gradient(135deg,rgba(255,215,0,0.2),rgba(240,165,0,0.1))',
                      border: msg.role === 'assistant' ? '1px solid rgba(255,215,0,0.2)' : 'none',
                      display: 'flex', alignItems: 'center', justifyContent: 'center', marginTop: 2 }}>
                      {msg.role === 'user'
                        ? <span style={{ fontSize: 11, fontWeight: 800, color: '#1a1200' }}>{userInfo?.name?.[0]?.toUpperCase() || 'U'}</span>
                        : <Sparkles size={12} color="#FFD700" />}
                    </div>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      {msg._attachments?.filter(a => a.kind === 'image').map(a => (
                        <img key={a.id} src={a.preview} alt={a.name} style={{ maxWidth: '100%', borderRadius: 8, marginBottom: 6, display: 'block' }} />
                      ))}
                      {msg._attachments?.filter(a => a.kind === 'doc').map(a => (
                        <div key={a.id} style={{ display: 'inline-flex', alignItems: 'center', gap: 5, padding: '4px 10px', borderRadius: 6, background: 'rgba(255,255,255,0.06)', fontSize: 11, color: 'rgba(255,255,255,0.5)', marginBottom: 6 }}>📄 {a.name}</div>
                      ))}
                      {(msg._display || typeof msg.content === 'string') && (
                        <div style={{ fontSize: 13, lineHeight: 1.7, color: '#e5e5e5', background: msg.role === 'user' ? 'rgba(255,215,0,0.08)' : 'transparent', padding: msg.role === 'user' ? '10px 12px' : '0', borderRadius: msg.role === 'user' ? 12 : 0, whiteSpace: 'pre-wrap', wordBreak: 'break-word', border: msg.role === 'user' ? '1px solid rgba(255,215,0,0.12)' : 'none' }}>
                          {msg._display || msg.content}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              ))}
              {sending && (
                <div style={{ display: 'flex', gap: 10, marginBottom: 20 }}>
                  <div style={{ width: 28, height: 28, borderRadius: '50%', background: 'linear-gradient(135deg,rgba(255,215,0,0.2),rgba(240,165,0,0.1))', border: '1px solid rgba(255,215,0,0.2)', display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                    <Sparkles size={12} color="#FFD700" />
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 5, paddingTop: 8 }}>
                    {[0,1,2].map(j => <div key={j} style={{ width: 5, height: 5, borderRadius: '50%', background: '#FFD700', opacity: 0.6, animation: `aiDot 1.2s ease-in-out ${j*0.2}s infinite` }} />)}
                  </div>
                </div>
              )}
              <div ref={aiBottomRef} />
            </>
          )}
        </div>

        {/* Input */}
        <div style={{ padding: '10px 12px 14px', flexShrink: 0, borderTop: '1px solid rgba(255,255,255,0.06)' }}>
          {attachments.length > 0 && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginBottom: 8 }}>
              {attachments.map(a => (
                <div key={a.id} style={{ display: 'flex', alignItems: 'center', gap: 5, padding: '4px 8px', borderRadius: 20, background: 'rgba(255,255,255,0.08)', border: '1px solid rgba(255,255,255,0.1)', fontSize: 11, color: '#fff', maxWidth: 160 }}>
                  {a.kind === 'image' ? <img src={a.preview} alt="" style={{ width: 16, height: 16, borderRadius: 3, objectFit: 'cover' }} /> : '📄'}
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: 1 }}>{a.name}</span>
                  <button onClick={() => setAttachments(p => p.filter(x => x.id !== a.id))} style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'rgba(255,255,255,0.4)', padding: 0, display: 'flex' }}><XIcon size={10} /></button>
                </div>
              ))}
            </div>
          )}
          <div style={{ background: '#1a1a1a', borderRadius: 14, border: '1px solid rgba(255,255,255,0.1)', overflow: 'hidden' }}>
            <div style={{ display: 'flex', alignItems: 'flex-end', padding: '10px 10px 8px' }}>
              <input ref={fileRef} type="file" multiple accept="image/*,.pdf,.docx,.xlsx,.csv,.txt" style={{ display: 'none' }} onChange={handleFile} />
              <button onClick={() => fileRef.current?.click()} title="Attach file" disabled={uploading}
                style={{ padding: 6, border: 'none', background: 'transparent', cursor: 'pointer', color: 'rgba(255,255,255,0.3)', display: 'flex', flexShrink: 0, borderRadius: 7, transition: 'color 0.15s' }}
                onMouseOver={e => e.currentTarget.style.color = '#FFD700'} onMouseOut={e => e.currentTarget.style.color = 'rgba(255,255,255,0.3)'}>
                {uploading ? <Loader2 size={16} style={{ animation: 'spin 1s linear infinite' }} /> : <Paperclip size={16} />}
              </button>
              <textarea ref={aiInputRef} rows={1} value={input}
                onChange={e => { setInput(e.target.value); e.target.style.height = 'auto'; e.target.style.height = Math.min(e.target.scrollHeight, 120) + 'px'; }}
                onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMessage(); } }}
                placeholder={geoCtx ? `Ask about ${geoCtx.name.split(',')[0]}…` : 'Click the map first, then ask…'}
                style={{ flex: 1, background: 'none', border: 'none', outline: 'none', resize: 'none', color: '#fff', fontSize: 13, lineHeight: 1.5, maxHeight: 120, overflowY: 'auto', fontFamily: 'inherit', padding: '2px 8px' }} />
              <button onClick={() => sendMessage()} disabled={(!input.trim() && attachments.length === 0) || sending}
                style={{ width: 32, height: 32, borderRadius: 9, border: 'none', cursor: 'pointer', flexShrink: 0,
                  background: (input.trim() || attachments.length > 0) && !sending ? '#FFD700' : 'rgba(255,255,255,0.08)',
                  color: (input.trim() || attachments.length > 0) && !sending ? '#1a1200' : 'rgba(255,255,255,0.3)',
                  display: 'flex', alignItems: 'center', justifyContent: 'center', transition: 'all 0.2s' }}>
                {sending ? <Loader2 size={14} style={{ animation: 'spin 1s linear infinite' }} /> : <Send size={14} />}
              </button>
            </div>
            <div style={{ padding: '0 12px 6px', fontSize: 10, color: 'rgba(255,255,255,0.15)', textAlign: 'center' }}>
              Claude Sonnet · SmartGrid connected · PDF, Word, Excel, Images supported
            </div>
          </div>
        </div>
      </div>

      <style>{`
        @keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
        @keyframes aiDot { 0%,80%,100% { opacity: 0.2; transform: scale(0.8); } 40% { opacity: 1; transform: scale(1.2); } }
        @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.4; } }
      `}</style>
      </div>
    </div>
  );
}
