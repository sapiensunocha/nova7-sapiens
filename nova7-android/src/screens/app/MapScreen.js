import React, { useState, useRef, useCallback, useEffect } from 'react';
import {
  View, Text, TouchableOpacity, StyleSheet, Modal,
  ScrollView, ActivityIndicator, Alert, SafeAreaView,
  TextInput, FlatList, Keyboard, Platform, Animated, Easing,
} from 'react-native';
import { WebView } from 'react-native-webview';
import { Ionicons } from '@expo/vector-icons';
import { useNavigation } from '@react-navigation/native';
import * as Location from 'expo-location';
import { colors, radius, spacing } from '../../config/theme';
import { API_BASE, ENGINES } from '../../services/api';
import { useAuth } from '../../context/AuthContext';
import { useNetwork } from '../../context/NetworkContext';
import { cacheSingleScan } from '../../services/offlineCache';
import { analyzeOffline } from '../../services/offlineAnalysis';
import { DRC_ZONES } from '../../services/drcOfflineData';
import ScanningOverlay from '../../components/ScanningOverlay';
import OfflineBanner from '../../components/OfflineBanner';

// ─── Leaflet map HTML ────────────────────────────────────────────────────────
const MAP_HTML = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1,user-scalable=no"/>
  <link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"/>
  <script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
  <style>
    *{margin:0;padding:0;box-sizing:border-box}
    html,body,#map{width:100%;height:100%;background:#0a0a0a}
    .leaflet-container{background:#0a0a0a}
    .leaflet-control-zoom{border:1px solid #2a2a2a!important}
    .leaflet-control-zoom a{background:#131313!important;color:#f59e0b!important;border-color:#2a2a2a!important}
    .pin-ring{width:24px;height:24px;border-radius:12px;background:rgba(245,158,11,0.25);border:2.5px solid #f59e0b;display:flex;align-items:center;justify-content:center}
    .pin-dot{width:8px;height:8px;border-radius:4px;background:#f59e0b}
    .loc-ring{width:20px;height:20px;border-radius:10px;background:rgba(99,102,241,0.3);border:2px solid #6366f1;display:flex;align-items:center;justify-content:center}
    .loc-dot{width:6px;height:6px;border-radius:3px;background:#6366f1}
  </style>
</head>
<body>
<div id="map"></div>
<script>
  var API='${API_BASE}';
  var map=L.map('map',{zoomControl:true,center:[-2.5,28.8],zoom:7});
  var bases={
    dark:L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png',{attribution:'©CARTO',maxZoom:19}),
    satellite:L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}',{attribution:'©Esri',maxZoom:19}),
    topo:L.tileLayer('https://{s}.tile.opentopomap.org/{z}/{x}/{y}.png',{attribution:'©OpenTopoMap',maxZoom:17})
  };
  bases.dark.addTo(map);
  var overlay=null, selMarker=null, myMarker=null;

  function post(d){window.ReactNativeWebView&&window.ReactNativeWebView.postMessage(JSON.stringify(d));}

  function makePin(type){
    var cls=type==='me'?'loc-ring':'pin-ring';
    var dot=type==='me'?'loc-dot':'pin-dot';
    return L.divIcon({html:'<div class="'+cls+'"><div class="'+dot+'"></div></div>',className:'',iconSize:[type==='me'?20:24,type==='me'?20:24],iconAnchor:[type==='me'?10:12,type==='me'?10:12]});
  }

  function setOverlay(layer){
    if(overlay){map.removeLayer(overlay);overlay=null;}
    if(layer&&layer!=='none'){overlay=L.tileLayer(API+'/api/gee_tiles/'+layer+'/{z}/{x}/{y}',{opacity:0.75,maxZoom:16});overlay.addTo(map);}
  }
  function setBase(name){Object.values(bases).forEach(l=>map.removeLayer(l));if(bases[name])bases[name].addTo(map);}

  map.on('click',function(e){
    var lat=parseFloat(e.latlng.lat.toFixed(6)),lng=parseFloat(e.latlng.lng.toFixed(6));
    if(selMarker)map.removeLayer(selMarker);
    selMarker=L.marker([lat,lng],{icon:makePin('sel')}).addTo(map);
    post({type:'tap',lat,lng});
  });

  document.addEventListener('message',function(e){
    try{
      var m=JSON.parse(e.data);
      if(m.type==='overlay')setOverlay(m.layer);
      if(m.type==='base')setBase(m.name);
      if(m.type==='flyTo'){
        var lt=parseFloat(m.lat),ln=parseFloat(m.lng);
        map.flyTo([lt,ln],m.zoom||13,{duration:1.3});
        if(selMarker)map.removeLayer(selMarker);
        selMarker=L.marker([lt,ln],{icon:makePin('sel')}).addTo(map);
        post({type:'tap',lat:lt,lng:ln});
      }
      if(m.type==='myLocation'){
        var lt=parseFloat(m.lat),ln=parseFloat(m.lng);
        if(myMarker)map.removeLayer(myMarker);
        myMarker=L.marker([lt,ln],{icon:makePin('me')}).addTo(map).bindPopup('You are here').openPopup();
        map.flyTo([lt,ln],14,{duration:1.2});
      }
      if(m.type==='clear'){if(selMarker){map.removeLayer(selMarker);selMarker=null;}}
    }catch(_){}
  });
  post({type:'ready'});
</script>
</body>
</html>`;

const LAYERS = [
  { id: 'none',      label: 'None',      icon: 'layers-outline' },
  { id: 'ndvi',      label: 'NDVI',      icon: 'leaf' },
  { id: 'elevation', label: 'Elevation', icon: 'trending-up' },
  { id: 'slope',     label: 'Slope',     icon: 'git-branch' },
  { id: 'radar',     label: 'Radar',     icon: 'radio' },
];
const BASE_MAPS = [
  { id: 'dark',      label: 'Dark' },
  { id: 'satellite', label: 'Sat' },
  { id: 'topo',      label: 'Topo' },
];

export default function MapScreen() {
  const navigation = useNavigation();
  const { session, supabase } = useAuth();
  const { isOnline } = useNetwork();
  const webRef = useRef(null);
  const [showDrcZones, setShowDrcZones] = useState(false);

  const [selected,      setSelected]      = useState(null);
  const [activeLayer,   setActiveLayer]   = useState('none');
  const [baseMap,       setBaseMap]       = useState('dark');
  const [showLayers,    setShowLayers]    = useState(false);
  const [showEngines,   setShowEngines]   = useState(false);
  const [loading,       setLoading]       = useState(false);
  const [locating,      setLocating]      = useState(false);
  const [scanningEngine, setScanningEngine] = useState(null);

  // Animate analyze button on point select
  const analyzeBtnScale = useRef(new Animated.Value(0.9)).current;
  const analyzeBtnOp    = useRef(new Animated.Value(0)).current;
  useEffect(() => {
    if (selected) {
      Animated.parallel([
        Animated.spring(analyzeBtnScale, { toValue: 1, useNativeDriver: true, speed: 14, bounciness: 8 }),
        Animated.timing(analyzeBtnOp, { toValue: 1, duration: 250, useNativeDriver: true }),
      ]).start();
    } else {
      Animated.parallel([
        Animated.spring(analyzeBtnScale, { toValue: 0.9, useNativeDriver: true, speed: 20 }),
        Animated.timing(analyzeBtnOp, { toValue: 0, duration: 200, useNativeDriver: true }),
      ]).start();
    }
  }, [selected]);

  // Search state
  const [searchText,    setSearchText]    = useState('');
  const [searchResults, setSearchResults] = useState([]);
  const [searchLoading, setSearchLoading] = useState(false);
  const [showSearch,    setShowSearch]    = useState(false);
  const [showCoordInput,setShowCoordInput]= useState(false);
  const [coordInput,    setCoordInput]    = useState('');

  // Engine params (mineral selector etc.)
  const [engineParams,  setEngineParams]  = useState({});
  const [pendingEngine, setPendingEngine] = useState(null);

  const sendToMap = (data) => {
    webRef.current?.injectJavaScript(
      `document.dispatchEvent(new MessageEvent('message',{data:${JSON.stringify(JSON.stringify(data))}}));true;`
    );
  };

  const handleMessage = useCallback((event) => {
    try {
      const msg = JSON.parse(event.nativeEvent.data);
      if (msg.type === 'tap') setSelected({ lat: msg.lat, lng: msg.lng });
    } catch (_) {}
  }, []);

  // ── Geolocation ────────────────────────────────────────────────────────────
  const geolocate = async () => {
    setLocating(true);
    try {
      const { status } = await Location.requestForegroundPermissionsAsync();
      if (status !== 'granted') {
        Alert.alert('Permission denied', 'Location access is needed to center the map on you.');
        return;
      }
      const loc = await Location.getCurrentPositionAsync({ accuracy: Location.Accuracy.High });
      const { latitude: lat, longitude: lng } = loc.coords;
      setSelected({ lat: parseFloat(lat.toFixed(6)), lng: parseFloat(lng.toFixed(6)) });
      sendToMap({ type: 'myLocation', lat, lng });
    } catch (e) {
      Alert.alert('Location error', e.message);
    } finally {
      setLocating(false);
    }
  };

  // ── Nominatim search ────────────────────────────────────────────────────────
  const searchPlace = async (text) => {
    if (!text.trim()) { setSearchResults([]); return; }
    setSearchLoading(true);
    try {
      const url = `https://nominatim.openstreetmap.org/search?q=${encodeURIComponent(text)}&format=json&limit=6&accept-language=en`;
      const res  = await fetch(url, { headers: { 'User-Agent': 'Nova7MiningApp/2.0' } });
      const json = await res.json();
      setSearchResults(json.map(r => ({
        name:    r.display_name,
        lat:     parseFloat(parseFloat(r.lat).toFixed(6)),
        lng:     parseFloat(parseFloat(r.lon).toFixed(6)),
        type:    r.type,
      })));
    } catch (_) {
      setSearchResults([]);
    } finally {
      setSearchLoading(false);
    }
  };

  // ── Coordinate paste ────────────────────────────────────────────────────────
  const flyToCoords = () => {
    const parts = coordInput.replace(/\s/g,'').split(/[,;\/]/);
    if (parts.length < 2) {
      Alert.alert('Format', 'Enter as: -1.94, 30.06');
      return;
    }
    const lat = parseFloat(parts[0]), lng = parseFloat(parts[1]);
    if (isNaN(lat) || isNaN(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
      Alert.alert('Invalid', 'Check your coordinates.');
      return;
    }
    setCoordInput('');
    setShowCoordInput(false);
    setSelected({ lat, lng });
    sendToMap({ type: 'flyTo', lat, lng, zoom: 13 });
  };

  // ── Select search result ─────────────────────────────────────────────────────
  const selectResult = (item) => {
    setSearchText(item.name.split(',')[0]);
    setSearchResults([]);
    setShowSearch(false);
    Keyboard.dismiss();
    setSelected({ lat: item.lat, lng: item.lng });
    sendToMap({ type: 'flyTo', lat: item.lat, lng: item.lng, zoom: 13 });
  };

  // ── Run engine ───────────────────────────────────────────────────────────────
  const runEngine = async (engine, params = {}) => {
    if (!selected) return Alert.alert('Aucun point', 'Tapez sur la carte ou cherchez un lieu d\'abord.');
    setShowEngines(false);
    setPendingEngine(null);
    setLoading(true);
    setScanningEngine(engine);

    if (!isOnline) {
      try {
        const offlineResult = await analyzeOffline(selected.lat, selected.lng, engine.id, params);
        const scanRecord = {
          id: `local_${Date.now()}`,
          user_id: session?.user.id,
          engine: engine.id,
          lat: selected.lat, lng: selected.lng,
          scan_type: engine.id.toLowerCase(),
          result_data: offlineResult,
          created_at: new Date().toISOString(),
        };
        await cacheSingleScan(scanRecord);
        setLoading(false);
        setScanningEngine(null);
        navigation.navigate('Result', { engine, lat: selected.lat, lng: selected.lng, data: offlineResult });
      } catch (err) {
        setLoading(false);
        setScanningEngine(null);
        Alert.alert('Analyse hors ligne échouée', err.message || 'Erreur lors de l\'analyse locale.');
      }
      return;
    }

    try {
      const resp = await engine.call(selected.lat, selected.lng, params);
      const scanRecord = {
        user_id: session?.user.id, engine: engine.id,
        lat: selected.lat, lng: selected.lng,
        scan_type: engine.id.toLowerCase(), result_data: resp.data,
        created_at: new Date().toISOString(),
      };
      if (supabase && session) {
        supabase.from('user_scans').insert(scanRecord).then(() => {});
      }
      await cacheSingleScan({ id: `local_${Date.now()}`, ...scanRecord });
      setLoading(false);
      setScanningEngine(null);
      navigation.navigate('Result', { engine, lat: selected.lat, lng: selected.lng, data: resp.data });
    } catch (err) {
      setLoading(false);
      setScanningEngine(null);
      Alert.alert('Analyse échouée', err.response?.data?.error || err.message || 'Erreur serveur');
    }
  };

  const openDrcZone = (zone) => {
    setShowDrcZones(false);
    setSelected({ lat: zone.lat, lng: zone.lng });
    sendToMap({ type: 'flyTo', lat: zone.lat, lng: zone.lng, zoom: 11 });
    if (!isOnline) {
      // Show pre-bundled offline data
      const eng = ENGINES[0]; // Mining engine as fallback
      navigation.navigate('Result', {
        engine: { ...eng, title: zone.name, icon: zone.icon, accentColor: zone.color },
        lat: zone.lat, lng: zone.lng,
        data: {
          location: zone.name,
          region: zone.region,
          ...zone.preview,
          _offline: true,
          minerals: zone.minerals,
        },
      });
    }
  };

  const onEnginePress = (eng) => {
    if (eng.fields && eng.fields.length > 0) {
      setEngineParams({});
      setPendingEngine(eng);
    } else {
      runEngine(eng, {});
    }
  };

  return (
    <View style={{ flex: 1, backgroundColor: colors.bg }}>
      <ScanningOverlay visible={loading} engine={scanningEngine} lat={selected?.lat} lng={selected?.lng} />
      <OfflineBanner />

      <WebView
        ref={webRef}
        source={{ html: MAP_HTML }}
        style={{ flex: 1 }}
        onMessage={handleMessage}
        javaScriptEnabled domStorageEnabled
        mixedContentMode="always"
        allowsInlineMediaPlayback
        scrollEnabled={false}
      />

      {/* ── Top bar ── */}
      <SafeAreaView style={styles.topBar} pointerEvents="box-none">
        <View style={styles.topInner} pointerEvents="box-none">

          {/* Search row */}
          <View style={styles.searchRow}>
            <TouchableOpacity style={styles.searchBox} onPress={() => { setShowSearch(true); }}>
              <Ionicons name="search" size={15} color={colors.textMuted} />
              <Text style={styles.searchPlaceholder} numberOfLines={1}>
                {searchText || 'Search location…'}
              </Text>
            </TouchableOpacity>

            {/* My location */}
            <TouchableOpacity style={styles.iconBtn} onPress={geolocate} disabled={locating}>
              {locating
                ? <ActivityIndicator size="small" color={colors.accent} />
                : <Ionicons name="navigate" size={18} color={colors.accent} />}
            </TouchableOpacity>

            {/* Coordinate input */}
            <TouchableOpacity style={styles.iconBtn} onPress={() => setShowCoordInput(true)}>
              <Ionicons name="keypad-outline" size={18} color={colors.textSub} />
            </TouchableOpacity>
          </View>

          {/* Coord badge + base maps */}
          <View style={styles.subRow}>
            <View style={styles.coordBadge}>
              <Ionicons name="location" size={12} color={colors.accent} />
              <Text style={styles.coordText}>
                {selected ? `${selected.lat.toFixed(5)}, ${selected.lng.toFixed(5)}` : 'No point selected'}
              </Text>
              {selected && (
                <TouchableOpacity onPress={() => { setSelected(null); sendToMap({ type: 'clear' }); }}>
                  <Ionicons name="close-circle" size={14} color={colors.textMuted} />
                </TouchableOpacity>
              )}
            </View>
            <View style={styles.baseRow}>
              {BASE_MAPS.map(b => (
                <TouchableOpacity key={b.id}
                  style={[styles.baseBtn, baseMap === b.id && styles.baseBtnActive]}
                  onPress={() => { setBaseMap(b.id); sendToMap({ type: 'base', name: b.id }); }}>
                  <Text style={[styles.baseBtnText, baseMap === b.id && { color: colors.bg }]}>{b.label}</Text>
                </TouchableOpacity>
              ))}
            </View>
          </View>
        </View>
      </SafeAreaView>

      {/* Layer FAB */}
      <TouchableOpacity style={styles.layerFab} onPress={() => setShowLayers(true)}>
        <Ionicons name="layers" size={20} color={activeLayer !== 'none' ? colors.accent : colors.textSub} />
      </TouchableOpacity>

      {/* DRC Zones FAB — always available, useful offline */}
      <TouchableOpacity
        style={[styles.layerFab, { top: '58%', backgroundColor: isOnline ? 'rgba(10,10,10,0.92)' : 'rgba(220,38,38,0.9)' }]}
        onPress={() => setShowDrcZones(true)}
      >
        <Text style={{ fontSize: 14 }}>🇨🇩</Text>
      </TouchableOpacity>

      {/* Animated Analyze FAB — appears when a point is selected */}
      <Animated.View style={[styles.analyzeFabWrap, { opacity: analyzeBtnOp, transform: [{ scale: analyzeBtnScale }] }]} pointerEvents={selected ? 'auto' : 'none'}>
        <TouchableOpacity
          style={styles.analyzeBtn}
          onPress={() => setShowEngines(true)}
          activeOpacity={0.88}
        >
          <Ionicons name="flash" size={18} color={colors.bg} />
          <Text style={styles.analyzeBtnText}>Analyze This Location</Text>
          <View style={styles.analyzePulse} />
        </TouchableOpacity>
      </Animated.View>

      {/* ── Search Modal ── */}
      <Modal visible={showSearch} transparent animationType="fade" onRequestClose={() => { setShowSearch(false); setSearchResults([]); }}>
        <View style={styles.searchModal}>
          <SafeAreaView>
            <View style={styles.searchInputRow}>
              <Ionicons name="search" size={18} color={colors.textMuted} style={{ marginRight: 8 }} />
              <TextInput
                style={styles.searchInput}
                placeholder="City, country, region…"
                placeholderTextColor={colors.textMuted}
                value={searchText}
                autoFocus
                onChangeText={t => { setSearchText(t); searchPlace(t); }}
                onSubmitEditing={() => searchPlace(searchText)}
                returnKeyType="search"
              />
              {searchLoading
                ? <ActivityIndicator size="small" color={colors.accent} />
                : <TouchableOpacity onPress={() => { setShowSearch(false); setSearchResults([]); }}>
                    <Ionicons name="close" size={20} color={colors.textMuted} />
                  </TouchableOpacity>}
            </View>

            {/* Quick actions */}
            <View style={styles.quickRow}>
              <TouchableOpacity style={styles.quickBtn} onPress={() => { setShowSearch(false); setShowCoordInput(true); }}>
                <Ionicons name="keypad-outline" size={14} color={colors.accent} />
                <Text style={styles.quickBtnText}>Enter coordinates</Text>
              </TouchableOpacity>
              <TouchableOpacity style={styles.quickBtn} onPress={() => { setShowSearch(false); geolocate(); }}>
                <Ionicons name="navigate" size={14} color={colors.accent} />
                <Text style={styles.quickBtnText}>My location</Text>
              </TouchableOpacity>
            </View>

            {searchResults.length > 0 && (
              <FlatList
                data={searchResults}
                keyExtractor={(_, i) => String(i)}
                style={styles.resultList}
                keyboardShouldPersistTaps="always"
                renderItem={({ item }) => (
                  <TouchableOpacity style={styles.resultRow} onPress={() => selectResult(item)}>
                    <Ionicons name="location-outline" size={16} color={colors.accent} style={{ marginRight: 10, marginTop: 2 }} />
                    <View style={{ flex: 1 }}>
                      <Text style={styles.resultName} numberOfLines={1}>{item.name.split(',')[0]}</Text>
                      <Text style={styles.resultSub} numberOfLines={1}>{item.name}</Text>
                      <Text style={styles.resultCoord}>{item.lat}, {item.lng}</Text>
                    </View>
                  </TouchableOpacity>
                )}
              />
            )}
          </SafeAreaView>
        </View>
      </Modal>

      {/* ── Coordinate Input Modal ── */}
      <Modal visible={showCoordInput} transparent animationType="slide" onRequestClose={() => setShowCoordInput(false)}>
        <TouchableOpacity style={styles.modalBg} activeOpacity={1} onPress={() => setShowCoordInput(false)} />
        <View style={styles.bottomSheet}>
          <View style={styles.sheetHandle} />
          <Text style={styles.sheetTitle}>Enter Coordinates</Text>
          <Text style={styles.sheetSub}>Latitude, Longitude — e.g. -1.94, 30.06</Text>
          <TextInput
            style={styles.coordInputBox}
            placeholder="-1.940000, 30.060000"
            placeholderTextColor={colors.textMuted}
            value={coordInput}
            onChangeText={setCoordInput}
            keyboardType="numbers-and-punctuation"
            autoFocus
            returnKeyType="go"
            onSubmitEditing={flyToCoords}
          />
          <TouchableOpacity style={styles.goBtn} onPress={flyToCoords}>
            <Ionicons name="navigate-circle" size={20} color={colors.bg} />
            <Text style={styles.goBtnText}>Go to Location</Text>
          </TouchableOpacity>
        </View>
      </Modal>

      {/* ── Layer Picker Modal ── */}
      <Modal visible={showLayers} transparent animationType="slide" onRequestClose={() => setShowLayers(false)}>
        <TouchableOpacity style={styles.modalBg} activeOpacity={1} onPress={() => setShowLayers(false)} />
        <View style={styles.bottomSheet}>
          <View style={styles.sheetHandle} />
          <Text style={styles.sheetTitle}>Satellite Overlay</Text>
          <View style={styles.layerGrid}>
            {LAYERS.map(l => (
              <TouchableOpacity key={l.id}
                style={[styles.layerChip, activeLayer === l.id && styles.layerChipActive]}
                onPress={() => { setActiveLayer(l.id); sendToMap({ type: 'overlay', layer: l.id }); setShowLayers(false); }}>
                <Ionicons name={l.icon} size={16} color={activeLayer === l.id ? colors.bg : colors.textSub} />
                <Text style={[styles.layerChipText, activeLayer === l.id && { color: colors.bg }]}>{l.label}</Text>
              </TouchableOpacity>
            ))}
          </View>
        </View>
      </Modal>

      {/* ── Engine Picker Modal ── */}
      <Modal visible={showEngines} transparent animationType="slide" onRequestClose={() => setShowEngines(false)}>
        <TouchableOpacity style={styles.modalBg} activeOpacity={1} onPress={() => setShowEngines(false)} />
        <View style={[styles.bottomSheet, { maxHeight: '75%' }]}>
          <View style={styles.sheetHandle} />
          <Text style={styles.sheetTitle}>Choose Analysis Engine</Text>
          {selected && (
            <Text style={styles.sheetSub}>{selected.lat.toFixed(5)}°N, {selected.lng.toFixed(5)}°E</Text>
          )}
          <ScrollView showsVerticalScrollIndicator={false}>
            {ENGINES.map(eng => (
              <TouchableOpacity key={eng.id}
                style={[styles.engineRow, { borderLeftColor: eng.accentColor, backgroundColor: eng.bgColor }]}
                onPress={() => onEnginePress(eng)} activeOpacity={0.8}>
                <Text style={styles.engineIcon}>{eng.icon}</Text>
                <View style={{ flex: 1 }}>
                  <Text style={[styles.engineTitle, { color: eng.accentColor }]}>{eng.title}</Text>
                  <Text style={styles.engineSub}>{eng.sub}</Text>
                </View>
                <Ionicons name={eng.fields?.length ? 'options-outline' : 'chevron-forward'} size={15} color={colors.textMuted} />
              </TouchableOpacity>
            ))}
          </ScrollView>
        </View>
      </Modal>

      {/* ── DRC Zones Modal ── */}
      <Modal visible={showDrcZones} transparent animationType="slide" onRequestClose={() => setShowDrcZones(false)}>
        <TouchableOpacity style={styles.modalBg} activeOpacity={1} onPress={() => setShowDrcZones(false)} />
        <View style={[styles.bottomSheet, { maxHeight: '75%' }]}>
          <View style={styles.sheetHandle} />
          <Text style={styles.sheetTitle}>🇨🇩 Zones Minières DRC</Text>
          <Text style={styles.sheetSub}>
            {isOnline ? 'Sélectionnez une zone pour l\'analyser' : 'Données hors ligne disponibles · Appuyez pour voir'}
          </Text>
          <ScrollView showsVerticalScrollIndicator={false}>
            {DRC_ZONES.map(zone => (
              <TouchableOpacity
                key={zone.id}
                style={[styles.engineRow, { borderLeftColor: zone.color, backgroundColor: zone.color + '15' }]}
                onPress={() => openDrcZone(zone)}
                activeOpacity={0.8}
              >
                <Text style={styles.engineIcon}>{zone.icon}</Text>
                <View style={{ flex: 1 }}>
                  <Text style={[styles.engineTitle, { color: zone.color }]}>{zone.name}</Text>
                  <Text style={styles.engineSub}>{zone.region} · {zone.minerals.join(', ')}</Text>
                </View>
                <Ionicons name={isOnline ? 'chevron-forward' : 'cloud-offline-outline'} size={15} color={colors.textMuted} />
              </TouchableOpacity>
            ))}
          </ScrollView>
        </View>
      </Modal>

      {/* ── Engine Params Modal (mineral / focus selector) ── */}
      {pendingEngine && (
        <Modal visible={!!pendingEngine} transparent animationType="slide" onRequestClose={() => setPendingEngine(null)}>
          <TouchableOpacity style={styles.modalBg} activeOpacity={1} onPress={() => setPendingEngine(null)} />
          <View style={[styles.bottomSheet, { maxHeight: '60%' }]}>
            <View style={styles.sheetHandle} />
            <Text style={styles.sheetTitle}>{pendingEngine.icon} {pendingEngine.title}</Text>
            <Text style={styles.sheetSub}>{pendingEngine.sub}</Text>
            <ScrollView showsVerticalScrollIndicator={false}>
              {pendingEngine.fields.map(field => (
                <View key={field.key} style={{ marginTop: 16 }}>
                  <Text style={styles.fieldLabel}>{field.label}</Text>
                  <ScrollView horizontal showsHorizontalScrollIndicator={false}>
                    <View style={styles.chipRow}>
                      {field.options.map(opt => {
                        const active = (engineParams[field.key] || field.placeholder) === opt;
                        return (
                          <TouchableOpacity key={opt}
                            style={[styles.optChip, active && { backgroundColor: pendingEngine.accentColor, borderColor: pendingEngine.accentColor }]}
                            onPress={() => setEngineParams(p => ({ ...p, [field.key]: opt }))}>
                            <Text style={[styles.optChipText, active && { color: colors.bg }]}>{opt}</Text>
                          </TouchableOpacity>
                        );
                      })}
                    </View>
                  </ScrollView>
                </View>
              ))}
            </ScrollView>
            <TouchableOpacity
              style={[styles.goBtn, { backgroundColor: pendingEngine.accentColor, marginTop: 20 }]}
              onPress={() => runEngine(pendingEngine, engineParams)}>
              <Ionicons name="scan-circle-outline" size={20} color={colors.bg} />
              <Text style={styles.goBtnText}>Run Analysis</Text>
            </TouchableOpacity>
          </View>
        </Modal>
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  topBar: { position: 'absolute', top: 0, left: 0, right: 0, zIndex: 10 },
  topInner: { paddingTop: Platform.OS === 'android' ? 40 : 48, paddingHorizontal: 12, gap: 8 },

  searchRow: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  searchBox: {
    flex: 1, flexDirection: 'row', alignItems: 'center', gap: 8,
    backgroundColor: 'rgba(10,10,10,0.92)', borderRadius: radius.full,
    paddingHorizontal: 14, paddingVertical: 9,
    borderWidth: 0.5, borderColor: colors.border,
  },
  searchPlaceholder: { flex: 1, fontSize: 13, color: colors.textMuted },
  iconBtn: {
    width: 40, height: 40, borderRadius: 20,
    backgroundColor: 'rgba(10,10,10,0.92)',
    borderWidth: 0.5, borderColor: colors.border,
    alignItems: 'center', justifyContent: 'center',
  },

  subRow: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', gap: 8 },
  coordBadge: {
    flexDirection: 'row', alignItems: 'center', gap: 5, flex: 1,
    backgroundColor: 'rgba(10,10,10,0.88)', borderRadius: radius.full,
    paddingHorizontal: 10, paddingVertical: 5,
    borderWidth: 0.5, borderColor: colors.border,
  },
  coordText: { flex: 1, fontSize: 11, color: colors.text, fontWeight: '600' },
  baseRow: { flexDirection: 'row', gap: 4 },
  baseBtn: {
    paddingHorizontal: 10, paddingVertical: 5, borderRadius: radius.full,
    backgroundColor: 'rgba(10,10,10,0.88)', borderWidth: 0.5, borderColor: colors.border,
  },
  baseBtnActive: { backgroundColor: colors.accent, borderColor: colors.accent },
  baseBtnText: { fontSize: 11, fontWeight: '700', color: colors.textSub },

  layerFab: {
    position: 'absolute', right: 12, top: '48%',
    width: 44, height: 44, borderRadius: 22,
    backgroundColor: 'rgba(10,10,10,0.92)',
    borderWidth: 0.5, borderColor: colors.border,
    alignItems: 'center', justifyContent: 'center', zIndex: 10,
  },
  analyzeFabWrap: {
    position: 'absolute', bottom: 30, left: 0, right: 0,
    alignItems: 'center', zIndex: 10,
  },
  analyzeBtn: {
    flexDirection: 'row', alignItems: 'center', gap: 8,
    backgroundColor: colors.accent,
    paddingHorizontal: 28, paddingVertical: 15,
    borderRadius: radius.full,
    shadowColor: colors.accent, shadowOpacity: 0.5, shadowRadius: 20, shadowOffset: { width: 0, height: 4 },
    elevation: 12,
  },
  analyzeBtnText: { fontSize: 15, fontWeight: '900', color: colors.bg, letterSpacing: 0.5 },
  analyzePulse: {
    position: 'absolute', top: -4, left: -4, right: -4, bottom: -4,
    borderRadius: 40, borderWidth: 1.5, borderColor: colors.accent + '44',
  },

  // Search modal
  searchModal: {
    flex: 1, backgroundColor: 'rgba(10,10,10,0.97)',
  },
  searchInputRow: {
    flexDirection: 'row', alignItems: 'center',
    margin: 12, paddingHorizontal: 14, paddingVertical: 10,
    backgroundColor: colors.bgCard, borderRadius: radius.md,
    borderWidth: 1, borderColor: colors.border,
  },
  searchInput: { flex: 1, fontSize: 15, color: colors.text, fontWeight: '500' },
  quickRow: { flexDirection: 'row', gap: 10, paddingHorizontal: 12, marginBottom: 8 },
  quickBtn: {
    flexDirection: 'row', alignItems: 'center', gap: 6,
    backgroundColor: colors.bgCard2, borderRadius: radius.md,
    paddingHorizontal: 14, paddingVertical: 9, borderWidth: 1, borderColor: colors.border,
  },
  quickBtnText: { fontSize: 13, color: colors.accent, fontWeight: '600' },
  resultList: { paddingHorizontal: 12 },
  resultRow: {
    flexDirection: 'row', paddingVertical: 12, paddingHorizontal: 14,
    backgroundColor: colors.bgCard, borderRadius: radius.md,
    marginBottom: 6, borderWidth: 1, borderColor: colors.border,
  },
  resultName: { fontSize: 14, fontWeight: '700', color: colors.text, marginBottom: 2 },
  resultSub:  { fontSize: 11, color: colors.textMuted, marginBottom: 2 },
  resultCoord:{ fontSize: 11, color: colors.accent, fontWeight: '600' },

  // Modals
  modalBg: { ...StyleSheet.absoluteFillObject, backgroundColor: 'rgba(0,0,0,0.55)' },
  bottomSheet: {
    position: 'absolute', bottom: 0, left: 0, right: 0,
    backgroundColor: colors.bgCard, borderTopLeftRadius: radius.xl, borderTopRightRadius: radius.xl,
    paddingHorizontal: spacing.md, paddingBottom: 36, paddingTop: 12,
  },
  sheetHandle: {
    width: 40, height: 4, borderRadius: 2,
    backgroundColor: colors.border, alignSelf: 'center', marginBottom: 16,
  },
  sheetTitle: { fontSize: 17, fontWeight: '800', color: colors.text, marginBottom: 4 },
  sheetSub:   { fontSize: 12, color: colors.textMuted, marginBottom: 12 },

  coordInputBox: {
    backgroundColor: colors.bgCard2, borderRadius: radius.md,
    padding: 14, fontSize: 16, color: colors.text, fontWeight: '600',
    borderWidth: 1, borderColor: colors.border, marginTop: 8, marginBottom: 16,
    letterSpacing: 0.5,
  },
  goBtn: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'center', gap: 8,
    backgroundColor: colors.accent, borderRadius: radius.full,
    paddingVertical: 14,
  },
  goBtnText: { fontSize: 15, fontWeight: '800', color: colors.bg },

  layerGrid: { flexDirection: 'row', flexWrap: 'wrap', gap: 10, marginTop: 8 },
  layerChip: {
    flexDirection: 'row', alignItems: 'center', gap: 6,
    paddingHorizontal: 14, paddingVertical: 10,
    backgroundColor: colors.bgCard2, borderRadius: radius.full,
    borderWidth: 1, borderColor: colors.border,
  },
  layerChipActive: { backgroundColor: colors.accent, borderColor: colors.accent },
  layerChipText:   { fontSize: 13, fontWeight: '700', color: colors.textSub },

  engineRow: {
    flexDirection: 'row', alignItems: 'center', gap: 12,
    padding: 14, borderRadius: radius.md,
    marginBottom: 8, borderLeftWidth: 3,
  },
  engineIcon:  { fontSize: 22 },
  engineTitle: { fontSize: 14, fontWeight: '800', marginBottom: 2 },
  engineSub:   { fontSize: 11, color: colors.textMuted },

  fieldLabel: { fontSize: 13, fontWeight: '700', color: colors.textSub, marginBottom: 10 },
  chipRow: { flexDirection: 'row', gap: 8, paddingBottom: 4 },
  optChip: {
    paddingHorizontal: 14, paddingVertical: 8, borderRadius: radius.full,
    backgroundColor: colors.bgCard2, borderWidth: 1, borderColor: colors.border,
  },
  optChipText: { fontSize: 13, fontWeight: '600', color: colors.textSub },
});
