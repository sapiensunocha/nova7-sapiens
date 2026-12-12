import React, { useState, useEffect, useRef, useCallback } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import {
  Eye, EyeOff, AlertTriangle, Info, RefreshCw, Layers,
  Sliders, Box, Circle
} from 'lucide-react';
import AppSidebar from '../components/AppSidebar';

const API_BASE = import.meta.env.VITE_API_URL || 'https://nova7-backend-382117221028.us-central1.run.app';

const ORE_COLORS = {
  WASTE:  0x6b7280,
  LOW:    0xfbbf24,
  MEDIUM: 0xf97316,
  HIGH:   0xef4444,
};

function buildDemoScene() {
  const blocks = [];
  for (let x = 0; x < 5; x++) {
    for (let y = 0; y < 5; y++) {
      for (let z = 0; z < 3; z++) {
        const grade = Math.random() * 5;
        const ore_class = grade > 3 ? 'HIGH' : grade > 2 ? 'MEDIUM' : grade > 1 ? 'LOW' : 'WASTE';
        blocks.push({ x: x * 20, y: y * 20, z: -z * 20, block_size_m: 20, grade: +grade.toFixed(2), ore_class });
      }
    }
  }
  return { blocks, block_size_m: 20 };
}

function buildDemoBoreholes() {
  return {
    collars: [
      { collar_id: 'BH-001', x: 40, y: 40, elevation: 0, total_depth: 100 },
      { collar_id: 'BH-002', x: 80, y: 60, elevation: 0, total_depth: 80 },
    ],
  };
}

export default function DigitalTwin3D() {
  const mountRef    = useRef(null);
  const sceneRef    = useRef(null);
  const rendererRef = useRef(null);
  const cameraRef   = useRef(null);
  const controlsRef = useRef(null);
  const frameRef    = useRef(null);
  const blocksGrp   = useRef(null);
  const bhGrp       = useRef(null);
  const surfaceRef  = useRef(null);
  const raycasterRef = useRef(new THREE.Raycaster());
  const mouseRef     = useRef(new THREE.Vector2());

  const [projectId, setProjectId]   = useState('');
  const [inputId, setInputId]       = useState('');
  const [loading, setLoading]       = useState(false);
  const [error, setError]           = useState('');
  const [selectedBlock, setSelectedBlock] = useState(null);
  const [opacity, setOpacity]       = useState(0.9);
  const [layers, setLayers]         = useState({
    oreBlocks:  true,
    boreholes:  true,
    surface:    true,
    riskZones:  false,
  });
  const [isDemo, setIsDemo]         = useState(true);

  // ── Init Three.js ──────────────────────────────────────────────────────────
  useEffect(() => {
    const el = mountRef.current;
    if (!el) return;

    // Scene
    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x0a0a0f);
    scene.fog = new THREE.Fog(0x0a0a0f, 400, 900);
    sceneRef.current = scene;

    // Camera
    const camera = new THREE.PerspectiveCamera(55, el.clientWidth / el.clientHeight, 0.1, 2000);
    camera.position.set(200, 200, 300);
    cameraRef.current = camera;

    // Renderer
    const renderer = new THREE.WebGLRenderer({ antialias: true });
    renderer.setSize(el.clientWidth, el.clientHeight);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.shadowMap.enabled = true;
    el.appendChild(renderer.domElement);
    rendererRef.current = renderer;

    // Controls
    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.08;
    controlsRef.current = controls;

    // Lights
    scene.add(new THREE.AmbientLight(0xffffff, 0.6));
    const dLight = new THREE.DirectionalLight(0xffffff, 1.2);
    dLight.position.set(300, 500, 300);
    scene.add(dLight);

    // Grid
    const grid = new THREE.GridHelper(600, 30, 0x222222, 0x1a1a1a);
    scene.add(grid);

    // Groups
    blocksGrp.current = new THREE.Group();
    bhGrp.current     = new THREE.Group();
    scene.add(blocksGrp.current);
    scene.add(bhGrp.current);

    // Surface plane
    const surfGeo  = new THREE.PlaneGeometry(600, 600);
    const surfMat  = new THREE.MeshStandardMaterial({ color: 0x1c3a2a, transparent: true, opacity: 0.5, side: THREE.DoubleSide });
    const surface  = new THREE.Mesh(surfGeo, surfMat);
    surface.rotation.x = -Math.PI / 2;
    surface.position.y = 1;
    scene.add(surface);
    surfaceRef.current = surface;

    // Animation loop
    const animate = () => {
      frameRef.current = requestAnimationFrame(animate);
      controls.update();
      renderer.render(scene, camera);
    };
    animate();

    // Resize observer
    const ro = new ResizeObserver(() => {
      if (!el) return;
      camera.aspect = el.clientWidth / el.clientHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(el.clientWidth, el.clientHeight);
    });
    ro.observe(el);

    return () => {
      cancelAnimationFrame(frameRef.current);
      ro.disconnect();
      controls.dispose();
      renderer.dispose();
      if (el.contains(renderer.domElement)) el.removeChild(renderer.domElement);
    };
  }, []);

  // ── Block click handler ──────────────────────────────────────────────────
  const handleClick = useCallback(e => {
    const el = mountRef.current;
    if (!el || !cameraRef.current || !blocksGrp.current) return;
    const rect = el.getBoundingClientRect();
    mouseRef.current.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    mouseRef.current.y = -((e.clientY - rect.top)  / rect.height) * 2 + 1;
    raycasterRef.current.setFromCamera(mouseRef.current, cameraRef.current);
    const hits = raycasterRef.current.intersectObjects(blocksGrp.current.children, true);
    if (hits.length > 0) {
      const data = hits[0].object.userData;
      setSelectedBlock(data);
    } else {
      setSelectedBlock(null);
    }
  }, []);

  // ── Render blocks ───────────────────────────────────────────────────────
  const renderBlocks = useCallback((modelData, opacity_) => {
    const grp = blocksGrp.current;
    if (!grp) return;
    while (grp.children.length) grp.remove(grp.children[0]);

    const { blocks, block_size_m = 20 } = modelData;
    const halfSize = (block_size_m / 2) * 0.9;
    const geo = new THREE.BoxGeometry(halfSize * 2, halfSize * 2, halfSize * 2);

    blocks.forEach(b => {
      const mat = new THREE.MeshStandardMaterial({
        color: ORE_COLORS[b.ore_class] || 0x888888,
        transparent: true,
        opacity: opacity_,
        roughness: 0.6,
        metalness: 0.1,
      });
      const mesh = new THREE.Mesh(geo, mat);
      mesh.position.set(b.x + halfSize, b.z + halfSize, b.y + halfSize);
      mesh.userData = b;
      grp.add(mesh);
    });
  }, []);

  // ── Render boreholes ────────────────────────────────────────────────────
  const renderBoreholes = useCallback(collarData => {
    const grp = bhGrp.current;
    if (!grp) return;
    while (grp.children.length) grp.remove(grp.children[0]);

    const collars = collarData.collars || [];
    collars.forEach(collar => {
      const depth = collar.total_depth || 100;
      const cylGeo = new THREE.CylinderGeometry(2, 2, depth, 8);
      const mat    = new THREE.MeshStandardMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.7 });
      const cyl    = new THREE.Mesh(cylGeo, mat);
      cyl.position.set(collar.x || 0, -(depth / 2), collar.y || 0);
      cyl.userData = collar;
      grp.add(cyl);

      // Collar sphere
      const sphGeo = new THREE.SphereGeometry(4, 8, 8);
      const sphMat = new THREE.MeshStandardMaterial({ color: 0x0ea5e9 });
      const sph    = new THREE.Mesh(sphGeo, sphMat);
      sph.position.set(collar.x || 0, 4, collar.y || 0);
      grp.add(sph);
    });
  }, []);

  // ── Load demo scene on mount ────────────────────────────────────────────
  useEffect(() => {
    renderBlocks(buildDemoScene(), opacity);
    renderBoreholes(buildDemoBoreholes());
  }, []); // eslint-disable-line

  // ── Reload when projectId changes ───────────────────────────────────────
  const loadProject = async () => {
    if (!inputId.trim()) return;
    setLoading(true); setError(''); setSelectedBlock(null);
    try {
      const [modelRes, bhRes] = await Promise.all([
        fetch(`${API_BASE}/api/twin/model/${inputId.trim()}`),
        fetch(`${API_BASE}/api/drillhole/collars/${inputId.trim()}`),
      ]);
      const modelData = modelRes.ok ? await modelRes.json() : buildDemoScene();
      const bhData    = bhRes.ok   ? await bhRes.json()    : buildDemoBoreholes();

      setProjectId(inputId.trim());
      setIsDemo(!modelRes.ok);
      renderBlocks(modelData, opacity);
      renderBoreholes(bhData);
    } catch (e) {
      setError('Failed to load model: ' + e.message);
      renderBlocks(buildDemoScene(), opacity);
      renderBoreholes(buildDemoBoreholes());
      setIsDemo(true);
    } finally {
      setLoading(false);
    }
  };

  // ── Opacity slider ──────────────────────────────────────────────────────
  useEffect(() => {
    if (!blocksGrp.current) return;
    blocksGrp.current.children.forEach(m => {
      if (m.material) m.material.opacity = opacity;
    });
  }, [opacity]);

  // ── Layer visibility ────────────────────────────────────────────────────
  useEffect(() => {
    if (blocksGrp.current)  blocksGrp.current.visible  = layers.oreBlocks;
    if (bhGrp.current)      bhGrp.current.visible      = layers.boreholes;
    if (surfaceRef.current) surfaceRef.current.visible  = layers.surface;
  }, [layers]);

  const toggleLayer = key => setLayers(l => ({ ...l, [key]: !l[key] }));

  const ORE_LEGEND = [
    { label: 'High Grade',   color: '#ef4444' },
    { label: 'Medium Grade', color: '#f97316' },
    { label: 'Low Grade',    color: '#fbbf24' },
    { label: 'Waste',        color: '#6b7280' },
  ];

  return (
    <div className="flex h-screen bg-black text-white overflow-hidden">
      <AppSidebar active="twin" />

      <div className="flex-1 flex flex-col lg:ml-64 overflow-hidden">
        {/* Top bar */}
        <div className="shrink-0 px-4 pt-16 pb-3 lg:pt-4 border-b border-white/10 bg-gray-950 z-10">
          <div className="flex items-center gap-3 flex-wrap">
            <div className="flex-1">
              <h1 className="text-lg font-bold text-yellow-400">3D Digital Twin</h1>
              <p className="text-xs text-gray-400">IDW block model — exploration proxy only</p>
            </div>
            <div className="flex gap-2 flex-wrap">
              <input
                className="bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-yellow-400 w-40"
                placeholder="Project ID…"
                value={inputId}
                onChange={e => setInputId(e.target.value)}
                onKeyDown={e => e.key === 'Enter' && loadProject()}
              />
              <button
                onClick={loadProject}
                disabled={loading}
                className="bg-yellow-400 text-black font-bold px-4 py-2 rounded-lg text-sm hover:bg-yellow-300 transition-colors disabled:opacity-50"
              >
                {loading ? <RefreshCw size={14} className="animate-spin" /> : 'Load'}
              </button>
            </div>
          </div>
          {error && <p className="mt-1 text-xs text-red-400">{error}</p>}
        </div>

        {/* Disclaimer banner */}
        <div className="shrink-0 bg-amber-900/30 border-b border-amber-500/30 px-4 py-2 flex items-start gap-2">
          <AlertTriangle size={14} className="text-amber-400 mt-0.5 shrink-0" />
          <p className="text-xs text-amber-300 leading-tight">
            <strong>Exploration proxy only.</strong> This model uses IDW interpolation between drillhole data points.
            It is <strong>not</strong> a Mineral Resource Estimate under JORC/NI 43-101.
            Independent QP/CP review required before resource classification.
          </p>
        </div>

        <div className="flex-1 flex overflow-hidden">
          {/* 3D Viewport */}
          <div
            ref={mountRef}
            className="flex-1 relative cursor-crosshair"
            onClick={handleClick}
          >
            {isDemo && (
              <div className="absolute top-3 left-3 bg-black/70 text-yellow-400 text-xs px-2 py-1 rounded-lg border border-yellow-400/30">
                Demo scene — load a project to view real data
              </div>
            )}
          </div>

          {/* Right controls panel */}
          <div className="w-56 shrink-0 flex flex-col bg-gray-950 border-l border-white/10 overflow-y-auto">
            {/* Selected block info */}
            {selectedBlock && (
              <div className="p-3 border-b border-white/10">
                <p className="text-xs text-gray-400 uppercase tracking-wider mb-2 font-semibold">Selected Block</p>
                <div className="space-y-1 text-xs">
                  <div className="flex justify-between">
                    <span className="text-gray-400">Grade</span>
                    <span className="text-white font-bold">{selectedBlock.grade} g/t</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-400">Class</span>
                    <span className={`font-bold ${
                      selectedBlock.ore_class === 'HIGH' ? 'text-red-400' :
                      selectedBlock.ore_class === 'MEDIUM' ? 'text-orange-400' :
                      selectedBlock.ore_class === 'LOW' ? 'text-yellow-400' : 'text-gray-400'
                    }`}>{selectedBlock.ore_class}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-400">X</span>
                    <span className="text-gray-300 font-mono">{selectedBlock.x}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-400">Y</span>
                    <span className="text-gray-300 font-mono">{selectedBlock.y}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-400">Z</span>
                    <span className="text-gray-300 font-mono">{selectedBlock.z}</span>
                  </div>
                </div>
              </div>
            )}

            {/* Opacity slider */}
            <div className="p-3 border-b border-white/10">
              <p className="text-xs text-gray-400 uppercase tracking-wider mb-2 font-semibold flex items-center gap-1">
                <Sliders size={11} /> Transparency
              </p>
              <input
                type="range" min="0.05" max="1" step="0.05"
                value={opacity}
                onChange={e => setOpacity(parseFloat(e.target.value))}
                className="w-full accent-yellow-400"
              />
              <p className="text-xs text-gray-500 text-right mt-1">{Math.round(opacity * 100)}%</p>
            </div>

            {/* Layer toggles */}
            <div className="p-3 border-b border-white/10">
              <p className="text-xs text-gray-400 uppercase tracking-wider mb-2 font-semibold flex items-center gap-1">
                <Layers size={11} /> Layers
              </p>
              <div className="space-y-2">
                {Object.entries({
                  oreBlocks: 'Ore Blocks',
                  boreholes: 'Boreholes',
                  surface:   'Surface',
                  riskZones: 'Risk Zones',
                }).map(([key, label]) => (
                  <button
                    key={key}
                    onClick={() => toggleLayer(key)}
                    className={`flex items-center gap-2 w-full text-left text-xs px-2 py-1.5 rounded-lg transition-colors ${layers[key] ? 'text-white bg-white/10' : 'text-gray-500 hover:bg-white/5'}`}
                  >
                    {layers[key] ? <Eye size={12} /> : <EyeOff size={12} />}
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {/* Legend */}
            <div className="p-3">
              <p className="text-xs text-gray-400 uppercase tracking-wider mb-2 font-semibold">Legend</p>
              <div className="space-y-1.5">
                {ORE_LEGEND.map(l => (
                  <div key={l.label} className="flex items-center gap-2">
                    <span className="w-3 h-3 rounded-sm shrink-0" style={{ backgroundColor: l.color }} />
                    <span className="text-xs text-gray-300">{l.label}</span>
                  </div>
                ))}
                <div className="flex items-center gap-2 mt-2">
                  <span className="w-3 h-3 rounded-full shrink-0 bg-sky-400" />
                  <span className="text-xs text-gray-300">Borehole</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-3 h-3 rounded-sm shrink-0 bg-emerald-900" />
                  <span className="text-xs text-gray-300">Surface</span>
                </div>
              </div>
            </div>

            {/* Controls help */}
            <div className="p-3 border-t border-white/10 mt-auto">
              <p className="text-[10px] text-gray-600 leading-relaxed">
                <strong className="text-gray-500">Left drag</strong> — rotate<br />
                <strong className="text-gray-500">Right drag</strong> — pan<br />
                <strong className="text-gray-500">Scroll</strong> — zoom<br />
                <strong className="text-gray-500">Click block</strong> — inspect
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
