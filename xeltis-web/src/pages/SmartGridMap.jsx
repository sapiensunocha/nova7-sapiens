import React, { useState, useEffect, useRef } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
// Module namespace objects are sealed; copy to plain object so OrbitControls can be attached
if (typeof window !== 'undefined') {
  window.THREE = Object.assign({}, THREE);
  window.THREE.OrbitControls = OrbitControls;
}
import { Link, useNavigate } from 'react-router-dom';
import {
  FileText, Bot, Send, LayoutGrid, Search, Navigation,
  Globe, Mountain, Building2, Gem, Target, Lock, Key,
  UserCircle, Activity, BookOpen, Sliders, Upload, HelpCircle,
  ChevronRight, ChevronLeft, Star, CheckCircle, Play, Clock, Check, X,
  ShieldCheck, Zap, CreditCard, Users, Briefcase
} from 'lucide-react';
import AppSidebar from '../components/AppSidebar';
import { requestInstitutionalCertification } from '../services/afrManager';
import { hashBlock, getLastBlock, createBlock } from '../services/blockchain';
import JORCReport from './JORC';
import NI43101Report from './NI43101';
import NDAModal from '../components/NDAModal';
const API_URL = `${import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app'}/api`;
const baseMaps = {
  satellite:  'https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}',
  satLabels:  'https://server.arcgisonline.com/ArcGIS/rest/services/Reference/World_Boundaries_and_Places/MapServer/tile/{z}/{y}/{x}',
  regional:   'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',
  topography: 'https://{s}.tile.opentopomap.org/{z}/{x}/{y}.png',
  geology:    'https://server.arcgisonline.com/ArcGIS/rest/services/NatGeo_World_Map/MapServer/tile/{z}/{y}/{x}',
  dark:       'https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png',
  nicfi:      'https://services.sentinel-hub.com/ogc/wmts/c200faa6-4521-4267-8c9b-0786ed1fd43a?SERVICE=WMTS&REQUEST=GetTile&VERSION=1.0.0&LAYER=1_TRUE_COLOR&STYLE=default&FORMAT=image/jpeg&TILEMATRIXSET=PopularWebMercator256&TILEMATRIX={z}&TILEROW={y}&TILECOL={x}',
};
const unitMap = {
  // Precious metals
  'gold': 'oz', 'silver': 'oz', 'platinum': 'oz', 'palladium': 'oz', 'rhodium': 'oz',
  // Base metals
  'copper': 'tonnes', 'cathode': 'tonnes', 'iron': 'tonnes', 'zinc': 'tonnes',
  'lead': 'tonnes', 'nickel': 'tonnes', 'manganese': 'tonnes', 'chromium': 'tonnes',
  'tin': 'tonnes', 'cassiterite': 'tonnes',
  // Battery / tech metals
  'lithium': 'tonnes LCE', 'cobalt': 'tonnes', 'vanadium': 'tonnes V2O5',
  'graphite': 'tonnes C', 'gallium': 'kg', 'germanium': 'kg', 'indium': 'kg', 'tellurium': 'kg',
  // Critical minerals
  'niobium': 'tonnes Nb2O5', 'tantalum': 'tonnes Ta2O5', 'coltan': 'tonnes',
  'tungsten': 'tonnes WO3', 'molybdenum': 'tonnes Mo', 'rare_earths': 'tonnes TREO',
  'scandium': 'tonnes Sc2O3', 'thorium': 'tonnes ThO2',
  // Fertilizer
  'potash': 'tonnes K2O', 'phosphate': 'tonnes P2O5',
  // Industrial
  'bauxite': 'tonnes Al2O3', 'fluorite': 'tonnes CaF2', 'baryte': 'tonnes BaSO4',
  // Energy
  'uranium': 'lbs U3O8', 'coal': 'tonnes',
  // Gems / other
  'diamonds': 'carats', 'gemstones': 'carats',
  // Fluids
  'oil': 'barrels', 'groundwater': 'm³',
};
// Access validation is handled server-side via /api/auth/validate-code
const SHP_COLORS = ['#f59e0b', '#3b82f6', '#10b981', '#8b5cf6', '#ec4899', '#f97316', '#14b8a6', '#ef4444'];

// ── Universal coordinate parser ───────────────────────────────────────────────
// Accepts DD, DMS and DDM in any common notation and returns { lat, lng, format }
function parseCoordLine(raw) {
  const s = raw.trim();
  if (!s) return null;
  const neg = (d) => /[SsWw]/.test(d) ? -1 : 1;

  // 1. DMS — Degrees° Minutes' Seconds" [NSEW]
  //    Signature: 3 numeric groups per coordinate side
  {
    const re = /([NSns]?)\s*(\d+)\s*[°d\s]\s*(\d+)\s*['′\s]\s*(\d+\.?\d*)\s*["″″]?\s*([NSns]?)\s*[,;/\s]\s*([EWew]?)\s*(\d+)\s*[°d\s]\s*(\d+)\s*['′\s]\s*(\d+\.?\d*)\s*["″″]?\s*([EWew]?)/i;
    const m = s.match(re);
    if (m) {
      const [, ld1, ldeg, lmin, lsec, ld2, lod1, lodeg, lomin, losec, lod2] = m;
      const lmin_n = parseFloat(lmin), lomin_n = parseFloat(lomin);
      if (lmin_n < 60 && lomin_n < 60) {
        const lat = neg(ld1 || ld2) * (parseFloat(ldeg) + lmin_n / 60 + parseFloat(lsec) / 3600);
        const lng = neg(lod1 || lod2) * (parseFloat(lodeg) + lomin_n / 60 + parseFloat(losec) / 3600);
        if (Math.abs(lat) <= 90 && Math.abs(lng) <= 180) return { lat, lng, format: 'DMS' };
      }
    }
  }

  // 2. DDM — Degrees° Decimal-Minutes' [NSEW]
  //    Signature: minutes must have a decimal point (e.g. 51.600)
  {
    const re = /([NSns]?)\s*(\d+)\s*[°d\s]\s*(\d+\.\d+)\s*['′]?\s*([NSns]?)\s*[,;/\s]\s*([EWew]?)\s*(\d+)\s*[°d\s]\s*(\d+\.\d+)\s*['′]?\s*([EWew]?)/i;
    const m = s.match(re);
    if (m) {
      const [, ld1, ldeg, lmin, ld2, lod1, lodeg, lomin, lod2] = m;
      const lmin_n = parseFloat(lmin), lomin_n = parseFloat(lomin);
      if (lmin_n < 60 && lomin_n < 60) {
        const lat = neg(ld1 || ld2) * (parseFloat(ldeg) + lmin_n / 60);
        const lng = neg(lod1 || lod2) * (parseFloat(lodeg) + lomin_n / 60);
        if (Math.abs(lat) <= 90 && Math.abs(lng) <= 180) return { lat, lng, format: 'DDM' };
      }
    }
  }

  // 3. DD — Decimal Degrees (signed or with NSEW suffix/prefix)
  {
    const re = /([NSns]?)\s*(-?\d+\.?\d*)[°]?\s*([NSns]?)\s*[,;\s]\s*([EWew]?)\s*(-?\d+\.?\d*)[°]?\s*([EWew]?)/i;
    const m = s.match(re);
    if (m) {
      const [, ld1, lval, ld2, lod1, loval, lod2] = m;
      let lat = parseFloat(lval), lng = parseFloat(loval);
      if (/[Ss]/.test(ld1 + ld2) && lat > 0) lat = -lat;
      if (/[Ww]/.test(lod1 + lod2) && lng > 0) lng = -lng;
      if (!isNaN(lat) && !isNaN(lng) && Math.abs(lat) <= 90 && Math.abs(lng) <= 180)
        return { lat, lng, format: 'DD' };
    }
  }

  return null;
}

const COORD_FORMAT_EXAMPLES = [
  { label: 'DD — Decimal Degrees', hint: 'Most common GPS output', example: '-2.8600, 28.7500', color: 'text-yellow-400' },
  { label: 'DMS — Deg° Min\' Sec"', hint: 'Traditional survey notation', example: '2°51\'36"S, 28°45\'0"E', color: 'text-blue-400' },
  { label: 'DDM — Deg° Dec-Min\'', hint: 'Nautical / aviation standard', example: '2°51.600\'S, 28°45.000\'E', color: 'text-emerald-400' },
  { label: 'DD with hemisphere', hint: 'Direction letter instead of sign', example: 'S2.8600, E28.7500', color: 'text-purple-400' },
];
const XELTIS_ENGINES = [
  { id: 'SUPER', path: '/earth-intel', icon: '🌌', title: 'Earth Intelligence', sub: 'Omni-Sector Analysis', color: 'text-cyan-500', bg: 'bg-cyan-500/20' },
  { id: 'XELTIS_STD', path: '/xeltis-standard', icon: '⭐', title: 'XELTIS STANDARD', sub: '20 Pillars · 677 Criteria · Recommended', color: 'text-yellow-400', bg: 'bg-yellow-400/20', badge: 'RECOMMENDED' },
  { id: 'GOLD', path: '', workspace: 'workspace-validation', icon: '💰', title: 'Mining Intelligence', sub: 'Mineral targeting & JORC', color: 'text-yellow-500', bg: 'bg-yellow-500/20' },
  { id: 'WORKFORCE', path: '', workspace: 'workspace-workforce', icon: '👷', title: 'Workforce Hub', sub: 'Geologist Portal & Tasks', color: 'text-rose-500', bg: 'bg-rose-500/20' },
  { id: 'CARBON', path: '/carbon', icon: '🌍', title: 'Sustainability & ESG', sub: 'Carbon, Agri & IoT', color: 'text-emerald-500', bg: 'bg-emerald-500/20' },
  { id: 'REAL_ESTATE', path: '/real-estate', icon: '🏢', title: 'Commercial Land Hub', sub: 'Arbitrage & Zoning', color: 'text-orange-500', bg: 'bg-orange-500/20' },
  { id: 'STOCKPILE', path: '/stockpile', icon: '⛰️', title: 'Inventory Monitor', sub: 'Volumetrics & Degradation', color: 'text-amber-500', bg: 'bg-amber-500/20' },
  { id: 'MINERAL_SCAN', path: '/rock-scanner', icon: '💎', title: 'Mineral Scanner', sub: 'AI Spectrometry', color: 'text-purple-500', bg: 'bg-purple-500/20' },
  { id: 'INFRASTRUCTURE', path: '', workspace: 'workspace-infrastructure', icon: '🏗️', title: 'Infrastructure Hub', sub: 'Regional Planning & Logistics', color: 'text-indigo-500', bg: 'bg-indigo-500/20' }
];
const TypewriterHTML = ({ html, speed = 10, className = '' }) => {
  const [displayedHtml, setDisplayedHtml] = useState('');
  useEffect(() => {
    if (!html) {
      setTimeout(() => setDisplayedHtml(''), 0);
      return;
    }
    let i = 0;
    let currentHtml = '';
    let isCancelled = false;
    const type = () => {
      if (isCancelled || i >= html.length) return;
      let char = html[i];
      if (char === '<') {
        let tag = '';
        while (html[i] !== '>' && i < html.length) { tag += html[i]; i++; }
        tag += '>';
        currentHtml += tag;
        setDisplayedHtml(currentHtml);
        i++;
        setTimeout(type, 0);
      } else {
        currentHtml += char;
        setDisplayedHtml(currentHtml);
        i++;
        setTimeout(type, speed);
      }
    };
    setTimeout(() => {
      if (!isCancelled) {
        setDisplayedHtml('');
        type();
      }
    }, 0);
    return () => { isCancelled = true; };
  }, [html, speed]);
  return <div className={`typing-cursor ${className}`} dangerouslySetInnerHTML={{ __html: displayedHtml }} />;
};
const IndicatorChart = ({ id, data }) => {
  const canvasRef = useRef(null);
  const chartInstance = useRef(null);
  useEffect(() => {
    if (canvasRef.current && window.Chart && data) {
      if (chartInstance.current) chartInstance.current.destroy();
      window.Chart.defaults.color = '#9ca3af';
      window.Chart.defaults.borderColor = 'rgba(255,255,255,0.1)';
     
      const numericData = Object.entries(data).filter(([, v]) => typeof v === 'number');
     
      chartInstance.current = new window.Chart(canvasRef.current, {
        type: 'bar',
        data: {
          labels: numericData.map(([k]) => k.replace(/_/g, ' ')),
          datasets: [{
            label: 'Spectral Indicators',
            data: numericData.map(([, v]) => v),
            backgroundColor: ['#eab308', '#3b82f6', '#ef4444', '#10b981', '#a855f7', '#f97316'],
            borderRadius: 4
          }]
        },
        options: { responsive: true, plugins: { title: { display: true, text: 'Geological Indicators', color: '#fff' }, legend: { display: false } }, scales: { y: { beginAtZero: true } } }
      });
    }
    return () => { if (chartInstance.current) chartInstance.current.destroy(); };
  }, [data]);
  return <canvas id={id} ref={canvasRef} className="mt-4 spectral-indicators-chart max-h-64"></canvas>;
};
export default function SmartGridMap() {
  const navigate = useNavigate();
  const [hasAccess, setHasAccess] = useState(() => localStorage.getItem('xeltis_smartgrid_access') === 'true');
  const [accessCode, setAccessCode] = useState('');
  const [accessError, setAccessError] = useState('');
  // --- SUBSCRIPTION / PAYMENT STATES ---
  const [showCheckout, setShowCheckout] = useState(false);
  const [ifbPan, setIfbPan] = useState('');
  const [ifbExpiry, setIfbExpiry] = useState('');
  const [ifbCvv, setIfbCvv] = useState('');
  const [isProcessingPay, setIsProcessingPay] = useState(false);
  const [payMessage, setPayMessage] = useState('');
  const [activeEngine, setActiveEngine] = useState('GOLD');
  const [activeWorkspace, setActiveWorkspace] = useState('workspace-validation');
  const [viewMode, setViewMode] = useState('executive');
  const [highContrast] = useState(false);
  const [currentUserEmail, setCurrentUserEmail] = useState('anonymous');
  const [currentUserId, setCurrentUserId] = useState('');
  const [ndaAccepted, setNdaAccepted] = useState(false);
  const [trialInfo, setTrialInfo] = useState(null);
 
  const [showFormatHelp, setShowFormatHelp] = useState(false);
  const [targetMineral, setTargetMineral] = useState('gold');
  const [depositType, setDepositType] = useState('primary');
  const [analysisMode, setAnalysisMode] = useState('manual');
  const [reportLang, setReportLang] = useState('en');
  const [scanMode, setScanMode] = useState('exclusive');
  const [coordsInput, setCoordsInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [mapLayerMode, setMapLayerMode] = useState('satellite');
 
  // BATCH TASK QUEUE STATE
  const [taskQueue, setTaskQueue] = useState([]);
  const [isBatchRunning, setIsBatchRunning] = useState(false);
  const [batchProgress, setBatchProgress] = useState(0);
  const [batchTimeElapsed, setBatchTimeElapsed] = useState(0);
  const batchTimerRef = useRef(null);
 
  const [advancedModalOpen, setAdvancedModalOpen] = useState(false);
  const [isCalibrated, setIsCalibrated] = useState(false);
  const [knownGrade, setKnownGrade] = useState('');
  const [advancedDataInput, setAdvancedDataInput] = useState('');
 
  const [kbModalOpen, setKbModalOpen] = useState(false);
  const [methodologyModalOpen, setMethodologyModalOpen] = useState(false);
  const [methodologyStep, setMethodologyStep] = useState(0);
  const [evalData, setEvalData] = useState({ rating: 0, feedback: '', suggestion: '' });
  const [isSubmittingEval, setIsSubmittingEval] = useState(false);
  const [infraCoordsInput, setInfraCoordsInput] = useState('');
  const [infraResults, setInfraResults] = useState('');
  const [togglePower, setTogglePower] = useState(true);
  const [toggleRoads, setToggleRoads] = useState(true);
  const [toggleWater, setToggleWater] = useState(true);
  const [toggleSocial, setToggleSocial] = useState(true);
 
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [isCertifying, setIsCertifying] = useState(false);
  const [heatmapVisible, setHeatmapVisible] = useState(true);
  const [allResults, setAllResults] = useState([]);
  const [totals, setTotals] = useState({ coords: 0, depth: 0, minAmt: 0, value: 0 });
  const [tickerVisible, setTickerVisible] = useState(false);
  const [reasoning, setReasoning] = useState({ visible: false, steps: [], progress: 0 });
  const [executiveVerdict, setExecutiveVerdict] = useState('');
  const [feedbackModalOpen, setFeedbackModalOpen] = useState(false);
  const [fbData, setFbData] = useState({ lat: 0, lng: 0, conf: 0, iron: 0, hydrox: 0, finding: '', grade: '', depth: '' });
  const [modal3DOpen, setModal3DOpen] = useState(false);
  const [jorcModalOpen, setJorcModalOpen] = useState(false);
  const [jorcData, setJorcData] = useState(null);
  const [ni43ModalOpen, setNi43ModalOpen] = useState(false);
  const [ni43Data, setNi43Data] = useState(null);
  const [ni43ResourceEstimate, setNi43ResourceEstimate] = useState(null);
  const [multiSynthesis, setMultiSynthesis] = useState(null);
  const [activeReportLat, setActiveReportLat] = useState(0);
  const [activeReportLng, setActiveReportLng] = useState(0);
  const [activeReportTitle, setActiveReportTitle] = useState('');
  const [activeReportCountry, setActiveReportCountry] = useState('Ghana');
  const [activeReportScanId, setActiveReportScanId] = useState(null);
  const [activeReportBlockchainHash, setActiveReportBlockchainHash] = useState(null);
  const [activeReportSignatures, setActiveReportSignatures] = useState([]);
  const [activeReportStatus, setActiveReportStatus] = useState('draft');
  const [featuresMenuOpen, setFeaturesMenuOpen] = useState(false);
  const [chatOpen, setChatOpen] = useState(false);
  const [chatInput, setChatInput] = useState('');
  const [isChatLoading, setIsChatLoading] = useState(false);
  const [chatMessages, setChatMessages] = useState([{
    role: 'ai', text: "Bonjour ! Posez-moi des questions sur cette zone ou demandez-moi où échantillonner."
  }]);
  const [dynamicSamplingPoints, setDynamicSamplingPoints] = useState([]);
  // --- NEW WORKFORCE STATES ---
  const [workforceTab, setWorkforceTab] = useState('apply'); // 'apply' or 'tasks'
  const [cvFile, setCvFile] = useState(null);
  const [bankRouting, setBankRouting] = useState('');
  const [isApplying, setIsApplying] = useState(false);
  const [geologistProfile, setGeologistProfile] = useState(null); // Stores ID and Rate after apply
 
  const [taskDocument, setTaskDocument] = useState(null);
  const [taskType, setTaskType] = useState('Geological Report');
  const [taskHours, setTaskHours] = useState('');
  const [taskBlocId, setTaskBlocId] = useState('');
  const [isSubmittingTask, setIsSubmittingTask] = useState(false);
  const [taskResultMsg, setTaskResultMsg] = useState('');
  const mapRef = useRef(null);
  const tileLayerRef = useRef(null);
  const jorcOverlaysRef = useRef(null);
  const drawnItemsRef = useRef(null);
  const activePolygonRef = useRef(null);
  const markersRef = useRef([]);
  const heatLayerRef = useRef(null);
  const infraLayerRef = useRef(null);
  const canvas3DContainerRef = useRef(null);
  const searchBoundaryRef = useRef(null);
  const geeDynamicLayerRef = useRef(null);
  const samplingMarkersRef = useRef([]);
  const corridorLinesRef = useRef([]);
  // SHP concession upload
  const [shpConcessions, setShpConcessions] = useState([]);
  const [shpUploading, setShpUploading] = useState(false);
  const shpLayerRef = useRef(null);
  const showToast = (msg, type = "error") => {
    const div = document.createElement('div');
    div.className = `fixed bottom-4 right-4 z-[9999] p-4 rounded-xl font-bold text-white shadow-2xl ${type === 'success' ? 'bg-green-600' : 'bg-red-600'}`;
    div.innerHTML = `<i class="fas ${type === 'success' ? 'fa-check-circle' : 'fa-exclamation-circle'} mr-2"></i> ${msg}`;
    document.body.appendChild(div);
    setTimeout(() => div.remove(), 5000);
  };
  // --- ACCESS CONTROL HANDLERS ---
  const handleAccessSubmit = async (e) => {
    e.preventDefault();
    const code = accessCode.trim().toUpperCase();

    // Check against Supabase discount_codes table (server-side only)
    const supabase = window.supabaseClient;
    if (!supabase) { setAccessError("System error. Please refresh."); return; }

    try {
      const { data, error } = await supabase.rpc('redeem_discount_code', { p_code: code });
      if (error) throw error;
      if (data?.success) {
        setHasAccess(true);
        localStorage.setItem('xeltis_smartgrid_access', 'true');
        setAccessError('');
        showToast("Access Granted. Subscription unlocked!", "success");
      } else {
        setAccessError(data?.error === 'Not authenticated'
          ? "Please log in to use a discount code."
          : "Invalid or already used access code.");
      }
    } catch {
      setAccessError("Invalid access code.");
    }
  };
  const handleIfbPayment = async (e) => {
    e.preventDefault();
    setIsProcessingPay(true);
    setPayMessage('');
    try {
      const formattedPan = ifbPan.replace(/\s/g, '');
      if (formattedPan.length !== 16) throw new Error("Invalid IFB Virtual Card PAN");
      const paymentRes = await fetch('https://nfztdpyygfrpbjbhidxe.supabase.co/functions/v1/ifb-charge-card', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          merchantId: "XELTIS-SMARTGRID",
          pan: formattedPan,
          expiry: ifbExpiry,
          cvv: ifbCvv,
          amount: 199.00,
          description: 'Xeltis Smart Grid Pro License'
        })
      });
      const paymentData = await paymentRes.json();
     
      if (!paymentRes.ok || !paymentData.success) {
         throw new Error(paymentData.error || 'Transaction Declined by IFB Ledger');
      }
      setPayMessage(`✅ Payment Verified. Provisioning License...`);
      setTimeout(() => {
          setHasAccess(true);
          localStorage.setItem('xeltis_smartgrid_access', 'true');
          setIsProcessingPay(false);
          showToast("Xeltis Pro License Activated!", "success");
      }, 2000);
    } catch (err) {
      setPayMessage(`❌ DECLINED: ${err.message}`);
      setIsProcessingPay(false);
    }
  };
  // --- NEW WORKFORCE HANDLERS ---
  const handleGeologistApply = async (e) => {
    e.preventDefault();
    if (!cvFile) return showToast("Veuillez uploader votre CV.", "error");
    setIsApplying(true);
   
    const formData = new FormData();
    formData.append("cv", cvFile);
    formData.append("bank_routing", bankRouting);
    try {
        const res = await fetch(`${API_URL}/workforce/apply`, {
            method: 'POST',
            body: formData
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Failed to parse CV");
       
        setGeologistProfile(data);
        showToast(`Bienvenue ! Vérifié en tant que: ${data.level} ($${data.rate}/hr)`, "success");
        setWorkforceTab('tasks');
    } catch (err) {
        showToast(err.message, "error");
    } finally {
        setIsApplying(false);
    }
  };
  const handleTaskSubmit = async (e) => {
    e.preventDefault();
    if (!taskDocument) return showToast("Veuillez uploader le rapport.", "error");
    setIsSubmittingTask(true);
    setTaskResultMsg('');
    const formData = new FormData();
    formData.append("document", taskDocument);
    formData.append("task_type", taskType);
    formData.append("hours", taskHours);
    formData.append("bloc_id", taskBlocId);
    formData.append("task_id", Math.floor(Math.random() * 10000)); // Mock task ID for now
   
    // Add neural memory context if we have a pin
    if(allResults.length > 0) {
       formData.append("lat", allResults[0].lat);
       formData.append("lng", allResults[0].lng);
       formData.append("target_mineral", targetMineral);
    }
    try {
        const res = await fetch(`${API_URL}/workforce/submit_task`, {
            method: 'POST',
            body: formData
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.reason || data.error || "AI Audit Failed");
       
        let msg = `✅ Validé! Escrow loggé: $${data.payout_logged_usd}. `;
        if(data.bloc_completed) msg += "🏆 BLOC COMPLET! Fonds libérés.";
        setTaskResultMsg(msg);
        showToast("Rapport audité et validé avec succès par l'IA.", "success");
        setTaskDocument(null);
    } catch (err) {
        setTaskResultMsg(`❌ Rejeté par l'IA: ${err.message}`);
        showToast("L'IA a rejeté le document.", "error");
    } finally {
        setIsSubmittingTask(false);
    }
  };
  useEffect(() => {
    if (highContrast) document.body.classList.add('high-contrast');
    else document.body.classList.remove('high-contrast');
  }, [highContrast]);
  useEffect(() => {
    if (!hasAccess) return;
    if (window.supabaseClient) {
      window.supabaseClient.auth.getSession().then(({ data }) => {
        if (data?.session?.user) {
          const em = data.session.user.email;
          const uid = data.session.user.id;
          setCurrentUserEmail(em);
          setCurrentUserId(uid);
          const accessToken = data.session.access_token;
          fetch(`${API_URL}/trial-status?email=${encodeURIComponent(em)}`, {
            headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {},
          })
            .then(r => r.ok ? r.json() : null)
            .then(d => { if (d) setTrialInfo(d); })
            .catch(() => {});
        }
      });
    }
    if (!mapRef.current && window.L && document.getElementById('map')) {
      const map = window.L.map('map', { zoomControl: true }).setView([-2.325, 28.8833], 6);
     
      tileLayerRef.current = window.L.tileLayer(baseMaps.satellite, { attribution: 'Imagery © Esri', maxZoom: 19 }).addTo(map);
      // Place names + boundaries label overlay on top of satellite
      window.L.tileLayer(baseMaps.satLabels, { attribution: '', maxZoom: 19, pane: 'overlayPane' }).addTo(map);
      window.L.control.scale().addTo(map);
      jorcOverlaysRef.current = window.L.featureGroup().addTo(map);
      geeDynamicLayerRef.current = window.L.layerGroup().addTo(map);
      map.on('click', e => {
        const coords = `${e.latlng.lat.toFixed(4)},${e.latlng.lng.toFixed(4)}`;
        setCoordsInput(prev => {
            if (!prev) return coords;
            if (prev.includes(coords)) return prev;
            return `${prev}\n${coords}`;
        });
        setInfraCoordsInput(coords);
      });
      drawnItemsRef.current = new window.L.FeatureGroup();
      map.addLayer(drawnItemsRef.current);
      if (window.L.Control.Draw) {
        const drawControl = new window.L.Control.Draw({
          edit: { featureGroup: drawnItemsRef.current },
          draw: { polygon: { allowIntersection: false, showArea: true }, rectangle: true, circle: false, marker: false, polyline: false, circlemarker: false }
        });
        map.addControl(drawControl);
        map.on(window.L.Draw.Event.CREATED, function (e) {
          drawnItemsRef.current.clearLayers();
          drawnItemsRef.current.addLayer(e.layer);
          const latlngs = e.layer.getLatLngs()[0];
          const coords = latlngs.map(pt => [pt.lng, pt.lat]);
          coords.push([latlngs[0].lng, latlngs[0].lat]);
          activePolygonRef.current = coords;
        });
      }
      infraLayerRef.current = window.L.featureGroup().addTo(map);
      mapRef.current = map;
    }
  }, [hasAccess]);
  useEffect(() => {
    if (!mapRef.current || !window.L) return;
   
    if (tileLayerRef.current) {
        mapRef.current.removeLayer(tileLayerRef.current);
    }
   
    let url = baseMaps.satellite;
    if (mapLayerMode === 'regional') url = baseMaps.regional;
    if (mapLayerMode === 'topography') url = baseMaps.topography;
    if (mapLayerMode === 'geology') url = baseMaps.geology;
    if (mapLayerMode === 'geophysics' || mapLayerMode === 'structure') url = baseMaps.dark;
    if (mapLayerMode === 'nicfi') url = baseMaps.nicfi;
    const tileOpts = mapLayerMode === 'nicfi'
      ? { maxZoom: 19, minZoom: 7 }
      : { maxZoom: 19 };
    tileLayerRef.current = window.L.tileLayer(url, tileOpts).addTo(mapRef.current);
    if (mapLayerMode === 'nicfi') {
      if (mapRef.current.getZoom() < 7) mapRef.current.setZoom(7);
      tileLayerRef.current.on('tileerror', () => {
        tileLayerRef.current.setUrl(baseMaps.satellite);
      });
    }
   
    if (jorcOverlaysRef.current) {
        jorcOverlaysRef.current.clearLayers();
    }
   
    if (allResults.length > 0 && jorcOverlaysRef.current) {
        allResults.forEach((res) => {
            const lat = res.lat;
            const lng = res.lng;
            window.L.rectangle([
                [lat - 0.05, lng - 0.05],
                [lat + 0.05, lng + 0.05]
            ], { color: '#eab308', weight: 3, dashArray: '10, 10', fillOpacity: 0.1 })
            .bindPopup(`<b>Tenement Licence</b><br>Area: ~100 km²<br>Target: ${targetMineral.toUpperCase()}`)
            .addTo(jorcOverlaysRef.current);
            window.L.polyline([
                [lat - 0.04, lng - 0.03],
                [lat + 0.04, lng + 0.03]
            ], { color: '#ef4444', weight: 4 }).bindPopup('Primary Shear Zone / Faille Principale').addTo(jorcOverlaysRef.current);
           
            window.L.polyline([
                [lat - 0.02, lng + 0.04],
                [lat + 0.03, lng - 0.02]
            ], { color: '#f97316', weight: 3, dashArray: '5,5' }).bindPopup('Secondary Cross Fault / Faille Secondaire').addTo(jorcOverlaysRef.current);
            window.L.circle([lat, lng], { radius: 2500, color: '#a855f7', fillColor: '#a855f7', fillOpacity: 0.2, weight: 1 })
            .bindPopup('Geochemical & Magnetic Anomaly Halo').addTo(jorcOverlaysRef.current);
        });
    }
  }, [mapLayerMode, allResults, targetMineral]);
  useEffect(() => {
    if (!mapRef.current || !window.L) return;
    samplingMarkersRef.current.forEach(m => mapRef.current.removeLayer(m));
    samplingMarkersRef.current = [];
    const _SITE_PALETTE = ['#f59e0b','#3b82f6','#10b981','#ef4444','#8b5cf6','#ec4899','#14b8a6'];
    dynamicSamplingPoints.forEach(pt => {
        const color  = pt.siteIndex != null ? _SITE_PALETTE[pt.siteIndex % _SITE_PALETTE.length] : (pt.color || '#3b82f6');
        const pri    = pt.priority || '?';
        const id     = pt.id     || 'S';
        const pinIcon = window.L.divIcon({
            className: '',
            html: `<div style="background:${color};width:32px;height:32px;border-radius:50%;border:3px solid rgba(255,255,255,0.9);box-shadow:0 0 18px ${color}99,0 2px 8px rgba(0,0,0,0.5);display:flex;align-items:center;justify-content:center;color:#fff;font-size:13px;font-weight:900;font-family:monospace;">${pri}</div>`,
            iconSize: [32,32], iconAnchor: [16,16]
        });
        const elems = (pt.expected_elements || []).slice(0,8)
            .map(e => `<span style="background:#1e293b;color:#94a3b8;padding:2px 7px;border-radius:4px;font-size:10px;font-family:monospace;margin:2px;display:inline-block;">${e}</span>`).join('');
        const popup = `
<div style="font-family:system-ui,sans-serif;width:310px;color:#f1f5f9;background:#0f172a;border-radius:10px;overflow:hidden;margin:-12px;font-size:12px;">
  <div style="background:${color};padding:10px 14px;display:flex;align-items:center;gap:10px;">
    <div style="background:rgba(0,0,0,0.35);width:30px;height:30px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:900;font-size:15px;flex-shrink:0;">${pri}</div>
    <div><div style="font-weight:900;font-size:13px;letter-spacing:0.03em;">${id}</div><div style="font-size:10px;opacity:0.88;">${pt.type || 'Sampling Point'}</div></div>
  </div>
  <div style="padding:10px 14px;">
    <div style="color:#64748b;font-size:10px;margin-bottom:6px;">📍 ${pt.distance_from_centroid_m || 0} m · ${pt.azimuth_from_centroid_deg || 0}° from centroid</div>
    <div style="background:#1e293b;border-radius:6px;padding:8px;margin-bottom:6px;">
      <div style="color:#f97316;font-size:10px;font-weight:700;margin-bottom:4px;text-transform:uppercase;">🔬 Scientific Rationale</div>
      <div style="color:#cbd5e1;line-height:1.5;">${pt.rationale || pt.structural_context || ''}</div>
    </div>
    <div style="background:#1e293b;border-radius:6px;padding:8px;margin-bottom:6px;">
      <div style="color:#22c55e;font-size:10px;font-weight:700;margin-bottom:4px;text-transform:uppercase;">👁 Field Observations</div>
      <div style="color:#cbd5e1;line-height:1.5;">${pt.field_notes || ''}</div>
    </div>
    <div style="margin-bottom:6px;">
      <div style="color:#64748b;font-size:10px;margin-bottom:4px;text-transform:uppercase;">Assay Element Suite</div>
      <div>${elems}</div>
    </div>
    <div style="background:#1e293b;border-radius:6px;padding:8px;margin-bottom:6px;">
      <div style="color:#64748b;font-size:10px;margin-bottom:2px;text-transform:uppercase;">Assay Method</div>
      <div style="color:#e2e8f0;">${pt.assay_method || ''}</div>
    </div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-bottom:6px;">
      <div style="background:#1e293b;border-radius:6px;padding:8px;">
        <div style="color:#64748b;font-size:10px;text-transform:uppercase;">Sample Depth</div>
        <div style="color:#e2e8f0;font-weight:700;">${pt.target_depth_m || 0} m</div>
      </div>
      <div style="background:#1e293b;border-radius:6px;padding:8px;">
        <div style="color:#64748b;font-size:10px;text-transform:uppercase;">Sample Mass</div>
        <div style="color:#e2e8f0;font-weight:700;">${pt.sample_size_kg || 0} kg</div>
      </div>
    </div>
    ${pt.qaqc ? `<div style="background:#1c1917;border:1px solid ${color}66;border-radius:6px;padding:8px;margin-bottom:6px;"><div style="color:${color};font-size:10px;font-weight:700;margin-bottom:2px;">QA/QC PROTOCOL</div><div style="color:#fed7aa;font-size:10px;">${pt.qaqc}</div></div>` : ''}
    ${pt.risk ? `<div style="background:#1c1917;border:1px solid #ef444466;border-radius:6px;padding:8px;"><div style="color:#ef4444;font-size:10px;font-weight:700;margin-bottom:2px;">⚠️ RISK / BIAS</div><div style="color:#fca5a5;font-size:10px;">${pt.risk}</div></div>` : ''}
  </div>
</div>`;
        const marker = window.L.marker([pt.lat, pt.lng], {icon: pinIcon})
            .bindPopup(popup, {maxWidth: 340, className: 'xeltis-dark-popup'})
            .addTo(mapRef.current);
        samplingMarkersRef.current.push(marker);
    });
  }, [dynamicSamplingPoints]);
  const clearMapData = () => {
    if (drawnItemsRef.current) drawnItemsRef.current.clearLayers();
    if (jorcOverlaysRef.current) jorcOverlaysRef.current.clearLayers();
    if (geeDynamicLayerRef.current) geeDynamicLayerRef.current.clearLayers();
    if (samplingMarkersRef.current) {
      samplingMarkersRef.current.forEach(m => mapRef.current?.removeLayer(m));
      samplingMarkersRef.current = [];
    }
    if (searchBoundaryRef.current && mapRef.current) mapRef.current.removeLayer(searchBoundaryRef.current);
    activePolygonRef.current = null;
    corridorLinesRef.current.forEach(l => mapRef.current?.removeLayer(l));
    corridorLinesRef.current = [];
    setCoordsInput('');
    setTaskQueue([]);
    setAllResults([]);
    setDynamicSamplingPoints([]);
    setMultiSynthesis(null);
    setExecutiveVerdict('');
    setTotals({ coords: 0, depth: 0, minAmt: 0, value: 0 });
    setTickerVisible(false);
    markersRef.current.forEach(m => mapRef.current?.removeLayer(m));
    if (heatLayerRef.current) mapRef.current?.removeLayer(heatLayerRef.current);
    if (shpLayerRef.current) shpLayerRef.current.clearLayers();
    setShpConcessions([]);
  };
  const handleSearch = async (e) => {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    try {
      const res = await fetch(`https://nominatim.openstreetmap.org/search?format=json&q=${encodeURIComponent(searchQuery)}`);
      const data = await res.json();
      if (data && data.length > 0) {
        const location = data[0];
        const newLat = parseFloat(location.lat);
        const newLng = parseFloat(location.lon);
        const coords = `${newLat.toFixed(4)},${newLng.toFixed(4)}`;
       
        setCoordsInput(prev => prev ? `${prev}\n${coords}` : coords);
        setAnalysisMode('manual');
       
        if (searchBoundaryRef.current) mapRef.current.removeLayer(searchBoundaryRef.current);
        mapRef.current.flyTo([newLat, newLng], 12);
        if (location.boundingbox) {
          const bounds = [
            [location.boundingbox[0], location.boundingbox[2]],
            [location.boundingbox[1], location.boundingbox[3]]
          ];
          searchBoundaryRef.current = window.L.rectangle(bounds, { color: "#eab308", weight: 2, fillOpacity: 0.1, dashArray: "5, 5" }).addTo(mapRef.current);
        }
      } else {
        showToast("Location not found.");
      }
    } catch (err) {
        console.error("Search API Error:", err);
        showToast("Error searching for location.");
    }
  };
  const handleLocateMe = () => {
    if (navigator.geolocation) {
        navigator.geolocation.getCurrentPosition(
            (position) => {
                const lat = position.coords.latitude;
                const lng = position.coords.longitude;
                const coords = `${lat.toFixed(4)},${lng.toFixed(4)}`;
                setCoordsInput(prev => prev ? `${prev}\n${coords}` : coords);
                setAnalysisMode('manual');
                mapRef.current.flyTo([lat, lng], 12);
            },
            (err) => {
                console.error("Geolocation Error:", err);
                showToast("Geolocation access denied or failed.");
            }
        );
    } else {
        showToast("Geolocation is not supported by this browser.");
    }
  };
  const toggleAccordion = (e) => {
    const content = e.currentTarget.nextElementSibling;
    content.classList.toggle('hidden');
    const icon = e.currentTarget.querySelector('.fa-chevron-down');
    if (icon) icon.classList.toggle('fa-rotate-180');
  };
  const handleHeatmapToggle = () => {
    if (!mapRef.current) return;
    if (heatmapVisible) {
      if (heatLayerRef.current) mapRef.current.removeLayer(heatLayerRef.current);
    } else {
      if (heatLayerRef.current) heatLayerRef.current.addTo(mapRef.current);
    }
    setHeatmapVisible(!heatmapVisible);
  };
  const extractCountry = (r) => {
    const name = r.data?.location?.name || '';
    const parts = name.split(',');
    return parts.length > 1 ? parts[parts.length - 1].trim() : (name || 'Ghana');
  };
  const handleGenerateJorc = (r, mineral) => {
    const analysis = r.data[`${mineral}_analysis`] || r.data.analysis || {};
    const evidenceClass = analysis.ML_Evidence_Class || "E0";
    if (evidenceClass === "E0" || evidenceClass === "PILOT_E0") {
      const confirmed = window.confirm(
        "EVIDENCE CLASS E0 — Desktop Study Only\n\n" +
        "This report is generated from satellite spectral data only. " +
        "No field observations, geochemical sampling, or drilling data has been incorporated.\n\n" +
        "The report will be clearly labelled as an Exploration Target (not a Mineral Resource). " +
        "It is NOT a formal JORC 2012 Mineral Resource or Ore Reserve statement and " +
        "must not be used as the basis for investment decisions without independent professional review.\n\n" +
        "Continue to generate the desktop study report?"
      );
      if (!confirmed) return;
    }
    setJorcData(analysis);
    setActiveReportCountry(extractCountry(r));
    setActiveReportLat(r.lat);
    setActiveReportLng(r.lng);
    setActiveReportTitle(r.data?.location?.name || `${mineral.toUpperCase()} Target — ${r.lat.toFixed(4)}°, ${r.lng.toFixed(4)}°`);
    setJorcModalOpen(true);
  };
  const handleGenerateNI43 = (r, mineral) => {
    const analysis = r.data[`${mineral}_analysis`] || r.data.analysis || {};
    const evidenceClass = analysis.ML_Evidence_Class || "E0";
    if (evidenceClass === "E0" || evidenceClass === "PILOT_E0") {
      const confirmed = window.confirm(
        "EVIDENCE CLASS E0 — Desktop Study Only\n\n" +
        "This report is generated from satellite spectral data only. " +
        "No field observations, geochemical sampling, or drilling data has been incorporated.\n\n" +
        "The report will be clearly labelled as a Technical Report summary only. " +
        "It is NOT a compliant NI 43-101 Technical Report and does not constitute a " +
        "Mineral Resource estimate. A qualified person review is required before regulatory filing.\n\n" +
        "Continue to generate the desktop study report?"
      );
      if (!confirmed) return;
    }
    setNi43Data(analysis);
    setNi43ResourceEstimate(r.data.resource_estimate || null);
    setActiveReportCountry(extractCountry(r));
    setActiveReportLat(r.lat);
    setActiveReportLng(r.lng);
    setActiveReportTitle(r.data?.location?.name || `${mineral.toUpperCase()} Target — ${r.lat.toFixed(4)}°, ${r.lng.toFixed(4)}°`);
    setNi43ModalOpen(true);
  };
  const handleCertify = async (result, mineral) => {
    const userAfrWallet = "TEST-USER-WALLET-001";
    setIsCertifying(true);
    showToast("Connexion à la banque IFB pour sécuriser 25,000 AFR...", "success");
    const res = await requestInstitutionalCertification({
      lat: result.lat, lng: result.lng, mineral: mineral, reportIpfsHash: "ipfs://pending-hash"
    }, userAfrWallet);
    if (res.success) showToast(`Succès! TX: ${res.transactionId}. En attente des experts.`, "success");
    else showToast(`Erreur: ${res.error}`);
    setIsCertifying(false);
  };
  const submitFeedback = async (e) => {
    e.preventDefault();
    try {
      const res = await fetch('/api/submit_feedback', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ user_email: currentUserEmail, target_mineral: targetMineral, ...fbData })
      });
      if (!res.ok) throw new Error("Failed to send feedback");
      setFeedbackModalOpen(false);
      showToast("Success! Field data saved. The AI has been updated.", "success");
    } catch(err) {
        console.error("Feedback Error:", err);
        showToast("Error saving field data: " + err.message);
    }
  };
  const submitMethodologyEval = async () => {
    setIsSubmittingEval(true);
    try {
      await fetch('/api/submit_evaluation', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...evalData, user: currentUserEmail })
      });
      setTimeout(() => {
        setIsSubmittingEval(false);
        setMethodologyModalOpen(false);
        setMethodologyStep(0);
        setEvalData({ rating: 0, feedback: '', suggestion: '' });
        showToast("Peer Review Submitted. Thank you for strengthening Xeltis!", "success");
      }, 800);
    } catch(err) {
      console.error("Evaluation Submit Error:", err);
      setIsSubmittingEval(false);
      showToast("Submission failed. Try again.");
    }
  };
  const downloadSmartPDF = () => {
    if (!allResults.length) return showToast("No results to export");
    const doc = new window.jspdf.jsPDF();
    let y = 20;
    doc.setFontSize(18);
    doc.setFont("helvetica", "bold");
    doc.text(`Xeltis Exploration Report - ${targetMineral.toUpperCase()}`, 14, y); y += 8;
    doc.setFontSize(10);
    doc.setFont("helvetica", "normal");
    doc.setTextColor(100);
    doc.text(`Generated: ${new Date().toLocaleString()}`, 14, y); y += 12;
   
    doc.setFontSize(10);
    doc.setTextColor(220, 38, 38);
    doc.setFont("helvetica", "bold");
    doc.text("IMPORTANT LEGAL & EXPLORATION DISCLAIMER:", 14, y); y += 5;
    doc.setFont("helvetica", "normal");
    doc.setTextColor(80);
    const disclaimerText = "Xeltis utilizes predictive remote sensing and machine learning heuristics to identify surface anomalies and geological targets. Estimated values, depths, and grades are volumetric projections meant to guide exploration and de-risk early-stage operations. They are NOT certified financial resource estimates. Physical ground-truthing and core drilling are strictly required.";
    const splitDisclaimer = doc.splitTextToSize(disclaimerText, 180);
    doc.text(splitDisclaimer, 14, y);
    y += (splitDisclaimer.length * 5) + 10;
   
    doc.setTextColor(0);
    allResults.forEach((r, i) => {
      if (y > 240) { doc.addPage(); y = 20; }
      doc.setFontSize(14);
      doc.setFont("helvetica", "bold");
      doc.text(`Target ${i+1}: ${r.lat.toFixed(4)}, ${r.lng.toFixed(4)}`, 14, y); y += 8;
      doc.setFontSize(11);
      doc.setFont("helvetica", "normal");
      const analysis = r.data[`${targetMineral}_analysis`] || r.data.analysis || {};
      const depth = analysis.Depth_Estimate?.Depth_m || '?';
      doc.text(`Geological Potential: ${analysis.Potential || '?'}` , 14, y); y+=6;
      doc.text(`AI Confidence Score: ${analysis.Confidence || '?'}%` , 14, y); y+=6;
      doc.text(`Estimated Depth to Target: ${depth} meters` , 14, y); y+=6;
      doc.setFont("helvetica", "bold");
      doc.text(`Est. Total Project Value: $${Math.round(r.data.Recovery_Adjusted_Value_USD||0).toLocaleString()} USD`, 14, y); y+=12;
    });
    doc.save(`Xeltis_Exploration_Report_${targetMineral}.pdf`);
  };
  const handleMapChatSubmit = async (e) => {
    e.preventDefault();
    if (!chatInput.trim() || allResults.length === 0) return;
    const userQ = chatInput;
    setChatMessages(prev => [...prev, { role: 'user', text: userQ }]);
    setChatInput('');
    setIsChatLoading(true);
    try {
        const res = await fetch(`/api/chat_map`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                question: userQ,
                lat: allResults[0].lat,
                lng: allResults[0].lng,
                mineral: targetMineral,
                layer_active: mapLayerMode,
                lang: reportLang
            })
        });
        const data = await res.json();
        setChatMessages(prev => [...prev, { role: 'ai', text: data.answer }]);
        if (data.sampling_points && data.sampling_points.length > 0) {
            setDynamicSamplingPoints(data.sampling_points);
        }
    } catch (err) {
      console.error("Chat Error:", err);
      showToast("IA connection failed", "error");
    } finally {
      setIsChatLoading(false);
    }
  };
  const handleFileUpload = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    if (file.name.endsWith('.csv') || file.name.endsWith('.txt')) {
        const text = await file.text();
        const coordRegex = /(-?\d+\.\d+)[,\s]+(-?\d+\.\d+)/g;
        let match;
        let newTasks = [];
        let idCounter = Date.now();
       
        while ((match = coordRegex.exec(text)) !== null) {
            newTasks.push({
                id: idCounter++,
                lat: parseFloat(match[1]),
                lng: parseFloat(match[2]),
                status: 'pending',
                result: null
            });
        }
       
        if (newTasks.length > 0) {
            setTaskQueue(prev => [...prev, ...newTasks]);
            showToast(`Extracted ${newTasks.length} coordinates from text file.`, "success");
        } else {
            showToast("No valid coordinates found in text file.");
        }
    } else {
        showToast("Document uploaded. AI Omni-Parser is extracting coordinates...", "success");
        const formData = new FormData();
        formData.append("file", file);
        try {
            const res = await fetch('/api/extract_file_coords', { method: 'POST', body: formData });
            const data = await res.json();
           
            if (data.error) throw new Error(data.error);
            if (data.coordinates && data.coordinates.length > 0) {
                const newTasks = data.coordinates.map((c, i) => ({
                    id: Date.now() + i, lat: c.lat, lng: c.lng, status: 'pending', result: null
                }));
                setTaskQueue(prev => [...prev, ...newTasks]);
                showToast(`AI extracted ${newTasks.length} coordinates from ${file.name}.`, "success");
            } else {
                showToast("AI could not find any coordinates in this file.");
            }
        } catch (err) {
            console.error(err);
            showToast(`Extraction failed: ${err.message}`);
        }
    }
  };
  const removeTask = (id) => {
      setTaskQueue(prev => prev.filter(t => t.id !== id));
  };

  const handleShapefileUpload = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    setShpUploading(true);
    const formData = new FormData();
    formData.append('file', file);
    formData.append('mineral', targetMineral);
    try {
      const res = await fetch(`${API_URL}/upload_shapefile`, { method: 'POST', body: formData });
      const data = await res.json();
      if (data.error) throw new Error(data.error);

      const colorIdx = shpConcessions.length % SHP_COLORS.length;
      const color = SHP_COLORS[colorIdx];
      const newConc = { name: data.name, features: data.features, color, totalArea: data.total_area_sqkm, crs: data.crs, status: 'pending' };
      setShpConcessions(prev => [...prev, newConc]);

      // Draw concession polygons on map
      if (mapRef.current && window.L) {
        if (!shpLayerRef.current) {
          shpLayerRef.current = window.L.featureGroup().addTo(mapRef.current);
        }

        // For multi-area concessions draw a dashed envelope first (drawn below polygons)
        if (data.features.length > 1 && data.overall_bbox) {
          const bb = data.overall_bbox; // [xmin_lng, ymin_lat, xmax_lng, ymax_lat]
          window.L.rectangle([[bb[1], bb[0]], [bb[3], bb[2]]], {
            color, weight: 2, dashArray: '8 5', fillOpacity: 0.04, opacity: 0.55, interactive: false,
          }).addTo(shpLayerRef.current);
        }

        data.features.forEach((feat, fi) => {
          const rings = feat.all_rings || [feat.latlngs];

          // Glow halo — wide soft white halo behind the polygon
          window.L.polygon(rings, {
            color: '#ffffff', weight: 12, fillOpacity: 0, opacity: 0.12, interactive: false,
          }).addTo(shpLayerRef.current);

          // Main filled polygon
          const polyLayer = window.L.polygon(rings, {
            color, weight: 4, fillColor: color, fillOpacity: 0.28, opacity: 1,
          });
          polyLayer.bindTooltip(
            `<div style="font-family:monospace;font-size:12px;background:#0f172a;color:#f1f5f9;padding:8px 12px;border-radius:8px;border-left:3px solid ${color};">
              <div style="font-weight:900;font-size:13px;">${data.name}</div>
              ${data.features.length > 1 ? `<div style="color:${color};font-size:11px;margin-top:2px;">${feat.name}</div>` : ''}
              <div style="margin-top:4px;color:#94a3b8;">📐 ${feat.area_sqkm} km² · ${feat.latlngs.length} boundary points</div>
              <div style="color:#94a3b8;">📍 ${feat.centroid_lat.toFixed(5)}°, ${feat.centroid_lng.toFixed(5)}°</div>
            </div>`,
            { sticky: true, opacity: 1 }
          );
          polyLayer.addTo(shpLayerRef.current);

          // Vertex dots along the outer boundary ring (max 60 evenly spaced)
          const outerRing = feat.latlngs;
          const step = Math.max(1, Math.floor(outerRing.length / 60));
          for (let vi = 0; vi < outerRing.length; vi += step) {
            const [lat, lng] = outerRing[vi];
            window.L.circleMarker([lat, lng], {
              radius: 3, color: '#ffffff', fillColor: color, fillOpacity: 1,
              weight: 1.5, interactive: false,
            }).addTo(shpLayerRef.current);
          }

          // Area label badge at centroid
          const isMulti = data.features.length > 1;
          const labelHtml = isMulti
            ? `<div style="background:${color};color:#fff;padding:2px 7px;border-radius:5px;font-size:10px;font-weight:900;white-space:nowrap;box-shadow:0 2px 6px rgba(0,0,0,0.6);border:1px solid rgba(255,255,255,0.35);">${feat.name}</div>`
            : `<div style="background:${color};color:#fff;padding:3px 10px;border-radius:6px;font-size:11px;font-weight:900;white-space:nowrap;box-shadow:0 2px 8px rgba(0,0,0,0.6);border:1px solid rgba(255,255,255,0.35);">${data.name}</div>`;
          window.L.marker([feat.centroid_lat, feat.centroid_lng], {
            icon: window.L.divIcon({ className: '', html: labelHtml, iconAnchor: [0, 0] }),
            interactive: false,
          }).addTo(shpLayerRef.current);
        });

        // For multi-area: add one master label at bbox center
        if (data.features.length > 1 && data.overall_bbox) {
          const bb = data.overall_bbox;
          const cLat = (bb[1] + bb[3]) / 2;
          const cLng = (bb[0] + bb[2]) / 2;
          const masterIcon = window.L.divIcon({
            className: '',
            html: `<div style="background:rgba(0,0,0,0.75);color:${color};padding:4px 12px;border-radius:8px;font-size:12px;font-weight:900;white-space:nowrap;box-shadow:0 2px 12px rgba(0,0,0,0.8);border:2px solid ${color};letter-spacing:0.04em;">${data.name.toUpperCase()}</div>`,
            iconAnchor: [0, 0],
          });
          window.L.marker([cLat, cLng], { icon: masterIcon, interactive: false }).addTo(shpLayerRef.current);
        }

        // Fly to overall bbox
        const bb = data.overall_bbox;
        mapRef.current.fitBounds([[bb[1], bb[0]], [bb[3], bb[2]]], { padding: [60, 60] });
      }

      // Add centroids to task queue
      const newTasks = data.features.map((feat, fi) => ({
        id: Date.now() + fi,
        lat: feat.centroid_lat,
        lng: feat.centroid_lng,
        concessionName: data.name,
        featureName: feat.name,
        featureId: feat.feature_id,
        concessionIndex: shpConcessions.length,
        polygonColor: color,
        status: 'pending',
        result: null,
      }));
      setTaskQueue(prev => [...prev, ...newTasks]);
      showToast(`${data.name} loaded — ${data.features.length} area(s) queued for scanning.`, 'success');
    } catch (err) {
      showToast(`Shapefile error: ${err.message}`);
    } finally {
      setShpUploading(false);
      e.target.value = '';
    }
  };
  const runBatchProcessing = async () => {
      if (isBatchRunning) return;

      const sbUser = await window.supabaseClient?.auth?.getUser();
      const batchEmail = sbUser?.data?.user?.email || '';

      const uncompletedTasks = taskQueue.filter(t => t.status !== 'completed');
      if (uncompletedTasks.length === 0) return showToast("No pending tasks to run.");
      setIsBatchRunning(true);
      setBatchTimeElapsed(0);
      setBatchProgress(0);
      batchTimerRef.current = setInterval(() => {
          setBatchTimeElapsed(prev => prev + 1);
      }, 1000);
      let processedCount = 0;
      let batchResults = [];
      for (let i = 0; i < taskQueue.length; i++) {
          if (taskQueue[i].status === 'completed') continue;
          setTaskQueue(prev => prev.map(t => t.id === taskQueue[i].id ? { ...t, status: 'running' } : t));
          const payload = {
              mineral: targetMineral, mode: scanMode, lang: reportLang, deposit_type: depositType,
              email: batchEmail,
              lat: taskQueue[i].lat, lng: taskQueue[i].lng,
              calibration: { is_calibrated: isCalibrated, known_grade: knownGrade ? parseFloat(knownGrade) : null },
              advanced_data: advancedDataInput
          };
          try {
              const res = await fetch(`${API_URL}/analyze`, {
                  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
              });
              if (res.status === 402) {
                  const err = await res.json();
                  clearInterval(batchTimerRef.current);
                  setIsBatchRunning(false);
                  showToast(`Scan limit reached (${err.scans_used}/${err.scans_limit} this month). Redirecting to pricing…`, 'error');
                  setTimeout(() => { window.location.href = '/pricing'; }, 2000);
                  return;
              }
              if (!res.ok) throw new Error("API Failure");
              const data = await res.json();
             
              const taskMeta = { concessionName: taskQueue[i].concessionName, featureId: taskQueue[i].featureId };
              batchResults.push({ lat: taskQueue[i].lat, lng: taskQueue[i].lng, data: data, ...taskMeta });
              setTaskQueue(prev => prev.map(t => t.id === taskQueue[i].id ? { ...t, status: 'completed', result: data } : t));
              if (taskMeta.concessionName) {
                setShpConcessions(prev => prev.map(c => {
                  if (c.name !== taskMeta.concessionName) return c;
                  const updatedFeatures = c.features.map(f =>
                    f.feature_id === taskMeta.featureId ? { ...f, result: data, status: 'completed' } : f
                  );
                  const allDone = updatedFeatures.every(f => f.status === 'completed');
                  return { ...c, features: updatedFeatures, status: allDone ? 'completed' : 'scanning' };
                }));
              }
          } catch {
              setTaskQueue(prev => prev.map(t => t.id === taskQueue[i].id ? { ...t, status: 'failed' } : t));
          }
          processedCount++;
          setBatchProgress(Math.round((processedCount / uncompletedTasks.length) * 100));
      }
      clearInterval(batchTimerRef.current);
      setIsBatchRunning(false);
      // Concession features display via their drawn polygon — don't add their centroids as map markers
      const standaloneResults = batchResults.filter(r => !r.concessionName);
      if (standaloneResults.length > 0) setAllResults(prev => [...prev, ...standaloneResults]);

      // Persist every batch result to scan_records (+ blockchain hash)
      try {
        const sbUser = await window.supabaseClient?.auth?.getUser();
        const userEmail = sbUser?.data?.user?.email || '';
        const userId    = sbUser?.data?.user?.id    || '';
        for (const r of batchResults) {
          const an  = r.data.analysis || {};
          const re  = r.data.resource_estimate || {};
          const ind = an.Indicators || {};
          const dep = an.Depth_Estimate || {};
          const saveRes = await fetch(`${API_URL}/save_scan`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              user_id:           userId,
              user_email:        userEmail,
              lat:               r.lat, lng: r.lng,
              location_name:     r.data.location?.name || '',
              mineral:           targetMineral,
              deposit_type:      depositType,
              confidence:        parseFloat(an.Confidence || 0),
              eci:               parseFloat(re.eci || 0),
              depth_m:           parseFloat(dep.Depth_m || 0),
              estimated_tonnes:  parseInt(re.tonnage_best_t || dep.Estimated_Tonnes || 0),
              grade_best:        parseFloat(re.grade_best || 0),
              grade_unit:        re.grade_unit || 'g/t',
              value_usd:         parseInt(r.data.Recovery_Adjusted_Value_USD || 0),
              iron_index:        parseFloat(ind.Iron || 0),
              silica_index:      parseFloat(ind.Silica || 0),
              structure_index:   parseFloat(ind.Structure || 0),
              good_deal:         (parseFloat(an.Confidence || 0) >= 70 || parseFloat(re.eci || 0) >= 3.5),
              resource_estimate: re,
              sampling_points:   r.data.sampling_points || [],
              executive_summary: r.data.executive_summary || '',
              site_count:        1,
              concession_name:   r.concessionName || '',
              report_status:     'draft',
              full_analysis:     r.data,
            })
          });
          if (saveRes.ok) {
            const saved = await saveRes.json();
            // Store scan_id + blockchain_hash back on the concession feature
            if (r.concessionName && saved.scan_id) {
              setShpConcessions(prev => prev.map(c => {
                if (c.name !== r.concessionName) return c;
                return { ...c, features: c.features.map(f =>
                  f.feature_id === r.featureId
                    ? { ...f, scan_id: saved.scan_id, blockchain_hash: saved.blockchain_hash, report_status: 'draft', signatures: [] }
                    : f
                )};
              }));
            }
            // Write blockchain block to Supabase
            if (saved.blockchain_hash && window.supabaseClient) {
              try {
                const lastBlock = await getLastBlock(window.supabaseClient);
                const prevHash = lastBlock?.block_hash || '0'.repeat(64);
                const ts = new Date().toISOString();
                const bHash = await hashBlock(prevHash, 'SCAN_SAVED', String(saved.scan_id), { mineral: targetMineral, confidence: parseFloat(an.Confidence || 0), concession: r.concessionName || '' }, ts);
                await window.supabaseClient.from('blockchain_blocks').insert({
                  block_hash: bHash, prev_hash: prevHash,
                  block_type: 'SCAN_SAVED',
                  entity_id: String(saved.scan_id),
                  entity_type: 'scan',
                  data_json: { mineral: targetMineral, lat: r.lat, lng: r.lng, concession: r.concessionName || '', blockchain_hash: saved.blockchain_hash },
                  created_at: ts,
                });
              } catch(bErr) { console.warn('Blockchain block creation failed (non-critical):', bErr); }
            }
          }
        }
      } catch(saveErr) { console.warn('Batch save error:', saveErr); }

      showToast(`Batch completed. ${batchResults.length} scans saved to Dashboard.`, "success");
      downloadBatchCSV(batchResults);
  };
  const downloadBatchCSV = (resultsToExport) => {
      if (resultsToExport.length === 0) return;
      let csvContent = "data:text/csv;charset=utf-8,Lat,Lng,Mineral,Confidence,Depth,Value_USD\n";
      resultsToExport.forEach(r => {
          const conf = r.data.analysis?.Confidence || 0;
          const dep = r.data.analysis?.Depth_Estimate?.Depth_m || 0;
          const val = Math.round(r.data.Recovery_Adjusted_Value_USD || 0);
          csvContent += `${r.lat},${r.lng},${targetMineral},${conf}%,${dep},${val}\n`;
      });
      const encodedUri = encodeURI(csvContent);
      const link = document.createElement("a");
      link.setAttribute("href", encodedUri);
      link.setAttribute("download", `Xeltis_Batch_Results_${Date.now()}.csv`);
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
  };
  const analyzeSmartGrid = async () => {
    if (isAnalyzing) return;
    setIsAnalyzing(true);
    setReasoning({ visible: true, steps: [], progress: 0 });
    setTickerVisible(false);
    setExecutiveVerdict('');

    // Get user email to enforce scan quota on the backend
    const sbUser = await window.supabaseClient?.auth?.getUser();
    const scanEmail = sbUser?.data?.user?.email || '';

    let tempResults = [];

    const basePayload = {
      mineral: targetMineral,
      mode: scanMode,
      lang: reportLang,
      deposit_type: depositType,
      email: scanEmail,
      calibration: {
        is_calibrated: isCalibrated,
        known_grade: knownGrade ? parseFloat(knownGrade) : null
      },
      advanced_data: advancedDataInput
    };

    const runSingleRequest = async (payload, reqLat, reqLng) => {
      const res = await fetch(`${API_URL}/analyze`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
      });
      if (res.status === 402) {
        const err = await res.json();
        setIsAnalyzing(false);
        setReasoning(prev => ({ ...prev, visible: false }));
        const msg = err.error === 'trial_expired'
          ? `Your 14-day free trial has ended. Subscribe to keep scanning.`
          : `You've used all ${err.scans_limit} free trial scans. Subscribe to continue.`;
        showToast(msg, 'error');
        setTimeout(() => { window.location.href = '/pricing'; }, 2500);
        throw new Error(err.error || 'quota_exceeded');
      }
      if (!res.ok) throw new Error(res.statusText);
      const data = await res.json();
      if (data.error) throw new Error(data.error);
      tempResults.push({ lat: reqLat, lng: reqLng, data: data });
      // Refresh trial counter after each scan
      if (scanEmail) {
        window.supabaseClient?.auth?.getSession().then(({ data: s }) => {
          const tok = s?.session?.access_token;
          fetch(`${API_URL}/trial-status?email=${encodeURIComponent(scanEmail)}`, {
            headers: tok ? { Authorization: `Bearer ${tok}` } : {},
          }).then(r => r.ok ? r.json() : null).then(d => { if (d) setTrialInfo(d); }).catch(() => {});
        });
      }
      if (data.reasoning_trace) {
        for (let i = 0; i < data.reasoning_trace.length; i++) {
          setReasoning(prev => ({ ...prev, steps: [...prev.steps, data.reasoning_trace[i]], progress: ((i + 1) / data.reasoning_trace.length) * 100 }));
          await new Promise(r => setTimeout(r, 800));
        }
      }
    };

    try {
      if (analysisMode === 'manual') {
        const lines = coordsInput.trim().split('\n').filter(l => l.trim());
        if (!lines.length) { showToast('Invalid Coordinates.'); setIsAnalyzing(false); return; }

        const parsedCoords = lines.map(l => parseCoordLine(l)).filter(Boolean);
        if (!parsedCoords.length) { showToast('No valid coordinates found.'); setIsAnalyzing(false); return; }

        if (parsedCoords.length === 1) {
          const { lat, lng } = parsedCoords[0];
          await runSingleRequest({ ...basePayload, lat, lng }, lat, lng);
        } else {
          // Multiple locations — analyze each site independently, then synthesize
          for (let idx = 0; idx < parsedCoords.length; idx++) {
            const { lat, lng } = parsedCoords[idx];
            setReasoning(prev => ({
              ...prev,
              steps: [...prev.steps, `📍 Scanning site ${idx + 1}/${parsedCoords.length}: ${lat.toFixed(4)}°, ${lng.toFixed(4)}°`],
              progress: Math.round(((idx) / parsedCoords.length) * 75)
            }));
            await runSingleRequest({ ...basePayload, lat, lng }, lat, lng);
          }
        }
      } else {
        // Drawn polygon mode
        if (!activePolygonRef.current) { showToast('Please draw a polygon on the map first.'); setIsAnalyzing(false); return; }
        const reqLat = activePolygonRef.current[0][1];
        const reqLng = activePolygonRef.current[0][0];
        await runSingleRequest({ ...basePayload, polygon: activePolygonRef.current }, reqLat, reqLng);
      }
    } catch (err) {
      console.error("Scan Error:", err);
      showToast(`Scan error: ${err.message}`);
    }
   
    setReasoning(prev => ({ ...prev, visible: false }));
    setAllResults(tempResults);

    // Multi-site synthesis + corridor lines
    if (tempResults.length > 1) {
      try {
        const sitesPayload = tempResults.map(r => ({
          lat: r.lat, lng: r.lng,
          confidence: r.data.analysis?.Confidence || 0,
          iron:       r.data.analysis?.Indicators?.Iron      || 0,
          silica:     r.data.analysis?.Indicators?.Silica    || 0,
          structure:  r.data.analysis?.Indicators?.Structure || 0,
          depth_m:    r.data.analysis?.Depth_Estimate?.Depth_m || 0,
          tonnage_best: r.data.resource_estimate?.tonnage_best_t || 0,
          grade_best:   r.data.resource_estimate?.grade_best     || 0,
          grade_unit:   r.data.resource_estimate?.grade_unit     || 'g/t',
          eci:          r.data.resource_estimate?.eci            || 0,
          deposit_type: r.data.deposit_type || depositType,
        }));
        const synthRes = await fetch(`${API_URL}/multi_synthesize`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ sites: sitesPayload, mineral: targetMineral, deposit_type: depositType })
        });
        if (synthRes.ok) {
          const synthData = await synthRes.json();
          setMultiSynthesis(synthData);
          // Combined executive summary for all sites
          const topSiteIdx = (synthData.site_priority_ranking?.[0] || 1) - 1;
          const cet = synthData.combined_exploration_target || {};
          setExecutiveVerdict(`
            <div style="font-family:system-ui;color:#e2e8f0">
              <div style="color:#f59e0b;font-weight:900;font-size:16px;margin-bottom:10px">
                District Assessment — ${targetMineral.toUpperCase()} Portfolio · ${tempResults.length} Sites
              </div>
              <p style="color:#cbd5e1;line-height:1.7;margin-bottom:12px">${synthData.district_interpretation || ''}</p>
              <div style="background:#1e293b;border-radius:8px;padding:12px;margin-bottom:10px;display:grid;grid-template-columns:1fr 1fr;gap:10px">
                <div>
                  <div style="color:#64748b;font-size:10px;text-transform:uppercase;margin-bottom:3px">Combined Target (Best)</div>
                  <div style="color:#fff;font-weight:700;font-size:16px">${(cet.tonnage_best_t||0).toLocaleString()} t</div>
                  <div style="color:#4ade80;font-size:12px">@ ${cet.grade_best||0} ${cet.grade_unit||'g/t'}</div>
                </div>
                <div>
                  <div style="color:#64748b;font-size:10px;text-transform:uppercase;margin-bottom:3px">District Value</div>
                  <div style="color:#4ade80;font-weight:700;font-size:15px">$${(cet.district_value_usd_best||0).toLocaleString()}</div>
                  <div style="color:#94a3b8;font-size:11px">${synthData.district_style||''}</div>
                </div>
              </div>
              <p style="color:#94a3b8;font-size:12px;margin-bottom:6px"><strong style="color:#f59e0b">Priority site:</strong> S${synthData.site_priority_ranking?.[0]||1} — ${(synthData.priority_rationale||'').slice(0,120)}...</p>
              <p style="color:#94a3b8;font-size:12px;margin-bottom:6px"><strong style="color:#f59e0b">Trend:</strong> ${synthData.trend_description||''} (${synthData.structural_trend_deg||0}°)</p>
              <p style="color:#94a3b8;font-size:12px;margin-bottom:6px"><strong style="color:#f59e0b">Drill programme:</strong> ${(synthData.recommended_drill_corridor||'').slice(0,150)}</p>
              <p style="color:#94a3b8;font-size:12px"><strong style="color:#f59e0b">Analogous district:</strong> ${synthData.analogous_district||''}</p>
            </div>`);
          // Store full results snapshot for district reports
          window._xeltisDistrictData = { sites: tempResults, synthesis: synthData, mineral: targetMineral, deposit_type: depositType };
          // Draw corridor lines between sites in priority order
          corridorLinesRef.current.forEach(l => mapRef.current?.removeLayer(l));
          corridorLinesRef.current = [];
          const SITE_COLORS = ['#f59e0b','#3b82f6','#10b981','#ef4444','#8b5cf6','#ec4899','#14b8a6'];
          const priorityOrder = synthData.site_priority_ranking || tempResults.map((_, i) => i+1);
          const orderedLatLngs = priorityOrder.map(rank => {
            const r = tempResults[rank - 1];
            return r ? [r.lat, r.lng] : null;
          }).filter(Boolean);
          if (orderedLatLngs.length > 1) {
            const corridorLine = window.L.polyline(orderedLatLngs, {
              color: '#f59e0b', weight: 3, dashArray: '8, 6', opacity: 0.8
            }).addTo(mapRef.current).bindPopup(`<b style="color:#000">Structural Corridor</b><br><span style="color:#000">${synthData.trend_description || ''}</span>`);
            corridorLinesRef.current.push(corridorLine);
          }
          // Site-index labels on each scan point
          tempResults.forEach((r, idx) => {
            const color = SITE_COLORS[idx % SITE_COLORS.length];
            const siteLabel = window.L.divIcon({
              className: '',
              html: `<div style="background:${color};color:#fff;font-weight:900;font-size:13px;width:28px;height:28px;border-radius:50%;display:flex;align-items:center;justify-content:center;border:3px solid rgba(255,255,255,0.9);box-shadow:0 0 12px ${color}99;">S${idx+1}</div>`,
              iconSize: [28,28], iconAnchor: [14,14]
            });
            const rank = (synthData.site_priority_ranking || []).indexOf(idx+1) + 1;
            const siteMarker = window.L.marker([r.lat, r.lng], { icon: siteLabel })
              .bindPopup(`<div style="color:#000"><b>Site ${idx+1}</b> — Priority #${rank || '?'}<br>Confidence: ${r.data.analysis?.Confidence || 0}%<br>ECI: ${r.data.resource_estimate?.eci || 0}</div>`)
              .addTo(mapRef.current);
            markersRef.current.push(siteMarker);
          });
        }
      } catch(e) { console.warn('Synthesis failed', e); }
    }

    // Persist each scan result to backend DB
    try {
      const sbUser = await window.supabaseClient?.auth?.getUser();
      const userEmail = sbUser?.data?.user?.email || '';
      const userId    = sbUser?.data?.user?.id    || '';
      for (const r of tempResults) {
        const an  = r.data.analysis || {};
        const re  = r.data.resource_estimate || {};
        const ind = an.Indicators || {};
        const dep = an.Depth_Estimate || {};
        const eci = parseFloat(re.eci || 0);
        const conf = parseFloat(an.Confidence || 0);
        const goodDeal = conf >= 70 || eci >= 3.5;
        const synth = tempResults.length > 1 ? (window._xeltisDistrictData?.synthesis || null) : null;
        await fetch(`${API_URL}/save_scan`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            user_id:          userId,
            user_email:       userEmail,
            lat:              r.lat,
            lng:              r.lng,
            location_name:    r.data.location?.name || '',
            mineral:          targetMineral,
            deposit_type:     depositType,
            confidence:       conf,
            eci:              eci,
            depth_m:          parseFloat(dep.Depth_m || 0),
            estimated_tonnes: parseInt(re.tonnage_best_t || dep.Estimated_Tonnes || 0),
            grade_best:       parseFloat(re.grade_best || 0),
            grade_unit:       re.grade_unit || 'g/t',
            value_usd:        parseInt(r.data.Recovery_Adjusted_Value_USD || 0),
            iron_index:       parseFloat(ind.Iron || 0),
            silica_index:     parseFloat(ind.Silica || 0),
            structure_index:  parseFloat(ind.Structure || 0),
            good_deal:        goodDeal,
            resource_estimate: re,
            sampling_points:  r.data.sampling_points || [],
            executive_summary: r.data.executive_summary || '',
            synthesis:        synth,
            site_count:       tempResults.length,
          })
        });
      }
    } catch(saveErr) { console.warn('Scan save failed:', saveErr); }

    if (tempResults.length > 0) {
      markersRef.current.forEach(m => { if (!m._latlng) mapRef.current?.removeLayer(m); });
      if (tempResults.length === 1) {
        markersRef.current.forEach(m => mapRef.current?.removeLayer(m));
        markersRef.current = [];
      }
      if (heatLayerRef.current) mapRef.current?.removeLayer(heatLayerRef.current);
      setMapLayerMode('topography');
      // Tag sampling points with siteIndex for color-coding
      const backendSamplingPts = tempResults.flatMap((r, siteIdx) =>
        (r.data.sampling_points || []).map(pt => ({ ...pt, siteIndex: siteIdx }))
      );
      if (backendSamplingPts.length > 0) {
        setDynamicSamplingPoints(backendSamplingPts);
      } else {
        const fallbackPts = tempResults.flatMap((r, siteIdx) => [
          { lat: r.lat + 0.003, lng: r.lng + 0.003, id: 'RC-01', priority: 1, color: '#ef4444', type: 'Rock Chip', rationale: 'Primary anomaly centroid.', siteIndex: siteIdx },
          { lat: r.lat - 0.003, lng: r.lng - 0.003, id: 'SS-01', priority: 2, color: '#f97316', type: 'Soil Sample', rationale: 'Cross-strike control point.', siteIndex: siteIdx },
        ]);
        setDynamicSamplingPoints(fallbackPts);
      }
      let heatPoints = [], bounds = window.L.latLngBounds();
      let pendingMarkers = [];
     
      tempResults.forEach(r => {
        const d = r.data;
       
        let mainAnomaly = d.top_economic_anomaly;
        if (!mainAnomaly && d.analysis) {
            mainAnomaly = {
                lat: d.suggested_target ? d.suggested_target.lat : r.lat,
                lng: d.suggested_target ? d.suggested_target.lng : r.lng,
                composite_score: d.Recovery_Adjusted_Value_USD || 25000000,
                result: {
                    Potential: d.analysis.Confidence > 75 ? "High" : (d.analysis.Confidence > 45 ? "Moderate" : "Low"),
                    Confidence: d.analysis.Confidence || 0,
                    Indicators: d.analysis.Indicators || {},
                    Depth_Estimate: {
                        Depth_m: d.analysis.Depth_Estimate?.Depth_m || 0,
                        Estimated_Tonnes: d.analysis.Depth_Estimate?.Estimated_Tonnes || 0,
                        Contained_Amount: (d.analysis.Depth_Estimate?.Estimated_Tonnes || 0) * 1.5 / 31.1
                    },
                    Operational_Details: d.analysis.Operational_Details || { Exploitation_Type: "Open Pit", Estimated_CapEx: "$25 Million", Life_of_Mine_Years: 10 }
                }
            };
        }
       
        const pts = [mainAnomaly, ...(d.nearby_anomalies || [])].filter(Boolean);
       
        pts.forEach((pt, i) => {
          const isTop = i === 0;
          const pot = pt.result?.Potential || "Unknown";
          const score = pt.composite_score || 0;
          let marker;
          if (isTop) {
            const starIcon = window.L.divIcon({ className: 'custom-div-icon', html: `<div style="background:#eab308;width:24px;height:24px;clip-path:polygon(50% 0%,61% 35%,98% 35%,68% 57%,79% 91%,50% 70%,21% 91%,32% 57%,2% 35%,39% 35%);box-shadow: 0 0 10px #eab308;"></div>`, iconSize: [24,24], iconAnchor: [12,12] });
            marker = window.L.marker([pt.lat, pt.lng], {icon: starIcon}).bindPopup(`<div class="text-center text-black"><strong class="text-yellow-600">TOP ANOMALY</strong><br>Value: $${Math.round(score).toLocaleString()}</div>`);
          } else {
            const color = pot === "High" ? "red" : pot === "Moderate" ? "orange" : "green";
            marker = window.L.circleMarker([pt.lat, pt.lng], {color, fillColor:color, fillOpacity:0.7, radius:8}).bindPopup(`<b class="text-black">Grid Point</b><br><span class="text-black">Potential: ${pot}</span>`);
          }
          pendingMarkers.push(marker);
          markersRef.current.push(marker);
          bounds.extend([pt.lat, pt.lng]);
          heatPoints.push([pt.lat, pt.lng, pot === "High" ? 1.0 : pot === "Moderate" ? 0.6 : 0.2]);
        });
      });
     
      if (bounds.isValid()) {
          const centerTarget = bounds.getCenter();
          mapRef.current.flyTo(centerTarget, 5, { duration: 1.5 });
         
          setTimeout(() => {
            const boundingBox = window.L.rectangle(bounds.pad(0.5), {
              color: "#0ea5e9", weight: 3, fillOpacity: 0.1, dashArray: "10, 10"
            }).addTo(mapRef.current);
           
            setTimeout(() => {
              mapRef.current.flyToBounds(bounds.pad(0.2), { duration: 2.0, maxZoom: 15 });
             
              setTimeout(() => {
                boundingBox.setStyle({ color: "#eab308", dashArray: null });
               
                pendingMarkers.forEach(m => m.addTo(mapRef.current));
                if (heatPoints.length && window.L.heatLayer) {
                  heatLayerRef.current = window.L.heatLayer(heatPoints, {radius:35, blur:20, maxZoom:12});
                  if (heatmapVisible) heatLayerRef.current.addTo(mapRef.current);
                }
               
                setTimeout(() => { mapRef.current.removeLayer(boundingBox); }, 1500);
               
                let tMin = 0, tVal = 0, tDep = 0, tCount = 0;
                tempResults.forEach(r => {
                  const d = r.data;
                  let mainAnomaly = d.top_economic_anomaly;
                  if (!mainAnomaly && d.analysis) mainAnomaly = { result: d.analysis, composite_score: 25000000 };
                  const pts = [mainAnomaly, ...(d.nearby_anomalies||[])].filter(Boolean);
                  pts.forEach(p => {
                    tMin += p.result?.Depth_Estimate?.Contained_Amount || 0;
                    tVal += p.composite_score || 0;
                    tDep += p.result?.Depth_Estimate?.Depth_m || 0;
                    tCount++;
                  });
                });
                setTotals({ coords: tCount, depth: tCount ? Math.round(tDep/tCount) : 0, minAmt: tMin, value: tVal });
                let best = tempResults[0];
                tempResults.forEach(r => { if ((r.data.composite_score || 0) > (best.data.composite_score || 0)) best = r; });
                setExecutiveVerdict(best.data.executive_summary || "No AI insight generated.");
                setTickerVisible(true);
                setIsAnalyzing(false);
              }, 2000);
            }, 800);
          }, 1500);
      } else {
          showToast("Could not determine boundaries for animation.");
          setIsAnalyzing(false);
      }
    } else {
      setIsAnalyzing(false);
    }
  };
  const fetchInfrastructure = async () => {
    if(!infraCoordsInput) return showToast("Please click the map to select a target.");
    const [lat, lng] = infraCoordsInput.split(',').map(n => parseFloat(n.trim()));
    setInfraResults('Querying OpenStreetMap API...');
    infraLayerRef.current.clearLayers();
    try {
      const res = await fetch('/api/workspace/infrastructure', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ lat, lng })
      });
      const data = await res.json();
      if (data.error) throw new Error(data.error);
      let powerCount = 0, roadCount = 0, socialCount = 0;
      const nodes = {};
      data.raw_osm_data.forEach(el => { if (el.type === 'node') nodes[el.id] = [el.lat, el.lon]; });
     
      data.raw_osm_data.forEach(el => {
        if (el.type === 'node' && el.tags?.amenity && toggleSocial) {
          const type = el.tags.amenity;
          if (['school', 'clinic', 'hospital', 'doctors'].includes(type)) {
            window.L.circleMarker([el.lat, el.lon], {color: '#a855f7', fillColor: '#a855f7', fillOpacity: 0.8, radius: 6})
            .bindPopup(`<b>Social Service:</b> ${type.toUpperCase()}`)
                 .addTo(infraLayerRef.current);
               socialCount++;
           }
        }
       
        if (el.type === 'way' && el.nodes) {
          const latlngs = el.nodes.map(nodeId => nodes[nodeId]).filter(n => n);
          if (el.tags?.power && togglePower) {
            window.L.polyline(latlngs, {color: '#eab308', weight: 4, dashArray: '5, 10'}).bindPopup("High Voltage Power Line").addTo(infraLayerRef.current);
            powerCount++;
          } else if (el.tags?.highway && toggleRoads) {
            window.L.polyline(latlngs, {color: '#f87171', weight: 5}).bindPopup("Primary Highway").addTo(infraLayerRef.current);
            roadCount++;
          } else if (el.tags?.waterway && toggleWater) {
            window.L.polyline(latlngs, {color: '#3b82f6', weight: 5}).bindPopup("Waterway").addTo(infraLayerRef.current);
          }
        }
      });
      setInfraResults(`Found ${powerCount} power grids, ${roadCount} major roads, and ${socialCount} social facilities (schools/clinics) within 50km.`);
      if(powerCount > 0 || roadCount > 0 || socialCount > 0) mapRef.current.fitBounds(infraLayerRef.current.getBounds());
    } catch (err) {
      console.error("Infrastructure Error:", err);
      setInfraResults(`Error: ${err.message}`);
    }
  };
  const open3DModal = (targetDepth) => {
    setModal3DOpen(true);
    setTimeout(() => {
      const container = canvas3DContainerRef.current;
      if (!container || !window.THREE) return;
      container.innerHTML = '';
      const scene = new window.THREE.Scene();
      scene.background = new window.THREE.Color(0x111827);
      const camera = new window.THREE.PerspectiveCamera(45, container.clientWidth / container.clientHeight, 0.1, 1000);
      camera.position.set(0, 150, 400);
      const renderer = new window.THREE.WebGLRenderer({ antialias: true });
      renderer.setSize(container.clientWidth, container.clientHeight);
      container.appendChild(renderer.domElement);
      const controls = new window.THREE.OrbitControls(camera, renderer.domElement);
      controls.enableDamping = true;
      scene.add(new window.THREE.AmbientLight(0xffffff, 0.6));
      const dirLight = new window.THREE.DirectionalLight(0xffffff, 0.8);
      dirLight.position.set(100, 200, 50);
      scene.add(dirLight);
      const surfaceDepth = 30;
      const barrenDepth = targetDepth > 30 ? targetDepth - 30 : 10;
      const oreDepth = 50;
      const coreGroup = new window.THREE.Group();
      const meshTop = new window.THREE.Mesh(new window.THREE.CylinderGeometry(40, 40, surfaceDepth, 32), new window.THREE.MeshLambertMaterial({ color: 0x8B5A2B }));
      meshTop.position.y = (surfaceDepth / 2) + barrenDepth + (oreDepth / 2);
      coreGroup.add(meshTop);
      const meshMid = new window.THREE.Mesh(new window.THREE.CylinderGeometry(40, 40, barrenDepth, 32), new window.THREE.MeshLambertMaterial({ color: 0x696969 }));
      meshMid.position.y = (barrenDepth / 2) + (oreDepth / 2);
      coreGroup.add(meshMid);
      const meshOre = new window.THREE.Mesh(new window.THREE.CylinderGeometry(40, 40, oreDepth, 32), new window.THREE.MeshLambertMaterial({ color: 0xFFD700 }));
      meshOre.position.y = 0;
      coreGroup.add(meshOre);
      coreGroup.position.y = - ((surfaceDepth + barrenDepth + oreDepth) / 2);
      scene.add(coreGroup);
      const animate = () => {
        window.animationId3D = requestAnimationFrame(animate);
        coreGroup.rotation.y += 0.005;
        controls.update();
        renderer.render(scene, camera);
      };
      animate();
    }, 100);
  };
  const currentEngine = XELTIS_ENGINES.find(e => e.id === activeEngine) || XELTIS_ENGINES[0];
  return (
    <div className={viewMode === 'executive' ? 'executive-view-active' : ''}>
      {!ndaAccepted && currentUserEmail && currentUserEmail !== 'anonymous' && (
        <NDAModal
          userEmail={currentUserEmail}
          userId={currentUserId}
          onAccepted={() => setNdaAccepted(true)}
        />
      )}
      <style>{`
        .backdrop-blur-3xl { backdrop-filter: blur(60px); }
        .backdrop-blur-2xl { backdrop-filter: blur(40px); }
        ::-webkit-scrollbar { width: 6px; height: 6px; }
        ::-webkit-scrollbar-track { background: transparent; }
        ::-webkit-scrollbar-thumb { background: rgba(255, 255, 255, 0.2); border-radius: 10px; }
        .glass-orb { position: fixed; border-radius: 50%; filter: blur(150px); pointer-events: none; z-index: 0; }
        .leaflet-container { z-index: 10 !important; border-radius: 1rem; }
        .xeltis-dark-popup .leaflet-popup-content-wrapper { background: #0f172a; border: 1px solid rgba(255,255,255,0.08); box-shadow: 0 8px 32px rgba(0,0,0,0.6); padding: 0; border-radius: 10px; }
        .xeltis-dark-popup .leaflet-popup-tip { background: #0f172a; }
        .xeltis-dark-popup .leaflet-popup-content { margin: 0; width: 310px !important; }
        .xeltis-dark-popup .leaflet-popup-close-button { color: #94a3b8 !important; top: 8px; right: 8px; }
       
        .typing-cursor::after {
          content: '█';
          animation: blink 1s step-start infinite;
          color: #eab308;
          margin-left: 4px;
        }
        @keyframes blink { 50% { opacity: 0; } }
       
        .prose-report h1, .prose-report h2, .prose-report h3, .prose-report h4 { color: #eab308; font-weight: 900; margin-top: 1.5rem; margin-bottom: 0.5rem; }
        .prose-report p { margin-bottom: 1rem; line-height: 1.6; color: #d1d5db; }
        .prose-report ul { list-style-type: disc; padding-left: 1.5rem; margin-bottom: 1rem; color: #d1d5db; }
        .prose-report li { margin-bottom: 0.25rem; }
        .prose-report table { width: 100%; border-collapse: collapse; margin-top: 1rem; margin-bottom: 1.5rem; }
        .prose-report th, .prose-report td { border: 1px solid #4b5563; padding: 0.75rem; text-align: left; }
        .prose-report th { background-color: #1f2937; color: #fbbf24; }
        .prose-report td { background-color: #111827; }
        .prose-report hr { border-color: #374151; margin: 2rem 0; }
        .step-fade-in { animation: fade-slide-up 0.5s ease-out forwards; }
        @keyframes fade-slide-up {
          from { opacity: 0; transform: translateY(20px); }
          to { opacity: 1; transform: translateY(0); }
        }
      `}</style>
     
      <div className="flex min-h-screen bg-black text-white relative font-sans">
       
        <div className="fixed top-[-10%] left-[-5%] w-[500px] h-[500px] bg-blue-600/10 rounded-full blur-[150px] pointer-events-none"></div>
        <div className="fixed bottom-[-10%] right-[-5%] w-[600px] h-[600px] bg-emerald-600/10 rounded-full blur-[150px] pointer-events-none"></div>
        <AppSidebar active="map" />
        <main id="main-content" className="lg:ml-64 page-main p-8 w-full relative z-10 overflow-y-auto min-h-screen flex flex-col custom-scrollbar">
         
          {!hasAccess ? (
            <div className="flex-1 flex flex-col items-center justify-center h-full p-4 animate-in fade-in duration-500">
              <div className="text-center mb-10">
                <Lock size={48} className="text-blue-500 mx-auto mb-4" />
                <h2 className="text-4xl font-black text-white tracking-tight">Accès Restreint</h2>
                <p className="text-gray-400 mt-2 text-lg">Le système Xeltis Smart Grid nécessite une licence active.</p>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-8 max-w-5xl w-full items-stretch">
               
                <div className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-[2rem] p-8 shadow-2xl flex flex-col transition-transform hover:scale-[1.02]">
                   <h3 className="text-2xl font-bold text-white mb-2 flex items-center"><Key className="mr-3 text-yellow-500"/> J'ai un Code d'Accès</h3>
                   <p className="text-gray-400 mb-8">Utilisez un code fourni par l'administrateur ou une clé API d'entreprise pour débloquer votre session.</p>
                  
                   <form onSubmit={handleAccessSubmit} className="mt-auto">
                     <input
                        type="text"
                        value={accessCode}
                        onChange={(e) => setAccessCode(e.target.value)}
                        placeholder="Entrez votre code..."
                        className="w-full bg-black/50 border border-white/10 text-white p-4 rounded-xl focus:border-yellow-500 outline-none transition font-mono mb-4"
                      />
                      {accessError && <p className="text-red-500 text-sm font-bold mb-4">{accessError}</p>}
                      <button type="submit" className="w-full bg-white/10 text-white font-black uppercase tracking-widest py-4 rounded-xl hover:bg-white/20 transition border border-white/10">
                        Déverrouiller le Système
                      </button>
                   </form>
                </div>
                <div className="bg-gradient-to-br from-blue-900/40 to-black/80 backdrop-blur-2xl border border-blue-500/30 rounded-[2rem] p-8 shadow-2xl flex flex-col relative overflow-hidden transition-transform hover:scale-[1.02]">
                   <div className="absolute top-0 right-0 p-4 opacity-10 pointer-events-none"><Globe size={150}/></div>
                  
                   <h3 className="text-2xl font-bold text-white mb-2 flex items-center"><ShieldCheck className="mr-3 text-blue-400"/> Obtenir une Licence</h3>
                   <p className="text-gray-300 mb-6">Débloquez l'intelligence géologique par IA, le ciblage minéral global et les rapports JORC automatiques.</p>
                  
                   <div className="flex items-end gap-2 mb-8">
                      <span className="text-5xl font-black text-white tracking-tighter">$199</span>
                      <span className="text-gray-400 mb-2 font-bold uppercase tracking-widest">/ mois</span>
                   </div>
                   {showCheckout === 'ifb' ? (
                      <form onSubmit={handleIfbPayment} className="space-y-4 mt-auto relative z-10 animate-in fade-in slide-in-from-bottom-4">
                         <div className="bg-black/40 p-4 rounded-xl border border-blue-500/20">
                            <input type="text" placeholder="IFB Virtual Card (PAN)" required value={ifbPan} onChange={e => setIfbPan(e.target.value)} className="w-full bg-transparent text-white font-mono text-sm outline-none transition-all mb-4 placeholder-gray-600"/>
                            <div className="flex gap-4 border-t border-white/5 pt-4">
                               <input type="text" placeholder="MM/YY" required value={ifbExpiry} onChange={e => setIfbExpiry(e.target.value)} className="w-1/2 bg-transparent text-white font-mono text-sm outline-none transition-all placeholder-gray-600"/>
                               <input type="text" placeholder="CVV" required value={ifbCvv} onChange={e => setIfbCvv(e.target.value)} className="w-1/2 bg-transparent text-white font-mono text-sm outline-none transition-all placeholder-gray-600"/>
                            </div>
                         </div>
                        
                         {payMessage && <div className={`text-xs font-bold p-3 rounded-xl border ${payMessage.includes('❌') ? 'bg-red-900/30 text-red-400 border-red-500/30' : 'bg-emerald-900/30 text-emerald-400 border-emerald-500/30'}`}>{payMessage}</div>}
                        
                         <div className="flex gap-3 mt-4">
                           <button type="button" onClick={() => setShowCheckout(false)} className="px-6 py-4 bg-white/5 border border-white/10 text-white rounded-xl font-bold text-sm hover:bg-white/10 transition-colors">Retour</button>
                           <button type="submit" disabled={isProcessingPay} className="flex-1 py-4 bg-blue-600 text-white rounded-xl font-black text-sm uppercase tracking-widest hover:bg-blue-500 disabled:opacity-50 transition-all shadow-[0_0_20px_rgba(37,99,235,0.3)]">
                              {isProcessingPay ? <Activity className="animate-spin mx-auto" size={20}/> : 'Confirmer Paiement'}
                           </button>
                         </div>
                      </form>
                   ) : (
                      <div className="space-y-4 mt-auto relative z-10">
                         <button onClick={() => setShowCheckout('ifb')} className="w-full py-4 bg-blue-600/20 border border-blue-500/50 text-blue-400 rounded-xl font-black text-sm uppercase tracking-widest hover:bg-blue-600 hover:text-white transition-all flex items-center justify-center gap-3 shadow-[0_0_15px_rgba(37,99,235,0.2)]">
                            <Zap size={20}/> Payer via IFB Network
                         </button>
                         <button onClick={() => showToast("Redirection vers la passerelle Stripe sécurisée...", "success")} className="w-full py-4 bg-white text-black rounded-xl font-black text-sm uppercase tracking-widest hover:bg-gray-200 transition-all flex items-center justify-center gap-3 shadow-xl">
                            <CreditCard size={20}/> Payer par Carte (Stripe)
                         </button>
                      </div>
                   )}
                </div>
              </div>
            </div>
          ) : (
            <div className="max-w-6xl mx-auto bg-white/5 backdrop-blur-2xl border border-white/10 rounded-[40px] p-8 shadow-2xl mt-4 w-full">

              {/* ── Free Trial Status Bar ───────────────────────────────── */}
              {trialInfo && !trialInfo.unlimited && (
                <div className={`flex items-center justify-between gap-3 mb-5 px-5 py-3 rounded-2xl border text-sm font-semibold
                  ${trialInfo.trial_active && trialInfo.scans_used < trialInfo.scans_limit
                    ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                    : 'bg-red-500/10 border-red-500/30 text-red-400'}`}>
                  <div className="flex items-center gap-3">
                    <span className="text-lg">{trialInfo.trial_active && trialInfo.scans_used < trialInfo.scans_limit ? '⚡' : '🔒'}</span>
                    <span>
                      {trialInfo.trial_active && trialInfo.scans_used < trialInfo.scans_limit
                        ? <>Free Trial — <strong>{trialInfo.days_remaining} day{trialInfo.days_remaining !== 1 ? 's' : ''}</strong> remaining · <strong>{trialInfo.scans_used}/{trialInfo.scans_limit}</strong> scans used</>
                        : trialInfo.days_remaining === 0
                          ? <>Your 14-day free trial has ended</>
                          : <>You've used all {trialInfo.scans_limit} free trial scans</>
                      }
                    </span>
                  </div>
                  {/* Scan dots */}
                  <div className="flex items-center gap-2">
                    {Array.from({ length: trialInfo.scans_limit }).map((_, i) => (
                      <div key={i} className={`w-3 h-3 rounded-full border-2 transition-all
                        ${i < trialInfo.scans_used
                          ? 'bg-amber-400 border-amber-400'
                          : 'bg-transparent border-amber-500/40'}`} />
                    ))}
                    <a href="/pricing" className="ml-3 px-3 py-1 bg-amber-500 hover:bg-amber-400 text-black rounded-lg text-xs font-black uppercase tracking-wider transition-colors">
                      Upgrade
                    </a>
                  </div>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between mb-6 pb-4 border-b border-white/10">
                  <div className="flex items-center gap-4">
                    <h1 className="text-3xl font-black text-white tracking-tight">
                      {currentEngine.title}
                    </h1>
                   
                    <div className="relative">
                      <button onClick={() => setFeaturesMenuOpen(!featuresMenuOpen)} aria-label="Switch Xeltis App" className="p-2.5 bg-white/5 border border-white/10 rounded-lg text-gray-400 hover:text-white hover:bg-white/10 transition" title="Switch Xeltis App">
                        <LayoutGrid size={20} />
                      </button>
                     
                      {featuresMenuOpen && (
                        <div className="absolute top-full left-0 mt-3 w-80 bg-gray-900 border border-gray-700 rounded-xl shadow-2xl z-[999] overflow-y-auto max-h-[80vh] flex flex-col custom-scrollbar">
                          <div className="p-3 border-b border-gray-800 bg-gray-800/50 sticky top-0 backdrop-blur-md z-10">
                            <span className="text-xs font-bold text-gray-500 uppercase tracking-widest">Xeltis Earth Engines</span>
                          </div>
                         
                          {XELTIS_ENGINES.map((engine, idx) => (
                            <button
                              key={engine.id}
                              onClick={() => {
                                if (engine.path) {
                                  navigate(engine.path);
                                } else {
                                  setActiveEngine(engine.id);
                                  if (engine.workspace) setActiveWorkspace(engine.workspace);
                                }
                                setFeaturesMenuOpen(false);
                              }}
                              className={`text-left px-4 py-4 hover:bg-gray-800 flex items-center gap-4 transition ${idx > 0 ? 'border-t border-gray-800' : ''} ${activeEngine === engine.id && !engine.path ? 'bg-gray-800' : ''}`}
                            >
                              <div className={`${engine.bg} p-2.5 rounded-lg ${engine.color} text-lg w-10 h-10 flex items-center justify-center`}>
                                {engine.icon}
                              </div>
                              <div>
                                <div className="font-bold text-white text-sm">{engine.title}</div>
                                <div className="text-xs text-gray-500 mt-0.5">{engine.sub}</div>
                              </div>
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                {activeWorkspace === 'workspace-validation' && (
                  <div className="flex items-center gap-4">
                    <button onClick={() => { setMethodologyStep(0); setMethodologyModalOpen(true); }} className="flex items-center px-4 py-2 bg-blue-600/20 text-blue-400 border border-blue-500/50 rounded-lg hover:bg-blue-600 hover:text-white transition font-bold text-sm shadow-[0_0_15px_rgba(59,130,246,0.3)]">
                      <HelpCircle size={16} className="mr-2" /> Methodology Masterclass
                    </button>
                    <button onClick={() => setAdvancedModalOpen(true)} className="flex items-center px-4 py-2 bg-fuchsia-600/20 text-fuchsia-400 border border-fuchsia-500/50 rounded-lg hover:bg-fuchsia-600 hover:text-white transition font-bold text-sm">
                      <Sliders size={16} className="mr-2" /> Advanced Tuning (Étalon)
                    </button>
                    <div className="flex items-center bg-white/5 p-1.5 rounded-lg border border-white/10">
                      <span className="mr-3 text-xs font-bold text-gray-400 uppercase tracking-wide ml-2">Mode:</span>
                      <button onClick={() => setViewMode(v => v === 'executive' ? 'technical' : 'executive')} className={`px-4 py-1.5 rounded-md text-xs font-bold shadow-sm transition-all ${viewMode === 'executive' ? 'bg-blue-600 text-white' : 'bg-purple-600 text-white'}`}>
                        <i className={`fas ${viewMode === 'executive' ? 'fa-user-tie' : 'fa-microscope'} mr-1`}></i> {viewMode === 'executive' ? 'EXECUTIVE' : 'GEOPHYSICIST'}
                      </button>
                    </div>
                  </div>
                )}
              </div>
              {/* WORKSPACE 1: MINING INTELLIGENCE (ORIGINAL) */}
              <div id="workspace-validation" className={activeWorkspace === 'workspace-validation' ? 'block' : 'hidden'}>
                <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-8">
                  <div className="bg-black/50 border border-white/10 p-4 rounded-2xl text-center"><i className="fas fa-crosshairs text-yellow-500 text-2xl mb-2"></i><p className="text-gray-400 text-sm">Targets Scanned</p><p className="text-2xl font-bold">{totals.coords}</p></div>
                  <div className="bg-black/50 border border-white/10 p-4 rounded-2xl text-center"><i className="fas fa-ruler-vertical text-yellow-500 text-2xl mb-2"></i><p className="text-gray-400 text-sm">Avg Depth (m)</p><p className="text-2xl font-bold">{totals.depth}</p></div>
                  <div className="bg-black/50 border border-white/10 p-4 rounded-2xl text-center"><i className="fas fa-cubes text-yellow-500 text-2xl mb-2"></i><p className="text-gray-400 text-sm">Contained ({unitMap[targetMineral] || 'Units'})</p><p className="text-2xl font-bold text-green-400">{Math.round(totals.minAmt).toLocaleString()}</p></div>
                  <div className="bg-black/50 border border-white/10 p-4 rounded-2xl text-center"><i className="fas fa-dollar-sign text-yellow-500 text-2xl mb-2"></i><p className="text-gray-400 text-sm">Project Value</p><p className="text-2xl font-bold text-green-400">${Math.round(totals.value).toLocaleString()}</p></div>
                </div>
                <div className="flex flex-wrap gap-4 mb-6">
                  <form onSubmit={handleSearch} className="flex-1 flex gap-2">
                    <input type="text" value={searchQuery} onChange={e => setSearchQuery(e.target.value)} placeholder="Search location, region, or known deposit..." className="flex-1 bg-black/50 text-white p-3 rounded-xl border border-white/10 focus:border-blue-500 outline-none transition" />
                    <button type="submit" className="bg-white/10 hover:bg-white/20 border border-white/10 text-white px-6 rounded-xl flex items-center transition font-bold">
                      <Search size={18} className="mr-2"/> Search
                    </button>
                  </form>
                  <button onClick={handleLocateMe} className="bg-blue-600/20 hover:bg-blue-600/40 border border-blue-500/50 text-blue-400 px-4 py-2 rounded-xl flex items-center transition font-bold">
                      <Navigation size={18} className="mr-2"/> Locate Me
                  </button>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-5 gap-4 mb-6">
                  <div>
                    <label className="block text-sm font-medium text-gray-400 mb-2">Target Resource:</label>
                    <select value={targetMineral} onChange={e => setTargetMineral(e.target.value)} className="w-full p-3 bg-black/50 border border-white/10 text-white rounded-xl focus:ring-blue-500 focus:border-blue-500">
                      <optgroup label="── Precious Metals ──">
                        <option value="gold">Or / Gold</option>
                        <option value="silver">Argent / Silver</option>
                        <option value="platinum">Platine / Platinum</option>
                        <option value="palladium">Palladium</option>
                        <option value="rhodium">Rhodium</option>
                      </optgroup>
                      <optgroup label="── Base Metals ──">
                        <option value="copper">Cuivre / Copper</option>
                        <option value="cathode">Cathode Cu (LME Grade A, 99.99%)</option>
                        <option value="iron">Minerai de Fer / Iron Ore</option>
                        <option value="zinc">Zinc</option>
                        <option value="lead">Plomb / Lead</option>
                        <option value="nickel">Nickel</option>
                        <option value="manganese">Manganèse / Manganese</option>
                        <option value="chromium">Chrome / Chromium</option>
                        <option value="tin">Étain / Tin</option>
                        <option value="cassiterite">Cassitérite / Cassiterite</option>
                      </optgroup>
                      <optgroup label="── Battery & Tech Metals ──">
                        <option value="lithium">Lithium</option>
                        <option value="cobalt">Cobalt (Battery)</option>
                        <option value="vanadium">Vanadium</option>
                        <option value="graphite">Graphite</option>
                        <option value="gallium">Gallium</option>
                        <option value="germanium">Germanium</option>
                        <option value="indium">Indium</option>
                        <option value="tellurium">Tellure / Tellurium</option>
                      </optgroup>
                      <optgroup label="── Critical Minerals ──">
                        <option value="rare_earths">Terres Rares / Rare Earths (REE)</option>
                        <option value="scandium">Scandium (Sc2O3)</option>
                        <option value="niobium">Niobium (Nb2O5)</option>
                        <option value="tantalum">Tantale / Tantalum</option>
                        <option value="coltan">Coltan (Ta+Nb)</option>
                        <option value="tungsten">Tungstène / Tungsten (WO3)</option>
                        <option value="molybdenum">Molybdène / Molybdenum</option>
                        <option value="thorium">Thorium</option>
                      </optgroup>
                      <optgroup label="── Fertilizer Minerals ──">
                        <option value="potash">Potasse / Potash (K2O)</option>
                        <option value="phosphate">Phosphate (P2O5)</option>
                      </optgroup>
                      <optgroup label="── Industrial Minerals ──">
                        <option value="bauxite">Bauxite (Al2O3)</option>
                        <option value="fluorite">Fluorite (CaF2)</option>
                        <option value="baryte">Baryte (BaSO4)</option>
                      </optgroup>
                      <optgroup label="── Energy Minerals ──">
                        <option value="uranium">Uranium</option>
                        <option value="coal">Charbon / Coal</option>
                      </optgroup>
                      <optgroup label="── Gemstones ──">
                        <option value="diamonds">Diamants / Diamonds</option>
                        <option value="gemstones">Pierres Précieuses / Gemstones</option>
                      </optgroup>
                      <optgroup label="── Fluids ──">
                        <option value="oil">Pétrole / Oil</option>
                        <option value="groundwater">Eau / Groundwater</option>
                      </optgroup>
                    </select>
                  </div>
                  <div>
                    <label className="block text-sm font-medium text-gray-400 mb-2">Deposit Type:</label>
                    <select value={depositType} onChange={e => setDepositType(e.target.value)} className="w-full p-3 bg-black/50 border border-white/10 text-white rounded-xl focus:ring-blue-500 focus:border-blue-500">
                      <option value="primary">Primaire (Hard Rock / Veins)</option>
                      <option value="secondary">Secondaire (Alluvial / Placer)</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-sm font-medium text-gray-400 mb-2">Analysis Mode:</label>
                    <select value={analysisMode} onChange={e => setAnalysisMode(e.target.value)} className="w-full p-3 bg-black/50 border border-white/10 text-white rounded-xl focus:ring-blue-500 focus:border-blue-500">
                      <option value="manual">Manual Entry / AI Upload</option>
                      <option value="draw">Draw Polygon on Map</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-sm font-medium text-gray-400 mb-2">Report Language:</label>
                    <select value={reportLang} onChange={e => setReportLang(e.target.value)} className="w-full p-3 bg-black/50 border border-white/10 text-white rounded-xl focus:ring-blue-500 focus:border-blue-500">
                      <option value="fr">French</option>
                      <option value="en">English</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-sm font-medium text-gray-400 mb-2">Scan Strategy:</label>
                    <div className="flex gap-2">
                      <button onClick={() => setScanMode('exclusive')} className={`flex-1 py-3 rounded-xl transition-all ${scanMode === 'exclusive' ? 'bg-blue-600 text-white font-bold' : 'bg-black/50 text-gray-400 border border-white/10'}`}>Exclusive</button>
                      <button onClick={() => setScanMode('inclusive')} className={`flex-1 py-3 rounded-xl transition-all ${scanMode === 'inclusive' ? 'bg-blue-600 text-white font-bold' : 'bg-black/50 text-gray-400 border border-white/10'}`}>Inclusive</button>
                    </div>
                  </div>
                </div>
                {analysisMode === 'manual' && (
                  <div className="mb-6 bg-black/20 p-5 rounded-2xl border border-white/5">
                    <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-4">
                        <label className="text-sm font-bold text-gray-300">
                            1. Enter Coordinates Manually:
                        </label>
                        <div className="flex items-center gap-2">
                            {/* FORMAT HELP BUTTON */}
                            <div className="relative">
                              <button
                                onClick={() => setShowFormatHelp(v => !v)}
                                className="flex items-center gap-1.5 text-xs font-bold px-3 py-2 rounded-lg bg-white/5 border border-white/10 text-yellow-400 hover:bg-yellow-400/10 hover:border-yellow-400/30 transition"
                              >
                                <HelpCircle size={13} /> Formats
                              </button>
                              {showFormatHelp && (
                                <div className="absolute top-full left-0 mt-2 z-[999] w-72 bg-gray-950 border border-white/10 rounded-2xl shadow-2xl overflow-hidden">
                                  <div className="px-4 py-3 border-b border-white/10 flex justify-between items-center">
                                    <span className="text-xs font-black uppercase tracking-widest text-white">Accepted Formats</span>
                                    <span className="text-[10px] text-gray-500">click to copy</span>
                                  </div>
                                  {COORD_FORMAT_EXAMPLES.map((fmt) => (
                                    <button
                                      key={fmt.label}
                                      onClick={() => {
                                        setCoordsInput(prev => prev ? `${prev}\n${fmt.example}` : fmt.example);
                                        setShowFormatHelp(false);
                                      }}
                                      className="w-full text-left px-4 py-3 border-b border-white/5 hover:bg-white/5 transition group"
                                    >
                                      <div className={`text-xs font-black mb-0.5 ${fmt.color}`}>{fmt.label}</div>
                                      <div className="text-[10px] text-gray-500 mb-1">{fmt.hint}</div>
                                      <div className="font-mono text-xs text-white bg-black/40 px-2 py-1 rounded group-hover:text-yellow-300 transition">{fmt.example}</div>
                                    </button>
                                  ))}
                                </div>
                              )}
                            </div>
                            <span className="text-gray-500 font-bold text-sm hidden md:inline">OR</span>
                            <label className="bg-blue-600 hover:bg-blue-500 text-white px-5 py-2.5 rounded-xl cursor-pointer transition font-bold text-sm flex items-center shadow-[0_0_15px_rgba(37,99,235,0.4)] border border-blue-500/50">
                                <Upload size={16} className="mr-2" /> Auto-Extract via AI (CSV/PDF/Image)
                                <input type="file" accept=".csv,.txt,.pdf,.docx,.xlsx,.xls,.png,.jpg,.jpeg" className="hidden" onChange={handleFileUpload} />
                            </label>
                            <label className={`bg-amber-600 hover:bg-amber-500 text-white px-5 py-2.5 rounded-xl cursor-pointer transition font-bold text-sm flex items-center shadow-[0_0_15px_rgba(217,119,6,0.4)] border border-amber-500/50 ${shpUploading ? 'opacity-70 pointer-events-none' : ''}`}>
                                {shpUploading
                                  ? <><Activity size={16} className="mr-2 animate-spin"/> Parsing SHP...</>
                                  : <><i className="fas fa-draw-polygon mr-2"></i> Upload Concession (.zip)</>}
                                <input type="file" accept=".zip" className="hidden" onChange={handleShapefileUpload} disabled={shpUploading} />
                            </label>
                        </div>
                    </div>
                    <textarea
                      id="coords-input"
                      aria-label="Coordinate input — enter latitude and longitude in DD, DMS, or DDM format"
                      value={coordsInput}
                      onChange={e => setCoordsInput(e.target.value)}
                      onKeyDown={e => {
                        if (e.key === 'Enter' && !e.shiftKey && coordsInput.trim() && !isAnalyzing) {
                          e.preventDefault();
                          analyzeSmartGrid();
                        }
                      }}
                      className="w-full p-4 bg-black/50 border border-gray-700 text-white rounded-xl focus:ring-blue-500 focus:border-blue-500 outline-none transition font-mono text-sm shadow-inner"
                      rows="2"
                      placeholder="Any format accepted: DD, DMS or DDM — e.g.  -2.8600, 28.7500  |  2°51'36&quot;S, 28°45'0&quot;E  |  2°51.600'S, 28°45.000'E"
                    ></textarea>
                    {/* LIVE FORMAT DETECTION BADGES */}
                    {coordsInput.trim() && (() => {
                      const lines = coordsInput.trim().split('\n').filter(l => l.trim());
                      const parsed = lines.map(l => ({ raw: l.trim(), result: parseCoordLine(l) }));
                      const formatColors = { DD: 'text-yellow-400 bg-yellow-400/10 border-yellow-400/20', DMS: 'text-blue-400 bg-blue-400/10 border-blue-400/20', DDM: 'text-emerald-400 bg-emerald-400/10 border-emerald-400/20' };
                      return (
                        <div className="mt-2 flex flex-col gap-1">
                          {parsed.map((p, i) => p.result ? (
                            <div key={i} className={`flex items-center gap-2 text-[10px] font-mono px-3 py-1.5 rounded-lg border ${formatColors[p.result.format]}`}>
                              <span className="font-black uppercase">{p.result.format}</span>
                              <span className="text-gray-500">→</span>
                              <span>{p.result.lat.toFixed(6)}, {p.result.lng.toFixed(6)}</span>
                              <span className="ml-auto text-green-400 font-black">✓</span>
                            </div>
                          ) : (
                            <div key={i} className="flex items-center gap-2 text-[10px] font-mono px-3 py-1.5 rounded-lg border border-red-500/20 text-red-400 bg-red-400/5">
                              <span className="font-black">?</span>
                              <span className="text-gray-500 truncate">{p.raw}</span>
                              <span className="ml-auto">unrecognized</span>
                            </div>
                          ))}
                        </div>
                      );
                    })()}
                    {taskQueue.length > 0 && (
                        <div className="mt-6 p-6 bg-gray-900/90 border border-blue-500/40 rounded-2xl shadow-2xl relative overflow-hidden">
                            <div className="absolute top-0 left-1/2 transform -translate-x-1/2 w-full h-1 bg-gradient-to-r from-transparent via-blue-500 to-transparent opacity-50"></div>
                           
                            <div className="flex justify-between items-center mb-4">
                                <h3 className="text-lg font-bold text-white flex items-center"><LayoutGrid className="mr-2 text-blue-500" size={20}/> AI Task Queue ({taskQueue.length} Targets)</h3>
                                <button onClick={() => setTaskQueue([])} className="text-red-400 hover:text-red-300 text-sm font-bold flex items-center bg-red-500/10 px-3 py-1.5 rounded-lg transition"><X size={14} className="mr-1"/> Clear Queue</button>
                            </div>
                           
                            <div className="max-h-64 overflow-y-auto mb-4 border border-gray-700 rounded-lg bg-black/80 custom-scrollbar">
                                <table className="w-full text-left text-sm text-gray-300">
                                    <thead className="bg-gray-800 sticky top-0 z-10 shadow-md">
                                        <tr>
                                            {taskQueue.some(t => t.concessionName) && <th className="p-3 font-bold text-gray-400">Concession</th>}
                                            <th className="p-3 font-bold text-gray-400">Target Lat</th>
                                            <th className="p-3 font-bold text-gray-400">Target Lng</th>
                                            <th className="p-3 font-bold text-gray-400">Status</th>
                                            <th className="p-3 font-bold text-gray-400 text-right">Action</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {taskQueue.map((task, idx) => (
                                            <tr key={task.id} className={`border-b border-gray-800/50 hover:bg-gray-800/30 transition-colors ${idx % 2 === 0 ? 'bg-white/[0.01]' : ''}`}>
                                                {taskQueue.some(t => t.concessionName) && (
                                                  <td className="p-3">
                                                    {task.concessionName
                                                      ? <span className="inline-flex items-center gap-1.5 text-xs font-bold px-2 py-1 rounded-md" style={{ background: (task.polygonColor || '#f59e0b') + '22', color: task.polygonColor || '#f59e0b', border: `1px solid ${task.polygonColor || '#f59e0b'}44` }}>
                                                          <span style={{ width: 7, height: 7, borderRadius: '50%', background: task.polygonColor || '#f59e0b', display: 'inline-block' }}></span>
                                                          {task.featureName || task.concessionName}
                                                        </span>
                                                      : <span className="text-gray-600 text-xs">—</span>}
                                                  </td>
                                                )}
                                                <td className="p-3 font-mono">{task.lat}</td>
                                                <td className="p-3 font-mono">{task.lng}</td>
                                                <td className="p-3 font-bold">
                                                    {task.status === 'pending' && <span className="text-yellow-500 flex items-center"><Clock size={14} className="mr-1.5"/> Pending</span>}
                                                    {task.status === 'running' && <span className="text-blue-500 flex items-center"><Activity size={14} className="mr-1.5 animate-spin"/> Running</span>}
                                                    {task.status === 'completed' && <span className="text-green-500 flex items-center"><Check size={14} className="mr-1.5"/> Complete</span>}
                                                    {task.status === 'failed' && <span className="text-red-500 flex items-center"><X size={14} className="mr-1.5"/> Failed</span>}
                                                </td>
                                                <td className="p-3 text-right">
                                                    <button onClick={()=>removeTask(task.id)} aria-label="Remove target" className="text-gray-500 hover:text-red-400 transition-colors p-1" title="Remove target"><X size={16}/></button>
                                                </td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                            <div className="flex flex-col sm:flex-row items-center justify-between mt-4 pt-4 border-t border-gray-800 gap-4">
                                <div className="text-gray-400 text-sm font-medium">
                                    Pending: <span className="text-white bg-gray-800 px-2 py-0.5 rounded">{taskQueue.filter(t=>t.status==='pending').length}</span> &nbsp;&nbsp;|&nbsp;&nbsp;
                                    Timer: <span className="text-white font-mono">{batchTimeElapsed}s</span>
                                </div>
                                <button onClick={runBatchProcessing} disabled={isBatchRunning || taskQueue.filter(t=>t.status==='pending').length === 0} className="w-full sm:w-auto bg-blue-600 text-white px-8 py-3 rounded-xl font-black hover:bg-blue-500 disabled:opacity-50 disabled:bg-gray-700 flex items-center justify-center transition-all shadow-[0_0_20px_rgba(37,99,235,0.4)]">
                                    {isBatchRunning ? <><Activity size={18} className="mr-2 animate-spin"/> Processing ({batchProgress}%)...</> : <><Play size={18} className="mr-2"/> Run Automated Queue</>}
                                </button>
                            </div>
                            {isBatchRunning && (
                                <div className="w-full bg-gray-800 h-1.5 mt-5 rounded-full overflow-hidden shadow-inner">
                                    <div className="bg-blue-500 h-full transition-all duration-300 relative" style={{ width: `${batchProgress}%` }}>
                                        <div className="absolute top-0 right-0 bottom-0 left-0 bg-white/20 animate-pulse"></div>
                                    </div>
                                </div>
                            )}
                        </div>
                    )}
                  </div>
                )}

                {/* ── CONCESSION PANEL ─────────────────────────────────────── */}
                {shpConcessions.length > 0 && (
                  <div className="mb-8 p-6 bg-gray-900/90 border border-amber-500/30 rounded-2xl shadow-2xl">
                    <div className="flex items-center justify-between mb-5">
                      <h3 className="text-lg font-black text-white flex items-center gap-2">
                        <i className="fas fa-draw-polygon text-amber-400"></i>
                        Loaded Concessions
                        <span className="text-amber-400 text-sm font-bold bg-amber-400/10 px-2 py-0.5 rounded-full">{shpConcessions.length}</span>
                      </h3>
                      <button
                        onClick={() => {
                          setShpConcessions([]);
                          if (shpLayerRef.current) shpLayerRef.current.clearLayers();
                          setTaskQueue(prev => prev.filter(t => !t.concessionName));
                        }}
                        className="text-gray-500 hover:text-red-400 text-xs font-bold flex items-center gap-1 bg-white/5 px-3 py-1.5 rounded-lg transition"
                      >
                        <X size={13}/> Clear All
                      </button>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                      {shpConcessions.map((conc, ci) => {
                        const done = conc.features.filter(f => f.status === 'completed').length;
                        const total = conc.features.length;
                        const pct = total ? Math.round((done / total) * 100) : 0;
                        const scannedFeats = conc.features.filter(f => f.result);
                        const avgConf = scannedFeats.length > 0
                          ? Math.round(scannedFeats.reduce((s, f) => s + (f.result?.analysis?.Confidence || 0), 0) / scannedFeats.length)
                          : null;

                        // Build combined analysis for the whole concession
                        const buildCombined = () => {
                          if (!scannedFeats.length) return null;
                          const n = scannedFeats.length;
                          const avgLat = conc.features.reduce((s, f) => s + f.centroid_lat, 0) / conc.features.length;
                          const avgLng = conc.features.reduce((s, f) => s + f.centroid_lng, 0) / conc.features.length;
                          const avgConfVal = scannedFeats.reduce((s, f) => s + (f.result?.analysis?.Confidence || 0), 0) / n;
                          const avgDepth = scannedFeats.reduce((s, f) => s + (f.result?.analysis?.Depth_Estimate?.Depth_m || 0), 0) / n;
                          const totalTonnes = scannedFeats.reduce((s, f) => s + (f.result?.resource_estimate?.tonnage_best_t || f.result?.analysis?.Depth_Estimate?.Estimated_Tonnes || 0), 0);
                          const avgIron = scannedFeats.reduce((s, f) => s + (f.result?.analysis?.Indicators?.Iron || 0), 0) / n;
                          const avgSilica = scannedFeats.reduce((s, f) => s + (f.result?.analysis?.Indicators?.Silica || 0), 0) / n;
                          const avgStruct = scannedFeats.reduce((s, f) => s + (f.result?.analysis?.Indicators?.Structure || 0), 0) / n;
                          const depositType = scannedFeats[0]?.result?.analysis?.Indicators?.Deposit_Type || 'Primary Hard Rock';
                          const avgGrade = scannedFeats.reduce((s, f) => s + (f.result?.resource_estimate?.grade_best || 0), 0) / n;
                          const avgEci = scannedFeats.reduce((s, f) => s + (f.result?.resource_estimate?.eci || 0), 0) / n;
                          const gradeUnit = scannedFeats[0]?.result?.resource_estimate?.grade_unit || 'g/t';
                          return {
                            lat: avgLat, lng: avgLng,
                            analysis: {
                              Confidence: avgConfVal,
                              Depth_Estimate: { Depth_m: avgDepth, Estimated_Tonnes: totalTonnes },
                              Indicators: { Iron: avgIron, Silica: avgSilica, Structure: avgStruct, Deposit_Type: depositType, Active_Tuning_Profile: `${targetMineral.toUpperCase()} (PRIMARY)` },
                            },
                            resource_estimate: { tonnage_best_t: totalTonnes, grade_best: avgGrade, grade_unit: gradeUnit, eci: avgEci },
                          };
                        };

                        const combined = buildCombined();
                        const allScanned = done === total && total > 0;
                        const depositType = scannedFeats[0]?.result?.analysis?.Indicators?.Deposit_Type || null;
                        const totalTonnesDisplay = scannedFeats.reduce((s, f) => s + (f.result?.resource_estimate?.tonnage_best_t || 0), 0);
                        const avgDepthDisplay = scannedFeats.length ? Math.round(scannedFeats.reduce((s, f) => s + (f.result?.analysis?.Depth_Estimate?.Depth_m || 0), 0) / scannedFeats.length) : null;

                        return (
                          <div key={ci} className="rounded-xl overflow-hidden border" style={{ borderColor: conc.color + '55', background: '#0f172a' }}>
                            {/* Concession header */}
                            <div className="px-4 py-3 flex items-center gap-3" style={{ borderBottom: `1px solid ${conc.color}33`, background: conc.color + '18' }}>
                              <span style={{ width: 12, height: 12, borderRadius: 3, background: conc.color, flexShrink: 0 }}></span>
                              <div className="flex-1 min-w-0">
                                <div className="font-black text-white text-sm truncate">{conc.name}</div>
                                <div className="text-xs text-gray-400">{conc.totalArea} km² · {total} area{total !== 1 ? 's' : ''} · {conc.crs}</div>
                              </div>
                              {conc.status === 'completed' && <CheckCircle size={16} className="text-green-400 flex-shrink-0"/>}
                              {conc.status === 'scanning' && <Activity size={16} className="text-blue-400 flex-shrink-0 animate-spin"/>}
                            </div>

                            {/* Progress bar */}
                            <div className="px-4 pt-3">
                              <div className="flex justify-between text-xs text-gray-500 mb-1">
                                <span>{done}/{total} scanned</span>
                                {avgConf !== null && <span className="font-bold" style={{ color: avgConf >= 65 ? '#22c55e' : avgConf >= 45 ? '#f59e0b' : '#ef4444' }}>{avgConf}% confidence</span>}
                              </div>
                              <div className="w-full bg-gray-800 h-1.5 rounded-full overflow-hidden">
                                <div className="h-full rounded-full transition-all duration-500" style={{ width: `${pct}%`, background: conc.color }}></div>
                              </div>
                            </div>

                            {/* Combined summary + report buttons (shown once scanned) */}
                            {scannedFeats.length > 0 && (
                              <div className="mx-4 mt-3 mb-1 rounded-xl border border-white/10 p-3" style={{background:'rgba(255,255,255,0.03)'}}>
                                <div className="text-[10px] uppercase tracking-widest text-gray-500 mb-2 font-bold">Combined Site Summary</div>
                                <div className="grid grid-cols-3 gap-2 mb-2">
                                  <div className="bg-black/40 rounded-lg p-2 text-center">
                                    <div className="text-[10px] text-gray-500">Avg. Confidence</div>
                                    <div className="text-sm font-black" style={{ color: avgConf >= 65 ? '#22c55e' : avgConf >= 45 ? '#f59e0b' : '#ef4444' }}>{avgConf}%</div>
                                  </div>
                                  <div className="bg-black/40 rounded-lg p-2 text-center">
                                    <div className="text-[10px] text-gray-500">Avg. Depth</div>
                                    <div className="text-sm font-black text-blue-400">{avgDepthDisplay ? `${avgDepthDisplay}m` : '—'}</div>
                                  </div>
                                  <div className="bg-black/40 rounded-lg p-2 text-center">
                                    <div className="text-[10px] text-gray-500">Total Tonnes</div>
                                    <div className="text-sm font-black text-purple-400">{totalTonnesDisplay >= 1e6 ? `${(totalTonnesDisplay/1e6).toFixed(1)}Mt` : totalTonnesDisplay >= 1e3 ? `${(totalTonnesDisplay/1e3).toFixed(0)}Kt` : '—'}</div>
                                  </div>
                                </div>
                                {depositType && <div className="text-[10px] text-amber-400 font-bold mb-2">⛏ {depositType} · {total} sub-areas</div>}
                                {/* Combined report buttons */}
                                <div className="flex gap-2 mt-2">
                                  <button
                                    disabled={!allScanned}
                                    onClick={() => {
                                      if (!combined) return;
                                      setJorcData(combined.analysis);
                                      setActiveReportLat(combined.lat);
                                      setActiveReportLng(combined.lng);
                                      setActiveReportTitle(conc.name);
                                      setActiveReportCountry('Ghana');
                                      setActiveReportScanId(scannedFeats[0]?.scan_id || null);
                                      setActiveReportBlockchainHash(scannedFeats[0]?.blockchain_hash || null);
                                      setActiveReportSignatures([]);
                                      setActiveReportStatus('draft');
                                      setJorcModalOpen(true);
                                    }}
                                    className="flex-1 text-xs font-black py-2 rounded-lg border transition disabled:opacity-40 bg-emerald-600/20 text-emerald-400 border-emerald-500/30 hover:bg-emerald-600/40 disabled:cursor-not-allowed"
                                  >
                                    <FileText size={12} className="inline mr-1"/>Combined JORC 2012
                                  </button>
                                  <button
                                    disabled={!allScanned}
                                    onClick={() => {
                                      if (!combined) return;
                                      setNi43Data(combined.analysis);
                                      setNi43ResourceEstimate(combined.resource_estimate);
                                      setActiveReportLat(combined.lat);
                                      setActiveReportLng(combined.lng);
                                      setActiveReportTitle(conc.name);
                                      setActiveReportCountry('Ghana');
                                      setActiveReportScanId(scannedFeats[0]?.scan_id || null);
                                      setActiveReportBlockchainHash(scannedFeats[0]?.blockchain_hash || null);
                                      setActiveReportSignatures([]);
                                      setActiveReportStatus('draft');
                                      setNi43ModalOpen(true);
                                    }}
                                    className="flex-1 text-xs font-black py-2 rounded-lg border transition disabled:opacity-40 bg-blue-600/20 text-blue-400 border-blue-500/30 hover:bg-blue-600/40 disabled:cursor-not-allowed"
                                  >
                                    <FileText size={12} className="inline mr-1"/>Combined NI 43-101
                                  </button>
                                </div>
                                {!allScanned && <p className="text-[10px] text-gray-600 text-center mt-1">Scan all {total} areas to unlock combined report</p>}
                              </div>
                            )}

                            {/* Per-area breakdown (read-only stats, no individual report buttons) */}
                            <div className="px-4 py-3 space-y-1.5">
                              {conc.features.map((feat, fi) => {
                                const conf = feat.result?.analysis?.Confidence;
                                const depth = feat.result?.analysis?.Depth_Estimate?.Depth_m;
                                const tonnes = feat.result?.resource_estimate?.tonnage_best_t;
                                return (
                                  <div key={fi} className="rounded-lg bg-white/5 px-3 py-2 flex items-center gap-3">
                                    <div className="flex-1 min-w-0">
                                      <div className="flex items-center justify-between">
                                        <span className="text-xs font-bold text-gray-300">{feat.name}</span>
                                        <span className="text-[10px] text-gray-600 font-mono">{feat.area_sqkm} km²</span>
                                      </div>
                                      {feat.result ? (
                                        <div className="flex gap-3 mt-1">
                                          <span className="text-[10px] font-bold" style={{ color: conf >= 65 ? '#22c55e' : conf >= 45 ? '#f59e0b' : '#ef4444' }}>{conf?.toFixed(0)}% conf</span>
                                          <span className="text-[10px] text-blue-400">{depth ? `${depth}m` : '—'}</span>
                                          <span className="text-[10px] text-purple-400">{tonnes >= 1e6 ? `${(tonnes/1e6).toFixed(1)}Mt` : tonnes >= 1e3 ? `${(tonnes/1e3).toFixed(0)}Kt` : '—'}</span>
                                        </div>
                                      ) : (
                                        <span className="text-[10px] text-gray-600 italic">{feat.status === 'scanning' ? 'Scanning…' : 'Queued'}</span>
                                      )}
                                    </div>
                                    {feat.status === 'completed' && <CheckCircle size={12} className="text-green-500 flex-shrink-0"/>}
                                    {feat.status === 'scanning' && <Activity size={12} className="text-blue-400 flex-shrink-0 animate-spin"/>}
                                  </div>
                                );
                              })}
                            </div>

                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                <div className="flex flex-wrap gap-4 mb-8">
                  {analysisMode === 'draw' && (
                      <button onClick={analyzeSmartGrid} disabled={isAnalyzing} className="bg-blue-600 text-white px-8 py-3 rounded-xl font-bold hover:bg-blue-500 disabled:bg-gray-700 flex items-center transition-all shadow-lg shadow-blue-900/50">
                        <i className={`fas fa-satellite-dish mr-2 ${isAnalyzing ? 'fa-spin' : ''}`}></i> {isAnalyzing ? 'Scanning...' : `Run ${currentEngine.title} Scan`}
                      </button>
                  )}
                  {analysisMode === 'manual' && taskQueue.length === 0 && (
                      <button
                        onClick={analyzeSmartGrid}
                        disabled={isAnalyzing || !coordsInput.trim()}
                        aria-label={isAnalyzing ? 'Scanning in progress' : 'Run satellite mineral scan on entered coordinates'}
                        className="bg-blue-600 text-white px-8 py-3 rounded-xl font-bold hover:bg-blue-500 disabled:bg-gray-700 disabled:opacity-50 flex items-center transition-all shadow-lg shadow-blue-900/50"
                      >
                        <i className={`fas fa-satellite-dish mr-2 ${isAnalyzing ? 'fa-spin' : ''}`}></i> {isAnalyzing ? 'Scanning...' : `Run Manual Scan`}
                      </button>
                  )}
                  <button onClick={clearMapData} className="bg-red-600/20 text-red-400 border border-red-500/50 px-6 py-3 rounded-xl hover:bg-red-600 hover:text-white font-bold transition-all"><i className="fas fa-trash-alt mr-2"></i> Clear Map</button>
                  <button onClick={downloadSmartPDF} disabled={allResults.length === 0} className="bg-green-600/20 text-green-400 border border-green-500/50 px-6 py-3 rounded-xl hover:bg-green-600 hover:text-white disabled:opacity-50 transition-all"><i className="fas fa-file-pdf mr-2"></i> Export Report</button>
                </div>
                {reasoning.visible && (
                  <div className="mb-8 p-6 rounded-2xl bg-black/50 border border-white/10 font-mono text-sm shadow-inner">
                    <div className="flex justify-between items-center mb-4">
                      <h3 className="text-blue-400 font-bold uppercase tracking-widest"><i className="fas fa-brain mr-2"></i> Xeltis Consensus Engine</h3>
                      <span className="text-gray-500 animate-pulse">Running analysis...</span>
                    </div>
                    <div className="space-y-3 text-gray-300">
                      {reasoning.steps.map((step, idx) => (<div key={idx}><i className="fas fa-check-circle text-green-500 mr-2"></i> {step}</div>))}
                    </div>
                    <div className="w-full bg-gray-900 h-1.5 mt-6 rounded-full overflow-hidden">
                      <div className="bg-blue-500 h-full transition-all duration-500" style={{ width: `${reasoning.progress}%` }}></div>
                    </div>
                  </div>
                )}
                {executiveVerdict && viewMode === 'executive' && (
                  <div className="mb-8 p-8 rounded-2xl border-l-8 text-left shadow-2xl bg-white/5 border-blue-500 backdrop-blur-md prose-report relative">
                    <div className="flex items-center mb-4">
                      <i className="fas fa-chart-line text-3xl mr-4 text-blue-500 animate-pulse"></i>
                      <h2 className="text-2xl font-black text-white m-0">Consensus Engine Stream...</h2>
                    </div>
                    <TypewriterHTML html={executiveVerdict} speed={10} />
                  </div>
                )}
                <div className="mt-12 relative">
                  <div className="flex gap-2 overflow-x-auto mb-4 pb-2 custom-scrollbar">
                      <button onClick={()=>setMapLayerMode('satellite')} className={`whitespace-nowrap px-4 py-2 rounded-lg font-bold border transition-all ${mapLayerMode === 'satellite' ? 'bg-blue-600 border-blue-500 text-white' : 'bg-white/5 border-white/10 text-gray-400 hover:bg-white/10'}`}>🛰️ Satellite Imagery</button>
                      <button onClick={()=>setMapLayerMode('regional')} className={`whitespace-nowrap px-4 py-2 rounded-lg font-bold border transition-all ${mapLayerMode === 'regional' ? 'bg-blue-600 border-blue-500 text-white' : 'bg-white/5 border-white/10 text-gray-400 hover:bg-white/10'}`}>🗺️ Regional Location</button>
                      <button onClick={()=>setMapLayerMode('tenement')} className={`whitespace-nowrap px-4 py-2 rounded-lg font-bold border transition-all ${mapLayerMode === 'tenement' ? 'bg-blue-600 border-blue-500 text-white' : 'bg-white/5 border-white/10 text-gray-400 hover:bg-white/10'}`}>📜 Tenement Boundaries</button>
                      <button onClick={()=>setMapLayerMode('geology')} className={`whitespace-nowrap px-4 py-2 rounded-lg font-bold border transition-all ${mapLayerMode === 'geology' ? 'bg-blue-600 border-blue-500 text-white' : 'bg-white/5 border-white/10 text-gray-400 hover:bg-white/10'}`}>🪨 Regional Geology</button>
                      <button onClick={()=>setMapLayerMode('structure')} className={`whitespace-nowrap px-4 py-2 rounded-lg font-bold border transition-all ${mapLayerMode === 'structure' ? 'bg-blue-600 border-blue-500 text-white' : 'bg-white/5 border-white/10 text-gray-400 hover:bg-white/10'}`}>⚒️ Structural Lineaments</button>
                      <button onClick={()=>setMapLayerMode('geophysics')} className={`whitespace-nowrap px-4 py-2 rounded-lg font-bold border transition-all ${mapLayerMode === 'geophysics' ? 'bg-blue-600 border-blue-500 text-white' : 'bg-white/5 border-white/10 text-gray-400 hover:bg-white/10'}`}>⚡ Geophysics (Mag/Grav)</button>
                      <button onClick={()=>setMapLayerMode('topography')} className={`whitespace-nowrap px-4 py-2 rounded-lg font-bold border transition-all ${mapLayerMode === 'topography' ? 'bg-blue-600 border-blue-500 text-white' : 'bg-white/5 border-white/10 text-gray-400 hover:bg-white/10'}`}>🏔️ Topography (DEM)</button>
                      <button onClick={()=>setMapLayerMode('nicfi')} className={`whitespace-nowrap px-4 py-2 rounded-lg font-bold border transition-all ${mapLayerMode === 'nicfi' ? 'bg-green-600 border-green-500 text-white' : 'bg-white/5 border-white/10 text-gray-400 hover:bg-white/10'}`}>🛰️ Sentinel-2 L2A (10m)</button>
                     
                      <button onClick={handleHeatmapToggle} className={`whitespace-nowrap px-4 py-2 rounded-lg font-bold border transition-all ml-4 ${heatmapVisible ? 'bg-red-600/20 border-red-500/50 text-red-400' : 'bg-white/5 border-white/10 text-gray-400'}`}><i className="fas fa-fire mr-2"></i> Heatmap</button>
                  </div>
                  <div id="map" className="border border-white/10 rounded-2xl overflow-hidden shadow-2xl h-[600px] z-10 relative bg-gray-900">
                    <div className="map-scanner" style={{ display: isAnalyzing ? 'block' : 'none' }}></div>
                    <div className={`absolute top-4 left-4 z-[400] transition-opacity ${tickerVisible ? 'opacity-100' : 'opacity-0'}`}>
                      <div className="bg-green-500/20 border border-green-500 text-green-400 px-4 py-2 rounded-lg font-bold shadow-lg backdrop-blur-md">
                        <i className="fas fa-check-circle mr-2"></i> Multiple Targets Acquired
                      </div>
                    </div>
                    <div className="absolute bottom-4 left-4 z-[400] bg-gray-900/90 backdrop-blur border border-gray-700 p-4 rounded-xl shadow-xl pointer-events-none">
                      <p className="font-bold text-sm text-white mb-3 uppercase tracking-wider">Map Legend</p>
                      <div className="flex items-center mb-2"><span className="inline-block w-4 h-4 bg-yellow-500 mr-3" style={{clipPath: 'polygon(50% 0%, 61% 35%, 98% 35%, 68% 57%, 79% 91%, 50% 70%, 21% 91%, 32% 57%, 2% 35%, 39% 35%)'}}></span> <span className="text-gray-300 text-sm">Top Target</span></div>
                      <div className="flex items-center mb-2"><span className="inline-block w-3 h-3 bg-red-500 rounded-full mr-4 ml-0.5"></span> <span className="text-gray-300 text-sm">High Potential</span></div>
                      <div className="flex items-center mb-2"><span className="inline-block w-3 h-3 bg-orange-500 rounded-full mr-4 ml-0.5"></span> <span className="text-gray-300 text-sm">Moderate Potential</span></div>
                      <div className="flex items-center"><span className="inline-block w-3 h-3 bg-green-500 rounded-full mr-4 ml-0.5"></span> <span className="text-gray-300 text-sm">Low Potential</span></div>
                    </div>
                    {allResults.length > 0 && (
                        <div className={`absolute bottom-8 right-8 z-[500] w-80 bg-gray-900/95 border border-gray-600 rounded-2xl shadow-2xl flex flex-col transition-all ${chatOpen ? 'h-96' : 'h-14'}`}>
                            <div className="p-4 flex items-center justify-between cursor-pointer" onClick={() => setChatOpen(!chatOpen)}>
                                <div className="flex items-center gap-2">
                                    <Bot size={20} className="text-yellow-500" />
                                    <span className="font-bold text-white text-sm">Map Assistant</span>
                                </div>
                                <span className="text-xs text-gray-400">{chatOpen ? 'Close' : 'Open'}</span>
                            </div>
                            {chatOpen && (
                                <>
                                    <div className="flex-1 overflow-y-auto p-4 space-y-3 custom-scrollbar text-sm">
                                        {chatMessages.map((m, i) => (
                                            <div key={i} className={`flex ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}>
                                                <div className={`inline-block p-3 rounded-xl max-w-[90%] ${m.role === 'user' ? 'bg-blue-600 text-white' : 'bg-gray-800 text-gray-200 border border-gray-700'}`}
                                                  dangerouslySetInnerHTML={{ __html: m.text }} />
                                            </div>
                                        ))}
                                        {isChatLoading && (
                                            <div className="flex justify-start">
                                                <div className="inline-block p-3 rounded-xl bg-gray-800 text-gray-400 border border-gray-700 text-xs italic">
                                                    L'IA analyse la zone...
                                                </div>
                                            </div>
                                        )}
                                    </div>
                                    <form onSubmit={handleMapChatSubmit} className="p-3 border-t border-gray-700 flex gap-2">
                                        <input value={chatInput} onChange={e => setChatInput(e.target.value)} className="flex-1 bg-black border border-gray-600 p-2 rounded-lg text-sm text-white outline-none focus:border-yellow-500" placeholder="Ask AI about map..." />
                                        <button type="submit" aria-label="Send message" disabled={isChatLoading} className="bg-yellow-500 text-black p-2 rounded-lg hover:bg-yellow-400 disabled:opacity-50"><Send size={16}/></button>
                                    </form>
                                </>
                            )}
                        </div>
                    )}
                  </div>
                </div>
                <div className="mt-8">
                  {/* ── MULTI-SITE GEOLOGICAL SYNTHESIS ───────────────────── */}
                  {multiSynthesis && allResults.length > 1 && (
                    <div className="bg-gradient-to-br from-yellow-900/30 to-slate-900/80 border border-yellow-500/40 rounded-2xl shadow-2xl p-6 mb-8 text-gray-200">
                      <div className="flex items-center gap-3 mb-4">
                        <div className="w-10 h-10 rounded-full bg-yellow-500/20 border border-yellow-500/50 flex items-center justify-center text-yellow-400 font-black text-lg">∑</div>
                        <div>
                          <h2 className="font-black text-xl text-white">District-Scale Geological Synthesis</h2>
                          <p className="text-xs text-yellow-400/80">{allResults.length} sites · {multiSynthesis.district_extent_km?.ns} km N-S × {multiSynthesis.district_extent_km?.ew} km E-W · {multiSynthesis.district_style}</p>
                        </div>
                      </div>
                      <p className="text-gray-300 text-sm leading-relaxed mb-4 border-l-2 border-yellow-500/50 pl-4">{multiSynthesis.district_interpretation}</p>
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-4">
                        <div className="bg-black/30 rounded-xl p-4 border border-white/5">
                          <div className="text-xs text-gray-500 uppercase mb-1">Structural Trend</div>
                          <div className="text-white font-bold">{multiSynthesis.trend_description}</div>
                          <div className="text-yellow-400 text-xs mt-1">{multiSynthesis.structural_trend_deg}° azimuth</div>
                        </div>
                        <div className="bg-black/30 rounded-xl p-4 border border-white/5">
                          <div className="text-xs text-gray-500 uppercase mb-1">Site Priority Order</div>
                          <div className="flex gap-2 flex-wrap mt-1">
                            {(multiSynthesis.site_priority_ranking || []).map((rank, pos) => (
                              <span key={pos} className="text-xs font-bold px-2 py-1 rounded-lg"
                                style={{ background: ['#f59e0b','#3b82f6','#10b981','#ef4444','#8b5cf6','#ec4899'][rank-1] + '33',
                                         color: ['#f59e0b','#3b82f6','#10b981','#ef4444','#8b5cf6','#ec4899'][rank-1],
                                         border: `1px solid ${['#f59e0b','#3b82f6','#10b981','#ef4444','#8b5cf6','#ec4899'][rank-1]}55` }}>
                                #{pos+1} → S{rank}
                              </span>
                            ))}
                          </div>
                          <div className="text-gray-400 text-xs mt-2">{multiSynthesis.priority_rationale?.slice(0, 80)}...</div>
                        </div>
                        <div className="bg-black/30 rounded-xl p-4 border border-white/5">
                          <div className="text-xs text-gray-500 uppercase mb-1">Combined District Target</div>
                          <div className="text-white font-bold">{(multiSynthesis.combined_exploration_target?.tonnage_best_t || 0).toLocaleString()} t</div>
                          <div className="text-green-400 text-xs">{multiSynthesis.combined_exploration_target?.grade_best} {multiSynthesis.combined_exploration_target?.grade_unit} best case</div>
                          <div className="text-gray-400 text-xs mt-1">≈ ${(multiSynthesis.combined_exploration_target?.district_value_usd_best || 0).toLocaleString()}</div>
                        </div>
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
                        <div className="bg-black/30 rounded-xl p-4 border border-white/5">
                          <div className="text-xs text-yellow-400 font-bold uppercase mb-2">Recommended Drill Corridor</div>
                          <div className="text-gray-300 text-sm">{multiSynthesis.recommended_drill_corridor}</div>
                        </div>
                        <div className="bg-black/30 rounded-xl p-4 border border-white/5">
                          <div className="text-xs text-gray-500 uppercase mb-2">Analogous District</div>
                          <div className="text-white font-bold text-sm mb-1">{multiSynthesis.analogous_district}</div>
                          <div className="text-xs text-gray-500 uppercase mb-1 mt-2">Data Gaps</div>
                          <div className="text-gray-400 text-xs">{multiSynthesis.data_gaps}</div>
                        </div>
                      </div>
                      {(multiSynthesis.key_geological_risks || []).length > 0 && (
                        <div className="flex gap-2 flex-wrap mb-4">
                          {multiSynthesis.key_geological_risks.map((risk, ri) => (
                            <span key={ri} className="text-xs px-3 py-1 rounded-lg bg-red-900/30 text-red-400 border border-red-500/30">⚠️ {risk}</span>
                          ))}
                        </div>
                      )}
                      {/* District-level report buttons */}
                      <div className="flex gap-3 mt-2">
                        <button
                          onClick={() => {
                            const dd = window._xeltisDistrictData || { sites: allResults, synthesis: multiSynthesis, mineral: targetMineral, deposit_type: depositType };
                            const best = dd.sites[( multiSynthesis.site_priority_ranking?.[0] || 1) - 1] || dd.sites[0];
                            const combined = {
                              is_multi_site: true,
                              site_count: dd.sites.length,
                              sites_summary: dd.sites.map((r, idx) => ({
                                site: idx + 1, lat: r.lat, lng: r.lng,
                                confidence: r.data.analysis?.Confidence || 0,
                                iron: r.data.analysis?.Indicators?.Iron || 0,
                                silica: r.data.analysis?.Indicators?.Silica || 0,
                                structure: r.data.analysis?.Indicators?.Structure || 0,
                                depth_m: r.data.analysis?.Depth_Estimate?.Depth_m || 0,
                                tonnage_best: r.data.resource_estimate?.tonnage_best_t || 0,
                                grade_best: r.data.resource_estimate?.grade_best || 0,
                                grade_unit: r.data.resource_estimate?.grade_unit || 'g/t',
                              })),
                              synthesis: multiSynthesis,
                              Confidence: Math.max(...dd.sites.map(r => r.data.analysis?.Confidence || 0)),
                              Indicators: { ...(best?.data.analysis?.Indicators || {}), District_Style: multiSynthesis.district_style },
                              Depth_Estimate: {
                                Depth_m: best?.data.analysis?.Depth_Estimate?.Depth_m || 100,
                                Estimated_Tonnes: multiSynthesis.combined_exploration_target?.tonnage_best_t || 0,
                              },
                              Operational_Details: best?.data.analysis?.Operational_Details || {},
                            };
                            setJorcData(combined);
                            setActiveReportLat(best?.lat || 0);
                            setActiveReportLng(best?.lng || 0);
                            setActiveReportTitle(`${targetMineral.toUpperCase()} District Portfolio — ${dd.sites.length} Sites`);
                            setJorcModalOpen(true);
                          }}
                          className="flex-1 bg-blue-600 text-white px-4 py-3 rounded-xl font-black hover:bg-blue-500 transition flex items-center justify-center shadow-lg shadow-blue-900/50 text-sm"
                        >
                          <FileText className="mr-2" size={16}/> District JORC 2012
                        </button>
                        <button
                          onClick={() => {
                            const dd = window._xeltisDistrictData || { sites: allResults, synthesis: multiSynthesis, mineral: targetMineral, deposit_type: depositType };
                            const best = dd.sites[(multiSynthesis.site_priority_ranking?.[0] || 1) - 1] || dd.sites[0];
                            const combined = {
                              is_multi_site: true,
                              site_count: dd.sites.length,
                              sites_summary: dd.sites.map((r, idx) => ({
                                site: idx + 1, lat: r.lat, lng: r.lng,
                                confidence: r.data.analysis?.Confidence || 0,
                                iron: r.data.analysis?.Indicators?.Iron || 0,
                                silica: r.data.analysis?.Indicators?.Silica || 0,
                                structure: r.data.analysis?.Indicators?.Structure || 0,
                                depth_m: r.data.analysis?.Depth_Estimate?.Depth_m || 0,
                                tonnage_best: r.data.resource_estimate?.tonnage_best_t || 0,
                                grade_best: r.data.resource_estimate?.grade_best || 0,
                                grade_unit: r.data.resource_estimate?.grade_unit || 'g/t',
                              })),
                              synthesis: multiSynthesis,
                              Confidence: Math.max(...dd.sites.map(r => r.data.analysis?.Confidence || 0)),
                              Indicators: { ...(best?.data.analysis?.Indicators || {}), District_Style: multiSynthesis.district_style },
                              Depth_Estimate: {
                                Depth_m: best?.data.analysis?.Depth_Estimate?.Depth_m || 100,
                                Estimated_Tonnes: multiSynthesis.combined_exploration_target?.tonnage_best_t || 0,
                              },
                              Operational_Details: best?.data.analysis?.Operational_Details || {},
                            };
                            setNi43Data(combined);
                            setNi43ResourceEstimate(best?.data.resource_estimate || null);
                            setActiveReportLat(best?.lat || 0);
                            setActiveReportLng(best?.lng || 0);
                            setActiveReportTitle(`${targetMineral.toUpperCase()} District Portfolio — ${dd.sites.length} Sites`);
                            setNi43ModalOpen(true);
                          }}
                          className="flex-1 bg-orange-600 text-white px-4 py-3 rounded-xl font-black hover:bg-orange-500 transition flex items-center justify-center shadow-lg shadow-orange-900/50 text-sm"
                        >
                          <FileText className="mr-2" size={16}/> District Pre-Drill Assessment
                        </button>
                      </div>
                    </div>
                  )}
                  {allResults.map((r, i) => {
                    const _SITE_COLORS_R = ['#f59e0b','#3b82f6','#10b981','#ef4444','#8b5cf6','#ec4899','#14b8a6'];
                    const siteColor = allResults.length > 1 ? _SITE_COLORS_R[i % _SITE_COLORS_R.length] : null;
                    const synthRank = multiSynthesis?.site_priority_ranking ? (multiSynthesis.site_priority_ranking.indexOf(i+1) + 1) : null;
                    const analysis = r.data[`${targetMineral}_analysis`] || r.data.analysis || {};
                    const d = analysis.Depth_Estimate || {};
                    const g = analysis.Indicators || {};
                    const op = analysis.Operational_Details || {};
                    const rep = r.data.exploration_report || {};
                    return (
                      <div key={i} className="bg-white/5 backdrop-blur-xl border border-white/10 rounded-2xl shadow-xl p-6 mb-6 text-gray-200 relative overflow-hidden"
                           style={siteColor ? { borderLeft: `4px solid ${siteColor}` } : {}}>
                        <div className="cursor-pointer flex justify-between items-center" onClick={toggleAccordion}>
                          <span className="font-black text-xl text-white flex items-center gap-3">
                            {siteColor && <span style={{ background: siteColor + '33', color: siteColor, border: `1px solid ${siteColor}66` }} className="text-sm px-2 py-0.5 rounded-lg font-bold">S{i+1}{synthRank ? ` · #${synthRank} Priority` : ''}</span>}
                            {`Site ${i+1}: ${r.lat.toFixed(4)}°, ${r.lng.toFixed(4)}°`}
                            <span className={`ml-2 px-3 py-1 text-sm rounded-full ${analysis.Confidence > 35 ? 'bg-green-500/20 text-green-400 border border-green-500/50' : 'bg-red-500/20 text-red-400 border border-red-500/50'}`}>Confidence: {analysis.Confidence || '?'}%</span>
                          </span>
                          <i className="fas fa-chevron-down text-gray-400 transition-transform"></i>
                        </div>
                        <div className="mt-6 hidden">
                          <div className="mb-6 flex flex-wrap gap-3">
                            {g.Active_Tuning_Profile && (
                              <span className="bg-fuchsia-500/20 text-fuchsia-400 text-xs font-bold px-3 py-1.5 rounded-lg border border-fuchsia-500/50">
                                <i className="fas fa-sliders-h"></i> MCDA Tuned: {g.Active_Tuning_Profile}
                              </span>
                            )}
                            {analysis.Geophysics_Fused && <span className="bg-blue-500/20 text-blue-400 text-xs font-bold px-3 py-1.5 rounded-lg border border-blue-500/50"><i className="fas fa-layer-group"></i> Geophysics Fusion: ACTIVE</span>}
                            {analysis.AI_Learning_Modifier_Applied !== 0 && <span className="bg-purple-500/20 text-purple-400 text-xs font-bold px-3 py-1.5 rounded-lg border border-purple-500/50"><i className="fas fa-brain"></i> AI Learning Active</span>}
                            <span className="bg-green-500/20 text-green-400 text-xs font-bold px-3 py-1.5 rounded-lg border border-green-500/50"><i className="fas fa-database"></i> Pinecone RAG Matrix</span>
                            {analysis.ML_Prospectivity_Class && <span className="bg-cyan-500/20 text-cyan-400 text-xs font-bold px-3 py-1.5 rounded-lg border border-cyan-500/50"><i className="fas fa-robot"></i> ML: {analysis.ML_Prospectivity_Class}</span>}
                          </div>
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
                            <div>
                              <h3 className="font-bold text-lg mb-4 text-white border-b border-white/10 pb-2">Geological Tonnage</h3>
                              <div className="space-y-2 text-gray-300">
                                <p><span className="text-gray-500">Contained:</span> <span className="font-bold text-white">{d.Contained_Amount?.toLocaleString()} {unitMap[targetMineral] || 'Units'}</span></p>
                                <p><span className="text-gray-500">Recovery Value:</span> <span className="font-bold text-green-400">${r.data.Recovery_Adjusted_Value_USD?.toLocaleString()}</span></p>
                                <p><span className="text-gray-500">Confidence:</span> <span className="font-bold text-white">{analysis.Confidence}%</span></p>
                                <p><span className="text-gray-500">Depth:</span> <span className="font-bold text-white">{d.Depth_m} m</span></p>
                                <p><span className="text-gray-500">Tonnes:</span> <span className="font-bold text-white">{d.Estimated_Tonnes?.toLocaleString()}</span></p>
                                {analysis.ML_Prospectivity_Score != null && (
                                  <p>
                                    <span className="text-gray-500">ML Score (E0):</span>{' '}
                                    <span className="font-bold text-cyan-400">{analysis.ML_Prospectivity_Score}% — {analysis.ML_Prospectivity_Class}</span>
                                    <span className="text-xs text-gray-500 ml-2">({analysis.ML_Model})</span>
                                  </p>
                                )}
                              </div>
                              <h4 className="font-bold text-lg mt-6 mb-4 text-white border-b border-white/10 pb-2">Operational Feasibility</h4>
                              <div className="space-y-2 text-gray-300">
                                <p><span className="text-gray-500">Exploitation:</span> {op.Exploitation_Type || 'Open Pit'}</p>
                                <p><span className="text-gray-500">CapEx Needed:</span> {op.Estimated_CapEx || 'TBD'}</p>
                                <p><span className="text-gray-500">Life of Project:</span> {op.Life_of_Mine_Years || '?'} Years</p>
                              </div>
                              <h4 className="font-bold text-lg mt-6 mb-4 text-white border-b border-white/10 pb-2 flex items-center"><i className="fas fa-users text-blue-500 mr-2"></i> Community & Socio-Economic Impact (MI26)</h4>
                              <div className="space-y-2 text-gray-300">
                                <p><span className="text-gray-500">Human Rights & Accountability Index:</span> <span className="font-bold text-green-400">Target 92% (Nkosi S. Standard)</span></p>
                                <p><span className="text-gray-500">Est. National GDP Contribution:</span> <span className="font-bold text-blue-400">+0.04% (Alpha N. Metric)</span></p>
                                <p><span className="text-gray-500">Social Infra. Dev Fund:</span> <span className="font-bold text-yellow-400">1.5% of CapEx (Prisca B. Focus)</span></p>
                                <p><span className="text-gray-500">Responsible Mining / M&E Score:</span> <span className="font-bold text-purple-400">A- (Maureen M. & Ayoo L. Audit)</span></p>
                                <p><span className="text-gray-500">Social Performance Score:</span> <span className="font-bold text-white">High Integration (Estrella M.)</span></p>
                              </div>
                              <h4 className="font-bold text-lg mt-6 mb-4 text-white border-b border-white/10 pb-2">Geochemical & Geophysical Signals</h4>
                              <div className="space-y-2 text-gray-300 text-sm">
                                <p><span className="text-gray-500">Magnetic Anomaly:</span> <span className="font-bold text-purple-400">High (Deep Intrusion Indicator)</span></p>
                                <p><span className="text-gray-500">Soil Geochem (Pathfinders):</span> <span className="font-bold text-orange-400">As, Sb, W anomalies detected</span></p>
                                <p><span className="text-gray-500">Structural Convergence:</span> <span className="font-bold text-red-400">Major shear zone intersection at {r.lat.toFixed(4)}, {r.lng.toFixed(4)}</span></p>
                              </div>
                             
                              <IndicatorChart id={`chart${i}`} data={g} />
                            </div>
                            <div>
                              <h3 className="font-bold text-lg mb-4 text-white border-b border-white/10 pb-2">AI Geological Assessment</h3>
                              <div className="space-y-3 text-gray-300">
                                {Object.entries(rep).map(([k,v]) => (
                                  <div key={k}>
                                    <strong className="text-blue-400 block mb-1">{k.replace(/_/g,' ')}:</strong>
                                    <p className="bg-black/30 p-3 rounded-lg text-sm">{v}</p>
                                  </div>
                                ))}
                              </div>
                              <div className="mt-8 flex flex-col gap-4">
                                <button onClick={() => open3DModal(d.Depth_m || 50)} className="bg-white/10 text-white px-4 py-3 rounded-xl font-bold hover:bg-white/20 transition w-full flex items-center justify-center">
                                  <i className="fas fa-cube mr-2 text-blue-400"></i> Render 3D Model
                                </button>
                               
                                <Link to={`/tracker?lat=${r.lat}&lng=${r.lng}`} className="bg-blue-600/20 text-blue-400 border border-blue-500/50 px-4 py-3 rounded-xl font-bold hover:bg-blue-600 hover:text-white transition w-full flex items-center justify-center">
                                  <i className="fas fa-crosshairs mr-2"></i> Launch Field HUD (Mobile)
                                </Link>
                                <button onClick={() => { setFbData({lat: r.lat, lng: r.lng, conf: analysis.Confidence, iron: g.Iron||0, hydrox: g.Hydroxyl||0, finding:'', grade:'', depth:''}); setFeedbackModalOpen(true); }} className="bg-purple-600/20 text-purple-400 border border-purple-500/50 px-4 py-3 rounded-xl font-bold hover:bg-purple-600 hover:text-white transition w-full flex items-center justify-center">
                                  <i className="fas fa-hammer mr-2"></i> Log Field Results
                                </button>
                                <div className="grid grid-cols-2 gap-3">
                                  <button
                                    onClick={() => {
                                      setFbData({...fbData, lat: r.lat, lng: r.lng});
                                      handleGenerateJorc(r, targetMineral);
                                    }}
                                    className="bg-blue-600 text-white px-4 py-3 rounded-xl font-black hover:bg-blue-500 transition w-full flex items-center justify-center shadow-lg shadow-blue-900/50 text-sm"
                                  >
                                    <FileText className="mr-2" size={16} /> JORC 2012
                                  </button>
                                  <button
                                    onClick={() => {
                                      setFbData({...fbData, lat: r.lat, lng: r.lng});
                                      handleGenerateNI43(r, targetMineral);
                                    }}
                                    className="bg-orange-600 text-white px-4 py-3 rounded-xl font-black hover:bg-orange-500 transition w-full flex items-center justify-center shadow-lg shadow-orange-900/50 text-sm"
                                  >
                                    <FileText className="mr-2" size={16} /> NI 43-101
                                  </button>
                                </div>
                              </div>
                            </div>
                          </div>
                          <div className="mt-8 border-t border-white/10 pt-8">
                            <div className="bg-blue-500/5 border border-blue-500/20 rounded-2xl p-6 text-center shadow-[0_0_30px_rgba(59,130,246,0.05)]">
                              <h3 className="text-blue-400 font-black text-xl mb-2"><i className="fas fa-link mr-2"></i> Certification Institutionnelle (IFB)</h3>
                              <p className="text-gray-400 text-sm mb-6 max-w-2xl mx-auto">
                                Obtenez la validation de 3 géologues experts (Consensus Multi-Sig) et frappez cette découverte sur la blockchain en tant qu'actif bancaire.
                              </p>
                              <button
                                onClick={() => handleCertify(r, targetMineral)}
                                disabled={isCertifying}
                                className="bg-blue-600 text-white font-black py-4 px-10 rounded-xl hover:bg-blue-500 transition-all shadow-lg shadow-blue-900/50 disabled:opacity-50 disabled:cursor-not-allowed"
                              >
                                {isCertifying ? (
                                  <><i className="fas fa-spinner fa-spin mr-2"></i> Sécurisation en cours...</>
                                ) : (
                                  "Sécuriser avec 25,000 AFR"
                                )}
                              </button>
                            </div>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
              {/* WORKSPACE 2: WORKFORCE HUB (NEW) */}
              <div id="workspace-workforce" className={activeWorkspace === 'workspace-workforce' ? 'block' : 'hidden'}>
                <div className="flex gap-4 mb-8 border-b border-white/10 pb-4">
                   <button
                      onClick={() => setWorkforceTab('apply')}
                      className={`px-6 py-2 rounded-xl font-bold transition-all ${workforceTab === 'apply' ? 'bg-rose-600 text-white' : 'bg-white/5 text-gray-400 hover:bg-white/10'}`}
                   >
                     <Users size={18} className="inline mr-2"/> Onboarding Geologist
                   </button>
                   <button
                      onClick={() => setWorkforceTab('tasks')}
                      className={`px-6 py-2 rounded-xl font-bold transition-all ${workforceTab === 'tasks' ? 'bg-rose-600 text-white' : 'bg-white/5 text-gray-400 hover:bg-white/10'}`}
                   >
                     <Briefcase size={18} className="inline mr-2"/> Submit Field Task
                   </button>
                </div>
                {workforceTab === 'apply' && (
                  <div className="bg-black/50 p-8 rounded-2xl border border-white/10 max-w-2xl mx-auto">
                     <h2 className="text-2xl font-black text-white mb-2 flex items-center"><UserCircle className="mr-3 text-rose-500"/> Apply to Xeltis Core</h2>
                     <p className="text-gray-400 mb-8">L'IA de Xeltis analysera votre CV pour vérifier votre expérience et définir votre taux horaire automatiquement.</p>
                    
                     <form onSubmit={handleGeologistApply} className="space-y-6">
                        <div>
                           <label className="block text-sm font-bold text-gray-300 mb-2">Upload CV (PDF/DOCX)</label>
                           <input type="file" accept=".pdf,.docx" onChange={e => setCvFile(e.target.files[0])} className="w-full bg-white/5 border border-white/10 text-white p-3 rounded-xl file:mr-4 file:py-2 file:px-4 file:rounded-full file:border-0 file:text-sm file:font-bold file:bg-rose-600/20 file:text-rose-400 hover:file:bg-rose-600/30" required />
                        </div>
                        <div>
                           <label className="block text-sm font-bold text-gray-300 mb-2">Banking Routing / IFB Wallet</label>
                           <input type="text" value={bankRouting} onChange={e => setBankRouting(e.target.value)} placeholder="Compte bancaire ou adresse IFB" className="w-full bg-black/50 border border-white/10 text-white p-4 rounded-xl focus:border-rose-500 outline-none transition" required />
                        </div>
                        <button type="submit" disabled={isApplying} className="w-full bg-rose-600 text-white font-black py-4 rounded-xl hover:bg-rose-500 disabled:opacity-50 transition-all shadow-lg shadow-rose-900/50">
                           {isApplying ? <Activity className="animate-spin mx-auto" size={24}/> : 'Soumettre la candidature à l\'IA'}
                        </button>
                     </form>
                     {geologistProfile && (
                        <div className="mt-8 p-6 bg-green-900/20 border border-green-500/30 rounded-xl text-center">
                           <CheckCircle className="text-green-500 mx-auto mb-2" size={32}/>
                           <h3 className="text-white font-bold text-lg mb-1">Candidature Validée</h3>
                           <p className="text-green-400 font-mono">ID: {geologistProfile.geologist_id} | Niveau: {geologistProfile.level} | Taux: ${geologistProfile.rate}/hr</p>
                        </div>
                     )}
                  </div>
                )}
                {workforceTab === 'tasks' && (
                  <div className="bg-black/50 p-8 rounded-2xl border border-white/10 max-w-2xl mx-auto">
                     <h2 className="text-2xl font-black text-white mb-2 flex items-center"><Target className="mr-3 text-rose-500"/> Submit Task for Escrow</h2>
                     <p className="text-gray-400 mb-8">Uploadez votre rapport géologique ou vos résultats d'analyse. L'IA vérifiera les données et libérera les fonds.</p>
                    
                     <form onSubmit={handleTaskSubmit} className="space-y-6">
                        <div>
                           <label className="block text-sm font-bold text-gray-300 mb-2">Target Bloc ID</label>
                           <input type="number" value={taskBlocId} onChange={e => setTaskBlocId(e.target.value)} placeholder="e.g. 102" className="w-full bg-black/50 border border-white/10 text-white p-4 rounded-xl focus:border-rose-500 outline-none" required />
                        </div>
                        <div className="grid grid-cols-2 gap-4">
                           <div>
                              <label className="block text-sm font-bold text-gray-300 mb-2">Task Type</label>
                              <select value={taskType} onChange={e => setTaskType(e.target.value)} className="w-full bg-black/50 border border-white/10 text-white p-4 rounded-xl focus:border-rose-500 outline-none">
                                 <option value="Geological Report">Geological Report</option>
                                 <option value="Assay Lab Results">Assay Lab Results</option>
                                 <option value="Cadastre Verification">Cadastre Verification</option>
                              </select>
                           </div>
                           <div>
                              <label className="block text-sm font-bold text-gray-300 mb-2">Hours Logged</label>
                              <input type="number" step="0.5" value={taskHours} onChange={e => setTaskHours(e.target.value)} placeholder="e.g. 8.5" className="w-full bg-black/50 border border-white/10 text-white p-4 rounded-xl focus:border-rose-500 outline-none" required />
                           </div>
                        </div>
                        <div>
                           <label className="block text-sm font-bold text-gray-300 mb-2">Upload Document (PDF/CSV/Image)</label>
                           <input type="file" onChange={e => setTaskDocument(e.target.files[0])} className="w-full bg-white/5 border border-white/10 text-white p-3 rounded-xl file:mr-4 file:py-2 file:px-4 file:rounded-full file:border-0 file:text-sm file:font-bold file:bg-blue-600/20 file:text-blue-400 hover:file:bg-blue-600/30" required />
                        </div>
                       
                        <button type="submit" disabled={isSubmittingTask} className="w-full bg-blue-600 text-white font-black py-4 rounded-xl hover:bg-blue-500 disabled:opacity-50 transition-all shadow-lg shadow-blue-900/50">
                           {isSubmittingTask ? <><Activity className="animate-spin inline mr-2" size={20}/> AI Auditing Document...</> : 'Submit to AI Auditor'}
                        </button>
                     </form>
                     {taskResultMsg && (
                        <div className={`mt-8 p-6 border rounded-xl text-center ${taskResultMsg.includes('❌') ? 'bg-red-900/20 border-red-500/30' : 'bg-green-900/20 border-green-500/30'}`}>
                           <p className={`font-bold ${taskResultMsg.includes('❌') ? 'text-red-400' : 'text-green-400'}`}>{taskResultMsg}</p>
                        </div>
                     )}
                  </div>
                )}
              </div>
              {/* WORKSPACE 3: INFRASTRUCTURE (INDEPENDENT) */}
              <div id="workspace-infrastructure" className={activeWorkspace === 'workspace-infrastructure' ? 'block' : 'hidden'}>
                <h1 className="text-3xl font-black text-white tracking-tight mb-2">African Infrastructure Hub</h1>
                <p className="text-gray-400 mb-8">Real-time OpenStreetMap query for power grids, roads, and social infrastructure within 50km.</p>
               
                <div className="bg-white/5 p-6 rounded-2xl border border-white/10 mb-8">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mb-6">
                    <div>
                      <label className="block text-sm font-medium text-gray-400 mb-2">Target Coordinates:</label>
                      <input type="text" value={infraCoordsInput} onChange={e=>setInfraCoordsInput(e.target.value)} className="w-full p-3 bg-black/50 border border-white/10 text-white rounded-xl focus:ring-blue-500 focus:border-blue-500" placeholder="Click map or paste..."/>
                    </div>
                    <div className="flex items-end">
                      <button onClick={fetchInfrastructure} className="w-full bg-blue-600 text-white font-bold py-3 rounded-xl hover:bg-blue-500 transition shadow-lg shadow-blue-900/50">
                        <i className="fas fa-search-location mr-2"></i> Scan Regional Infrastructure
                      </button>
                    </div>
                  </div>
                 
                  <div className="flex flex-wrap gap-6">
                    <label className="flex items-center space-x-2 cursor-pointer"><input type="checkbox" checked={togglePower} onChange={e=>setTogglePower(e.target.checked)} className="form-checkbox h-5 w-5 text-yellow-500 rounded focus:ring-0"/><span className="text-gray-300">Power Lines</span></label>
                    <label className="flex items-center space-x-2 cursor-pointer"><input type="checkbox" checked={toggleRoads} onChange={e=>setToggleRoads(e.target.checked)} className="form-checkbox h-5 w-5 text-red-500 rounded focus:ring-0"/><span className="text-gray-300">Major Roads</span></label>
                    <label className="flex items-center space-x-2 cursor-pointer"><input type="checkbox" checked={toggleWater} onChange={e=>setToggleWater(e.target.checked)} className="form-checkbox h-5 w-5 text-blue-500 rounded focus:ring-0"/><span className="text-gray-300">Water Bodies</span></label>
                    <label className="flex items-center space-x-2 cursor-pointer"><input type="checkbox" checked={toggleSocial} onChange={e=>setToggleSocial(e.target.checked)} className="form-checkbox h-5 w-5 text-purple-500 rounded focus:ring-0"/><span className="text-gray-300">Social Services (Schools/Clinics)</span></label>
                  </div>
                </div>
                <div id="infraResults" className="text-lg font-bold text-blue-400" dangerouslySetInnerHTML={{ __html: infraResults }}></div>
              </div>
            </div>
          )}
        </main>
        {/* FEEDBACK MODAL */}
        <div className={`fixed inset-0 z-[999] bg-black/80 backdrop-blur-sm flex items-center justify-center transition-opacity duration-300 ${feedbackModalOpen ? 'opacity-100 pointer-events-auto' : 'opacity-0 pointer-events-none'}`}>
          <div className="bg-gray-900 border border-gray-700 rounded-2xl p-8 w-full max-w-md shadow-2xl relative">
            <button onClick={() => setFeedbackModalOpen(false)} className="absolute top-4 right-4 text-gray-400 hover:text-white text-3xl">&times;</button>
            <h2 className="text-2xl font-black text-white mb-2">Log Field Results</h2>
            <p className="text-sm text-gray-400 mb-6">Train the Xeltis AI. Your real-world findings will permanently improve the platform's heuristics.</p>
            <form onSubmit={submitFeedback}>
              <label className="block mb-2 font-semibold text-gray-300">Actual Findings</label>
              <select value={fbData.finding} onChange={e=>setFbData({...fbData, finding: e.target.value})} className="w-full p-3 bg-black border border-gray-700 text-white rounded-xl mb-4 focus:ring-blue-500 focus:border-blue-500" required>
                <option value="" disabled>Select what you found...</option>
                <option value="Massive Success">Massive Success (Exceeded Expectations)</option>
                <option value="Success">Success (Matches Estimates)</option>
                <option value="Moderate">Moderate (Lower than expected)</option>
                <option value="Miss">Miss (Traces only)</option>
                <option value="Nothing">Nothing (Barren / False Positive)</option>
              </select>
              <label className="block mb-2 font-semibold text-gray-300">Grade Found (Optional)</label>
              <input type="number" step="0.01" value={fbData.grade} onChange={e=>setFbData({...fbData, grade: e.target.value})} className="w-full p-3 bg-black border border-gray-700 text-white rounded-xl mb-4" placeholder="e.g. 2.5" />
              <label className="block mb-2 font-semibold text-gray-300">Depth Drilled (m) (Optional)</label>
              <input type="number" value={fbData.depth} onChange={e=>setFbData({...fbData, depth: e.target.value})} className="w-full p-3 bg-black border border-gray-700 text-white rounded-xl mb-8" placeholder="e.g. 120" />
              <button type="submit" className="w-full bg-blue-600 text-white font-bold py-4 rounded-xl hover:bg-blue-500 transition shadow-lg shadow-blue-900/50">
                <i className="fas fa-brain mr-2"></i> Submit Data to AI Core
              </button>
            </form>
          </div>
        </div>
        {/* ADVANCED TUNING / ETALON MODAL */}
        <div className={`fixed inset-0 z-[999] bg-black/80 backdrop-blur-sm flex items-center justify-center transition-opacity duration-300 ${advancedModalOpen ? 'opacity-100 pointer-events-auto' : 'opacity-0 pointer-events-none'}`}>
          <div className="bg-gray-900 border border-gray-700 rounded-2xl p-8 w-full max-w-2xl shadow-2xl relative max-h-[90vh] overflow-y-auto custom-scrollbar">
            <button onClick={() => setAdvancedModalOpen(false)} className="absolute top-4 right-4 text-gray-400 hover:text-white text-3xl">&times;</button>
            <h2 className="text-2xl font-black text-white mb-2 flex items-center"><Sliders className="mr-3 text-fuchsia-500" /> Advanced Neural Tuning</h2>
            <p className="text-sm text-gray-400 mb-6">Enhance the Xeltis MCDA algorithm by providing local ground-truth baselines (Étalon) or pasting advanced field reports for the Consensus Engine to parse.</p>
           
            <div className="space-y-6">
              <div className="bg-black/50 p-6 rounded-xl border border-white/5">
                <div className="flex items-center justify-between mb-4">
                  <div>
                    <h3 className="text-lg font-bold text-white">Local Calibration (Étalon)</h3>
                    <p className="text-xs text-gray-500">Enable if scanning near a known deposit to adjust spectral baselines.</p>
                  </div>
                  <label className="relative inline-flex items-center cursor-pointer">
                    <input type="checkbox" checked={isCalibrated} onChange={(e) => setIsCalibrated(e.target.checked)} className="sr-only peer" />
                    <div className="w-11 h-6 bg-gray-700 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-fuchsia-600"></div>
                  </label>
                </div>
                {isCalibrated && (
                  <div className="mt-4 animate-fade-in">
                    <label className="block mb-2 font-semibold text-gray-300 text-sm">Known Grade of Reference Sample (Optional)</label>
                    <input type="number" step="0.01" value={knownGrade} onChange={e=>setKnownGrade(e.target.value)} className="w-full p-3 bg-black border border-gray-700 text-white rounded-xl focus:ring-fuchsia-500 focus:border-fuchsia-500" placeholder={`e.g. 2.5 ${unitMap[targetMineral] || 'units'}`} />
                  </div>
                )}
              </div>
              <div className="bg-black/50 p-6 rounded-xl border border-white/5">
                <h3 className="text-lg font-bold text-white mb-2 flex items-center"><Upload className="mr-2 text-blue-500" size={18}/> Feed Advanced Data</h3>
                <p className="text-xs text-gray-500 mb-4">Paste specific structural measurements, localized geological mapping, or assay results. The AI will cross-reference this with live Google Web Search data.</p>
                <textarea
                  value={advancedDataInput}
                  onChange={e => setAdvancedDataInput(e.target.value)}
                  className="w-full p-4 bg-black border border-gray-700 text-white rounded-xl focus:ring-blue-500 focus:border-blue-500 min-h-[150px] custom-scrollbar text-sm"
                  placeholder="Paste local geology notes, academic report snippets, or field observations here..."
                ></textarea>
              </div>
              <button onClick={() => { setAdvancedModalOpen(false); showToast("Advanced Tuning Applied. Ready to Scan.", "success"); }} className="w-full bg-white/10 text-white font-bold py-4 rounded-xl hover:bg-white/20 transition border border-white/20">
                Apply Tuning & Close
              </button>
            </div>
          </div>
        </div>
        {/* METHODOLOGY MASTERCLASS WIZARD */}
        <div className={`fixed inset-0 z-[9999] bg-black/95 backdrop-blur-xl flex items-center justify-center transition-opacity duration-500 ${methodologyModalOpen ? 'opacity-100 pointer-events-auto' : 'opacity-0 pointer-events-none'}`}>
          <div className="w-full max-w-4xl h-[85vh] bg-gray-900 border border-gray-700 rounded-3xl shadow-2xl flex flex-col relative overflow-hidden">
            <button onClick={() => setMethodologyModalOpen(false)} className="absolute top-6 right-6 text-gray-400 hover:text-white text-3xl z-50">&times;</button>
           
            {/* WIZARD HEADER */}
            <div className="p-6 border-b border-gray-800 flex items-center justify-between bg-gray-900/50 z-10">
              <h2 className="text-2xl font-black text-white flex items-center"><BookOpen className="mr-3 text-blue-500" /> Xeltis Scientific Methodology</h2>
              <div className="flex gap-2">
                {[0, 1, 2, 3, 4].map((step) => (
                  <div key={step} className={`w-3 h-3 rounded-full transition-all duration-300 ${methodologyStep === step ? 'bg-blue-500 scale-125' : 'bg-gray-700'}`}></div>
                ))}
              </div>
            </div>
            {/* WIZARD CONTENT AREA */}
            <div className="flex-1 overflow-y-auto p-10 custom-scrollbar relative">
              {/* STEP 0: VISION */}
              {methodologyStep === 0 && (
                <div className="step-fade-in space-y-6">
                  <h3 className="text-3xl font-black text-white mb-4">Democratizing Geological AI</h3>
                  <p className="text-lg text-gray-300 leading-relaxed">
                    Traditional multi-billion dollar firms (like KoBold Metals) hoard proprietary AI to buy up claims and lock out local competition. <strong>Xeltis is different.</strong> We are a SaaS ecosystem designed to give mid-tier miners and local geologists the exact same institutional-grade tools.
                  </p>
                  <p className="text-lg text-gray-300 leading-relaxed">
                    We don't replace geochemists; we optimize their time. Instead of grid-sampling 100 square kilometers blindly, Xeltis highlights the 5 square kilometers with the highest probability anomalies.
                  </p>
                  <div className="bg-blue-900/20 border border-blue-500/30 p-6 rounded-xl mt-8">
                    <h4 className="text-blue-400 font-bold mb-2 flex items-center"><CheckCircle size={18} className="mr-2"/> The Xeltis Guarantee</h4>
                    <p className="text-gray-400">We integrate community impact (GRI) directly into the algorithm and use blockchain so our partners permanently own and monetize their verified exploration data.</p>
                  </div>
                </div>
              )}
              {/* STEP 1: MCDA */}
              {methodologyStep === 1 && (
                <div className="step-fade-in space-y-6">
                  <h3 className="text-3xl font-black text-white mb-4">Commodity-Tuned MCDA Algorithms</h3>
                  <p className="text-lg text-gray-300 leading-relaxed">
                    A "one-size-fits-all" algorithm is fundamentally unscientific. Xeltis utilizes a dynamic Multi-Criteria Decision Analysis (MCDA) engine. When you select a mineral, the AI actively shape-shifts its weighting.
                  </p>
                 
                  <ul className="space-y-4 mt-6 text-gray-300">
                    <li className="flex items-start"><CheckCircle className="text-yellow-500 mr-3 mt-1" size={20}/> <strong>Hunting Gold?</strong> The system maximizes structural complexity (radar faults) and hydrothermal alteration halos.</li>
                    <li className="flex items-start"><CheckCircle className="text-purple-500 mr-3 mt-1" size={20}/> <strong>Hunting Lithium?</strong> The system dynamically re-weights to prioritize high-silica indices and pegmatitic signatures.</li>
                  </ul>
                </div>
              )}
              {/* STEP 2: GEOMORPHOLOGY */}
              {methodologyStep === 2 && (
                <div className="step-fade-in space-y-6">
                  <h3 className="text-3xl font-black text-white mb-4">Primary vs. Secondary Deposits</h3>
                  <p className="text-lg text-gray-300 leading-relaxed">
                    Satellites see the surface, but geology happens in 3D. We separate our analytical engines by deposit type to ensure accurate volumetric depth modeling.
                  </p>
                 
                  <div className="grid grid-cols-2 gap-6 mt-6">
                    <div className="bg-gray-800 p-6 rounded-xl border border-gray-700">
                      <h4 className="text-xl font-bold text-red-400 mb-2">Primaire (Hard Rock)</h4>
                      <p className="text-gray-400 text-sm">Relies heavily on Sentinel-1 radar for deep structural traps (faults) and Sentinel-2 for hydrothermal alteration mapping deep into bedrock (up to 150m).</p>
                    </div>
                    <div className="bg-gray-800 p-6 rounded-xl border border-gray-700">
                      <h4 className="text-xl font-bold text-blue-400 mb-2">Secondaire (Alluvial)</h4>
                      <p className="text-gray-400 text-sm">Shifts to high-resolution DEM (Digital Elevation Models) to map paleochannels and slope dynamics, perfectly suited for shallow diamond gravels or placer gold.</p>
                    </div>
                  </div>
                </div>
              )}
              {/* STEP 3: ETALON */}
              {methodologyStep === 3 && (
                <div className="step-fade-in space-y-6">
                  <h3 className="text-3xl font-black text-white mb-4">The "Étalon" Calibration Protocol</h3>
                  <p className="text-lg text-gray-300 leading-relaxed">
                    An AI without local calibration is just guessing. A spectral signature for copper in the DRC looks entirely different than copper in Canada due to vegetation, weathering, and soil chemistry.
                  </p>
                  <div className="bg-fuchsia-900/20 border border-fuchsia-500/30 p-6 rounded-xl mt-4">
                    <h4 className="text-fuchsia-400 font-bold mb-2">How it works</h4>
                    <p className="text-gray-300">By inputting known coordinates or grades from an outcrop (un étalon) directly in the Advanced Tuning panel, Xeltis extracts the exact spectral and structural baseline of your specific mineralization, dynamically tuning the search for the rest of your concession.</p>
                  </div>
                  <p className="text-lg text-gray-300 leading-relaxed mt-6">
                    <strong>JORC Guardrails:</strong> If the AI calculates a confidence score below 35%, it is mathematically locked out of estimating depth or tonnage, ensuring no "hallucinated" billion-dollar valuations.
                  </p>
                </div>
              )}
              {/* STEP 4: PEER REVIEW */}
              {methodologyStep === 4 && (
                <div className="step-fade-in space-y-6">
                  <h3 className="text-3xl font-black text-white mb-2">Peer Review & Evaluation</h3>
                  <p className="text-gray-400 text-sm mb-8">Your geological expertise builds the Xeltis hive-mind. Please evaluate this methodology and suggest features.</p>
                 
                  <div className="space-y-6">
                    <div>
                      <label className="block mb-3 font-bold text-gray-200">Rate the scientific rigor of this methodology</label>
                      <div className="flex gap-2">
                        {[1, 2, 3, 4, 5].map((star) => (
                          <Star
                            key={star}
                            onClick={() => setEvalData({...evalData, rating: star})}
                            className={`cursor-pointer transition-all ${evalData.rating >= star ? 'text-yellow-400 fill-yellow-400 scale-110' : 'text-gray-600 hover:text-yellow-200'}`}
                            size={32}
                          />
                        ))}
                      </div>
                    </div>
                    <div>
                      <label className="block mb-2 font-bold text-gray-200">General Feedback</label>
                      <textarea value={evalData.feedback} onChange={e=>setEvalData({...evalData, feedback: e.target.value})} className="w-full p-4 bg-black border border-gray-700 text-white rounded-xl focus:ring-blue-500 focus:border-blue-500" rows="3" placeholder="What do you think of the approach?"></textarea>
                    </div>
                    <div>
                      <label className="block mb-2 font-bold text-gray-200">Feature Suggestions</label>
                      <textarea value={evalData.suggestion} onChange={e=>setEvalData({...evalData, suggestion: e.target.value})} className="w-full p-4 bg-black border border-gray-700 text-white rounded-xl focus:ring-blue-500 focus:border-blue-500" rows="3" placeholder="What tools or integrations should we build next?"></textarea>
                    </div>
                  </div>
                </div>
              )}
            </div>
            {/* WIZARD FOOTER NAVIGATION */}
            <div className="p-6 border-t border-gray-800 bg-gray-900/50 flex justify-between items-center z-10">
              <button
                onClick={() => setMethodologyStep(Math.max(0, methodologyStep - 1))}
                className={`flex items-center px-6 py-3 rounded-xl font-bold transition-all ${methodologyStep === 0 ? 'opacity-0 pointer-events-none' : 'bg-gray-800 text-white hover:bg-gray-700'}`}
              >
                <ChevronLeft size={20} className="mr-2" /> Previous
              </button>
             
              {methodologyStep < 4 ? (
                <button
                  onClick={() => setMethodologyStep(Math.min(4, methodologyStep + 1))}
                  className="flex items-center px-6 py-3 bg-blue-600 text-white rounded-xl font-bold hover:bg-blue-500 transition-all shadow-[0_0_15px_rgba(59,130,246,0.4)]"
                >
                  Next Step <ChevronRight size={20} className="ml-2" />
                </button>
              ) : (
                <button
                  onClick={submitMethodologyEval}
                  disabled={isSubmittingEval || evalData.rating === 0}
                  className="flex items-center px-8 py-3 bg-green-600 text-white rounded-xl font-bold hover:bg-green-500 disabled:opacity-50 transition-all shadow-[0_0_15px_rgba(34,197,94,0.4)]"
                >
                  {isSubmittingEval ? 'Submitting...' : 'Submit Peer Review'} <CheckCircle size={20} className="ml-2" />
                </button>
              )}
            </div>
          </div>
        </div>
        {/* KNOWLEDGE BASE / FAQ MODAL (SIDEBAR) */}
        <div className={`fixed inset-0 z-[999] bg-black/80 backdrop-blur-sm flex items-center justify-end transition-opacity duration-300 ${kbModalOpen ? 'opacity-100 pointer-events-auto' : 'opacity-0 pointer-events-none'}`}>
          <div className={`bg-gray-900 border-l border-gray-700 h-full w-full max-w-lg shadow-2xl p-8 overflow-y-auto custom-scrollbar transform transition-transform duration-500 ${kbModalOpen ? 'translate-x-0' : 'translate-x-full'}`}>
            <button onClick={() => setKbModalOpen(false)} className="absolute top-6 right-6 text-gray-400 hover:text-white text-3xl">&times;</button>
            <h2 className="text-3xl font-black text-white mb-6 flex items-center"><HelpCircle className="mr-3 text-blue-500" size={32} /> Knowledge Base</h2>
           
            <div className="space-y-8">
              <div>
                <h3 className="text-xl font-bold text-fuchsia-400 mb-2">What is an Étalon (Calibration)?</h3>
                <p className="text-gray-300 text-sm leading-relaxed bg-black/30 p-4 rounded-xl border border-white/5">
                  An AI without local calibration is just guessing. A spectral signature for copper in the DRC looks different than copper in Canada due to vegetation, weathering, and soil type. By inputting known coordinates or grades from an outcrop (un étalon) on your site, Xeltis extracts the exact spectral and structural baseline of your specific mineralization, dynamically tuning the search for the rest of your concession.
                </p>
              </div>
              <div>
                <h3 className="text-xl font-bold text-yellow-400 mb-2">Primary vs. Secondary Deposits</h3>
                <p className="text-gray-300 text-sm leading-relaxed bg-black/30 p-4 rounded-xl border border-white/5">
                  <strong>Primaire (Hard Rock):</strong> The algorithm relies on Sentinel-1 radar for structural traps (faults) and Sentinel-2 for hydrothermal alteration halos (iron/hydroxyl), mapping deep into the bedrock.<br/><br/>
                  <strong>Secondaire (Alluvial/Gravel):</strong> Satellites cannot see gravel thickness directly. Instead, Xeltis shifts to high-resolution DEM (Digital Elevation Models) to map paleochannels and slope dynamics, perfectly suited for diamonds or placer gold.
                </p>
              </div>
              <div>
                <h3 className="text-xl font-bold text-emerald-400 mb-2">Reconnaissance vs. Geochemistry</h3>
                <p className="text-gray-300 text-sm leading-relaxed bg-black/30 p-4 rounded-xl border border-white/5">
                  Xeltis is designed for Reconnaissance and Target Generation. It does not replace the geochemist; it optimizes their time. Instead of grid-sampling 100 square kilometers blindly, Xeltis highlights the 5 square kilometers with the highest probability anomalies, acting as a precise guide to establish your geochemical standards faster and cheaper.
                </p>
              </div>
              <div>
                <h3 className="text-xl font-bold text-blue-400 mb-2">How are we different from KoBold?</h3>
                <p className="text-gray-300 text-sm leading-relaxed bg-black/30 p-4 rounded-xl border border-white/5">
                  KoBold Metals is a traditional mining company that hoards proprietary AI to buy up claims for themselves. Xeltis is a SaaS ecosystem designed to democratize technology. We empower local geologists, incorporate community and ESG impact directly into the algorithm, and use blockchain so our partners own and monetize their verified data. We give mid-tier miners the tools to compete with the giants.
                </p>
              </div>
            </div>
          </div>
        </div>
        <div className={`fixed inset-0 z-[999] bg-black/80 backdrop-blur-sm flex items-center justify-center transition-opacity duration-300 ${modal3DOpen ? 'opacity-100 pointer-events-auto' : 'opacity-0 pointer-events-none'}`}>
          <div className="bg-gray-900 border border-gray-700 rounded-2xl p-6 w-full max-w-4xl shadow-2xl relative">
            <button onClick={() => { setModal3DOpen(false); window.cancelAnimationFrame(window.animationId3D); }} className="absolute top-4 right-4 text-gray-400 hover:text-white text-3xl">&times;</button>
            <h2 className="text-2xl font-black text-white mb-4"><i className="fas fa-cube text-blue-500 mr-3"></i> 3D Core Projection</h2>
            <div ref={canvas3DContainerRef} className="w-full h-[500px] bg-black rounded-xl border border-gray-800 overflow-hidden"></div>
          </div>
        </div>
        {/* JORC REPORT MODAL */}
        <JORCReport
          isOpen={jorcModalOpen}
          onClose={() => setJorcModalOpen(false)}
          lat={activeReportLat}
          lng={activeReportLng}
          mineral={targetMineral}
          country={activeReportCountry}
          propertyName={activeReportTitle}
          analysisData={jorcData}
          scanId={activeReportScanId}
          blockchainHash={activeReportBlockchainHash}
          signatures={activeReportSignatures}
          reportStatus={activeReportStatus}
        />
        {/* NI 43-101 REPORT MODAL */}
        <NI43101Report
          isOpen={ni43ModalOpen}
          onClose={() => setNi43ModalOpen(false)}
          lat={activeReportLat}
          lng={activeReportLng}
          mineral={targetMineral}
          country={activeReportCountry}
          propertyName={activeReportTitle}
          analysisData={ni43Data}
          resourceEstimate={ni43ResourceEstimate}
          scanId={activeReportScanId}
          blockchainHash={activeReportBlockchainHash}
          signatures={activeReportSignatures}
          reportStatus={activeReportStatus}
        />
      </div>
    </div>
  );
}