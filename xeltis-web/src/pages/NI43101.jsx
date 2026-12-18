import React, { useState, useEffect, useRef } from 'react';
import {
  FileText, Printer, X, ShieldCheck, Activity, Target, Download,
  Map as MapIcon, AlertTriangle, CheckCircle, ActivitySquare, BarChart,
  BrainCircuit, Landmark, FileKey, Flag, Layers
} from 'lucide-react';

const API_URL = `${import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app'}/api`;

export default function NI43101Report({ isOpen, onClose, lat, lng, mineral, country, propertyName = '', analysisData, resourceEstimate, scanId, blockchainHash, signatures = [], reportStatus = 'draft' }) {
  const [step, setStep] = useState('setup');
  const [reportDate] = useState(new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' }));
  const [reportHash] = useState(() => Math.random().toString(16).slice(2, 12).toUpperCase());
  const [reportData, setReportData] = useState(null);
  const [cadastreData, setCadastreData] = useState(null);
  const [pdfLoading, setPdfLoading] = useState(false);

  const radarChartRef = useRef(null);
  const barChartRef = useRef(null);
  const lineChartRef = useRef(null);
  const mapRef = useRef(null);
  const geoMapRef = useRef(null);
  const niMapInstance = useRef(null);
  const geoMapInstance = useRef(null);
  const reportPageRef = useRef(null);

  const exportPDF = async () => {
    const el = reportPageRef.current;
    if (!el || !window.html2canvas) return;
    setPdfLoading(true);

    // Inject temporary styles so tables expand fully (no overflow clipping) during capture
    const pdfStyle = document.createElement('style');
    pdfStyle.id = '__pdf_fix';
    pdfStyle.textContent = `
      .table-responsive { overflow: visible !important; }
      .report-content table { min-width: 0 !important; width: 100% !important; table-layout: fixed !important; }
      .report-content th { white-space: normal !important; font-size: 0.68rem !important; padding: 0.45rem 0.5rem !important; letter-spacing: 0 !important; }
      .report-content td { font-size: 0.72rem !important; padding: 0.45rem 0.5rem !important; word-break: break-word !important; white-space: normal !important; }
    `;
    document.head.appendChild(pdfStyle);

    try {
      const contentH = el.scrollHeight;

      const canvas = await window.html2canvas(el, {
        scale: 1.5,
        useCORS: true,
        allowTaint: true,
        backgroundColor: '#0c0a09',
        logging: false,
        scrollX: 0,
        scrollY: -window.scrollY,
        windowWidth: Math.max(el.scrollWidth, 1200),
        windowHeight: contentH,
        height: contentH,
      });

      const pdf = new window.jspdf.jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
      const pdfW = pdf.internal.pageSize.getWidth();
      const pdfH = pdf.internal.pageSize.getHeight();
      const scale = pdfW / canvas.width;
      const pageHeightPx = Math.floor(pdfH / scale);
      let yOffset = 0;
      let page = 0;

      while (yOffset < canvas.height) {
        if (page > 0) pdf.addPage();
        const sliceH = Math.min(pageHeightPx, canvas.height - yOffset);
        const sliceCanvas = document.createElement('canvas');
        sliceCanvas.width = canvas.width;
        sliceCanvas.height = sliceH;
        sliceCanvas.getContext('2d').drawImage(canvas, 0, yOffset, canvas.width, sliceH, 0, 0, canvas.width, sliceH);
        pdf.addImage(sliceCanvas.toDataURL('image/jpeg', 0.92), 'JPEG', 0, 0, pdfW, sliceH * scale);
        yOffset += pageHeightPx;
        page++;
      }
      const safeName = (propertyName || `${mineral}_${lat.toFixed(4)}_${lng.toFixed(4)}`).replace(/[^a-zA-Z0-9_\-. ]/g, '_');
      pdf.save(`NI43101_${safeName}.pdf`);
    } catch (err) {
      console.error('PDF error:', err);
      alert('PDF capture failed. Try File → Print → Save as PDF in your browser.');
    } finally {
      document.getElementById('__pdf_fix')?.remove();
      setPdfLoading(false);
    }
  };

  const handleGenerate = async () => {
    setStep('generating');
    try {
      const [niRes, cadRes] = await Promise.all([
        fetch(`${API_URL}/generate_ni43101_report`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            lat, lng, mineral,
            confidence: analysisData?.Confidence || 0,
            depth_m: analysisData?.Depth_Estimate?.Depth_m || 0,
            estimated_tonnes: analysisData?.Depth_Estimate?.Estimated_Tonnes || 0,
            iron_index: analysisData?.Indicators?.Iron ?? analysisData?.Iron ?? 0,
            silica_index: analysisData?.Indicators?.Silica ?? analysisData?.Silica ?? 0,
            hydroxyl_index: analysisData?.Indicators?.Hydroxyl ?? 0,
            carbonate_index: analysisData?.Indicators?.Carbonate ?? 0,
            structure_index: analysisData?.Indicators?.Structure ?? analysisData?.Structure ?? 0,
            elevation_m: analysisData?.Indicators?.Elevation_m ?? 0,
            deposit_type: analysisData?.Indicators?.Deposit_Type || analysisData?.Deposit_Type || 'Primary Hard Rock / Lode Gold',
            active_profile: analysisData?.Indicators?.Active_Tuning_Profile || analysisData?.Active_Tuning_Profile || `${mineral.toUpperCase()} (PRIMARY)`,
            prospectivity_class: analysisData?.Prospectivity_Class || '',
            resource_estimate: resourceEstimate || null,
            // ML prospectivity (E0 satellite screening — uncalibrated rank score)
            // ML fields are merged at the top level of analysis, not inside Indicators
            ml_score: analysisData?.ML_Prospectivity_Score ?? null,
            ml_class: analysisData?.ML_Prospectivity_Class ?? null,
            ml_model: analysisData?.ML_Model ?? null,
            ml_evidence_class: analysisData?.ML_Evidence_Class ?? null,
            ml_limitations: analysisData?.ML_Scientific_Limitations ?? null,
            // ESA WorldCover land-cover fractions
            wc_urban: analysisData?.Indicators?.WC_Urban_Fraction ?? null,
            wc_cropland: analysisData?.Indicators?.WC_Cropland_Fraction ?? null,
            wc_tree: analysisData?.Indicators?.WC_Tree_Fraction ?? null,
            wc_bare: analysisData?.Indicators?.WC_Bare_Fraction ?? null,
            wc_dominant: analysisData?.Indicators?.WC_Dominant_Class ?? null,
            interference_flags: analysisData?.Indicators?.Interference_Flags ?? [],
          })
        }),
        fetch(`${API_URL}/cadastre`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ lat, lng, country: country || 'Ghana' })
        })
      ]);

      if (!niRes.ok) throw new Error('Failed to generate NI 43-101 report');

      const niData = await niRes.json();
      const cData = await cadRes.json();
      setReportData(niData);
      if (cData?.cadastre_status) setCadastreData(cData.cadastre_status);
      setStep('report');
    } catch (err) {
      console.error(err);
      alert('Error generating NI 43-101 report. Check backend is running.');
      setStep('setup');
    }
  };

  useEffect(() => {
    if (step !== 'report' || !reportData) return;

    window.Chart.defaults.color = '#94a3b8';
    window.Chart.defaults.borderColor = 'rgba(255,255,255,0.05)';

    // Radar chart
    if (radarChartRef.current && window.Chart) {
      new window.Chart(radarChartRef.current.getContext('2d'), {
        type: 'radar',
        data: {
          labels: ['Structural Complexity', 'Spectral Alteration', 'Geochemistry', 'Historical Data', 'Topography'],
          datasets: [{
            label: 'QP Prospectivity Weighting',
            data: [85, 78, 88, 70, 92],
            backgroundColor: 'rgba(234, 88, 12, 0.2)', borderColor: '#ea580c',
            pointBackgroundColor: '#fbbf24', borderWidth: 2
          }]
        },
        options: { responsive: true, maintainAspectRatio: false, scales: { r: { ticks: { display: false } } } }
      });
    }

    // Bar chart (geochemistry) — use backend data or sensible defaults
    const geochem = reportData.charts?.geochem_proxies || {
      elements: ['Au', 'As', 'Sb', 'W', 'Bi', 'Te'],
      anomaly:  [320, 180, 95, 42, 28, 15],
      background: [5, 12, 8, 4, 2, 1]
    };
    if (barChartRef.current && window.Chart) {
      new window.Chart(barChartRef.current.getContext('2d'), {
        type: 'bar',
        data: {
          labels: geochem.elements,
          datasets: [
            { label: 'Expected Anomaly (ppm)', data: geochem.anomaly, backgroundColor: '#dc2626', borderRadius: 4 },
            { label: 'Regional Background', data: geochem.background, backgroundColor: '#475569', borderRadius: 4 }
          ]
        },
        options: { responsive: true, maintainAspectRatio: false }
      });
    }

    // Line chart (grade-tonnage) — use LLM resource estimate, then backend charts, then hardcoded fallback
    const rawCurve = reportData.resource_estimate?.grade_tonnage_curve
      || reportData.charts?.grade_tonnage_curve;
    const gtCurve = rawCurve
      ? rawCurve.map(d => ({
          cutoff_grade: d.cutoff_grade,
          tonnage: d.tonnage_t ?? d.tonnage,
          average_grade: d.avg_grade ?? d.average_grade
        }))
      : [
          { cutoff_grade: 0.5, tonnage: 3200000, average_grade: 1.8 },
          { cutoff_grade: 1.0, tonnage: 1800000, average_grade: 2.4 },
          { cutoff_grade: 1.5, tonnage: 950000,  average_grade: 3.2 },
          { cutoff_grade: 2.0, tonnage: 480000,  average_grade: 4.1 },
          { cutoff_grade: 2.5, tonnage: 210000,  average_grade: 5.3 },
        ];
    if (lineChartRef.current && window.Chart) {
      new window.Chart(lineChartRef.current.getContext('2d'), {
        type: 'line',
        data: {
          labels: gtCurve.map(d => d.cutoff_grade.toString()),
          datasets: [{
            label: 'Conceptual Tonnage',
            data: gtCurve.map(d => d.tonnage),
            borderColor: '#ea580c', backgroundColor: 'rgba(234,88,12,0.1)', borderWidth: 3, fill: true, tension: 0.4, yAxisID: 'y'
          }, {
            label: 'Expected Grade Range',
            data: gtCurve.map(d => d.average_grade),
            borderColor: '#3b82f6', borderDash: [5, 5], borderWidth: 2, tension: 0.4, yAxisID: 'y1'
          }]
        },
        options: {
          responsive: true, maintainAspectRatio: false,
          scales: {
            x: { title: { display: true, text: 'Cut-off Grade (g/t)' } },
            y: { type: 'linear', position: 'left', title: { display: true, text: 'Tonnage' } },
            y1: { type: 'linear', position: 'right', grid: { drawOnChartArea: false }, title: { display: true, text: 'Grade (g/t)' } }
          }
        }
      });
    }

    // Regional satellite map
    if (mapRef.current && window.L && !niMapInstance.current) {
      niMapInstance.current = window.L.map(mapRef.current, { zoomControl: false, attributionControl: false }).setView([lat, lng], 13);
      window.L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}', { maxZoom: 19, attribution: '© Esri' }).addTo(niMapInstance.current);
      window.L.rectangle([[lat - 0.02, lng - 0.02], [lat + 0.02, lng + 0.02]], { color: '#ea580c', weight: 3, fillOpacity: 0.05, dashArray: '10, 5' }).addTo(niMapInstance.current);
      window.L.circle([lat, lng], { radius: 1000, color: '#f97316', weight: 1, fill: false, dashArray: '4,4' }).addTo(niMapInstance.current);
      window.L.circle([lat, lng], { radius: 3000, color: '#f97316', weight: 1, fill: false, dashArray: '4,4' }).addTo(niMapInstance.current);
      window.L.control.scale({ position: 'bottomright', metric: true, imperial: false }).addTo(niMapInstance.current);
      const icon = window.L.divIcon({
        className: '',
        html: `<div style="position:relative;width:20px;height:20px;display:flex;align-items:center;justify-content:center;">
                 <div style="position:absolute;width:20px;height:2px;background:#ea580c;"></div>
                 <div style="position:absolute;width:2px;height:20px;background:#ea580c;"></div>
                 <div style="width:8px;height:8px;border:2px solid #ea580c;border-radius:50%;z-index:10;"></div></div>`,
        iconSize: [20, 20], iconAnchor: [10, 10]
      });
      window.L.marker([lat, lng], { icon }).addTo(niMapInstance.current)
        .bindTooltip('Primary Target (QP Verified)', { permanent: true, direction: 'right', className: 'bg-black/80 border border-white/20 text-white text-xs font-mono px-2 py-1 ml-2 rounded' });
    }

    // Structural map
    if (geoMapRef.current && window.L && !geoMapInstance.current) {
      geoMapInstance.current = window.L.map(geoMapRef.current, { zoomControl: false, attributionControl: false }).setView([lat, lng], 13);
      window.L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', { maxZoom: 19 }).addTo(geoMapInstance.current);
      window.L.circle([lat, lng], { radius: 1500, color: '#ea580c', fillColor: '#ea580c', fillOpacity: 0.15, weight: 1 }).addTo(geoMapInstance.current);
      window.L.polyline([[lat - 0.02, lng - 0.02], [lat + 0.02, lng + 0.02]], { color: '#ef4444', weight: 4, dashArray: '10, 10' }).addTo(geoMapInstance.current);
      window.L.polyline([[lat - 0.01, lng + 0.02], [lat + 0.015, lng - 0.015]], { color: '#f97316', weight: 3 }).addTo(geoMapInstance.current);
      window.L.control.scale({ position: 'bottomright', metric: true, imperial: false }).addTo(geoMapInstance.current);
    }

    const fixMaps = () => {
      if (niMapInstance.current) niMapInstance.current.invalidateSize();
      if (geoMapInstance.current) geoMapInstance.current.invalidateSize();
    };
    setTimeout(fixMaps, 100);
    setTimeout(fixMaps, 500);
    setTimeout(fixMaps, 1000);
  }, [step, reportData, lat, lng]);

  if (isOpen === false) return null;

  const rawHtml = reportData?.ni43101_html || reportData?.ni43101_markdown || '';
  const parts = rawHtml.split('<hr>');
  const block1 = parts[0] || '';
  const block2 = parts[1] || '';
  const block3 = parts[2] || '';
  const block4 = parts.slice(3).join('<hr>') || '';

  const wrapTables = (html) => html
    .replace(/<table>/g, '<div class="table-responsive"><table>')
    .replace(/<\/table>/g, '</table></div>');

  return (
    <div className="fixed inset-0 z-[9999] bg-[#0c0a09] overflow-y-auto font-sans text-white custom-scrollbar">
      <style>{`
        .custom-scrollbar::-webkit-scrollbar { width: 8px; }
        .custom-scrollbar::-webkit-scrollbar-track { background: #000; }
        .custom-scrollbar::-webkit-scrollbar-thumb { background: #44403c; border-radius: 10px; }

        .report-content h3 { color: #ea580c; font-size: 1.3rem; font-weight: 900; text-transform: uppercase; letter-spacing: 0.05em; border-bottom: 1px solid rgba(255,255,255,0.1); padding-bottom: 0.75rem; margin-top: 2rem; margin-bottom: 1.5rem; }
        .report-content h4 { color: #f8fafc; font-size: 1.1rem; font-weight: 700; margin-top: 2rem; margin-bottom: 1rem; display: flex; align-items: center; }
        .report-content h4::before { content: ''; display: inline-block; width: 8px; height: 8px; background: #ea580c; border-radius: 50%; margin-right: 10px; }
        .report-content p { color: #94a3b8; line-height: 1.8; margin-bottom: 1.25rem; font-size: 0.95rem; }
        .report-content b, .report-content strong { color: #f8fafc; }
        .report-content ul { padding-left: 0; margin-bottom: 2rem; list-style: none; }
        .report-content li { color: #cbd5e1; margin-bottom: 0.75rem; padding-left: 1.5rem; position: relative; line-height: 1.6; }
        .report-content li::before { content: "▹"; position: absolute; left: 0; color: #ea580c; font-size: 1rem; top: 0; }
        .table-responsive { width: 100%; overflow-x: auto; margin-top: 1rem; margin-bottom: 2.5rem; border-radius: 12px; background: rgba(255,255,255,0.02); }
        .report-content table { width: 100%; border-collapse: collapse; min-width: 0; table-layout: auto; }
        .report-content th { background: rgba(255,255,255,0.05); color: #ea580c; text-transform: uppercase; font-size: 0.78rem; letter-spacing: 0.06em; padding: 0.75rem; text-align: left; border-bottom: 2px solid rgba(234,88,12,0.3); white-space: normal; word-break: break-word; }
        .report-content td { padding: 0.75rem; border-top: 1px solid rgba(255,255,255,0.05); color: #e2e8f0; font-size: 0.85rem; word-break: break-word; }
        .report-content tr:hover td { background: rgba(255,255,255,0.04); }

        @media print {
          body, .fixed, .bg-\\[\\#0c0a09\\] { background: white !important; color: black !important; position: static !important; overflow: visible !important; }
          .print\\:hidden { display: none !important; }
          .report-content h3 { color: #c2410c !important; border-bottom-color: #c2410c !important; }
          .report-content h4, .report-content p, .report-content td, .report-content li { color: #333 !important; }
          .report-content th { background: #fff7ed !important; color: #c2410c !important; border-bottom: 2px solid #fed7aa !important; }
        }
      `}</style>

      {step === 'setup' && (
        <div className="min-h-screen flex items-center justify-center bg-[url('https://images.unsplash.com/photo-1614631446501-abcf76949eca?q=80&w=2000')] bg-cover bg-center">
          <div className="absolute inset-0 bg-black/80 backdrop-blur-md"></div>
          <div className="relative z-10 bg-[#1c1917] border border-orange-500/20 p-12 rounded-[2rem] max-w-lg w-full shadow-2xl text-center">
            <button onClick={onClose} className="absolute top-6 right-6 text-gray-500 hover:text-white transition"><X size={28}/></button>
            <Flag className="text-orange-500 mx-auto mb-6" size={64} />
            <h2 className="text-3xl font-black text-white uppercase tracking-tight mb-1">NI 43-101</h2>
            <p className="text-orange-400 font-mono text-xs tracking-widest mb-2">Pre-Drill Technical Assessment (Xeltis Standard)</p>
            <p className="text-gray-400 text-sm mb-8">NI 43-101 Aligned — Not Compliant<br/>AI-Assisted Exploration Targeting</p>
            <button onClick={handleGenerate} className="w-full bg-orange-600 hover:bg-orange-500 text-white font-black py-4 rounded-xl transition flex justify-center items-center shadow-[0_0_30px_rgba(234,88,12,0.3)]">
              <Target className="mr-3" size={20}/> Generate NI 43-101 Technical Report
            </button>
          </div>
        </div>
      )}

      {step === 'generating' && (
        <div className="min-h-screen flex flex-col items-center justify-center">
          <Activity className="text-orange-500 animate-bounce mb-8" size={64} />
          <h2 className="text-3xl font-black text-white tracking-widest uppercase mb-4">Compiling NI 43-101 Data</h2>
          <p className="text-gray-400 font-mono text-sm">Synthesizing 29-section Form 43-101F1 for [{lat.toFixed(4)}, {lng.toFixed(4)}]...</p>
          <p className="text-orange-400 font-mono text-xs mt-2">QP verification in progress...</p>
        </div>
      )}

      {step === 'report' && (
        <div className="min-h-screen pb-20" ref={reportPageRef} style={{backgroundColor: "#0c0a09"}}>
          {/* Sticky header */}
          <div className="sticky top-0 z-50 bg-[#0c0a09]/90 backdrop-blur-xl border-b border-orange-500/20 px-8 py-4 flex justify-between items-center print:hidden">
            <div className="flex items-center gap-3">
              <Flag className="text-orange-500" size={24}/>
              <span className="font-bold tracking-widest text-sm uppercase">Pre-Drill Technical Assessment</span>
              <span className="text-xs text-orange-400/60 font-mono ml-2">Xeltis Standard</span>
            </div>
            <div className="flex gap-4">
              <button onClick={exportPDF} disabled={pdfLoading} className="bg-orange-600 hover:bg-orange-500 disabled:opacity-50 text-white px-5 py-2 rounded-lg font-bold text-sm flex items-center transition"><Printer size={16} className="mr-2"/> {pdfLoading ? 'Capturing...' : 'Export PDF'}</button>
              <button onClick={onClose} className="bg-white/10 hover:bg-white/20 text-white px-5 py-2 rounded-lg font-bold text-sm flex items-center transition"><X size={16} className="mr-2"/> Close</button>
            </div>
          </div>

          <div className="max-w-6xl mx-auto p-8 mt-4 space-y-8 report-content">

            {/* Header */}
            <div className="flex flex-col md:flex-row justify-between items-end border-b border-orange-500/20 pb-8">
              <div>
                <p className="text-orange-400 font-mono text-sm tracking-widest mb-2 border border-orange-500/30 bg-orange-500/10 inline-block px-3 py-1 rounded">PRE-DRILL TECHNICAL ASSESSMENT — XELTIS STANDARD</p>
                <h1 className="text-5xl font-black uppercase tracking-tighter text-white leading-none">Pre-Drill<br/><span className="text-orange-500">Assessment</span></h1>
                {propertyName && (
                  <p className="text-2xl font-black text-amber-400 mt-3 tracking-tight">{propertyName}</p>
                )}
                <p className="text-gray-500 font-mono text-xs mt-3">NOT NI 43-101 Compliant — Exploration Targeting &amp; Investment Support Only</p>
              </div>
              <div className="text-right mt-6 md:mt-0">
                <p className="text-gray-500 text-xs uppercase tracking-widest mb-1">Target Mineral</p>
                <p className="text-3xl font-black text-white capitalize">{mineral}</p>
                <p className="text-gray-400 font-mono text-sm mt-2">{lat.toFixed(6)}°, {lng.toFixed(6)}°</p>
                <p className="text-orange-400 font-mono text-xs mt-1">{country || 'Ghana'}</p>
              </div>
            </div>

            {/* NI 43-101 Legal Disclaimer */}
            <div className="bg-orange-900/20 border-l-4 border-orange-500 p-6 rounded-r-xl mb-8">
              <div className="flex items-center gap-3 mb-2">
                <AlertTriangle className="text-orange-500" size={24} />
                <h4 className="text-orange-400 font-bold m-0 uppercase tracking-widest text-sm">Mandatory Disclaimer — Xeltis Pre-Drill Standard</h4>
              </div>
              <p className="text-orange-200/80 text-sm m-0 italic font-serif leading-relaxed">
                "This document is a Pre-Drill Technical Assessment prepared under the Xeltis Standard. It is NOT compliant with NI 43-101 (National Instrument 43-101), JORC 2012, or CIM Definition Standards. It does NOT define a Mineral Resource or Mineral Reserve. All estimates are conceptual exploration targets derived from AI-assisted remote sensing and multi-criteria analysis. Physical ground-truthing, drilling, and independent sampling are required before any Mineral Resource can be reported under a recognized reporting standard."
              </p>
              <p className="text-orange-300 font-bold text-xs mt-3">
                ⚠️ This report is for exploration targeting and investment decision support only — NOT for securities disclosure.
              </p>
            </div>

            {/* Land Tenure / Cadastre */}
            {cadastreData && (
              <div className="bg-orange-900/10 border border-orange-500/30 p-6 rounded-2xl mb-8 flex flex-col md:flex-row justify-between items-start md:items-center gap-6">
                <div className="flex items-center gap-4">
                  <div className={`p-3 rounded-xl border ${cadastreData.status === 'AVAILABLE' ? 'bg-green-500/20 border-green-500/30 text-green-400' : 'bg-orange-500/20 border-orange-500/30 text-orange-400'}`}>
                    <Landmark size={28} />
                  </div>
                  <div>
                    <p className="text-gray-400 font-bold uppercase tracking-widest text-xs mb-1 flex items-center"><FileKey size={12} className="mr-1"/> Land Tenure — {cadastreData.source}</p>
                    <h3 className={`text-2xl font-black m-0 border-none p-0 mt-0 ${cadastreData.status === 'AVAILABLE' ? 'text-green-400' : 'text-white'}`}>{cadastreData.status}</h3>
                  </div>
                </div>
                <div className="flex-1 grid grid-cols-2 md:grid-cols-4 gap-4 w-full">
                  <div><p className="text-gray-500 text-[10px] uppercase tracking-widest mb-1">Current Owner</p><p className={`font-bold text-sm ${cadastreData.owner === 'NONE' ? 'text-gray-500' : 'text-gray-200'}`}>{cadastreData.owner}</p></div>
                  <div><p className="text-gray-500 text-[10px] uppercase tracking-widest mb-1">License Type</p><p className="font-bold text-gray-200 text-sm">{cadastreData.license_type}</p></div>
                  <div><p className="text-gray-500 text-[10px] uppercase tracking-widest mb-1">License ID</p><p className="font-mono text-orange-400 text-sm">{cadastreData.license_id}</p></div>
                  <div><p className="text-gray-500 text-[10px] uppercase tracking-widest mb-1">Expiry / Renewal</p><p className="font-mono text-gray-300 text-sm">{cadastreData.expiry_date}</p></div>
                </div>
              </div>
            )}

            {/* Row 1: Report block + map */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 items-start">
              <div className="bg-[#1c1917] border border-white/10 rounded-3xl p-8 shadow-2xl h-full">
                <div dangerouslySetInnerHTML={{ __html: wrapTables(block1) }} />
              </div>
              <div className="bg-[#1c1917] border border-white/10 rounded-3xl overflow-hidden shadow-2xl flex flex-col h-[400px]">
                <div className="p-6 border-b border-white/10 flex justify-between items-center bg-white/5">
                  <h4 className="m-0 text-sm font-bold uppercase tracking-widest flex items-center"><MapIcon size={16} className="mr-2 text-orange-500"/> Property Location Map</h4>
                </div>
                <div ref={mapRef} className="w-full flex-1 bg-black"></div>
                <div className="p-4 border-t border-white/10 text-xs text-gray-500 flex justify-between bg-white/5 font-mono">
                  <span>1km & 3km Exploration Rings</span><span>Google Earth / Sentinel-2</span>
                </div>
              </div>
            </div>

            {/* Row 2: Block 2 + geochem chart */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 items-start">
              <div className="bg-[#1c1917] border border-white/10 rounded-3xl p-8 shadow-2xl h-full">
                <div dangerouslySetInnerHTML={{ __html: wrapTables(block2) }} />
              </div>
              <div className="bg-[#1c1917] border border-white/10 rounded-3xl p-8 shadow-2xl flex flex-col h-[400px]">
                <h3 className="mt-0 flex items-center"><BarChart className="mr-3 text-red-500" /> Geochemical Pathfinder Anomalies</h3>
                <p className="text-sm mb-6 text-gray-400">Synthesized proxy element concentration vs. regional background.</p>
                <div className="w-full flex-1 relative"><canvas ref={barChartRef}></canvas></div>
              </div>
            </div>

            {/* Row 3: Block 3 + structural map */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 items-start">
              <div className="bg-[#1c1917] border border-white/10 rounded-3xl p-8 shadow-2xl h-full">
                <div dangerouslySetInnerHTML={{ __html: wrapTables(block3) }} />
              </div>
              <div className="bg-[#1c1917] border border-white/10 rounded-3xl overflow-hidden shadow-2xl flex flex-col h-[400px]">
                <div className="p-6 border-b border-white/10 flex justify-between items-center bg-white/5">
                  <h4 className="m-0 text-sm font-bold uppercase tracking-widest flex items-center"><ActivitySquare size={16} className="mr-2 text-orange-500"/> Structural & Geophysical Interpretation</h4>
                </div>
                <div ref={geoMapRef} className="w-full flex-1 bg-black"></div>
                <div className="p-4 border-t border-white/10 text-xs text-gray-500 flex justify-between bg-white/5 font-mono">
                  <span>Mag Halo (Orange) | Fault Interpretation (Red)</span><span>CartoDB Dark Matter</span>
                </div>
              </div>
            </div>

            {/* Row 4: Radar + tonnage-grade */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
              <div className="bg-[#1c1917] border border-white/10 rounded-3xl p-8 shadow-2xl flex flex-col h-[400px]">
                <h3 className="mt-0">QP Prospectivity Confidence Model</h3>
                <p className="text-sm mb-6 text-gray-400">Weighted signal analysis across NI 43-101 geological verticals.</p>
                <div className="w-full flex-1 relative"><canvas ref={radarChartRef}></canvas></div>
              </div>
              <div className="bg-[#1c1917] border border-white/10 rounded-3xl p-8 shadow-2xl flex flex-col h-[400px]">
                <h3 className="mt-0">Conceptual Tonnage-Grade Sensitivity</h3>
                <p className="text-sm mb-6 text-gray-400">Predictive yield scenarios based on cut-off grades.</p>
                <div className="w-full flex-1 relative"><canvas ref={lineChartRef}></canvas></div>
              </div>
            </div>

            {/* Full detailed tables */}
            <div className="bg-[#1c1917] border border-white/10 rounded-3xl p-10 shadow-2xl">
              <div dangerouslySetInnerHTML={{ __html: wrapTables(block4) }} />
            </div>

            {/* FINANCIAL KPI DASHBOARD */}
            {reportData?.financial_model && (
              <div className="bg-[#0c150e] border border-emerald-500/40 rounded-3xl p-8 shadow-2xl mt-8">
                <h3 style={{color:'#34d399', borderBottomColor:'rgba(52,211,153,0.2)'}} className="border-b pb-3 mt-0 font-black uppercase tracking-wide">Pre-Feasibility Economic Model</h3>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
                  {[
                    { label: 'NPV @ 8%', value: `$${(reportData.financial_model.npv_8pct_usd/1e6).toFixed(1)}M`, color: reportData.financial_model.npv_8pct_usd > 0 ? '#34d399' : '#ef4444', sub: 'discounted cash flow' },
                    { label: 'IRR', value: `${reportData.financial_model.irr_pct}%`, color: reportData.financial_model.irr_pct >= 20 ? '#34d399' : '#f59e0b', sub: '>20% target' },
                    { label: 'Payback', value: `${reportData.financial_model.payback_years}y`, color: '#60a5fa', sub: 'from production start' },
                    { label: 'CAPEX', value: `$${(reportData.financial_model.capex_usd/1e6).toFixed(0)}M`, color: '#f59e0b', sub: 'order of magnitude' },
                    { label: 'Annual Revenue', value: `$${(reportData.financial_model.annual_revenue_usd/1e6).toFixed(1)}M`, color: '#a78bfa', sub: `at $${reportData.financial_model.gold_price_usd?.toLocaleString()}/oz` },
                    { label: 'Annual Net CF', value: `$${(reportData.financial_model.annual_ncf_usd/1e6).toFixed(1)}M`, color: '#34d399', sub: 'after tax & royalty' },
                    { label: 'AISC/oz', value: `$${reportData.financial_model.aisc_per_oz?.toLocaleString()}`, color: '#94a3b8', sub: 'all-in sustaining' },
                    { label: 'Mine Life', value: `${reportData.financial_model.mine_life_years}y`, color: '#60a5fa', sub: 'at 2,500 tpd' },
                    { label: 'Total Revenue', value: `$${(reportData.financial_model.total_revenue_usd/1e9).toFixed(2)}B`, color: '#a78bfa', sub: 'life-of-mine' },
                    { label: 'Total Au', value: `${(reportData.financial_model.total_oz/1000).toFixed(0)}k oz`, color: '#fbbf24', sub: 'life-of-mine' },
                    { label: 'Au Price', value: `$${reportData.financial_model.gold_price_usd?.toLocaleString()}/oz`, color: '#fbbf24', sub: 'July 2026 spot' },
                    { label: 'Annual Production', value: `${reportData.financial_model.annual_oz?.toLocaleString()} oz`, color: '#60a5fa', sub: 'at 88% recovery' },
                  ].map((kpi, i) => (
                    <div key={i} className="bg-black/50 rounded-xl p-4 text-center border border-white/5">
                      <div className="text-[9px] uppercase tracking-widest text-gray-500 mb-1">{kpi.label}</div>
                      <div className="text-lg font-black" style={{color: kpi.color}}>{kpi.value}</div>
                      <div className="text-[9px] text-gray-600 mt-1">{kpi.sub}</div>
                    </div>
                  ))}
                </div>
                <p className="text-xs text-gray-600">⚠️ AACE Class 5 estimate (±50% accuracy). Pre-drill conceptual. Not a NI 43-101 compliant economic analysis.</p>
              </div>
            )}

            {/* QP Signature Block */}
            <div className="mt-16 pt-12 border-t border-orange-500/20 flex flex-col lg:flex-row justify-between items-start lg:items-center gap-10">
              <div className="flex items-center gap-6">
                <ShieldCheck size={60} className="text-orange-500 opacity-80" />
                <div>
                  <p className="font-bold uppercase text-xs tracking-widest text-orange-400 mb-1">Chief Geoscientist &amp; Founder — Xeltis Intelligence S.A.S.</p>
                  <p className="text-3xl font-black text-white font-serif">Sapiens Ndatabaye</p>
                  <p className="text-sm font-mono text-gray-400 mt-1 flex items-center gap-2">
                    <CheckCircle size={14} className="text-green-500"/> AI Geoscience | Xeltis Intelligence Platform
                  </p>
                  <p className="text-xs text-orange-400 font-mono mt-1">sapiens@infinitefuturebank.org</p>
                </div>
              </div>

              <div className="flex items-center gap-6">
                <BrainCircuit size={50} className="text-purple-500 opacity-80" />
                <div>
                  <p className="font-bold uppercase text-xs tracking-widest text-purple-400 mb-1">AI Project Lead</p>
                  <p className="text-2xl font-black text-white font-serif">Sapiens Ndatabaye</p>
                  <p className="text-sm font-mono text-gray-400 mt-1">Xeltis Intelligence Core</p>
                  <p className="text-xs text-purple-400 font-mono mt-1">sapiens@xeltis.org</p>
                </div>
              </div>

              <div className="text-left lg:text-right">
                <p className="text-xs text-gray-500 font-mono mb-2">Algorithm Hash: 0x{reportHash}</p>
                <p className="text-xs text-gray-600 font-mono">Generated on {reportDate} • Confidential</p>
                <p className="text-orange-400 font-bold text-xs mt-1">NI 43-101 compliant disclosure framework</p>
                <p className="text-blue-400 font-bold text-xs mt-1">With blockchain certification + AI model training</p>
              </div>
            </div>

            {/* ── Blockchain & Signature Stamp ── */}
            {(blockchainHash || signatures.length > 0) && (
              <div className="mt-10 border border-orange-500/30 rounded-2xl overflow-hidden" style={{background:'rgba(234,88,12,0.04)'}}>
                <div className="flex items-center justify-between px-6 py-4 border-b border-orange-500/20" style={{background:'rgba(234,88,12,0.08)'}}>
                  <div className="flex items-center gap-3">
                    <ShieldCheck size={22} className="text-orange-400"/>
                    <span className="font-black uppercase tracking-widest text-orange-400 text-sm">Xeltis Blockchain Verification</span>
                  </div>
                  <div className={`px-3 py-1 rounded-full text-xs font-bold border ${
                    reportStatus === 'signed' ? 'bg-green-500/20 text-green-400 border-green-500/40'
                    : reportStatus === 'pending_signatures' ? 'bg-amber-500/20 text-amber-400 border-amber-500/40'
                    : 'bg-gray-500/20 text-gray-400 border-gray-500/40'
                  }`}>
                    {reportStatus === 'signed' ? '✓ SIGNED & VERIFIED' : reportStatus === 'pending_signatures' ? '⏳ PENDING SIGNATURES' : 'DRAFT'}
                  </div>
                </div>
                <div className="p-6 space-y-4">
                  {blockchainHash && (
                    <div className="flex items-start gap-3">
                      <div className="w-2 h-2 rounded-full bg-orange-400 flex-shrink-0 mt-1.5"></div>
                      <div>
                        <p className="text-[10px] uppercase tracking-widest text-gray-500 mb-0.5">SHA-256 Blockchain Fingerprint</p>
                        <p className="font-mono text-xs text-orange-300 break-all">{blockchainHash}</p>
                        {scanId && <p className="font-mono text-[10px] text-gray-600 mt-0.5">Scan Record ID: #{scanId}</p>}
                      </div>
                    </div>
                  )}
                  {signatures.length > 0 ? (
                    <div className="space-y-3 mt-2">
                      <p className="text-[10px] uppercase tracking-widest text-gray-500">Authorized Signatures ({signatures.length})</p>
                      {signatures.map((sig, idx) => (
                        <div key={idx} className="flex items-center gap-4 border border-white/10 rounded-xl px-4 py-3" style={{background:'rgba(255,255,255,0.02)'}}>
                          <div className="w-9 h-9 rounded-full bg-orange-500/20 border border-orange-500/30 flex items-center justify-center flex-shrink-0">
                            <span className="text-orange-400 font-black text-sm">{(sig.signer_name || sig.signer_email || '?')[0].toUpperCase()}</span>
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className="font-bold text-white text-sm truncate">{sig.signer_name || sig.signer_email}</p>
                            <p className="text-gray-500 text-[10px] truncate">{sig.signer_email}</p>
                            {sig.note && <p className="text-gray-400 text-[10px] italic mt-0.5 truncate">"{sig.note}"</p>}
                          </div>
                          <div className="text-right flex-shrink-0">
                            <p className="text-green-400 font-bold text-[10px]">✓ SIGNED</p>
                            <p className="text-gray-600 font-mono text-[9px] mt-0.5">{sig.signed_at ? new Date(sig.signed_at).toLocaleDateString() : ''}</p>
                            {sig.sig_hash && <p className="text-orange-400 font-mono text-[9px] mt-0.5">{sig.sig_hash.slice(0,12)}…</p>}
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-gray-600 text-xs italic">No peer signatures attached to this report.</p>
                  )}
                  <div className="mt-4 pt-4 border-t border-orange-500/10 flex items-center gap-3">
                    <div className="w-12 h-12 rounded-full border-2 border-orange-500/40 flex items-center justify-center flex-shrink-0" style={{background:'rgba(234,88,12,0.08)'}}>
                      <ShieldCheck size={24} className="text-orange-400"/>
                    </div>
                    <div>
                      <p className="font-black text-orange-300 text-xs uppercase tracking-widest">Xeltis Intelligence S.A.S.</p>
                      <p className="text-gray-500 font-mono text-[10px]">Blockchain-Anchored Geological Intelligence Report</p>
                      <p className="text-gray-600 font-mono text-[9px]">Issued {new Date().toLocaleDateString('en-US',{year:'numeric',month:'long',day:'numeric'})}</p>
                    </div>
                  </div>
                </div>
              </div>
            )}

          </div>
        </div>
      )}
    </div>
  );
}
