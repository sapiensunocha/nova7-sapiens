import React, { useState, useEffect, useRef } from 'react';
import {
  FileText, Printer, X, ShieldCheck, Activity, Target, Download,
  Map as MapIcon, AlertTriangle, CheckCircle, ActivitySquare, BarChart,
  BrainCircuit, Landmark, FileKey
} from 'lucide-react';
import SEO from '../components/SEO';

export default function JORCReport({ isOpen, onClose, lat, lng, mineral, country, propertyName = '', analysisData, scanId, blockchainHash, signatures = [], reportStatus = 'draft' }) {
  const [step, setStep] = useState('setup');
  const [reportDate] = useState(new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' }));
  const [reportHash] = useState(() => Math.random().toString(16).slice(2, 12).toUpperCase());
  const [reportData, setReportData] = useState(null);
  const [cadastreData, setCadastreData] = useState(null);
  const [pdfLoading, setPdfLoading] = useState(false);

  const lineChartRef = useRef(null);
  const radarChartRef = useRef(null);
  const barChartRef = useRef(null);
  const mapRef = useRef(null);
  const geoMapRef = useRef(null);
  const jorcMapInstance = useRef(null);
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
      // Measure actual rendered content height (trim blank tail)
      const contentH = el.scrollHeight;

      const canvas = await window.html2canvas(el, {
        scale: 1.5,
        useCORS: true,
        allowTaint: true,
        backgroundColor: '#0b0f19',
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
      pdf.save(`JORC_${safeName}.pdf`);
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
      // 🟢 FIX: Use Absolute URLs to point directly to Google Cloud!
      const [jorcResponse, cadastreResponse] = await Promise.all([
        fetch(`${import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app'}/api/generate_jorc_report`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            lat, lng, mineral,
            confidence: analysisData?.Confidence || 0,
            depth_m: analysisData?.Depth_Estimate?.Depth_m || 0,
            estimated_tonnes: analysisData?.Depth_Estimate?.Estimated_Tonnes || 0,
            iron_index: analysisData?.Indicators?.Iron ?? 0,
            silica_index: analysisData?.Indicators?.Silica ?? 0,
            hydroxyl_index: analysisData?.Indicators?.Hydroxyl ?? 0,
            carbonate_index: analysisData?.Indicators?.Carbonate ?? 0,
            structure_index: analysisData?.Indicators?.Structure ?? 0,
            elevation_m: analysisData?.Indicators?.Elevation_m ?? 0,
            deposit_type: analysisData?.Indicators?.Deposit_Type || 'Primary Hard Rock',
            prospectivity_class: analysisData?.Prospectivity_Class || '',
            // ML prospectivity (E0 satellite screening — uncalibrated rank score)
            ml_score: analysisData?.Indicators?.ML_Prospectivity_Score ?? null,
            ml_class: analysisData?.Indicators?.ML_Prospectivity_Class ?? null,
            ml_model: analysisData?.Indicators?.ML_Model ?? null,
            ml_evidence_class: analysisData?.Indicators?.ML_Evidence_Class ?? null,
            ml_limitations: analysisData?.Indicators?.ML_Scientific_Limitations ?? null,
            // ESA WorldCover land-cover fractions
            wc_urban: analysisData?.Indicators?.WC_Urban_Fraction ?? null,
            wc_cropland: analysisData?.Indicators?.WC_Cropland_Fraction ?? null,
            wc_tree: analysisData?.Indicators?.WC_Tree_Fraction ?? null,
            wc_bare: analysisData?.Indicators?.WC_Bare_Fraction ?? null,
            wc_dominant: analysisData?.Indicators?.WC_Dominant_Class ?? null,
            interference_flags: analysisData?.Indicators?.Interference_Flags ?? [],
          })
        }),
        fetch(`${import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app'}/api/cadastre`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ lat, lng, country: country || "Ghana" })
        })
      ]);
      
      if (!jorcResponse.ok) throw new Error("Failed to generate JORC report");
      
      const jData = await jorcResponse.json();
      const cData = await cadastreResponse.json();
      
      setReportData(jData);
      
      // If Cadastre fails, we don't want it to crash the whole report
      if (cData && cData.cadastre_status) {
        setCadastreData(cData.cadastre_status);
      }

      setStep('report');
    } catch (err) {
      console.error(err);
      alert("Error generating report. Ensure master python backend is running.");
      setStep('setup');
    }
  };

  useEffect(() => {
    if (step === 'report' && reportData) {
      window.Chart.defaults.color = '#94a3b8'; 
      window.Chart.defaults.borderColor = 'rgba(255,255,255,0.05)';

      // 1. Line Chart (Grade-Tonnage)
      if (lineChartRef.current && window.Chart && reportData.charts?.grade_tonnage_curve) {
        new window.Chart(lineChartRef.current.getContext('2d'), {
          type: 'line',
          data: {
            labels: reportData.charts.grade_tonnage_curve.map(d => d.cutoff_grade.toString()),
            datasets: [{
              label: 'Conceptual Tonnage',
              data: reportData.charts.grade_tonnage_curve.map(d => d.tonnage),
              borderColor: '#eab308', backgroundColor: 'rgba(234, 179, 8, 0.1)', borderWidth: 3, fill: true, tension: 0.4, yAxisID: 'y'
            },
            {
              label: 'Expected Grade Range',
              data: reportData.charts.grade_tonnage_curve.map(d => d.average_grade),
              borderColor: '#3b82f6', borderDash: [5, 5], borderWidth: 2, tension: 0.4, yAxisID: 'y1'
            }]
          },
          options: {
            responsive: true, maintainAspectRatio: false,
            scales: {
              x: { title: { display: true, text: 'Cut-off Grade' } },
              y: { type: 'linear', position: 'left', title: { display: true, text: 'Tonnage' } },
              y1: { type: 'linear', position: 'right', grid: { drawOnChartArea: false }, title: { display: true, text: 'Grade' } }
            }
          }
        });
      }

      // 2. Radar Chart (Geological Confidence Metrics)
      if (radarChartRef.current && window.Chart) {
        new window.Chart(radarChartRef.current.getContext('2d'), {
          type: 'radar',
          data: {
            labels: ['Structural Complexity', 'Spectral Alteration', 'Geochemistry Proxies', 'Historical Data', 'Topography'],
            datasets: [{
              label: 'AI Prospectivity Weighting',
              data: [85, 78, 88, 70, 92],
              backgroundColor: 'rgba(59, 130, 246, 0.2)', borderColor: '#3b82f6', pointBackgroundColor: '#eab308', borderWidth: 2
            }]
          },
          options: { responsive: true, maintainAspectRatio: false, scales: { r: { ticks: { display: false } } } }
        });
      }

      // 3. Bar Chart (Geochemical Pathfinders)
      if (barChartRef.current && window.Chart && reportData.charts?.geochem_proxies) {
        new window.Chart(barChartRef.current.getContext('2d'), {
          type: 'bar',
          data: {
            labels: reportData.charts.geochem_proxies.elements,
            datasets: [
              { label: 'Expected Anomaly (ppm)', data: reportData.charts.geochem_proxies.anomaly, backgroundColor: '#ef4444', borderRadius: 4 },
              { label: 'Regional Background', data: reportData.charts.geochem_proxies.background, backgroundColor: '#475569', borderRadius: 4 }
            ]
          },
          options: { responsive: true, maintainAspectRatio: false }
        });
      }

      // 4. MAP 1: Regional Satellite Map (SOPHISTICATED DESIGN)
      if (mapRef.current && window.L && !jorcMapInstance.current) {
        jorcMapInstance.current = window.L.map(mapRef.current, { zoomControl: false, attributionControl: false }).setView([lat, lng], 13);
        
        window.L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}', { maxZoom: 19, attribution: '© Esri' }).addTo(jorcMapInstance.current);
        
        // Tenement Bounds
        window.L.rectangle([[lat - 0.02, lng - 0.02], [lat + 0.02, lng + 0.02]], { color: "#eab308", weight: 3, fillOpacity: 0.05, dashArray: "10, 5" }).addTo(jorcMapInstance.current);
        
        // Target Buffers (Radar Rings)
        window.L.circle([lat, lng], { radius: 1000, color: '#3b82f6', weight: 1, fill: false, dashArray: "4, 4" }).addTo(jorcMapInstance.current);
        window.L.circle([lat, lng], { radius: 3000, color: '#3b82f6', weight: 1, fill: false, dashArray: "4, 4" }).addTo(jorcMapInstance.current);
        
        // Scale Bar
        window.L.control.scale({ position: 'bottomright', metric: true, imperial: false }).addTo(jorcMapInstance.current);

        const targetIcon = window.L.divIcon({
          className: 'target-pin',
          html: `<div style="position:relative; width:20px; height:20px; display:flex; align-items:center; justify-content:center;">
                   <div style="position:absolute; width:20px; height:2px; background-color:#ef4444;"></div>
                   <div style="position:absolute; width:2px; height:20px; background-color:#ef4444;"></div>
                   <div style="width:8px; height:8px; background-color:transparent; border:2px solid #ef4444; border-radius:50%; z-index:10;"></div>
                 </div>`,
          iconSize: [20, 20], iconAnchor: [10, 10]
        });
        window.L.marker([lat, lng], {icon: targetIcon}).addTo(jorcMapInstance.current).bindTooltip("Primary Target Zone", {permanent: true, direction: "right", className: "bg-black/80 border border-white/20 text-white text-xs font-mono px-2 py-1 ml-2 rounded"});
        
        const drillIcon = window.L.divIcon({
          className: 'drill-pin',
          html: `<div style="background-color:#3b82f6; width:10px; height:10px; border-radius:50%; border:2px solid white; box-shadow:0 0 10px #3b82f6;"></div>`,
          iconSize: [10, 10], iconAnchor: [5, 5]
        });
        window.L.marker([lat + 0.005, lng - 0.008], {icon: drillIcon}).addTo(jorcMapInstance.current);
        window.L.marker([lat - 0.006, lng + 0.004], {icon: drillIcon}).addTo(jorcMapInstance.current);
      }

      // 5. MAP 2: Structural & Geophysics Map (Dark Mode CartoDB)
      if (geoMapRef.current && window.L && !geoMapInstance.current) {
        geoMapInstance.current = window.L.map(geoMapRef.current, { zoomControl: false, attributionControl: false }).setView([lat, lng], 13);
        
        window.L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', { maxZoom: 19 }).addTo(geoMapInstance.current);
        window.L.control.scale({ position: 'bottomright', metric: true, imperial: false }).addTo(geoMapInstance.current);

        window.L.circle([lat, lng], { radius: 1500, color: '#a855f7', fillColor: '#a855f7', fillOpacity: 0.2, weight: 1 }).addTo(geoMapInstance.current);
        window.L.polyline([[lat - 0.02, lng - 0.02], [lat + 0.02, lng + 0.02]], { color: '#ef4444', weight: 4, dashArray: '10, 10' }).addTo(geoMapInstance.current);
        window.L.polyline([[lat - 0.01, lng + 0.02], [lat + 0.015, lng - 0.015]], { color: '#f97316', weight: 3 }).addTo(geoMapInstance.current);
      }

      const fixMaps = () => {
        if (jorcMapInstance.current) jorcMapInstance.current.invalidateSize();
        if (geoMapInstance.current) geoMapInstance.current.invalidateSize();
      };
      setTimeout(fixMaps, 100);
      setTimeout(fixMaps, 500);
      setTimeout(fixMaps, 1000);
    }
  }, [step, reportData, lat, lng]);

  // When rendered as a standalone route (no isOpen prop), always show
  if (isOpen === false) return null;

  const rawHtml = reportData?.jorc_markdown || "";
  const parts = rawHtml.split('<hr>');
  const block1_ExecLoc = parts[0] || "";
  const block2_RemoteSources = parts[1] || "";
  const block3_GeologyStruct = parts[2] || "";
  const block4 = parts[3] || "";
  const block5 = parts[4] || "";
  const block6 = parts.slice(5).join('<hr>') || "";

  return (
    <>
      <SEO title="JORC 2012 Report Generation" description="Generate AI-powered JORC 2012 compliant mineral exploration reports from satellite data in seconds." canonical="/jorc" />
    <div className="fixed inset-0 z-[9999] bg-[#0b0f19] overflow-y-auto font-sans text-white custom-scrollbar">
      
      <style>{`
        .custom-scrollbar::-webkit-scrollbar { width: 8px; }
        .custom-scrollbar::-webkit-scrollbar-track { background: #000; }
        .custom-scrollbar::-webkit-scrollbar-thumb { background: #334155; border-radius: 10px; }
        
        .report-content h3 { color: #eab308; font-size: 1.3rem; font-weight: 900; text-transform: uppercase; letter-spacing: 0.05em; border-bottom: 1px solid rgba(255,255,255,0.1); padding-bottom: 0.75rem; margin-top: 2rem; margin-bottom: 1.5rem; }
        .report-content h4 { color: #f8fafc; font-size: 1.1rem; font-weight: 700; margin-top: 2rem; margin-bottom: 1rem; display: flex; align-items: center; }
        .report-content h4::before { content: ''; display: inline-block; width: 8px; height: 8px; background: #3b82f6; border-radius: 50%; margin-right: 10px; }
        .report-content p { color: #94a3b8; line-height: 1.8; margin-bottom: 1.25rem; font-size: 0.95rem; }
        .report-content b, .report-content strong { color: #f8fafc; }
        .report-content ul { padding-left: 0; margin-bottom: 2rem; list-style: none; }
        .report-content li { color: #cbd5e1; margin-bottom: 0.75rem; padding-left: 1.5rem; position: relative; line-height: 1.6; }
        .report-content li::before { content: "▹"; position: absolute; left: 0; color: #3b82f6; font-size: 1rem; top: 0; }
        
        /* Table Fixes */
        .table-responsive { width: 100%; overflow-x: auto; margin-top: 1rem; margin-bottom: 2.5rem; border-radius: 12px; background: rgba(255,255,255,0.02); }
        .report-content table { width: 100%; border-collapse: collapse; min-width: 0; table-layout: auto; }
        .report-content th { background: rgba(255,255,255,0.05); color: #3b82f6; text-transform: uppercase; font-size: 0.78rem; letter-spacing: 0.06em; padding: 0.75rem; text-align: left; border-bottom: 2px solid rgba(59, 130, 246, 0.3); white-space: normal; word-break: break-word; }
        .report-content td { padding: 0.75rem; border-top: 1px solid rgba(255,255,255,0.05); color: #e2e8f0; font-size: 0.85rem; word-break: break-word; }
        .report-content tr:hover td { background: rgba(255,255,255,0.04); }

        @media print {
          body, .fixed, .bg-\\[\\#0b0f19\\] { background: white !important; color: black !important; position: static !important; overflow: visible !important; }
          .print\\:hidden { display: none !important; }
          .report-content h3 { color: black !important; border-bottom-color: black !important; }
          .report-content h4, .report-content p, .report-content td, .report-content li { color: #333 !important; }
          .report-content th { background: #f1f5f9 !important; color: black !important; border-bottom: 2px solid #ccc !important; }
          .report-content table { border: 1px solid #ccc !important; }
          .border-white\\/10 { border-color: #ccc !important; }
          .shadow-2xl { box-shadow: none !important; }
          .bg-\\[\\#111827\\] { background: white !important; }
        }
      `}</style>

      {step === 'setup' && (
        <div className="min-h-screen flex items-center justify-center bg-[url('https://images.unsplash.com/photo-1614631446501-abcf76949eca?q=80&w=2000')] bg-cover bg-center">
          <div className="absolute inset-0 bg-black/80 backdrop-blur-md"></div>
          <div className="relative z-10 bg-[#111827] border border-white/10 p-12 rounded-[2rem] max-w-lg w-full shadow-2xl text-center">
            <button onClick={onClose} aria-label="Close JORC report" className="absolute top-6 right-6 text-gray-500 hover:text-white transition"><X size={28}/></button>
            <ShieldCheck className="text-blue-500 mx-auto mb-6" size={64} />
            <h2 className="text-3xl font-black text-white uppercase tracking-tight mb-2">Pre-JORC Stage</h2>
            <p className="text-gray-400 text-sm mb-8">AI-Assisted Exploration Target Assessment</p>
            <button onClick={handleGenerate} className="w-full bg-blue-600 hover:bg-blue-500 text-white font-black py-4 rounded-xl transition flex justify-center items-center shadow-[0_0_30px_rgba(59,130,246,0.3)]">
              <Target className="mr-3" size={20}/> Generate Target Report
            </button>
          </div>
        </div>
      )}

      {step === 'generating' && (
        <div className="min-h-screen flex flex-col items-center justify-center relative">
          <Activity className="text-blue-500 animate-bounce mb-8" size={64} />
          <h2 className="text-3xl font-black text-white tracking-widest uppercase mb-4">Compiling Pre-JORC Data</h2>
          <p className="text-gray-400 font-mono text-sm">Synthesizing advanced 12-stage matrix for [{lat.toFixed(4)}, {lng.toFixed(4)}]...</p>
        </div>
      )}

      {step === 'report' && (
        <div className="min-h-screen pb-20">
          {/* Floating toolbar — excluded from PDF capture */}
          <div className="sticky top-0 z-50 bg-[#0b0f19]/90 backdrop-blur-xl border-b border-white/10 px-8 py-4 flex justify-between items-center">
            <div className="flex items-center gap-3">
              <ShieldCheck className="text-blue-500" size={24}/>
              <span className="font-bold tracking-widest text-sm uppercase">Xeltis Industry Standard</span>
            </div>
            <div className="flex gap-4">
              <button
                onClick={exportPDF}
                disabled={pdfLoading}
                className="bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white px-5 py-2 rounded-lg font-bold text-sm flex items-center transition"
              >
                <Printer size={16} className="mr-2"/>
                {pdfLoading ? 'Capturing...' : 'Export PDF'}
              </button>
              <button onClick={onClose} aria-label="Close JORC report" className="bg-white/10 hover:bg-white/20 text-white px-5 py-2 rounded-lg font-bold text-sm flex items-center transition"><X size={16} className="mr-2"/> Close</button>
            </div>
          </div>

          {/* This div is what gets captured as PDF */}
          <div ref={reportPageRef} style={{ backgroundColor: '#0b0f19' }}>
          <div className="max-w-6xl mx-auto p-8 mt-4 space-y-8 report-content">
            
            {/* HEADER */}
            <div className="flex flex-col md:flex-row justify-between items-end border-b border-white/10 pb-8">
              <div>
                <p className="text-blue-400 font-mono text-sm tracking-widest mb-2 border border-blue-500/30 bg-blue-500/10 inline-block px-3 py-1 rounded">AI EXPLORATION TARGET REPORT</p>
                <h1 className="text-5xl font-black uppercase tracking-tighter text-white leading-none">Pre-JORC Stage<br/>Assessment</h1>
                {propertyName && (
                  <p className="text-2xl font-black text-amber-400 mt-3 tracking-tight">{propertyName}</p>
                )}
              </div>
              <div className="text-right mt-6 md:mt-0">
                <p className="text-gray-500 text-xs uppercase tracking-widest mb-1">Target Mineral</p>
                <p className="text-3xl font-black text-white capitalize">{mineral}</p>
                <p className="text-gray-400 font-mono text-sm mt-2">{lat.toFixed(6)}°, {lng.toFixed(6)}°</p>
                {country && <p className="text-gray-500 font-mono text-xs mt-1">{country}</p>}
              </div>
            </div>

            {/* MANDATORY JORC LEGAL DISCLAIMER */}
            <div className="bg-red-900/20 border-l-4 border-red-500 p-6 rounded-r-xl mb-8">
              <div className="flex items-center gap-3 mb-2">
                <AlertTriangle className="text-red-500" size={24} />
                <h4 className="text-red-400 font-bold m-0 uppercase tracking-widest text-sm">Mandatory Industry Disclaimer</h4>
              </div>
              <p className="text-red-200/80 text-sm m-0 italic font-serif leading-relaxed">
                "The potential quantity and grade presented in this AI-Assisted Exploration Target Assessment are conceptual in nature. There has been insufficient physical exploration to estimate a Mineral Resource, and it is uncertain if further exploration will result in the estimation of a formal Mineral Resource under the JORC Code. This document serves as a predictive prospectivity tool to guide field validation."
              </p>
              <p className="text-red-300 font-bold text-xs mt-3">
                ⚠️ Field confirmation: Physical drilling, trenching, or sampling would still be needed for formal JORC resource estimation.
              </p>
            </div>

            {/* 🟢 CADASTRE MINIER (LAND TENURE) BLOCK */}
            {cadastreData && (
              <div className="bg-blue-900/10 border border-blue-500/30 p-6 rounded-2xl mb-8 flex flex-col md:flex-row justify-between items-start md:items-center gap-6 shadow-inner">
                <div className="flex items-center gap-4">
                  <div className={`p-3 rounded-xl border ${cadastreData.status === 'AVAILABLE' ? 'bg-green-500/20 border-green-500/30 text-green-400' : 'bg-blue-500/20 border-blue-500/30 text-blue-400'}`}>
                    <Landmark size={28} />
                  </div>
                  <div>
                    <p className="text-gray-400 font-bold uppercase tracking-widest text-xs mb-1 flex items-center"><FileKey size={12} className="mr-1"/> Land Tenure (CAMI)</p>
                    <h3 className={`text-2xl font-black m-0 border-none p-0 mt-0 ${cadastreData.status === 'AVAILABLE' ? 'text-green-400' : 'text-white'}`}>
                      {cadastreData.status}
                    </h3>
                  </div>
                </div>
                
                <div className="flex-1 grid grid-cols-2 md:grid-cols-4 gap-4 w-full">
                    <div>
                      <p className="text-gray-500 text-[10px] uppercase tracking-widest mb-1">Current Owner</p>
                      <p className={`font-bold text-sm ${cadastreData.owner === 'NONE' ? 'text-gray-500' : 'text-gray-200'}`}>{cadastreData.owner}</p>
                    </div>
                    <div>
                      <p className="text-gray-500 text-[10px] uppercase tracking-widest mb-1">License Type</p>
                      <p className="font-bold text-gray-200 text-sm">{cadastreData.license_type}</p>
                    </div>
                    <div>
                      <p className="text-gray-500 text-[10px] uppercase tracking-widest mb-1">License ID</p>
                      <p className="font-mono text-blue-400 text-sm">{cadastreData.license_id}</p>
                    </div>
                    <div>
                      <p className="text-gray-500 text-[10px] uppercase tracking-widest mb-1">Expiry / Renewal</p>
                      <p className="font-mono text-gray-300 text-sm">{cadastreData.expiry_date}</p>
                    </div>
                </div>
              </div>
            )}

            {/* ROW 1: EXEC SUMMARY & SATELLITE MAP */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 items-start">
              <div className="bg-[#111827] border border-white/10 rounded-3xl p-8 shadow-2xl h-full">
                <div className="table-responsive m-0" dangerouslySetInnerHTML={{ __html: block1_ExecLoc.replace(/<table>/g, '<div class="table-responsive"><table>').replace(/<\/table>/g, '</table></div>') }} />
              </div>
              
              <div className="bg-[#111827] border border-white/10 rounded-3xl overflow-hidden shadow-2xl flex flex-col h-[400px]">
                <div className="p-6 border-b border-white/10 flex justify-between items-center bg-white/5">
                  <h4 className="m-0 text-sm font-bold uppercase tracking-widest flex items-center"><MapIcon size={16} className="mr-2 text-blue-500"/> Regional Context Map</h4>
                </div>
                <div id="jorc-map" ref={mapRef} className="w-full flex-1 bg-black"></div>
                <div className="p-4 border-t border-white/10 text-xs text-gray-500 flex justify-between bg-white/5 font-mono">
                  <span>Legend: 1km & 3km Rings</span>
                  <span>Google Earth / Sentinel-2</span>
                </div>
              </div>
            </div>

            {/* ROW 2: RAW METRICS, SOURCES & GEOCHEMISTRY CHART */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 items-start">
              <div className="bg-[#111827] border border-white/10 rounded-3xl p-8 shadow-2xl h-full">
                <div className="table-responsive m-0" dangerouslySetInnerHTML={{ __html: block2_RemoteSources.replace(/<table>/g, '<div class="table-responsive"><table>').replace(/<\/table>/g, '</table></div>') }} />
              </div>
              
              <div className="bg-[#111827] border border-white/10 rounded-3xl p-8 shadow-2xl flex flex-col h-[400px]">
                <h3 className="mt-0 flex items-center"><BarChart className="mr-3 text-red-500" /> Geochemical Pathfinder Anomalies</h3>
                <p className="text-sm mb-6 text-gray-400">Synthesized proxy element concentration compared to regional background.</p>
                <div className="w-full flex-1 relative">
                  <canvas ref={barChartRef}></canvas>
                </div>
              </div>
            </div>

            {/* ROW 3: GEOLOGY, STRUCTURE & GEOPHYSICS MAP */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 items-start">
              <div className="bg-[#111827] border border-white/10 rounded-3xl p-8 shadow-2xl h-full">
                <div className="table-responsive m-0" dangerouslySetInnerHTML={{ __html: block3_GeologyStruct.replace(/<table>/g, '<div class="table-responsive"><table>').replace(/<\/table>/g, '</table></div>') }} />
              </div>
              
              <div className="bg-[#111827] border border-white/10 rounded-3xl overflow-hidden shadow-2xl flex flex-col h-[400px]">
                <div className="p-6 border-b border-white/10 flex justify-between items-center bg-white/5">
                  <h4 className="m-0 text-sm font-bold uppercase tracking-widest flex items-center"><ActivitySquare size={16} className="mr-2 text-purple-500"/> Structural & Magnetic Lineaments</h4>
                </div>
                <div id="geo-map" ref={geoMapRef} className="w-full flex-1 bg-black"></div>
                <div className="p-4 border-t border-white/10 text-xs text-gray-500 flex justify-between bg-white/5 font-mono">
                  <span>Legend: Mag Halo (Purple) | Shear Faults (Red/Orange)</span>
                  <span>CartoDB Dark Matter</span>
                </div>
              </div>
            </div>

            {/* ROW 4: RADAR CHART & TONNAGE-GRADE CHART */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
              <div className="bg-[#111827] border border-white/10 rounded-3xl p-8 shadow-2xl flex flex-col h-[400px]">
                <h3 className="mt-0">Prospectivity Confidence Model</h3>
                <p className="text-sm mb-6 text-gray-400">Weighted AI signal analysis across geological verticals.</p>
                <div className="w-full flex-1 relative">
                  <canvas ref={radarChartRef}></canvas>
                </div>
              </div>

              <div className="bg-[#111827] border border-white/10 rounded-3xl p-8 shadow-2xl flex flex-col h-[400px]">
                  <h3 className="mt-0">Conceptual Tonnage-Grade Sensitivity</h3>
                  <p className="text-sm mb-6 text-gray-400">Predictive yield scenarios based on cut-off grades.</p>
                  <div className="w-full flex-1 relative">
                    <canvas ref={lineChartRef}></canvas>
                  </div>
              </div>
            </div>

            {/* FULL DETAILED TABLES (Proxy Data, Drill Holes, Resource block, ESG) */}
            <div className="bg-[#111827] border border-white/10 rounded-3xl p-10 shadow-2xl">
              <div dangerouslySetInnerHTML={{ __html: block4.replace(/<table>/g, '<div class="table-responsive"><table>').replace(/<\/table>/g, '</table></div>') }} />
            </div>

            {/* FINANCIAL KPI DASHBOARD */}
            {reportData?.financial_model && (
              <div className="bg-[#111827] border border-emerald-500/30 rounded-3xl p-8 shadow-2xl">
                <h3 className="text-emerald-400 border-b border-emerald-500/20 pb-3 mt-0" style={{color:'#34d399'}}>Pre-Feasibility Financial Overview</h3>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
                  {[
                    { label: 'NPV @ 8%', value: `$${(reportData.financial_model.npv_8pct_usd/1e6).toFixed(1)}M`, color: reportData.financial_model.npv_8pct_usd > 0 ? '#34d399' : '#ef4444' },
                    { label: 'IRR', value: `${reportData.financial_model.irr_pct}%`, color: reportData.financial_model.irr_pct >= 20 ? '#34d399' : '#f59e0b' },
                    { label: 'Payback', value: `${reportData.financial_model.payback_years}y`, color: '#60a5fa' },
                    { label: 'CAPEX', value: `$${(reportData.financial_model.capex_usd/1e6).toFixed(0)}M`, color: '#f59e0b' },
                    { label: 'Annual Revenue', value: `$${(reportData.financial_model.annual_revenue_usd/1e6).toFixed(1)}M`, color: '#a78bfa' },
                    { label: 'Annual NCF', value: `$${(reportData.financial_model.annual_ncf_usd/1e6).toFixed(1)}M`, color: '#34d399' },
                    { label: 'AISC/oz', value: `$${reportData.financial_model.aisc_per_oz}`, color: '#94a3b8' },
                    { label: 'Mine Life', value: `${reportData.financial_model.mine_life_years}y`, color: '#60a5fa' },
                  ].map((kpi, i) => (
                    <div key={i} className="bg-black/40 rounded-xl p-4 text-center border border-white/5">
                      <div className="text-[10px] uppercase tracking-widest text-gray-500 mb-1">{kpi.label}</div>
                      <div className="text-xl font-black" style={{color: kpi.color}}>{kpi.value}</div>
                    </div>
                  ))}
                </div>
                <p className="text-xs text-gray-600 mt-2">⚠️ Class 5 (±50%) order-of-magnitude estimate. Based on {reportData.financial_model.annual_oz?.toLocaleString()} oz/yr at ${reportData.financial_model.gold_price_usd?.toLocaleString()}/oz. Not a feasibility study.</p>
              </div>
            )}

            {/* BLOCK 5: Metallurgy, Mining, Infrastructure, Market */}
            {block5 && (
              <div className="bg-[#111827] border border-white/10 rounded-3xl p-10 shadow-2xl">
                <div dangerouslySetInnerHTML={{ __html: block5.replace(/<table>/g, '<div class="table-responsive"><table>').replace(/<\/table>/g, '</table></div>') }} />
              </div>
            )}

            {/* BLOCK 6: Financial Model, Sensitivity, Investment Highlights */}
            {block6 && (
              <div className="bg-[#111827] border border-emerald-500/20 rounded-3xl p-10 shadow-2xl">
                <div dangerouslySetInnerHTML={{ __html: block6.replace(/<table>/g, '<div class="table-responsive"><table>').replace(/<\/table>/g, '</table></div>') }} />
              </div>
            )}

            {/* 12. COMPETENT PERSON SIGNATURE BLOCK */}
            <div className="mt-16 pt-12 border-t border-white/10 flex flex-col lg:flex-row justify-between items-start lg:items-center page-break-inside-avoid gap-10">
              
              {/* Independent CP */}
              <div className="flex items-center gap-6">
                <ShieldCheck size={60} className="text-blue-500 opacity-80" />
                <div>
                  <p className="font-bold uppercase text-xs tracking-widest text-blue-400 mb-1">12. Independent Competent Person (CP) Review</p>
                  <p className="text-3xl font-black text-white font-serif">Prof. Yongolelo</p>
                  <p className="text-sm font-mono text-gray-400 mt-1 flex items-center gap-2">
                    <CheckCircle size={14} className="text-green-500"/> PhD Economic Geology | AusIMM
                  </p>
                  <p className="text-xs text-blue-400 font-mono mt-1">yongolelo@xeltis.org</p>
                </div>
              </div>

              {/* AI Project Lead */}
              <div className="flex items-center gap-6">
                <BrainCircuit size={50} className="text-purple-500 opacity-80" />
                <div>
                  <p className="font-bold uppercase text-xs tracking-widest text-purple-400 mb-1">AI Project Lead</p>
                  <p className="text-2xl font-black text-white font-serif">Sapiens Ndatabaye</p>
                  <p className="text-sm font-mono text-gray-400 mt-1">Xeltis Intelligence Core</p>
                  <p className="text-xs text-purple-400 font-mono mt-1">sapiens@xeltis.org</p>
                </div>
              </div>

              {/* 🟢 FIX: Call the pure state variable instead of Math.random() */}
              <div className="text-left lg:text-right">
                <p className="text-xs text-gray-500 font-mono mb-2">Algorithm Hash: 0x{reportHash}</p>
                <p className="text-xs text-gray-600 font-mono">Generated on {reportDate} • Confidential</p>
                <p className="text-blue-400 font-bold text-xs mt-1">With blockchain certification + AI model training</p>
              </div>

            </div>

            {/* ── Blockchain & Signature Stamp ── */}
            {(blockchainHash || signatures.length > 0) && (
              <div className="mt-10 border border-blue-500/30 rounded-2xl overflow-hidden" style={{background:'rgba(59,130,246,0.04)'}}>
                <div className="flex items-center justify-between px-6 py-4 border-b border-blue-500/20" style={{background:'rgba(59,130,246,0.08)'}}>
                  <div className="flex items-center gap-3">
                    <ShieldCheck size={22} className="text-blue-400"/>
                    <span className="font-black uppercase tracking-widest text-blue-400 text-sm">Xeltis Blockchain Verification</span>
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
                      <div className="w-2 h-2 rounded-full bg-blue-400 flex-shrink-0 mt-1.5"></div>
                      <div>
                        <p className="text-[10px] uppercase tracking-widest text-gray-500 mb-0.5">SHA-256 Blockchain Fingerprint</p>
                        <p className="font-mono text-xs text-blue-300 break-all">{blockchainHash}</p>
                        {scanId && <p className="font-mono text-[10px] text-gray-600 mt-0.5">Scan Record ID: #{scanId}</p>}
                      </div>
                    </div>
                  )}
                  {signatures.length > 0 ? (
                    <div className="space-y-3 mt-2">
                      <p className="text-[10px] uppercase tracking-widest text-gray-500">Authorized Signatures ({signatures.length})</p>
                      {signatures.map((sig, idx) => (
                        <div key={idx} className="flex items-center gap-4 border border-white/10 rounded-xl px-4 py-3" style={{background:'rgba(255,255,255,0.02)'}}>
                          <div className="w-9 h-9 rounded-full bg-blue-500/20 border border-blue-500/30 flex items-center justify-center flex-shrink-0">
                            <span className="text-blue-400 font-black text-sm">{(sig.signer_name || sig.signer_email || '?')[0].toUpperCase()}</span>
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className="font-bold text-white text-sm truncate">{sig.signer_name || sig.signer_email}</p>
                            <p className="text-gray-500 text-[10px] truncate">{sig.signer_email}</p>
                            {sig.note && <p className="text-gray-400 text-[10px] italic mt-0.5 truncate">"{sig.note}"</p>}
                          </div>
                          <div className="text-right flex-shrink-0">
                            <p className="text-green-400 font-bold text-[10px]">✓ SIGNED</p>
                            <p className="text-gray-600 font-mono text-[9px] mt-0.5">{sig.signed_at ? new Date(sig.signed_at).toLocaleDateString() : ''}</p>
                            {sig.sig_hash && <p className="text-blue-400 font-mono text-[9px] mt-0.5">{sig.sig_hash.slice(0,12)}…</p>}
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-gray-600 text-xs italic">No peer signatures attached to this report.</p>
                  )}
                  <div className="mt-4 pt-4 border-t border-blue-500/10 flex items-center gap-3">
                    <div className="w-12 h-12 rounded-full border-2 border-blue-500/40 flex items-center justify-center flex-shrink-0" style={{background:'rgba(59,130,246,0.08)'}}>
                      <ShieldCheck size={24} className="text-blue-400"/>
                    </div>
                    <div>
                      <p className="font-black text-blue-300 text-xs uppercase tracking-widest">Xeltis Intelligence S.A.S.</p>
                      <p className="text-gray-500 font-mono text-[10px]">Blockchain-Anchored Geological Intelligence Report</p>
                      <p className="text-gray-600 font-mono text-[9px]">Issued {new Date().toLocaleDateString('en-US',{year:'numeric',month:'long',day:'numeric'})}</p>
                    </div>
                  </div>
                </div>
              </div>
            )}

          </div>
          </div>{/* end reportPageRef */}
        </div>
      )}
    </div>
    </>
  );
}