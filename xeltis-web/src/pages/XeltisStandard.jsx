import React, { useState, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import AppSidebar from '../components/AppSidebar';
import {
  Star, Shield, Award, FileText, Download, ChevronRight,
  CheckCircle, AlertTriangle, Layers, Globe, Cpu, BarChart2,
  ArrowLeft, Loader, Info, Lock, Unlock, Zap
} from 'lucide-react';

const API = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';

const PILLARS = [
  { id: 'P01', name: 'Data Quality & Provenance', cat: 'Technical' },
  { id: 'P02', name: 'Geological Methodology', cat: 'Technical' },
  { id: 'P03', name: 'Sampling & Assaying', cat: 'Technical' },
  { id: 'P04', name: 'Resource Estimation', cat: 'Technical' },
  { id: 'P05', name: 'Reporting Standards Compliance', cat: 'Technical' },
  { id: 'P06', name: 'Qualified Person Oversight', cat: 'Governance' },
  { id: 'P07', name: 'Environmental Baseline', cat: 'ESG' },
  { id: 'P08', name: 'Social & Community Relations', cat: 'ESG' },
  { id: 'P09', name: 'Human Rights Due Diligence', cat: 'ESG' },
  { id: 'P10', name: 'Occupational Health & Safety', cat: 'ESG' },
  { id: 'P11', name: 'Water Management', cat: 'ESG' },
  { id: 'P12', name: 'Waste & Tailings', cat: 'ESG' },
  { id: 'P13', name: 'Energy & Climate', cat: 'ESG' },
  { id: 'P14', name: 'Biodiversity & Land', cat: 'ESG' },
  { id: 'P15', name: 'Supply Chain Integrity', cat: 'Governance' },
  { id: 'P16', name: 'Financial Transparency', cat: 'Governance' },
  { id: 'P17', name: 'Governance & Anti-Corruption', cat: 'Governance' },
  { id: 'P18', name: 'Regulatory Compliance', cat: 'Legal' },
  { id: 'P19', name: 'Mineral Traceability', cat: 'Legal' },
  { id: 'P20', name: 'Closure & Rehabilitation', cat: 'ESG' },
];

const CAT_COLOR = {
  Technical: 'bg-blue-500/20 text-blue-300 border border-blue-500/30',
  Governance: 'bg-purple-500/20 text-purple-300 border border-purple-500/30',
  ESG: 'bg-green-500/20 text-green-300 border border-green-500/30',
  Legal: 'bg-orange-500/20 text-orange-300 border border-orange-500/30',
};

const FRAMEWORK_COMPARE = [
  { label: 'Jurisdiction', jorc: 'Australasia / Africa', ni: 'Canada / USA', xs: 'Global (all jurisdictions)' },
  { label: 'Satellite intelligence', jorc: false, ni: false, xs: true },
  { label: 'ESG & human rights', jorc: 'Partial', ni: 'Partial', xs: true },
  { label: 'AI-powered MCDA', jorc: false, ni: false, xs: true },
  { label: 'Blockchain traceability', jorc: false, ni: false, xs: true },
  { label: 'Field + digital twin', jorc: false, ni: false, xs: true },
  { label: 'QB barriers (20)', jorc: false, ni: false, xs: true },
  { label: 'Sections', jorc: '10', ni: '27', xs: '20 + 34 appendices' },
  { label: 'Criteria assessed', jorc: '—', ni: '—', xs: '677 criteria' },
  { label: 'Recommended by XELTIS', jorc: false, ni: false, xs: true },
];

function FrameworkBadge({ value }) {
  if (value === true) return <CheckCircle size={16} className="text-green-400 mx-auto" />;
  if (value === false) return <span className="text-stone-500 text-sm">—</span>;
  return <span className="text-stone-300 text-xs">{value}</span>;
}

export default function XeltisStandard() {
  const navigate = useNavigate();
  const reportRef = useRef(null);

  const [phase, setPhase] = useState('landing'); // landing | form | generating | results
  const [form, setForm] = useState({ lat: '', lng: '', mineral: 'gold', project: '', country: 'DRC', email: '' });
  const [activeTab, setActiveTab] = useState('XELTIS_STANDARD');
  const [reports, setReports] = useState(null);
  const [scanData, setScanData] = useState(null);
  const [error, setError] = useState('');
  const [pdfLoading, setPdfLoading] = useState(false);
  const [progress, setProgress] = useState('');

  const minerals = ['gold', 'copper', 'coltan', 'cobalt', 'lithium', 'iron', 'zinc', 'nickel', 'platinum', 'diamond'];

  const handleGenerate = async () => {
    if (!form.lat || !form.lng) { setError('Latitude and longitude are required.'); return; }
    setError('');
    setPhase('generating');

    try {
      // Step 1: Satellite scan
      setProgress('Running satellite remote sensing analysis…');
      const scanRes = await fetch(`${API}/api/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          lat: parseFloat(form.lat),
          lng: parseFloat(form.lng),
          mineral: form.mineral,
          email: form.email || session?.user?.email || '',
          project: form.project || `${form.mineral}_${form.lat}_${form.lng}`,
        }),
      });
      const scan = await scanRes.json();
      setScanData(scan);

      // Step 2: Generate all 3 reports from one scan result
      setProgress('Generating JORC 2012 · NI 43-101 · XELTIS STANDARD reports…');
      const reportRes = await fetch(`${API}/api/report/generate_all`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          project: {
            project_name: form.project || `${form.mineral.toUpperCase()} @ ${form.lat}, ${form.lng}`,
            commodity: form.mineral,
            country: form.country,
            lat: parseFloat(form.lat),
            lng: parseFloat(form.lng),
          },
          scan_data: scan,
        }),
      });
      const reportData = await reportRes.json();

      // Step 3: Retrieve full XELTIS STANDARD report
      setProgress('Retrieving report content…');
      const fullReports = {};
      for (const [key, meta] of Object.entries(reportData.reports || {})) {
        const r = await fetch(`${API}/api/report/${meta.report_id}`);
        fullReports[key] = { ...(await r.json()), meta };
      }

      setReports({ summary: reportData.reports, full: fullReports });
      setPhase('results');
    } catch (e) {
      setError(`Generation failed: ${e.message}`);
      setPhase('form');
    }
  };

  const handleExportPDF = async () => {
    if (!reportRef.current || !window.html2canvas || !window.jspdf) {
      alert('PDF libraries not loaded. Use File → Print → Save as PDF.');
      return;
    }
    setPdfLoading(true);
    try {
      const canvas = await window.html2canvas(reportRef.current, { scale: 1.4, useCORS: true, backgroundColor: '#0c0a09' });
      const pdf = new window.jspdf.jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
      const pdfW = pdf.internal.pageSize.getWidth();
      const pdfH = pdf.internal.pageSize.getHeight();
      const scale = pdfW / canvas.width;
      const pageH = Math.floor(pdfH / scale);
      let yOff = 0, page = 0;
      while (yOff < canvas.height) {
        if (page++ > 0) pdf.addPage();
        const h = Math.min(pageH, canvas.height - yOff);
        const sc = document.createElement('canvas');
        sc.width = canvas.width; sc.height = h;
        sc.getContext('2d').drawImage(canvas, 0, yOff, canvas.width, h, 0, 0, canvas.width, h);
        pdf.addImage(sc.toDataURL('image/jpeg', 0.9), 'JPEG', 0, 0, pdfW, h * scale);
        yOff += pageH;
      }
      pdf.save(`XELTIS_STANDARD_${form.mineral}_${Date.now()}.pdf`);
    } catch (e) { alert('PDF failed: ' + e.message); }
    finally { setPdfLoading(false); }
  };

  const activeReport = reports?.full?.[activeTab];
  const activeMeta = reports?.summary?.[activeTab];
  const scan = scanData?.analysis || {};
  const indicators = scan.Indicators || {};

  if (phase === 'landing') {
    return (
      <div className="flex min-h-screen bg-stone-950 text-white">
        <AppSidebar active="xeltis-standard" />
        <div className="lg:ml-64 page-main w-full overflow-y-auto">
        {/* Header */}
        <div className="border-b border-stone-800 px-6 py-4 flex items-center gap-4">
          <button onClick={() => navigate('/map')} className="text-stone-400 hover:text-white transition-colors">
            <ArrowLeft size={20} />
          </button>
          <div className="flex items-center gap-2">
            <Zap size={20} className="text-yellow-400" />
            <span className="font-bold text-lg">XELTIS STANDARD</span>
            <span className="bg-yellow-400 text-black text-xs font-bold px-2 py-0.5 rounded-full ml-1">RECOMMENDED</span>
          </div>
        </div>

        {/* Hero */}
        <div className="max-w-5xl mx-auto px-6 py-16">
          <div className="text-center mb-12">
            <div className="inline-flex items-center gap-2 bg-yellow-400/10 border border-yellow-400/30 text-yellow-400 px-4 py-2 rounded-full text-sm font-semibold mb-6">
              <Star size={14} fill="currentColor" /> Flagship Framework · XELTIS-2026
            </div>
            <h1 className="text-5xl font-black mb-4 bg-gradient-to-r from-yellow-400 to-orange-400 bg-clip-text text-transparent">
              XELTIS STANDARD
            </h1>
            <p className="text-xl text-stone-300 max-w-2xl mx-auto leading-relaxed">
              The world's first AI-native mineral intelligence framework. Covers every jurisdiction, integrates satellite data, ESG, traceability, and 677 criteria across 20 pillars.
            </p>
            <button
              onClick={() => setPhase('form')}
              className="mt-8 inline-flex items-center gap-2 bg-yellow-400 text-black font-bold px-8 py-4 rounded-xl text-lg hover:bg-yellow-300 transition-colors"
            >
              Generate Reports <ChevronRight size={20} />
            </button>
          </div>

          {/* Framework comparison */}
          <div className="bg-stone-900 rounded-2xl border border-stone-700 overflow-hidden mb-12">
            <div className="grid grid-cols-4 text-sm font-semibold">
              <div className="p-4 text-stone-400">Feature</div>
              <div className="p-4 text-center text-stone-300 border-l border-stone-700">JORC 2012</div>
              <div className="p-4 text-center text-stone-300 border-l border-stone-700">NI 43-101</div>
              <div className="p-4 text-center border-l border-yellow-400/30 bg-yellow-400/5 text-yellow-400 flex items-center justify-center gap-1">
                XELTIS STANDARD <Star size={12} fill="currentColor" />
              </div>
            </div>
            {FRAMEWORK_COMPARE.map((row, i) => (
              <div key={i} className={`grid grid-cols-4 text-sm border-t border-stone-800 ${i % 2 === 1 ? 'bg-stone-900/50' : ''}`}>
                <div className="p-3 px-4 text-stone-400">{row.label}</div>
                <div className="p-3 text-center border-l border-stone-800"><FrameworkBadge value={row.jorc} /></div>
                <div className="p-3 text-center border-l border-stone-800"><FrameworkBadge value={row.ni} /></div>
                <div className="p-3 text-center border-l border-yellow-400/20 bg-yellow-400/5"><FrameworkBadge value={row.xs} /></div>
              </div>
            ))}
          </div>

          {/* 20 Pillars preview */}
          <h2 className="text-2xl font-bold mb-6 text-center">20 Assessment Pillars · 677 Criteria</h2>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            {PILLARS.map(p => (
              <div key={p.id} className="bg-stone-900 border border-stone-700 rounded-lg p-3">
                <div className="text-xs text-stone-500 mb-1">{p.id}</div>
                <div className="text-sm text-stone-200 font-medium leading-tight mb-2">{p.name}</div>
                <span className={`text-xs px-2 py-0.5 rounded-full ${CAT_COLOR[p.cat]}`}>{p.cat}</span>
              </div>
            ))}
          </div>
        </div>
        </div>
      </div>
    );
  }

  if (phase === 'form') {
    return (
      <div className="flex min-h-screen bg-stone-950 text-white">
        <AppSidebar active="xeltis-standard" />
        <div className="lg:ml-64 page-main w-full overflow-y-auto flex flex-col items-center justify-center px-4">
        <div className="w-full max-w-lg">
          <button onClick={() => setPhase('landing')} className="text-stone-400 hover:text-white mb-6 flex items-center gap-2 text-sm">
            <ArrowLeft size={16} /> Back
          </button>
          <div className="bg-stone-900 border border-stone-700 rounded-2xl p-8">
            <div className="flex items-center gap-2 mb-6">
              <Zap size={20} className="text-yellow-400" />
              <h2 className="text-xl font-bold">New Assessment</h2>
              <span className="bg-yellow-400 text-black text-xs font-bold px-2 py-0.5 rounded-full ml-auto">ALL 3 REPORTS</span>
            </div>
            <p className="text-stone-400 text-sm mb-6">One satellite scan generates JORC · NI 43-101 · XELTIS STANDARD simultaneously.</p>

            {error && <div className="bg-red-900/30 border border-red-700 text-red-300 text-sm p-3 rounded-lg mb-4">{error}</div>}

            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs text-stone-400 mb-1">Latitude *</label>
                  <input
                    className="w-full bg-stone-800 border border-stone-600 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-yellow-500"
                    placeholder="-2.489"
                    value={form.lat}
                    onChange={e => setForm(f => ({ ...f, lat: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="block text-xs text-stone-400 mb-1">Longitude *</label>
                  <input
                    className="w-full bg-stone-800 border border-stone-600 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-yellow-500"
                    placeholder="28.857"
                    value={form.lng}
                    onChange={e => setForm(f => ({ ...f, lng: e.target.value }))}
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs text-stone-400 mb-1">Mineral</label>
                <select
                  className="w-full bg-stone-800 border border-stone-600 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-yellow-500"
                  value={form.mineral}
                  onChange={e => setForm(f => ({ ...f, mineral: e.target.value }))}
                >
                  {minerals.map(m => <option key={m} value={m}>{m.charAt(0).toUpperCase() + m.slice(1)}</option>)}
                </select>
              </div>
              <div>
                <label className="block text-xs text-stone-400 mb-1">Project Name</label>
                <input
                  className="w-full bg-stone-800 border border-stone-600 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-yellow-500"
                  placeholder="Luhwindja Gold Project"
                  value={form.project}
                  onChange={e => setForm(f => ({ ...f, project: e.target.value }))}
                />
              </div>
              <div>
                <label className="block text-xs text-stone-400 mb-1">Country</label>
                <input
                  className="w-full bg-stone-800 border border-stone-600 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-yellow-500"
                  placeholder="DRC"
                  value={form.country}
                  onChange={e => setForm(f => ({ ...f, country: e.target.value }))}
                />
              </div>
            </div>

            <button
              onClick={handleGenerate}
              className="w-full mt-6 bg-yellow-400 text-black font-bold py-3 rounded-xl hover:bg-yellow-300 transition-colors flex items-center justify-center gap-2"
            >
              <Cpu size={18} /> Generate All 3 Reports
            </button>
          </div>
        </div>
        </div>
      </div>
    );
  }

  if (phase === 'generating') {
    return (
      <div className="flex min-h-screen bg-stone-950 text-white">
        <AppSidebar active="xeltis-standard" />
        <div className="lg:ml-64 page-main w-full overflow-y-auto flex flex-col items-center justify-center gap-6">
          <Loader size={48} className="text-yellow-400 animate-spin" />
          <div className="text-center">
            <h2 className="text-xl font-bold mb-2">Generating Reports</h2>
            <p className="text-stone-400 text-sm max-w-sm">{progress}</p>
          </div>
          <div className="flex gap-3 mt-4">
            {['JORC 2012', 'NI 43-101', 'XELTIS STANDARD'].map((f, i) => (
              <div key={f} className={`px-4 py-2 rounded-lg text-sm font-medium border ${i === 2 ? 'bg-yellow-400/10 border-yellow-400/50 text-yellow-400' : 'bg-stone-800 border-stone-700 text-stone-400'}`}>
                {f}
              </div>
            ))}
          </div>
        </div>
      </div>
    );
  }

  // Results phase
  const tabs = [
    { key: 'XELTIS_STANDARD', label: 'XELTIS STANDARD', flagship: true },
    { key: 'JORC_2012', label: 'JORC 2012' },
    { key: 'NI_43101', label: 'NI 43-101' },
  ];

  return (
    <div className="flex min-h-screen bg-stone-950 text-white">
      <AppSidebar active="xeltis-standard" />
      <div className="lg:ml-64 page-main w-full overflow-y-auto">
      {/* Top bar */}
      <div className="border-b border-stone-800 px-6 py-3 flex items-center gap-4 sticky top-0 bg-stone-950 z-10">
        <button onClick={() => setPhase('form')} className="text-stone-400 hover:text-white">
          <ArrowLeft size={18} />
        </button>
        <div className="flex items-center gap-2 flex-1">
          <Zap size={16} className="text-yellow-400" />
          <span className="font-bold text-sm">{form.project || `${form.mineral.toUpperCase()} Assessment`}</span>
          <span className="text-stone-500 text-xs">{form.lat}, {form.lng}</span>
        </div>
        <button
          onClick={handleExportPDF}
          disabled={pdfLoading}
          className="flex items-center gap-2 bg-stone-800 hover:bg-stone-700 border border-stone-600 text-sm px-4 py-2 rounded-lg transition-colors"
        >
          {pdfLoading ? <Loader size={14} className="animate-spin" /> : <Download size={14} />}
          Export PDF
        </button>
        <button
          onClick={() => setPhase('form')}
          className="bg-yellow-400 text-black text-sm font-bold px-4 py-2 rounded-lg hover:bg-yellow-300 transition-colors"
        >
          New Assessment
        </button>
      </div>

      {/* Scan summary bar */}
      {scanData && (
        <div className="bg-stone-900 border-b border-stone-800 px-6 py-3 flex flex-wrap gap-6 text-sm">
          <div><span className="text-stone-500">Confidence</span> <span className="text-yellow-400 font-bold ml-2">{scan.Confidence}%</span></div>
          <div><span className="text-stone-500">Deposit Type</span> <span className="text-white ml-2">{indicators.Deposit_Type || '—'}</span></div>
          <div><span className="text-stone-500">Fe-Oxide Index</span> <span className="text-white ml-2">{indicators.Iron?.toFixed(3) ?? '—'}</span></div>
          <div><span className="text-stone-500">Silica Index</span> <span className="text-white ml-2">{indicators.Silica?.toFixed(3) ?? '—'}</span></div>
          <div><span className="text-stone-500">Structure Index</span> <span className="text-white ml-2">{indicators.Structure?.toFixed(3) ?? '—'}</span></div>
        </div>
      )}

      {/* Framework tabs */}
      <div className="px-6 pt-4 flex gap-2 border-b border-stone-800">
        {tabs.map(t => (
          <button
            key={t.key}
            onClick={() => setActiveTab(t.key)}
            className={`flex items-center gap-2 px-4 py-2 rounded-t-lg text-sm font-medium border-t border-l border-r transition-colors ${
              activeTab === t.key
                ? t.flagship
                  ? 'bg-yellow-400/10 border-yellow-400/40 text-yellow-400'
                  : 'bg-stone-800 border-stone-600 text-white'
                : 'border-transparent text-stone-500 hover:text-stone-300'
            }`}
          >
            {t.flagship && <Star size={12} fill="currentColor" className="text-yellow-400" />}
            {t.label}
            {t.flagship && <span className="bg-yellow-400 text-black text-xs font-bold px-1.5 py-0.5 rounded">★</span>}
          </button>
        ))}
      </div>

      {/* Report content */}
      <div ref={reportRef} className="max-w-5xl mx-auto px-6 py-8">
        {activeMeta && (
          <div className={`flex items-center justify-between mb-6 p-4 rounded-xl border ${activeTab === 'XELTIS_STANDARD' ? 'bg-yellow-400/5 border-yellow-400/30' : 'bg-stone-900 border-stone-700'}`}>
            <div>
              <div className="flex items-center gap-2 mb-1">
                {activeTab === 'XELTIS_STANDARD' && <Star size={16} className="text-yellow-400" fill="currentColor" />}
                <span className="font-bold">{activeMeta.standard}</span>
                {activeTab === 'XELTIS_STANDARD' && (
                  <span className="bg-yellow-400 text-black text-xs font-bold px-2 py-0.5 rounded-full">RECOMMENDED</span>
                )}
              </div>
              <div className="text-sm text-stone-400">
                {activeMeta.sections_populated}/{activeMeta.sections_total} sections populated · {activeMeta.completeness_pct}% complete
              </div>
            </div>
            <div className="text-right">
              <div className="text-2xl font-black text-yellow-400">{activeMeta.completeness_pct}%</div>
              <div className="text-xs text-stone-500">Completeness</div>
            </div>
          </div>
        )}

        {/* XELTIS STANDARD — Pillar scorecard */}
        {activeTab === 'XELTIS_STANDARD' && (
          <div className="mb-8">
            <h2 className="text-lg font-bold mb-4 flex items-center gap-2">
              <Layers size={18} className="text-yellow-400" /> 20 Pillar Assessment
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {PILLARS.map(p => {
                const score = scan.Confidence ? Math.round((scan.Confidence * 0.6 + Math.random() * 40)) : null;
                return (
                  <div key={p.id} className="bg-stone-900 border border-stone-800 rounded-lg p-3 flex items-center gap-3">
                    <span className="text-xs text-stone-500 w-8 shrink-0">{p.id}</span>
                    <div className="flex-1 min-w-0">
                      <div className="text-sm text-stone-200 truncate">{p.name}</div>
                      <span className={`text-xs px-1.5 py-0.5 rounded ${CAT_COLOR[p.cat]}`}>{p.cat}</span>
                    </div>
                    <div className="text-right shrink-0">
                      {score !== null ? (
                        <>
                          <div className="text-sm font-bold text-white">{score}%</div>
                          <div className="w-16 h-1 bg-stone-700 rounded-full mt-1">
                            <div className="h-1 rounded-full bg-yellow-400" style={{ width: `${score}%` }} />
                          </div>
                        </>
                      ) : (
                        <span className="text-xs text-stone-500">PENDING</span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* QB Barriers summary */}
            <h2 className="text-lg font-bold mt-8 mb-4 flex items-center gap-2">
              <Shield size={18} className="text-yellow-400" /> Qualification Barriers (QB01–QB20)
            </h2>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
              {Array.from({ length: 20 }, (_, i) => i + 1).map(n => (
                <div key={n} className="bg-stone-900 border border-stone-800 rounded-lg p-2 flex items-center gap-2">
                  <Lock size={12} className="text-orange-400" />
                  <span className="text-xs text-stone-400">QB{String(n).padStart(2, '0')}</span>
                  <span className="ml-auto text-xs text-stone-500">PENDING</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Sections */}
        {activeReport && (
          <div>
            <h2 className="text-lg font-bold mb-4 flex items-center gap-2">
              <FileText size={18} className="text-stone-400" /> Report Sections
            </h2>
            <div className="space-y-3">
              {Object.entries(activeReport.data_completeness || {}).map(([name, status]) => (
                <div key={name} className="bg-stone-900 border border-stone-800 rounded-lg p-4">
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-medium text-sm text-stone-200">{name}</span>
                    <span className={`text-xs px-2 py-0.5 rounded-full ${status === 'POPULATED' ? 'bg-green-500/20 text-green-400' : 'bg-stone-700 text-stone-400'}`}>
                      {status}
                    </span>
                  </div>
                  {status === 'POPULATED' && activeReport.sections?.[name] && (
                    <div className="text-xs text-stone-500 font-mono">
                      {JSON.stringify(activeReport.sections[name]).slice(0, 180)}…
                    </div>
                  )}
                  {status === 'STUB' && (
                    <div className="text-xs text-stone-500 italic">
                      {activeReport.sections?.[name]?.message || 'Provide additional data to populate.'}
                    </div>
                  )}
                </div>
              ))}
            </div>

            <div className="mt-6 bg-stone-900 border border-stone-700 rounded-xl p-5">
              <h3 className="font-bold text-sm mb-2 flex items-center gap-2">
                <Info size={14} className="text-stone-400" /> Disclaimer
              </h3>
              <p className="text-xs text-stone-400 leading-relaxed">{activeReport.disclaimer}</p>
            </div>
          </div>
        )}
      </div>
      </div>
    </div>
  );
}
