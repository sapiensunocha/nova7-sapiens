import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Search, FileText, TrendingUp, Factory, Leaf, Globe,
  MapPin, Zap, BarChart3, Brain, Shield, Satellite,
} from 'lucide-react';

const OBJECTIVES = [
  { id: 'exploration', icon: Search, title: 'Mineral Exploration', desc: 'Screen prospects, map indicators' },
  { id: 'reporting', icon: FileText, title: 'Regulatory Reporting', desc: 'JORC / NI 43-101 compliance' },
  { id: 'investment', icon: TrendingUp, title: 'Investment Due Diligence', desc: 'Mining project risk assessment' },
  { id: 'operations', icon: Factory, title: 'Mine Operations', desc: 'Stockpile, digital twin, field work' },
  { id: 'responsibility', icon: Leaf, title: 'Responsible Mining', desc: 'Environmental & traceability' },
  { id: 'research', icon: Globe, title: 'Geoscience Research', desc: 'Spectral analysis & ML models' },
];

const WORKSPACE_MAP = {
  exploration: { icon: MapPin, label: 'Smart Grid Map', desc: 'Draw a polygon or enter coordinates to run a satellite mineral scan', href: '/map' },
  reporting: { icon: FileText, label: 'Assess & Report', desc: 'Generate JORC 2012 or NI 43-101 reports from your scan results', href: '/jorc' },
  investment: { icon: TrendingUp, label: 'Investment Portal', desc: 'Review project financials and mining investment opportunities', href: '/investment' },
  operations: { icon: Factory, label: 'Mine Operations', desc: 'Stockpile monitoring, digital twins and field intelligence', href: '/operations' },
  responsibility: { icon: Shield, label: 'Responsibility', desc: 'Carbon reporting, disaster response and evidence chain', href: '/carbon' },
  research: { icon: Brain, label: 'XELTIS AI', desc: 'Deep AI mineral intelligence and geological AI assistant', href: '/xeltis-ai' },
};

function StepWelcome({ onNext, onSkip }) {
  return (
    <div className="flex flex-col items-center text-center gap-6 py-4">
      <img
        src="/xeltis-logo.png"
        alt="XELTIS"
        className="h-10"
        onError={e => { e.currentTarget.style.display = 'none'; }}
      />
      <div>
        <h1 className="text-3xl font-bold text-white mb-2">Welcome to NOVA7</h1>
        <p className="text-gray-400 text-lg">Your AI-powered mineral intelligence platform</p>
      </div>
      <div className="flex flex-col gap-3 w-full max-w-md text-left">
        {[
          { icon: Satellite, text: 'Satellite mineral screening in 60 seconds' },
          { icon: FileText, text: 'JORC 2012 & NI 43-101 AI report generation' },
          { icon: Zap, text: 'E0 evidence class — scientifically defensible' },
        ].map(({ icon: Icon, text }) => (
          <div key={text} className="flex items-center gap-3 bg-white/5 border border-white/10 rounded-xl px-4 py-3">
            <Icon className="text-yellow-400 shrink-0" size={18} />
            <span className="text-gray-200 text-sm">{text}</span>
          </div>
        ))}
      </div>
      <div className="flex flex-col sm:flex-row gap-3 w-full max-w-md">
        <button
          onClick={onNext}
          className="flex-1 bg-yellow-400 hover:bg-yellow-300 text-black font-bold py-2.5 rounded-full text-sm transition-colors"
        >
          Start tour →
        </button>
        <button
          onClick={onSkip}
          className="flex-1 border border-white/20 text-gray-400 hover:text-white hover:border-white/40 py-2.5 rounded-full text-sm transition-colors"
        >
          Skip for now
        </button>
      </div>
    </div>
  );
}

function StepObjectives({ objectives, toggleObjective }) {
  return (
    <div className="flex flex-col gap-5">
      <div>
        <h2 className="text-2xl font-bold text-white mb-1">What brings you to NOVA7?</h2>
        <p className="text-gray-400 text-sm">Select all that apply</p>
      </div>
      <div className="grid grid-cols-2 gap-3">
        {OBJECTIVES.map(({ id, icon: Icon, title, desc }) => {
          const selected = objectives.includes(id);
          return (
            <button
              key={id}
              onClick={() => toggleObjective(id)}
              className={`flex flex-col gap-1.5 p-4 rounded-2xl border text-left transition-all ${
                selected
                  ? 'border-yellow-400/60 bg-yellow-400/10'
                  : 'border-white/10 bg-white/5 hover:border-white/20'
              }`}
            >
              <Icon className={selected ? 'text-yellow-400' : 'text-gray-400'} size={18} />
              <span className={`font-semibold text-sm ${selected ? 'text-yellow-300' : 'text-white'}`}>{title}</span>
              <span className="text-gray-500 text-xs leading-snug">{desc}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

function StepWorkspace({ objectives }) {
  const DEFAULT_IDS = ['exploration', 'reporting', 'research'];
  const ids = objectives.length === 0 || objectives.length === 6 ? DEFAULT_IDS : objectives.slice(0, 3);
  const cards = ids.map(id => WORKSPACE_MAP[id]).filter(Boolean).slice(0, 3);

  return (
    <div className="flex flex-col gap-5">
      <div>
        <h2 className="text-2xl font-bold text-white mb-1">Your NOVA7 workspace</h2>
        <p className="text-gray-400 text-sm">Key sections based on your objectives</p>
      </div>
      <div className="flex flex-col gap-3">
        {cards.map(({ icon: Icon, label, desc, href }) => (
          <div key={href} className="flex items-start gap-4 bg-white/5 border border-white/10 rounded-2xl p-4">
            <div className="bg-yellow-400/10 border border-yellow-400/20 rounded-xl p-2.5 shrink-0">
              <Icon className="text-yellow-400" size={20} />
            </div>
            <div>
              <p className="font-semibold text-white text-sm">{label}</p>
              <p className="text-gray-400 text-xs mt-0.5 leading-relaxed">{desc}</p>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

function StepFirstScan({ onDemo }) {
  const steps = [
    { icon: MapPin, title: 'Select your area', desc: 'Enter coordinates or draw a polygon on the Smart Grid Map' },
    { icon: Zap, title: 'Run AI analysis', desc: 'NOVA7 queries Google Earth Engine — 14 spectral indicators analysed' },
    { icon: BarChart3, title: 'Review E0 results', desc: 'Confidence score, mineral indicators and depth estimate returned in ~60s' },
  ];

  return (
    <div className="flex flex-col gap-5">
      <div>
        <h2 className="text-2xl font-bold text-white mb-1">Running your first mineral scan</h2>
        <p className="text-gray-400 text-sm">Three steps from coordinates to AI results</p>
      </div>
      <div className="flex flex-col gap-3">
        {steps.map(({ icon: Icon, title, desc }, i) => (
          <div key={title} className="flex items-start gap-4">
            <div className="flex flex-col items-center shrink-0">
              <div className="w-8 h-8 rounded-full bg-yellow-400 flex items-center justify-center text-black font-bold text-sm">
                {i + 1}
              </div>
              {i < steps.length - 1 && <div className="w-px h-6 bg-yellow-400/30 mt-1" />}
            </div>
            <div className="pb-2">
              <div className="flex items-center gap-2 mb-0.5">
                <Icon className="text-yellow-400" size={15} />
                <p className="font-semibold text-white text-sm">{title}</p>
              </div>
              <p className="text-gray-400 text-xs leading-relaxed">{desc}</p>
            </div>
          </div>
        ))}
      </div>
      <div className="bg-yellow-400/10 border border-yellow-400/30 rounded-2xl p-4">
        <p className="text-yellow-300 text-sm font-semibold mb-1">Try with example data</p>
        <p className="text-gray-300 text-xs mb-3">Manono, DRC (lithium prospect) — coordinates pre-loaded</p>
        <button
          onClick={onDemo}
          className="bg-yellow-400 hover:bg-yellow-300 text-black font-bold px-5 py-2 rounded-full text-sm transition-colors"
        >
          Open demo scan →
        </button>
      </div>
    </div>
  );
}

function StepCoordinates() {
  return (
    <div className="flex flex-col gap-5">
      <div>
        <h2 className="text-2xl font-bold text-white mb-1">Selecting your area of interest</h2>
        <p className="text-gray-400 text-sm">Two input modes available on the Smart Grid Map</p>
      </div>
      <div className="grid grid-cols-2 gap-4">
        {[
          {
            title: 'Single Point',
            desc: 'Enter latitude and longitude. Best for quick screening of a known location.',
            example: 'Lat: -7.4, Lon: 27.4 (Manono, DRC)',
          },
          {
            title: 'Polygon',
            desc: 'Draw directly on the map or paste GeoJSON coordinates. Required for resource estimation.',
            example: 'Draw on map or paste GeoJSON',
          },
        ].map(({ title, desc, example }) => (
          <div key={title} className="bg-white/5 border border-white/10 rounded-2xl p-4 flex flex-col gap-2">
            <p className="font-bold text-white text-sm">{title}</p>
            <p className="text-gray-400 text-xs leading-relaxed">{desc}</p>
            <p className="text-yellow-400/70 text-xs font-mono mt-auto pt-2 border-t border-white/5">{example}</p>
          </div>
        ))}
      </div>
      <div className="bg-white/5 border border-white/10 rounded-2xl p-4">
        <p className="text-gray-300 text-xs leading-relaxed">
          <span className="text-white font-semibold">Note:</span> NOVA7 returns E0 evidence class results — satellite screening only. Field verification E1–E4 required before resource classification.
        </p>
      </div>
    </div>
  );
}

function StepResults() {
  const metrics = [
    { label: 'Confidence %', desc: 'MCDA composite score across 14 spectral indicators' },
    { label: 'Iron (Fe-oxide)', desc: 'Gossanic alteration proxy, hydrothermal indicator' },
    { label: 'Silica index', desc: 'Silicification and quartz vein proxy' },
    { label: 'SAR Structure', desc: 'Fault/fold complexity from Sentinel-1 radar' },
  ];

  return (
    <div className="flex flex-col gap-5">
      <div>
        <h2 className="text-2xl font-bold text-white mb-1">Reading your results</h2>
        <p className="text-gray-400 text-sm">Four key indicators in every NOVA7 scan</p>
      </div>
      <div className="grid grid-cols-2 gap-3">
        {metrics.map(({ label, desc }) => (
          <div key={label} className="bg-white/5 border border-white/10 rounded-2xl p-4">
            <p className="font-bold text-yellow-300 text-sm mb-1">{label}</p>
            <p className="text-gray-400 text-xs leading-relaxed">{desc}</p>
          </div>
        ))}
      </div>
      <div className="flex items-start gap-3 bg-yellow-400/10 border border-yellow-400/30 rounded-2xl p-4">
        <span className="bg-yellow-400 text-black text-xs font-bold px-2 py-0.5 rounded-full shrink-0 mt-0.5">E0</span>
        <p className="text-yellow-200 text-xs leading-relaxed">
          All results are <span className="font-semibold">E0 — Satellite Screening Only</span>. Requires E1 field verification before JORC/NI 43-101 resource classification.
        </p>
      </div>
    </div>
  );
}

function StepReports({ onFinish }) {
  const reports = [
    {
      title: 'JORC 2012',
      desc: 'Australian/international standard. Sections 1–3 auto-populated from scan data.',
    },
    {
      title: 'NI 43-101',
      desc: 'Canadian NI 43-101 Technical Report. ECI, geological interpretation, and QP sections.',
    },
    {
      title: 'XELTIS Standard',
      desc: '90-chapter flagship report. E0–E5 evidence classes. PDF + DOCX export.',
    },
  ];

  return (
    <div className="flex flex-col gap-5">
      <div>
        <h2 className="text-2xl font-bold text-white mb-1">Generating your report</h2>
        <p className="text-gray-400 text-sm">Three report frameworks supported</p>
      </div>
      <div className="flex flex-col gap-3">
        {reports.map(({ title, desc }) => (
          <div key={title} className="flex items-start gap-3 bg-white/5 border border-white/10 rounded-2xl p-4">
            <FileText className="text-yellow-400 shrink-0 mt-0.5" size={16} />
            <div>
              <p className="font-semibold text-white text-sm">{title}</p>
              <p className="text-gray-400 text-xs mt-0.5 leading-relaxed">{desc}</p>
            </div>
          </div>
        ))}
      </div>
      <div className="bg-white/5 border border-white/10 rounded-2xl p-4">
        <p className="text-gray-400 text-xs leading-relaxed">
          A named Qualified Person must review and sign all reports before public disclosure. NOVA7 provides AI-assisted drafts.
        </p>
      </div>
      <button
        onClick={onFinish}
        className="w-full bg-yellow-400 hover:bg-yellow-300 text-black font-bold py-3 rounded-full text-sm transition-colors"
      >
        You&rsquo;re ready!
      </button>
    </div>
  );
}

export default function OnboardingModal({ onClose, userId }) {
  const [step, setStep] = useState(0);
  const [objectives, setObjectives] = useState([]);
  const navigate = useNavigate();

  const storageKey = userId ? `xeltis_onboarding_v1_${userId}` : 'xeltis_onboarding_v1';

  function toggleObjective(id) {
    setObjectives(prev =>
      prev.includes(id) ? prev.filter(o => o !== id) : [...prev, id]
    );
  }

  function next() { setStep(s => Math.min(s + 1, 6)); }
  function back() { setStep(s => Math.max(s - 1, 0)); }

  function finish() {
    localStorage.setItem(storageKey, 'complete');
    onClose();
  }

  function skip() {
    localStorage.setItem(storageKey, 'skipped');
    onClose();
  }

  function handleDemo() {
    localStorage.setItem(storageKey, 'complete');
    onClose();
    navigate('/map?demo=manono');
  }

  return (
    <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="relative bg-gray-950 border border-white/10 rounded-3xl w-full max-w-2xl max-h-[90vh] overflow-y-auto shadow-2xl">

        <div className="flex justify-center gap-2 pt-6 pb-2">
          {[0, 1, 2, 3, 4, 5, 6].map(i => (
            <div
              key={i}
              className={`h-1.5 rounded-full transition-all duration-300 ${
                i === step
                  ? 'w-6 bg-yellow-400'
                  : i < step
                  ? 'w-3 bg-yellow-400/50'
                  : 'w-3 bg-white/20'
              }`}
            />
          ))}
        </div>

        <button
          onClick={skip}
          className="absolute top-4 right-4 text-gray-500 hover:text-gray-300 text-xs transition-colors"
        >
          Skip ×
        </button>

        <div className="px-8 pb-8 pt-2">
          {step === 0 && <StepWelcome onNext={next} onSkip={skip} />}
          {step === 1 && <StepObjectives objectives={objectives} toggleObjective={toggleObjective} />}
          {step === 2 && <StepWorkspace objectives={objectives} />}
          {step === 3 && <StepFirstScan onDemo={handleDemo} />}
          {step === 4 && <StepCoordinates />}
          {step === 5 && <StepResults />}
          {step === 6 && <StepReports onFinish={finish} />}
        </div>

        {step > 0 && step < 6 && (
          <div className="flex justify-between px-8 pb-6">
            <button
              onClick={back}
              className="text-gray-400 hover:text-white text-sm transition-colors"
            >
              ← Back
            </button>
            <button
              onClick={next}
              disabled={step === 1 && objectives.length === 0}
              className="bg-yellow-400 hover:bg-yellow-300 text-black font-bold px-6 py-2 rounded-full text-sm disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
            >
              {step === 5 ? 'Generate Reports →' : 'Next →'}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
