import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import EnterpriseNav from '../components/enterprise/EnterpriseNav';
import SEO from '../components/SEO';
import {
  Code2, Zap, Globe, Shield, Copy, Check, ChevronDown, ChevronRight,
  Terminal, BookOpen, Key, ArrowRight, AlertCircle, Database, Layers,
} from 'lucide-react';

const BASE = 'https://nova7-backend-382117221028.us-central1.run.app';

const ENDPOINTS = [
  {
    group: 'Mineral Analysis',
    color: '#F59E0B',
    icon: '⛏️',
    items: [
      {
        method: 'POST',
        path: '/api/analyze',
        summary: 'Run a full mineral prospectivity scan',
        description: 'Submits a point or polygon geometry for satellite analysis. Returns MCDA prospectivity score, spectral indicators, depth estimate, and deposit type classification.',
        auth: true,
        body: {
          lat: 'number — latitude (point scan)',
          lng: 'number — longitude (point scan)',
          polygon: 'GeoJSON Feature | null — optional polygon override',
          commodity: 'string — "gold" | "copper" | "silver" | "diamond" | "coal" | ...',
          scan_type: 'string — "point" | "polygon" | "property"',
        },
        response: {
          'analysis.Confidence': 'number — MCDA confidence 0–100',
          'analysis.Indicators.Iron': 'number — Fe-oxide index',
          'analysis.Indicators.Silica': 'number — silicification index',
          'analysis.Indicators.Structure': 'number — SAR structural complexity',
          'analysis.Depth_Estimate.Depth_m': 'number — estimated depth in metres',
          'analysis.Depth_Estimate.Estimated_Tonnes': 'number',
          'analysis.Indicators.Deposit_Type': 'string',
        },
        example: `curl -X POST ${BASE}/api/analyze \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"lat": -13.983, "lng": 35.267, "commodity": "gold", "scan_type": "point"}'`,
      },
      {
        method: 'POST',
        path: '/api/scan_rock',
        summary: 'Rock sample image analysis',
        description: 'Submits a rock sample image (base64 or URL) for AI-powered mineralogy classification. Returns mineral identification, confidence, and economic significance.',
        auth: true,
        body: {
          image: 'string — base64-encoded image or public URL',
          context: 'string — optional field context note',
        },
        response: {
          mineral: 'string — primary mineral identified',
          confidence: 'number — 0–100',
          economic_value: 'string — "High" | "Medium" | "Low"',
          description: 'string',
        },
        example: `curl -X POST ${BASE}/api/scan_rock \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"image": "data:image/jpeg;base64,...", "context": "quartz vein outcrop"}'`,
      },
    ],
  },
  {
    group: 'Report Generation',
    color: '#10B981',
    icon: '📄',
    items: [
      {
        method: 'POST',
        path: '/api/jorc',
        summary: 'Generate JORC 2012 compliant report',
        description: 'Generates a full JORC Code 2012 Exploration Results report from scan data. Available as PDF or DOCX.',
        auth: true,
        body: {
          lat: 'number',
          lng: 'number',
          polygon: 'GeoJSON | null',
          project_name: 'string',
          company_name: 'string',
          format: 'string — "pdf" | "docx"',
        },
        response: {
          report_url: 'string — signed download URL (expires 1h)',
          report_id: 'string — UUID for retrieval',
          pages: 'number',
        },
        example: `curl -X POST ${BASE}/api/jorc \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"lat": -13.983, "lng": 35.267, "project_name": "Makanjira Block", "company_name": "Yami Gemstone Lab", "format": "pdf"}'`,
      },
      {
        method: 'POST',
        path: '/api/ni43101',
        summary: 'Generate NI 43-101 Technical Report',
        description: 'Produces a National Instrument 43-101 compliant technical report for Canadian securities filings. Includes ECI (Exploration Confidence Index) and all mandatory sections.',
        auth: true,
        body: {
          lat: 'number',
          lng: 'number',
          polygon: 'GeoJSON | null',
          project_name: 'string',
          company_name: 'string',
          qualified_person: 'string',
          format: 'string — "pdf" | "docx"',
        },
        response: {
          report_url: 'string',
          report_id: 'string',
          eci: 'number — Exploration Confidence Index 0–100',
        },
        example: `curl -X POST ${BASE}/api/ni43101 \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"lat": -13.983, "lng": 35.267, "project_name": "Makanjira Block", "qualified_person": "Dr. John Smith CPG", "format": "pdf"}'`,
      },
      {
        method: 'POST',
        path: '/api/xeltis_standard',
        summary: 'Generate XELTIS STANDARD Report (90-chapter)',
        description: 'The flagship Xeltis report format. 90 chapters, E0–E5 evidence classification, AM0–AM5 asset maturity scoring. PDF + DOCX export.',
        auth: true,
        body: {
          lat: 'number',
          lng: 'number',
          polygon: 'GeoJSON | null',
          project_name: 'string',
          company_name: 'string',
          commodity: 'string',
        },
        response: {
          report_url: 'string',
          report_id: 'string',
          evidence_class: 'string — E0 | E1 | E2 | E3 | E4 | E5',
          asset_maturity: 'string — AM0 | AM1 | AM2 | AM3 | AM4 | AM5',
        },
        example: `curl -X POST ${BASE}/api/xeltis_standard \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"lat": -13.983, "lng": 35.267, "project_name": "Makanjira Block", "commodity": "gold"}'`,
      },
      {
        method: 'POST',
        path: '/api/generate_carbon_report',
        summary: 'Generate carbon sequestration report',
        description: 'Estimates above-ground biomass and carbon sequestration potential from satellite vegetation indices. Outputs tCO₂/ha figures with land cover breakdown.',
        auth: true,
        body: { lat: 'number', lng: 'number', polygon: 'GeoJSON | null' },
        response: { carbon_tco2_ha: 'number', biomass_tonnes: 'number', land_cover: 'object' },
        example: `curl -X POST ${BASE}/api/generate_carbon_report \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"lat": -13.983, "lng": 35.267}'`,
      },
      {
        method: 'POST',
        path: '/api/generate_defense_report',
        summary: 'Generate defense / security terrain report',
        description: 'Terrain suitability analysis for defense applications. Covers line-of-sight, terrain masking, access corridors, and SAR-detected activity signatures.',
        auth: true,
        body: { lat: 'number', lng: 'number', polygon: 'GeoJSON | null' },
        response: { terrain_class: 'string', los_score: 'number', access_corridors: 'array' },
        example: `curl -X POST ${BASE}/api/generate_defense_report \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"lat": -13.983, "lng": 35.267}'`,
      },
    ],
  },
  {
    group: 'AI Assistant',
    color: '#8B5CF6',
    icon: '🤖',
    items: [
      {
        method: 'POST',
        path: '/api/ai/chat',
        summary: 'Chat with the NOVA7 AI assistant',
        description: 'Streams or returns a JSON response from the NOVA7 AI assistant (Claude Sonnet). Supports custom system prompts for white-label deployments.',
        auth: false,
        body: {
          messages: 'array — [{role: "user"|"assistant", content: string}]',
          custom_system_prompt: 'string | null — optional system prompt override',
        },
        response: { content: 'string — assistant response', usage: 'object' },
        example: `curl -X POST ${BASE}/api/ai/chat \\
  -H "Content-Type: application/json" \\
  -d '{"messages": [{"role": "user", "content": "What gold indicators does NOVA7 detect?"}]}'`,
      },
      {
        method: 'POST',
        path: '/api/ai/extract-file',
        summary: 'Extract text / data from uploaded file',
        description: 'Accepts PDF, DOCX, CSV, or image files. Returns structured extracted content, optionally with AI summary.',
        auth: true,
        body: { file: 'multipart/form-data — file upload', summarize: 'boolean — optional' },
        response: { text: 'string', summary: 'string | null', pages: 'number' },
        example: `curl -X POST ${BASE}/api/ai/extract-file \\
  -H "Authorization: Bearer $TOKEN" \\
  -F "file=@report.pdf"`,
      },
      {
        method: 'POST',
        path: '/api/ai/generate-docx',
        summary: 'AI-generated DOCX document',
        description: 'Takes a prompt or structured outline and returns a formatted DOCX file. Used for proposal generation, report drafts, and field summaries.',
        auth: true,
        body: { prompt: 'string', title: 'string', sections: 'array | null' },
        response: { docx_url: 'string — signed download URL' },
        example: `curl -X POST ${BASE}/api/ai/generate-docx \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"prompt": "Write an executive summary for APL0325 Malawi gold exploration", "title": "APL0325 Executive Summary"}'`,
      },
    ],
  },
  {
    group: 'Trial & Access',
    color: '#EC4899',
    icon: '🔑',
    items: [
      {
        method: 'GET',
        path: '/api/trial-status',
        summary: 'Check free trial status for a user',
        description: 'Returns current trial state: days remaining, scans used, and plan type. Used by the frontend to gate features.',
        auth: false,
        body: null,
        response: {
          plan: 'string — "trial" | "admin" | plan name',
          trial_active: 'boolean',
          days_remaining: 'number',
          scans_used: 'number',
          scans_limit: 'number',
        },
        example: `curl "${BASE}/api/trial-status?email=user@example.com"`,
      },
    ],
  },
];

const METHOD_COLOR = { GET: '#10B981', POST: '#3B82F6', DELETE: '#EF4444', PUT: '#F59E0B' };

function EndpointCard({ item }) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);

  function copy() {
    navigator.clipboard.writeText(item.example);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <div className="border border-white/10 rounded-xl overflow-hidden bg-white/3 hover:border-white/20 transition-colors">
      <button
        onClick={() => setOpen(o => !o)}
        className="w-full flex items-center gap-3 px-5 py-4 text-left"
      >
        <span
          className="text-xs font-bold px-2 py-0.5 rounded font-mono flex-shrink-0"
          style={{ background: `${METHOD_COLOR[item.method]}22`, color: METHOD_COLOR[item.method], border: `1px solid ${METHOD_COLOR[item.method]}44` }}
        >
          {item.method}
        </span>
        <code className="text-sm text-white/80 font-mono flex-1">{item.path}</code>
        <span className="text-white/40 text-xs hidden sm:block flex-1 text-right pr-4">{item.summary}</span>
        {item.auth && (
          <span className="text-xs text-amber-400/70 border border-amber-400/20 rounded px-1.5 py-0.5 flex-shrink-0">Auth</span>
        )}
        {open ? <ChevronDown size={16} className="text-white/40 flex-shrink-0" /> : <ChevronRight size={16} className="text-white/40 flex-shrink-0" />}
      </button>

      {open && (
        <div className="border-t border-white/8 px-5 pb-5 space-y-4">
          <p className="text-white/60 text-sm mt-4">{item.description}</p>

          {item.body && (
            <div>
              <div className="text-xs font-semibold text-white/40 uppercase tracking-widest mb-2">Request Body</div>
              <div className="bg-black/40 rounded-lg p-3 space-y-1">
                {Object.entries(item.body).map(([k, v]) => (
                  <div key={k} className="flex gap-3 text-xs font-mono">
                    <span className="text-blue-400 flex-shrink-0">{k}</span>
                    <span className="text-white/40">{v}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {item.response && (
            <div>
              <div className="text-xs font-semibold text-white/40 uppercase tracking-widest mb-2">Response Fields</div>
              <div className="bg-black/40 rounded-lg p-3 space-y-1">
                {Object.entries(item.response).map(([k, v]) => (
                  <div key={k} className="flex gap-3 text-xs font-mono">
                    <span className="text-green-400 flex-shrink-0">{k}</span>
                    <span className="text-white/40">{v}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div>
            <div className="text-xs font-semibold text-white/40 uppercase tracking-widest mb-2">Example</div>
            <div className="relative bg-black/60 rounded-lg p-4 font-mono text-xs text-green-300 overflow-x-auto">
              <pre className="whitespace-pre-wrap break-all">{item.example}</pre>
              <button
                onClick={copy}
                className="absolute top-3 right-3 p-1.5 rounded bg-white/5 hover:bg-white/10 text-white/40 hover:text-white transition-colors"
              >
                {copied ? <Check size={13} /> : <Copy size={13} />}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default function XeltisAPI() {
  const [activeGroup, setActiveGroup] = useState(null);

  const groups = activeGroup ? ENDPOINTS.filter(g => g.group === activeGroup) : ENDPOINTS;

  return (
    <div className="min-h-screen bg-[#080f1a] text-white font-sans">
      <SEO
        title="NOVA7 Developer API — Xeltis"
        description="REST API reference for the NOVA7 mineral intelligence platform. Mineral analysis, JORC/NI43-101 report generation, AI assistant, carbon reports, and more."
        canonical="/developer"
      />
      <div className="fixed top-0 left-0 right-0 z-50">
        <EnterpriseNav />
      </div>

      {/* Hero */}
      <section className="pt-32 pb-16 px-4 max-w-6xl mx-auto">
        <div className="inline-flex items-center gap-2 bg-violet-500/10 border border-violet-500/30 text-violet-400 text-xs font-semibold uppercase tracking-widest px-4 py-1.5 rounded-full mb-6">
          <Code2 size={13} /> Developer API
        </div>
        <h1 className="text-4xl sm:text-5xl font-bold mb-4 leading-tight">
          NOVA7 API Reference
        </h1>
        <p className="text-white/60 text-lg max-w-2xl mb-8">
          Integrate mineral intelligence, report generation, and satellite analysis into your own applications.
          REST API · JSON · Claude Sonnet AI.
        </p>
        <div className="flex flex-wrap gap-4 mb-12">
          <div className="flex items-center gap-2 bg-white/5 border border-white/10 rounded-xl px-4 py-3">
            <Globe size={16} className="text-blue-400" />
            <div>
              <div className="text-xs text-white/40">Base URL</div>
              <code className="text-xs text-white font-mono">{BASE}</code>
            </div>
          </div>
          <div className="flex items-center gap-2 bg-white/5 border border-white/10 rounded-xl px-4 py-3">
            <Zap size={16} className="text-amber-400" />
            <div>
              <div className="text-xs text-white/40">Response time</div>
              <div className="text-xs text-white">P95 &lt;60s (cold) · &lt;33s (warm)</div>
            </div>
          </div>
          <div className="flex items-center gap-2 bg-white/5 border border-white/10 rounded-xl px-4 py-3">
            <Shield size={16} className="text-green-400" />
            <div>
              <div className="text-xs text-white/40">Auth</div>
              <div className="text-xs text-white">Bearer token (Supabase JWT)</div>
            </div>
          </div>
          <div className="flex items-center gap-2 bg-white/5 border border-white/10 rounded-xl px-4 py-3">
            <Database size={16} className="text-purple-400" />
            <div>
              <div className="text-xs text-white/40">Data source</div>
              <div className="text-xs text-white">Google Earth Engine · 7 datasets</div>
            </div>
          </div>
        </div>

        {/* Auth callout */}
        <div className="bg-amber-500/8 border border-amber-500/20 rounded-xl p-4 flex gap-3 mb-10">
          <AlertCircle size={18} className="text-amber-400 flex-shrink-0 mt-0.5" />
          <div className="text-sm text-white/70">
            <span className="text-amber-400 font-semibold">Authentication: </span>
            Include your Supabase access token as{' '}
            <code className="text-amber-300 bg-black/30 px-1 rounded">Authorization: Bearer &lt;token&gt;</code>{' '}
            on all endpoints marked <span className="text-amber-400">Auth</span>.
            Get your token from the Xeltis dashboard under <strong>Settings → API Keys</strong>.
          </div>
        </div>

        {/* Quick start */}
        <div className="bg-white/3 border border-white/10 rounded-2xl p-6 mb-12">
          <div className="flex items-center gap-2 mb-4">
            <Terminal size={16} className="text-green-400" />
            <span className="text-sm font-semibold text-white">Quick Start — Run your first scan</span>
          </div>
          <pre className="text-xs font-mono text-green-300 overflow-x-auto whitespace-pre-wrap">{`# 1. Get your token from /login response or Supabase dashboard
TOKEN="your-supabase-jwt-token"

# 2. Run a gold scan on coordinates in Malawi
curl -X POST ${BASE}/api/analyze \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{
    "lat": -13.983,
    "lng": 35.267,
    "commodity": "gold",
    "scan_type": "point"
  }'

# 3. Response includes confidence score + spectral indicators
# {
#   "analysis": {
#     "Confidence": 74.2,
#     "Indicators": { "Iron": 0.61, "Silica": 0.44, "Structure": 0.52 },
#     "Depth_Estimate": { "Depth_m": 142, "Estimated_Tonnes": 48000 },
#     "Indicators": { "Deposit_Type": "Orogenic Gold" }
#   }
# }`}</pre>
        </div>

        {/* Filter tabs */}
        <div className="flex flex-wrap gap-2 mb-6">
          <button
            onClick={() => setActiveGroup(null)}
            className={`px-4 py-1.5 rounded-full text-xs font-semibold border transition-colors ${!activeGroup ? 'bg-white/10 border-white/30 text-white' : 'border-white/10 text-white/40 hover:text-white'}`}
          >
            All endpoints
          </button>
          {ENDPOINTS.map(g => (
            <button
              key={g.group}
              onClick={() => setActiveGroup(activeGroup === g.group ? null : g.group)}
              className={`px-4 py-1.5 rounded-full text-xs font-semibold border transition-colors ${activeGroup === g.group ? 'border-white/30 text-white' : 'border-white/10 text-white/40 hover:text-white'}`}
              style={activeGroup === g.group ? { background: `${g.color}22`, borderColor: `${g.color}44`, color: g.color } : {}}
            >
              {g.icon} {g.group}
            </button>
          ))}
        </div>

        {/* Endpoint groups */}
        <div className="space-y-10">
          {groups.map(group => (
            <div key={group.group}>
              <div className="flex items-center gap-3 mb-4">
                <span className="text-xl">{group.icon}</span>
                <h2 className="text-lg font-bold" style={{ color: group.color }}>{group.group}</h2>
                <div className="flex-1 h-px" style={{ background: `linear-gradient(to right, ${group.color}40, transparent)` }} />
              </div>
              <div className="space-y-3">
                {group.items.map(item => (
                  <EndpointCard key={item.path} item={item} />
                ))}
              </div>
            </div>
          ))}
        </div>

        {/* SDKs & bottom CTA */}
        <div className="mt-16 grid sm:grid-cols-3 gap-4">
          {[
            { icon: <Layers size={20} />, title: 'JavaScript / TypeScript', desc: 'npm install @xeltis/nova7-client', color: '#F59E0B' },
            { icon: <Code2 size={20} />, title: 'Python SDK', desc: 'pip install xeltis-nova7', color: '#3B82F6' },
            { icon: <BookOpen size={20} />, title: 'Postman Collection', desc: 'Import the full collection', color: '#10B981' },
          ].map(s => (
            <div key={s.title} className="bg-white/3 border border-white/8 rounded-xl p-5 hover:border-white/20 transition-colors">
              <div className="mb-3" style={{ color: s.color }}>{s.icon}</div>
              <div className="font-semibold text-sm mb-1">{s.title}</div>
              <code className="text-xs text-white/40">{s.desc}</code>
            </div>
          ))}
        </div>

        <div className="mt-12 text-center">
          <p className="text-white/40 text-sm mb-4">Need a custom integration or higher rate limits?</p>
          <Link
            to="/contact"
            className="inline-flex items-center gap-2 bg-blue-600 hover:bg-blue-500 text-white font-semibold px-6 py-3 rounded-xl transition-colors"
          >
            Contact Sales <ArrowRight size={16} />
          </Link>
        </div>
      </section>
    </div>
  );
}
