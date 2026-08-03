import React, { useState, useEffect } from 'react';
import { useParams } from 'react-router-dom';
import { MapPin, TrendingUp, Shield, Globe, Layers, AlertTriangle } from 'lucide-react';

const API_URL = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';

const confColor = (v) => v >= 70 ? '#22c55e' : v >= 45 ? '#eab308' : '#ef4444';
const eciColor  = (v) => v >= 3.5 ? '#22c55e' : v >= 2.5 ? '#eab308' : '#ef4444';

function Bar({ value, max = 1, color = '#eab308' }) {
  const pct = Math.min(100, Math.round((parseFloat(value || 0) / max) * 100));
  return (
    <div className="h-2 bg-white/10 rounded-full overflow-hidden">
      <div className="h-full rounded-full transition-all" style={{ width: `${pct}%`, background: color }} />
    </div>
  );
}

export default function PublicScanPage() {
  const { token } = useParams();
  const [scan,    setScan]    = useState(null);
  const [loading, setLoading] = useState(true);
  const [error,   setError]   = useState('');

  useEffect(() => {
    fetch(`${API_URL}/api/public_scan/${token}`)
      .then(r => r.json())
      .then(data => {
        if (data.error) setError(data.error);
        else setScan(data);
      })
      .catch(() => setError('Unable to load scan data.'))
      .finally(() => setLoading(false));
  }, [token]);

  if (loading) {
    return (
      <div className="min-h-screen bg-black flex items-center justify-center text-yellow-400 font-bold">
        <div className="animate-spin rounded-full h-10 w-10 border-t-2 border-b-2 border-yellow-400 mr-3" />
        Loading intelligence report…
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div className="min-h-screen bg-black flex flex-col items-center justify-center text-center px-4">
        <AlertTriangle className="text-yellow-400 mb-4" size={48} />
        <h2 className="text-white text-2xl font-bold mb-2">Report Unavailable</h2>
        <p className="text-gray-400 text-sm max-w-sm">{error || 'This scan report is private or does not exist.'}</p>
        <a href="/" className="mt-8 px-6 py-3 bg-yellow-400 text-black font-bold rounded-full hover:bg-yellow-300 transition-colors">
          Xeltis Platform
        </a>
      </div>
    );
  }

  const re = scan.resource_estimate || {};
  const locationLabel = scan.location_name
    ? scan.location_name
    : `${parseFloat(scan.lat || 0).toFixed(4)}°, ${parseFloat(scan.lng || 0).toFixed(4)}°`;

  const dateStr = scan.created_at
    ? new Date(scan.created_at).toLocaleDateString('en-US', { day: 'numeric', month: 'long', year: 'numeric' })
    : '—';

  const mapsUrl = `https://maps.google.com/?q=${scan.lat},${scan.lng}`;

  return (
    <div className="min-h-screen bg-[#07090f] text-white font-sans">

      {/* Header */}
      <header className="border-b border-white/10 bg-black/60 backdrop-blur-xl sticky top-0 z-10">
        <div className="max-w-4xl mx-auto px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-yellow-400 rounded-lg flex items-center justify-center">
              <Layers size={16} className="text-black" />
            </div>
            <div>
              <p className="text-white font-black text-sm tracking-wide">XELTIS</p>
              <p className="text-gray-500 text-[10px] uppercase tracking-widest">Nova7 Intelligence</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Shield size={14} className="text-green-400" />
            <span className="text-green-400 text-xs font-bold">Verified Scan Report</span>
          </div>
        </div>
      </header>

      <main className="max-w-4xl mx-auto px-6 py-12">

        {/* Hero section */}
        <div className="mb-10">
          <div className="flex items-center gap-3 mb-4 flex-wrap">
            <span className="px-4 py-1.5 rounded-full bg-yellow-400/15 text-yellow-400 text-sm font-black border border-yellow-400/30 uppercase tracking-wider capitalize">
              {scan.mineral}
            </span>
            {scan.deposit_type && (
              <span className="px-3 py-1.5 rounded-full bg-white/5 text-gray-400 text-xs border border-white/10 capitalize">
                {scan.deposit_type}
              </span>
            )}
            {scan.good_deal
              ? <span className="px-4 py-1.5 rounded-full bg-green-500/20 text-green-400 text-sm font-black border border-green-500/40">✓ GOOD DEAL</span>
              : <span className="px-4 py-1.5 rounded-full bg-red-500/20 text-red-400 text-sm font-black border border-red-500/40">✗ DOES NOT MEET THRESHOLD</span>
            }
          </div>

          <h1 className="text-4xl font-black tracking-tight mb-3 leading-tight">
            {scan.mineral.charAt(0).toUpperCase() + scan.mineral.slice(1)} Exploration Report
          </h1>

          <div className="flex items-center gap-4 text-gray-400 text-sm flex-wrap">
            <a href={mapsUrl} target="_blank" rel="noopener noreferrer" className="flex items-center gap-1.5 hover:text-yellow-400 transition-colors">
              <MapPin size={14} /> {locationLabel}
            </a>
            <span className="text-gray-600">·</span>
            <span>{dateStr}</span>
            {scan.site_count > 1 && (
              <>
                <span className="text-gray-600">·</span>
                <span className="text-blue-400 font-bold">{scan.site_count} sites</span>
              </>
            )}
          </div>
        </div>

        {/* Key metrics */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-10">
          {[
            { label: 'Confidence', value: `${parseFloat(scan.confidence || 0).toFixed(1)}%`, color: confColor(scan.confidence) },
            { label: 'ECI Score',  value: `${parseFloat(scan.eci || 0).toFixed(2)} / 5.0`, color: eciColor(scan.eci) },
            { label: 'Depth Est.', value: `${parseFloat(scan.depth_m || 0).toFixed(0)} m`,  color: '#60a5fa' },
            { label: 'Est. Value', value: parseInt(scan.value_usd || 0) > 0 ? `$${parseInt(scan.value_usd).toLocaleString()}` : 'N/A', color: '#a3e635' },
          ].map(({ label, value, color }) => (
            <div key={label} className="bg-white/5 border border-white/10 rounded-2xl p-5 text-center">
              <p className="text-gray-500 text-[10px] uppercase tracking-widest mb-2">{label}</p>
              <p className="text-2xl font-black" style={{ color }}>{value}</p>
            </div>
          ))}
        </div>

        {/* Resource Estimate */}
        {(re.tonnage_low_t || re.tonnage_best_t || re.tonnage_high_t) && (
          <section className="mb-10">
            <h2 className="text-lg font-bold text-white mb-5 flex items-center gap-2">
              <TrendingUp size={18} className="text-yellow-400" /> Resource Estimate
            </h2>
            <div className="grid grid-cols-3 gap-4">
              {[
                { case: 'Low',  t: re.tonnage_low_t,  g: re.grade_low,  note: 'Conservative case' },
                { case: 'Best', t: re.tonnage_best_t, g: re.grade_best, note: 'Most likely case'   },
                { case: 'High', t: re.tonnage_high_t, g: re.grade_high, note: 'Optimistic case'    },
              ].map(({ case: c, t, g, note }) => (
                <div
                  key={c}
                  className={`rounded-2xl p-5 border text-center ${c === 'Best' ? 'bg-yellow-400/10 border-yellow-400/40' : 'bg-white/5 border-white/10'}`}
                >
                  <p className="text-gray-500 text-[10px] uppercase tracking-widest mb-1">{c}</p>
                  <p className={`text-2xl font-black mb-1 ${c === 'Best' ? 'text-yellow-400' : 'text-white'}`}>
                    {t ? parseInt(t).toLocaleString() : '—'} t
                  </p>
                  <p className="text-gray-400 text-sm">@ {g || '—'} {re.grade_unit || 'g/t'}</p>
                  <p className="text-gray-600 text-[10px] mt-2">{note}</p>
                </div>
              ))}
            </div>
            {re.rationale && (
              <p className="mt-4 text-gray-400 text-sm bg-white/5 rounded-xl p-4 border border-white/5 leading-relaxed">{re.rationale}</p>
            )}
          </section>
        )}

        {/* Spectral Analysis */}
        <section className="mb-10">
          <h2 className="text-lg font-bold text-white mb-5">Satellite Spectral Analysis</h2>
          <div className="bg-white/5 border border-white/10 rounded-2xl p-6 space-y-5">
            {[
              { label: 'Iron Oxide Index',      value: scan.iron_index,      desc: 'Fe-oxide spectral signature strength' },
              { label: 'Silicification',         value: scan.silica_index,    desc: 'Hydrothermal silica alteration index' },
              { label: 'Structural Complexity',  value: scan.structure_index, desc: 'SAR-derived geological structure score' },
            ].map(({ label, value, desc }) => (
              <div key={label}>
                <div className="flex justify-between mb-1">
                  <div>
                    <span className="text-white text-sm font-bold">{label}</span>
                    <span className="text-gray-600 text-xs ml-2">{desc}</span>
                  </div>
                  <span className="text-yellow-400 font-black text-sm">{parseFloat(value || 0).toFixed(3)}</span>
                </div>
                <Bar value={value} max={1} color="#eab308" />
              </div>
            ))}
          </div>
        </section>

        {/* Comparable deposits */}
        {re.comparable_deposits && re.comparable_deposits.length > 0 && (
          <section className="mb-10">
            <h2 className="text-lg font-bold text-white mb-5">Comparable Deposits</h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {re.comparable_deposits.map((d, i) => (
                <div key={i} className="bg-white/5 border border-white/10 rounded-xl p-4">
                  <p className="text-white font-bold text-sm mb-1">{d.name || d}</p>
                  {d.tonnes && <p className="text-gray-400 text-xs">{parseInt(d.tonnes).toLocaleString()} t @ {d.grade} {d.grade_unit || 'g/t'}</p>}
                </div>
              ))}
            </div>
          </section>
        )}

        {/* Executive Summary */}
        {scan.executive_summary && (
          <section className="mb-10">
            <h2 className="text-lg font-bold text-white mb-5">Executive Summary</h2>
            <div
              className="text-gray-300 leading-relaxed text-sm bg-white/5 rounded-2xl p-6 border border-white/10 [&_*]:text-gray-300 [&_strong]:text-white [&_b]:text-white [&_h3]:text-white [&_h3]:font-bold [&_h3]:mt-4 [&_h3]:mb-2"
              dangerouslySetInnerHTML={{ __html: scan.executive_summary }}
            />
          </section>
        )}

        {/* Drill recommendation */}
        {re.drill_recommendation && (
          <section className="mb-10">
            <h2 className="text-lg font-bold text-white mb-4">Drill Program Recommendation</h2>
            <div className="bg-blue-500/10 border border-blue-500/20 rounded-2xl p-6">
              <p className="text-blue-200 text-sm leading-relaxed">{re.drill_recommendation}</p>
            </div>
          </section>
        )}

        {/* Disclaimer */}
        <div className="border-t border-white/10 pt-8 mt-8">
          <p className="text-gray-600 text-xs leading-relaxed max-w-2xl">
            <strong className="text-gray-500">Disclaimer:</strong> This report is generated by the Xeltis Nova7 AI intelligence platform using multispectral satellite imagery, SAR data, and geochemical spectral analysis. It is provided for informational purposes in connection with capital raising activities and does not constitute a NI 43-101 or JORC-compliant resource statement. All estimates are inferred and subject to verification by qualified persons. Past performance of analogous deposits is not indicative of future results.
          </p>
          <div className="mt-6 flex items-center gap-3">
            <div className="w-6 h-6 bg-yellow-400 rounded flex items-center justify-center">
              <Layers size={12} className="text-black" />
            </div>
            <p className="text-gray-500 text-xs">
              Generated by <span className="text-white font-bold">Xeltis Nova7</span> · Powered by multispectral AI · <a href="https://xeltis-frontend-382117221028.us-central1.run.app" className="text-yellow-400 hover:underline">xeltis.ai</a>
            </p>
          </div>
        </div>

      </main>
    </div>
  );
}
