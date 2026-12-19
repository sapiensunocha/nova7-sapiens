import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import AppSidebar from '../components/AppSidebar';

const API_BASE = import.meta.env.VITE_API_URL || 'https://nova7-backend-382117221028.us-central1.run.app';
const ADMIN_PIN = import.meta.env.VITE_REP_ADMIN_PIN || '2231';

const STATUS_COLORS = {
  pending: 'bg-yellow-800 text-yellow-300',
  under_review: 'bg-blue-800 text-blue-300',
  approved: 'bg-green-800 text-green-300',
  rejected: 'bg-red-800 text-red-300',
};

export default function RepresentativeAdmin() {
  const navigate = useNavigate();
  const [pinInput, setPinInput] = useState('');
  const [pinError, setPinError] = useState('');
  const [unlocked, setUnlocked] = useState(false);
  const [reps, setReps] = useState([]);
  const [loading, setLoading] = useState(false);
  const [selected, setSelected] = useState(null);
  const [rejectReason, setRejectReason] = useState('');
  const [actionMsg, setActionMsg] = useState('');
  const [filterStatus, setFilterStatus] = useState('');
  const [searchQ, setSearchQ] = useState('');

  const unlock = () => {
    if (pinInput === ADMIN_PIN) {
      setUnlocked(true);
      setPinError('');
    } else {
      setPinError('Incorrect PIN. Access denied.');
    }
  };

  const adminHeaders = (extra = {}) => ({
    'X-Admin-Pin': ADMIN_PIN,
    'Content-Type': 'application/json',
    ...extra,
  });

  const fetchReps = async (status = '') => {
    setLoading(true);
    try {
      const url = status
        ? `${API_BASE}/api/representatives?status=${status}`
        : `${API_BASE}/api/representatives`;
      const res = await fetch(url, { headers: adminHeaders() });
      const data = await res.json();
      setReps(data.representatives || []);
    } catch (e) {
      console.error(e);
    }
    setLoading(false);
  };

  useEffect(() => {
    if (unlocked) fetchReps(filterStatus);
  }, [unlocked, filterStatus]);

  const approve = async (id) => {
    setActionMsg('');
    const res = await fetch(`${API_BASE}/api/representative/${id}/approve`, {
      method: 'POST',
      headers: adminHeaders(),
      body: JSON.stringify({ approved_by: 'Sapiens Ndatabaye' }),
    });
    const data = await res.json();
    if (data.ok) {
      setActionMsg(`✅ Approved — Ref: ${data.ref_number}. Letter sent by email.`);
      fetchReps(filterStatus);
      setSelected(null);
    } else {
      setActionMsg(`❌ ${data.error}`);
    }
  };

  const reject = async (id) => {
    if (!rejectReason.trim()) return setActionMsg('Please enter a rejection reason.');
    const res = await fetch(`${API_BASE}/api/representative/${id}/reject`, {
      method: 'POST',
      headers: adminHeaders(),
      body: JSON.stringify({ reason: rejectReason }),
    });
    const data = await res.json();
    if (data.ok) {
      setActionMsg('Application rejected and notification sent.');
      fetchReps(filterStatus);
      setSelected(null);
      setRejectReason('');
    } else {
      setActionMsg(`❌ ${data.error}`);
    }
  };

  const downloadLetter = async (id, refNum) => {
    const res = await fetch(`${API_BASE}/api/representative/${id}/letter`, {
      headers: adminHeaders(),
    });
    if (!res.ok) return alert('Could not generate letter');
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Xeltis_Letter_of_Appointment_${refNum || id}.docx`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const viewCV = async (id) => {
    const res = await fetch(`${API_BASE}/api/representative/${id}/cv`, {
      headers: adminHeaders(),
    });
    const data = await res.json();
    if (!res.ok || !data.url) return alert(data.error || 'CV not available');
    window.open(data.url, '_blank');
  };

  const filtered = reps.filter(r => {
    if (!searchQ) return true;
    const q = searchQ.toLowerCase();
    return (r.full_legal_name || '').toLowerCase().includes(q)
      || (r.email || '').toLowerCase().includes(q)
      || (r.country || '').toLowerCase().includes(q);
  });

  // PIN gate
  if (!unlocked) return (
    <div className="min-h-screen bg-gray-950 text-white flex items-center justify-center">
      <div className="bg-gray-900 border border-gray-700 rounded-xl p-8 w-full max-w-sm space-y-4">
        <div className="text-center">
          <img src="/xeltis-logo.png" alt="Xeltis" className="h-10 mx-auto mb-3" />
          <h1 className="text-xl font-bold text-cyan-400">Admin Access</h1>
          <p className="text-sm text-gray-400 mt-1">Representatives Management</p>
        </div>
        <div>
          <label className="block text-sm text-gray-400 mb-1">Admin PIN</label>
          <input
            type="password"
            value={pinInput}
            onChange={e => setPinInput(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && unlock()}
            placeholder="Enter PIN"
            className="w-full bg-gray-800 border border-gray-600 rounded px-3 py-2 text-white text-center text-xl tracking-widest focus:border-cyan-400 outline-none"
          />
        </div>
        {pinError && <p className="text-red-400 text-sm text-center">{pinError}</p>}
        <button onClick={unlock} className="w-full py-2 bg-cyan-600 hover:bg-cyan-500 text-white font-bold rounded">
          Unlock
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-gray-950 text-white flex">
      <AppSidebar />
      <div className="lg:ml-64 page-main flex-1 p-6 overflow-auto min-h-screen">
        <div className="max-w-6xl mx-auto">
          <div className="flex items-center justify-between mb-6">
            <div>
              <h1 className="text-2xl font-bold text-cyan-400">Representatives</h1>
              <p className="text-sm text-gray-400">{reps.length} total applications</p>
            </div>
            <button onClick={() => fetchReps(filterStatus)} className="px-4 py-2 bg-gray-700 hover:bg-gray-600 text-white text-sm rounded">
              ↻ Refresh
            </button>
          </div>

          {/* Filters */}
          <div className="flex gap-3 mb-5 flex-wrap">
            {['', 'pending', 'under_review', 'approved', 'rejected'].map(s => (
              <button key={s} onClick={() => setFilterStatus(s)}
                className={`px-3 py-1 rounded text-sm border transition ${
                  filterStatus === s ? 'bg-cyan-600 border-cyan-600 text-white' : 'bg-gray-800 border-gray-600 text-gray-300 hover:border-gray-400'
                }`}>
                {s || 'All'}
              </button>
            ))}
            <input
              value={searchQ}
              onChange={e => setSearchQ(e.target.value)}
              placeholder="Search name / email / country…"
              className="ml-auto bg-gray-800 border border-gray-600 rounded px-3 py-1 text-sm text-white focus:border-cyan-400 outline-none w-64"
            />
          </div>

          {actionMsg && (
            <div className={`mb-4 p-3 rounded border text-sm ${actionMsg.startsWith('✅') ? 'bg-green-950 border-green-700 text-green-300' : 'bg-red-950 border-red-700 text-red-300'}`}>
              {actionMsg}
            </div>
          )}

          {/* Table */}
          {loading ? (
            <div className="text-center text-gray-400 py-12">Loading…</div>
          ) : (
            <div className="bg-gray-900 rounded-xl border border-gray-700 overflow-hidden">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-gray-400 border-b border-gray-700">
                    <th className="text-left px-4 py-3">Name</th>
                    <th className="text-left px-4 py-3">Country</th>
                    <th className="text-left px-4 py-3">Regions</th>
                    <th className="text-left px-4 py-3">Status</th>
                    <th className="text-left px-4 py-3">Submitted</th>
                    <th className="text-left px-4 py-3">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-800">
                  {filtered.length === 0 && (
                    <tr><td colSpan={6} className="text-center text-gray-500 py-8">No applications found.</td></tr>
                  )}
                  {filtered.map(r => (
                    <tr key={r.id} className="hover:bg-gray-800/50 transition">
                      <td className="px-4 py-3">
                        <div className="font-medium text-white">{r.full_legal_name}</div>
                        <div className="text-gray-400 text-xs">{r.email}</div>
                      </td>
                      <td className="px-4 py-3 text-gray-300">{r.country}</td>
                      <td className="px-4 py-3 text-gray-300 text-xs">{(r.regions || []).join(', ') || '—'}</td>
                      <td className="px-4 py-3">
                        <span className={`px-2 py-0.5 rounded text-xs font-medium ${STATUS_COLORS[r.status] || 'bg-gray-700 text-gray-300'}`}>
                          {r.status}
                        </span>
                        {r.ref_number && <div className="text-xs text-cyan-400 mt-0.5">{r.ref_number}</div>}
                      </td>
                      <td className="px-4 py-3 text-gray-400 text-xs">
                        {new Date(r.created_at).toLocaleDateString()}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex gap-2 flex-wrap">
                          <button onClick={() => { setSelected(r); setRejectReason(''); setActionMsg(''); }}
                            className="px-3 py-1 bg-gray-700 hover:bg-gray-600 text-white text-xs rounded">
                            View
                          </button>
                          {r.cv_url && (
                            <button onClick={() => viewCV(r.id)}
                              className="px-3 py-1 bg-indigo-800 hover:bg-indigo-700 text-white text-xs rounded">
                              CV
                            </button>
                          )}
                          {r.status === 'approved' && (
                            <button onClick={() => downloadLetter(r.id, r.ref_number)}
                              className="px-3 py-1 bg-cyan-800 hover:bg-cyan-700 text-white text-xs rounded">
                              Letter
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Detail drawer */}
      {selected && (
        <div className="fixed inset-0 bg-black/70 z-50 flex justify-end" onClick={() => setSelected(null)}>
          <div className="w-full max-w-xl bg-gray-900 h-full overflow-y-auto p-6 shadow-2xl" onClick={e => e.stopPropagation()}>
            <div className="flex justify-between items-start mb-4">
              <div>
                <h2 className="text-xl font-bold text-white">{selected.full_legal_name}</h2>
                <p className="text-sm text-gray-400">{selected.email} · {selected.phone}</p>
              </div>
              <button onClick={() => setSelected(null)} className="text-gray-400 hover:text-white text-xl">×</button>
            </div>

            <span className={`inline-block px-3 py-1 rounded text-xs font-bold mb-4 ${STATUS_COLORS[selected.status]}`}>
              {selected.status.toUpperCase()}
            </span>

            <div className="space-y-3 text-sm divide-y divide-gray-800">
              {[
                ['Nationality', selected.nationality],
                ['Passport', `${selected.passport_number} (${selected.passport_country})`],
                ['Country', selected.country],
                ['Address', [selected.address_line1, selected.address_line2, selected.city, selected.postal_code].filter(Boolean).join(', ')],
                ['Employer', selected.current_employer || '—'],
                ['Experience', selected.years_experience ? `${selected.years_experience} years` : '—'],
                ['Languages', (selected.languages || []).join(', ')],
                ['Regions', (selected.regions || []).join(', ')],
                ['Industries', (selected.industries || []).join(', ')],
                ['Customer types', (selected.customer_types || []).join(', ')],
                ['Monthly estimate', selected.monthly_estimate || '—'],
                ['LinkedIn', selected.linkedin_url || '—'],
                ['CV', selected.cv_url
                  ? <button onClick={() => viewCV(selected.id)} className="text-cyan-400 underline hover:text-cyan-300 text-xs">View / Download CV</button>
                  : <span className="text-yellow-500">⚠ Not uploaded</span>],
                ['Reference 1', `${selected.ref1_name}, ${selected.ref1_title} @ ${selected.ref1_company} — ${selected.ref1_email} / ${selected.ref1_phone}`],
                ['Reference 2', `${selected.ref2_name}, ${selected.ref2_title} @ ${selected.ref2_company} — ${selected.ref2_email} / ${selected.ref2_phone}`],
                ['Emergency', `${selected.emergency_name} (${selected.emergency_relationship}) — ${selected.emergency_phone}`],
                ['Submitted', new Date(selected.created_at).toLocaleString()],
              ].map(([k, v]) => (
                <div key={k} className="pt-2">
                  <span className="text-gray-400">{k}: </span>
                  <span className="text-white">{v}</span>
                </div>
              ))}

              <div className="pt-2">
                <p className="text-gray-400 mb-1">System Understanding:</p>
                <p className="text-gray-200 text-xs bg-gray-800 p-3 rounded">{selected.system_understanding}</p>
              </div>

              {selected.rejection_reason && (
                <div className="pt-2">
                  <p className="text-gray-400 mb-1">Rejection Reason:</p>
                  <p className="text-red-300 text-sm">{selected.rejection_reason}</p>
                </div>
              )}
            </div>

            {/* Actions */}
            {selected.status !== 'approved' && selected.status !== 'rejected' && (
              <div className="mt-6 space-y-3 border-t border-gray-700 pt-4">
                <button onClick={() => approve(selected.id)}
                  className="w-full py-2 bg-green-700 hover:bg-green-600 text-white font-bold rounded">
                  ✓ Approve & Send Letter
                </button>
                <div>
                  <textarea
                    value={rejectReason}
                    onChange={e => setRejectReason(e.target.value)}
                    placeholder="Rejection reason (required)"
                    rows={2}
                    className="w-full bg-gray-800 border border-gray-600 rounded px-3 py-2 text-white text-sm focus:border-red-400 outline-none resize-none mb-2"
                  />
                  <button onClick={() => reject(selected.id)}
                    className="w-full py-2 bg-red-800 hover:bg-red-700 text-white font-bold rounded">
                    ✗ Reject Application
                  </button>
                </div>
              </div>
            )}

            {selected.status === 'approved' && (
              <div className="mt-6 border-t border-gray-700 pt-4">
                <button onClick={() => downloadLetter(selected.id, selected.ref_number)}
                  className="w-full py-2 bg-cyan-700 hover:bg-cyan-600 text-white font-bold rounded">
                  ⬇ Download Letter of Appointment
                </button>
              </div>
            )}

            {actionMsg && (
              <div className={`mt-3 p-3 rounded text-sm ${actionMsg.startsWith('✅') ? 'text-green-300' : 'text-red-300'}`}>
                {actionMsg}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
