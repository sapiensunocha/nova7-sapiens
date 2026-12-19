import React, { useState } from 'react';

const API_BASE = import.meta.env.VITE_API_URL || 'https://nova7-backend-382117221028.us-central1.run.app';

const STATUS_INFO = {
  pending: {
    icon: '⏳',
    color: 'text-yellow-400',
    title: 'Application Received',
    message: 'Your application has been received and is pending review. You will be notified by email once a decision is made.',
  },
  under_review: {
    icon: '🔍',
    color: 'text-blue-400',
    title: 'Under Review',
    message: 'Your application is currently being reviewed. This process typically takes 3–5 business days.',
  },
  approved: {
    icon: '✅',
    color: 'text-green-400',
    title: 'Approved',
    message: 'Congratulations! Your application has been approved. Your Letter of Appointment has been sent to your email address.',
  },
  rejected: {
    icon: '❌',
    color: 'text-red-400',
    title: 'Not Approved',
    message: 'Your application was not approved at this time. See the reason below.',
  },
};

export default function RepresentativeStatus() {
  const [email, setEmail] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  const check = async () => {
    if (!email.trim()) return setError('Please enter your email address.');
    setLoading(true);
    setError('');
    setResult(null);
    try {
      const res = await fetch(`${API_BASE}/api/representative/status/${encodeURIComponent(email.trim().toLowerCase())}`);
      const data = await res.json();
      if (res.status === 404) {
        setError('No application found for this email address. Please check the address and try again.');
      } else if (!res.ok) {
        setError(data.error || 'Error checking status.');
      } else {
        setResult(data);
      }
    } catch (e) {
      setError('Could not connect. Please try again.');
    }
    setLoading(false);
  };

  const info = result ? STATUS_INFO[result.status] || STATUS_INFO.pending : null;

  return (
    <div className="min-h-screen bg-gray-950 text-white flex flex-col items-center justify-center p-6">
      {/* Logo */}
      <div className="mb-8 text-center">
        <img src="/xeltis-logo.png" alt="Xeltis" className="h-10 mx-auto mb-3" />
        <h1 className="text-2xl font-bold text-white">Representative Application Status</h1>
        <p className="text-gray-400 text-sm mt-1">Enter your email to check the status of your application</p>
      </div>

      {/* Search box */}
      <div className="w-full max-w-md space-y-3">
        <div className="flex gap-2">
          <input
            type="email"
            value={email}
            onChange={e => setEmail(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && check()}
            placeholder="your@email.com"
            className="flex-1 bg-gray-800 border border-gray-600 rounded-lg px-4 py-3 text-white focus:border-cyan-400 outline-none"
          />
          <button
            onClick={check}
            disabled={loading}
            className="px-6 py-3 bg-cyan-600 hover:bg-cyan-500 text-white font-bold rounded-lg disabled:opacity-50">
            {loading ? '…' : 'Check'}
          </button>
        </div>

        {error && (
          <div className="bg-red-950 border border-red-700 rounded-lg p-3 text-red-300 text-sm">{error}</div>
        )}
      </div>

      {/* Result */}
      {result && info && (
        <div className="w-full max-w-md mt-6 bg-gray-900 border border-gray-700 rounded-xl overflow-hidden">
          <div className="p-5 border-b border-gray-800">
            <div className={`text-4xl mb-2`}>{info.icon}</div>
            <h2 className={`text-xl font-bold ${info.color}`}>{info.title}</h2>
            <p className="text-gray-300 text-sm mt-1">{info.message}</p>
          </div>

          <div className="divide-y divide-gray-800 text-sm">
            <div className="flex justify-between px-5 py-3">
              <span className="text-gray-400">Name</span>
              <span className="text-white">{result.full_legal_name}</span>
            </div>
            <div className="flex justify-between px-5 py-3">
              <span className="text-gray-400">Email</span>
              <span className="text-white">{email}</span>
            </div>
            <div className="flex justify-between px-5 py-3">
              <span className="text-gray-400">Submitted</span>
              <span className="text-white">{new Date(result.submitted_at).toLocaleDateString()}</span>
            </div>
            {result.ref_number && (
              <div className="flex justify-between px-5 py-3">
                <span className="text-gray-400">Reference Number</span>
                <span className="text-cyan-400 font-mono font-bold">{result.ref_number}</span>
              </div>
            )}
            {result.approved_at && (
              <div className="flex justify-between px-5 py-3">
                <span className="text-gray-400">Approved On</span>
                <span className="text-white">{new Date(result.approved_at).toLocaleDateString()}</span>
              </div>
            )}
            {result.status === 'rejected' && result.rejection_reason && (
              <div className="px-5 py-3">
                <p className="text-gray-400 mb-1">Reason:</p>
                <p className="text-red-300">{result.rejection_reason}</p>
              </div>
            )}
          </div>

          {result.status === 'approved' && (
            <div className="p-5 bg-green-950/30 border-t border-green-800">
              <p className="text-green-300 text-sm">
                Your Letter of Appointment has been sent to <strong>{email}</strong>.
                If you did not receive it, please check your spam folder or contact{' '}
                <a href="mailto:contact@xeltis.org" className="underline">contact@xeltis.org</a>.
              </p>
            </div>
          )}
        </div>
      )}

      {/* Apply link */}
      <div className="mt-8 text-center text-sm text-gray-500">
        Not applied yet?{' '}
        <a href="/representative/apply" className="text-cyan-400 hover:underline">Apply to become a Xeltis representative</a>
      </div>
    </div>
  );
}
