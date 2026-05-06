import React, { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { LayoutDashboard, Map as MapIcon, Store, Settings, UserCircle, LogOut, Crosshair, Activity } from 'lucide-react';

function Sidebar() {
  const navigate = useNavigate();
  const handleLogout = async () => {
    if (window.supabaseClient) await window.supabaseClient.auth.signOut();
    navigate('/login');
  };
  return (
    <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-50">
      <div className="p-6 border-b border-white/10 flex justify-center">
        <img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} />
      </div>
      <nav className="flex-1 p-4 space-y-2">
        <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><LayoutDashboard size={20} /> Portefeuille</Link>
        <Link to="/map" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><MapIcon size={20} /> Smart Grid</Link>
        <Link to="/marketplace" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Store size={20} /> Marketplace</Link>
        <Link to="/projects" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Crosshair size={20} /> Mining Projects</Link>
        <Link to="/community" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Activity size={20} /> Communauté</Link>
        <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Settings size={20} /> Paramètres</Link>
      </nav>
      <div className="p-4 border-t border-white/10 space-y-2">
        <Link to="/profile" className="flex items-center gap-3 p-3 rounded-xl bg-yellow-400/10 border border-yellow-400/30 text-yellow-400 font-bold transition-all"><UserCircle size={20} /> Profil</Link>
        <button onClick={handleLogout} className="flex items-center gap-3 p-3 w-full rounded-xl text-red-400 hover:bg-red-500/10 transition-all"><LogOut size={20} /> Déconnexion</button>
      </div>
    </aside>
  );
}

const STAGES = [
  { id: 'email',        label: 'Email Verified',     icon: '✉️', desc: 'Confirmed via Supabase auth' },
  { id: 'identity',     label: 'Identity',           icon: '🪪', desc: 'Government-issued ID' },
  { id: 'professional', label: 'Professional',       icon: '⛏️', desc: 'Mining license or credentials' },
  { id: 'location',     label: 'Location',           icon: '📍', desc: 'GPS-verified address' },
  { id: 'verified_plus',label: 'Verified Plus',      icon: '⭐', desc: 'Full seller access unlocked' },
];

export default function ProfileVerification() {
  const supabase = window.supabaseClient;
  const [step, setStep] = useState(1);
  const [verification, setVerification] = useState(null);
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [locating, setLocating] = useState(false);
  const [form, setForm] = useState({
    fullName: '', dob: '', idFront: null, idBack: null,
    licenseDoc: null, role: '', address: '', lat: '', lng: '',
  });
  const [success, setSuccess] = useState('');
  const [error, setError] = useState('');

  useEffect(() => { init(); }, []);

  const init = async () => {
    const { data: { user } } = await supabase.auth.getUser();
    setUser(user);
    const { data } = await supabase.from('user_verification').select('*').eq('user_id', user.id).single();
    setVerification(data);
    if (data?.stage === 'identity') setStep(2);
    else if (data?.stage === 'professional') setStep(3);
    else if (data?.stage === 'location') setStep(4);
    else if (data?.stage === 'verified_plus') setStep(5);
    setLoading(false);
  };

  const set = (k, v) => setForm(f => ({ ...f, [k]: v }));

  const uploadDoc = async (file, path) => {
    const { error } = await supabase.storage.from('verification-docs').upload(path, file, { upsert: true });
    if (error) throw error;
    const { data: { publicUrl } } = supabase.storage.from('verification-docs').getPublicUrl(path);
    return publicUrl;
  };

  const useGPS = async () => {
    setLocating(true);
    try {
      const pos = await new Promise((res, rej) => navigator.geolocation.getCurrentPosition(res, rej, { timeout: 10000 }));
      set('lat', pos.coords.latitude.toFixed(6));
      set('lng', pos.coords.longitude.toFixed(6));
    } catch { setError('GPS access denied. Enter coordinates manually.'); }
    finally { setLocating(false); }
  };

  const submitStep = async () => {
    setSubmitting(true); setError(''); setSuccess('');
    try {
      const uid = user.id;
      if (step === 2) {
        const frontUrl = form.idFront ? await uploadDoc(form.idFront, `${uid}/id_front_${Date.now()}`) : null;
        const backUrl  = form.idBack  ? await uploadDoc(form.idBack,  `${uid}/id_back_${Date.now()}`)  : null;
        await supabase.from('user_verification').upsert({
          user_id: uid, stage: 'identity', status: 'pending',
          identity_doc_url: JSON.stringify({ front: frontUrl, back: backUrl, name: form.fullName, dob: form.dob }),
        });
      } else if (step === 3) {
        const licUrl = form.licenseDoc ? await uploadDoc(form.licenseDoc, `${uid}/license_${Date.now()}`) : null;
        await supabase.from('user_verification').update({
          stage: 'professional', status: 'pending',
          professional_doc_url: JSON.stringify({ url: licUrl, role: form.role }),
        }).eq('user_id', uid);
      } else if (step === 4) {
        await supabase.from('user_verification').update({
          stage: 'location', status: 'pending',
          notes: JSON.stringify({ address: form.address, lat: form.lat, lng: form.lng }),
        }).eq('user_id', uid);
      }
      setSuccess('Submitted! Xeltis team will review within 24–48 hours.');
      setStep(s => Math.min(s + 1, 5));
    } catch (e) { setError(e.message); }
    finally { setSubmitting(false); }
  };

  const currentStageIndex = STAGES.findIndex(s => s.id === verification?.stage) + 1;

  if (loading) return (
    <div className="flex min-h-screen bg-black">
      <Sidebar />
      <div className="ml-64 flex-1 flex items-center justify-center text-yellow-400 font-bold">Loading...</div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-black text-white">
      <Sidebar />
      <div className="ml-64 flex-1 overflow-y-auto">
      <div className="max-w-2xl mx-auto px-4 py-10">
        <Link to="/profile" className="text-gray-400 hover:text-white text-sm mb-6 block">← Profile</Link>
        <h1 className="text-2xl font-black text-yellow-400 mb-2">Profile Verification</h1>
        <p className="text-gray-400 text-sm mb-8">Complete verification to unlock full marketplace access and seller trust badges.</p>

        {/* Stage progress */}
        <div className="flex gap-2 mb-8">
          {STAGES.map((s, i) => {
            const done = i < step - 1 || verification?.stage === 'verified_plus';
            const active = i === step - 1;
            return (
              <div key={s.id} className="flex-1">
                <div className={`h-1.5 rounded-full mb-2 transition-all ${done ? 'bg-green-400' : active ? 'bg-yellow-400' : 'bg-white/10'}`} />
                <p className={`text-xs font-bold hidden sm:block ${done ? 'text-green-400' : active ? 'text-yellow-400' : 'text-gray-600'}`}>{s.icon} {s.label}</p>
              </div>
            );
          })}
        </div>

        {verification?.stage === 'verified_plus' ? (
          <div className="bg-green-500/10 border border-green-500/30 rounded-2xl p-8 text-center">
            <p className="text-5xl mb-4">⭐</p>
            <p className="text-2xl font-black text-green-400 mb-2">Fully Verified</p>
            <p className="text-gray-300">Your account has Verified Plus status. You can buy and sell freely on the Xeltis Marketplace.</p>
            <Link to="/marketplace/create" className="inline-block mt-6 px-6 py-3 bg-yellow-400 text-black font-black rounded-xl hover:bg-yellow-500 transition-all">
              🚀 List a Mineral for Sale
            </Link>
          </div>
        ) : (
          <div className="bg-white/5 border border-white/10 rounded-2xl p-8">
            {/* Step 1: Email */}
            {step === 1 && (
              <div className="space-y-4">
                <h2 className="text-lg font-bold">✉️ Step 1: Email</h2>
                <div className="p-4 bg-green-500/10 border border-green-500/30 rounded-xl">
                  <p className="text-green-400 font-bold">✓ Email verified</p>
                  <p className="text-gray-400 text-sm mt-1">{user?.email}</p>
                </div>
                <button onClick={() => setStep(2)} className="w-full py-3 bg-yellow-400 text-black font-black rounded-xl hover:bg-yellow-500 transition-all">
                  Continue to Identity →
                </button>
              </div>
            )}

            {/* Step 2: Identity */}
            {step === 2 && (
              <div className="space-y-5">
                <h2 className="text-lg font-bold">🪪 Step 2: Identity Verification</h2>
                <div>
                  <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Full name (as on ID)</label>
                  <input value={form.fullName} onChange={e => set('fullName', e.target.value)} placeholder="Jean-Pierre Kabila"
                    className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-yellow-400" />
                </div>
                <div>
                  <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Date of birth</label>
                  <input type="date" value={form.dob} onChange={e => set('dob', e.target.value)}
                    className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white focus:outline-none focus:ring-2 focus:ring-yellow-400" />
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">ID Front</label>
                    <label className="flex flex-col items-center justify-center h-28 border-2 border-dashed border-white/20 rounded-xl cursor-pointer hover:border-yellow-400 transition-colors">
                      {form.idFront ? <span className="text-green-400 text-sm font-bold">✓ {form.idFront.name}</span> : <><span className="text-2xl">📄</span><span className="text-xs text-gray-500 mt-1">Upload front</span></>}
                      <input type="file" accept="image/*,application/pdf" className="hidden" onChange={e => set('idFront', e.target.files[0])} />
                    </label>
                  </div>
                  <div>
                    <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">ID Back</label>
                    <label className="flex flex-col items-center justify-center h-28 border-2 border-dashed border-white/20 rounded-xl cursor-pointer hover:border-yellow-400 transition-colors">
                      {form.idBack ? <span className="text-green-400 text-sm font-bold">✓ {form.idBack.name}</span> : <><span className="text-2xl">📄</span><span className="text-xs text-gray-500 mt-1">Upload back</span></>}
                      <input type="file" accept="image/*,application/pdf" className="hidden" onChange={e => set('idBack', e.target.files[0])} />
                    </label>
                  </div>
                </div>
              </div>
            )}

            {/* Step 3: Professional */}
            {step === 3 && (
              <div className="space-y-5">
                <h2 className="text-lg font-bold">⛏️ Step 3: Professional Credentials</h2>
                <div>
                  <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Your role</label>
                  <select value={form.role} onChange={e => set('role', e.target.value)}
                    className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white focus:outline-none focus:ring-2 focus:ring-yellow-400">
                    <option value="">Select role...</option>
                    {['Artisanal Miner', 'Industrial Mining Company', 'Geologist', 'Investor', 'Equipment Supplier', 'Logistics Provider', 'Government Official'].map(r => (
                      <option key={r} value={r}>{r}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Mining License / Credential</label>
                  <label className="flex flex-col items-center justify-center h-28 border-2 border-dashed border-white/20 rounded-xl cursor-pointer hover:border-yellow-400 transition-colors">
                    {form.licenseDoc ? <span className="text-green-400 text-sm font-bold">✓ {form.licenseDoc.name}</span> : <><span className="text-2xl">📋</span><span className="text-xs text-gray-500 mt-1">Upload license/credential (PDF or image)</span></>}
                    <input type="file" accept="image/*,application/pdf" className="hidden" onChange={e => set('licenseDoc', e.target.files[0])} />
                  </label>
                </div>
              </div>
            )}

            {/* Step 4: Location */}
            {step === 4 && (
              <div className="space-y-5">
                <h2 className="text-lg font-bold">📍 Step 4: Location Verification</h2>
                <div>
                  <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Address / Region</label>
                  <input value={form.address} onChange={e => set('address', e.target.value)} placeholder="Kinshasa, DRC"
                    className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-yellow-400" />
                </div>
                <button onClick={useGPS} disabled={locating} className="flex items-center gap-2 bg-blue-600 hover:bg-blue-700 text-white font-bold px-5 py-3 rounded-xl transition-all disabled:opacity-50">
                  📍 {locating ? 'Getting GPS...' : 'Verify with GPS'}
                </button>
                {form.lat && <p className="text-green-400 text-sm font-bold">✓ GPS confirmed: {form.lat}°N, {form.lng}°E</p>}
              </div>
            )}

            {/* Step 5: Done */}
            {step === 5 && (
              <div className="text-center space-y-4">
                <p className="text-5xl">⏳</p>
                <h2 className="text-xl font-black text-yellow-400">Under Review</h2>
                <p className="text-gray-300">Your documents have been submitted. The Xeltis team will verify your identity and credentials within 24–48 hours.</p>
                <p className="text-gray-400 text-sm">You'll receive an email notification when your account is upgraded to Verified Plus.</p>
              </div>
            )}

            {error && <p className="text-red-400 text-sm font-bold mt-4">{error}</p>}
            {success && <p className="text-green-400 text-sm font-bold mt-4">{success}</p>}

            {step < 5 && step > 1 && (
              <div className="flex gap-3 mt-8">
                <button onClick={() => setStep(s => s - 1)} className="flex-1 py-3 border border-white/20 rounded-xl text-gray-400 font-bold hover:bg-white/5">← Back</button>
                <button onClick={submitStep} disabled={submitting} className="flex-1 py-3 bg-yellow-400 text-black font-black rounded-xl hover:bg-yellow-500 disabled:opacity-50">
                  {submitting ? 'Submitting...' : step === 4 ? 'Submit for Review' : 'Save & Continue →'}
                </button>
              </div>
            )}
          </div>
        )}
      </div>
      </div>
    </div>
  );
}
