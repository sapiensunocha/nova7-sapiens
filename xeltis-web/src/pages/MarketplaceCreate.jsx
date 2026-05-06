import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { MINERALS_LIST, MINERAL_COLORS, MINERAL_EMOJIS } from '../services/marketplace';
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
        <Link to="/marketplace" className="flex items-center gap-3 p-3 rounded-xl bg-yellow-400/10 border border-yellow-400/30 text-yellow-400 font-bold transition-all"><Store size={20} /> Marketplace</Link>
        <Link to="/projects" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Crosshair size={20} /> Mining Projects</Link>
        <Link to="/community" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Activity size={20} /> Communauté</Link>
        <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Settings size={20} /> Paramètres</Link>
      </nav>
      <div className="p-4 border-t border-white/10 space-y-2">
        <Link to="/profile" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 transition-all"><UserCircle size={20} /> Profil</Link>
        <button onClick={handleLogout} className="flex items-center gap-3 p-3 w-full rounded-xl text-red-400 hover:bg-red-500/10 transition-all"><LogOut size={20} /> Déconnexion</button>
      </div>
    </aside>
  );
}

const UNITS = ['kg', 'ton', 'gram', 'oz'];
const CURRENCIES = ['USD', 'EUR', 'CDF'];
const STEPS = ['Basic Info', 'Location', 'Photos & Submit'];

export default function MarketplaceCreate() {
  const navigate = useNavigate();
  const supabase = window.supabaseClient;
  const [step, setStep] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [locating, setLocating] = useState(false);

  const [form, setForm] = useState({
    title: '', description: '', mineral_type: 'Gold', quantity: '',
    unit: 'kg', price_per_unit: '', currency: 'USD',
    location_name: '', lat: '', lng: '', images: [],
  });

  const set = (k, v) => setForm(f => ({ ...f, [k]: v }));

  const useGPS = async () => {
    setLocating(true);
    try {
      const pos = await new Promise((res, rej) => navigator.geolocation.getCurrentPosition(res, rej));
      set('lat', pos.coords.latitude.toFixed(6));
      set('lng', pos.coords.longitude.toFixed(6));
    } catch { setError('GPS access denied.'); }
    finally { setLocating(false); }
  };

  const handleImageUpload = async (e) => {
    const files = Array.from(e.target.files).slice(0, 5 - form.images.length);
    const urls = [];
    for (const file of files) {
      const path = `listings/${Date.now()}_${file.name}`;
      const { data, error: upErr } = await supabase.storage.from('marketplace-images').upload(path, file, { upsert: true });
      if (!upErr) {
        const { data: { publicUrl } } = supabase.storage.from('marketplace-images').getPublicUrl(path);
        urls.push(publicUrl);
      }
    }
    set('images', [...form.images, ...urls]);
  };

  const submit = async () => {
    setLoading(true); setError('');
    try {
      const { data: { user } } = await supabase.auth.getUser();
      const { error: err } = await supabase.from('marketplace_listings').insert({
        seller_id: user.id,
        title: form.title, description: form.description,
        mineral_type: form.mineral_type, quantity: parseFloat(form.quantity),
        unit: form.unit, price_per_unit: parseFloat(form.price_per_unit),
        currency: form.currency, location_name: form.location_name,
        lat: parseFloat(form.lat) || null, lng: parseFloat(form.lng) || null,
        images: form.images, status: 'active',
      });
      if (err) throw err;
      navigate('/marketplace');
    } catch (e) { setError(e.message); }
    finally { setLoading(false); }
  };

  const mineralColor = MINERAL_COLORS[form.mineral_type] || '#F59E0B';
  const mineralEmoji = MINERAL_EMOJIS[form.mineral_type] || '🪨';

  return (
    <div className="flex min-h-screen bg-black text-white">
      <Sidebar />
      <div className="ml-64 flex-1 overflow-y-auto">
      <div className="max-w-3xl mx-auto px-4 py-10">
        {/* Header */}
        <div className="flex items-center gap-4 mb-8">
          <Link to="/marketplace" className="text-gray-400 hover:text-white">← Back</Link>
          <h1 className="text-2xl font-black text-yellow-400">List a Mineral for Sale</h1>
        </div>

        {/* Progress */}
        <div className="flex gap-2 mb-8">
          {STEPS.map((s, i) => (
            <div key={s} className="flex-1">
              <div className={`h-1 rounded-full mb-2 ${i <= step ? 'bg-yellow-400' : 'bg-white/10'}`} />
              <p className={`text-xs font-bold ${i === step ? 'text-yellow-400' : 'text-gray-500'}`}>{i + 1}. {s}</p>
            </div>
          ))}
        </div>

        <div className="bg-white/5 border border-white/10 rounded-2xl p-8">

          {/* Step 0: Basic Info */}
          {step === 0 && (
            <div className="space-y-6">
              <h2 className="text-lg font-bold text-white">Basic Information</h2>

              <div>
                <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Mineral Type</label>
                <div className="flex flex-wrap gap-2">
                  {MINERALS_LIST.map(m => (
                    <button key={m} onClick={() => set('mineral_type', m)}
                      className="px-3 py-1.5 rounded-full text-sm font-bold border transition-all"
                      style={{ borderColor: MINERAL_COLORS[m], backgroundColor: form.mineral_type === m ? MINERAL_COLORS[m] : 'transparent', color: form.mineral_type === m ? '#000' : MINERAL_COLORS[m] }}>
                      {MINERAL_EMOJIS[m]} {m}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Title</label>
                <input value={form.title} onChange={e => set('title', e.target.value)} placeholder="e.g. High-grade artisanal gold — Kibali region"
                  className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-yellow-400" />
              </div>

              <div>
                <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Description</label>
                <textarea value={form.description} onChange={e => set('description', e.target.value)} rows={4}
                  placeholder="Describe quality, extraction method, certifications..."
                  className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-yellow-400" />
              </div>

              <div className="grid grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Quantity</label>
                  <input type="number" value={form.quantity} onChange={e => set('quantity', e.target.value)} placeholder="0"
                    className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-yellow-400" />
                </div>
                <div>
                  <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Unit</label>
                  <div className="flex gap-2 flex-wrap">
                    {UNITS.map(u => (
                      <button key={u} onClick={() => set('unit', u)}
                        className={`px-3 py-2 rounded-lg text-sm font-bold border transition-all ${form.unit === u ? 'bg-yellow-400 text-black border-yellow-400' : 'border-white/20 text-gray-400'}`}>{u}</button>
                    ))}
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Currency</label>
                  <div className="flex gap-2">
                    {CURRENCIES.map(c => (
                      <button key={c} onClick={() => set('currency', c)}
                        className={`px-3 py-2 rounded-lg text-sm font-bold border transition-all ${form.currency === c ? 'bg-yellow-400 text-black border-yellow-400' : 'border-white/20 text-gray-400'}`}>{c}</button>
                    ))}
                  </div>
                </div>
              </div>

              <div>
                <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Price per {form.unit} ({form.currency})</label>
                <input type="number" value={form.price_per_unit} onChange={e => set('price_per_unit', e.target.value)} placeholder="0.00"
                  className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-yellow-400" />
              </div>

              {/* Live preview card */}
              {form.title && (
                <div className="mt-4 p-4 rounded-xl border-2" style={{ borderColor: mineralColor + '44', backgroundColor: mineralColor + '11' }}>
                  <div className="flex items-center gap-3">
                    <span className="text-3xl">{mineralEmoji}</span>
                    <div>
                      <p className="font-bold text-white">{form.title}</p>
                      <p className="text-sm" style={{ color: mineralColor }}>{form.mineral_type} · {form.quantity || '—'} {form.unit}</p>
                      <p className="text-lg font-black text-yellow-400">{form.price_per_unit || '—'} {form.currency}/{form.unit}</p>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Step 1: Location */}
          {step === 1 && (
            <div className="space-y-6">
              <h2 className="text-lg font-bold text-white">Location</h2>
              <div>
                <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Location Name</label>
                <input value={form.location_name} onChange={e => set('location_name', e.target.value)} placeholder="e.g. Kibali, Haut-Uélé, DRC"
                  className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-yellow-400" />
              </div>
              <button onClick={useGPS} disabled={locating}
                className="flex items-center gap-2 bg-blue-600 hover:bg-blue-700 text-white font-bold px-5 py-3 rounded-xl transition-all disabled:opacity-50">
                📍 {locating ? 'Getting location...' : 'Use my GPS coordinates'}
              </button>
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Latitude</label>
                  <input value={form.lat} onChange={e => set('lat', e.target.value)} placeholder="-2.540100"
                    className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-yellow-400" />
                </div>
                <div>
                  <label className="block text-xs font-bold text-gray-400 mb-2 uppercase tracking-widest">Longitude</label>
                  <input value={form.lng} onChange={e => set('lng', e.target.value)} placeholder="29.854700"
                    className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-yellow-400" />
                </div>
              </div>
              {form.lat && form.lng && (
                <div className="p-3 bg-green-500/10 border border-green-500/30 rounded-xl text-green-400 text-sm font-bold">
                  ✓ Coordinates set: {form.lat}°N, {form.lng}°E
                </div>
              )}
            </div>
          )}

          {/* Step 2: Photos & Submit */}
          {step === 2 && (
            <div className="space-y-6">
              <h2 className="text-lg font-bold text-white">Photos (up to 5)</h2>
              <div className="grid grid-cols-5 gap-3">
                {form.images.map((url, i) => (
                  <div key={i} className="aspect-square rounded-xl overflow-hidden relative group">
                    <img src={url} alt="" className="w-full h-full object-cover" />
                    <button onClick={() => set('images', form.images.filter((_, j) => j !== i))}
                      className="absolute inset-0 bg-black/60 opacity-0 group-hover:opacity-100 flex items-center justify-center text-red-400 font-bold transition-opacity">
                      ✕ Remove
                    </button>
                  </div>
                ))}
                {form.images.length < 5 && (
                  <label className="aspect-square rounded-xl border-2 border-dashed border-white/20 flex flex-col items-center justify-center cursor-pointer hover:border-yellow-400 transition-colors">
                    <span className="text-2xl">📷</span>
                    <span className="text-xs text-gray-500 mt-1">Add photo</span>
                    <input type="file" accept="image/*" multiple className="hidden" onChange={handleImageUpload} />
                  </label>
                )}
              </div>

              {/* Final summary */}
              <div className="p-5 bg-white/5 rounded-xl border border-white/10 space-y-2 text-sm">
                <p className="font-bold text-yellow-400 text-base">Listing Summary</p>
                <p><span className="text-gray-400">Mineral:</span> <span className="text-white font-bold">{mineralEmoji} {form.mineral_type}</span></p>
                <p><span className="text-gray-400">Title:</span> <span className="text-white">{form.title}</span></p>
                <p><span className="text-gray-400">Quantity:</span> <span className="text-white">{form.quantity} {form.unit}</span></p>
                <p><span className="text-gray-400">Price:</span> <span className="text-yellow-400 font-bold">{form.price_per_unit} {form.currency}/{form.unit}</span></p>
                <p><span className="text-gray-400">Location:</span> <span className="text-white">{form.location_name || 'Not set'}</span></p>
                <p><span className="text-gray-400">Photos:</span> <span className="text-white">{form.images.length} uploaded</span></p>
              </div>

              {error && <p className="text-red-400 font-bold text-sm">{error}</p>}
            </div>
          )}

          {/* Navigation */}
          <div className="flex gap-3 mt-8">
            {step > 0 && (
              <button onClick={() => setStep(s => s - 1)}
                className="flex-1 py-3 rounded-xl border border-white/20 text-white font-bold hover:bg-white/5 transition-all">
                ← Back
              </button>
            )}
            {step < 2 ? (
              <button onClick={() => setStep(s => s + 1)}
                className="flex-1 py-3 rounded-xl bg-yellow-400 text-black font-black hover:bg-yellow-500 transition-all">
                Next →
              </button>
            ) : (
              <button onClick={submit} disabled={loading}
                className="flex-1 py-3 rounded-xl bg-yellow-400 text-black font-black hover:bg-yellow-500 transition-all disabled:opacity-60">
                {loading ? 'Publishing...' : '🚀 Publish Listing'}
              </button>
            )}
          </div>
        </div>
      </div>
      </div>
    </div>
  );
}
