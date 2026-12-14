import React, { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { Save, Mail, Lock, CheckCircle2, AlertCircle, UserCircle, Camera, Languages } from 'lucide-react';
import AppSidebar from '../components/AppSidebar';
import { useTranslation } from 'react-i18next';
import { setLang } from '../lib/i18n';

export default function Settings() {
  const navigate = useNavigate();
  const supabase = window.supabaseClient;
  const { i18n } = useTranslation();

  const [loading, setLoading]               = useState(true);
  const [savingProfile, setSavingProfile]   = useState(false);
  const [updatingEmail, setUpdatingEmail]   = useState(false);
  const [updatingPassword, setUpdatingPassword] = useState(false);
  const [userId, setUserId]                 = useState(null);
  const [toast, setToast]                   = useState({ show: false, message: '', type: 'success' });
  const [avatarPreview, setAvatarPreview]   = useState(null);
  const [uploadingAvatar, setUploadingAvatar] = useState(false);
  const [discountCode, setDiscountCode]     = useState('');
  const [redeemLoading, setRedeemLoading]   = useState(false);
  const [redeemed, setRedeemed]             = useState(false);

  const [profile, setProfile] = useState({ display_name: '', email: '', bio: '', location_name: '', avatar_url: null });
  const [passwords, setPasswords] = useState({ newPassword: '', confirmPassword: '' });
  const [newEmail, setNewEmail]   = useState('');
  const avatarRef = useRef(null);

  const showToast = (message, type = 'success') => {
    setToast({ show: true, message, type });
    setTimeout(() => setToast({ show: false, message: '', type: 'success' }), 4000);
  };

  useEffect(() => {
    const load = async () => {
      if (!supabase) return;
      const { data: { session } } = await supabase.auth.getSession();
      if (!session) { navigate('/login'); return; }
      setUserId(session.user.id);
      const { data } = await supabase
        .from('user_profiles_extended')
        .select('display_name, bio, location_name, avatar_url')
        .eq('id', session.user.id)
        .maybeSingle();
      setProfile({
        display_name: data?.display_name || '',
        email: session.user.email || '',
        bio: data?.bio || '',
        location_name: data?.location_name || '',
        avatar_url: data?.avatar_url || null,
      });
      setLoading(false);
    };
    load();
  }, [navigate, supabase]);

  const handleAvatarChange = async (e) => {
    const file = e.target.files?.[0];
    if (!file || !userId) return;
    setAvatarPreview(URL.createObjectURL(file));
    setUploadingAvatar(true);
    try {
      const ext = file.name.split('.').pop();
      const path = `avatars/${userId}.${ext}`;
      const { error: uploadErr } = await supabase.storage.from('user-avatars').upload(path, file, { upsert: true });
      if (uploadErr) throw uploadErr;
      const { data: { publicUrl } } = supabase.storage.from('user-avatars').getPublicUrl(path);
      // upsert instead of update — creates the row if the user has no profile yet
      const { error: dbErr } = await supabase.from('user_profiles_extended')
        .upsert({ id: userId, avatar_url: publicUrl }, { onConflict: 'id' });
      if (dbErr) throw dbErr;
      setProfile(p => ({ ...p, avatar_url: publicUrl }));
      showToast('Profile photo updated!');
    } catch (err) {
      showToast(`Photo upload failed: ${err.message}`, 'error');
      setAvatarPreview(null);
    } finally {
      setUploadingAvatar(false);
    }
  };

  const handleSaveProfile = async () => {
    setSavingProfile(true);
    try {
      const { error } = await supabase.from('user_profiles_extended')
        .upsert({ id: userId, display_name: profile.display_name, bio: profile.bio, location_name: profile.location_name }, { onConflict: 'id' });
      if (error) throw error;
      showToast('Profile saved successfully!');
    } catch (err) {
      showToast(`Error: ${err.message}`, 'error');
    } finally {
      setSavingProfile(false);
    }
  };

  const handleUpdateEmail = async () => {
    if (!newEmail) return showToast('Please enter a new email address.', 'error');
    setUpdatingEmail(true);
    try {
      const { error } = await supabase.auth.updateUser({ email: newEmail });
      if (error) throw error;
      showToast('Confirmation sent to your new address. Check your inbox.');
      setNewEmail('');
    } catch (err) {
      showToast(`Error: ${err.message}`, 'error');
    } finally {
      setUpdatingEmail(false);
    }
  };

  const handleUpdatePassword = async () => {
    if (passwords.newPassword !== passwords.confirmPassword) return showToast('Passwords do not match.', 'error');
    if (passwords.newPassword.length < 6) return showToast('Password must be at least 6 characters.', 'error');
    setUpdatingPassword(true);
    try {
      const { error } = await supabase.auth.updateUser({ password: passwords.newPassword });
      if (error) throw error;
      showToast('Password updated successfully!');
      setPasswords({ newPassword: '', confirmPassword: '' });
    } catch (err) {
      showToast(`Error: ${err.message}`, 'error');
    } finally {
      setUpdatingPassword(false);
    }
  };

  const handleRedeemCode = async () => {
    if (!discountCode.trim()) return;
    setRedeemLoading(true);
    try {
      const { data, error } = await supabase.rpc('redeem_discount_code', { p_code: discountCode.trim().toUpperCase() });
      if (error) throw error;
      if (data?.success) {
        setRedeemed(true);
        setDiscountCode('');
        showToast('🎉 Code activated! Your subscription is now unlocked.', 'success');
      } else {
        showToast(data?.error || 'Invalid or already used code.', 'error');
      }
    } catch (e) {
      showToast(e.message || 'Could not redeem code.', 'error');
    } finally {
      setRedeemLoading(false);
    }
  };

  const inp = "w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-yellow-400 transition-all";
  const lbl = "block text-xs font-semibold text-gray-400 mb-1.5 uppercase tracking-wider";

  if (loading) {
    return (
      <div className="min-h-screen bg-black flex items-center justify-center text-yellow-400 font-bold">
        <div className="animate-spin rounded-full h-10 w-10 border-t-2 border-b-2 border-yellow-400 mr-3" />
        Loading settings...
      </div>
    );
  }

  const avatarSrc = avatarPreview || profile.avatar_url;
  const initial   = (profile.display_name || profile.email)[0]?.toUpperCase() || 'X';

  return (
    <div className="flex min-h-screen bg-black text-white font-sans">

      {/* Toast */}
      {toast.show && (
        <div className={`fixed top-20 lg:top-8 left-1/2 -translate-x-1/2 z-[100] flex items-center gap-3 px-6 py-3 rounded-full shadow-2xl backdrop-blur-md border font-bold text-sm ${
          toast.type === 'error' ? 'bg-red-500/20 border-red-500/50 text-red-100' : 'bg-green-500/20 border-green-500/50 text-green-100'
        }`}>
          {toast.type === 'error' ? <AlertCircle size={18} /> : <CheckCircle2 size={18} />}
          {toast.message}
        </div>
      )}

      <div className="fixed top-[-10%] left-[-5%] w-[500px] h-[500px] bg-yellow-500/10 rounded-full blur-[150px] pointer-events-none" />

      <AppSidebar active="settings" />

      <main className="lg:ml-64 page-main p-4 lg:p-8 w-full relative z-10 overflow-y-auto min-h-screen">
        <div className="max-w-2xl mx-auto space-y-6">

          <h1 className="text-2xl lg:text-3xl font-bold tracking-tight">Account Settings</h1>

          {/* Profile */}
          <section className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-6 lg:p-8">
            <h2 className="text-base font-bold text-white mb-6 flex items-center gap-3 border-b border-white/10 pb-4">
              <UserCircle size={18} className="text-yellow-400" /> Profile Information
            </h2>

            {/* Avatar */}
            <div className="flex items-center gap-5 mb-6">
              <div className="relative flex-shrink-0">
                {avatarSrc
                  ? <img
                      src={avatarSrc}
                      alt="Avatar"
                      className="w-20 h-20 rounded-full object-cover border-2 border-yellow-400/60"
                      onError={e => { e.target.style.display = 'none'; e.target.nextSibling.style.display = 'flex'; }}
                    />
                  : null}
                <div
                  className="w-20 h-20 rounded-full bg-yellow-400/20 border-2 border-yellow-400/50 flex items-center justify-center text-yellow-400 font-black text-2xl"
                  style={{ display: avatarSrc ? 'none' : 'flex' }}
                >{initial}</div>
                <button
                  onClick={() => avatarRef.current?.click()}
                  disabled={uploadingAvatar}
                  className="absolute bottom-0 right-0 w-7 h-7 rounded-full bg-yellow-400 flex items-center justify-center text-black hover:bg-yellow-300 transition-colors shadow-lg disabled:opacity-60"
                >
                  {uploadingAvatar
                    ? <div className="w-3 h-3 border-t border-black rounded-full animate-spin" />
                    : <Camera size={13} />
                  }
                </button>
                <input ref={avatarRef} type="file" accept="image/*" className="hidden" onChange={handleAvatarChange} />
              </div>
              <div>
                <p className="text-white font-bold text-sm">Profile Photo</p>
                <p className="text-gray-500 text-xs mt-0.5">Tap the camera icon to upload</p>
              </div>
            </div>

            <div className="space-y-4">
              <div>
                <label className={lbl}>Display Name</label>
                <input type="text" className={inp} value={profile.display_name}
                  onChange={e => setProfile(p => ({ ...p, display_name: e.target.value }))} placeholder="Your name" />
              </div>
              <div>
                <label className={lbl}>Location</label>
                <input type="text" className={inp} value={profile.location_name}
                  onChange={e => setProfile(p => ({ ...p, location_name: e.target.value }))} placeholder="City, Country" />
              </div>
              <div>
                <label className={lbl}>Bio</label>
                <textarea rows={3} className={`${inp} resize-none`} value={profile.bio}
                  onChange={e => setProfile(p => ({ ...p, bio: e.target.value }))}
                  placeholder="Tell the community about yourself..." />
              </div>
            </div>

            <button onClick={handleSaveProfile} disabled={savingProfile}
              className="mt-6 w-full bg-yellow-400 hover:bg-yellow-300 text-black font-bold py-3 rounded-xl transition-all flex items-center justify-center gap-2 disabled:opacity-60">
              {savingProfile ? <div className="w-5 h-5 border-t-2 border-b-2 border-black rounded-full animate-spin" /> : <Save size={18} />}
              Save Profile
            </button>
          </section>

          {/* Security */}
          <section className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-6 lg:p-8">
            <h2 className="text-base font-bold text-white mb-6 flex items-center gap-3 border-b border-white/10 pb-4">
              <Lock size={18} className="text-red-400" /> Account Security
            </h2>

            <div className="space-y-6">
              <div>
                <h3 className="text-white font-semibold mb-3 flex items-center gap-2 text-sm">
                  <Mail size={15} className="text-gray-400" /> Change Email Address
                </h3>
                <div className="space-y-2">
                  <input type="email" disabled value={profile.email} className={`${inp} opacity-40 cursor-not-allowed`} />
                  <div className="flex gap-2">
                    <input type="email" value={newEmail} onChange={e => setNewEmail(e.target.value)}
                      placeholder="New email address" className={`${inp} flex-1`} />
                    <button onClick={handleUpdateEmail} disabled={updatingEmail}
                      className="bg-blue-600 hover:bg-blue-500 text-white font-bold px-5 py-3 rounded-xl transition-all disabled:opacity-60 whitespace-nowrap text-sm">
                      {updatingEmail ? '...' : 'Update'}
                    </button>
                  </div>
                </div>
              </div>

              <div className="pt-6 border-t border-white/5">
                <h3 className="text-white font-semibold mb-3 flex items-center gap-2 text-sm">
                  <Lock size={15} className="text-gray-400" /> Change Password
                </h3>
                <div className="space-y-2">
                  <input type="password" value={passwords.newPassword}
                    onChange={e => setPasswords(p => ({ ...p, newPassword: e.target.value }))}
                    placeholder="New password" className={inp} />
                  <div className="flex gap-2">
                    <input type="password" value={passwords.confirmPassword}
                      onChange={e => setPasswords(p => ({ ...p, confirmPassword: e.target.value }))}
                      placeholder="Confirm new password" className={`${inp} flex-1`} />
                    <button onClick={handleUpdatePassword} disabled={updatingPassword}
                      className="bg-red-600 hover:bg-red-500 text-white font-bold px-5 py-3 rounded-xl transition-all disabled:opacity-60 whitespace-nowrap text-sm">
                      {updatingPassword ? '...' : 'Update'}
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </section>

          {/* Language */}
          <section className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-6 lg:p-8">
            <h2 className="text-base font-bold text-white mb-6 flex items-center gap-3 border-b border-white/10 pb-4">
              <Languages size={18} className="text-yellow-400" /> Language
            </h2>
            <p className="text-gray-400 text-sm mb-4">Choose the language used across the platform.</p>
            <div className="flex gap-3">
              {[{ code: 'en', label: 'English' }, { code: 'fr', label: 'Français' }].map(({ code, label }) => (
                <button
                  key={code}
                  onClick={() => setLang(code)}
                  className={`flex-1 py-3 rounded-xl font-bold text-sm border transition-all ${
                    i18n.language === code
                      ? 'bg-yellow-400 text-black border-yellow-400'
                      : 'bg-white/5 text-gray-300 border-white/10 hover:border-yellow-400/50 hover:text-white'
                  }`}
                >
                  {label}
                  {i18n.language === code && <span className="ml-2 text-[10px] font-black opacity-70">✓</span>}
                </button>
              ))}
            </div>
          </section>

          {/* Product Tour */}
          <section className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-6 lg:p-8">
            <h2 className="text-base font-bold text-white mb-4 flex items-center gap-3 border-b border-white/10 pb-4">
              <span>🗺️</span> Product Tour
            </h2>
            <p className="text-gray-400 text-sm mb-5">Relaunch the guided NOVA7 onboarding to rediscover key features.</p>
            <button
              onClick={() => {
                if (userId) localStorage.removeItem(`xeltis_onboarding_v1_${userId}`);
                localStorage.removeItem('xeltis_onboarding_v1');
                window.location.href = '/map';
              }}
              className="flex items-center gap-2 bg-white/5 hover:bg-white/10 border border-white/10 hover:border-yellow-400/40 text-white font-semibold px-5 py-3 rounded-xl transition-all text-sm"
            >
              <span>🧭</span> Restart Tour
            </button>
          </section>

          {/* Discount / Access Code */}
          <section className="bg-white/5 backdrop-blur border border-yellow-400/20 rounded-2xl p-6 lg:p-8">
            <h2 className="text-base font-bold text-white mb-2 flex items-center gap-3 border-b border-white/10 pb-4">
              <span className="text-xl">🎟️</span> Access Code
            </h2>
            <p className="text-gray-400 text-sm mb-5">Enter a discount code to unlock your subscription for free.</p>

            {redeemed ? (
              <div className="flex flex-col items-center gap-3 py-4">
                <div className="text-4xl">✅</div>
                <p className="text-green-400 font-bold text-lg">Subscription Unlocked</p>
                <p className="text-gray-400 text-sm">Full access granted via discount code.</p>
              </div>
            ) : (
              <div className="flex gap-3">
                <input
                  type="text"
                  value={discountCode}
                  onChange={e => setDiscountCode(e.target.value.toUpperCase())}
                  placeholder="XELTIS-XXXXXXXX"
                  className={`${inp} flex-1 font-mono tracking-widest`}
                  maxLength={17}
                />
                <button
                  onClick={handleRedeemCode}
                  disabled={redeemLoading || !discountCode.trim()}
                  className="bg-yellow-400 hover:bg-yellow-300 text-black font-bold px-6 py-3 rounded-xl transition-all disabled:opacity-50 whitespace-nowrap"
                >
                  {redeemLoading ? '...' : 'Apply'}
                </button>
              </div>
            )}
          </section>

        </div>
      </main>
    </div>
  );
}
