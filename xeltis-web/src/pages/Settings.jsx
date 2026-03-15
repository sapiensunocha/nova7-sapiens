import React, { useState, useEffect, useRef } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { 
  LayoutDashboard, Map as MapIcon, Store, TrendingUp, Settings as SettingsIcon, 
  UserCircle, LogOut, Activity, Save, Mail, Lock, Upload, CheckCircle2, AlertCircle
} from 'lucide-react';

export default function Settings() {
  const navigate = useNavigate();
  const supabase = window.supabaseClient;

  // State Management
  const [loading, setLoading] = useState(true);
  const [savingProfile, setSavingProfile] = useState(false);
  const [updatingEmail, setUpdatingEmail] = useState(false);
  const [updatingPassword, setUpdatingPassword] = useState(false);
  const [userId, setUserId] = useState(null);
  const [toast, setToast] = useState({ show: false, message: '', type: 'success' });

  // Form State
  const [profile, setProfile] = useState({
    full_name: '',
    email: '',
    address: '',
    date_of_birth: '',
    avatar_url: null,
    fingerprint_url: null,
    signature_url: null
  });

  // Password State
  const [passwords, setPasswords] = useState({ newPassword: '', confirmPassword: '' });
  const [newEmail, setNewEmail] = useState('');

  // File Refs
  const avatarRef = useRef(null);
  const fingerprintRef = useRef(null);
  const signatureRef = useRef(null);

  const showToast = (message, type = 'success') => {
    setToast({ show: true, message, type });
    setTimeout(() => setToast({ show: false, message: '', type: 'success' }), 4000);
  };

  useEffect(() => {
    const fetchSettingsData = async () => {
      if (!supabase) return;

      const { data: { session } } = await supabase.auth.getSession();
      if (!session) {
        navigate('/login');
        return;
      }

      setUserId(session.user.id);

      const { data, error } = await supabase
        .from('profiles')
        .select('*')
        .eq('id', session.user.id)
        .single();

      if (!error && data) {
        setProfile({
          full_name: data.full_name || '',
          email: session.user.email || '',
          address: data.address || '',
          date_of_birth: data.date_of_birth || '',
          avatar_url: data.avatar_url,
          fingerprint_url: data.fingerprint_url,
          signature_url: data.signature_url
        });
      }
      setLoading(false);
    };

    fetchSettingsData();
  }, [navigate, supabase]);

  const handleLogout = async () => {
    if (supabase) await supabase.auth.signOut();
    navigate('/login');
  };

  const handleFileUpload = (e, field) => {
    const file = e.target.files[0];
    if (file) {
      const url = URL.createObjectURL(file);
      setProfile(prev => ({ ...prev, [field]: url }));
    }
  };

  // In a real production app, this would upload the file to Supabase Storage first
  const handleUpdateProfile = async () => {
    setSavingProfile(true);
    try {
      const { error } = await supabase
        .from('profiles')
        .update({
          full_name: profile.full_name,
          address: profile.address,
          date_of_birth: profile.date_of_birth,
          // Note: To make file saving fully functional, you must upload to Supabase Storage buckets here
          updated_at: new Date()
        })
        .eq('id', userId);

      if (error) throw error;
      showToast("Profil mis à jour avec succès!");
    } catch (error) {
      showToast(`Erreur: ${error.message}`, 'error');
    } finally {
      setSavingProfile(false);
    }
  };

  const handleUpdateEmail = async () => {
    if (!newEmail) return showToast("Veuillez entrer une adresse email.", 'error');
    setUpdatingEmail(true);
    try {
      const { error } = await supabase.auth.updateUser({ email: newEmail });
      if (error) throw error;
      showToast("Un email de confirmation a été envoyé à votre nouvelle adresse.");
      setNewEmail('');
    } catch (error) {
      showToast(`Erreur: ${error.message}`, 'error');
    } finally {
      setUpdatingEmail(false);
    }
  };

  const handleUpdatePassword = async () => {
    if (passwords.newPassword !== passwords.confirmPassword) {
      return showToast("Les mots de passe ne correspondent pas.", 'error');
    }
    if (passwords.newPassword.length < 6) {
      return showToast("Le mot de passe doit contenir au moins 6 caractères.", 'error');
    }

    setUpdatingPassword(true);
    try {
      const { error } = await supabase.auth.updateUser({ password: passwords.newPassword });
      if (error) throw error;
      showToast("Mot de passe mis à jour avec succès!");
      setPasswords({ newPassword: '', confirmPassword: '' });
    } catch (error) {
      showToast(`Erreur: ${error.message}`, 'error');
    } finally {
      setUpdatingPassword(false);
    }
  };

  const inputClass = "w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-yellow-400 focus:border-transparent transition-all backdrop-blur-sm";
  const labelClass = "block text-sm font-medium text-gray-400 mb-1.5 uppercase tracking-wider";

  if (loading) {
    return (
      <div className="min-h-screen bg-black flex flex-col items-center justify-center text-yellow-400 font-bold">
        <div className="animate-spin rounded-full h-12 w-12 border-t-2 border-b-2 border-yellow-400 mb-4"></div>
        Chargement des paramètres...
      </div>
    );
  }

  return (
    <div className="flex min-h-screen bg-black text-white overflow-hidden relative font-sans">
      
      {/* Toast Notification */}
      {toast.show && (
        <div className={`fixed top-8 left-1/2 transform -translate-x-1/2 z-[100] flex items-center gap-3 px-6 py-3 rounded-full shadow-2xl backdrop-blur-md border ${toast.type === 'error' ? 'bg-red-500/20 border-red-500/50 text-red-100' : 'bg-green-500/20 border-green-500/50 text-green-100'} animate-fade-in`}>
          {toast.type === 'error' ? <AlertCircle size={20} /> : <CheckCircle2 size={20} />}
          <span className="font-bold">{toast.message}</span>
        </div>
      )}

      {/* Background Orbs */}
      <div className="fixed top-[-10%] left-[-5%] w-[500px] h-[500px] bg-yellow-500/20 rounded-full blur-[150px] pointer-events-none"></div>
      <div className="fixed bottom-[-10%] right-[-5%] w-[600px] h-[600px] bg-blue-600/10 rounded-full blur-[150px] pointer-events-none"></div>

      {/* Sidebar */}
      <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-50">
        <div className="p-6 border-b border-white/10 flex justify-center">
          <img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} />
        </div>
        <nav className="flex-1 p-4 space-y-2">
          <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><LayoutDashboard size={20} /> Portefeuille</Link>
          <Link to="/map" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><MapIcon size={20} /> Smart Grid</Link>
          <Link to="/resources" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Store size={20} /> Marketplace</Link>
          <Link to="/community" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Activity size={20} /> Communauté</Link>
          <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl bg-yellow-400 text-black font-bold shadow-lg shadow-yellow-400/20"><SettingsIcon size={20} /> Paramètres</Link>
        </nav>
        <div className="p-4 border-t border-white/10 space-y-2">
          <Link to="/profile" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 transition-all"><UserCircle size={20} /> Profil</Link>
          <button onClick={handleLogout} className="flex items-center gap-3 p-3 w-full rounded-xl text-red-400 hover:bg-red-500/10 transition-all"><LogOut size={20} /> Déconnexion</button>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="ml-64 p-8 w-full relative z-10 overflow-y-auto h-screen">
        
        <div className="max-w-4xl mx-auto space-y-8">
          
          <h1 className="text-3xl font-bold mb-8 tracking-tight">Paramètres du Compte</h1>

          {/* Identity Section */}
          <section className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-8 shadow-2xl">
            <h2 className="text-xl font-bold text-white mb-6 flex items-center border-b border-white/10 pb-4"><UserCircle className="mr-3 text-yellow-400"/> Identité & Informations</h2>
            
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mb-6">
              <div>
                <label className={labelClass}>Nom Complet</label>
                <input type="text" className={inputClass} value={profile.full_name} onChange={(e) => setProfile({...profile, full_name: e.target.value})} placeholder="Jean Dupont" />
              </div>
              <div>
                <label className={labelClass}>Date de Naissance</label>
                <input type="date" className={inputClass} value={profile.date_of_birth} onChange={(e) => setProfile({...profile, date_of_birth: e.target.value})} />
              </div>
              <div className="md:col-span-2">
                <label className={labelClass}>Adresse Postale (Facultatif)</label>
                <input type="text" className={inputClass} value={profile.address} onChange={(e) => setProfile({...profile, address: e.target.value})} placeholder="123 Rue Principale, Paris, France" />
              </div>
            </div>

            {/* Document Uploads */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8 pt-6 border-t border-white/5">
              
              {/* Avatar Upload */}
              <div>
                <label className={labelClass}>Photo de Profil</label>
                <div className="mt-2 flex flex-col items-start gap-4">
                  <div className="w-24 h-24 rounded-full border-2 border-yellow-400 overflow-hidden bg-black/50 flex items-center justify-center">
                    {profile.avatar_url ? <img src={profile.avatar_url} alt="Avatar" className="w-full h-full object-cover" /> : <UserCircle size={40} className="text-gray-600" />}
                  </div>
                  <input type="file" ref={avatarRef} className="hidden" accept="image/*" onChange={(e) => handleFileUpload(e, 'avatar_url')} />
                  <button onClick={() => avatarRef.current.click()} className="bg-white/10 hover:bg-white/20 border border-white/20 text-white px-4 py-2 rounded-lg text-sm font-bold transition-all flex items-center"><Upload size={16} className="mr-2"/> Modifier</button>
                </div>
              </div>

              {/* Fingerprint Upload */}
              <div>
                <label className={labelClass}>Empreinte Digitale</label>
                <div className="mt-2 flex flex-col items-start gap-4">
                  <div className="w-24 h-24 rounded-xl border border-white/20 overflow-hidden bg-black/50 flex items-center justify-center">
                    {profile.fingerprint_url ? <img src={profile.fingerprint_url} alt="Fingerprint" className="w-full h-full object-cover" /> : <div className="text-gray-600 font-bold text-xs uppercase">Vide</div>}
                  </div>
                  <input type="file" ref={fingerprintRef} className="hidden" accept="image/*" onChange={(e) => handleFileUpload(e, 'fingerprint_url')} />
                  <button onClick={() => fingerprintRef.current.click()} className="bg-white/10 hover:bg-white/20 border border-white/20 text-white px-4 py-2 rounded-lg text-sm font-bold transition-all flex items-center"><Upload size={16} className="mr-2"/> Fichier</button>
                </div>
              </div>

              {/* Signature Upload */}
              <div>
                <label className={labelClass}>Signature Manuscrite</label>
                <div className="mt-2 flex flex-col items-start gap-4">
                  <div className="w-full h-24 rounded-xl border border-white/20 overflow-hidden bg-white flex items-center justify-center p-2">
                    {profile.signature_url ? <img src={profile.signature_url} alt="Signature" className="w-full h-full object-contain" /> : <div className="text-gray-400 font-bold text-xs uppercase">Vide</div>}
                  </div>
                  <input type="file" ref={signatureRef} className="hidden" accept="image/*" onChange={(e) => handleFileUpload(e, 'signature_url')} />
                  <button onClick={() => signatureRef.current.click()} className="bg-white/10 hover:bg-white/20 border border-white/20 text-white px-4 py-2 rounded-lg text-sm font-bold transition-all flex items-center"><Upload size={16} className="mr-2"/> Fichier</button>
                </div>
              </div>

            </div>

            <button onClick={handleUpdateProfile} disabled={savingProfile} className="w-full bg-yellow-400 hover:bg-yellow-500 text-black font-bold py-3 rounded-xl transition-all shadow-lg flex items-center justify-center disabled:opacity-70">
              {savingProfile ? <div className="animate-spin rounded-full h-5 w-5 border-t-2 border-b-2 border-black mr-2"></div> : <Save className="mr-2" size={20}/>}
              Enregistrer les Informations
            </button>
          </section>

          {/* Security Section */}
          <section className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-8 shadow-2xl">
            <h2 className="text-xl font-bold text-white mb-6 flex items-center border-b border-white/10 pb-4"><Lock className="mr-3 text-red-400"/> Sécurité du Compte</h2>
            
            <div className="space-y-8">
              {/* Email Update */}
              <div>
                <h3 className="text-white font-bold mb-4 flex items-center"><Mail className="mr-2 text-gray-400" size={18}/> Modifier l'Adresse E-mail</h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <input type="email" disabled value={profile.email} className={`${inputClass} opacity-50 cursor-not-allowed`} />
                  <div className="flex gap-2">
                    <input type="email" value={newEmail} onChange={(e) => setNewEmail(e.target.value)} placeholder="Nouvel e-mail" className={inputClass} />
                    <button onClick={handleUpdateEmail} disabled={updatingEmail} className="bg-blue-600 hover:bg-blue-700 text-white font-bold px-6 py-3 rounded-xl transition-all shadow-lg disabled:opacity-70 whitespace-nowrap">
                      {updatingEmail ? '...' : 'Modifier'}
                    </button>
                  </div>
                </div>
              </div>

              {/* Password Update */}
              <div className="pt-6 border-t border-white/5">
                <h3 className="text-white font-bold mb-4 flex items-center"><Lock className="mr-2 text-gray-400" size={18}/> Changer le Mot de Passe</h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <input type="password" value={passwords.newPassword} onChange={(e) => setPasswords({...passwords, newPassword: e.target.value})} placeholder="Nouveau mot de passe" className={inputClass} />
                  <div className="flex gap-2">
                    <input type="password" value={passwords.confirmPassword} onChange={(e) => setPasswords({...passwords, confirmPassword: e.target.value})} placeholder="Confirmer" className={inputClass} />
                    <button onClick={handleUpdatePassword} disabled={updatingPassword} className="bg-red-600 hover:bg-red-700 text-white font-bold px-6 py-3 rounded-xl transition-all shadow-lg disabled:opacity-70 whitespace-nowrap">
                      {updatingPassword ? '...' : 'Modifier'}
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </section>

        </div>
      </main>
    </div>
  );
}