import React, { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { 
  LayoutDashboard, Map as MapIcon, Store, TrendingUp, Settings, 
  UserCircle, LogOut, Activity, Mail, Phone, MapPin, Calendar, 
  Briefcase, Building2, Globe, Pickaxe, Target, Box
} from 'lucide-react';

// 1. MOVED OUTSIDE: Fixes the ESLint "Cannot create components during render" error
const InfoCard = ({ icon, label, value }) => {
  return (
    <div className="flex items-start gap-4 p-5 rounded-2xl bg-white/5 border border-white/10 hover:bg-white/10 transition-colors shadow-lg">
      <div className="p-3 rounded-xl bg-yellow-400/10 text-yellow-400 border border-yellow-400/20 shadow-inner">
        {React.createElement(icon, { size: 24 })}
      </div>
      <div className="overflow-hidden">
        <p className="text-sm text-gray-400 font-medium mb-1 uppercase tracking-wider">{label}</p>
        <p className="text-lg font-bold text-white truncate">{value || <span className="text-gray-600 italic">Non spécifié</span>}</p>
      </div>
    </div>
  );
};

export default function Profile() {
  const navigate = useNavigate();
  const supabase = window.supabaseClient;

  const [loading, setLoading] = useState(true);
  const [profile, setProfile] = useState(null);

  useEffect(() => {
    const fetchProfile = async () => {
      if (!supabase) return;

      const { data: { session } } = await supabase.auth.getSession();
      if (!session) {
        navigate('/login');
        return;
      }

      const user = session.user;
      const meta = user.user_metadata || {};

      // Read from user_profiles_extended (primary) + auth metadata (personal info)
      const { data: ext } = await supabase
        .from('user_profiles_extended')
        .select('*')
        .eq('id', user.id)
        .maybeSingle();

      setProfile({
        full_name:    ext?.display_name || meta.full_name || meta.display_name || user.email?.split('@')[0] || 'Utilisateur',
        email:        user.email,
        role:         ext?.role || meta.org_role || '',
        avatar_url:   ext?.avatar_url || meta.avatar_url || null,
        phone_number: meta.phone_number || '',
        country:      meta.country || '',
        city:         meta.city || '',
        company_name: meta.company_name || '',
        org_role:     meta.org_role || '',
        bio:          ext?.bio || '',
        username:     ext?.username || '',
        is_verified:  ext?.is_verified || false,
        minerals_specialty: ext?.minerals_specialty || '',
      });

      setLoading(false);
    };

    fetchProfile();
  }, [navigate, supabase]);

  const handleLogout = async () => {
    if (supabase) await supabase.auth.signOut();
    navigate('/login');
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-black flex flex-col items-center justify-center text-yellow-400 font-bold">
        <div className="animate-spin rounded-full h-12 w-12 border-t-2 border-b-2 border-yellow-400 mb-4"></div>
        Chargement du profil sécurisé...
      </div>
    );
  }

  // Safely parse interests
  const interestsList = profile?.interests 
    ? (Array.isArray(profile.interests) ? profile.interests : profile.interests.split(',').map(s => s.trim()))
    : [];

  return (
    <div className="flex min-h-screen bg-black text-white overflow-hidden relative font-sans">
      
      {/* Apple Glass Background Orbs */}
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
          <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 hover:text-white transition-all"><Settings size={20} /> Paramètres</Link>
        </nav>
        <div className="p-4 border-t border-white/10 space-y-2">
          <Link to="/profile" className="flex items-center gap-3 p-3 rounded-xl bg-yellow-400 text-black font-bold shadow-lg shadow-yellow-400/20"><UserCircle size={20} /> Profil</Link>
          <button onClick={handleLogout} className="flex items-center gap-3 p-3 w-full rounded-xl text-red-400 hover:bg-red-500/10 transition-all"><LogOut size={20} /> Déconnexion</button>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="lg:ml-64 page-main p-8 w-full relative z-10 overflow-y-auto h-screen">
        
        <div className="max-w-5xl mx-auto">
          {/* Identity Header */}
          <div className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-10 mb-8 shadow-2xl flex flex-col md:flex-row items-center gap-8">
            <div className="relative">
              <div className="w-32 h-32 rounded-full bg-gradient-to-br from-yellow-400 to-yellow-600 p-1 shadow-2xl shadow-yellow-500/20">
                <div className="w-full h-full rounded-full bg-black flex items-center justify-center overflow-hidden">
                  {profile?.avatar_url ? (
                    <img
                      src={profile.avatar_url}
                      alt="Avatar"
                      className="w-full h-full object-cover"
                      onError={e => { e.target.style.display = 'none'; e.target.nextSibling.style.display = 'block'; }}
                    />
                  ) : null}
                  <span
                    className="text-5xl font-bold text-yellow-400"
                    style={{ display: profile?.avatar_url ? 'none' : 'block' }}
                  >{profile?.full_name?.charAt(0) || 'U'}</span>
                </div>
              </div>
              <div className="absolute bottom-2 right-2 w-5 h-5 bg-green-500 border-2 border-black rounded-full shadow-lg"></div>
            </div>
            <div className="text-center md:text-left flex-1">
              <h1 className="text-4xl font-bold text-white mb-2">{profile?.full_name || 'Utilisateur Xeltis'}</h1>
              <div className="flex flex-wrap items-center justify-center md:justify-start gap-3">
                <span className="bg-white/10 text-yellow-400 px-4 py-1.5 rounded-full text-sm font-bold border border-yellow-400/20 flex items-center shadow-lg">
                  <Briefcase size={16} className="mr-2" />
                  {profile?.org_role || profile?.role || 'Rôle non spécifié'}
                </span>
                <span className="text-gray-400 text-sm flex items-center">
                  <Mail size={16} className="mr-1" /> {profile?.email}
                </span>
              </div>
            </div>
            <div className="hidden md:block">
              <Link to="/settings" className="bg-white/10 hover:bg-white/20 border border-white/20 text-white px-6 py-3 rounded-full font-bold transition-all flex items-center backdrop-blur-md">
                <Settings className="mr-2" size={18}/> Éditer
              </Link>
            </div>
          </div>

          {/* Personal Information Grid */}
          <div className="mb-8">
            <h2 className="text-2xl font-bold text-white mb-6 flex items-center"><UserCircle className="mr-3 text-yellow-400"/> Informations Personnelles</h2>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              <InfoCard icon={Phone} label="Téléphone" value={profile?.phone_number} />
              <InfoCard icon={MapPin} label="Pays / Région" value={profile?.country} />
              <InfoCard icon={Building2} label="Ville" value={profile?.city} />
              <InfoCard icon={Calendar} label="Date de Naissance" value={profile?.date_of_birth} />
            </div>
          </div>

          {/* Mining Activity Section */}
          <div className="mb-8">
            <h2 className="text-2xl font-bold text-white mb-6 flex items-center"><Pickaxe className="mr-3 text-yellow-400"/> Détails de l'Activité Minière</h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <InfoCard icon={Box} label="Minéraux Ciblés" value={profile?.minerals_extracted} />
              <InfoCard icon={Target} label="Lieu des Opérations" value={profile?.operations_location} />
              <InfoCard icon={TrendingUp} label="Production / Capacité Annuelle" value={profile?.annual_production} />
            </div>
          </div>

          {/* Company Details (Only shows if they entered a company name) */}
          {profile?.company_name && (
            <div className="mb-8">
              <h2 className="text-2xl font-bold text-white mb-6 flex items-center"><Building2 className="mr-3 text-yellow-400"/> Informations de l'Entreprise</h2>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <InfoCard icon={Building2} label="Nom de l'Entreprise" value={profile.company_name} />
                <InfoCard icon={Briefcase} label="Type d'Entité" value={profile.company_type} />
                {profile.company_website && (
                  <div className="flex items-start gap-4 p-5 rounded-2xl bg-white/5 border border-white/10 shadow-lg">
                    <div className="p-3 rounded-xl bg-blue-500/10 text-blue-400 border border-blue-500/20">
                      <Globe size={24} />
                    </div>
                    <div className="overflow-hidden">
                      <p className="text-sm text-gray-400 font-medium mb-1 uppercase tracking-wider">Site Web</p>
                      <a href={profile.company_website.startsWith('http') ? profile.company_website : `https://${profile.company_website}`} target="_blank" rel="noopener noreferrer" className="text-lg font-bold text-blue-400 hover:underline truncate block">
                        {profile.company_website}
                      </a>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Interests Tags */}
          <div className="mb-12">
            <h2 className="text-2xl font-bold text-white mb-6 flex items-center"><Activity className="mr-3 text-yellow-400"/> Secteurs d'Intérêt</h2>
            <div className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-3xl p-8 shadow-xl">
              {interestsList.length > 0 ? (
                <div className="flex flex-wrap gap-3">
                  {interestsList.map((interest, idx) => (
                    <span key={idx} className="bg-yellow-400/10 text-yellow-400 border border-yellow-400/20 px-5 py-2 rounded-full text-sm font-bold shadow-sm">
                      {interest}
                    </span>
                  ))}
                </div>
              ) : (
                <p className="text-gray-500 italic">Aucun domaine d'intérêt spécifique n'a été sélectionné lors de l'inscription.</p>
              )}
            </div>
          </div>

        </div>
      </main>
    </div>
  );
}