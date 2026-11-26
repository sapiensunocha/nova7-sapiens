import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { Loader2, Eye, EyeOff } from 'lucide-react';

const countriesList = [
  "Afghanistan", "Albania", "Algeria", "Angola", "Argentina", "Australia", "Austria", 
  "Belgium", "Brazil", "Canada", "Chile", "China", "Colombia", "Democratic Republic of the Congo", 
  "Egypt", "France", "Germany", "Ghana", "India", "Indonesia", "Italy", "Japan", "Kenya", 
  "Madagascar", "Mali", "Mexico", "Morocco", "Namibia", "Nigeria", "Peru", "Russia", 
  "South Africa", "Spain", "Tanzania", "United Kingdom", "United States of America", "Zambia", "Zimbabwe"
];

const orgRoles = [
  "Artisan Minier / Mineur Artisanal",
  "Entreprise Minière (Nationale ou Internationale)",
  "Géologue / Chercheur",
  "ONG / Association Humanitaire",
  "INGO / Organisation Internationale Non-Gouvernementale",
  "Organisation des Nations Unies / Agence Onusienne",
  "Institut de Recherche / Université",
  "Gouvernement / Autorité Publique",
  "Bailleur de Fonds / Fondation",
  "Consultant / Expert Indépendant",
  "Journaliste / Média",
  "Fournisseur d'Équipements / Services",
  "Investisseur / Financier",
  "Autre"
];

const rolesRequiringCompanyDetails = [
  "Entreprise Minière (Nationale ou Internationale)",
  "ONG / Association Humanitaire",
  "INGO / Organisation Internationale Non-Gouvernementale",
  "Organisation des Nations Unies / Agence Onusienne",
  "Institut de Recherche / Université",
  "Gouvernement / Autorité Publique",
  "Bailleur de Fonds / Fondation",
  "Fournisseur d'Équipements / Services",
  "Investisseur / Financier"
];

export default function Register() {
  const navigate = useNavigate();
  const supabase = window.supabaseClient;

  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [successMsg, setSuccessMsg] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  // Form State
  const [formData, setFormData] = useState({
    fullName: '', email: '', phoneNumber: '', country: '', city: '', dateOfBirth: '',
    password: '', confirmPassword: '', orgRole: '', companyName: '', companyType: '',
    countryOfOperation: '', numEmployees: '', companyWebsite: '',
    yearsInSector: '', licenses: '', expertise: '',
    notificationMethod: 'Email', agreeTerms: false,
    agreePrivacy: false, dataVerification: false, interests: []
  });

  const handleRegister = async (e) => {
    e.preventDefault();
    setErrorMsg('');
    setSuccessMsg('');

    if (formData.password !== formData.confirmPassword) {
      return setErrorMsg("Passwords do not match.");
    }
    if (!formData.agreeTerms || !formData.agreePrivacy || !formData.dataVerification) {
      return setErrorMsg("You must accept all terms and conditions.");
    }

    setLoading(true);

    try {
      // Removed the unused 'data' variable to satisfy ESLint
      const { error } = await supabase.auth.signUp({
        email: formData.email.trim().toLowerCase(),
        password: formData.password,
        options: {
          emailRedirectTo: 'https://app.xeltis.org/email-verification',
          data: {
            full_name: formData.fullName,
            phone_number: formData.phoneNumber,
            city: formData.city,
            country: formData.country,
            org_role: formData.orgRole,
            company_name: formData.companyName
          }
        }
      });

      if (error) throw error;
      
      setSuccessMsg("Registration successful! Please check your email to verify your account.");
      setTimeout(() => navigate('/login'), 4000);
      
    } catch (error) {
      setErrorMsg(`Registration failed: ${error.message}`);
    } finally {
      setLoading(false);
    }
  };

  const inputClass = "w-full bg-white/5 border border-white/10 rounded-lg px-4 py-3 text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-yellow-400 focus:border-transparent transition-all backdrop-blur-sm";
  const labelClass = "block text-sm font-medium text-gray-300 mb-1";
  const sectionClass = "text-xl font-bold text-yellow-400 border-b border-white/10 pb-2 mb-6 mt-10";

  return (
    <div className="min-h-screen bg-black py-12 px-4 sm:px-6 lg:px-8 relative overflow-x-hidden">
      
      {/* Glassmorphism Background Effects */}
      <div className="fixed top-0 left-0 w-full h-full pointer-events-none">
        <div className="absolute top-[-10%] left-[-10%] w-[40%] h-[40%] bg-yellow-500/10 rounded-full blur-[120px]"></div>
        <div className="absolute bottom-[-10%] right-[-10%] w-[40%] h-[40%] bg-blue-500/10 rounded-full blur-[120px]"></div>
      </div>

      <div className="max-w-4xl mx-auto relative z-10">
        
        {/* Header */}
        <div className="text-center mb-10">
          <img src="/xeltis-logo.png" alt="Xeltis" className="h-16 mx-auto mb-6" style={{ filter: 'brightness(0) invert(1)' }} />
          <h1 className="text-3xl font-bold text-white tracking-wide">Create Your Xeltis Account</h1>
          <p className="text-gray-400 mt-2">Rejoignez la plateforme d'intelligence minière et humanitaire.</p>
        </div>

        {/* Main Form Container (Apple Glass Effect) */}
        <div className="bg-white/5 backdrop-blur-xl border border-white/10 rounded-2xl shadow-2xl p-8 sm:p-10">
          
          <form onSubmit={handleRegister} className="space-y-6">
            
            {/* SECTION 1 */}
            <h2 className={sectionClass}>1. Personal Information</h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div><label className={labelClass}>Full Name</label><input type="text" required className={inputClass} placeholder="John Doe" value={formData.fullName} onChange={e => setFormData({...formData, fullName: e.target.value})} /></div>
              <div><label className={labelClass}>Email Address</label><input type="email" required className={inputClass} placeholder="you@example.com" value={formData.email} onChange={e => setFormData({...formData, email: e.target.value})} /></div>
              <div><label className={labelClass}>Phone Number</label><input type="tel" required className={inputClass} placeholder="+1234567890" value={formData.phoneNumber} onChange={e => setFormData({...formData, phoneNumber: e.target.value})} /></div>
              <div>
                <label className={labelClass}>Country</label>
                <select required className={`${inputClass} appearance-none`} value={formData.country} onChange={e => setFormData({...formData, country: e.target.value})}>
                  <option value="" disabled>Select your country</option>
                  {countriesList.map(c => <option key={c} value={c} className="bg-gray-900">{c}</option>)}
                </select>
              </div>
              <div><label className={labelClass}>City</label><input type="text" required className={inputClass} placeholder="Johannesburg" value={formData.city} onChange={e => setFormData({...formData, city: e.target.value})} /></div>
              <div><label className={labelClass}>Date of Birth</label><input type="date" required className={inputClass} value={formData.dateOfBirth} onChange={e => setFormData({...formData, dateOfBirth: e.target.value})} /></div>
            </div>

            {/* SECTION 2 */}
            <h2 className={sectionClass}>2. Account Security</h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div className="relative">
                <label className={labelClass}>Password</label>
                <input type={showPassword ? "text" : "password"} required className={inputClass} placeholder="••••••••" value={formData.password} onChange={e => setFormData({...formData, password: e.target.value})} />
                <button type="button" onClick={() => setShowPassword(!showPassword)} className="absolute right-4 top-10 text-gray-400 hover:text-white transition-colors">{showPassword ? <EyeOff size={18}/> : <Eye size={18}/>}</button>
              </div>
              <div className="relative">
                <label className={labelClass}>Confirm Password</label>
                <input type={showConfirmPassword ? "text" : "password"} required className={inputClass} placeholder="••••••••" value={formData.confirmPassword} onChange={e => setFormData({...formData, confirmPassword: e.target.value})} />
                <button type="button" onClick={() => setShowConfirmPassword(!showConfirmPassword)} className="absolute right-4 top-10 text-gray-400 hover:text-white transition-colors">{showConfirmPassword ? <EyeOff size={18}/> : <Eye size={18}/>}</button>
              </div>
            </div>

            {/* SECTION 3 */}
            <h2 className={sectionClass}>3. Votre Profil</h2>
            <div>
              <label className={labelClass}>Rôle / Type d'organisation</label>
              <select required className={`${inputClass} appearance-none`} value={formData.orgRole} onChange={e => setFormData({...formData, orgRole: e.target.value})}>
                <option value="" disabled>Sélectionnez un rôle...</option>
                {orgRoles.map(r => <option key={r} value={r} className="bg-gray-900">{r}</option>)}
              </select>
            </div>

            {/* SECTION 4 (Conditional) */}
            {rolesRequiringCompanyDetails.includes(formData.orgRole) && (
              <div className="animate-fade-in">
                <h2 className={sectionClass}>4. Votre Organisation</h2>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                  <div><label className={labelClass}>Nom de l'organisation</label><input type="text" className={inputClass} placeholder="Ex: Oxfam, Barrick Gold, PNUD..." value={formData.companyName} onChange={e => setFormData({...formData, companyName: e.target.value})} /></div>
                  <div>
                    <label className={labelClass}>Company Type</label>
                    <select className={`${inputClass} appearance-none`} value={formData.companyType} onChange={e => setFormData({...formData, companyType: e.target.value})}>
                      <option value="" disabled>Select type</option>
                      <option value="ONG / Association" className="bg-gray-900">ONG / Association</option>
                      <option value="INGO" className="bg-gray-900">INGO</option>
                      <option value="Entreprise Privée" className="bg-gray-900">Entreprise Privée</option>
                      <option value="Institution Publique / Gouvernement" className="bg-gray-900">Institution Publique / Gouvernement</option>
                      <option value="Organisation Internationale (ONU, etc.)" className="bg-gray-900">Organisation Internationale (ONU, etc.)</option>
                      <option value="Institut de Recherche / Université" className="bg-gray-900">Institut de Recherche / Université</option>
                      <option value="Fondation / Bailleur" className="bg-gray-900">Fondation / Bailleur</option>
                      <option value="Autre" className="bg-gray-900">Autre</option>
                    </select>
                  </div>
                </div>
              </div>
            )}

            {/* CONSENT */}
            <h2 className={sectionClass}>Consent & Terms</h2>
            <div className="space-y-3">
              <label className="flex items-center gap-3 text-sm text-gray-300 cursor-pointer">
                <input type="checkbox" required className="w-5 h-5 rounded border-gray-600 bg-black/50 accent-yellow-400" checked={formData.agreeTerms} onChange={e => setFormData({...formData, agreeTerms: e.target.checked})} />
                <span>I accept the <a href="/terms-of-service" className="text-yellow-400 hover:underline">Terms of Service</a></span>
              </label>
              <label className="flex items-center gap-3 text-sm text-gray-300 cursor-pointer">
                <input type="checkbox" required className="w-5 h-5 rounded border-gray-600 bg-black/50 accent-yellow-400" checked={formData.agreePrivacy} onChange={e => setFormData({...formData, agreePrivacy: e.target.checked})} />
                <span>I accept the <a href="/privacy-policy" className="text-yellow-400 hover:underline">Privacy Policy</a></span>
              </label>
              <label className="flex items-center gap-3 text-sm text-gray-300 cursor-pointer">
                <input type="checkbox" required className="w-5 h-5 rounded border-gray-600 bg-black/50 accent-yellow-400" checked={formData.dataVerification} onChange={e => setFormData({...formData, dataVerification: e.target.checked})} />
                <span>I consent to identity and data verification</span>
              </label>
            </div>

            {/* ALERTS */}
            {errorMsg && <div className="p-4 rounded-lg bg-red-500/10 border border-red-500/50 text-red-400 font-semibold text-center">{errorMsg}</div>}
            {successMsg && <div className="p-4 rounded-lg bg-green-500/10 border border-green-500/50 text-green-400 font-semibold text-center">{successMsg}</div>}

            {/* SUBMIT */}
            <button type="submit" disabled={loading} className="w-full mt-8 bg-yellow-400 text-black font-bold py-4 rounded-xl hover:bg-yellow-500 transition-all flex items-center justify-center shadow-lg disabled:opacity-70">
              {loading ? <Loader2 className="animate-spin mr-2" /> : null}
              Create Account
            </button>

          </form>

          <div className="mt-8 text-center pt-6 border-t border-white/10">
            <p className="text-gray-400">
              Already have an account? <Link to="/login" className="text-yellow-400 font-bold hover:underline ml-2">Sign In</Link>
            </p>
          </div>

        </div>
      </div>
    </div>
  );
}