import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { Loader2, Eye, EyeOff, Satellite, FileText, MapPin } from 'lucide-react';
import SEO from '../components/SEO';

const orgRoles = [
  "Geologist / Researcher",
  "Junior Mining Company",
  "Concession Owner",
  "Mining Investor",
  "Field Operations",
  "Mining Operations",
  "Government / Institutional",
  "Responsible Mining / ESG",
  "Other Professional"
];

export default function Register() {
  const navigate = useNavigate();
  const supabase = window.supabaseClient;

  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [formData, setFormData] = useState({
    fullName: '', email: '', password: '', orgRole: '',
    agreeTerms: false, agreePrivacy: false
  });

  const handleRegister = async (e) => {
    e.preventDefault();
    setErrorMsg('');

    if (formData.password.length < 8) {
      return setErrorMsg("Password must be at least 8 characters.");
    }
    if (!formData.agreeTerms || !formData.agreePrivacy) {
      return setErrorMsg("Please accept the Terms of Service and Privacy Policy.");
    }

    setLoading(true);
    try {
      const { error } = await supabase.auth.signUp({
        email: formData.email.trim().toLowerCase(),
        password: formData.password,
        options: {
          emailRedirectTo: 'https://app.xeltis.org/email-verification',
          data: {
            full_name: formData.fullName,
            org_role: formData.orgRole
          }
        }
      });
      if (error) throw error;
      navigate('/email-verification');
    } catch (err) {
      setErrorMsg(err.message || 'Registration failed. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const inputClass = "w-full bg-white/5 border border-white/10 rounded-lg px-4 py-3 text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-[#F5C842] focus:border-transparent transition-all";
  const labelClass = "block text-sm font-medium text-gray-300 mb-1.5";

  return (
    <>
      <SEO title="Create Account" description="Create your NOVA7 by XELTIS account to access AI-powered mineral prospectivity screening and report generation." canonical="/register" />
      <div className="min-h-screen bg-[#060D1A] flex flex-col">
      {/* Skip navigation */}
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:absolute focus:top-4 focus:left-4 focus:z-50 focus:bg-yellow-400 focus:text-black focus:font-bold focus:px-4 focus:py-2 focus:rounded-lg"
      >
        Skip to main content
      </a>

      <div className="fixed inset-0 pointer-events-none overflow-hidden">
        <div className="absolute top-[-20%] left-[-10%] w-[50%] h-[50%] bg-[#F5C842]/5 rounded-full blur-[140px]" />
        <div className="absolute bottom-[-10%] right-[-10%] w-[40%] h-[40%] bg-[#3A7BD5]/8 rounded-full blur-[120px]" />
      </div>

      <div className="flex-1 flex flex-col items-center justify-center px-4 py-12 relative z-10">

        <div className="text-center mb-8">
          <img src="/xeltis-logo.png" alt="NOVA7 by XELTIS" className="h-12 mx-auto mb-5" style={{ filter: 'brightness(0) invert(1)' }} />
          <h1 className="text-2xl font-bold text-white tracking-wide">Create your NOVA7 account</h1>
          <p className="text-gray-400 mt-2 text-sm">Start screening mineral prospects in 60 seconds.</p>
        </div>

        <div className="flex gap-6 mb-8 text-center">
          {[
            { icon: <Satellite size={18} className="text-[#F5C842]" />, label: 'Satellite scanning' },
            { icon: <FileText size={18} className="text-[#00E6B4]" />, label: 'JORC / NI43-101' },
            { icon: <MapPin size={18} className="text-[#3A7BD5]" />, label: 'Field intelligence' },
          ].map(({ icon, label }) => (
            <div key={label} className="flex flex-col items-center gap-1">
              {icon}
              <span className="text-xs text-gray-400">{label}</span>
            </div>
          ))}
        </div>

        <div className="w-full max-w-md bg-white/4 backdrop-blur-xl border border-white/8 rounded-2xl shadow-2xl p-8">
          <form id="main-content" onSubmit={handleRegister} className="space-y-5">

            <div>
              <label htmlFor="reg-fullName" className={labelClass}>Full name</label>
              <input
                id="reg-fullName" type="text" required autoComplete="name"
                className={inputClass} placeholder="Dr. Jane Muamba"
                value={formData.fullName} onChange={e => setFormData({ ...formData, fullName: e.target.value })}
              />
            </div>

            <div>
              <label htmlFor="reg-email" className={labelClass}>Email address</label>
              <input
                id="reg-email" type="email" required autoComplete="email"
                className={inputClass} placeholder="you@example.com"
                value={formData.email} onChange={e => setFormData({ ...formData, email: e.target.value })}
              />
            </div>

            <div>
              <label htmlFor="reg-password" className={labelClass}>Password</label>
              <div className="relative">
                <input
                  id="reg-password" type={showPassword ? 'text' : 'password'} required autoComplete="new-password"
                  className={inputClass} placeholder="Min. 8 characters"
                  value={formData.password} onChange={e => setFormData({ ...formData, password: e.target.value })}
                />
                <button
                  type="button" aria-label={showPassword ? 'Hide password' : 'Show password'}
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-400 hover:text-white transition-colors p-1.5 min-w-[32px] min-h-[32px] flex items-center justify-center"
                >
                  {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
              </div>
            </div>

            <div>
              <label htmlFor="reg-role" className={labelClass}>Your role</label>
              <select
                id="reg-role" required
                className={`${inputClass} appearance-none`}
                value={formData.orgRole} onChange={e => setFormData({ ...formData, orgRole: e.target.value })}
              >
                <option value="" disabled>Select your role…</option>
                {orgRoles.map(r => <option key={r} value={r} className="bg-gray-900">{r}</option>)}
              </select>
            </div>

            <div className="space-y-3 pt-1">
              <label className="flex items-start gap-3 text-sm text-gray-300 cursor-pointer">
                <input
                  type="checkbox" required aria-required="true"
                  className="w-4 h-4 mt-0.5 rounded accent-[#F5C842] flex-shrink-0"
                  checked={formData.agreeTerms} onChange={e => setFormData({ ...formData, agreeTerms: e.target.checked })}
                />
                <span>I accept the <a href="/terms-of-service" className="text-[#F5C842] hover:underline">Terms of Service</a></span>
              </label>
              <label className="flex items-start gap-3 text-sm text-gray-300 cursor-pointer">
                <input
                  type="checkbox" required aria-required="true"
                  className="w-4 h-4 mt-0.5 rounded accent-[#F5C842] flex-shrink-0"
                  checked={formData.agreePrivacy} onChange={e => setFormData({ ...formData, agreePrivacy: e.target.checked })}
                />
                <span>I accept the <a href="/privacy-policy" className="text-[#F5C842] hover:underline">Privacy Policy</a></span>
              </label>
            </div>

            {errorMsg && (
              <div role="alert" className="p-3 rounded-lg bg-red-500/10 border border-red-500/40 text-red-400 text-sm text-center">
                {errorMsg}
              </div>
            )}

            <button
              type="submit" disabled={loading}
              className="w-full bg-[#F5C842] text-[#060D1A] font-bold py-3.5 rounded-xl hover:bg-[#f0bb30] transition-all flex items-center justify-center shadow-lg disabled:opacity-60 mt-2"
            >
              {loading ? <Loader2 className="animate-spin mr-2" size={18} /> : null}
              Create Account
            </button>

          </form>

          <p className="mt-6 text-center text-sm text-gray-400">
            Already have an account?{' '}
            <Link to="/login" className="text-[#F5C842] font-semibold hover:underline">Sign in</Link>
          </p>
        </div>

        <p className="mt-6 text-xs text-gray-400 text-center max-w-sm">
          Additional professional details can be completed in your account settings after registration.
        </p>
      </div>
    </div>
    </>
  );
}
