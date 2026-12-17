import React, { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { Loader2, Eye, EyeOff } from 'lucide-react';
import SEO from '../components/SEO';

export default function Login() {
  const navigate = useNavigate();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [unconfirmedEmail, setUnconfirmedEmail] = useState('');
  const [resendStatus, setResendStatus] = useState(''); // '' | 'sending' | 'sent' | 'error'
  const [showPassword, setShowPassword] = useState(false);
  const [lang, setLang] = useState('en');

  // Supabase reference from window (initialized in your main.jsx or index.html)
  const supabase = window.supabaseClient; 

  const translations = {
    fr: {
      welcome: "Bienvenue",
      subtitle: "Connectez-vous pour continuer vers votre tableau de bord Xeltis.",
      email: "Adresse e-mail",
      pass: "Mot de passe",
      forgot: "Mot de passe oublié ?",
      btn: "Se connecter",
      new: "Nouveau sur Xeltis ?",
      privacy: "Politique de confidentialité",
      terms: "Conditions d'utilisation",
      appTitle: "Application Mobile",
      appSub: "Analysez sur le terrain, même sans connexion",
      android: "Télécharger pour Android",
      ios: "App Store — Bientôt disponible",
    },
    en: {
      welcome: "Welcome",
      subtitle: "Log in to continue to your Xeltis dashboard.",
      email: "Email address",
      pass: "Password",
      forgot: "Forgot password?",
      btn: "Log In",
      new: "New to Xeltis?",
      privacy: "Privacy Policy",
      terms: "Terms of Service",
      appTitle: "Mobile App",
      appSub: "Analyse in the field, even without internet",
      android: "Download for Android",
      ios: "App Store — Coming Soon",
    }
  };

  const t = translations[lang];

  useEffect(() => {
    // If already logged in, push to map
    supabase?.auth.getSession().then(({ data }) => {
      if (data?.session) navigate('/map');
    });
  }, [navigate, supabase]);

  const handleLogin = async (e) => {
    e.preventDefault();
    setLoading(true);
    setErrorMsg('');

    if (!supabase) {
      setErrorMsg("Erreur système: Base de données non connectée.");
      setLoading(false);
      return;
    }

    try {
      const { data, error } = await supabase.auth.signInWithPassword({ email: email.trim().toLowerCase(), password });

      if (error) throw error;

      if (data.session) {
        navigate('/map');
      }
    } catch (error) {
      const isUnconfirmed = error.message?.toLowerCase().includes('email not confirmed') ||
                            error.message?.toLowerCase().includes('not confirmed');
      if (isUnconfirmed) {
        setUnconfirmedEmail(email);
        setErrorMsg(lang === 'fr'
          ? 'Votre email n\'est pas encore vérifié. Vérifiez votre boîte mail ou renvoyez le lien ci-dessous.'
          : 'Your email is not verified yet. Check your inbox or resend the link below.');
      } else {
        setErrorMsg(lang === 'fr' ? `Échec de la connexion: ${error.message}` : `Login failed: ${error.message}`);
      }
    } finally {
      setLoading(false);
    }
  };

  const handleResend = async () => {
    if (!unconfirmedEmail || !supabase) return;
    setResendStatus('sending');
    const { error } = await supabase.auth.resend({
      type: 'signup',
      email: unconfirmedEmail,
      options: { emailRedirectTo: 'https://app.xeltis.org/email-verification' },
    });
    setResendStatus(error ? 'error' : 'sent');
  };

  return (
    <>
      <SEO title="Sign In" description="Sign in to NOVA7 by XELTIS — your AI-powered mineral intelligence platform for satellite prospectivity screening and report generation." canonical="/login" />
      <div className="flex items-center justify-center min-h-screen bg-black text-white p-4 relative">
      {/* Skip navigation */}
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:absolute focus:top-4 focus:left-4 focus:z-50 focus:bg-yellow-400 focus:text-black focus:font-bold focus:px-4 focus:py-2 focus:rounded-lg"
      >
        Skip to main content
      </a>

      {/* Language Switcher */}
      <button
        onClick={() => setLang(lang === 'fr' ? 'en' : 'fr')}
        className="absolute top-4 right-4 px-4 py-2 bg-gray-800 hover:bg-gray-700 rounded-full text-sm font-bold transition-colors"
      >
        {lang === 'fr' ? 'EN' : 'FR'}
      </button>

      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <img 
            src="/xeltis-logo.png" 
            alt="Xeltis" 
            className="h-16 mx-auto"
            onError={(e) => e.target.src='https://placehold.co/120x60/333333/FFD700?text=Xeltis'}
          />
        </div>

        <div id="main-content" className="bg-white text-black p-10 rounded-xl shadow-2xl">
          <h2 className="text-2xl font-bold text-center mb-2">{t.welcome}</h2>
          <p className="text-sm text-gray-600 text-center mb-8">{t.subtitle}</p>

          <form onSubmit={handleLogin} className="space-y-5">
            <div>
              <label htmlFor="login-email" className="block text-sm font-bold text-gray-700 mb-1">{t.email}</label>
              <input
                id="login-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                className="w-full px-4 py-3 rounded-lg border border-gray-300 focus:ring-2 focus:ring-yellow-400 focus:border-yellow-400 transition-all outline-none"
                placeholder={lang === 'fr' ? "vous@exemple.com" : "you@example.com"}
              />
            </div>

            <div>
              <div className="flex justify-between items-center mb-1">
                <label htmlFor="login-password" className="block text-sm font-bold text-gray-700">{t.pass}</label>
                <Link to="/forgot-password" className="text-xs text-yellow-700 hover:underline font-bold">{t.forgot}</Link>
              </div>
              <div className="relative">
                <input
                  id="login-password"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  className="w-full px-4 py-3 pr-11 rounded-lg border border-gray-300 focus:ring-2 focus:ring-yellow-400 focus:border-yellow-400 transition-all outline-none"
                  placeholder="••••••••"
                />
                <button
                  type="button"
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  onClick={() => setShowPassword(v => !v)}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-gray-400 hover:text-gray-600 transition-colors p-1.5 min-w-[32px] min-h-[32px] flex items-center justify-center"
                >
                  {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
              </div>
            </div>

            {errorMsg && <div role="alert" className="text-red-500 text-sm font-bold text-center">{errorMsg}</div>}

            {unconfirmedEmail && (
              <div className="bg-yellow-50 border border-yellow-300 rounded-lg p-4 text-center">
                <p className="text-xs text-gray-600 mb-3">
                  {lang === 'fr' ? 'Renvoyez le lien de vérification à ' : 'Resend verification link to '}<strong>{unconfirmedEmail}</strong>
                </p>
                {resendStatus === 'sent' ? (
                  <p className="text-green-600 text-sm font-bold">✓ {lang === 'fr' ? 'Email envoyé ! Vérifiez votre boîte.' : 'Email sent! Check your inbox.'}</p>
                ) : resendStatus === 'error' ? (
                  <p className="text-red-500 text-sm font-bold">{lang === 'fr' ? 'Échec de l\'envoi. Réessayez.' : 'Send failed. Please try again.'}</p>
                ) : (
                  <button
                    type="button"
                    disabled={resendStatus === 'sending'}
                    onClick={handleResend}
                    className="bg-yellow-400 text-black text-sm font-bold px-5 py-2 rounded-full hover:bg-yellow-500 transition-colors disabled:opacity-60"
                  >
                    {resendStatus === 'sending'
                      ? (lang === 'fr' ? 'Envoi…' : 'Sending…')
                      : (lang === 'fr' ? 'Renvoyer l\'email de vérification' : 'Resend verification email')}
                  </button>
                )}
              </div>
            )}

            <button
              type="submit" 
              disabled={loading}
              className="w-full bg-yellow-400 text-black font-bold py-3 rounded-full hover:bg-yellow-500 transition-colors shadow-md flex justify-center items-center"
            >
              {loading ? <Loader2 className="animate-spin mr-2" size={20} /> : null}
              {t.btn}
            </button>
          </form>

          <div className="mt-8 text-center border-t border-gray-100 pt-6">
            <Link to="/register" className="inline-block border-2 border-yellow-400 text-black font-bold py-2 px-6 rounded-full hover:bg-yellow-50 transition-colors">
              {t.new}
            </Link>
          </div>
          
          <div className="text-xs text-center mt-6 text-gray-600 flex justify-center gap-3">
            <a href="#" className="hover:text-yellow-600">{t.privacy}</a>
            <span>|</span>
            <a href="#" className="hover:text-yellow-600">{t.terms}</a>
          </div>
        </div>

        {/* Training CTA */}
        <div className="mt-4 border border-yellow-400/30 rounded-2xl p-5 bg-yellow-400/5 backdrop-blur-sm">
          <div className="flex items-center gap-3 mb-3">
            <div className="w-10 h-10 rounded-full bg-yellow-400/20 flex items-center justify-center text-xl">🎓</div>
            <div>
              <p className="text-sm font-bold text-yellow-400">Xeltis Certified Training</p>
              <p className="text-xs text-gray-400">Learn the platform · Get certified</p>
            </div>
          </div>
          <Link
            to="/training"
            className="block w-full text-center bg-yellow-400 text-black font-bold py-3 rounded-xl hover:bg-yellow-300 transition-colors text-sm"
          >
            Start Free Training →
          </Link>
          <p className="text-[10px] text-gray-300 text-center mt-2">
            Signed certificate by Sapiens Ndatabaye, Chief Engineering Officer
          </p>
        </div>

        {/* ── Mobile App Download ── */}
        <div className="mt-8 bg-white/5 border border-white/10 rounded-2xl p-6 backdrop-blur-sm">
          <div className="text-center mb-4">
            <p className="text-xs font-bold text-yellow-400 tracking-widest uppercase mb-1">{t.appTitle}</p>
            <p className="text-sm text-gray-400">{t.appSub}</p>
          </div>
          <div className="flex flex-col gap-3">
            {/* Android */}
            <a
              href="https://github.com/sapiensunocha/nova7-sapiens/releases/download/v2.3.0/Nova7-Android-v2.3.0.apk"
              download
              className="flex items-center gap-3 bg-[#1a1a1a] hover:bg-[#2a2a2a] border border-white/10 rounded-xl px-5 py-3 transition-all group"
            >
              <svg viewBox="0 0 24 24" className="w-7 h-7 flex-shrink-0" fill="none">
                <path d="M3.18 23C2.95 23 2.73 22.91 2.56 22.74C2.39 22.57 2.3 22.35 2.3 22.12V1.88C2.3 1.38 2.63 0.95 3.11 0.84L14.97 12L3.11 23.16C3.05 23.05 3 22.97 3 22.93L3.18 23ZM16.43 13.46L5.1 20.06L14.03 12.73L16.43 13.46ZM19.73 14.5C20.04 14.68 20.25 15 20.25 15.37C20.25 15.74 20.04 16.06 19.73 16.24L17.39 17.56L14.73 15.12L17.39 12.68L19.73 14.5ZM5.1 3.94L16.43 10.54L14.03 11.27L5.1 3.94Z" fill="#3DDC84"/>
              </svg>
              <div className="flex-1">
                <p className="text-[10px] text-gray-400 leading-none mb-0.5">GET IT ON</p>
                <p className="text-[10px] text-gray-300 leading-none mb-0.5">Nova7 Mining v2.3.0</p>
                <p className="text-sm font-bold text-white leading-tight">{t.android}</p>
              </div>
              <svg className="w-4 h-4 text-gray-500 group-hover:text-yellow-400 transition-colors" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
              </svg>
            </a>

            {/* iOS */}
            <div className="flex items-center gap-3 bg-[#1a1a1a] border border-white/10 rounded-xl px-5 py-3 opacity-60 cursor-not-allowed select-none">
              <svg viewBox="0 0 24 24" className="w-7 h-7 flex-shrink-0" fill="white">
                <path d="M18.71 19.5C17.88 20.74 17 21.95 15.66 21.97C14.32 22 13.89 21.18 12.37 21.18C10.84 21.18 10.37 21.95 9.1 22C7.78 22.05 6.8 20.68 5.96 19.47C4.25 17 2.94 12.45 4.7 9.39C5.57 7.87 7.13 6.91 8.82 6.88C10.1 6.86 11.32 7.75 12.11 7.75C12.89 7.75 14.37 6.68 15.92 6.84C16.57 6.87 18.39 7.1 19.56 8.82C19.47 8.88 17.39 10.1 17.41 12.63C17.44 15.65 20.06 16.66 20.09 16.67C20.06 16.74 19.67 18.11 18.71 19.5ZM13 3.5C13.73 2.67 14.94 2.04 15.94 2C16.07 3.17 15.6 4.35 14.9 5.19C14.21 6.04 13.07 6.7 11.95 6.61C11.8 5.46 12.36 4.26 13 3.5Z"/>
              </svg>
              <div className="flex-1">
                <p className="text-[10px] text-gray-400 leading-none mb-0.5">DOWNLOAD ON THE</p>
                <p className="text-sm font-bold text-gray-400 leading-tight">{t.ios}</p>
              </div>
              <span className="text-[10px] font-bold text-yellow-400/70 border border-yellow-400/30 rounded px-2 py-0.5">SOON</span>
            </div>
          </div>
        </div>

        {/* Investor Deck link — opens the React pitch deck in a new tab */}
        <Link
          to="/pitch-deck"
          target="_blank"
          rel="noopener noreferrer"
          className="mt-6 w-full flex items-center justify-center gap-2 border border-yellow-400/40 text-yellow-400 font-bold py-3 rounded-xl hover:bg-yellow-400/10 transition-colors text-sm"
        >
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
            <rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/>
          </svg>
          Investor Presentation
        </Link>

        <p className="text-xs text-gray-500 text-center mt-8 mb-16">
          &copy; {new Date().getFullYear()} Xeltis. {lang === 'fr' ? 'Tous droits réservés.' : 'All rights reserved.'}
        </p>
      </div>
    </div>
    </>
  );
}