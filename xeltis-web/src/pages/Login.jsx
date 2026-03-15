import React, { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { Loader2 } from 'lucide-react';

export default function Login() {
  const navigate = useNavigate();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [lang, setLang] = useState('fr');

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
      terms: "Conditions d'utilisation"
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
      terms: "Terms of Service"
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
      const { data, error } = await supabase.auth.signInWithPassword({ email, password });
      
      if (error) throw error;
      
      if (data.session) {
        navigate('/map'); // Success! Go to the Map
      }
    } catch (error) {
      setErrorMsg(lang === 'fr' ? `Échec de la connexion: ${error.message}` : `Login failed: ${error.message}`);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex items-center justify-center min-h-screen bg-black text-white p-4 relative">
      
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

        <div className="bg-white text-black p-10 rounded-xl shadow-2xl">
          <h2 className="text-2xl font-bold text-center mb-2">{t.welcome}</h2>
          <p className="text-sm text-gray-500 text-center mb-8">{t.subtitle}</p>

          <form onSubmit={handleLogin} className="space-y-5">
            <div>
              <label className="block text-sm font-bold text-gray-700 mb-1">{t.email}</label>
              <input 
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
                <label className="block text-sm font-bold text-gray-700">{t.pass}</label>
                <a href="#" className="text-xs text-yellow-600 hover:underline font-bold">{t.forgot}</a>
              </div>
              <input 
                type="password" 
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="w-full px-4 py-3 rounded-lg border border-gray-300 focus:ring-2 focus:ring-yellow-400 focus:border-yellow-400 transition-all outline-none"
                placeholder="••••••••"
              />
            </div>

            {errorMsg && <div className="text-red-500 text-sm font-bold text-center">{errorMsg}</div>}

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
          
          <div className="text-xs text-center mt-6 text-gray-500 flex justify-center gap-3">
            <a href="#" className="hover:text-yellow-600">{t.privacy}</a>
            <span>|</span>
            <a href="#" className="hover:text-yellow-600">{t.terms}</a>
          </div>
        </div>

        <p className="text-xs text-gray-500 text-center mt-8">
          &copy; {new Date().getFullYear()} Xeltis. {lang === 'fr' ? 'Tous droits réservés.' : 'All rights reserved.'}
        </p>
      </div>
    </div>
  );
}