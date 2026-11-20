import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Loader2, CheckCircle, XCircle, Mail } from 'lucide-react';

export default function EmailVerification() {
  const navigate = useNavigate();
  const [status, setStatus] = useState('loading'); // loading | success | error | pending
  const [errorMsg, setErrorMsg] = useState('');
  const [resendEmail, setResendEmail] = useState('');
  const [resendStatus, setResendStatus] = useState('');

  useEffect(() => {
    const supabase = window.supabaseClient;
    if (!supabase) { setStatus('error'); setErrorMsg('Service d\'authentification indisponible.'); return; }

    // Supabase v2 puts the token in the URL hash: #access_token=...&type=signup
    const hash = window.location.hash;
    const params = new URLSearchParams(hash.replace('#', '?'));
    const accessToken  = params.get('access_token');
    const refreshToken = params.get('refresh_token');
    const type         = params.get('type'); // signup | recovery | email_change

    if (!accessToken) {
      supabase.auth.getSession().then(({ data: { session } }) => {
        if (session) {
          setStatus('success');
          setTimeout(() => navigate('/dashboard'), 2500);
        } else {
          setStatus('pending');
        }
      });
      return;
    }

    // Set session from tokens in URL
    supabase.auth.setSession({ access_token: accessToken, refresh_token: refreshToken })
      .then(({ error }) => {
        if (error) {
          setStatus('error');
          setErrorMsg(error.message);
        } else {
          setStatus('success');
          // Clear the hash to avoid re-processing
          window.history.replaceState(null, '', window.location.pathname);
          setTimeout(() => navigate(type === 'recovery' ? '/settings' : '/dashboard'), 2500);
        }
      });
  }, []);

  const handleResend = async () => {
    if (!resendEmail) return;
    const supabase = window.supabaseClient;
    setResendStatus('sending');
    const { error } = await supabase.auth.resend({
      type: 'signup',
      email: resendEmail,
      options: { emailRedirectTo: 'https://app.xeltis.org/email-verification' },
    });
    setResendStatus(error ? 'error' : 'sent');
  };

  return (
    <div className="min-h-screen bg-black flex items-center justify-center px-4">
      {/* Background glow */}
      <div className="fixed inset-0 pointer-events-none">
        <div className="absolute top-[-10%] left-[-10%] w-[40%] h-[40%] bg-yellow-500/10 rounded-full blur-[120px]" />
        <div className="absolute bottom-[-10%] right-[-10%] w-[40%] h-[40%] bg-blue-500/10 rounded-full blur-[120px]" />
      </div>

      <div className="relative z-10 w-full max-w-md text-center">
        <img src="/xeltis-logo.png" alt="Xeltis" className="h-12 mx-auto mb-8" style={{ filter: 'brightness(0) invert(1)' }} />

        <div className="bg-white/5 backdrop-blur-xl border border-white/10 rounded-2xl p-10">
          {status === 'loading' && (
            <>
              <Loader2 className="animate-spin text-yellow-400 mx-auto mb-6" size={48} />
              <h2 className="text-2xl font-bold text-white mb-2">Vérification en cours…</h2>
              <p className="text-gray-400">Validation de votre compte Xeltis.</p>
            </>
          )}

          {status === 'success' && (
            <>
              <CheckCircle className="text-green-400 mx-auto mb-6" size={48} />
              <h2 className="text-2xl font-bold text-white mb-2">Compte vérifié !</h2>
              <p className="text-gray-400 mb-6">Votre compte est maintenant actif. Redirection en cours…</p>
              <div className="h-1 bg-white/10 rounded-full overflow-hidden">
                <div className="h-full bg-yellow-400 rounded-full animate-pulse" style={{ width: '60%' }} />
              </div>
            </>
          )}

          {status === 'error' && (
            <>
              <XCircle className="text-red-400 mx-auto mb-6" size={48} />
              <h2 className="text-2xl font-bold text-white mb-2">Lien expiré ou invalide</h2>
              <p className="text-gray-400 mb-6">{errorMsg || 'Ce lien de vérification n\'est plus valide.'}</p>
              <div className="space-y-3">
                <button
                  onClick={() => navigate('/register')}
                  className="w-full bg-yellow-400 text-black font-bold py-3 rounded-xl hover:bg-yellow-500 transition-all"
                >
                  Créer un nouveau compte
                </button>
                <button
                  onClick={() => navigate('/login')}
                  className="w-full border border-white/20 text-white font-semibold py-3 rounded-xl hover:bg-white/5 transition-all"
                >
                  Se connecter
                </button>
              </div>
            </>
          )}

          {status === 'pending' && (
            <>
              <Mail className="text-yellow-400 mx-auto mb-6" size={48} />
              <h2 className="text-2xl font-bold text-white mb-2">Vérifiez votre email</h2>
              <p className="text-gray-400 mb-6">
                Un email de confirmation a été envoyé à votre adresse.
                Cliquez sur le lien dans l'email pour activer votre compte.
              </p>
              <div className="bg-yellow-400/10 border border-yellow-400/30 rounded-xl p-4 text-left mb-6">
                <p className="text-yellow-300 text-sm font-semibold mb-1">Vous ne trouvez pas l'email ?</p>
                <ul className="text-gray-400 text-sm space-y-1 list-disc list-inside">
                  <li>Vérifiez votre dossier spam / courrier indésirable</li>
                  <li>L'email provient de <span className="text-yellow-400">noreply@mail.xeltis.org</span></li>
                  <li>Le lien expire après 24 heures</li>
                </ul>
              </div>

              {/* Resend section */}
              <div className="mb-4">
                <p className="text-gray-400 text-sm mb-2">Renvoyer le lien de vérification :</p>
                <div className="flex gap-2">
                  <input
                    type="email"
                    placeholder="votre@email.com"
                    value={resendEmail}
                    onChange={e => setResendEmail(e.target.value)}
                    className="flex-1 bg-white/5 border border-white/10 rounded-lg px-3 py-2 text-white text-sm placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-yellow-400"
                  />
                  <button
                    type="button"
                    disabled={resendStatus === 'sending' || resendStatus === 'sent' || !resendEmail}
                    onClick={handleResend}
                    className="bg-yellow-400 text-black text-sm font-bold px-4 py-2 rounded-lg hover:bg-yellow-500 transition-colors disabled:opacity-60 whitespace-nowrap"
                  >
                    {resendStatus === 'sending' ? '…' : resendStatus === 'sent' ? '✓ Envoyé' : 'Renvoyer'}
                  </button>
                </div>
                {resendStatus === 'error' && <p className="text-red-400 text-xs mt-1">Échec. Vérifiez l'adresse et réessayez.</p>}
                {resendStatus === 'sent' && <p className="text-green-400 text-xs mt-1">Email renvoyé ! Vérifiez votre boîte (et les spams).</p>}
              </div>

              <button
                onClick={() => navigate('/login')}
                className="w-full bg-yellow-400 text-black font-bold py-3 rounded-xl hover:bg-yellow-500 transition-all"
              >
                Aller à la connexion
              </button>
            </>
          )}
        </div>

        <p className="text-gray-600 text-sm mt-6">
          Xeltis Intelligence · <a href="https://app.xeltis.org" className="hover:text-gray-400 transition-colors">app.xeltis.org</a>
        </p>
      </div>
    </div>
  );
}
