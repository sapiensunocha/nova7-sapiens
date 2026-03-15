import React, { useEffect } from 'react';
import { useNavigate } from 'react-router-dom';

export default function Home() {
  const navigate = useNavigate();

  useEffect(() => {
    const checkSession = async () => {
      const supabase = window.supabaseClient;
      if (!supabase) return;

      const { data } = await supabase.auth.getSession();
      
      // Artificial delay to show off the beautiful loading screen
      setTimeout(() => {
        if (data?.session) {
          navigate('/map');
        } else {
          navigate('/login');
        }
      }, 1500);
    };

    checkSession();
  }, [navigate]);

  return (
    <div className="relative min-h-screen bg-black overflow-hidden flex items-center justify-center">
      {/* Background Gradient Orbs */}
      <div className="absolute top-1/3 left-1/4 w-96 h-96 bg-yellow-500/20 rounded-full blur-[120px] pointer-events-none"></div>
      <div className="absolute bottom-1/3 right-1/4 w-96 h-96 bg-blue-500/10 rounded-full blur-[120px] pointer-events-none"></div>

      {/* Glassmorphic Container */}
      <div className="relative z-10 flex flex-col items-center justify-center p-12 rounded-3xl bg-white/5 backdrop-blur-xl border border-white/10 shadow-2xl">
        <img 
          src="/xeltis-logo.png" 
          alt="Xeltis" 
          className="h-16 animate-pulse mb-6"
          style={{ filter: 'brightness(0) invert(1)' }}
          onError={(e) => e.target.src='https://placehold.co/120x60/333333/FFD700?text=Xeltis'}
        />
        <div className="flex items-center gap-3 text-gray-400 font-medium tracking-widest text-sm uppercase">
          <div className="w-4 h-4 border-2 border-yellow-400 border-t-transparent rounded-full animate-spin"></div>
          Authenticating Secure Session...
        </div>
      </div>
    </div>
  );
}