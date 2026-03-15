import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { 
  LayoutDashboard, Map as MapIcon, Store, Activity, Settings, 
  MessageSquare, Share2, ThumbsUp, Globe, MapPin, Database, Loader2
} from 'lucide-react';

export default function Community() {
  const [posts, setPosts] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchPosts = async () => {
      // Simulation of data fetching
      const mockPosts = [
        {
          id: 1,
          user: "Dr. Aris Thorne",
          role: "Exploration Geologist",
          content: "Just confirmed a 2.4g/t Gold anomaly in eastern DRC using the Xeltis Smart Grid. Ground truthing matches AI prediction with 92% accuracy.",
          location: "Kibali Sector",
          likes: 24,
          type: "Discovery",
          timestamp: "2h ago"
        },
        {
          id: 2,
          user: "Mining Ventures Ltd",
          role: "Institutional Investor",
          content: "Looking for partners for a new Lithium pegmatite project identified via satellite heuristics. High hydroxyl alteration detected.",
          location: "Manono Region",
          likes: 12,
          type: "Collaboration",
          timestamp: "5h ago"
        }
      ];
      
      // Delay to show loading state usage
      setTimeout(() => {
        setPosts(mockPosts);
        setLoading(false);
      }, 1000);
    };
    fetchPosts();
  }, []);

  return (
    <div className="flex min-h-screen bg-black text-white relative overflow-hidden font-sans">
      {/* Apple Glass Background Orbs */}
      <div className="fixed top-0 left-1/4 w-96 h-96 bg-yellow-500/10 rounded-full blur-[120px] pointer-events-none"></div>
      
      {/* Sidebar */}
      <aside className="w-64 bg-white/5 backdrop-blur-3xl border-r border-white/10 h-screen fixed top-0 left-0 flex flex-col z-50">
        <div className="p-6 border-b border-white/10 flex justify-center">
          <img src="/xeltis-logo.png" alt="Xeltis" className="h-12" style={{ filter: 'brightness(0) invert(1)' }} />
        </div>
        <nav className="flex-1 p-4 space-y-2">
          <Link to="/dashboard" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 transition-all"><LayoutDashboard size={20} /> Portefeuille</Link>
          <Link to="/map" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 transition-all"><MapIcon size={20} /> Smart Grid</Link>
          <Link to="/community" className="flex items-center gap-3 p-3 rounded-xl bg-yellow-400 text-black font-bold shadow-lg"><Activity size={20} /> Communauté</Link>
          <Link to="/settings" className="flex items-center gap-3 p-3 rounded-xl text-gray-300 hover:bg-white/10 transition-all"><Settings size={20} /> Paramètres</Link>
        </nav>
      </aside>

      {/* Main Feed */}
      <main className="ml-64 p-8 w-full relative z-10 overflow-y-auto">
        <div className="max-w-3xl mx-auto">
          <div className="flex justify-between items-center mb-8">
            <h1 className="text-3xl font-bold tracking-tight">Intelligence Collective</h1>
            <button className="bg-yellow-400 text-black px-6 py-2.5 rounded-full font-bold hover:bg-yellow-500 transition-all shadow-lg flex items-center">
              <Share2 size={18} className="mr-2" /> Partager un résultat
            </button>
          </div>

          {/* New Post Input Card */}
          <div className="bg-white/5 backdrop-blur-2xl border border-white/10 rounded-2xl p-6 mb-8 shadow-xl">
            <div className="flex gap-4">
              <div className="w-12 h-12 rounded-full bg-yellow-400/20 flex items-center justify-center text-yellow-400 font-bold border border-yellow-400/20">U</div>
              <textarea 
                placeholder="Publiez vos découvertes ou scannez la communauté..." 
                className="flex-1 bg-transparent border-none focus:ring-0 text-lg placeholder-gray-500 resize-none h-20"
              />
            </div>
            <div className="flex justify-end mt-4 pt-4 border-t border-white/5">
              <button className="text-gray-400 hover:text-white flex items-center text-sm font-medium mr-4">
                <MapPin size={16} className="mr-1" /> Joindre Coordonnées
              </button>
              <button className="text-gray-400 hover:text-white flex items-center text-sm font-medium">
                <Database size={16} className="mr-1" /> Fuser Données IA
              </button>
            </div>
          </div>

          {/* Post Feed */}
          <div className="space-y-6">
            {loading ? (
              <div className="flex flex-col items-center justify-center py-20 text-yellow-400">
                <Loader2 className="animate-spin mb-4" size={40} />
                <p className="font-bold tracking-widest uppercase text-sm">Chargement du flux...</p>
              </div>
            ) : (
              posts.map(post => (
                <div key={post.id} className="bg-white/5 backdrop-blur-xl border border-white/10 rounded-2xl p-6 shadow-2xl hover:border-white/20 transition-all">
                  <div className="flex justify-between items-start mb-4">
                    <div className="flex gap-3">
                      <div className="w-10 h-10 rounded-full bg-blue-500/20 flex items-center justify-center text-blue-400 font-bold border border-blue-500/20">{post.user[0]}</div>
                      <div>
                        <h4 className="font-bold text-white leading-tight">{post.user}</h4>
                        <p className="text-xs text-gray-500 uppercase tracking-wider">{post.role}</p>
                      </div>
                    </div>
                    <span className="text-xs text-gray-500 font-medium">{post.timestamp}</span>
                  </div>
                  <p className="text-gray-200 leading-relaxed mb-4">{post.content}</p>
                  <div className="flex items-center gap-2 mb-4">
                    <span className="bg-yellow-400/10 text-yellow-400 text-[10px] px-2 py-0.5 rounded font-bold uppercase border border-yellow-400/20">{post.type}</span>
                    <span className="flex items-center text-[10px] text-gray-400 uppercase font-bold tracking-widest"><Globe size={10} className="mr-1"/> {post.location}</span>
                  </div>
                  <div className="flex items-center gap-6 pt-4 border-t border-white/5 text-gray-400">
                    <button className="flex items-center gap-1.5 hover:text-yellow-400 transition-colors"><ThumbsUp size={18}/> {post.likes}</button>
                    <button className="flex items-center gap-1.5 hover:text-blue-400 transition-colors"><MessageSquare size={18}/> Commenter</button>
                    <button className="flex items-center gap-1.5 hover:text-white transition-colors ml-auto"><Share2 size={18}/></button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </main>
    </div>
  );
}