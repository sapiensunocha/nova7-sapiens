import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { MessageSquare, ThumbsUp, Share2, Globe, MapPin, Send, Loader2, Users } from 'lucide-react';
import AppSidebar from '../components/AppSidebar';

export default function Community() {
  const supabase = window.supabaseClient;
  const [posts, setPosts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [userId, setUserId] = useState(null);
  const [userName, setUserName] = useState('');
  const [content, setContent] = useState('');
  const [location, setLocation] = useState('');
  const [posting, setPosting] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    supabase.auth.getUser().then(({ data }) => {
      setUserId(data.user?.id);
      setUserName(data.user?.email?.split('@')[0] || 'User');
    });
    fetchPosts();
  }, []);

  const fetchPosts = async () => {
    setLoading(true);
    try {
      const { data, error: err } = await supabase
        .from('community_posts')
        .select('*, user_profiles_extended!community_posts_user_profile_fkey(display_name, role)')
        .order('created_at', { ascending: false })
        .limit(50);

      if (err && err.code === '42P01') {
        // table doesn't exist yet
        setPosts([]);
      } else {
        setPosts(data || []);
      }
    } catch {
      setPosts([]);
    } finally {
      setLoading(false);
    }
  };

  const submitPost = async () => {
    if (!content.trim() || !userId) return;
    setPosting(true);
    setError('');
    try {
      const { error: err } = await supabase.from('community_posts').insert({
        user_id: userId,
        content: content.trim(),
        location_name: location.trim() || null,
      });
      if (err) throw err;
      setContent('');
      setLocation('');
      await fetchPosts();
    } catch (e) {
      setError(e.message.includes('does not exist')
        ? 'Community posts are not yet enabled. Contact admin.'
        : e.message);
    } finally {
      setPosting(false);
    }
  };

  const toggleLike = async (postId, currentLikes) => {
    await supabase.from('community_posts').update({ likes: (currentLikes || 0) + 1 }).eq('id', postId);
    fetchPosts();
  };

  return (
    <div className="flex min-h-screen bg-black text-white font-sans">
      <AppSidebar active="community" />

      <div className="lg:ml-64 page-main flex-1 overflow-y-auto">
        <div className="max-w-2xl mx-auto px-4 py-10">

          {/* Header */}
          <div className="flex items-center justify-between mb-8">
            <div>
              <h1 className="text-2xl font-black text-white">Community</h1>
              <p className="text-gray-400 text-sm mt-1">Share discoveries, findings and opportunities with the Xeltis network</p>
            </div>
            <div className="flex items-center gap-2 text-gray-400 text-sm">
              <Users size={16} />
              <span>{posts.length} posts</span>
            </div>
          </div>

          {/* Post composer */}
          <div className="bg-white/5 border border-white/10 rounded-2xl p-5 mb-8">
            <textarea
              value={content}
              onChange={e => setContent(e.target.value)}
              placeholder="Share a discovery, anomaly finding, or collaboration opportunity..."
              rows={3}
              className="w-full bg-transparent text-white placeholder-gray-600 text-sm resize-none focus:outline-none"
            />
            <div className="flex items-center gap-3 mt-3 pt-3 border-t border-white/10">
              <div className="flex items-center gap-2 flex-1">
                <MapPin size={14} className="text-gray-500" />
                <input
                  value={location}
                  onChange={e => setLocation(e.target.value)}
                  placeholder="Location (optional)"
                  className="bg-transparent text-sm text-gray-400 placeholder-gray-600 focus:outline-none flex-1"
                />
              </div>
              <button
                onClick={submitPost}
                disabled={posting || !content.trim()}
                className="flex items-center gap-2 bg-yellow-400 hover:bg-yellow-300 text-black font-bold text-sm px-4 py-2 rounded-xl transition-all disabled:opacity-40"
              >
                {posting ? <Loader2 size={14} className="animate-spin" /> : <Send size={14} />}
                Post
              </button>
            </div>
            {error && <p className="text-red-400 text-xs mt-2">{error}</p>}
          </div>

          {/* Feed */}
          {loading ? (
            <div className="flex justify-center py-20">
              <Loader2 className="animate-spin text-yellow-400" size={32} />
            </div>
          ) : posts.length === 0 ? (
            <div className="text-center py-20">
              <MessageSquare size={48} className="mx-auto text-gray-700 mb-4" />
              <p className="text-gray-400 font-bold text-lg mb-2">No posts yet</p>
              <p className="text-gray-600 text-sm">Be the first to share a discovery with the community.</p>
            </div>
          ) : (
            <div className="space-y-4">
              {posts.map(post => {
                const name = post.user_profiles_extended?.display_name || 'Xeltis User';
                const role = post.user_profiles_extended?.role || 'Member';
                const initial = name[0]?.toUpperCase() || 'X';
                const time = new Date(post.created_at).toLocaleDateString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
                return (
                  <div key={post.id} className="bg-white/5 border border-white/10 rounded-2xl p-5 hover:border-white/20 transition-all">
                    <div className="flex items-start gap-3 mb-3">
                      <div className="w-9 h-9 rounded-full bg-yellow-400/20 border border-yellow-400/30 flex items-center justify-center text-yellow-400 font-bold text-sm flex-shrink-0">
                        {initial}
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center justify-between gap-2">
                          <p className="font-bold text-white text-sm">{name}</p>
                          <span className="text-xs text-gray-500 flex-shrink-0">{time}</span>
                        </div>
                        <p className="text-xs text-gray-500 capitalize">{role}</p>
                      </div>
                    </div>
                    <p className="text-gray-200 text-sm leading-relaxed mb-3">{post.content}</p>
                    {post.location_name && (
                      <div className="flex items-center gap-1 text-xs text-gray-500 mb-3">
                        <Globe size={11} /> {post.location_name}
                      </div>
                    )}
                    <div className="flex items-center gap-5 pt-3 border-t border-white/5 text-gray-500 text-sm">
                      <button onClick={() => toggleLike(post.id, post.likes)} className="flex items-center gap-1.5 hover:text-yellow-400 transition-colors">
                        <ThumbsUp size={15} /> {post.likes || 0}
                      </button>
                      <button className="flex items-center gap-1.5 hover:text-blue-400 transition-colors">
                        <MessageSquare size={15} /> Reply
                      </button>
                      <button className="flex items-center gap-1.5 hover:text-white transition-colors ml-auto">
                        <Share2 size={15} />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
