import React, { useState, useEffect } from 'react';
import { useParams, Link } from 'react-router-dom';
import { MINERAL_COLORS, MINERAL_EMOJIS } from '../services/marketplace';
import AppSidebar from '../components/AppSidebar';

export default function SellerProfile() {
  const { userId } = useParams();
  const supabase = window.supabaseClient;
  const [profile, setProfile] = useState(null);
  const [listings, setListings] = useState([]);
  const [reviews, setReviews] = useState([]);
  const [tab, setTab] = useState('listings');
  const [loading, setLoading] = useState(true);

  useEffect(() => { fetchAll(); }, [userId]);

  const fetchAll = async () => {
    setLoading(true);
    const [profRes, listRes, revRes] = await Promise.all([
      supabase.from('user_profiles_extended').select('*').eq('id', userId).single(),
      supabase.from('marketplace_listings').select('*').eq('seller_id', userId).eq('status', 'active').order('created_at', { ascending: false }),
      supabase.from('marketplace_reviews').select('*, user_profiles_extended!marketplace_reviews_reviewer_id_fkey(display_name)').eq('reviewed_id', userId).eq('type', 'seller').order('created_at', { ascending: false }),
    ]);
    setProfile(profRes.data);
    setListings(listRes.data || []);
    setReviews(revRes.data || []);
    setLoading(false);
  };

  const stars = (n) => '★'.repeat(Math.round(n || 0)) + '☆'.repeat(5 - Math.round(n || 0));

  if (loading) return (
    <div className="flex min-h-screen bg-black">
      <AppSidebar active="marketplace" />
      <div className="lg:ml-64 page-main flex-1 flex items-center justify-center text-yellow-400 font-bold">Loading profile...</div>
    </div>
  );
  if (!profile) return (
    <div className="flex min-h-screen bg-black">
      <AppSidebar active="marketplace" />
      <div className="lg:ml-64 page-main flex-1 flex items-center justify-center text-red-400">Seller not found.</div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-black text-white">
      <AppSidebar active="marketplace" />
      <div className="lg:ml-64 page-main flex-1 overflow-y-auto">
      {/* Hero */}
      <div className="bg-gradient-to-b from-yellow-400/10 to-transparent border-b border-white/10">
        <div className="max-w-5xl mx-auto px-4 py-10">
          <Link to="/marketplace" className="text-gray-400 hover:text-white text-sm mb-6 block">← Marketplace</Link>
          <div className="flex items-start gap-6">
            <div className="w-20 h-20 rounded-2xl bg-yellow-400/20 border-2 border-yellow-400/50 flex items-center justify-center text-3xl font-black text-yellow-400">
              {profile.display_name?.[0]?.toUpperCase() || '?'}
            </div>
            <div className="flex-1">
              <div className="flex items-center gap-3 mb-1">
                <h1 className="text-2xl font-black text-white">{profile.display_name || 'Anonymous Seller'}</h1>
                {profile.role === 'verified' && <span className="px-2 py-0.5 bg-green-500/20 border border-green-500/40 text-green-400 text-xs font-bold rounded-full">✓ Verified</span>}
              </div>
              <p className="text-gray-400 text-sm mb-2">📍 {profile.location_name || 'Location not set'}</p>
              <div className="flex items-center gap-2 mb-3">
                <span className="text-yellow-400 text-lg">{stars(profile.rating_avg)}</span>
                <span className="text-white font-bold">{parseFloat(profile.rating_avg || 0).toFixed(1)}</span>
                <span className="text-gray-500 text-sm">({profile.total_reviews || 0} reviews)</span>
              </div>
              <div className="flex gap-4 text-sm">
                <span className="text-gray-400">💰 <strong className="text-white">{profile.total_sales || 0}</strong> sales</span>
                <span className="text-gray-400">🛒 <strong className="text-white">{profile.total_purchases || 0}</strong> purchases</span>
                <span className="text-gray-400">Member since <strong className="text-white">{new Date(profile.created_at).getFullYear()}</strong></span>
              </div>
            </div>
          </div>
          {/* Mineral specialties */}
          {profile.minerals_specialty?.length > 0 && (
            <div className="mt-4 flex gap-2 flex-wrap">
              {profile.minerals_specialty.map(m => (
                <span key={m} className="px-3 py-1 rounded-full text-xs font-bold" style={{ backgroundColor: (MINERAL_COLORS[m] || '#6B7280') + '22', color: MINERAL_COLORS[m] || '#9CA3AF', border: `1px solid ${(MINERAL_COLORS[m] || '#6B7280')}44` }}>
                  {MINERAL_EMOJIS[m]} {m}
                </span>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Tabs */}
      <div className="max-w-5xl mx-auto px-4 py-8">
        <div className="flex gap-1 mb-8 bg-white/5 rounded-xl p-1 w-fit">
          {['listings', 'reviews', 'about'].map(t => (
            <button key={t} onClick={() => setTab(t)}
              className={`px-5 py-2 rounded-lg text-sm font-bold capitalize transition-all ${tab === t ? 'bg-yellow-400 text-black' : 'text-gray-400 hover:text-white'}`}>{t}</button>
          ))}
        </div>

        {tab === 'listings' && (
          <>
            <p className="text-gray-400 text-sm mb-4">{listings.length} active listings</p>
            {listings.length === 0 && <p className="text-gray-500">No active listings.</p>}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              {listings.map(l => {
                const color = MINERAL_COLORS[l.mineral_type] || '#6B7280';
                return (
                  <Link key={l.id} to={`/marketplace/${l.id}`}
                    className="bg-white/5 border border-white/10 rounded-2xl overflow-hidden hover:border-yellow-400/40 transition-all group">
                    <div className="h-36 flex items-center justify-center text-5xl" style={{ backgroundColor: color + '22' }}>
                      {l.images?.[0] ? <img src={l.images[0]} className="w-full h-full object-cover" alt="" /> : (MINERAL_EMOJIS[l.mineral_type] || '🪨')}
                    </div>
                    <div className="p-4">
                      <span className="text-xs font-bold px-2 py-0.5 rounded-full mb-2 inline-block" style={{ backgroundColor: color + '22', color }}>{l.mineral_type}</span>
                      <p className="font-bold text-white text-sm group-hover:text-yellow-400 transition-colors">{l.title}</p>
                      <p className="text-yellow-400 font-black mt-1">${parseFloat(l.price_per_unit).toLocaleString()} <span className="text-gray-400 font-normal text-xs">/{l.unit}</span></p>
                    </div>
                  </Link>
                );
              })}
            </div>
          </>
        )}

        {tab === 'reviews' && (
          <div className="space-y-4">
            {reviews.length === 0 && <p className="text-gray-500">No reviews yet.</p>}
            {reviews.map(r => (
              <div key={r.id} className="bg-white/5 border border-white/10 rounded-2xl p-5">
                <div className="flex items-center gap-3 mb-2">
                  <div className="w-8 h-8 rounded-full bg-yellow-400/20 flex items-center justify-center text-yellow-400 font-bold text-sm">
                    {r.user_profiles_extended?.display_name?.[0] || '?'}
                  </div>
                  <div>
                    <p className="text-sm font-bold text-white">{r.user_profiles_extended?.display_name || 'Anonymous'}</p>
                    <p className="text-xs text-gray-500">{new Date(r.created_at).toLocaleDateString()}</p>
                  </div>
                  <span className="ml-auto text-yellow-400">{'★'.repeat(r.rating)}{'☆'.repeat(5 - r.rating)}</span>
                </div>
                <p className="text-gray-300 text-sm">{r.comment}</p>
              </div>
            ))}
          </div>
        )}

        {tab === 'about' && (
          <div className="bg-white/5 border border-white/10 rounded-2xl p-6 max-w-2xl">
            <p className="text-gray-300">{profile.bio || 'This seller has not added a bio yet.'}</p>
            <div className="mt-4 pt-4 border-t border-white/10">
              <p className="text-sm text-gray-400">Verification level: <strong className="text-yellow-400 capitalize">{profile.role || 'unverified'}</strong></p>
            </div>
          </div>
        )}
      </div>
      </div>
    </div>
  );
}
