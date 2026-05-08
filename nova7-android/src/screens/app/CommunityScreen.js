import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  View, Text, StyleSheet, FlatList, TextInput, TouchableOpacity,
  SafeAreaView, RefreshControl, ActivityIndicator, Alert, Animated,
  KeyboardAvoidingView, Platform,
} from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { LinearGradient } from 'expo-linear-gradient';
import { useAuth } from '../../context/AuthContext';
import { useNetwork } from '../../context/NetworkContext';
import { getCachedScans } from '../../services/offlineCache';
import { colors, spacing, radius } from '../../config/theme';
import OfflineBanner from '../../components/OfflineBanner';

const CATEGORIES = ['All', 'Mining', 'Investment', 'Environment', 'Technology', 'Market', 'Other'];

function timeAgo(dateStr) {
  const diff = (Date.now() - new Date(dateStr)) / 1000;
  if (diff < 60)   return 'just now';
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

function PostCard({ post, onLike, currentUserId }) {
  const fade  = useRef(new Animated.Value(0)).current;
  const slide = useRef(new Animated.Value(12)).current;
  useEffect(() => {
    Animated.parallel([
      Animated.timing(fade,  { toValue: 1, duration: 350, useNativeDriver: true }),
      Animated.timing(slide, { toValue: 0, duration: 350, useNativeDriver: true }),
    ]).start();
  }, []);

  const author   = post.user_profiles_extended;
  const name     = author?.display_name || 'Anonymous';
  const role     = author?.role || 'Member';
  const initial  = name.charAt(0).toUpperCase();
  const isOwn    = post.user_id === currentUserId;

  return (
    <Animated.View style={[styles.postCard, { opacity: fade, transform: [{ translateY: slide }] }]}>
      {/* Header */}
      <View style={styles.postHeader}>
        <View style={styles.postAvatar}>
          <Text style={styles.postAvatarText}>{initial}</Text>
        </View>
        <View style={{ flex: 1 }}>
          <View style={{ flexDirection: 'row', alignItems: 'center', gap: 6 }}>
            <Text style={styles.postAuthor}>{name}</Text>
            {isOwn && (
              <View style={styles.youBadge}>
                <Text style={styles.youBadgeText}>You</Text>
              </View>
            )}
          </View>
          <Text style={styles.postMeta}>{role} · {timeAgo(post.created_at)}</Text>
        </View>
        {post.category && (
          <View style={styles.categoryBadge}>
            <Text style={styles.categoryBadgeText}>{post.category}</Text>
          </View>
        )}
      </View>

      {/* Content */}
      <Text style={styles.postContent}>{post.content}</Text>

      {/* Footer */}
      <View style={styles.postFooter}>
        <TouchableOpacity style={styles.likeBtn} onPress={() => onLike(post.id)} activeOpacity={0.7}>
          <Ionicons name="heart-outline" size={16} color={colors.textMuted} />
          <Text style={styles.likeBtnText}>{post.likes || 0}</Text>
        </TouchableOpacity>
        <View style={styles.footerRight}>
          <Ionicons name="chatbubble-outline" size={13} color={colors.textMuted} />
          <Text style={styles.postMetaSmall}>Reply</Text>
        </View>
      </View>
    </Animated.View>
  );
}

export default function CommunityScreen() {
  const { supabase, session } = useAuth();
  const { isOnline } = useNetwork();

  const [posts, setPosts]         = useState([]);
  const [loading, setLoading]     = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [newPost, setNewPost]     = useState('');
  const [posting, setPosting]     = useState(false);
  const [category, setCategory]   = useState('All');
  const [showInput, setShowInput] = useState(false);
  const [error, setError]         = useState(null);

  const fetchPosts = useCallback(async () => {
    if (!isOnline) {
      setError('You are offline. Community requires an internet connection.');
      setLoading(false);
      setRefreshing(false);
      return;
    }
    try {
      setError(null);
      let query = supabase
        .from('community_posts')
        .select(`
          id, content, created_at, likes, category, user_id,
          user_profiles_extended!community_posts_user_profile_fkey(display_name, role, is_verified)
        `)
        .order('created_at', { ascending: false })
        .limit(50);

      if (category !== 'All') query = query.eq('category', category);

      const { data, error: dbErr } = await query;
      if (dbErr) throw dbErr;
      setPosts(data || []);
    } catch (err) {
      setError(err.message || 'Failed to load posts');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [supabase, isOnline, category]);

  useEffect(() => { fetchPosts(); }, [fetchPosts]);

  const handlePost = async () => {
    if (!newPost.trim()) return;
    if (!isOnline) return Alert.alert('Offline', 'Posting requires an internet connection.');
    if (!session?.user?.id) return Alert.alert('Not signed in', 'Please sign in to post.');
    setPosting(true);
    const { error } = await supabase.from('community_posts').insert({
      content:  newPost.trim(),
      user_id:  session.user.id,
      category: category !== 'All' ? category : 'Other',
      likes:    0,
    });
    setPosting(false);
    if (error) {
      Alert.alert('Post failed', error.message);
    } else {
      setNewPost('');
      setShowInput(false);
      fetchPosts();
    }
  };

  const handleLike = async (postId) => {
    if (!isOnline) return;
    await supabase.rpc('increment_post_likes', { post_id: postId }).catch(() => null);
    setPosts(prev => prev.map(p => p.id === postId ? { ...p, likes: (p.likes || 0) + 1 } : p));
  };

  const onRefresh = () => { setRefreshing(true); fetchPosts(); };

  return (
    <KeyboardAvoidingView
      style={{ flex: 1, backgroundColor: colors.bg }}
      behavior={Platform.OS === 'ios' ? 'padding' : 'height'}
      keyboardVerticalOffset={80}
    >
      <OfflineBanner />

      <SafeAreaView style={{ flex: 0 }}>
        {/* Header */}
        <LinearGradient colors={['rgba(245,158,11,0.08)', 'transparent']} style={styles.topGlow} pointerEvents="none" />
        <View style={styles.header}>
          <View>
            <Text style={styles.headerTitle}>Community</Text>
            <Text style={styles.headerSub}>Mining intelligence network</Text>
          </View>
          <TouchableOpacity
            style={styles.composeBtn}
            onPress={() => setShowInput(!showInput)}
            activeOpacity={0.8}
          >
            <Ionicons name={showInput ? 'close' : 'create-outline'} size={20} color={colors.accent} />
          </TouchableOpacity>
        </View>

        {/* Compose box */}
        {showInput && (
          <View style={styles.composeCard}>
            <TextInput
              style={styles.composeInput}
              placeholder="Share an insight, question or update..."
              placeholderTextColor={colors.textMuted}
              value={newPost}
              onChangeText={setNewPost}
              multiline
              maxLength={500}
              autoFocus
            />
            <View style={styles.composeFooter}>
              <Text style={styles.charCount}>{newPost.length}/500</Text>
              <TouchableOpacity
                style={[styles.postBtn, (!newPost.trim() || posting) && { opacity: 0.5 }]}
                onPress={handlePost}
                disabled={!newPost.trim() || posting}
                activeOpacity={0.85}
              >
                {posting
                  ? <ActivityIndicator size="small" color={colors.bg} />
                  : <Text style={styles.postBtnText}>Post</Text>
                }
              </TouchableOpacity>
            </View>
          </View>
        )}

        {/* Category chips */}
        <FlatList
          horizontal
          data={CATEGORIES}
          keyExtractor={c => c}
          showsHorizontalScrollIndicator={false}
          contentContainerStyle={styles.chipsRow}
          renderItem={({ item }) => (
            <TouchableOpacity
              style={[styles.chip, category === item && styles.chipActive]}
              onPress={() => setCategory(item)}
              activeOpacity={0.75}
            >
              <Text style={[styles.chipText, category === item && styles.chipTextActive]}>{item}</Text>
            </TouchableOpacity>
          )}
        />
      </SafeAreaView>

      {/* Feed */}
      {loading ? (
        <ActivityIndicator color={colors.accent} style={{ marginTop: 60 }} />
      ) : error ? (
        <View style={styles.emptyState}>
          <Ionicons name={isOnline ? 'warning-outline' : 'cloud-offline-outline'} size={40} color={isOnline ? colors.error : colors.warning} />
          <Text style={styles.emptyTitle}>{isOnline ? 'Failed to load' : 'You are offline'}</Text>
          <Text style={styles.emptySub}>{error}</Text>
          {isOnline && (
            <TouchableOpacity style={styles.retryBtn} onPress={() => { setLoading(true); fetchPosts(); }}>
              <Text style={styles.retryBtnText}>Retry</Text>
            </TouchableOpacity>
          )}
        </View>
      ) : posts.length === 0 ? (
        <View style={styles.emptyState}>
          <Text style={{ fontSize: 48, marginBottom: 12 }}>💬</Text>
          <Text style={styles.emptyTitle}>No posts yet</Text>
          <Text style={styles.emptySub}>Be the first to share an insight with the community.</Text>
          <TouchableOpacity style={styles.retryBtn} onPress={() => setShowInput(true)}>
            <Text style={styles.retryBtnText}>Write a post</Text>
          </TouchableOpacity>
        </View>
      ) : (
        <FlatList
          data={posts}
          keyExtractor={item => String(item.id)}
          contentContainerStyle={styles.feedContent}
          showsVerticalScrollIndicator={false}
          refreshControl={
            <RefreshControl refreshing={refreshing} onRefresh={onRefresh} tintColor={colors.accent} />
          }
          renderItem={({ item }) => (
            <PostCard
              post={item}
              onLike={handleLike}
              currentUserId={session?.user?.id}
            />
          )}
        />
      )}
    </KeyboardAvoidingView>
  );
}

const styles = StyleSheet.create({
  topGlow: { position: 'absolute', top: 0, left: 0, right: 0, height: 160 },
  header: {
    flexDirection: 'row', alignItems: 'flex-start', justifyContent: 'space-between',
    paddingHorizontal: spacing.md, paddingTop: 16, paddingBottom: 10,
  },
  headerTitle: { fontSize: 26, fontWeight: '900', color: colors.text },
  headerSub:   { fontSize: 12, color: colors.textMuted, marginTop: 2 },
  composeBtn: {
    width: 38, height: 38, borderRadius: radius.full,
    backgroundColor: colors.accent + '18', borderWidth: 1, borderColor: colors.accent + '55',
    alignItems: 'center', justifyContent: 'center',
  },

  composeCard: {
    marginHorizontal: spacing.md, marginBottom: 10,
    backgroundColor: colors.bgCard, borderRadius: radius.lg,
    borderWidth: 0.5, borderColor: colors.accent + '44',
    padding: 12,
  },
  composeInput: {
    color: colors.text, fontSize: 14, lineHeight: 20,
    minHeight: 80, textAlignVertical: 'top',
  },
  composeFooter: {
    flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between',
    marginTop: 8, paddingTop: 8,
    borderTopWidth: 0.5, borderColor: colors.border,
  },
  charCount: { fontSize: 11, color: colors.textMuted },
  postBtn: {
    backgroundColor: colors.accent, borderRadius: radius.full,
    paddingHorizontal: 20, paddingVertical: 8,
    alignItems: 'center', justifyContent: 'center', minWidth: 60,
  },
  postBtnText: { fontSize: 13, fontWeight: '800', color: colors.bg },

  chipsRow: { paddingHorizontal: spacing.md, gap: 8, paddingBottom: 12 },
  chip: {
    paddingHorizontal: 12, paddingVertical: 6,
    borderRadius: radius.full, backgroundColor: colors.bgCard,
    borderWidth: 1, borderColor: colors.border,
  },
  chipActive:      { backgroundColor: colors.accent + '22', borderColor: colors.accent },
  chipText:        { fontSize: 12, fontWeight: '700', color: colors.textMuted },
  chipTextActive:  { color: colors.accent },

  feedContent:   { paddingHorizontal: spacing.md, paddingBottom: 100 },
  postCard: {
    backgroundColor: colors.bgCard, borderRadius: radius.lg,
    borderWidth: 0.5, borderColor: colors.border,
    padding: 14, marginBottom: 10,
  },
  postHeader:    { flexDirection: 'row', alignItems: 'flex-start', gap: 10, marginBottom: 10 },
  postAvatar: {
    width: 38, height: 38, borderRadius: 19,
    backgroundColor: colors.accent + '22',
    borderWidth: 1.5, borderColor: colors.accent,
    alignItems: 'center', justifyContent: 'center',
  },
  postAvatarText: { fontSize: 16, fontWeight: '900', color: colors.accent },
  postAuthor:     { fontSize: 14, fontWeight: '700', color: colors.text },
  postMeta:       { fontSize: 11, color: colors.textMuted, marginTop: 2 },
  youBadge: {
    paddingHorizontal: 6, paddingVertical: 2,
    backgroundColor: colors.accent + '22', borderRadius: radius.full,
    borderWidth: 1, borderColor: colors.accent + '44',
  },
  youBadgeText:   { fontSize: 9, fontWeight: '800', color: colors.accent },
  categoryBadge: {
    paddingHorizontal: 8, paddingVertical: 3,
    backgroundColor: colors.bgCard2, borderRadius: radius.full,
    borderWidth: 1, borderColor: colors.border,
  },
  categoryBadgeText: { fontSize: 10, fontWeight: '700', color: colors.textMuted },
  postContent:    { fontSize: 14, color: colors.textSub, lineHeight: 21, marginBottom: 12 },
  postFooter:     { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between' },
  likeBtn:        { flexDirection: 'row', alignItems: 'center', gap: 5 },
  likeBtnText:    { fontSize: 12, color: colors.textMuted, fontWeight: '600' },
  footerRight:    { flexDirection: 'row', alignItems: 'center', gap: 4 },
  postMetaSmall:  { fontSize: 11, color: colors.textMuted },

  emptyState:    { flex: 1, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 40 },
  emptyTitle:    { fontSize: 18, fontWeight: '800', color: colors.text, marginTop: 12 },
  emptySub:      { fontSize: 13, color: colors.textMuted, marginTop: 6, textAlign: 'center' },
  retryBtn: {
    marginTop: 20, backgroundColor: colors.accent, borderRadius: radius.full,
    paddingHorizontal: 24, paddingVertical: 11,
  },
  retryBtnText:  { fontSize: 14, fontWeight: '800', color: colors.bg },
});
