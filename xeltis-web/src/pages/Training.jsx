import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import AppSidebar from '../components/AppSidebar';
import { supabase } from '../lib/supabase';
import { useTranslation } from 'react-i18next';
import {
  BookOpen, Layers, Video, Film, ClipboardList, Award,
  GraduationCap, Library, Bookmark, BookmarkCheck,
  Share2, MessageSquare, User, Shield, Play, ChevronLeft, Copy, Check as CheckIcon,
  FileDown, FileText, FileSpreadsheet, Presentation,
  Send, Users, Radio
} from 'lucide-react';
import '../styles/learning.css';

/* ── PRINT STYLE ──────────────────────────────────── */
const PRINT_STYLE = `@media print {
  body * { visibility: hidden !important; }
  #xlt-cert, #xlt-cert * { visibility: visible !important; }
  #xlt-cert { position: fixed !important; inset: 0 !important; background: #000 !important;
    display: flex !important; align-items: center !important; justify-content: center !important;
    z-index: 99999 !important; }
}`;

/* ── HELPERS ──────────────────────────────────────── */
const LEVEL_CLS = {
  Beginner:     'bg-emerald-500/20 text-emerald-400',
  Intermediate: 'bg-indigo-500/20 text-indigo-400',
  Advanced:     'bg-pink-500/20 text-pink-400',
};

function extractTakeaways(content) {
  if (!content) return [];
  return (content || '').split('\n\n').slice(0, 3).map(p => {
    const s = p.split('.')[0].replace(/\n/g, ' ').trim();
    return s.length > 20 ? s + '.' : null;
  }).filter(Boolean);
}

function getVideoEmbed(url) {
  if (!url) return null;
  const yt = url.match(/(?:youtube\.com\/watch\?v=|youtu\.be\/)([^&\s]+)/);
  if (yt) return `https://www.youtube.com/embed/${yt[1]}?rel=0&modestbranding=1`;
  const vi = url.match(/vimeo\.com\/(\d+)/);
  if (vi) return `https://player.vimeo.com/video/${vi[1]}`;
  return url;
}

function isDirectVideo(url) {
  return url && /\.(mp4|webm|ogg)(\?|$)/i.test(url);
}

/* CoverThumb — shows an image if cover_url is set, otherwise a colored icon placeholder */
function CoverThumb({ coverUrl, color, icon: Icon = BookOpen, h = 'h-20', imgClass = '' }) {
  if (coverUrl) {
    return (
      <div className={`${h} w-full overflow-hidden`}>
        <img
          src={coverUrl}
          alt=""
          className={`w-full h-full object-cover ${imgClass}`}
          loading="lazy"
        />
      </div>
    );
  }
  return (
    <div className={`${h} w-full flex items-center justify-center`} style={{ background: `${color || '#6366F1'}18` }}>
      <Icon className="w-7 h-7" style={{ color: color || '#6366F1' }} />
    </div>
  );
}

function ProgBar({ pct, color, h = 'h-1.5' }) {
  return (
    <div className={`w-full ${h} bg-white/10 rounded-full overflow-hidden`}>
      <div
        className="h-full rounded-full transition-all duration-500"
        style={{ width: `${pct}%`, background: color || '#F59E0B' }}
      />
    </div>
  );
}

function StarRow({ stars, size = 14 }) {
  return (
    <span className="flex gap-0.5">
      {[1, 2, 3, 4, 5].map(i => (
        <svg key={i} width={size} height={size} viewBox="0 0 20 20" fill={i <= stars ? '#FBBF24' : 'none'} stroke={i <= stars ? '#FBBF24' : '#4B5563'} strokeWidth={1.5}>
          <polygon points="10,2 12.4,7.3 18.1,7.6 13.8,11.3 15.3,17 10,13.8 4.7,17 6.2,11.3 1.9,7.6 7.6,7.3" />
        </svg>
      ))}
    </span>
  );
}

/* ── CERTIFICATE ──────────────────────────────────── */
function Certificate({ score, total, displayName, onClose }) {
  const certNo = `XELTIS-${Date.now()}`;
  const dateStr = new Date().toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
  return (
    <div style={{ position: 'fixed', inset: 0, zIndex: 9999, background: 'rgba(0,0,0,0.97)', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24, overflowY: 'auto' }}>
      <div id="xlt-cert" style={{ width: '100%', maxWidth: 720 }}>
        <div style={{ position: 'relative', background: '#000', color: '#fff', padding: 4, border: '3px solid #FFD700', borderRadius: 4 }}>
          <div style={{ position: 'relative', padding: 40, border: '1px solid rgba(255,215,0,0.3)', margin: 6 }}>
            {[0, 1, 2, 3].map(i => (
              <div key={i} style={{ position: 'absolute', top: i < 2 ? 0 : 'auto', bottom: i >= 2 ? 0 : 'auto', left: i % 2 === 0 ? 0 : 'auto', right: i % 2 === 1 ? 0 : 'auto', width: 28, height: 28, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                <div style={{ width: 20, height: 20, border: '2px solid #FFD700', transform: 'rotate(45deg)' }} />
              </div>
            ))}
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 16, marginBottom: 24 }}>
              <div style={{ flex: 1, height: 1, background: 'linear-gradient(to right, transparent, #FFD700)' }} />
              <div style={{ width: 68, height: 68, borderRadius: '50%', border: '3px solid #FFD700', background: 'radial-gradient(circle, #1a1200, #000)', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', boxShadow: '0 0 24px rgba(255,215,0,0.25)' }}>
                <img src="/xeltis-logo.png" alt="Xeltis" style={{ height: 30, filter: 'brightness(0) invert(1)' }} />
              </div>
              <div style={{ flex: 1, height: 1, background: 'linear-gradient(to left, transparent, #FFD700)' }} />
            </div>
            <div style={{ textAlign: 'center', marginBottom: 24 }}>
              <p style={{ fontSize: 11, letterSpacing: '0.3em', color: 'rgba(255,215,0,0.6)', textTransform: 'uppercase', marginBottom: 8 }}>Xeltis Intelligence Platform</p>
              <h1 style={{ fontSize: 28, fontWeight: 800, letterSpacing: '0.1em', textTransform: 'uppercase', color: '#FFD700', marginBottom: 12 }}>Certificate of Completion</h1>
              <div style={{ height: 2, background: 'linear-gradient(to right, transparent, #FFD700, transparent)', margin: '0 auto', width: '60%' }} />
            </div>
            <div style={{ textAlign: 'center', marginBottom: 24 }}>
              <p style={{ color: '#aaa', fontSize: 13, marginBottom: 12 }}>This certifies that</p>
              <p style={{ fontSize: 24, fontStyle: 'italic', color: '#FFD700', marginBottom: 12 }}>{displayName}</p>
              <p style={{ color: '#aaa', fontSize: 13, marginBottom: 8 }}>has successfully completed the</p>
              <p style={{ fontSize: 17, fontWeight: 700, color: '#fff', marginBottom: 8 }}>Xeltis Nova7 Mining Intelligence Platform Certification</p>
            </div>
            <div style={{ display: 'flex', justifyContent: 'center', gap: 32, marginBottom: 28, flexWrap: 'wrap' }}>
              {[{ label: 'Score', value: `${score}/${total}` }, { label: 'Date', value: dateStr }, { label: 'Certificate No', value: certNo }].map(({ label, value }) => (
                <div key={label} style={{ textAlign: 'center' }}>
                  <p style={{ fontSize: 10, color: 'rgba(255,215,0,0.5)', textTransform: 'uppercase', letterSpacing: '0.15em', marginBottom: 2 }}>{label}</p>
                  <p style={{ fontSize: 13, fontWeight: 700, color: '#FFD700' }}>{value}</p>
                </div>
              ))}
            </div>
            <div style={{ height: 1, background: 'rgba(255,215,0,0.15)', marginBottom: 20 }} />
            <div style={{ textAlign: 'center' }}>
              <div style={{ width: 160, height: 1, background: '#FFD700', margin: '0 auto 8px' }} />
              <p style={{ fontStyle: 'italic', fontSize: 17, color: '#FFD700' }}>{displayName}</p>
              <p style={{ fontSize: 11, color: '#555' }}>Xeltis Intelligence Platform</p>
            </div>
          </div>
        </div>
        <div className="flex gap-3 mt-5 flex-wrap justify-center print:hidden">
          <button onClick={() => window.print()} className="bg-yellow-400 text-black font-bold px-6 py-2.5 rounded-xl hover:bg-yellow-300 transition text-sm">Download PDF</button>
          <button onClick={onClose} className="border border-white/20 text-gray-300 font-semibold px-5 py-2.5 rounded-xl hover:border-yellow-400 hover:text-yellow-400 transition text-sm">Return to App</button>
        </div>
      </div>
    </div>
  );
}

/* ═══════════════════════════════════════════════════
   MAIN COMPONENT
════════════════════════════════════════════════════ */
export default function Training() {
  const { t, i18n } = useTranslation();

  /* ── DB data ── */
  const [paths,         setPaths]         = useState([]);
  const [courses,       setCourses]       = useState([]);
  const [lessons,       setLessons]       = useState([]);
  const [sessions,      setSessions]      = useState([]);
  const [quizQuestions, setQuizQuestions] = useState([]);

  /* ── user state from DB ── */
  const [progress,     setProgress]     = useState(new Set());
  const [notes,        setNotes]        = useState({});
  const [reviews,      setReviews]      = useState([]);

  /* ── phase-2 data ── */
  const [instructors,  setInstructors]  = useState([]);
  const [bookmarks,    setBookmarks]    = useState(new Set());
  const [discussions,  setDiscussions]  = useState([]);
  const [badges,       setBadges]       = useState([]);
  const [userBadges,   setUserBadges]   = useState(new Set());
  const [userSkills,   setUserSkills]   = useState([]);

  /* ── navigation ── */
  const [activeLessonId,  setActiveLessonId]  = useState(null);
  const [selectedPathId,  setSelectedPathId]  = useState(null);

  /* ── UI state ── */
  const [view,             setView]           = useState('home');
  const [loading,          setLoading]        = useState(true);
  const [displayName,      setDisplayName]    = useState('');
  const [userId,           setUserId]         = useState(null);
  const [contentTab,       setContentTab]     = useState('overview');
  const [transcriptSearch, setTranscriptSearch] = useState('');
  const [embedUrl,         setEmbedUrl]       = useState('');
  const [embedTitle,       setEmbedTitle]     = useState('');
  const [quizIdx,          setQuizIdx]        = useState(0);
  const [answers,          setAnswers]        = useState({});
  const [quizDone,         setQuizDone]       = useState(false);
  const [showCert,         setShowCert]       = useState(false);
  const [search,           setSearch]         = useState('');
  const [searchInput,      setSearchInput]    = useState('');
  const [showSuggestions,  setShowSuggestions] = useState(false);
  const [aiHints,          setAiHints]        = useState(null);
  const [aiLoading,        setAiLoading]      = useState(false);
  const [newBadgeAlert,    setNewBadgeAlert]  = useState(null);

  /* ── live chat ── */
  const [chatSession,   setChatSession]   = useState(null);
  const [chatMessages,  setChatMessages]  = useState([]);
  const [chatInput,     setChatInput]     = useState('');
  const chatBottomRef = useRef(null);

  /* ── session hub ── */
  const [selectedSession, setSelectedSession] = useState(null);
  const [sessionDocs,     setSessionDocs]     = useState([]);
  const [reminderDone,    setReminderDone]     = useState({});

  const BACKEND_URL = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';
  const [showShare,        setShowShare]      = useState(false);
  const [shareCopied,      setShareCopied]    = useState(false);
  const [discussInput,     setDiscussInput]   = useState('');

  const noteDebounceRef   = useRef(null);
  const searchDebounceRef = useRef(null);

  /* ── print style injection ── */
  useEffect(() => {
    const s = document.createElement('style');
    s.textContent = PRINT_STYLE;
    document.head.appendChild(s);
    return () => document.head.removeChild(s);
  }, []);

  /* ── data loading ── */
  useEffect(() => {
    async function load() {
      /* 1. Auth */
      const { data: { session } } = await supabase.auth.getSession();
      const u = session?.user;
      if (u) {
        setUserId(u.id);
        const name = u.user_metadata?.display_name || u.email?.split('@')[0] || 'there';
        setDisplayName(name.charAt(0).toUpperCase() + name.slice(1));
        supabase.from('user_profiles_extended').select('display_name').eq('id', u.id).maybeSingle()
          .then(({ data: p }) => { if (p?.display_name) setDisplayName(p.display_name); });
      }

      /* 2. Content (parallel) */
      const [
        { data: pathsData },
        { data: coursesData },
        { data: lessonsData },
        { data: sessionsData },
        { data: instructorsData },
        { data: badgesData },
      ] = await Promise.all([
        supabase.from('learning_paths').select('*').eq('published', true).order('created_at'),
        supabase.from('learning_courses').select('*').eq('published', true).order('sort_order'),
        supabase.from('learning_lessons').select('*').eq('published', true).order('sort_order'),
        supabase.from('learning_live_sessions').select('*').order('scheduled_at'),
        supabase.from('learning_instructors').select('*').order('name'),
        supabase.from('learning_badges').select('*'),
      ]);

      setPaths(pathsData || []);
      setCourses(coursesData || []);
      setLessons(lessonsData || []);
      setSessions(sessionsData || []);
      setInstructors(instructorsData || []);
      setBadges(badgesData || []);

      /* 3. User data */
      if (u) {
        const [
          { data: progressData },
          { data: notesData },
          { data: quizData },
          { data: bookmarksData },
          { data: userBadgesData },
          { data: skillsData },
        ] = await Promise.all([
          supabase.from('learning_progress').select('lesson_id').eq('user_id', u.id),
          supabase.from('learning_notes').select('lesson_id, content').eq('user_id', u.id),
          supabase.from('learning_quiz_questions').select('*').order('sort_order'),
          supabase.from('learning_bookmarks').select('course_id').eq('user_id', u.id),
          supabase.from('learning_user_badges').select('badge_id').eq('user_id', u.id),
          supabase.from('learning_user_skills').select('*').eq('user_id', u.id).order('level', { ascending: false }),
        ]);
        setProgress(new Set((progressData || []).map(r => r.lesson_id)));
        const notesMap = {};
        (notesData || []).forEach(r => { notesMap[r.lesson_id] = r.content; });
        setNotes(notesMap);
        setQuizQuestions(quizData || []);
        setBookmarks(new Set((bookmarksData || []).map(r => r.course_id)));
        setUserBadges(new Set((userBadgesData || []).map(r => r.badge_id)));
        setUserSkills(skillsData || []);
      }

      setLoading(false);
    }
    load();
  }, []);

  /* ── realtime: live session state changes ── */
  useEffect(() => {
    const sub = supabase.channel('live-sessions-rt')
      .on('postgres_changes', { event: 'UPDATE', schema: 'public', table: 'learning_live_sessions' },
        payload => setSessions(prev => prev.map(s => s.id === payload.new.id ? { ...s, ...payload.new } : s))
      )
      .subscribe();
    return () => supabase.removeChannel(sub);
  }, []);

  /* ── realtime: live chat for active session ── */
  useEffect(() => {
    if (!chatSession) { setChatMessages([]); return; }
    supabase.from('learning_chat_messages')
      .select('*').eq('session_id', chatSession.id).order('created_at')
      .then(({ data }) => setChatMessages(data || []));
    const sub = supabase.channel(`chat-${chatSession.id}`)
      .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'learning_chat_messages', filter: `session_id=eq.${chatSession.id}` },
        payload => setChatMessages(prev => [...prev, payload.new])
      )
      .subscribe();
    return () => supabase.removeChannel(sub);
  }, [chatSession]);

  /* ── auto-scroll chat to bottom ── */
  useEffect(() => {
    chatBottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [chatMessages]);

  /* ── load session docs when hub opens ── */
  useEffect(() => {
    if (!selectedSession) return;
    supabase.from('learning_session_documents')
      .select('*').eq('session_id', selectedSession.id).order('created_at')
      .then(({ data }) => setSessionDocs(data || []));
    setChatSession(selectedSession);
  }, [selectedSession?.id]);

  async function requestReminder(sessionId) {
    if (!userId) return;
    const { data: { user } } = await supabase.auth.getUser();
    await fetch(`${BACKEND_URL}/api/learning/reminder`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: sessionId, email: user?.email || '', name: displayName, user_id: userId }),
    });
    setReminderDone(prev => ({ ...prev, [sessionId]: true }));
  }

  const sendChatMessage = useCallback(async (type = 'message') => {
    if (!chatInput.trim() || !chatSession || !userId) return;
    await supabase.from('learning_chat_messages').insert({
      session_id: chatSession.id, user_id: userId,
      display_name: displayName, content: chatInput.trim(), type
    });
    setChatInput('');
  }, [chatInput, chatSession, userId, displayName]);

  /* ── award badge when course hits 100% ── */
  const checkAndAwardBadge = useCallback(async (courseId) => {
    if (!userId) return;
    const courseBadge = badges.find(b => b.course_id === courseId);
    if (!courseBadge || userBadges.has(courseBadge.id)) return;
    const { error } = await supabase.from('learning_user_badges').upsert(
      { user_id: userId, badge_id: courseBadge.id },
      { onConflict: 'user_id,badge_id' }
    );
    if (!error) {
      setUserBadges(prev => new Set([...prev, courseBadge.id]));
      setNewBadgeAlert(courseBadge);
      setTimeout(() => setNewBadgeAlert(null), 5000);
    }
  }, [userId, badges, userBadges]);

  /* ── update user skills when course completed ── */
  const updateSkills = useCallback(async (courseId) => {
    if (!userId) return;
    const course = courses.find(c => c.id === courseId);
    if (!course?.skills?.length) return;
    for (const skill of course.skills) {
      await supabase.from('learning_user_skills').upsert(
        { user_id: userId, skill_name: skill, level: 100, updated_at: new Date().toISOString() },
        { onConflict: 'user_id,skill_name' }
      );
    }
    const { data } = await supabase.from('learning_user_skills').select('*').eq('user_id', userId).order('level', { ascending: false });
    if (data) setUserSkills(data);
  }, [userId, courses]);

  /* ── mark complete ── */
  const markComplete = useCallback(async (lessonId) => {
    if (!userId || progress.has(lessonId)) return;
    const newProgress = new Set([...progress, lessonId]);
    setProgress(newProgress);
    await supabase.from('learning_progress').upsert(
      { user_id: userId, lesson_id: lessonId },
      { onConflict: 'user_id,lesson_id' }
    );
    const lesson = lessons.find(l => l.id === lessonId);
    if (lesson) {
      const cl = lessons.filter(l => l.course_id === lesson.course_id);
      const allDone = cl.every(l => newProgress.has(l.id));
      if (allDone) {
        checkAndAwardBadge(lesson.course_id);
        updateSkills(lesson.course_id);
      }
    }
  }, [userId, progress, lessons, checkAndAwardBadge, updateSkills]);

  /* ── save note (debounced 500ms) ── */
  const saveNote = useCallback(async (lessonId, text) => {
    setNotes(prev => ({ ...prev, [lessonId]: text }));
    if (!userId) return;
    if (noteDebounceRef.current) clearTimeout(noteDebounceRef.current);
    noteDebounceRef.current = setTimeout(async () => {
      await supabase.from('learning_notes').upsert(
        { user_id: userId, lesson_id: lessonId, content: text, updated_at: new Date().toISOString() },
        { onConflict: 'user_id,lesson_id' }
      );
    }, 500);
  }, [userId]);

  /* ── load reviews for a course ── */
  const loadReviews = useCallback(async (courseId) => {
    const { data } = await supabase
      .from('learning_reviews')
      .select('*, user_profiles_extended(display_name, role)')
      .eq('course_id', courseId)
      .order('created_at', { ascending: false })
      .limit(10);
    setReviews(data || []);
  }, []);

  /* ── bookmark toggle ── */
  const toggleBookmark = useCallback(async (courseId) => {
    if (!userId) return;
    if (bookmarks.has(courseId)) {
      setBookmarks(prev => { const n = new Set(prev); n.delete(courseId); return n; });
      await supabase.from('learning_bookmarks').delete().eq('user_id', userId).eq('course_id', courseId);
    } else {
      setBookmarks(prev => new Set([...prev, courseId]));
      await supabase.from('learning_bookmarks').upsert(
        { user_id: userId, course_id: courseId },
        { onConflict: 'user_id,course_id' }
      );
    }
  }, [userId, bookmarks]);

  /* ── discussions ── */
  const loadDiscussions = useCallback(async (lessonId) => {
    const { data } = await supabase
      .from('learning_discussions')
      .select('*, user_profiles_extended(display_name, role)')
      .eq('lesson_id', lessonId)
      .order('created_at', { ascending: true });
    setDiscussions(data || []);
  }, []);

  const postDiscussion = useCallback(async (lessonId, content) => {
    if (!userId || !content.trim()) return;
    const { data } = await supabase
      .from('learning_discussions')
      .insert({ lesson_id: lessonId, user_id: userId, content: content.trim() })
      .select('*, user_profiles_extended(display_name, role)')
      .single();
    if (data) setDiscussions(prev => [...prev, data]);
  }, [userId]);

  /* ── derived helpers ── */
  const courseLessons = useCallback((courseId) =>
    lessons.filter(l => l.course_id === courseId).sort((a, b) => a.sort_order - b.sort_order),
  [lessons]);

  const pathCourses = useCallback((pathId) =>
    courses.filter(c => c.path_id === pathId).sort((a, b) => a.sort_order - b.sort_order),
  [courses]);

  const activeLesson  = lessons.find(l => l.id === activeLessonId) || null;
  const activeCourse  = activeLesson ? courses.find(c => c.id === activeLesson.course_id) : null;
  const activePath    = activeCourse ? paths.find(p => p.id === activeCourse.path_id) : null;

  const totalLessons   = lessons.length;
  const completedCount = progress.size;
  const overallPct     = totalLessons ? Math.round(completedCount / totalLessons * 100) : 0;

  const coursePct = useCallback((courseId) => {
    const cl = courseLessons(courseId);
    if (!cl.length) return 0;
    return Math.round(cl.filter(l => progress.has(l.id)).length / cl.length * 100);
  }, [courseLessons, progress]);

  const pathPct = useCallback((pathId) => {
    const all = pathCourses(pathId).flatMap(c => courseLessons(c.id));
    if (!all.length) return 0;
    return Math.round(all.filter(l => progress.has(l.id)).length / all.length * 100);
  }, [pathCourses, courseLessons, progress]);

  const inProgressCourses = useMemo(() =>
    courses.filter(c => { const p = coursePct(c.id); return p > 0 && p < 100; }),
  [courses, coursePct]);

  /* ── derived skill chips ── */
  const skillChips = useMemo(() => {
    const raw = courses.flatMap(c => c.skills || []);
    if (raw.length > 0) return [...new Set(raw)].slice(0, 8);
    return [...new Set(courses.map(c => c.title))].slice(0, 8);
  }, [courses]);

  /* ── quiz score ── */
  const quizScore = useMemo(() =>
    quizQuestions.filter((q, i) => answers[i] === q.answer).length,
  [quizQuestions, answers]);

  /* ── open lesson ── */
  const openLesson = useCallback((lessonId) => {
    setActiveLessonId(lessonId);
    setView('course');
    setContentTab('overview');
    setTranscriptSearch('');
    setDiscussInput('');
    const lesson = lessons.find(l => l.id === lessonId);
    if (lesson) {
      loadReviews(lesson.course_id);
      loadDiscussions(lessonId);
    }
  }, [lessons, loadReviews, loadDiscussions]);

  /* ── next / prev lesson ── */
  const nextLesson = useCallback(async () => {
    if (!activeLesson) return;
    await markComplete(activeLesson.id);
    const cl = courseLessons(activeLesson.course_id);
    const idx = cl.findIndex(l => l.id === activeLesson.id);
    if (idx < cl.length - 1) {
      openLesson(cl[idx + 1].id);
    } else if (activeCourse && activePath) {
      const pc = pathCourses(activePath.id);
      const ci = pc.findIndex(c => c.id === activeCourse.id);
      if (ci < pc.length - 1) {
        const nextCourse = pc[ci + 1];
        const firstLesson = courseLessons(nextCourse.id)[0];
        if (firstLesson) openLesson(firstLesson.id);
      }
    }
  }, [activeLesson, activeCourse, activePath, markComplete, openLesson, courseLessons, pathCourses]);

  const prevLesson = useCallback(() => {
    if (!activeLesson) return;
    const cl = courseLessons(activeLesson.course_id);
    const idx = cl.findIndex(l => l.id === activeLesson.id);
    if (idx > 0) openLesson(cl[idx - 1].id);
  }, [activeLesson, openLesson, courseLessons]);

  /* ── AI search: debounce 400ms then call backend ── */
  const runAISearch = useCallback((q) => {
    if (searchDebounceRef.current) clearTimeout(searchDebounceRef.current);
    if (!q.trim()) { setAiHints(null); setAiLoading(false); return; }
    setAiLoading(true);
    searchDebounceRef.current = setTimeout(async () => {
      try {
        const res = await fetch(`${import.meta.env.VITE_API_BASE}/api/learning/search`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ q }),
        });
        if (res.ok) setAiHints(await res.json());
      } catch (_) { /* backend offline — keyword search still works */ }
      setAiLoading(false);
    }, 400);
  }, []);

  /* ── score a course against AI-expanded keywords ── */
  const scoreCourse = useCallback((c) => {
    const terms = [
      ...(aiHints?.keywords || []),
      ...(aiHints?.skills || []),
      ...(aiHints?.topics || []),
      search.trim(),
    ].map(t => t.toLowerCase()).filter(Boolean);
    if (!terms.length) return 0;
    let score = 0;
    const title = c.title.toLowerCase();
    const desc  = (c.description || '').toLowerCase();
    const skills = (c.skills || []).map(s => s.toLowerCase());
    terms.forEach(t => {
      if (title.includes(t))                        score += 10;
      if (skills.some(s => s.includes(t)))          score += 5;
      if (desc.includes(t))                         score += 3;
    });
    if (aiHints?.level && c.level === aiHints.level) score += 2;
    return score;
  }, [aiHints, search]);

  /* ── filtered + AI-scored courses ── */
  const filteredCourses = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return courses;

    const allTerms = [
      q,
      ...(aiHints?.keywords || []).map(k => k.toLowerCase()),
      ...(aiHints?.skills   || []).map(s => s.toLowerCase()),
      ...(aiHints?.topics   || []).map(t => t.toLowerCase()),
    ];

    const matched = courses.filter(c => {
      const title  = c.title.toLowerCase();
      const desc   = (c.description || '').toLowerCase();
      const skills = (c.skills || []).map(s => s.toLowerCase()).join(' ');
      return allTerms.some(t => title.includes(t) || desc.includes(t) || skills.includes(t));
    });

    return matched.sort((a, b) => scoreCourse(b) - scoreCourse(a));
  }, [courses, search, aiHints, scoreCourse]);

  /* ── autosuggest candidates (live, based on searchInput) ── */
  const suggestions = useMemo(() => {
    const q = searchInput.trim().toLowerCase();
    if (q.length < 2) return [];
    const items = new Set();
    courses.forEach(c => {
      if (c.title.toLowerCase().includes(q)) items.add(c.title);
      (c.skills || []).forEach(s => { if (s.toLowerCase().includes(q)) items.add(s); });
    });
    paths.forEach(p => { if (p.title.toLowerCase().includes(q)) items.add(p.title); });
    return [...items].slice(0, 6);
  }, [searchInput, courses, paths]);

  /* ── commit search (Enter / suggestion click / chip click) ── */
  const commitSearch = useCallback((val) => {
    const v = (val !== undefined ? val : searchInput).trim();
    setSearch(v);
    setSearchInput(v);
    setShowSuggestions(false);
    if (v) { setView('home'); runAISearch(v); }
    else setAiHints(null);
  }, [searchInput, runAISearch]);

  const clearSearch = useCallback(() => {
    setSearch('');
    setSearchInput('');
    setAiHints(null);
    setShowSuggestions(false);
  }, []);

  /* ══════════════════════════════════════
     LOADING STATE
  ═══════════════════════════════════════ */
  if (loading) {
    return (
      <div className="flex min-h-screen bg-[#111216]" style={{ fontFamily: 'Inter, sans-serif' }}>
        <AppSidebar active="training" />
        <div className="lg:pl-64 flex-1">
          <div className="pt-14 lg:pt-0 min-h-screen bg-[#111216] flex items-center justify-center">
            <div className="flex flex-col items-center gap-4 text-yellow-400">
              <div className="animate-spin rounded-full h-10 w-10 border-t-2 border-b-2 border-yellow-400" />
              <p className="text-sm font-semibold">{t('training.loading')}</p>
            </div>
          </div>
        </div>
      </div>
    );
  }

  /* ══════════════════════════════════════
     TAB BAR
  ═══════════════════════════════════════ */
  const tabs = [
    { id: 'home',       label: t('training.tabs.home') },
    { id: 'mylearning', label: t('training.tabs.myLearning') },
    { id: 'live',       label: t('training.tabs.liveSessions') },
    ...(quizQuestions.length > 0 ? [{ id: 'quiz', label: t('training.tabs.assessment') }] : []),
  ];

  const tabActive = (tabId) =>
    view === tabId ||
    (view === 'path'   && tabId === 'home') ||
    (view === 'course' && tabId === 'mylearning');

  const TabBar = () => (
    <div className="sticky top-0 z-20 bg-black/95 backdrop-blur border-b border-white/10">
      <div className="flex items-center px-2 md:px-6 overflow-x-auto">
        {tabs.map(tab => (
          <button key={tab.id} onClick={() => setView(tab.id)}
            className={`px-3 md:px-4 py-3.5 text-xs md:text-sm font-medium whitespace-nowrap border-b-2 transition-all -mb-px ${
              tabActive(tab.id)
                ? 'border-yellow-400 text-yellow-400'
                : 'border-transparent text-gray-400 hover:text-white'
            }`}>
            {tab.label}
          </button>
        ))}
        <div className="ml-auto flex items-center gap-2 pl-2 md:pl-4 flex-shrink-0">
          <input
            className="hidden lg:block bg-white/5 border border-white/10 rounded-lg px-3 py-1.5 text-xs text-white placeholder-gray-500 outline-none focus:border-yellow-400/40 w-44"
            placeholder={t('training.search.placeholder')}
            value={searchInput}
            onChange={e => setSearchInput(e.target.value)}
            onKeyDown={e => { if (e.key === 'Enter') commitSearch(); if (e.key === 'Escape') clearSearch(); }}
          />
          <span className="hidden sm:block text-xs text-gray-500 whitespace-nowrap">
            <span className="text-yellow-400 font-bold">{overallPct}%</span>
          </span>
        </div>
      </div>
    </div>
  );

  /* ══════════════════════════════════════
     MY LEARNING VIEW
  ═══════════════════════════════════════ */
  const MyLearningView = () => {
    const bookmarkedCourses  = courses.filter(c => bookmarks.has(c.id));
    const inProgressC        = courses.filter(c => { const p = coursePct(c.id); return p > 0 && p < 100; });
    const completedCourses   = courses.filter(c => coursePct(c.id) === 100);
    const earnedBadges       = badges.filter(b => userBadges.has(b.id));

    const Section = ({ title, children, empty }) => (
      <div className="mb-10">
        <h2 className="text-base font-bold text-white mb-4">{title}</h2>
        {children || <p className="text-sm text-gray-500">{empty}</p>}
      </div>
    );

    return (
      <div className="p-4 md:p-6 max-w-5xl">
        <h1 className="text-2xl font-black text-white mb-1">{t('training.myLearning.title')}</h1>
        <p className="text-gray-400 text-sm mb-8">{t('training.myLearning.subtitle')}</p>

        {/* Skill level */}
        {userSkills.length > 0 && (
          <div className="bg-white/5 border border-white/10 rounded-2xl p-5 mb-8">
            <div className="flex items-center gap-2 mb-4">
              <Shield className="w-4 h-4 text-yellow-400" />
              <h2 className="text-sm font-bold text-white">{t('training.myLearning.skillProfile')}</h2>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {userSkills.slice(0, 8).map(s => (
                <div key={s.id}>
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs text-gray-300">{s.skill_name}</span>
                    <span className="text-[10px] text-yellow-400 font-semibold">{s.level}%</span>
                  </div>
                  <ProgBar pct={s.level} color="#F59E0B" />
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Earned badges */}
        {earnedBadges.length > 0 && (
          <Section title={t('training.myLearning.badges', { count: earnedBadges.length })}>
            <div className="flex flex-wrap gap-3">
              {earnedBadges.map(b => (
                <div key={b.id} className="flex items-center gap-2 bg-white/5 border border-white/10 rounded-xl px-4 py-3 hover:border-yellow-400/30 transition-all">
                  <Award className="w-5 h-5 flex-shrink-0" style={{ color: b.color || '#F59E0B' }} />
                  <div>
                    <p className="text-xs font-bold text-white">{b.title}</p>
                    {b.description && <p className="text-[10px] text-gray-500">{b.description}</p>}
                  </div>
                </div>
              ))}
            </div>
          </Section>
        )}

        {/* In progress */}
        <Section title={t('training.myLearning.inProgress', { count: inProgressC.length })} empty={t('training.myLearning.noInProgress')}>
          {inProgressC.length > 0 && (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              {inProgressC.map(c => {
                const cl = courseLessons(c.id);
                const pct = coursePct(c.id);
                const next = cl.find(l => !progress.has(l.id));
                return (
                  <div key={c.id} onClick={() => next && openLesson(next.id)}
                    className="bg-white/5 border border-white/10 rounded-2xl overflow-hidden cursor-pointer hover:border-yellow-400/40 transition-all group">
                    <CoverThumb coverUrl={c.cover_url} color={c.color} h="h-14" imgClass="brightness-90" />
                    <div className="p-4">
                      <p className="font-bold text-white text-sm mb-1 group-hover:text-yellow-400 transition-colors">{c.title}</p>
                      <div className="flex items-center justify-between mb-1.5">
                        <span className="text-[10px] text-gray-500">{cl.filter(l => progress.has(l.id)).length}/{cl.length} {t('training.course.lessonLabel', { count: cl.length })}</span>
                        <span className="text-[10px] text-yellow-400 font-semibold">{pct}%</span>
                      </div>
                      <ProgBar pct={pct} color={c.color} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </Section>

        {/* Saved / bookmarked */}
        <Section title={t('training.myLearning.saved', { count: bookmarkedCourses.length })} empty={t('training.myLearning.noSaved')}>
          {bookmarkedCourses.length > 0 && (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              {bookmarkedCourses.map(c => {
                const cl = courseLessons(c.id);
                const pct = coursePct(c.id);
                const firstLesson = cl[0];
                return (
                  <div key={c.id} onClick={() => firstLesson && openLesson(firstLesson.id)}
                    className="bg-white/5 border border-white/10 rounded-2xl overflow-hidden cursor-pointer hover:border-yellow-400/40 transition-all group">
                    <CoverThumb coverUrl={c.cover_url} color={c.color} h="h-14" imgClass="brightness-90" />
                    <div className="p-4">
                      <div className="flex items-start justify-between gap-2 mb-1">
                        <p className="font-bold text-white text-sm group-hover:text-yellow-400 transition-colors">{c.title}</p>
                        <button onClick={e => { e.stopPropagation(); toggleBookmark(c.id); }} className="flex-shrink-0 text-yellow-400 hover:text-gray-400 transition-colors mt-0.5">
                          <BookmarkCheck className="w-4 h-4" />
                        </button>
                      </div>
                      <span className="text-[10px] text-gray-500">{cl.length} {t('training.course.lessonLabel', { count: cl.length })}</span>
                      {pct > 0 && <div className="mt-2"><ProgBar pct={pct} color={c.color} /></div>}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </Section>

        {/* Completed */}
        {completedCourses.length > 0 && (
          <Section title={t('training.myLearning.completed', { count: completedCourses.length })}>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              {completedCourses.map(c => (
                <div key={c.id} className="bg-white/5 border border-green-500/20 rounded-2xl p-4 flex items-center gap-3">
                  <div className="w-10 h-10 rounded-xl flex items-center justify-center flex-shrink-0" style={{ background: `${c.color || '#10B981'}20` }}>
                    <BookOpen className="w-5 h-5" style={{ color: c.color || '#10B981' }} />
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className="font-semibold text-white text-sm truncate">{c.title}</p>
                    <p className="text-[10px] text-green-400 font-medium mt-0.5">{t('training.myLearning.completedTag')}</p>
                  </div>
                  <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="#10B981" strokeWidth="2.5"><path d="M4 10l4 4 8-8"/></svg>
                </div>
              ))}
            </div>
          </Section>
        )}
      </div>
    );
  };

  /* ══════════════════════════════════════
     HOME VIEW
  ═══════════════════════════════════════ */
  const HomeView = () => {
    const upcomingSessions = sessions.filter(s => s.status === 'upcoming');
    const firstIncompleteLesson = lessons.find(l => !progress.has(l.id));

    if (paths.length === 0 && courses.length === 0) {
      return (
        <div className="flex flex-col items-center justify-center gap-4 py-32 text-gray-500">
          <Library className="w-12 h-12 text-gray-600" />
          <p className="font-semibold text-white">{t('training.empty.noContent')}</p>
          <p className="text-sm">{t('training.empty.noContentSub')}</p>
        </div>
      );
    }

    return (
      <div className="p-4 md:p-6 max-w-6xl">
        {/* Hero search */}
        <div className="mb-8">
          <h1 className="text-2xl md:text-3xl font-black text-white leading-tight mb-1">
            {t('training.home.greeting', { name: displayName })}
          </h1>
          <p className="text-gray-400 text-base mb-4">{t('training.home.subtitle')}</p>
          <div className="relative max-w-xl">
            <svg className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-500 pointer-events-none" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8"><circle cx="8.5" cy="8.5" r="5.5"/><path d="M13 13l3 3"/></svg>
            <input
              className="w-full bg-white/5 border border-white/10 rounded-xl pl-9 pr-10 py-3 text-sm text-white placeholder-gray-500 outline-none focus:border-yellow-400/50 transition-colors"
              placeholder={t('training.search.placeholder')}
              value={searchInput}
              onChange={e => { setSearchInput(e.target.value); setShowSuggestions(true); }}
              onKeyDown={e => { if (e.key === 'Enter') commitSearch(); if (e.key === 'Escape') clearSearch(); }}
              onBlur={() => setTimeout(() => setShowSuggestions(false), 150)}
              onFocus={() => { if (searchInput.length > 1) setShowSuggestions(true); }}
            />
            {(aiLoading && search) && (
              <div className="absolute right-3 top-1/2 -translate-y-1/2 w-4 h-4 border-2 border-yellow-400/40 border-t-yellow-400 rounded-full animate-spin" />
            )}
            {searchInput && !aiLoading && (
              <button onClick={clearSearch} className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-500 hover:text-white transition-colors">
                <svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2"><path d="M5 5l10 10M15 5L5 15"/></svg>
              </button>
            )}
            {/* Autosuggest dropdown */}
            {showSuggestions && suggestions.length > 0 && (
              <div className="absolute top-full left-0 right-0 mt-1.5 bg-[#0f0f0f] border border-white/15 rounded-xl overflow-hidden z-30 shadow-2xl">
                {suggestions.map((s, i) => (
                  <button
                    key={i}
                    onMouseDown={() => commitSearch(s)}
                    className="w-full text-left px-4 py-2.5 text-sm text-gray-200 hover:bg-white/8 hover:text-yellow-400 transition-colors flex items-center gap-3 border-b border-white/5 last:border-0">
                    <svg className="w-3.5 h-3.5 text-gray-500 flex-shrink-0" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8"><circle cx="8.5" cy="8.5" r="5.5"/><path d="M13 13l3 3"/></svg>
                    {s}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
          {skillChips.length > 0 && !search && (
            <div className="flex flex-wrap gap-2">
              {skillChips.map(chip => (
                <button key={chip}
                  onClick={() => commitSearch(chip)}
                  className="text-xs bg-white/5 border border-white/10 text-gray-300 px-3 py-1.5 rounded-full hover:border-yellow-400/50 hover:text-yellow-400 transition-all">
                  + {chip}
                </button>
              ))}
            </div>
          )}

        {/* In Progress */}
        {inProgressCourses.length > 0 && (
          <div className="mb-8">
            <h2 className="text-base font-bold text-white mb-3">{t('training.home.inProgress', { count: inProgressCourses.length })}</h2>
            <div className="flex gap-4 overflow-x-auto pb-2">
              {inProgressCourses.map(c => {
                const pct = coursePct(c.id);
                const cl = courseLessons(c.id);
                const done = cl.filter(l => progress.has(l.id)).length;
                const firstIncomplete = cl.find(l => !progress.has(l.id));
                return (
                  <div key={c.id}
                    onClick={() => firstIncomplete && openLesson(firstIncomplete.id)}
                    className="flex-shrink-0 w-56 bg-white/5 border border-white/10 rounded-2xl overflow-hidden cursor-pointer hover:border-yellow-400/40 transition-all group">
                    <CoverThumb coverUrl={c.cover_url} color={c.color} h="h-20" />
                    <div className="p-3">
                      <p className="font-semibold text-white text-xs leading-snug mb-1 group-hover:text-yellow-400 transition-colors">{c.title}</p>
                      <p className="text-[10px] text-gray-500 mb-2">{done}/{cl.length} {t('training.course.lessonLabel', { count: cl.length })}</p>
                      <ProgBar pct={pct} color={c.color} />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Start Learning Banner (no in-progress) */}
        {inProgressCourses.length === 0 && firstIncompleteLesson && (
          <div className="mb-8 bg-gradient-to-r from-yellow-400/10 to-transparent border border-yellow-400/20 rounded-2xl p-5 flex items-center justify-between gap-4">
            <div>
              <p className="text-xs text-yellow-400 font-semibold uppercase tracking-wider mb-1">{t('training.home.startReady')}</p>
              <p className="text-white font-bold text-base">{firstIncompleteLesson.title}</p>
              <p className="text-gray-400 text-xs mt-1">{firstIncompleteLesson.duration || ''}</p>
            </div>
            <button
              onClick={() => openLesson(firstIncompleteLesson.id)}
              className="flex-shrink-0 bg-yellow-400 text-black font-bold px-5 py-2.5 rounded-xl hover:bg-yellow-300 transition text-sm">
              {t('training.home.startLearning')}
            </button>
          </div>
        )}

        {/* Learning Paths */}
        {paths.length > 0 && (
          <div className="mb-8">
            <h2 className="text-base font-bold text-white mb-3">{t('training.home.learningPaths')}</h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-2 xl:grid-cols-4 gap-4">
              {paths.map(path => {
                const pct = pathPct(path.id);
                const pc = pathCourses(path.id);
                return (
                  <div key={path.id}
                    onClick={() => { setSelectedPathId(path.id); setView('path'); }}
                    className="bg-white/5 border border-white/10 rounded-2xl overflow-hidden cursor-pointer hover:border-yellow-400/40 transition-all group">
                    <div className="relative h-24 overflow-hidden">
                      <CoverThumb coverUrl={path.cover_url} color={path.color} icon={Layers} h="h-24" />
                      <span className={`absolute bottom-2 left-2 text-[10px] px-2 py-0.5 rounded-full font-medium backdrop-blur-sm ${LEVEL_CLS[path.level] || 'bg-gray-800/80 text-gray-300'}`}>{path.level || t('training.course.allLevels')}</span>
                    </div>
                    <div className="p-4">
                      <p className="font-bold text-white text-sm leading-snug mb-1 group-hover:text-yellow-400 transition-colors">{path.title}</p>
                      <p className="text-[11px] text-gray-500 mb-3 line-clamp-2">{path.description}</p>
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-[10px] text-gray-500">{pc.length} {t('training.course.courseLabel', { count: pc.length })}</span>
                        <span className="text-[10px] text-yellow-400 font-semibold">{pct}%</span>
                      </div>
                      <ProgBar pct={pct} color={path.color} />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Top Picks / All Courses */}
        {(filteredCourses.length > 0 || (search && aiLoading)) && (
          <div className="mb-8">
            {/* AI intent banner */}
            {search && (aiHints?.intent || aiLoading) && (
              <div className="mb-4 bg-yellow-400/8 border border-yellow-400/20 rounded-xl px-4 py-3 flex items-start gap-3">
                {aiLoading ? (
                  <div className="w-4 h-4 border-2 border-yellow-400/40 border-t-yellow-400 rounded-full animate-spin mt-0.5 flex-shrink-0" />
                ) : (
                  <svg className="w-4 h-4 text-yellow-400 mt-0.5 flex-shrink-0" viewBox="0 0 20 20" fill="currentColor"><path d="M11.983 1.907a.75.75 0 00-1.292-.657l-8.5 9.5A.75.75 0 002.75 12h6.572l-1.305 6.093a.75.75 0 001.292.657l8.5-9.5A.75.75 0 0017.25 8h-6.572l1.305-6.093z"/></svg>
                )}
                <div className="flex-1 min-w-0">
                  <p className="text-xs text-yellow-300 font-semibold mb-1">
                    {aiLoading ? t('training.search.searching') : `${t('training.search.searchingFor')} ${aiHints.intent}`}
                  </p>
                  {!aiLoading && aiHints?.topics?.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 mt-1.5">
                      {aiHints.topics.map(t => (
                        <button key={t} onClick={() => { const v = t; setSearch(v); runAISearch(v); }}
                          className="text-[10px] bg-yellow-400/10 text-yellow-400 border border-yellow-400/20 px-2 py-0.5 rounded-full hover:bg-yellow-400/20 transition-colors">
                          {t}
                        </button>
                      ))}
                      {aiHints?.level && aiHints.level !== 'null' && (
                        <span className={`text-[10px] px-2 py-0.5 rounded-full font-medium ${LEVEL_CLS[aiHints.level] || 'bg-gray-500/20 text-gray-400'}`}>
                          {aiHints.level}
                        </span>
                      )}
                    </div>
                  )}
                </div>
              </div>
            )}
            <h2 className="text-base font-bold text-white mb-3">
              {search
                ? t('training.search.results', { query: search, count: filteredCourses.length })
                : t('training.search.topPicks')}
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              {filteredCourses.map(c => {
                const cl = courseLessons(c.id);
                const pct = coursePct(c.id);
                const firstLesson = cl[0];
                return (
                  <div key={c.id}
                    onClick={() => firstLesson && openLesson(firstLesson.id)}
                    className="bg-white/5 border border-white/10 rounded-2xl overflow-hidden cursor-pointer hover:border-yellow-400/40 transition-all group">
                    <CoverThumb coverUrl={c.cover_url} color={c.color} h="h-24" />
                    <div className="p-4">
                      <div className="flex items-center justify-between mb-2">
                        <span className={`text-[10px] px-2 py-0.5 rounded-full font-medium ${LEVEL_CLS[c.level] || 'bg-gray-500/20 text-gray-400'}`}>{c.level || t('training.course.allLevels')}</span>
                        <button onClick={e => { e.stopPropagation(); toggleBookmark(c.id); }} className={`transition-colors ${bookmarks.has(c.id) ? 'text-yellow-400' : 'text-gray-600 hover:text-gray-400'}`}>
                          {bookmarks.has(c.id) ? <BookmarkCheck className="w-4 h-4" /> : <Bookmark className="w-4 h-4" />}
                        </button>
                      </div>
                      <p className="font-bold text-white text-sm leading-snug mb-1 group-hover:text-yellow-400 transition-colors">{c.title}</p>
                      <p className="text-[11px] text-gray-500 mb-3 line-clamp-2">{c.description}</p>
                      <div className="flex items-center justify-between mb-1.5">
                        <span className="text-[10px] text-gray-500">{cl.length} {t('training.course.lessonLabel', { count: cl.length })}</span>
                        {pct > 0 && <span className="text-[10px] text-yellow-400 font-semibold">{pct}%</span>}
                      </div>
                      {pct > 0 && <ProgBar pct={pct} color={c.color} />}
                    </div>
                  </div>
                );
              })}
            </div>
            {filteredCourses.length === 0 && search && (
              <p className="text-gray-500 text-sm py-8 text-center">{t('training.search.noResults', { query: search })}</p>
            )}
          </div>
        )}

        {/* Upcoming live sessions */}
        {upcomingSessions.length > 0 && (
          <div className="mb-8">
            <h2 className="text-base font-bold text-white mb-3">{t('training.home.upcomingSessions')}</h2>
            <div className="flex flex-col gap-3">
              {upcomingSessions.slice(0, 3).map(s => (
                <button key={s.id} onClick={() => setSelectedSession(s)}
                  className="bg-white/5 border border-white/10 rounded-2xl p-4 flex items-center gap-4 hover:border-yellow-400/40 transition-all text-left w-full">
                  <div className="w-12 h-12 rounded-xl flex items-center justify-center flex-shrink-0 relative" style={{ background: `${s.color || '#6366F1'}20` }}>
                    <Video className="w-6 h-6" style={{ color: s.color || '#6366F1' }} />
                    {s.is_live && <span className="absolute -top-1 -right-1 w-3 h-3 rounded-full bg-red-500 animate-pulse border border-black" />}
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className="font-semibold text-white text-sm">{s.title}</p>
                    <p className="text-xs text-gray-400 mt-0.5">
                      {s.host && `${t('training.live.hostedBy', { host: s.host })} · `}
                      {s.scheduled_at ? new Date(s.scheduled_at).toLocaleString('fr-FR', { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZone: 'Africa/Lubumbashi' }) + ' CAT' : ''}
                    </p>
                  </div>
                  <div className="flex flex-col items-end gap-1.5 flex-shrink-0">
                    {s.is_live
                      ? <span className="flex items-center gap-1 text-xs bg-red-500/20 text-red-400 border border-red-500/30 px-2 py-1 rounded-full font-bold"><span className="w-1.5 h-1.5 rounded-full bg-red-400 animate-pulse" />Live</span>
                      : <span className="text-xs bg-indigo-500/20 text-indigo-300 px-2 py-1 rounded-full">{t('training.home.upcoming')}</span>
                    }
                    {(s.zoom_meeting_id || s.zoom_url) && <span className="text-[10px] text-yellow-400/70">Zoom prêt →</span>}
                  </div>
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    );
  };

  /* ── COUNTDOWN (live-session timer, used inside PathView) ── */
  const Countdown = ({ target }) => {
    const [ms, setMs] = useState(() => Math.max(0, new Date(target) - Date.now()));
    useEffect(() => {
      const t = setInterval(() => setMs(Math.max(0, new Date(target) - Date.now())), 1000);
      return () => clearInterval(t);
    }, [target]);
    if (ms <= 0) return <span className="text-green-400 font-bold">Maintenant</span>;
    const totalSec = Math.floor(ms / 1000);
    const d = Math.floor(totalSec / 86400);
    const h = Math.floor((totalSec % 86400) / 3600);
    const m = Math.floor((totalSec % 3600) / 60);
    const s = totalSec % 60;
    if (d > 0) return <span>{d}j {h}h {String(m).padStart(2,'0')}min</span>;
    return <span>{h > 0 ? `${h}h ` : ''}{String(m).padStart(2,'0')}:{String(s).padStart(2,'0')}</span>;
  };

  /* ══════════════════════════════════════
     PATH VIEW
  ═══════════════════════════════════════ */
  const PathView = () => {
    const path = paths.find(p => p.id === selectedPathId);
    if (!path) return (
      <div className="p-6 text-gray-500 text-sm text-center py-20">{t('training.course.pathNotFound')}</div>
    );

    const pc = pathCourses(path.id);
    const pct = pathPct(path.id);
    const totalL = pc.flatMap(c => courseLessons(c.id)).length;
    const doneL  = pc.flatMap(c => courseLessons(c.id)).filter(l => progress.has(l.id)).length;

    const allSkills = [...new Set(pc.flatMap(c => c.skills || []))];

    // Resume: first incomplete lesson in path
    const firstIncomplete = pc.flatMap(c => courseLessons(c.id)).find(l => !progress.has(l.id));

    const getLinkedSession = (courseIdx) => {
      const num = courseIdx + 1;
      return sessions.find(s => {
        const m = s.title.match(/Session\s+(\d+)/i);
        return m && parseInt(m[1]) === num;
      });
    };

    return (
      <div className="p-4 md:p-6 max-w-5xl">
        {/* Back */}
        <button onClick={() => setView('home')} className="flex items-center gap-1 text-gray-400 hover:text-white text-xs mb-5 transition-colors">
          <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 5l-5 5 5 5"/></svg>
          {t('training.course.backToHome')}
        </button>

        {/* Hero */}
        <div className="rounded-2xl overflow-hidden border border-white/10 mb-6" style={{ background: `${path.color || '#F59E0B'}12` }}>
          <div className="p-5 md:p-8">
            <div className="flex flex-col sm:flex-row items-start gap-4">
              <div className="w-14 h-14 sm:w-16 sm:h-16 rounded-2xl overflow-hidden flex-shrink-0">
                <CoverThumb coverUrl={path.cover_url} color={path.color} icon={Layers} h="h-14 sm:h-16" />
              </div>
              <div className="flex-1">
                <div className="flex items-center gap-2 mb-1">
                  <span className={`text-[10px] px-2 py-0.5 rounded-full font-medium ${LEVEL_CLS[path.level] || 'bg-gray-500/20 text-gray-400'}`}>{path.level}</span>
                </div>
                <h1 className="text-xl md:text-2xl font-black text-white mb-2">{path.title}</h1>
                <p className="text-gray-400 text-sm mb-4">{path.description}</p>
                <div className="flex flex-wrap items-center gap-4 text-xs text-gray-400 mb-4">
                  <span>{pc.length} {t('training.course.courseLabel', { count: pc.length })}</span>
                  <span>{totalL} {t('training.course.lessonLabel', { count: totalL })}</span>
                  <span>{doneL} {t('training.course.completed')}</span>
                  {path.updated_at && <span>{t('training.course.updated')} {new Date(path.updated_at).toLocaleDateString(i18n.language === 'fr' ? 'fr-FR' : 'en-GB', { month: 'long', year: 'numeric' })}</span>}
                </div>
                <div className="flex items-center gap-3">
                  <div className="flex-1 max-w-xs">
                    <ProgBar pct={pct} color={path.color} h="h-2" />
                  </div>
                  <span className="text-xs text-yellow-400 font-semibold">{pct}%</span>
                </div>
              </div>
            </div>
            {firstIncomplete && (
              <button
                onClick={() => openLesson(firstIncomplete.id)}
                className="mt-5 bg-yellow-400 text-black font-bold px-6 py-2.5 rounded-xl hover:bg-yellow-300 transition text-sm">
                {doneL > 0 ? t('training.course.resume') : t('training.course.start')}
              </button>
            )}
          </div>
        </div>

        {/* What you'll learn */}
        {allSkills.length > 0 && (
          <div className="bg-white/5 border border-white/10 rounded-2xl p-5 mb-6">
            <h2 className="font-bold text-white text-sm mb-3">{t('training.course.whatYouLearn')}</h2>
            <div className="flex flex-wrap gap-2">
              {allSkills.map(skill => (
                <span key={skill} className="text-xs bg-yellow-400/10 text-yellow-300 border border-yellow-400/20 px-3 py-1 rounded-full">{skill}</span>
              ))}
            </div>
          </div>
        )}

        {/* Courses */}
        <h2 className="font-bold text-white text-sm mb-3">{t('training.course.coursesInPath')}</h2>
        <div className="flex flex-col gap-4">
          {pc.map((c, ci) => {
            const cl = courseLessons(c.id);
            const cpct = coursePct(c.id);
            const firstLesson = cl[0];
            return (
              <div key={c.id} className="bg-white/5 border border-white/10 rounded-2xl overflow-hidden hover:border-yellow-400/30 transition-all">
                <div className="p-4 flex items-center gap-4 cursor-pointer" onClick={() => firstLesson && openLesson(firstLesson.id)}>
                  <div className="w-12 h-12 rounded-xl overflow-hidden flex-shrink-0">
                    <CoverThumb coverUrl={c.cover_url} color={c.color} h="h-12" />
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-0.5">
                      <span className="text-xs text-gray-500">{ci + 1}</span>
                      <span className={`text-[10px] px-2 py-0.5 rounded-full font-medium ${LEVEL_CLS[c.level] || 'bg-gray-500/20 text-gray-400'}`}>{c.level}</span>
                    </div>
                    <p className="font-bold text-white text-sm">{c.title}</p>
                    <p className="text-[11px] text-gray-500 mt-0.5 line-clamp-1">{c.description}</p>
                    <div className="flex items-center gap-3 mt-2">
                      <div className="flex-1 max-w-[200px]">
                        <ProgBar pct={cpct} color={c.color} />
                      </div>
                      <span className="text-[10px] text-gray-500">{cl.length} {t('training.course.lessonLabel', { count: cl.length })}</span>
                    </div>
                  </div>
                  {cpct === 100 && (
                    <span className="text-green-400 text-lg flex-shrink-0">✓</span>
                  )}
                </div>
                {/* Lesson list */}
                {cl.length > 0 && (
                  <div className="border-t border-white/5">
                    {cl.map((l, li) => (
                      <div key={l.id}
                        onClick={() => openLesson(l.id)}
                        className={`flex items-center gap-3 px-4 py-2.5 cursor-pointer hover:bg-white/5 transition-colors ${activeLessonId === l.id ? 'bg-yellow-400/8' : ''}`}>
                        <div className={`w-5 h-5 rounded-full border flex items-center justify-center flex-shrink-0 text-[10px] ${progress.has(l.id) ? 'bg-green-500 border-green-500 text-black' : 'border-white/20 text-gray-500'}`}>
                          {progress.has(l.id) ? '✓' : li + 1}
                        </div>
                        <span className={`text-xs flex-1 ${activeLessonId === l.id ? 'text-yellow-400 font-semibold' : 'text-gray-300'}`}>{l.title}</span>
                        {l.duration && <span className="text-[10px] text-gray-500 flex-shrink-0">{l.duration}</span>}
                      </div>
                    ))}
                  </div>
                )}
                {/* Session strip */}
                {(() => {
                  const linked = getLinkedSession(ci);
                  if (!linked) return null;
                  if (linked.is_live) return (
                    <button onClick={() => setSelectedSession(linked)}
                      className="flex items-center gap-3 px-4 py-2.5 w-full border-t border-red-500/20 bg-red-500/10 hover:bg-red-500/15 transition-colors text-left">
                      <span className="flex items-center gap-1.5 flex-shrink-0">
                        <span className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
                        <span className="text-[11px] font-bold text-red-400 tracking-widest uppercase">Live</span>
                      </span>
                      <span className="text-xs text-white flex-1">Session en direct — rejoindre maintenant</span>
                      <span className="text-[11px] text-red-400 font-semibold">→</span>
                    </button>
                  );
                  if (linked.status === 'upcoming') return (
                    <button onClick={() => setSelectedSession(linked)}
                      className="flex items-center gap-3 px-4 py-2.5 w-full border-t border-indigo-500/20 bg-indigo-500/8 hover:bg-indigo-500/12 transition-colors text-left">
                      <span className="text-[11px] font-semibold text-indigo-400 flex-shrink-0">📅 Session en direct</span>
                      <span className="text-xs text-gray-300 flex-1 font-mono">
                        <Countdown target={linked.scheduled_at} />
                      </span>
                      <span className="text-[11px] text-indigo-400">S'inscrire →</span>
                    </button>
                  );
                  if (linked.status === 'recorded') return (
                    <button onClick={() => setSelectedSession(linked)}
                      className="flex items-center gap-3 px-4 py-2.5 w-full border-t border-green-500/20 bg-green-500/8 hover:bg-green-500/12 transition-colors text-left">
                      <span className="text-[11px] font-semibold text-green-400 flex-shrink-0">▶ Enregistrement disponible</span>
                      <span className="text-xs text-gray-400 flex-1">{linked.summary ? '+ Résumé IA disponible' : ''}</span>
                      <span className="text-[11px] text-green-400">Voir →</span>
                    </button>
                  );
                  return null;
                })()}
              </div>
            );
          })}
        </div>
      </div>
    );
  };

  /* ══════════════════════════════════════
     COURSE VIEW (3-column player)
  ═══════════════════════════════════════ */
  const CourseView = () => {
    const [noteVal, setNoteVal] = useState(activeLessonId ? (notes[activeLessonId] || '') : '');
    const [askText, setAskText] = useState('');

    // keep note in sync when lesson changes
    useEffect(() => {
      setNoteVal(activeLessonId ? (notes[activeLessonId] || '') : '');
    }, [activeLessonId]); // eslint-disable-line react-hooks/exhaustive-deps

    if (!activeLesson) {
      return (
        <div className="flex flex-col items-center justify-center gap-4 py-32 text-gray-500">
          <GraduationCap className="w-10 h-10 text-gray-600" />
          <p className="font-semibold text-white">{t('training.player.selectLesson')}</p>
        </div>
      );
    }

    const cl = courseLessons(activeLesson.course_id);
    const curIdx = cl.findIndex(l => l.id === activeLesson.id);
    const takeaways = extractTakeaways(activeLesson.content);

    // transcript lines (split by double newline)
    const paragraphs = (activeLesson.content || '').split('\n\n').filter(Boolean);
    const filteredParas = transcriptSearch.trim()
      ? paragraphs.filter(p => p.toLowerCase().includes(transcriptSearch.toLowerCase()))
      : paragraphs;

    // avg review stars
    const avgStars = reviews.length
      ? (reviews.reduce((a, r) => a + (r.stars || 0), 0) / reviews.length).toFixed(1)
      : null;

    return (
      <div className="xlt-player">
        {/* ── LEFT TOC ── */}
        <div className="xlt-toc bg-black border-r border-white/8">
          {courses.map(c => {
            const cl2 = courseLessons(c.id);
            if (!cl2.length) return null;
            return (
              <div key={c.id}>
                <div className="flex items-center gap-2 border-b border-white/5">
                  {c.cover_url
                    ? <img src={c.cover_url} alt="" className="w-10 h-8 object-cover flex-shrink-0 opacity-80" />
                    : <div className="w-10 h-8 flex-shrink-0 flex items-center justify-center" style={{ background: `${c.color || '#6366F1'}20` }}><BookOpen className="w-3.5 h-3.5" style={{ color: c.color || '#6366F1' }} /></div>
                  }
                  <span className="text-[11px] font-bold text-gray-300 leading-snug flex-1 truncate py-2.5">{c.title}</span>
                  <span className="text-[10px] text-gray-500 flex-shrink-0 pr-2">{coursePct(c.id)}%</span>
                </div>
                {cl2.map((l, li) => (
                  <div key={l.id}
                    onClick={() => openLesson(l.id)}
                    className={`flex items-center gap-2.5 px-3 py-2 cursor-pointer hover:bg-white/5 transition-colors ${l.id === activeLessonId ? 'bg-yellow-400/10 border-l-2 border-yellow-400' : ''}`}>
                    <div className={`w-4 h-4 rounded-full border flex items-center justify-center flex-shrink-0 text-[9px] ${progress.has(l.id) ? 'bg-green-500 border-green-500 text-black' : 'border-white/20 text-gray-500'}`}>
                      {progress.has(l.id) ? '✓' : li + 1}
                    </div>
                    <span className={`text-[11px] flex-1 leading-snug ${l.id === activeLessonId ? 'text-yellow-400 font-semibold' : 'text-gray-400 hover:text-white'}`}>
                      {l.title}
                    </span>
                  </div>
                ))}
              </div>
            );
          })}
        </div>

        {/* ── CENTER PANE ── */}
        <div className="xlt-lesson-pane">
          {/* Lesson header */}
          <div className="xlt-lesson-header px-3 md:px-5 py-3 md:py-4 border-b border-white/8 flex items-center justify-between gap-2 flex-shrink-0 flex-wrap">
            <div className="flex-1 min-w-0">
              {activeCourse && (
                <p className="text-[10px] text-gray-500 uppercase tracking-wider mb-0.5 truncate">{activeCourse.title}</p>
              )}
              <h2 className="text-sm md:text-base font-bold text-white truncate">{activeLesson.title}</h2>
            </div>
            <div className="xlt-lesson-header-actions flex items-center gap-1.5 flex-shrink-0">
              {activeLesson.duration && (
                <span className="hidden sm:block text-[10px] text-gray-500 bg-white/5 px-2 py-1 rounded-full">{activeLesson.duration}</span>
              )}
              <button onClick={() => setShowShare(true)} className="p-1.5 rounded-lg text-gray-500 hover:text-white hover:bg-white/5 transition-all">
                <Share2 className="w-4 h-4" />
              </button>
              <button
                onClick={() => toggleBookmark(activeCourse?.id)}
                className={`p-1.5 rounded-lg transition-all ${bookmarks.has(activeCourse?.id) ? 'text-yellow-400' : 'text-gray-500 hover:text-white hover:bg-white/5'}`}>
                {bookmarks.has(activeCourse?.id) ? <BookmarkCheck className="w-4 h-4" /> : <Bookmark className="w-4 h-4" />}
              </button>
              <button
                onClick={() => markComplete(activeLesson.id)}
                className={`text-xs px-2.5 py-1.5 rounded-lg font-semibold transition-all whitespace-nowrap ${
                  progress.has(activeLesson.id)
                    ? 'bg-green-500/20 text-green-400 border border-green-500/30'
                    : 'bg-yellow-400/10 text-yellow-400 border border-yellow-400/20 hover:bg-yellow-400/20'
                }`}>
                {progress.has(activeLesson.id) ? '✓' : t('training.player.markDone')}
              </button>
            </div>
          </div>

          {/* Content tabs */}
          <div className="xlt-content-tabs flex border-b border-white/8 flex-shrink-0">
            {['overview', 'notebook', 'transcript', 'discuss'].map(tab => (
              <button key={tab} onClick={() => { setContentTab(tab); if (tab === 'discuss') loadDiscussions(activeLesson.id); }}
                className={`px-4 py-2.5 text-xs font-medium capitalize border-b-2 -mb-px transition-all ${
                  contentTab === tab ? 'border-yellow-400 text-yellow-400' : 'border-transparent text-gray-400 hover:text-white'
                }`}>
                {tab === 'discuss' ? (
                  <span className="flex items-center gap-1.5">
                    <MessageSquare className="w-3.5 h-3.5" />
                    {t('training.player.tabs.discuss')}
                    {discussions.length > 0 && <span className="text-[9px] bg-yellow-400/20 text-yellow-400 px-1.5 rounded-full">{discussions.length}</span>}
                  </span>
                ) : t(`training.player.tabs.${tab}`)}
              </button>
            ))}
          </div>

          {/* Video player */}
          {activeLesson.video_url && (
            <div className="flex-shrink-0 border-b border-white/8 bg-black">
              {isDirectVideo(activeLesson.video_url) ? (
                <video
                  key={activeLesson.video_url}
                  src={activeLesson.video_url}
                  controls
                  className="w-full max-h-[340px] object-contain bg-black"
                />
              ) : (
                <div className="relative w-full" style={{ paddingTop: '56.25%' }}>
                  <iframe
                    key={activeLesson.video_url}
                    src={getVideoEmbed(activeLesson.video_url)}
                    title={activeLesson.title}
                    allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; fullscreen"
                    allowFullScreen
                    className="absolute inset-0 w-full h-full border-0"
                  />
                </div>
              )}
            </div>
          )}

          {/* Tab content */}
          <div className="flex-1 p-5">
            {contentTab === 'overview' && (
              <div>
                {activeCourse?.description && (
                  <div className="bg-white/5 border border-white/10 rounded-xl p-4 mb-5">
                    <p className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">{t('training.player.aboutCourse')}</p>
                    <p className="text-sm text-gray-300 leading-relaxed">{activeCourse.description}</p>
                  </div>
                )}
                {activeCourse?.resources?.length > 0 && (
                  <div className="bg-white/5 border border-white/10 rounded-xl p-4 mb-5">
                    <p className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-3 flex items-center gap-2">
                      <FileDown className="w-3.5 h-3.5 text-yellow-400" />
                      {t('training.player.exerciseFiles')}
                    </p>
                    <div className="flex flex-col gap-2">
                      {activeCourse.resources.map((r, i) => {
                        const Icon = r.type === 'xlsx' ? FileSpreadsheet : r.type === 'pptx' ? Presentation : FileText;
                        const color = r.type === 'xlsx' ? '#22c55e' : r.type === 'pptx' ? '#f97316' : '#3b82f6';
                        return (
                          <a key={i} href={r.url} download target="_blank" rel="noreferrer"
                            className="flex items-center gap-3 px-3 py-2.5 rounded-lg bg-white/5 hover:bg-white/10 border border-white/8 hover:border-yellow-400/30 transition-all group">
                            <Icon className="w-4 h-4 flex-shrink-0" style={{ color }} />
                            <span className="text-xs text-gray-300 group-hover:text-white flex-1 leading-snug">{r.name}</span>
                            <FileDown className="w-3.5 h-3.5 text-gray-600 group-hover:text-yellow-400 flex-shrink-0 transition-colors" />
                          </a>
                        );
                      })}
                    </div>
                  </div>
                )}
                <div className="prose prose-invert max-w-none">
                  {paragraphs.map((para, i) => (
                    <p key={i} className="text-sm text-gray-300 leading-relaxed mb-4">{para}</p>
                  ))}
                </div>
              </div>
            )}

            {contentTab === 'notebook' && (
              <div>
                <p className="text-xs text-gray-500 mb-3">{t('training.player.notesPrivate')}</p>
                <textarea
                  className="w-full h-64 bg-white/5 border border-white/10 rounded-xl p-4 text-sm text-white placeholder-gray-600 outline-none focus:border-yellow-400/40 resize-none font-mono"
                  placeholder={t('training.player.notesPlaceholder')}
                  value={noteVal}
                  onChange={e => {
                    setNoteVal(e.target.value);
                    saveNote(activeLesson.id, e.target.value);
                  }}
                />
                <p className="text-[10px] text-gray-600 mt-1.5">{t('training.player.notesAutoSaved')}</p>
              </div>
            )}

            {contentTab === 'transcript' && (
              <div>
                <input
                  className="w-full bg-white/5 border border-white/10 rounded-lg px-3 py-2 text-xs text-white placeholder-gray-500 outline-none focus:border-yellow-400/40 mb-4"
                  placeholder={t('training.player.searchTranscript')}
                  value={transcriptSearch}
                  onChange={e => setTranscriptSearch(e.target.value)}
                />
                {filteredParas.length > 0 ? (
                  <div className="flex flex-col gap-3">
                    {filteredParas.map((para, i) => (
                      <p key={i} className="text-sm text-gray-400 leading-relaxed border-l-2 border-white/10 pl-3 hover:border-yellow-400/50 hover:text-gray-200 transition-all">
                        {para}
                      </p>
                    ))}
                  </div>
                ) : (
                  <p className="text-sm text-gray-600">{t('training.player.noTranscriptResults', { query: transcriptSearch })}</p>
                )}
              </div>
            )}

            {contentTab === 'discuss' && (
              <div>
                <p className="text-xs text-gray-500 mb-4">{t('training.discuss.intro')}</p>
                <div className="mb-5">
                  <textarea
                    className="w-full h-20 bg-white/5 border border-white/10 rounded-xl p-3 text-sm text-white placeholder-gray-600 outline-none focus:border-yellow-400/40 resize-none"
                    placeholder={t('training.discuss.placeholder')}
                    value={discussInput}
                    onChange={e => setDiscussInput(e.target.value)}
                  />
                  <button
                    onClick={async () => {
                      await postDiscussion(activeLesson.id, discussInput);
                      setDiscussInput('');
                    }}
                    disabled={!discussInput.trim()}
                    className="mt-2 text-xs bg-yellow-400 text-black font-bold px-4 py-2 rounded-lg hover:bg-yellow-300 disabled:opacity-40 transition-colors">
                    {t('training.discuss.post')}
                  </button>
                </div>
                {discussions.length > 0 ? (
                  <div className="flex flex-col gap-4">
                    {discussions.map(d => {
                      const dName = d.user_profiles_extended?.display_name || t('training.discuss.anonymous');
                      const dRole = d.user_profiles_extended?.role || '';
                      const dDate = d.created_at ? new Date(d.created_at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }) : '';
                      return (
                        <div key={d.id} className="bg-white/5 border border-white/10 rounded-xl p-4">
                          <div className="flex items-center gap-2 mb-2">
                            <div className="w-7 h-7 rounded-full bg-indigo-500/20 flex items-center justify-center text-indigo-400 text-xs font-bold flex-shrink-0">
                              {dName[0]?.toUpperCase() || '?'}
                            </div>
                            <div className="flex-1 min-w-0">
                              <span className="text-xs font-semibold text-white">{dName}</span>
                              {dRole && <span className="text-[10px] text-gray-500 ml-2">{dRole}</span>}
                            </div>
                            {dDate && <span className="text-[10px] text-gray-500 flex-shrink-0">{dDate}</span>}
                          </div>
                          <p className="text-xs text-gray-300 leading-relaxed">{d.content}</p>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <p className="text-sm text-gray-600 text-center py-8">{t('training.discuss.empty')}</p>
                )}
              </div>
            )}

            {/* Reviews section — only when reviews exist */}
            {contentTab === 'overview' && reviews.length > 0 && (
              <div className="mt-8 border-t border-white/8 pt-6">
                <div className="flex items-center gap-3 mb-5">
                  <h3 className="font-bold text-white text-sm">{t('training.player.learnerReviews')}</h3>
                  {avgStars && (
                    <div className="flex items-center gap-1.5">
                      <span className="text-yellow-400 font-bold text-sm">{avgStars}</span>
                      <StarRow stars={Math.round(Number(avgStars))} />
                      <span className="text-xs text-gray-500">({reviews.length})</span>
                    </div>
                  )}
                </div>
                <div className="flex flex-col gap-4">
                  {reviews.map(r => {
                    const rName = r.user_profiles_extended?.display_name || t('training.discuss.anonymous');
                    const rRole = r.user_profiles_extended?.role || '';
                    const rDate = r.created_at ? new Date(r.created_at).toLocaleDateString('en-GB', { month: 'short', year: 'numeric' }) : '';
                    return (
                      <div key={r.id} className="bg-white/5 border border-white/10 rounded-xl p-4">
                        <div className="flex items-center gap-3 mb-2">
                          <div className="w-8 h-8 rounded-full bg-yellow-400/20 flex items-center justify-center text-yellow-400 text-xs font-bold flex-shrink-0">
                            {rName[0]?.toUpperCase() || '?'}
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className="text-xs font-semibold text-white truncate">{rName}</p>
                            {rRole && <p className="text-[10px] text-gray-500">{rRole}</p>}
                          </div>
                          <div className="flex items-center gap-2 flex-shrink-0">
                            <StarRow stars={r.stars || 0} size={12} />
                            {rDate && <span className="text-[10px] text-gray-500">{rDate}</span>}
                          </div>
                        </div>
                        {r.review_text && (
                          <p className="text-xs text-gray-400 leading-relaxed">{r.review_text}</p>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          {/* Nav buttons */}
          <div className="xlt-nav-bar px-5 pb-5 flex items-center justify-between gap-3 flex-shrink-0 border-t border-white/8 pt-4">
            <button
              onClick={prevLesson}
              disabled={curIdx === 0 && !activeCourse}
              className="flex items-center gap-1.5 text-xs text-gray-400 hover:text-white disabled:opacity-30 transition-colors px-3 py-2 rounded-lg hover:bg-white/5">
              <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 5l-5 5 5 5"/></svg>
              <span className="xlt-nav-label">{t('training.player.previous')}</span>
            </button>
            <span className="text-[10px] text-gray-600">{t('training.player.lessonOf', { current: curIdx + 1, total: cl.length })}</span>
            <button
              onClick={nextLesson}
              className="flex items-center gap-1.5 text-xs bg-yellow-400 text-black font-bold px-4 py-2 rounded-lg hover:bg-yellow-300 transition-colors">
              <span className="xlt-nav-label">{curIdx < cl.length - 1 ? t('training.player.next') : t('training.player.completeAndContinue')}</span>
              <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2"><path d="M8 5l5 5-5 5"/></svg>
            </button>
          </div>
        </div>

        {/* ── RIGHT INFO PANEL ── */}
        <div className="xlt-info-panel bg-black border-l border-white/8 p-4 flex flex-col gap-5">
          {/* Key Takeaways */}
          {takeaways.length > 0 && (
            <div>
              <p className="text-[10px] font-bold text-gray-500 uppercase tracking-wider mb-3">{t('training.player.keyTakeaways')}</p>
              <div className="flex flex-col gap-2">
                {takeaways.map((t, i) => (
                  <div key={i} className="flex gap-2 items-start">
                    <span className="mt-0.5 w-4 h-4 rounded-full bg-yellow-400/20 text-yellow-400 text-[9px] flex items-center justify-center font-bold flex-shrink-0">{i + 1}</span>
                    <p className="text-xs text-gray-300 leading-relaxed">{t}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Quick nav within course */}
          {activeCourse && (
            <div>
              <p className="text-[10px] font-bold text-gray-500 uppercase tracking-wider mb-3">{t('training.player.inThisCourse')}</p>
              <div className="flex flex-col gap-1">
                {cl.map((l, li) => (
                  <button key={l.id}
                    onClick={() => openLesson(l.id)}
                    className={`flex items-center gap-2 px-2 py-1.5 rounded-lg text-left transition-colors w-full ${
                      l.id === activeLessonId ? 'bg-yellow-400/10 text-yellow-400' : 'hover:bg-white/5 text-gray-400 hover:text-white'
                    }`}>
                    <div className={`w-4 h-4 rounded-full border flex-shrink-0 flex items-center justify-center text-[9px] ${
                      progress.has(l.id) ? 'bg-green-500 border-green-500 text-black' : 'border-white/20 text-gray-500'
                    }`}>
                      {progress.has(l.id) ? '✓' : li + 1}
                    </div>
                    <span className="text-[11px] leading-snug truncate flex-1">{l.title}</span>
                    {l.duration && <span className="text-[9px] text-gray-600 flex-shrink-0">{l.duration}</span>}
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* Instructor card */}
          {activeCourse?.instructor_id && (() => {
            const inst = instructors.find(i => i.id === activeCourse.instructor_id);
            if (!inst) return null;
            return (
              <div className="border-t border-white/8 pt-4">
                <p className="text-[10px] font-bold text-gray-500 uppercase tracking-wider mb-3">{t('training.player.instructor')}</p>
                <div className="flex items-start gap-3">
                  {inst.avatar_url ? (
                    <img src={inst.avatar_url} alt={inst.name} className="w-10 h-10 rounded-full object-cover flex-shrink-0" />
                  ) : (
                    <div className="w-10 h-10 rounded-full bg-yellow-400/20 flex items-center justify-center flex-shrink-0">
                      <User className="w-5 h-5 text-yellow-400" />
                    </div>
                  )}
                  <div className="flex-1 min-w-0">
                    <p className="text-xs font-bold text-white">{inst.name}</p>
                    {inst.title && <p className="text-[10px] text-gray-500 mt-0.5">{inst.title}</p>}
                    {inst.bio && <p className="text-[11px] text-gray-400 mt-2 leading-relaxed line-clamp-4">{inst.bio}</p>}
                  </div>
                </div>
              </div>
            );
          })()}

          {/* Ask a question */}
          <div>
            <p className="text-[10px] font-bold text-gray-500 uppercase tracking-wider mb-2">{t('training.player.askQuestion')}</p>
            <textarea
              className="w-full h-20 bg-white/5 border border-white/10 rounded-xl p-3 text-xs text-white placeholder-gray-600 outline-none focus:border-yellow-400/40 resize-none"
              placeholder={t('training.player.askPlaceholder')}
              value={askText}
              onChange={e => setAskText(e.target.value)}
            />
            <button
              onClick={() => { setAskText(''); }}
              className="mt-2 w-full text-xs bg-white/5 border border-white/10 rounded-lg py-2 text-gray-400 hover:text-white hover:border-yellow-400/30 transition-all font-medium">
              {t('training.player.submitQuestion')}
            </button>
          </div>
        </div>
      </div>
    );
  };

  /* ══════════════════════════════════════
     SESSION HUB — full-screen panel
  ═══════════════════════════════════════ */
  const SessionHub = () => {
    const s = selectedSession;
    if (!s) return null;

    const zoomUrl = s.zoom_url || (s.zoom_meeting_id ? `https://zoom.us/j/${s.zoom_meeting_id}` : null);

    const DOC_ICONS = { slides: '🖥️', exercise: '✏️', template: '📄', reference: '📚', document: '📎' };

    const hubTabs = [
      { id: 'overview',   label: 'Aperçu',         icon: '📋' },
      { id: 'join',       label: 'Rejoindre',       icon: '📹' },
      { id: 'chat',       label: 'Chat',            icon: '💬' },
      { id: 'resources',  label: 'Ressources',      icon: '📁' },
      { id: 'groups',     label: 'Groupes',         icon: '👥' },
      ...(s.status === 'recorded' ? [{ id: 'recording', label: 'Enregistrement', icon: '▶️' }] : []),
    ];

    const defaultTab = s.is_live ? 'join' : s.status === 'recorded' ? 'recording' : 'overview';
    const [hubTab, setHubTab] = useState(defaultTab);
    const groups = s.breakout_rooms || [];

    const scheduledDate = s.scheduled_at
      ? new Date(s.scheduled_at).toLocaleString('fr-FR', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'Africa/Lubumbashi' })
      : null;

    return (
      <div className="fixed inset-0 z-50 flex flex-col bg-[#111216]">
        {/* ── header ── */}
        <div className="flex items-center gap-3 px-4 py-3 border-b border-white/10 flex-shrink-0 bg-[#0d0d14]">
          <button onClick={() => setSelectedSession(null)}
            className="text-gray-400 hover:text-white transition-colors p-1.5 rounded-lg hover:bg-white/10 flex-shrink-0">
            <ChevronLeft className="w-5 h-5" />
          </button>
          {s.is_live && (
            <span className="flex items-center gap-1.5 flex-shrink-0">
              <span className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
              <span className="text-xs font-bold text-red-400 tracking-widest uppercase">Live</span>
            </span>
          )}
          <div className="flex-1 min-w-0">
            <p className="font-bold text-white text-sm truncate">{s.title}</p>
            {s.host && <p className="text-[11px] text-gray-500 truncate">{s.host}</p>}
          </div>
          {s.status === 'upcoming' && !s.is_live && userId && (
            <button onClick={() => requestReminder(s.id)}
              disabled={reminderDone[s.id]}
              className={`flex-shrink-0 text-xs px-3 py-1.5 rounded-lg font-semibold transition-all ${
                reminderDone[s.id]
                  ? 'bg-green-500/20 text-green-400 border border-green-500/30'
                  : 'bg-yellow-400/10 text-yellow-400 border border-yellow-400/30 hover:bg-yellow-400/20'
              }`}>
              {reminderDone[s.id] ? '✓ Rappel activé' : '⏰ Me rappeler'}
            </button>
          )}
        </div>

        {/* ── tabs ── */}
        <div className="flex border-b border-white/10 overflow-x-auto flex-shrink-0 bg-[#0d0d14]"
          style={{ scrollbarWidth: 'none' }}>
          {hubTabs.map(t => (
            <button key={t.id} onClick={() => setHubTab(t.id)}
              className={`flex items-center gap-1.5 px-4 py-2.5 text-xs font-semibold whitespace-nowrap border-b-2 transition-all ${
                hubTab === t.id
                  ? 'text-yellow-400 border-yellow-400 bg-yellow-400/5'
                  : 'text-gray-500 border-transparent hover:text-gray-300'
              }`}>
              <span>{t.icon}</span>{t.label}
            </button>
          ))}
        </div>

        {/* ── content ── */}
        <div className="flex-1 overflow-y-auto">

          {/* APERÇU */}
          {hubTab === 'overview' && (
            <div className="p-5 max-w-2xl mx-auto">

              {/* ── LIVE CTA ── */}
              {s.is_live && zoomUrl && (
                <div className="mb-5 rounded-2xl overflow-hidden border border-red-500/40"
                  style={{ background: 'linear-gradient(135deg,#2a0a0a,#1a0010)' }}>
                  <div className="flex items-center gap-3 px-4 pt-4 pb-3">
                    <span className="w-3 h-3 rounded-full bg-red-500 animate-pulse flex-shrink-0" />
                    <div>
                      <p className="text-red-400 font-bold text-sm">En direct maintenant</p>
                      {s.participants_count > 0 && (
                        <p className="text-gray-400 text-xs">{s.participants_count} participants connectés</p>
                      )}
                    </div>
                  </div>
                  <div className="px-4 pb-4">
                    <a href={zoomUrl} target="_blank" rel="noreferrer"
                      className="flex items-center justify-center gap-2 w-full py-3.5 rounded-xl font-bold text-white text-sm transition-all hover:opacity-90"
                      style={{ background: 'linear-gradient(135deg,#dc2626,#9333ea)' }}>
                      <Video className="w-4 h-4" />
                      Regarder en direct
                    </a>
                  </div>
                </div>
              )}

              {/* ── RECORDED CTA ── */}
              {s.status === 'recorded' && (
                <div className="mb-5 rounded-2xl overflow-hidden border border-green-500/30"
                  style={{ background: 'linear-gradient(135deg,#0a1f0a,#0a1a0a)' }}>
                  <div className="px-4 py-4">
                    <p className="text-green-400 font-bold text-sm mb-1">Enregistrement disponible</p>
                    {s.summary && <p className="text-gray-400 text-xs mb-3 line-clamp-2">{s.summary}</p>}
                    <button onClick={() => setHubTab('recording')}
                      className="flex items-center justify-center gap-2 w-full py-3.5 rounded-xl font-bold text-black text-sm transition-all hover:opacity-90"
                      style={{ background: '#22c55e' }}>
                      <Film className="w-4 h-4" />
                      Regarder l'enregistrement
                    </button>
                  </div>
                </div>
              )}

              {/* ── UPCOMING CTA ── */}
              {s.status === 'upcoming' && !s.is_live && (
                <div className="mb-5 rounded-2xl border border-indigo-500/30 overflow-hidden"
                  style={{ background: 'linear-gradient(135deg,#0d0d2a,#111128)' }}>
                  <div className="px-4 py-4">
                    {scheduledDate && (
                      <div className="flex items-center gap-3 mb-3">
                        <span className="text-2xl">📅</span>
                        <div>
                          <p className="text-indigo-300 font-bold text-sm capitalize">{scheduledDate}</p>
                          <p className="text-gray-500 text-xs">Heure Bukavu / Goma (CAT)</p>
                        </div>
                      </div>
                    )}
                    {zoomUrl ? (
                      <a href={zoomUrl} target="_blank" rel="noreferrer"
                        className="flex items-center justify-center gap-2 w-full py-3.5 rounded-xl font-bold text-black text-sm mb-3 transition-all hover:opacity-90"
                        style={{ background: '#FFD700' }}>
                        <Video className="w-4 h-4" />
                        Rejoindre via Zoom
                      </a>
                    ) : null}
                    {userId && (
                      <button onClick={() => requestReminder(s.id)}
                        disabled={reminderDone[s.id]}
                        className={`w-full text-sm py-3 rounded-xl font-bold transition-all border ${
                          reminderDone[s.id]
                            ? 'bg-green-500/20 text-green-400 border-green-500/30'
                            : 'bg-transparent text-yellow-400 border-yellow-400/30 hover:bg-yellow-400/10'
                        }`}>
                        {reminderDone[s.id] ? '✓ Rappel activé' : '⏰ Recevoir un rappel automatique'}
                      </button>
                    )}
                  </div>
                </div>
              )}

              {s.description && (
                <p className="text-gray-300 text-sm leading-relaxed mb-5">{s.description}</p>
              )}
              {s.host && (
                <div className="flex items-center gap-3 p-3 bg-white/5 rounded-xl mb-5">
                  <div className="w-9 h-9 rounded-full flex items-center justify-center text-black font-bold text-sm"
                    style={{ background: '#FFD700' }}>
                    {s.host.split(' ').map(w => w[0]).slice(0, 2).join('')}
                  </div>
                  <div>
                    <p className="text-white text-sm font-semibold">{s.host}</p>
                    <p className="text-gray-500 text-xs">Formateur</p>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* REJOINDRE */}
          {hubTab === 'join' && (
            <div className="p-5 max-w-xl mx-auto">
              {s.is_live ? (
                <div className="mb-5 p-4 bg-red-500/10 border border-red-500/30 rounded-xl flex items-center gap-3">
                  <span className="w-3 h-3 rounded-full bg-red-500 animate-pulse flex-shrink-0" />
                  <div>
                    <p className="text-red-400 font-bold text-sm">Session en direct maintenant</p>
                    <p className="text-gray-400 text-xs">{s.participants_count > 0 ? `${s.participants_count} participants` : 'Rejoignez maintenant'}</p>
                  </div>
                </div>
              ) : scheduledDate ? (
                <div className="mb-5 p-4 bg-white/5 border border-white/10 rounded-xl">
                  <p className="text-white font-semibold text-sm mb-1">Prochaine session</p>
                  <p className="text-yellow-400 text-sm capitalize">{scheduledDate}</p>
                </div>
              ) : null}

              {zoomUrl ? (
                <>
                  <a href={zoomUrl} target="_blank" rel="noreferrer"
                    className="flex items-center justify-center gap-2 w-full py-4 rounded-xl font-bold text-black text-base transition-all mb-5"
                    style={{ background: '#FFD700' }}>
                    <Video className="w-5 h-5" />
                    {s.is_live ? 'Rejoindre la session maintenant' : 'Rejoindre via Zoom'}
                  </a>
                  <div className="bg-white/5 border border-white/10 rounded-xl p-4 space-y-3">
                    <p className="text-xs text-gray-400 font-semibold uppercase tracking-wide">Détails de connexion</p>
                    {s.zoom_meeting_id && (
                      <div className="flex items-center justify-between">
                        <span className="text-gray-400 text-xs">ID de réunion</span>
                        <span className="text-white text-sm font-mono font-bold tracking-widest">
                          {String(s.zoom_meeting_id).replace(/(\d{3})(\d{4})(\d{4})/, '$1 $2 $3')}
                        </span>
                      </div>
                    )}
                    <div className="text-[11px] text-gray-500 pt-1 border-t border-white/5">
                      Ouvrez Zoom et entrez l'ID pour rejoindre directement
                    </div>
                  </div>
                </>
              ) : (
                <div className="text-center py-16 text-gray-500">
                  <Video className="w-10 h-10 mx-auto mb-3 opacity-30" />
                  <p className="text-sm">Lien Zoom à venir</p>
                </div>
              )}
            </div>
          )}

          {/* CHAT */}
          {hubTab === 'chat' && (
            <div className="flex flex-col h-full" style={{ height: 'calc(100vh - 112px)' }}>
              <div className="flex-1 overflow-y-auto p-4 flex flex-col gap-2">
                {chatMessages.length === 0 && (
                  <p className="text-gray-600 text-xs text-center mt-16">
                    {s.status === 'upcoming' ? 'Le chat s\'ouvrira lors de la session.' : 'Aucun message pour cette session.'}
                  </p>
                )}
                {chatMessages.map(m => (
                  <div key={m.id} className={`flex flex-col ${m.user_id === userId ? 'items-end' : 'items-start'}`}>
                    {m.type === 'question' && (
                      <span className="text-[9px] text-yellow-400 font-bold mb-0.5 px-1">❓ Question</span>
                    )}
                    <div className={`max-w-[80%] rounded-xl px-3 py-2 text-xs ${
                      m.user_id === userId ? 'bg-yellow-400/20 text-yellow-100' : 'bg-white/10 text-gray-200'
                    }`}>
                      {m.user_id !== userId && <p className="text-[9px] font-bold text-gray-400 mb-0.5">{m.display_name}</p>}
                      {m.content}
                    </div>
                  </div>
                ))}
                <div ref={chatBottomRef} />
              </div>
              {userId && (
                <div className="p-3 border-t border-white/10 flex gap-2 bg-black flex-shrink-0">
                  <input
                    value={chatInput}
                    onChange={e => setChatInput(e.target.value)}
                    onKeyDown={e => e.key === 'Enter' && !e.shiftKey && sendChatMessage()}
                    placeholder="Votre message…"
                    className="flex-1 bg-white/10 text-white text-xs rounded-xl px-3 py-2.5 outline-none placeholder-gray-500 focus:ring-1 focus:ring-yellow-400/40"
                  />
                  <button onClick={() => sendChatMessage('question')} title="Poser une question"
                    className="text-yellow-400 hover:text-yellow-300 px-1 transition-colors text-sm">❓</button>
                  <button onClick={() => sendChatMessage()}
                    disabled={!chatInput.trim()}
                    className="bg-yellow-400 disabled:opacity-30 text-black rounded-xl p-2 hover:bg-yellow-300 transition-colors">
                    <Send className="w-4 h-4" />
                  </button>
                </div>
              )}
            </div>
          )}

          {/* RESSOURCES */}
          {hubTab === 'resources' && (
            <div className="p-5 max-w-2xl mx-auto">
              {sessionDocs.length === 0 ? (
                <div className="text-center py-16 text-gray-500">
                  <FileText className="w-10 h-10 mx-auto mb-3 opacity-30" />
                  <p className="text-sm">Aucune ressource pour l'instant</p>
                  <p className="text-xs text-gray-600 mt-1">Les slides, exercices et modèles apparaîtront ici</p>
                </div>
              ) : (
                <div className="space-y-3">
                  {['slides', 'exercise', 'document', 'template', 'reference'].map(type => {
                    const typeDocs = sessionDocs.filter(d => d.type === type);
                    if (!typeDocs.length) return null;
                    const labels = { slides: 'Présentations', exercise: 'Exercices', document: 'Documents', template: 'Modèles', reference: 'Références' };
                    return (
                      <div key={type}>
                        <p className="text-xs text-gray-500 font-semibold uppercase tracking-wide mb-2">{labels[type]}</p>
                        {typeDocs.map(doc => (
                          <a key={doc.id} href={doc.url} target="_blank" rel="noreferrer"
                            className="flex items-center gap-3 p-3 bg-white/5 border border-white/10 rounded-xl hover:border-yellow-400/30 hover:bg-yellow-400/5 transition-all mb-2">
                            <span className="text-xl">{DOC_ICONS[doc.type] || '📎'}</span>
                            <div className="flex-1 min-w-0">
                              <p className="text-white text-sm font-semibold truncate">{doc.title}</p>
                              {doc.description && <p className="text-gray-500 text-xs truncate">{doc.description}</p>}
                            </div>
                            <FileDown className="w-4 h-4 text-gray-500 flex-shrink-0" />
                          </a>
                        ))}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* GROUPES / BREAKOUT ROOMS */}
          {hubTab === 'groups' && (
            <div className="p-5 max-w-2xl mx-auto">
              {groups.length === 0 ? (
                <div className="text-center py-16 text-gray-500">
                  <Users className="w-10 h-10 mx-auto mb-3 opacity-30" />
                  <p className="text-sm">Groupes à configurer</p>
                </div>
              ) : (
                <div className="space-y-3">
                  <p className="text-xs text-gray-500 mb-4">Sous-groupes de travail — sessions en salle de réunion séparée</p>
                  {groups.map((g, i) => (
                    <div key={i} className="bg-white/5 border border-white/10 rounded-xl overflow-hidden">
                      <div className="flex items-center gap-3 px-4 py-3 border-b border-white/5"
                        style={{ background: `hsl(${i * 51}, 60%, 15%)` }}>
                        <span className="w-6 h-6 rounded-full flex items-center justify-center text-xs font-bold text-black"
                          style={{ background: '#FFD700' }}>{i + 1}</span>
                        <p className="text-white text-sm font-semibold flex-1 truncate">{g.name}</p>
                        <span className="text-[11px] text-gray-400">{g.members?.length || 0} membres</span>
                      </div>
                      {g.members?.length > 0 && (
                        <div className="p-3 flex flex-wrap gap-1.5">
                          {g.members.map((m, j) => (
                            <span key={j} className="text-[11px] text-gray-300 bg-white/10 rounded-full px-2.5 py-0.5">{m}</span>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* ENREGISTREMENT */}
          {hubTab === 'recording' && (
            <div className="p-5 max-w-2xl mx-auto">
              {s.recording_url ? (
                <div className="mb-5">
                  <div className="rounded-2xl overflow-hidden aspect-video bg-black border border-white/10 mb-4">
                    {isDirectVideo(s.recording_url) ? (
                      <video src={s.recording_url} controls className="w-full h-full" />
                    ) : (
                      <iframe src={getVideoEmbed(s.recording_url)} title={s.title}
                        className="w-full h-full" allow="autoplay; fullscreen" allowFullScreen />
                    )}
                  </div>
                </div>
              ) : (
                <div className="text-center py-10 text-gray-500 mb-5">
                  <Film className="w-10 h-10 mx-auto mb-3 opacity-30" />
                  <p className="text-sm">Enregistrement en cours de traitement</p>
                </div>
              )}
              {s.summary && (
                <div className="bg-white/5 border border-yellow-400/20 rounded-xl p-4 mb-4">
                  <p className="text-yellow-400 font-bold text-xs mb-3 uppercase tracking-wide">📋 Résumé IA de la session</p>
                  <div className="text-gray-300 text-sm leading-relaxed whitespace-pre-line">{s.summary}</div>
                </div>
              )}
              {s.transcript && (
                <details className="bg-white/5 border border-white/10 rounded-xl overflow-hidden">
                  <summary className="px-4 py-3 text-xs text-gray-400 font-semibold cursor-pointer hover:text-white select-none">
                    📝 Transcription complète
                  </summary>
                  <div className="px-4 pb-4 text-xs text-gray-400 leading-relaxed whitespace-pre-line max-h-64 overflow-y-auto">
                    {s.transcript}
                  </div>
                </details>
              )}
              {s.participants_count > 0 && (
                <p className="text-xs text-gray-500 mt-4">👥 {s.participants_count} participants à cette session</p>
              )}
            </div>
          )}

        </div>
      </div>
    );
  };

  /* ══════════════════════════════════════
     LIVE VIEW
  ═══════════════════════════════════════ */
  const LiveView = () => {
    const live     = sessions.filter(s => s.is_live);
    const upcoming = sessions.filter(s => !s.is_live && s.status === 'upcoming');
    const recorded = sessions.filter(s => s.status === 'recorded');

    return (
      <div className="p-4 md:p-6 max-w-5xl">
        <h1 className="text-xl font-black text-white mb-1">{t('training.live.title')}</h1>
        <p className="text-gray-400 text-sm mb-6">{t('training.live.subtitle')}</p>

        {/* ── LIVE NOW ── */}
        {live.map(s => (
          <div key={s.id} className="mb-8 rounded-2xl overflow-hidden border border-red-500/40 bg-white/5">
            {/* header */}
            <div className="flex items-center gap-3 px-4 py-3 bg-red-500/10 border-b border-red-500/20">
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
                <span className="text-xs font-bold text-red-400 tracking-widest uppercase">Live</span>
              </span>
              <button onClick={() => setSelectedSession(s)}
                className="font-bold text-white text-sm flex-1 truncate text-left hover:text-yellow-400 transition-colors">
                {s.title}
              </button>
              {s.participants_count > 0 && (
                <span className="flex items-center gap-1 text-[11px] text-gray-400">
                  <Users className="w-3 h-3" />{s.participants_count}
                </span>
              )}
            </div>

            {/* stream + chat */}
            <div className="flex flex-col lg:flex-row" style={{ minHeight: 420 }}>
              {/* video */}
              <div className="flex-1 bg-black">
                {s.stream_url ? (
                  <iframe
                    src={getVideoEmbed(s.stream_url)}
                    title={s.title}
                    className="w-full h-full min-h-[260px]"
                    allow="camera; microphone; autoplay; fullscreen"
                    allowFullScreen
                  />
                ) : s.zoom_url ? (
                  <div className="flex flex-col items-center justify-center h-full gap-4 p-8 text-center">
                    <Radio className="w-10 h-10 text-red-400 animate-pulse" />
                    <p className="text-white font-bold">Session en direct</p>
                    <p className="text-gray-400 text-sm">Rejoignez via Zoom pour participer</p>
                    <a href={s.zoom_url} target="_blank" rel="noreferrer"
                      className="bg-red-500 hover:bg-red-400 text-white font-bold px-6 py-2.5 rounded-xl text-sm transition-colors">
                      Ouvrir Zoom
                    </a>
                  </div>
                ) : (
                  <div className="flex items-center justify-center h-full text-gray-600 p-8">
                    <p className="text-sm">Flux en attente…</p>
                  </div>
                )}
              </div>

              {/* chat panel */}
              <div className="w-full lg:w-80 flex flex-col border-t lg:border-t-0 lg:border-l border-white/10">
                <div className="px-3 py-2 border-b border-white/10 flex items-center gap-2">
                  <MessageSquare className="w-3.5 h-3.5 text-yellow-400" />
                  <span className="text-xs font-bold text-white">Chat en direct</span>
                  <span className="ml-auto text-[10px] text-gray-500">{chatMessages.filter(m => m.session_id === s.id).length} messages</span>
                </div>

                {/* messages */}
                <div className="flex-1 overflow-y-auto p-3 flex flex-col gap-2" style={{ maxHeight: 320 }}>
                  {chatSession?.id !== s.id && (
                    <button
                      onClick={() => setChatSession(s)}
                      className="text-xs text-yellow-400 hover:text-yellow-300 underline self-center mt-4">
                      Charger le chat
                    </button>
                  )}
                  {chatSession?.id === s.id && chatMessages.length === 0 && (
                    <p className="text-[11px] text-gray-600 text-center mt-8">Soyez le premier à écrire…</p>
                  )}
                  {chatSession?.id === s.id && chatMessages.map(m => (
                    <div key={m.id} className={`flex flex-col ${m.user_id === userId ? 'items-end' : 'items-start'}`}>
                      {m.type === 'question' && (
                        <span className="text-[9px] text-yellow-400 font-bold mb-0.5 px-1">❓ Question</span>
                      )}
                      <div className={`max-w-[85%] rounded-xl px-3 py-1.5 text-xs ${
                        m.user_id === userId
                          ? 'bg-yellow-400/20 text-yellow-100'
                          : 'bg-white/10 text-gray-200'
                      }`}>
                        {m.user_id !== userId && (
                          <p className="text-[9px] font-bold text-gray-400 mb-0.5">{m.display_name}</p>
                        )}
                        {m.content}
                      </div>
                    </div>
                  ))}
                  <div ref={chatBottomRef} />
                </div>

                {/* input */}
                {chatSession?.id === s.id ? (
                  <div className="p-2 border-t border-white/10 flex gap-2">
                    <input
                      value={chatInput}
                      onChange={e => setChatInput(e.target.value)}
                      onKeyDown={e => e.key === 'Enter' && !e.shiftKey && sendChatMessage()}
                      placeholder="Message…"
                      className="flex-1 bg-white/10 text-white text-xs rounded-lg px-3 py-2 outline-none placeholder-gray-500 focus:ring-1 focus:ring-yellow-400/40"
                    />
                    <button
                      onClick={() => sendChatMessage('question')}
                      title="Poser une question"
                      className="text-yellow-400 hover:text-yellow-300 transition-colors px-1">
                      ❓
                    </button>
                    <button
                      onClick={() => sendChatMessage()}
                      disabled={!chatInput.trim()}
                      className="bg-yellow-400 disabled:opacity-30 text-black rounded-lg p-1.5 hover:bg-yellow-300 transition-colors">
                      <Send className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ) : null}
              </div>
            </div>
          </div>
        ))}

        {/* ── embed area (recordings / zoom) ── */}
        {embedUrl && (
          <div className="mb-8">
            <div className="flex items-center justify-between mb-2">
              <p className="font-semibold text-white text-sm">{embedTitle}</p>
              <button onClick={() => { setEmbedUrl(''); setEmbedTitle(''); }} className="text-xs text-gray-500 hover:text-white transition-colors">{t('training.live.close')}</button>
            </div>
            <div className="rounded-2xl overflow-hidden border border-white/10 aspect-video bg-black">
              <iframe src={embedUrl} title={embedTitle} className="w-full h-full" allow="camera; microphone; autoplay; fullscreen" />
            </div>
          </div>
        )}

        {sessions.length === 0 && (
          <div className="flex flex-col items-center justify-center gap-3 py-24 text-gray-500">
            <Video className="w-10 h-10 text-gray-600" />
            <p className="font-semibold text-white">{t('training.live.noSessions')}</p>
            <p className="text-sm">{t('training.live.noSessionsSub')}</p>
          </div>
        )}

        {upcoming.length > 0 && (
          <div className="mb-8">
            <h2 className="text-sm font-bold text-white mb-3">{t('training.live.upcoming', { count: upcoming.length })}</h2>
            <div className="flex flex-col gap-3">
              {upcoming.map(s => {
                const dateStr = s.scheduled_at
                  ? new Date(s.scheduled_at).toLocaleString('fr-FR', { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZone: 'Africa/Lubumbashi' })
                  : null;
                return (
                  <button key={s.id} onClick={() => setSelectedSession(s)}
                    className="bg-white/5 border border-white/10 rounded-2xl p-4 hover:border-yellow-400/30 hover:bg-yellow-400/5 transition-all text-left w-full">
                    <div className="flex items-start gap-4">
                      <div className="w-12 h-12 rounded-xl flex items-center justify-center flex-shrink-0" style={{ background: `${s.color || '#6366F1'}20` }}>
                        <Video className="w-6 h-6" style={{ color: s.color || '#6366F1' }} />
                      </div>
                      <div className="flex-1 min-w-0">
                        <p className="font-bold text-white text-sm mb-0.5">{s.title}</p>
                        {s.description && <p className="text-xs text-gray-400 mb-2 line-clamp-2">{s.description}</p>}
                        <div className="flex flex-wrap gap-3 text-[11px] text-gray-500">
                          {s.host && <span>{s.host}</span>}
                          {dateStr && <span>📅 {dateStr} CAT</span>}
                          {reminderDone[s.id] && <span className="text-green-400">✓ Rappel activé</span>}
                        </div>
                      </div>
                      <div className="flex-shrink-0 flex flex-col items-end gap-2">
                        {(s.zoom_url || s.zoom_meeting_id) && (
                          <span className="bg-yellow-400/10 text-yellow-400 border border-yellow-400/30 text-[11px] font-semibold px-2.5 py-1 rounded-lg">
                            Zoom prêt
                          </span>
                        )}
                        <span className="text-[10px] text-gray-600">Ouvrir →</span>
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {recorded.length > 0 && (
          <div>
            <h2 className="text-sm font-bold text-white mb-3">{t('training.live.recordings', { count: recorded.length })}</h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              {recorded.map(s => (
                <button key={s.id} onClick={() => setSelectedSession(s)}
                  className="bg-white/5 border border-white/10 rounded-2xl overflow-hidden hover:border-yellow-400/30 hover:bg-yellow-400/5 transition-all text-left">
                  <div className="h-14 flex items-center justify-center" style={{ background: `${s.color || '#8B5CF6'}15` }}>
                    <Film className="w-6 h-6" style={{ color: s.color || '#8B5CF6' }} />
                  </div>
                  <div className="p-4">
                    <p className="font-bold text-white text-sm mb-1">{s.title}</p>
                    {s.description && <p className="text-[11px] text-gray-400 mb-2 line-clamp-2">{s.description}</p>}
                    {s.participants_count > 0 && (
                      <p className="text-[10px] text-gray-500 mb-2">👥 {s.participants_count} participant{s.participants_count > 1 ? 's' : ''}</p>
                    )}
                    <div className="flex items-center justify-between">
                      {s.host && <span className="text-[10px] text-gray-500">{s.host}</span>}
                      <span className={`text-[11px] font-semibold px-2.5 py-1 rounded-lg ${
                        s.recording_url
                          ? 'bg-yellow-400/10 text-yellow-400 border border-yellow-400/20'
                          : 'text-gray-600'
                      }`}>
                        {s.recording_url ? '▶ Voir' : 'À venir'}
                        {s.summary ? ' · 📋' : ''}
                        {s.transcript ? ' · 📝' : ''}
                      </span>
                    </div>
                  </div>
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    );
  };

  /* ══════════════════════════════════════
     QUIZ VIEW
  ═══════════════════════════════════════ */
  const QuizView = () => {
    if (quizQuestions.length === 0) {
      return (
        <div className="flex flex-col items-center justify-center gap-4 py-32 text-gray-500">
          <ClipboardList className="w-10 h-10 text-gray-600" />
          <p className="font-semibold text-white">{t('training.quiz.noAssessment')}</p>
          <p className="text-sm">{t('training.quiz.noAssessmentSub')}</p>
        </div>
      );
    }

    const total    = quizQuestions.length;
    const passMark = Math.ceil(total * 0.7);

    if (showCert) {
      return (
        <Certificate
          score={quizScore}
          total={total}
          displayName={displayName}
          onClose={() => { setShowCert(false); setQuizDone(false); setQuizIdx(0); setAnswers({}); setView('home'); }}
        />
      );
    }

    if (quizDone) {
      const passed = quizScore >= passMark;
      return (
        <div className="p-6 max-w-xl mx-auto text-center">
          <div className={`w-20 h-20 rounded-full mx-auto mb-5 flex items-center justify-center ${passed ? 'bg-green-500/20' : 'bg-yellow-400/20'}`}>
            {passed ? <Award className="w-10 h-10 text-green-400" /> : <BookOpen className="w-10 h-10 text-yellow-400" />}
          </div>
          <h2 className="text-2xl font-black text-white mb-2">{passed ? t('training.quiz.congratulations') : t('training.quiz.keepStudying')}</h2>
          <p className="text-gray-400 text-sm mb-6">
            {t('training.quiz.scoreResult', { score: quizScore, total, pct: Math.round(quizScore / total * 100) })}
            {passed ? ` ${t('training.quiz.passed')}` : ` ${t('training.quiz.needScore', { mark: passMark, total })}`}
          </p>
          <div className="flex flex-col gap-3">
            {passed && (
              <button
                onClick={() => setShowCert(true)}
                className="w-full bg-yellow-400 text-black font-bold py-3 rounded-xl hover:bg-yellow-300 transition text-sm">
                {t('training.quiz.getCertificate')}
              </button>
            )}
            <button
              onClick={() => { setQuizIdx(0); setAnswers({}); setQuizDone(false); }}
              className="w-full border border-white/10 text-gray-300 font-semibold py-3 rounded-xl hover:border-yellow-400/40 hover:text-yellow-400 transition text-sm">
              {t('training.quiz.retry')}
            </button>
          </div>

          {/* Answer review */}
          <div className="mt-8 text-left">
            <h3 className="font-bold text-white text-sm mb-4">{t('training.quiz.reviewAnswers')}</h3>
            <div className="flex flex-col gap-4">
              {quizQuestions.map((q, i) => {
                const userAns = answers[i];
                const correct = userAns === q.answer;
                const opts = Array.isArray(q.options) ? q.options : (typeof q.options === 'object' ? Object.values(q.options) : []);
                return (
                  <div key={q.id || i} className={`rounded-xl border p-4 ${correct ? 'border-green-500/30 bg-green-500/5' : 'border-red-500/30 bg-red-500/5'}`}>
                    <p className="text-xs font-semibold text-white mb-2">{i + 1}. {q.question}</p>
                    {opts.map((opt, oi) => (
                      <p key={oi} className={`text-xs py-0.5 ${oi === q.answer ? 'text-green-400 font-semibold' : oi === userAns && !correct ? 'text-red-400' : 'text-gray-500'}`}>
                        {oi === q.answer ? '✓ ' : oi === userAns && !correct ? '✗ ' : '  '}{opt}
                      </p>
                    ))}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      );
    }

    const q = quizQuestions[quizIdx];
    const opts = Array.isArray(q.options) ? q.options : (typeof q.options === 'object' ? Object.values(q.options) : []);

    return (
      <div className="p-4 md:p-6 max-w-2xl mx-auto">
        {/* Header */}
        <div className="flex items-center justify-between mb-6">
          <div>
            <p className="text-xs text-gray-500 mb-0.5">{t('training.quiz.question', { current: quizIdx + 1, total })}</p>
            <div className="w-48 h-1.5 bg-white/10 rounded-full overflow-hidden">
              <div className="h-full bg-yellow-400 rounded-full transition-all" style={{ width: `${((quizIdx + 1) / total) * 100}%` }} />
            </div>
          </div>
          <span className="text-xs text-gray-500">{t('training.quiz.pass', { mark: passMark, total })}</span>
        </div>

        <div className="bg-white/5 border border-white/10 rounded-2xl p-6 mb-6">
          <p className="font-semibold text-white text-base leading-snug mb-6">{q.question}</p>
          <div className="flex flex-col gap-3">
            {opts.map((opt, oi) => {
              const selected = answers[quizIdx] === oi;
              return (
                <button key={oi}
                  onClick={() => setAnswers(prev => ({ ...prev, [quizIdx]: oi }))}
                  className={`w-full text-left px-4 py-3 rounded-xl border text-sm font-medium transition-all ${
                    selected
                      ? 'border-yellow-400 bg-yellow-400/10 text-yellow-300'
                      : 'border-white/10 bg-white/5 text-gray-300 hover:border-white/30 hover:text-white'
                  }`}>
                  <span className={`inline-flex w-5 h-5 rounded-full border mr-2.5 items-center justify-center text-[10px] flex-shrink-0 ${selected ? 'border-yellow-400 bg-yellow-400 text-black font-bold' : 'border-white/20'}`}>
                    {String.fromCharCode(65 + oi)}
                  </span>
                  {opt}
                </button>
              );
            })}
          </div>
        </div>

        <div className="flex gap-3">
          {quizIdx > 0 && (
            <button onClick={() => setQuizIdx(i => i - 1)}
              className="flex-1 border border-white/10 text-gray-400 py-3 rounded-xl hover:text-white hover:border-white/30 transition-all text-sm font-medium">
              {t('training.quiz.previous')}
            </button>
          )}
          {quizIdx < total - 1 ? (
            <button
              onClick={() => setQuizIdx(i => i + 1)}
              disabled={answers[quizIdx] === undefined}
              className="flex-1 bg-yellow-400 text-black font-bold py-3 rounded-xl hover:bg-yellow-300 transition disabled:opacity-40 text-sm">
              {t('training.quiz.next')}
            </button>
          ) : (
            <button
              onClick={() => setQuizDone(true)}
              disabled={answers[quizIdx] === undefined}
              className="flex-1 bg-yellow-400 text-black font-bold py-3 rounded-xl hover:bg-yellow-300 transition disabled:opacity-40 text-sm">
              {t('training.quiz.submit')}
            </button>
          )}
        </div>

        {/* Answered count */}
        <p className="text-center text-xs text-gray-600 mt-3">
          {t('training.quiz.answered', { count: Object.keys(answers).length, total })}
        </p>
      </div>
    );
  };

  /* ══════════════════════════════════════
     RENDER
  ═══════════════════════════════════════ */
  return (
    <div className="flex min-h-screen bg-[#111216]" style={{ fontFamily: 'Inter, sans-serif' }}>
      <AppSidebar active="training" />

      <div className="lg:pl-64 flex-1 flex flex-col min-h-screen">
        <div className="pt-14 lg:pt-0 flex-1 flex flex-col">
          <TabBar />

          {/* Main content area */}
          <div className={`flex-1 ${view === 'course' && activeLesson ? '' : 'overflow-y-auto'}`}>
            {view === 'home'       && <HomeView />}
            {view === 'path'       && <PathView />}
            {view === 'course'     && <CourseView />}
            {view === 'mylearning' && <MyLearningView />}
            {view === 'live'       && <LiveView />}
            {view === 'quiz'       && <QuizView />}
          </div>
        </div>
      </div>

      {/* Session Hub overlay */}
      {selectedSession && <SessionHub />}

      {/* Share modal */}
      {showShare && (
        <div className="fixed inset-0 z-50 bg-black/80 flex items-center justify-center p-4" onClick={() => setShowShare(false)}>
          <div className="bg-[#111] border border-white/15 rounded-2xl p-6 w-full max-w-sm shadow-2xl" onClick={e => e.stopPropagation()}>
            <h3 className="font-bold text-white text-base mb-1">{t('training.share.title')}</h3>
            <p className="text-xs text-gray-500 mb-4">{t('training.share.subtitle')}</p>
            <div className="flex gap-2">
              <input
                readOnly
                value={`${window.location.origin}/training?lesson=${activeLessonId}`}
                className="flex-1 bg-white/5 border border-white/10 rounded-lg px-3 py-2 text-xs text-gray-300 outline-none"
              />
              <button
                onClick={async () => {
                  await navigator.clipboard.writeText(`${window.location.origin}/training?lesson=${activeLessonId}`);
                  setShareCopied(true);
                  setTimeout(() => setShareCopied(false), 2000);
                }}
                className="flex items-center gap-1.5 bg-yellow-400 text-black text-xs font-bold px-3 py-2 rounded-lg hover:bg-yellow-300 transition-colors flex-shrink-0">
                {shareCopied ? <CheckIcon className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {shareCopied ? t('training.share.copied') : t('training.share.copy')}
              </button>
            </div>
            <button onClick={() => setShowShare(false)} className="mt-4 w-full text-xs text-gray-500 hover:text-white transition-colors py-1">
              {t('training.share.close')}
            </button>
          </div>
        </div>
      )}

      {/* Badge earned toast */}
      {newBadgeAlert && (
        <div className="fixed bottom-6 right-6 z-50 bg-[#111] border border-yellow-400/40 rounded-2xl p-4 flex items-center gap-4 shadow-2xl max-w-xs">
          <div className="w-12 h-12 rounded-xl flex items-center justify-center flex-shrink-0" style={{ background: `${newBadgeAlert.color || '#F59E0B'}20` }}>
            <Award className="w-6 h-6" style={{ color: newBadgeAlert.color || '#F59E0B' }} />
          </div>
          <div className="flex-1 min-w-0">
            <p className="text-[10px] text-yellow-400 font-semibold uppercase tracking-wider mb-0.5">{t('training.badge.earned')}</p>
            <p className="text-sm font-bold text-white truncate">{newBadgeAlert.title}</p>
            {newBadgeAlert.description && <p className="text-[10px] text-gray-500 mt-0.5 truncate">{newBadgeAlert.description}</p>}
          </div>
          <button onClick={() => setNewBadgeAlert(null)} className="text-gray-600 hover:text-white transition-colors flex-shrink-0">
            <svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2"><path d="M5 5l10 10M15 5L5 15"/></svg>
          </button>
        </div>
      )}
    </div>
  );
}
