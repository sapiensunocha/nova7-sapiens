import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { supabase } from '../lib/supabase';
import SEO from '../components/SEO';
import { useTranslation } from 'react-i18next';
import {
  BookOpen, Layers, Video, Film, ClipboardList, Award,
  GraduationCap, Library, Bookmark, BookmarkCheck,
  Share2, MessageSquare, User, Shield, Play, ChevronLeft, Copy, Check as CheckIcon,
  FileDown, FileText, FileSpreadsheet, Presentation,
  Send, Users, Radio,
  Home, CalendarDays, BookMarked, Target, BarChart3, Tag,
  Monitor, PenLine, ArrowLeft, X as XIcon, Search,
  MessageCircle,
  Map, LayoutDashboard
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

/* ── DARK GLASS COLORS ────────────────────────────── */
const LI_BLUE   = '#009EDB';
const LI_BG     = 'rgba(255,255,255,0.07)';
const LI_WHITE  = 'rgba(255,255,255,0.08)';
const LI_TEXT   = '#DCE8F5';
const LI_MUTED  = '#6A849E';
const LI_BORDER = 'rgba(255,255,255,0.1)';
const LI_HOVER  = 'rgba(0,158,219,0.14)';
const OCHA_BLUE    = '#009EDB';
const OCHA_DARK    = '#1a90c8';
const OCHA_TEXT    = '#DCE8F5';
const OCHA_MUTED   = '#6A849E';
const OCHA_GREEN   = '#72BF44';
const OCHA_YELLOW  = '#FFC800';
const OCHA_ORANGE  = '#F58220';
const OCHA_RED     = '#ED1847';
const OCHA_PURPLE  = '#A05FB4';
const GLASS_CARD   = 'rgba(255,255,255,0.05)';
const GLASS_BORDER = 'rgba(255,255,255,0.1)';
const GLASS_SHADOW = '0 4px 24px rgba(0,0,0,0.5), 0 1px 4px rgba(0,0,0,0.3)';

/* ── INLINE MARKDOWN RENDERER ────────────────────── */
function inlineFormat(text) {
  // Bold, italic, inline code
  return text
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/\*([^*]+)\*/g, '<em>$1</em>')
    .replace(/__([^_]+)__/g, '<strong>$1</strong>')
    .replace(/_([^_]+)_/g, '<em>$1</em>');
}

function MarkdownRenderer({ content }) {
  if (!content) return null;
  const lines = content.split('\n');
  const elements = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Heading
    const h3 = line.match(/^### (.+)/);
    const h2 = line.match(/^## (.+)/);
    const h1 = line.match(/^# (.+)/);
    if (h1) { elements.push(<h1 key={i} dangerouslySetInnerHTML={{ __html: inlineFormat(h1[1]) }} />); i++; continue; }
    if (h2) { elements.push(<h2 key={i} dangerouslySetInnerHTML={{ __html: inlineFormat(h2[1]) }} />); i++; continue; }
    if (h3) { elements.push(<h3 key={i} dangerouslySetInnerHTML={{ __html: inlineFormat(h3[1]) }} />); i++; continue; }

    // HR
    if (/^---+$/.test(line.trim())) { elements.push(<hr key={i} />); i++; continue; }

    // Blockquote
    if (line.startsWith('> ')) {
      elements.push(<blockquote key={i} dangerouslySetInnerHTML={{ __html: inlineFormat(line.slice(2)) }} />);
      i++; continue;
    }

    // Code block
    if (line.startsWith('```')) {
      const codeLines = [];
      i++;
      while (i < lines.length && !lines[i].startsWith('```')) { codeLines.push(lines[i]); i++; }
      elements.push(<pre key={i}><code>{codeLines.join('\n')}</code></pre>);
      i++; continue;
    }

    // Table
    if (line.includes('|') && lines[i + 1]?.includes('---')) {
      const headers = line.split('|').map(h => h.trim()).filter(Boolean);
      i += 2; // skip separator
      const rows = [];
      while (i < lines.length && lines[i].includes('|')) {
        rows.push(lines[i].split('|').map(c => c.trim()).filter(Boolean));
        i++;
      }
      elements.push(
        <table key={i}>
          <thead><tr>{headers.map((h, j) => <th key={j} dangerouslySetInnerHTML={{ __html: inlineFormat(h) }} />)}</tr></thead>
          <tbody>{rows.map((row, r) => <tr key={r}>{row.map((cell, j) => <td key={j} dangerouslySetInnerHTML={{ __html: inlineFormat(cell) }} />)}</tr>)}</tbody>
        </table>
      );
      continue;
    }

    // Unordered list
    if (/^[-*•] /.test(line)) {
      const items = [];
      while (i < lines.length && /^[-*•] /.test(lines[i])) {
        items.push(<li key={i} dangerouslySetInnerHTML={{ __html: inlineFormat(lines[i].replace(/^[-*•] /, '')) }} />);
        i++;
      }
      elements.push(<ul key={i}>{items}</ul>);
      continue;
    }

    // Ordered list
    if (/^\d+\. /.test(line)) {
      const items = [];
      while (i < lines.length && /^\d+\. /.test(lines[i])) {
        items.push(<li key={i} dangerouslySetInnerHTML={{ __html: inlineFormat(lines[i].replace(/^\d+\. /, '')) }} />);
        i++;
      }
      elements.push(<ol key={i}>{items}</ol>);
      continue;
    }

    // Empty line = paragraph break (skip)
    if (line.trim() === '') { i++; continue; }

    // Paragraph
    const paraLines = [];
    while (i < lines.length && lines[i].trim() !== '' && !lines[i].match(/^#{1,3} /) && !lines[i].startsWith('```') && !lines[i].startsWith('> ') && !/^[-*•] /.test(lines[i]) && !/^\d+\. /.test(lines[i]) && !lines[i].includes('|')) {
      paraLines.push(lines[i]);
      i++;
    }
    if (paraLines.length) {
      elements.push(<p key={i} dangerouslySetInnerHTML={{ __html: inlineFormat(paraLines.join(' ')) }} />);
    }
  }

  return <div className="xlt-ai-md">{elements}</div>;
}

/* ── HELPERS ──────────────────────────────────────── */
const LEVEL_CLS = {
  Beginner:     'bg-green-900 text-green-300',
  Intermediate: 'bg-blue-900 text-blue-300',
  Advanced:     'bg-purple-900 text-purple-300',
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
    <div className={`w-full ${h} rounded-full overflow-hidden`} style={{ background: 'rgba(255,255,255,0.1)' }}>
      <div
        className="h-full rounded-full transition-all duration-500"
        style={{ width: `${pct}%`, background: color || OCHA_BLUE }}
      />
    </div>
  );
}

function StarRow({ stars, size = 14 }) {
  return (
    <span className="flex gap-0.5">
      {[1, 2, 3, 4, 5].map(i => (
        <svg key={i} width={size} height={size} viewBox="0 0 20 20" fill={i <= stars ? OCHA_BLUE : 'none'} stroke={i <= stars ? OCHA_BLUE : 'rgba(255,255,255,0.2)'} strokeWidth={1.5}>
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
  const [showSurvey,       setShowSurvey]     = useState(false);
  const [endSurvey,        setEndSurvey]      = useState(null);
  const [surveyAnswers,    setSurveyAnswers]  = useState({});
  const [surveySubmitting, setSurveySubmitting] = useState(false);
  const [surveyDone,       setSurveyDone]     = useState(false);
  const [userCertificate,  setUserCertificate] = useState(null);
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
  const [selectedSession,    setSelectedSession]    = useState(null);
  const [sessionDocs,        setSessionDocs]        = useState([]);
  const [reminderDone,       setReminderDone]       = useState({});
  const [sessionSections,    setSessionSections]    = useState([]);
  const [exercises,          setExercises]          = useState([]);
  const [exerciseAnswers,    setExerciseAnswers]    = useState({});
  const [submittedExercises, setSubmittedExercises] = useState(new Set());
  const [sessionQuiz,        setSessionQuiz]        = useState([]);
  const [sessionQuizIdx,     setSessionQuizIdx]     = useState(0);
  const [sessionQuizAnswers, setSessionQuizAnswers] = useState({});
  const [sessionQuizDone,    setSessionQuizDone]    = useState(false);

  const BACKEND_URL = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';
  const [showShare,        setShowShare]      = useState(false);
  const [shareCopied,      setShareCopied]    = useState(false);
  const [discussInput,     setDiscussInput]   = useState('');

  /* ── profile panel ── */
  const [avatarUrl,        setAvatarUrl]      = useState(null);
  const [userEmail,        setUserEmail]      = useState('');
  const [showProfile,      setShowProfile]    = useState(false);

  /* ── Help chatbot ── */
  const [helpOpen,     setHelpOpen]     = useState(false);
  const [helpMessages, setHelpMessages] = useState([]);
  const [helpInput,    setHelpInput]    = useState('');
  const [helpSending,  setHelpSending]  = useState(false);
  const helpBottomRef = useRef(null);
  const helpInputRef  = useRef(null);

  const noteDebounceRef   = useRef(null);
  const searchDebounceRef = useRef(null);

  /* ── Help chatbot: scroll on new message ── */
  useEffect(() => {
    helpBottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [helpMessages, helpSending]);

  /* ── Help chatbot: send message ── */
  async function sendHelpMessage(text) {
    const typed = (text || helpInput).trim();
    if (!typed || helpSending) return;
    setHelpInput('');
    const userMsg = { role: 'user', content: typed };
    const history = [...helpMessages, userMsg];
    setHelpMessages(history);
    setHelpSending(true);

    const assistantIdx = history.length;
    setHelpMessages(prev => [...prev, { role: 'assistant', content: '' }]);

    const SYSTEM = 'You are the Xeltis platform assistant. Answer only questions about the app.xeltis.org platform: the Training / MADINI program, learning courses, certificates, the SmartGrid map, the marketplace, projects, community, profile, and how to navigate the platform. Keep answers short, friendly, and in the same language the user writes in. Do not answer questions unrelated to the platform.';

    try {
      const res = await fetch(`${BACKEND_URL}/api/ai/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          system: SYSTEM,
          messages: history.map(m => ({ role: m.role, content: m.content })),
        }),
      });

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let full = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() || '';
        for (const line of lines) {
          if (!line.startsWith('data: ')) continue;
          const payload = line.slice(6).trim();
          if (payload === '[DONE]') break;
          try {
            const parsed = JSON.parse(payload);
            if (parsed.delta) {
              full += parsed.delta;
              setHelpMessages(prev => {
                const updated = [...prev];
                updated[assistantIdx] = { role: 'assistant', content: full };
                return updated;
              });
            }
          } catch { /* ignore malformed chunk */ }
        }
      }
    } catch {
      setHelpMessages(prev => {
        const updated = [...prev];
        updated[assistantIdx] = { role: 'assistant', content: 'Connection error. Please try again.' };
        return updated;
      });
    } finally {
      setHelpSending(false);
      setTimeout(() => helpInputRef.current?.focus(), 50);
    }
  }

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
        supabase.from('user_profiles_extended').select('display_name, avatar_url, bio, role').eq('id', u.id).maybeSingle()
          .then(({ data: p }) => {
            if (p?.display_name) setDisplayName(p.display_name);
            if (p?.avatar_url) setAvatarUrl(p.avatar_url);
          });
        setUserEmail(u.email || '');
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
          { data: surveyData },
          { data: certData },
          { data: surveyRespData },
        ] = await Promise.all([
          supabase.from('learning_progress').select('lesson_id').eq('user_id', u.id),
          supabase.from('learning_notes').select('lesson_id, content').eq('user_id', u.id),
          supabase.from('learning_quiz_questions').select('*').order('sort_order'),
          supabase.from('learning_bookmarks').select('course_id').eq('user_id', u.id),
          supabase.from('learning_user_badges').select('badge_id').eq('user_id', u.id),
          supabase.from('learning_user_skills').select('*').eq('user_id', u.id).order('level', { ascending: false }),
          supabase.from('learning_end_surveys').select('*').eq('published', true).limit(1).maybeSingle(),
          supabase.from('learning_certificates').select('*').eq('user_id', u.id).maybeSingle(),
          supabase.from('learning_end_survey_responses').select('id').eq('user_id', u.id).maybeSingle(),
        ]);
        setProgress(new Set((progressData || []).map(r => r.lesson_id)));
        const notesMap = {};
        (notesData || []).forEach(r => { notesMap[r.lesson_id] = r.content; });
        setNotes(notesMap);
        setQuizQuestions(quizData || []);
        setBookmarks(new Set((bookmarksData || []).map(r => r.course_id)));
        setUserBadges(new Set((userBadgesData || []).map(r => r.badge_id)));
        setUserSkills(skillsData || []);
        if (surveyData) setEndSurvey(surveyData);
        if (certData)   setUserCertificate(certData);
        if (surveyRespData) setSurveyDone(true);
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

  /* ── load session docs, sections, exercises, quiz when hub opens ── */
  useEffect(() => {
    if (!selectedSession) return;
    const sid = selectedSession.id;
    Promise.all([
      supabase.from('learning_session_documents').select('*').eq('session_id', sid).order('created_at'),
      supabase.from('learning_session_sections').select('*').eq('session_id', sid).order('sort_order'),
      supabase.from('learning_exercises').select('*').eq('session_id', sid).order('sort_order'),
      supabase.from('learning_quiz_questions').select('*').eq('session_id', sid).order('sort_order'),
    ]).then(([{ data: docs }, { data: secs }, { data: exs }, { data: qs }]) => {
      setSessionDocs(docs || []);
      setSessionSections(secs || []);
      setExercises(exs || []);
      setSessionQuiz(qs || []);
      setSessionQuizIdx(0);
      setSessionQuizAnswers({});
      setSessionQuizDone(false);
    });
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

  /* ── submit end-of-program survey + activate certificate ── */
  const submitEndSurvey = useCallback(async () => {
    if (!endSurvey || !userId) return;
    setSurveySubmitting(true);
    const { error: surveyErr } = await supabase.from('learning_end_survey_responses').upsert(
      { survey_id: endSurvey.id, user_id: userId, answers: surveyAnswers },
      { onConflict: 'user_id,survey_id' }
    );
    if (surveyErr) { setSurveySubmitting(false); return; }

    // Cert: fetch existing (path_id IS NULL uses partial unique index) or insert new
    let { data: existing } = await supabase.from('learning_certificates')
      .select('*').eq('user_id', userId).is('path_id', null).maybeSingle();
    if (!existing) {
      const certNumber = `MADINI-2026-${Date.now()}`;
      const { data: inserted } = await supabase.from('learning_certificates')
        .insert({ user_id: userId, path_id: null, survey_id: endSurvey.id, cert_number: certNumber })
        .select().maybeSingle();
      existing = inserted || { cert_number: certNumber, issued_at: new Date().toISOString() };
    }
    setSurveyDone(true);
    setUserCertificate(existing);
    setShowSurvey(false);
    setShowCert(true);
    setSurveySubmitting(false);
  }, [endSurvey, userId, surveyAnswers]);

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
      <div className="flex min-h-screen items-center justify-center bg-black">
        <div className="flex flex-col items-center gap-4 text-yellow-400">
          <div className="animate-spin rounded-full h-10 w-10 border-t-2 border-b-2 border-yellow-400" />
          <p className="text-sm font-semibold text-gray-500">{t('training.loading')}</p>
        </div>
      </div>
    );
  }

  /* ══════════════════════════════════════
     LINKEDIN LEARNING LEFT SIDEBAR
  ═══════════════════════════════════════ */
  const LI_NAV = [
    { id: 'home',       icon: Home,          label: i18n.language === 'fr' ? 'Accueil' : 'Home' },
    { id: 'live',       icon: CalendarDays,  label: i18n.language === 'fr' ? 'Sessions en direct' : 'Live Sessions' },
    { id: 'mylearning', icon: BookMarked,    label: i18n.language === 'fr' ? 'Ma bibliothèque' : 'My Library' },
    { id: 'path',       icon: Target,        label: i18n.language === 'fr' ? 'Mon parcours' : 'My Journey' },
    { id: 'quiz',       icon: BarChart3,     label: i18n.language === 'fr' ? 'Mes progrès' : 'My Progress' },
  ];

  const LI_TOPICS = [
    { label: i18n.language === 'fr' ? 'Compétences numériques' : 'Digital Skills',  icon: Monitor },
    { label: i18n.language === 'fr' ? 'Excel & Données' : 'Excel & Data',           icon: FileSpreadsheet },
    { label: i18n.language === 'fr' ? 'Word & Rédaction' : 'Word & Writing',        icon: PenLine },
    { label: i18n.language === 'fr' ? 'Présentations' : 'Presentations',            icon: Presentation },
  ];

  const liNavActive = (navId) =>
    view === navId ||
    (view === 'path'   && navId === 'path') ||
    (view === 'course' && navId === 'mylearning');

  const LILeftSidebar = () => (
    <aside className="hidden md:flex flex-col flex-shrink-0 w-64 bg-black border-r border-white/10 h-full">

      {/* Logo — identical to AppSidebar */}
      <div className="px-6 py-5 border-b border-white/10 flex justify-between items-center">
        <img src="/xeltis-logo.png" alt="Xeltis" className="h-10" style={{ filter: 'brightness(0) invert(1)' }} />
      </div>

      {/* Profile card — identical structure to AppSidebar */}
      <div className="flex items-center gap-3 px-4 py-4 border-b border-white/10 hover:bg-white/5 transition-colors group">
        <div className="relative flex-shrink-0">
          {avatarUrl ? (
            <img
              src={avatarUrl}
              alt={displayName}
              className="w-11 h-11 rounded-full object-cover border-2 border-yellow-400/60 group-hover:border-yellow-400 transition-colors"
              onError={e => { e.target.style.display = 'none'; e.target.nextSibling.style.display = 'flex'; }}
            />
          ) : null}
          <div
            className="w-11 h-11 rounded-full bg-gradient-to-br from-yellow-400/30 to-yellow-600/30 border-2 border-yellow-400/60 group-hover:border-yellow-400 flex items-center justify-center text-yellow-400 font-black text-lg transition-colors"
            style={{ display: avatarUrl ? 'none' : 'flex' }}
          >
            {displayName?.[0]?.toUpperCase() || 'U'}
          </div>
          <span className="absolute bottom-0 right-0 w-3 h-3 bg-emerald-400 rounded-full border-2 border-black" />
        </div>
        <div className="min-w-0 flex-1">
          <p className="text-white text-sm font-bold truncate">{displayName}</p>
          <p className="text-gray-500 text-xs truncate mt-0.5">{i18n.language === 'fr' ? 'Apprenant' : 'Learner'}</p>
          <p className="text-yellow-400 text-[10px] truncate mt-0.5">{overallPct}% {i18n.language === 'fr' ? 'complété' : 'complete'}</p>
        </div>
      </div>

      {/* Nav — identical sizing to AppSidebar */}
      <nav className="flex-1 p-4 space-y-1 overflow-y-auto">

        {/* SmartGrid */}
        <button onClick={() => window.location.href = '/map'}
          className="flex items-center gap-3 p-3 rounded-xl text-sm font-medium transition-all w-full text-left text-gray-400 hover:bg-white/10 hover:text-white">
          <Map size={18} />
          SmartGrid
        </button>

        {/* Dashboard */}
        <button onClick={() => window.location.href = '/dashboard'}
          className="flex items-center gap-3 p-3 rounded-xl text-sm font-medium transition-all w-full text-left text-gray-400 hover:bg-white/10 hover:text-white">
          <LayoutDashboard size={18} />
          {i18n.language === 'fr' ? 'Tableau de bord' : 'Dashboard'}
        </button>

        {/* Training (current page) */}
        <button onClick={() => setView('home')}
          className="flex items-center gap-3 p-3 rounded-xl text-sm font-medium transition-all w-full text-left bg-yellow-400 text-black font-bold shadow-md">
          <GraduationCap size={18} />
          {i18n.language === 'fr' ? 'Formation' : 'Training'}
        </button>

        {/* Divider */}
        <div className="my-2 mx-3 border-t border-white/10" />

        {/* ── FORMATION NAV ── */}
        <div className="pb-1 px-3">
          <p className="text-[11px] font-semibold uppercase tracking-widest text-gray-600">
            {i18n.language === 'fr' ? 'Formation' : 'Learning'}
          </p>
        </div>
        {LI_NAV.map(({ id, icon: Icon, label }) => {
          const isActive = liNavActive(id);
          return (
            <button key={id} onClick={() => setView(id)}
              className={`flex items-center gap-3 p-3 rounded-xl text-sm font-medium transition-all w-full text-left ${
                isActive
                  ? 'bg-white/10 text-white font-semibold'
                  : 'text-gray-400 hover:bg-white/10 hover:text-white'
              }`}>
              <Icon size={18} />
              {label}
            </button>
          );
        })}

        <div className="pt-3 pb-1 px-3">
          <p className="text-[11px] font-semibold uppercase tracking-widest text-gray-600">
            {i18n.language === 'fr' ? 'Thèmes' : 'Topics'}
          </p>
        </div>
        {LI_TOPICS.map(({ label, icon: Icon }) => (
          <button key={label} onClick={() => commitSearch(label)}
            className="flex items-center gap-3 p-3 rounded-xl text-sm font-medium w-full text-left transition-all text-gray-400 hover:bg-white/10 hover:text-white">
            {Icon && <Icon size={18} />}
            {label}
          </button>
        ))}
      </nav>

      {/* Sign out — identical to AppSidebar */}
      <div className="p-4 border-t border-white/10">
        <button
          onClick={async () => { await supabase.auth.signOut(); window.location.href = '/login'; }}
          className="flex items-center gap-3 p-3 w-full rounded-xl text-sm text-red-400 hover:bg-red-500/10 transition-all"
        >
          <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>
          {i18n.language === 'fr' ? 'Déconnexion' : 'Sign Out'}
        </button>
      </div>
    </aside>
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
        <h2 className="text-base font-semibold mb-4" style={{ color: LI_TEXT }}>{title}</h2>
        {children || <p className="text-sm" style={{ color: LI_MUTED }}>{empty}</p>}
      </div>
    );

    return (
      <div className="p-6 md:p-8 max-w-5xl">
        <h1 className="text-xl font-semibold mb-1" style={{ color: LI_TEXT }}>{t('training.myLearning.title')}</h1>
        <p className="text-sm mb-8" style={{ color: LI_MUTED }}>{t('training.myLearning.subtitle')}</p>

        {/* Skill level */}
        {userSkills.length > 0 && (
          <div className="rounded-lg p-5 mb-8" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
            <div className="flex items-center gap-2 mb-4">
              <Shield className="w-4 h-4" style={{ color: LI_BLUE }} />
              <h2 className="text-sm font-bold" style={{ color: LI_TEXT }}>{t('training.myLearning.skillProfile')}</h2>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {userSkills.slice(0, 8).map(s => (
                <div key={s.id}>
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs" style={{ color: LI_TEXT }}>{s.skill_name}</span>
                    <span className="text-[10px] font-semibold" style={{ color: LI_BLUE }}>{s.level}%</span>
                  </div>
                  <ProgBar pct={s.level} color={LI_BLUE} />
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
                <div key={b.id} className="flex items-center gap-2 rounded-lg px-4 py-3 transition-all" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
                  <Award className="w-5 h-5 flex-shrink-0" style={{ color: b.color || LI_BLUE }} />
                  <div>
                    <p className="text-xs font-bold" style={{ color: LI_TEXT }}>{b.title}</p>
                    {b.description && <p className="text-[10px]" style={{ color: LI_MUTED }}>{b.description}</p>}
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
                    className="rounded-lg overflow-hidden cursor-pointer transition-all group"
                    style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}
                    onMouseOver={e => { e.currentTarget.style.boxShadow = '0 8px 32px rgba(0,158,219,0.12), 0 2px 8px rgba(0,0,0,0.06)'; e.currentTarget.style.transform = 'translateY(-1px)'; }}
                    onMouseOut={e => { e.currentTarget.style.boxShadow = GLASS_SHADOW; e.currentTarget.style.transform = 'none'; }}>
                    <CoverThumb coverUrl={c.cover_url} color={c.color} h="h-14" imgClass="brightness-90" />
                    <div className="p-4">
                      <p className="font-bold text-sm mb-1 group-hover:underline transition-all" style={{ color: LI_TEXT }}>{c.title}</p>
                      <div className="flex items-center justify-between mb-1.5">
                        <span className="text-[10px]" style={{ color: LI_MUTED }}>{cl.filter(l => progress.has(l.id)).length}/{cl.length} {t('training.course.lessonLabel', { count: cl.length })}</span>
                        <span className="text-[10px] font-semibold" style={{ color: LI_BLUE }}>{pct}%</span>
                      </div>
                      <ProgBar pct={pct} color={LI_BLUE} />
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
                    className="rounded-lg overflow-hidden cursor-pointer transition-all group"
                    style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}
                    onMouseOver={e => { e.currentTarget.style.boxShadow = '0 8px 32px rgba(0,158,219,0.12), 0 2px 8px rgba(0,0,0,0.06)'; e.currentTarget.style.transform = 'translateY(-1px)'; }}
                    onMouseOut={e => { e.currentTarget.style.boxShadow = GLASS_SHADOW; e.currentTarget.style.transform = 'none'; }}>
                    <CoverThumb coverUrl={c.cover_url} color={c.color} h="h-14" imgClass="brightness-90" />
                    <div className="p-4">
                      <div className="flex items-start justify-between gap-2 mb-1">
                        <p className="font-bold text-sm group-hover:underline transition-all" style={{ color: LI_TEXT }}>{c.title}</p>
                        <button onClick={e => { e.stopPropagation(); toggleBookmark(c.id); }} className="flex-shrink-0 mt-0.5 transition-colors" style={{ color: LI_BLUE }}>
                          <BookmarkCheck className="w-4 h-4" />
                        </button>
                      </div>
                      <span className="text-[10px]" style={{ color: LI_MUTED }}>{cl.length} {t('training.course.lessonLabel', { count: cl.length })}</span>
                      {pct > 0 && <div className="mt-2"><ProgBar pct={pct} color={LI_BLUE} /></div>}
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
                <div key={c.id} className="rounded-lg p-4 flex items-center gap-3" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
                  <div className="w-10 h-10 rounded-xl flex items-center justify-center flex-shrink-0" style={{ background: `${LI_BLUE}15` }}>
                    <BookOpen className="w-5 h-5" style={{ color: LI_BLUE }} />
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className="font-semibold text-sm truncate" style={{ color: LI_TEXT }}>{c.title}</p>
                    <p className="text-[10px] font-medium mt-0.5" style={{ color: '#4ade80' }}>{t('training.myLearning.completedTag')}</p>
                  </div>
                  <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="#4ade80" strokeWidth="2.5"><path d="M4 10l4 4 8-8"/></svg>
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
        <div className="flex flex-col items-center justify-center gap-4 py-32" style={{ color: LI_MUTED }}>
          <Library className="w-12 h-12" style={{ color: `${OCHA_BLUE}50` }} />
          <p className="font-semibold" style={{ color: LI_TEXT }}>{t('training.empty.noContent')}</p>
          <p className="text-sm">{t('training.empty.noContentSub')}</p>
        </div>
      );
    }

    const GCS = 'https://storage.googleapis.com/wdc-portal-media/madini-kit';
    const KIT_FILES = [
      { name: 'MADINI_XELTIS_WORD_POWERPOINT_IA.pptx', label: 'Présentation Session 03', desc: 'Slides Word & PowerPoint + IA · 42 slides', icon: '📑', color: '#D04A02', prompt: 'J\'ai la présentation de la session MADINI Word & PowerPoint IA. Aide-moi à réaliser les exercices des slides 5 à 11 : rédiger un rapport, comparer V1 et V2, détecter les incohérences.' },
      { name: '01_Donnees_MADINI.xlsx',                 label: 'Données MADINI',         desc: 'Tableau Excel — données d\'exercice fictives',    icon: '📊', color: '#1D6F42', prompt: 'Voici les données MADINI : Ateliers 10/12, Participants 218/240 (126 femmes), Budget 21 400/25 000 USD, Plaintes 38/45. Génère un rapport complet avec taux et recommandations.' },
      { name: '02_Notes_terrain.docx',                  label: 'Notes terrain',           desc: 'Observations de terrain — novembre 2026',         icon: '📝', color: '#009EDB', prompt: 'Analyse ces notes terrain MADINI. Croise-les avec les données Excel. Pour chaque fait, cite la source. Signale les contradictions.' },
      { name: '03_Rapport_octobre.docx',                label: 'Rapport octobre',         desc: 'Rapport mensuel octobre 2026',                    icon: '📄', color: '#6366F1', prompt: 'Compare ce rapport d\'octobre avec les données de novembre. Identifie les évolutions, les points positifs et les alertes.' },
      { name: '04_Rapport_novembre_V1.docx',            label: 'Rapport novembre V1',     desc: 'Version 1 — rapport officiel',                   icon: '📄', color: '#72BF44', prompt: 'Voici le rapport novembre V1. Vérifie tous les taux et calculs. Signale chaque erreur avec la valeur incorrecte et la valeur correcte.' },
      { name: '04_Rapport_novembre_V2.docx',            label: 'Rapport novembre V2',     desc: 'Version 2 — contient des erreurs volontaires',   icon: '🔍', color: '#ED1847', prompt: 'Compare V1 et V2 du rapport novembre. V2 contient des erreurs : trouve-les toutes. Liste chaque divergence avec citation exacte et correction.' },
      { name: '05_Modele_rapport.docx',                 label: 'Modèle institutionnel',   desc: 'Template rapport bailleur',                      icon: '📋', color: '#F58220', prompt: 'Utilise ce modèle institutionnel. Remplis-le section par section avec les données MADINI de novembre. Marque [À COMPLÉTER] pour les données absentes.' },
      { name: '06_Prompts_et_consignes.txt',            label: 'Prompts & consignes',     desc: 'Corrigé formateur + prompts de référence',       icon: '💡', color: '#FFC800', prompt: 'Voici les prompts et consignes de la session. Aide-moi à comprendre et appliquer chaque exercice de la liste.' },
    ];

    return (
      <div className="p-6 md:p-8 max-w-5xl">

        {/* ── KIT MADINI SESSION 03 ── */}
        <div style={{ marginBottom: 36, borderRadius: 16, overflow: 'hidden', border: '1px solid rgba(255,215,0,0.25)', background: 'linear-gradient(135deg, rgba(255,215,0,0.06) 0%, rgba(0,158,219,0.04) 100%)' }}>
          {/* Header */}
          <div style={{ padding: '16px 20px 14px', borderBottom: '1px solid rgba(255,215,0,0.15)', display: 'flex', alignItems: 'center', gap: 12 }}>
            <div style={{ width: 40, height: 40, borderRadius: 10, background: 'linear-gradient(135deg,#FFD700,#F0A500)', display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0, fontSize: 20 }}>📦</div>
            <div style={{ flex: 1 }}>
              <div style={{ fontSize: 15, fontWeight: 800, color: '#FFD700', letterSpacing: '-0.3px' }}>Kit MADINI — Session 03</div>
              <div style={{ fontSize: 12, color: 'rgba(255,255,255,0.4)', marginTop: 1 }}>26 novembre 2026 · Word & PowerPoint augmentés par l'IA · Données fictives d'exercice</div>
            </div>
          </div>
          {/* Files grid */}
          <div style={{ padding: '14px 16px', display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))', gap: 10 }}>
            {KIT_FILES.map(f => (
              <div key={f.name} style={{ display: 'flex', gap: 10, padding: '12px 14px', borderRadius: 12, background: 'rgba(255,255,255,0.04)', border: '1px solid rgba(255,255,255,0.07)', alignItems: 'flex-start' }}>
                <div style={{ fontSize: 22, flexShrink: 0, marginTop: 1 }}>{f.icon}</div>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontSize: 12, fontWeight: 700, color: '#fff', marginBottom: 2, lineHeight: 1.3 }}>{f.label}</div>
                  <div style={{ fontSize: 10, color: 'rgba(255,255,255,0.35)', marginBottom: 8 }}>{f.desc}</div>
                  <div style={{ display: 'flex', gap: 6 }}>
                    <a href={`${GCS}/${f.name}`} download target="_blank" rel="noreferrer"
                      style={{ display: 'inline-flex', alignItems: 'center', gap: 4, padding: '4px 10px', borderRadius: 6, background: `${f.color}22`, border: `1px solid ${f.color}44`, color: f.color, fontSize: 10, fontWeight: 600, textDecoration: 'none', flexShrink: 0 }}>
                      ⬇ Télécharger
                    </a>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Hero greeting + search */}
        <div className="mb-8">
          <h1 className="text-xl md:text-2xl font-semibold leading-tight mb-1" style={{ color: LI_TEXT }}>
            {t('training.home.greeting', { name: displayName })}
          </h1>
          <p className="text-base mb-5" style={{ color: LI_MUTED }}>{t('training.home.subtitle')}</p>
          <div className="relative max-w-xl">
            <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 pointer-events-none" style={{ color: LI_MUTED }} />
            <input
              className="w-full rounded-full pl-10 pr-10 py-3 text-sm outline-none transition-all"
              style={{ background: 'rgba(255,255,255,0.07)', border: `1px solid ${LI_BORDER}`, color: LI_TEXT }}
              placeholder={t('training.search.placeholder')}
              value={searchInput}
              onChange={e => { setSearchInput(e.target.value); setShowSuggestions(true); }}
              onKeyDown={e => { if (e.key === 'Enter') commitSearch(); if (e.key === 'Escape') clearSearch(); }}
              onBlur={e => { e.target.style.borderColor = LI_BORDER; setTimeout(() => setShowSuggestions(false), 150); }}
              onFocus={e => { e.target.style.borderColor = LI_BLUE; if (searchInput.length > 1) setShowSuggestions(true); }}
            />
            {(aiLoading && search) && (
              <div className="absolute right-3 top-1/2 -translate-y-1/2 w-4 h-4 border-2 border-t-transparent rounded-full animate-spin" style={{ borderColor: LI_BLUE }} />
            )}
            {searchInput && !aiLoading && (
              <button onClick={clearSearch} className="absolute right-3 top-1/2 -translate-y-1/2 transition-colors" style={{ color: LI_MUTED }}>
                <XIcon width="14" height="14" />
              </button>
            )}
            {/* Autosuggest dropdown */}
            {showSuggestions && suggestions.length > 0 && (
              <div className="absolute top-full left-0 right-0 mt-1.5 rounded-lg overflow-hidden z-30 shadow-xl" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
                {suggestions.map((s, i) => (
                  <button
                    key={i}
                    onMouseDown={() => commitSearch(s)}
                    className="w-full text-left px-4 py-2.5 text-sm flex items-center gap-3 transition-colors"
                    style={{ color: LI_TEXT, borderBottom: i < suggestions.length - 1 ? `1px solid ${LI_BORDER}` : 'none' }}
                    onMouseOver={e => e.currentTarget.style.background = LI_HOVER}
                    onMouseOut={e => e.currentTarget.style.background = 'transparent'}>
                    <Search className="w-3.5 h-3.5 flex-shrink-0" style={{ color: LI_MUTED }} />
                    {s}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
          {skillChips.length > 0 && !search && (
            <div className="flex flex-wrap gap-2 mb-6">
              {skillChips.map(chip => (
                <button key={chip}
                  onClick={() => commitSearch(chip)}
                  className="text-xs px-3 py-1.5 rounded-full transition-all"
                  style={{ background: 'rgba(255,255,255,0.07)', border: `1px solid ${LI_BORDER}`, color: LI_TEXT }}
                  onMouseOver={e => { e.currentTarget.style.borderColor = LI_BLUE; e.currentTarget.style.color = LI_BLUE; }}
                  onMouseOut={e => { e.currentTarget.style.borderColor = LI_BORDER; e.currentTarget.style.color = LI_TEXT; }}>
                  {chip}
                </button>
              ))}
            </div>
          )}

        {/* In Progress */}
        {inProgressCourses.length > 0 && (
          <div className="mb-8">
            <h2 className="text-base font-semibold mb-4" style={{ color: LI_TEXT }}>{t('training.home.inProgress', { count: inProgressCourses.length })}</h2>
            <div className="flex gap-4 overflow-x-auto pb-2">
              {inProgressCourses.map(c => {
                const pct = coursePct(c.id);
                const cl = courseLessons(c.id);
                const done = cl.filter(l => progress.has(l.id)).length;
                const firstIncomplete = cl.find(l => !progress.has(l.id));
                return (
                  <div key={c.id}
                    onClick={() => firstIncomplete && openLesson(firstIncomplete.id)}
                    className="flex-shrink-0 w-56 rounded-lg overflow-hidden cursor-pointer transition-all group"
                    style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}
                    onMouseOver={e => { e.currentTarget.style.boxShadow = '0 8px 32px rgba(0,158,219,0.12), 0 2px 8px rgba(0,0,0,0.06)'; e.currentTarget.style.transform = 'translateY(-1px)'; }}
                    onMouseOut={e => { e.currentTarget.style.boxShadow = GLASS_SHADOW; e.currentTarget.style.transform = 'none'; }}>
                    <CoverThumb coverUrl={c.cover_url} color={c.color} h="h-20" />
                    <div className="p-3">
                      <p className="font-semibold text-xs leading-snug mb-1 group-hover:underline" style={{ color: LI_TEXT }}>{c.title}</p>
                      <p className="text-[10px] mb-2" style={{ color: LI_MUTED }}>{done}/{cl.length} {t('training.course.lessonLabel', { count: cl.length })}</p>
                      <ProgBar pct={pct} color={LI_BLUE} />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Start Learning Banner (no in-progress) */}
        {inProgressCourses.length === 0 && firstIncompleteLesson && (
          <div className="mb-8 rounded-lg p-5 flex items-center justify-between gap-4" style={{ background: `${LI_BLUE}10`, border: `1px solid ${LI_BLUE}30` }}>
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider mb-1" style={{ color: LI_BLUE }}>{t('training.home.startReady')}</p>
              <p className="font-bold text-base" style={{ color: LI_TEXT }}>{firstIncompleteLesson.title}</p>
              <p className="text-xs mt-1" style={{ color: LI_MUTED }}>{firstIncompleteLesson.duration || ''}</p>
            </div>
            <button
              onClick={() => openLesson(firstIncompleteLesson.id)}
              className="flex-shrink-0 font-semibold px-5 py-2 rounded-full text-sm text-white transition-all"
              style={{ background: LI_BLUE }}
              onMouseOver={e => e.currentTarget.style.background = OCHA_DARK}
              onMouseOut={e => e.currentTarget.style.background = LI_BLUE}>
              {t('training.home.startLearning')}
            </button>
          </div>
        )}

        {/* Learning Paths */}
        {paths.length > 0 && (
          <div className="mb-8">
            <h2 className="text-base font-semibold mb-4" style={{ color: LI_TEXT }}>{t('training.home.learningPaths')}</h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-2 xl:grid-cols-4 gap-4">
              {paths.map(path => {
                const pct = pathPct(path.id);
                const pc = pathCourses(path.id);
                return (
                  <div key={path.id}
                    onClick={() => { setSelectedPathId(path.id); setView('path'); }}
                    className="rounded-lg overflow-hidden cursor-pointer transition-all group"
                    style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}
                    onMouseOver={e => { e.currentTarget.style.boxShadow = '0 8px 32px rgba(0,158,219,0.12), 0 2px 8px rgba(0,0,0,0.06)'; e.currentTarget.style.transform = 'translateY(-1px)'; }}
                    onMouseOut={e => { e.currentTarget.style.boxShadow = GLASS_SHADOW; e.currentTarget.style.transform = 'none'; }}>
                    <div className="relative h-24 overflow-hidden">
                      <CoverThumb coverUrl={path.cover_url} color={path.color} icon={Layers} h="h-24" />
                      <span className={`absolute bottom-2 left-2 text-[10px] px-2 py-0.5 rounded-full font-medium ${LEVEL_CLS[path.level] || 'bg-gray-800 text-gray-400'}`}>{path.level || t('training.course.allLevels')}</span>
                    </div>
                    <div className="p-4">
                      <p className="font-bold text-sm leading-snug mb-1 group-hover:underline" style={{ color: LI_TEXT }}>{path.title}</p>
                      <p className="text-[11px] mb-3 line-clamp-2" style={{ color: LI_MUTED }}>{path.description}</p>
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-[10px]" style={{ color: LI_MUTED }}>{pc.length} {t('training.course.courseLabel', { count: pc.length })}</span>
                        <span className="text-[10px] font-semibold" style={{ color: LI_BLUE }}>{pct}%</span>
                      </div>
                      <ProgBar pct={pct} color={LI_BLUE} />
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
              <div className="mb-4 rounded-lg px-4 py-3 flex items-start gap-3" style={{ background: `${LI_BLUE}08`, border: `1px solid ${LI_BLUE}30` }}>
                {aiLoading ? (
                  <div className="w-4 h-4 border-2 border-t-transparent rounded-full animate-spin mt-0.5 flex-shrink-0" style={{ borderColor: LI_BLUE }} />
                ) : (
                  <svg className="w-4 h-4 mt-0.5 flex-shrink-0" viewBox="0 0 20 20" fill={LI_BLUE}><path d="M11.983 1.907a.75.75 0 00-1.292-.657l-8.5 9.5A.75.75 0 002.75 12h6.572l-1.305 6.093a.75.75 0 001.292.657l8.5-9.5A.75.75 0 0017.25 8h-6.572l1.305-6.093z"/></svg>
                )}
                <div className="flex-1 min-w-0">
                  <p className="text-xs font-semibold mb-1" style={{ color: LI_BLUE }}>
                    {aiLoading ? t('training.search.searching') : `${t('training.search.searchingFor')} ${aiHints.intent}`}
                  </p>
                  {!aiLoading && aiHints?.topics?.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 mt-1.5">
                      {aiHints.topics.map(t => (
                        <button key={t} onClick={() => { const v = t; setSearch(v); runAISearch(v); }}
                          className="text-[10px] px-2 py-0.5 rounded-full transition-colors"
                          style={{ background: `${LI_BLUE}10`, color: LI_BLUE, border: `1px solid ${LI_BLUE}30` }}>
                          {t}
                        </button>
                      ))}
                      {aiHints?.level && aiHints.level !== 'null' && (
                        <span className={`text-[10px] px-2 py-0.5 rounded-full font-medium ${LEVEL_CLS[aiHints.level] || 'bg-gray-800 text-gray-400'}`}>
                          {aiHints.level}
                        </span>
                      )}
                    </div>
                  )}
                </div>
              </div>
            )}
            <h2 className="text-base font-semibold mb-4" style={{ color: LI_TEXT }}>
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
                    className="rounded-lg overflow-hidden cursor-pointer transition-all group"
                    style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}
                    onMouseOver={e => { e.currentTarget.style.boxShadow = '0 8px 32px rgba(0,158,219,0.12), 0 2px 8px rgba(0,0,0,0.06)'; e.currentTarget.style.transform = 'translateY(-1px)'; }}
                    onMouseOut={e => { e.currentTarget.style.boxShadow = GLASS_SHADOW; e.currentTarget.style.transform = 'none'; }}>
                    <CoverThumb coverUrl={c.cover_url} color={c.color} h="h-24" />
                    <div className="p-4">
                      <div className="flex items-center justify-between mb-2">
                        <span className={`text-[10px] px-2 py-0.5 rounded-full font-medium ${LEVEL_CLS[c.level] || 'bg-gray-800 text-gray-400'}`}>{c.level || t('training.course.allLevels')}</span>
                        <button onClick={e => { e.stopPropagation(); toggleBookmark(c.id); }} className="transition-colors" style={{ color: bookmarks.has(c.id) ? LI_BLUE : LI_MUTED }}>
                          {bookmarks.has(c.id) ? <BookmarkCheck className="w-4 h-4" /> : <Bookmark className="w-4 h-4" />}
                        </button>
                      </div>
                      <p className="font-bold text-sm leading-snug mb-1 group-hover:underline" style={{ color: LI_TEXT }}>{c.title}</p>
                      <p className="text-[11px] mb-3 line-clamp-2" style={{ color: LI_MUTED }}>{c.description}</p>
                      <div className="flex items-center justify-between mb-1.5">
                        <span className="text-[10px]" style={{ color: LI_MUTED }}>{cl.length} {t('training.course.lessonLabel', { count: cl.length })}</span>
                        {pct > 0 && <span className="text-[10px] font-semibold" style={{ color: LI_BLUE }}>{pct}%</span>}
                      </div>
                      {pct > 0 && <ProgBar pct={pct} color={LI_BLUE} />}
                    </div>
                  </div>
                );
              })}
            </div>
            {filteredCourses.length === 0 && search && (
              <p className="text-sm py-8 text-center" style={{ color: LI_MUTED }}>{t('training.search.noResults', { query: search })}</p>
            )}
          </div>
        )}

        {/* Upcoming live sessions */}
        {upcomingSessions.length > 0 && (
          <div className="mb-8">
            <h2 className="text-base font-semibold mb-4" style={{ color: LI_TEXT }}>{t('training.home.upcomingSessions')}</h2>
            <div className="flex flex-col gap-3">
              {upcomingSessions.slice(0, 3).map(s => (
                <button key={s.id} onClick={() => setSelectedSession(s)}
                  className="rounded-lg p-4 flex items-center gap-4 transition-all text-left w-full"
                  style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}
                  onMouseOver={e => e.currentTarget.style.boxShadow = '0 4px 12px rgba(0,0,0,0.08)'}
                  onMouseOut={e => e.currentTarget.style.boxShadow = 'none'}>
                  <div className="w-12 h-12 rounded-xl flex items-center justify-center flex-shrink-0 relative" style={{ background: `${LI_BLUE}15` }}>
                    <Video className="w-6 h-6" style={{ color: LI_BLUE }} />
                    {s.is_live && <span className="absolute -top-1 -right-1 w-3 h-3 rounded-full bg-red-500 animate-pulse" style={{ border: `2px solid ${LI_BG}` }} />}
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className="font-semibold text-sm" style={{ color: LI_TEXT }}>{s.title}</p>
                    <p className="text-xs mt-0.5" style={{ color: LI_MUTED }}>
                      {s.host && `${t('training.live.hostedBy', { host: s.host })} · `}
                      {s.scheduled_at ? new Date(s.scheduled_at).toLocaleString('fr-FR', { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZone: 'Africa/Lubumbashi' }) + ' CAT' : ''}
                    </p>
                  </div>
                  <div className="flex flex-col items-end gap-1.5 flex-shrink-0">
                    {s.is_live
                      ? <span className="flex items-center gap-1 text-xs font-bold px-2 py-1 rounded-full" style={{ background: 'rgba(220,38,38,0.12)', color: '#dc2626', border: '1px solid rgba(220,38,38,0.4)' }}><span className="w-1.5 h-1.5 rounded-full bg-red-500 animate-pulse" />Live</span>
                      : <span className="text-xs px-2 py-1 rounded-full" style={{ background: `${LI_BLUE}10`, color: LI_BLUE }}>{t('training.home.upcoming')}</span>
                    }
                    {(s.zoom_meeting_id || s.zoom_url) && <span className="text-[10px]" style={{ color: LI_BLUE }}>Zoom prêt →</span>}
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
      <div className="p-6 text-sm text-center py-20" style={{ color: LI_MUTED }}>{t('training.course.pathNotFound')}</div>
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
      <div className="p-6 md:p-8 max-w-5xl">
        {/* Back */}
        <button onClick={() => setView('home')} className="flex items-center gap-1 text-xs mb-5 transition-colors" style={{ color: LI_MUTED }}
          onMouseOver={e => e.currentTarget.style.color = LI_BLUE}
          onMouseOut={e => e.currentTarget.style.color = LI_MUTED}>
          <ArrowLeft size={14} />
          {t('training.course.backToHome')}
        </button>

        {/* Hero */}
        <div className="rounded-lg overflow-hidden mb-6" style={{ background: `${LI_BLUE}08`, border: `1px solid ${LI_BORDER}` }}>
          <div className="p-5 md:p-8">
            <div className="flex flex-col sm:flex-row items-start gap-4">
              <div className="w-14 h-14 sm:w-16 sm:h-16 rounded-lg overflow-hidden flex-shrink-0">
                <CoverThumb coverUrl={path.cover_url} color={path.color} icon={Layers} h="h-14 sm:h-16" />
              </div>
              <div className="flex-1">
                <div className="flex items-center gap-2 mb-1">
                  <span className={`text-[10px] px-2 py-0.5 rounded-full font-medium ${LEVEL_CLS[path.level] || 'bg-gray-800 text-gray-400'}`}>{path.level}</span>
                </div>
                <h1 className="text-xl font-semibold mb-2" style={{ color: LI_TEXT }}>{path.title}</h1>
                <p className="text-sm mb-4" style={{ color: LI_MUTED }}>{path.description}</p>
                <div className="flex flex-wrap items-center gap-4 text-xs mb-4" style={{ color: LI_MUTED }}>
                  <span>{pc.length} {t('training.course.courseLabel', { count: pc.length })}</span>
                  <span>{totalL} {t('training.course.lessonLabel', { count: totalL })}</span>
                  <span>{doneL} {t('training.course.completed')}</span>
                  {path.updated_at && <span>{t('training.course.updated')} {new Date(path.updated_at).toLocaleDateString(i18n.language === 'fr' ? 'fr-FR' : 'en-GB', { month: 'long', year: 'numeric' })}</span>}
                </div>
                <div className="flex items-center gap-3">
                  <div className="flex-1 max-w-xs">
                    <ProgBar pct={pct} color={LI_BLUE} h="h-2" />
                  </div>
                  <span className="text-xs font-semibold" style={{ color: LI_BLUE }}>{pct}%</span>
                </div>
              </div>
            </div>
            {firstIncomplete && (
              <button
                onClick={() => openLesson(firstIncomplete.id)}
                className="mt-5 font-semibold px-6 py-2 rounded-full text-sm text-white transition-all"
                style={{ background: LI_BLUE }}
                onMouseOver={e => e.currentTarget.style.background = '#004182'}
                onMouseOut={e => e.currentTarget.style.background = LI_BLUE}>
                {doneL > 0 ? t('training.course.resume') : t('training.course.start')}
              </button>
            )}
          </div>
        </div>

        {/* What you'll learn */}
        {allSkills.length > 0 && (
          <div className="rounded-lg p-5 mb-6" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
            <h2 className="font-semibold text-sm mb-3" style={{ color: LI_TEXT }}>{t('training.course.whatYouLearn')}</h2>
            <div className="flex flex-wrap gap-2">
              {allSkills.map(skill => (
                <span key={skill} className="text-xs px-3 py-1 rounded-full" style={{ background: `${LI_BLUE}10`, color: LI_BLUE, border: `1px solid ${LI_BLUE}30` }}>{skill}</span>
              ))}
            </div>
          </div>
        )}

        {/* Courses */}
        <h2 className="font-semibold text-sm mb-3" style={{ color: LI_TEXT }}>{t('training.course.coursesInPath')}</h2>
        <div className="flex flex-col gap-4">
          {pc.map((c, ci) => {
            const cl = courseLessons(c.id);
            const cpct = coursePct(c.id);
            const firstLesson = cl[0];
            return (
              <div key={c.id} className="rounded-lg overflow-hidden transition-all" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
                <div className="p-4 flex items-center gap-4 cursor-pointer" onClick={() => firstLesson && openLesson(firstLesson.id)}
                  onMouseOver={e => e.currentTarget.style.background = LI_HOVER}
                  onMouseOut={e => e.currentTarget.style.background = LI_WHITE}>
                  <div className="w-12 h-12 rounded-lg overflow-hidden flex-shrink-0">
                    <CoverThumb coverUrl={c.cover_url} color={c.color} h="h-12" />
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-0.5">
                      <span className="text-xs" style={{ color: LI_MUTED }}>{ci + 1}</span>
                      <span className={`text-[10px] px-2 py-0.5 rounded-full font-medium ${LEVEL_CLS[c.level] || 'bg-gray-800 text-gray-400'}`}>{c.level}</span>
                    </div>
                    <p className="font-semibold text-sm" style={{ color: LI_TEXT }}>{c.title}</p>
                    <p className="text-[11px] mt-0.5 line-clamp-1" style={{ color: LI_MUTED }}>{c.description}</p>
                    <div className="flex items-center gap-3 mt-2">
                      <div className="flex-1 max-w-[200px]">
                        <ProgBar pct={cpct} color={LI_BLUE} />
                      </div>
                      <span className="text-[10px]" style={{ color: LI_MUTED }}>{cl.length} {t('training.course.lessonLabel', { count: cl.length })}</span>
                    </div>
                  </div>
                  {cpct === 100 && (
                    <span className="text-lg flex-shrink-0" style={{ color: '#4ade80' }}>✓</span>
                  )}
                </div>
                {/* Lesson list */}
                {cl.length > 0 && (
                  <div style={{ borderTop: `1px solid ${LI_BORDER}` }}>
                    {cl.map((l, li) => (
                      <div key={l.id}
                        onClick={() => openLesson(l.id)}
                        className="flex items-center gap-3 px-4 py-2.5 cursor-pointer transition-colors"
                        style={{ background: activeLessonId === l.id ? LI_HOVER : 'transparent', borderLeft: activeLessonId === l.id ? `3px solid ${LI_BLUE}` : '3px solid transparent' }}
                        onMouseOver={e => { if (activeLessonId !== l.id) e.currentTarget.style.background = LI_HOVER; }}
                        onMouseOut={e => { if (activeLessonId !== l.id) e.currentTarget.style.background = 'transparent'; }}>
                        <div className="w-5 h-5 rounded-full border flex items-center justify-center flex-shrink-0 text-[10px]"
                          style={progress.has(l.id) ? { background: '#16a34a', borderColor: '#22c55e', color: 'white' } : { borderColor: LI_BORDER, color: LI_MUTED }}>
                          {progress.has(l.id) ? '✓' : li + 1}
                        </div>
                        <span className="text-xs flex-1" style={{ color: activeLessonId === l.id ? LI_BLUE : LI_TEXT, fontWeight: activeLessonId === l.id ? '600' : '400' }}>{l.title}</span>
                        {l.duration && <span className="text-[10px] flex-shrink-0" style={{ color: LI_MUTED }}>{l.duration}</span>}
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
                      className="flex items-center gap-3 px-4 py-2.5 w-full text-left transition-colors"
                      style={{ borderTop: '1px solid rgba(220,38,38,0.4)', background: 'rgba(220,38,38,0.12)' }}
                      onMouseOver={e => e.currentTarget.style.background = '#fecaca'}
                      onMouseOut={e => e.currentTarget.style.background = 'rgba(220,38,38,0.12)'}>
                      <span className="flex items-center gap-1.5 flex-shrink-0">
                        <span className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
                        <span className="text-[11px] font-bold tracking-widest uppercase" style={{ color: '#dc2626' }}>Live</span>
                      </span>
                      <span className="text-xs flex-1" style={{ color: LI_TEXT }}>Session en direct — rejoindre maintenant</span>
                      <span className="text-[11px] font-semibold" style={{ color: '#dc2626' }}>→</span>
                    </button>
                  );
                  if (linked.status === 'upcoming') return (
                    <button onClick={() => setSelectedSession(linked)}
                      className="flex items-center gap-3 px-4 py-2.5 w-full text-left transition-colors"
                      style={{ borderTop: `1px solid ${LI_BORDER}`, background: `${LI_BLUE}08` }}
                      onMouseOver={e => e.currentTarget.style.background = LI_HOVER}
                      onMouseOut={e => e.currentTarget.style.background = `${LI_BLUE}08`}>
                      <span className="text-[11px] font-semibold flex-shrink-0" style={{ color: LI_BLUE }}>📅 Session en direct</span>
                      <span className="text-xs flex-1 font-mono" style={{ color: LI_TEXT }}>
                        <Countdown target={linked.scheduled_at} />
                      </span>
                      <span className="text-[11px]" style={{ color: LI_BLUE }}>S'inscrire →</span>
                    </button>
                  );
                  if (linked.status === 'recorded') return (
                    <button onClick={() => setSelectedSession(linked)}
                      className="flex items-center gap-3 px-4 py-2.5 w-full text-left transition-colors"
                      style={{ borderTop: `1px solid #bbf7d0`, background: 'rgba(22,163,74,0.1)' }}
                      onMouseOver={e => e.currentTarget.style.background = 'rgba(22,163,74,0.18)'}
                      onMouseOut={e => e.currentTarget.style.background = 'rgba(22,163,74,0.1)'}>
                      <span className="text-[11px] font-semibold flex-shrink-0" style={{ color: '#4ade80' }}>▶ Enregistrement disponible</span>
                      <span className="text-xs flex-1" style={{ color: LI_MUTED }}>{linked.summary ? '+ Résumé IA disponible' : ''}</span>
                      <span className="text-[11px]" style={{ color: '#4ade80' }}>Voir →</span>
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
        <div className="flex flex-col items-center justify-center gap-4 py-32" style={{ color: LI_MUTED }}>
          <GraduationCap className="w-10 h-10" style={{ color: `${OCHA_BLUE}50` }} />
          <p className="font-semibold" style={{ color: LI_TEXT }}>{t('training.player.selectLesson')}</p>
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
        <div className="xlt-toc" style={{ background: 'rgba(10,16,32,0.90)', backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px)', borderRight: `1px solid ${GLASS_BORDER}` }}>
          {courses.map(c => {
            const cl2 = courseLessons(c.id);
            if (!cl2.length) return null;
            return (
              <div key={c.id}>
                <div className="flex items-center gap-2" style={{ borderBottom: `1px solid ${LI_BORDER}` }}>
                  {c.cover_url
                    ? <img src={c.cover_url} alt="" className="w-10 h-8 object-cover flex-shrink-0 opacity-80" />
                    : <div className="w-10 h-8 flex-shrink-0 flex items-center justify-center" style={{ background: `${c.color || LI_BLUE}15` }}><BookOpen className="w-3.5 h-3.5" style={{ color: c.color || LI_BLUE }} /></div>
                  }
                  <span className="text-[11px] font-bold leading-snug flex-1 truncate py-2.5" style={{ color: LI_TEXT }}>{c.title}</span>
                  <span className="text-[10px] flex-shrink-0 pr-2" style={{ color: LI_BLUE }}>{coursePct(c.id)}%</span>
                </div>
                {cl2.map((l, li) => (
                  <div key={l.id}
                    onClick={() => openLesson(l.id)}
                    className="flex items-center gap-2.5 px-3 py-2 cursor-pointer transition-colors"
                    style={{ background: l.id === activeLessonId ? LI_HOVER : 'transparent', borderLeft: l.id === activeLessonId ? `3px solid ${LI_BLUE}` : '3px solid transparent' }}
                    onMouseOver={e => { if (l.id !== activeLessonId) e.currentTarget.style.background = LI_HOVER; }}
                    onMouseOut={e => { if (l.id !== activeLessonId) e.currentTarget.style.background = 'transparent'; }}>
                    <div className="w-4 h-4 rounded-full border flex items-center justify-center flex-shrink-0 text-[9px]"
                      style={progress.has(l.id) ? { background: '#16a34a', borderColor: '#22c55e', color: 'white' } : { borderColor: LI_BORDER, color: LI_MUTED }}>
                      {progress.has(l.id) ? '✓' : li + 1}
                    </div>
                    <span className="text-[11px] flex-1 leading-snug" style={{ color: l.id === activeLessonId ? LI_BLUE : LI_TEXT, fontWeight: l.id === activeLessonId ? '600' : '400' }}>
                      {l.title}
                    </span>
                  </div>
                ))}
              </div>
            );
          })}
        </div>

        {/* ── CENTER PANE ── */}
        <div className="xlt-lesson-pane" style={{ background: 'rgba(10,16,32,0.75)' }}>
          {/* Lesson header */}
          <div className="xlt-lesson-header px-3 md:px-5 py-3 md:py-4 flex items-center justify-between gap-2 flex-shrink-0 flex-wrap" style={{ borderBottom: `1px solid ${LI_BORDER}` }}>
            <div className="flex-1 min-w-0">
              {activeCourse && (
                <p className="text-[10px] uppercase tracking-wider mb-0.5 truncate" style={{ color: LI_MUTED }}>{activeCourse.title}</p>
              )}
              <h2 className="text-sm md:text-base font-bold truncate" style={{ color: LI_TEXT }}>{activeLesson.title}</h2>
            </div>
            <div className="xlt-lesson-header-actions flex items-center gap-1.5 flex-shrink-0">
              {activeLesson.duration && (
                <span className="hidden sm:block text-[10px] px-2 py-1 rounded-full" style={{ color: LI_MUTED, background: LI_BG }}>{activeLesson.duration}</span>
              )}
              <button onClick={() => setShowShare(true)} className="p-1.5 rounded-lg transition-all" style={{ color: LI_MUTED }}
                onMouseOver={e => { e.currentTarget.style.background = LI_HOVER; e.currentTarget.style.color = LI_BLUE; }}
                onMouseOut={e => { e.currentTarget.style.background = 'transparent'; e.currentTarget.style.color = LI_MUTED; }}>
                <Share2 className="w-4 h-4" />
              </button>
              <button
                onClick={() => toggleBookmark(activeCourse?.id)}
                className="p-1.5 rounded-lg transition-all"
                style={{ color: bookmarks.has(activeCourse?.id) ? LI_BLUE : LI_MUTED }}>
                {bookmarks.has(activeCourse?.id) ? <BookmarkCheck className="w-4 h-4" /> : <Bookmark className="w-4 h-4" />}
              </button>
              <button
                onClick={() => markComplete(activeLesson.id)}
                className="text-xs px-3 py-1.5 rounded-full font-semibold transition-all whitespace-nowrap"
                style={progress.has(activeLesson.id)
                  ? { background: 'rgba(22,163,74,0.1)', color: '#4ade80', border: '1px solid rgba(22,163,74,0.35)' }
                  : { background: `${LI_BLUE}10`, color: LI_BLUE, border: `1px solid ${LI_BLUE}30` }}>
                {progress.has(activeLesson.id) ? '✓' : t('training.player.markDone')}
              </button>
            </div>
          </div>

          {/* ── Video player — always shown (LinkedIn-style) ── */}
          <div className="flex-shrink-0" style={{ background: '#000', borderBottom: '1px solid rgba(255,255,255,0.08)' }}>
            {activeLesson.video_url ? (
              isDirectVideo(activeLesson.video_url) ? (
                <video
                  key={activeLesson.video_url}
                  src={activeLesson.video_url}
                  controls
                  className="w-full"
                  style={{ maxHeight: 360, display: 'block', background: '#000' }}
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
              )
            ) : (
              <div className="relative w-full flex items-center justify-center" style={{ paddingTop: '56.25%', background: 'linear-gradient(135deg, #060d1f, #0a1628)' }}>
                <div className="absolute inset-0 flex flex-col items-center justify-center gap-3">
                  <div className="w-16 h-16 rounded-full flex items-center justify-center" style={{ background: 'rgba(0,158,219,0.15)', border: '2px solid rgba(0,158,219,0.3)' }}>
                    <svg width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M5 3l14 9-14 9V3z" fill="rgba(0,158,219,0.7)"/></svg>
                  </div>
                  <p className="text-sm font-semibold text-white/60">{activeLesson.title}</p>
                  <p className="text-xs text-white/30">Vidéo disponible prochainement</p>
                </div>
              </div>
            )}
          </div>

          {/* Content tabs */}
          <div className="xlt-content-tabs flex flex-shrink-0" style={{ borderBottom: `1px solid ${LI_BORDER}` }}>
            {['overview', 'notebook', 'transcript', 'discuss'].map(tab => (
              <button key={tab} onClick={() => { setContentTab(tab); if (tab === 'discuss') loadDiscussions(activeLesson.id); }}
                className="px-4 py-2.5 text-xs font-medium capitalize border-b-2 -mb-px transition-all"
                style={{ borderBottomColor: contentTab === tab ? LI_BLUE : 'transparent', color: contentTab === tab ? LI_BLUE : LI_MUTED }}>
                {tab === 'discuss' ? (
                  <span className="flex items-center gap-1.5">
                    <MessageSquare className="w-3.5 h-3.5" />
                    {t('training.player.tabs.discuss')}
                    {discussions.length > 0 && <span className="text-[9px] px-1.5 rounded-full" style={{ background: `${LI_BLUE}15`, color: LI_BLUE }}>{discussions.length}</span>}
                  </span>
                ) : t(`training.player.tabs.${tab}`)}
              </button>
            ))}
          </div>

          {/* Tab content */}
          <div className="flex-1 p-5" style={{ background: 'rgba(10,16,32,0.75)' }}>
            {contentTab === 'overview' && (
              <div>
                {activeCourse?.description && (
                  <div className="rounded-lg p-4 mb-5" style={{ background: LI_BG, border: `1px solid ${LI_BORDER}` }}>
                    <p className="text-xs font-semibold uppercase tracking-wider mb-2" style={{ color: LI_MUTED }}>{t('training.player.aboutCourse')}</p>
                    <p className="text-sm leading-relaxed" style={{ color: LI_TEXT }}>{activeCourse.description}</p>
                  </div>
                )}
                {activeCourse?.resources?.length > 0 && (
                  <div className="rounded-lg p-4 mb-5" style={{ background: LI_BG, border: `1px solid ${LI_BORDER}` }}>
                    <p className="text-xs font-semibold uppercase tracking-wider mb-3 flex items-center gap-2" style={{ color: LI_MUTED }}>
                      <FileDown className="w-3.5 h-3.5" style={{ color: LI_BLUE }} />
                      {t('training.player.exerciseFiles')}
                    </p>
                    <div className="flex flex-col gap-2">
                      {activeCourse.resources.map((r, i) => {
                        const Icon = r.type === 'xlsx' ? FileSpreadsheet : r.type === 'pptx' ? Presentation : FileText;
                        const color = r.type === 'xlsx' ? '#16a34a' : r.type === 'pptx' ? '#ea580c' : LI_BLUE;
                        return (
                          <a key={i} href={r.url} download target="_blank" rel="noreferrer"
                            className="flex items-center gap-3 px-3 py-2.5 rounded-lg transition-all group"
                            style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}
                            onMouseOver={e => e.currentTarget.style.borderColor = LI_BLUE}
                            onMouseOut={e => e.currentTarget.style.borderColor = LI_BORDER}>
                            <Icon className="w-4 h-4 flex-shrink-0" style={{ color }} />
                            <span className="text-xs flex-1 leading-snug" style={{ color: LI_TEXT }}>{r.name}</span>
                            <FileDown className="w-3.5 h-3.5 flex-shrink-0 transition-colors" style={{ color: LI_MUTED }} />
                          </a>
                        );
                      })}
                    </div>
                  </div>
                )}
                <div className="max-w-none">
                  {paragraphs.map((para, i) => (
                    <p key={i} className="text-sm leading-relaxed mb-4" style={{ color: LI_TEXT }}>{para}</p>
                  ))}
                </div>
              </div>
            )}

            {contentTab === 'notebook' && (
              <div>
                <p className="text-xs mb-3" style={{ color: LI_MUTED }}>{t('training.player.notesPrivate')}</p>
                <textarea
                  className="w-full h-64 rounded-lg p-4 text-sm placeholder-gray-400 outline-none resize-none font-mono"
                  style={{ background: LI_BG, border: `1px solid ${LI_BORDER}`, color: LI_TEXT }}
                  placeholder={t('training.player.notesPlaceholder')}
                  value={noteVal}
                  onChange={e => {
                    setNoteVal(e.target.value);
                    saveNote(activeLesson.id, e.target.value);
                  }}
                  onFocus={e => e.target.style.borderColor = LI_BLUE}
                  onBlur={e => e.target.style.borderColor = LI_BORDER}
                />
                <p className="text-[10px] mt-1.5" style={{ color: LI_MUTED }}>{t('training.player.notesAutoSaved')}</p>
              </div>
            )}

            {contentTab === 'transcript' && (
              <div>
                <input
                  className="w-full rounded-lg px-3 py-2 text-xs outline-none mb-4"
                  style={{ background: LI_BG, border: `1px solid ${LI_BORDER}`, color: LI_TEXT }}
                  placeholder={t('training.player.searchTranscript')}
                  value={transcriptSearch}
                  onChange={e => setTranscriptSearch(e.target.value)}
                  onFocus={e => e.target.style.borderColor = LI_BLUE}
                  onBlur={e => e.target.style.borderColor = LI_BORDER}
                />
                {filteredParas.length > 0 ? (
                  <div className="flex flex-col gap-3">
                    {filteredParas.map((para, i) => (
                      <p key={i} className="text-sm leading-relaxed pl-3 transition-all"
                        style={{ color: LI_TEXT, borderLeft: `2px solid ${LI_BORDER}` }}>
                        {para}
                      </p>
                    ))}
                  </div>
                ) : (
                  <p className="text-sm" style={{ color: LI_MUTED }}>{t('training.player.noTranscriptResults', { query: transcriptSearch })}</p>
                )}
              </div>
            )}

            {contentTab === 'discuss' && (
              <div>
                <p className="text-xs mb-4" style={{ color: LI_MUTED }}>{t('training.discuss.intro')}</p>
                <div className="mb-5">
                  <textarea
                    className="w-full h-20 rounded-xl p-3 text-sm outline-none resize-none"
                    style={{ background: LI_BG, border: `1px solid ${LI_BORDER}`, color: LI_TEXT }}
                    placeholder={t('training.discuss.placeholder')}
                    value={discussInput}
                    onChange={e => setDiscussInput(e.target.value)}
                    onFocus={e => e.target.style.borderColor = LI_BLUE}
                    onBlur={e => e.target.style.borderColor = LI_BORDER}
                  />
                  <button
                    onClick={async () => {
                      await postDiscussion(activeLesson.id, discussInput);
                      setDiscussInput('');
                    }}
                    disabled={!discussInput.trim()}
                    className="mt-2 text-xs font-semibold px-4 py-2 rounded-full disabled:opacity-40 transition-colors text-white"
                    style={{ background: LI_BLUE }}
                    onMouseOver={e => e.currentTarget.style.background = '#004182'}
                    onMouseOut={e => e.currentTarget.style.background = LI_BLUE}>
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
                        <div key={d.id} className="rounded-lg p-4" style={{ background: LI_BG, border: `1px solid ${LI_BORDER}` }}>
                          <div className="flex items-center gap-2 mb-2">
                            <div className="w-7 h-7 rounded-full flex items-center justify-center text-xs font-bold flex-shrink-0 text-white" style={{ background: LI_BLUE }}>
                              {dName[0]?.toUpperCase() || '?'}
                            </div>
                            <div className="flex-1 min-w-0">
                              <span className="text-xs font-semibold" style={{ color: LI_TEXT }}>{dName}</span>
                              {dRole && <span className="text-[10px] ml-2" style={{ color: LI_MUTED }}>{dRole}</span>}
                            </div>
                            {dDate && <span className="text-[10px] flex-shrink-0" style={{ color: LI_MUTED }}>{dDate}</span>}
                          </div>
                          <p className="text-xs leading-relaxed" style={{ color: LI_TEXT }}>{d.content}</p>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <p className="text-sm text-center py-8" style={{ color: LI_MUTED }}>{t('training.discuss.empty')}</p>
                )}
              </div>
            )}

            {/* Reviews section — only when reviews exist */}
            {contentTab === 'overview' && reviews.length > 0 && (
              <div className="mt-8 pt-6" style={{ borderTop: `1px solid ${LI_BORDER}` }}>
                <div className="flex items-center gap-3 mb-5">
                  <h3 className="font-semibold text-sm" style={{ color: LI_TEXT }}>{t('training.player.learnerReviews')}</h3>
                  {avgStars && (
                    <div className="flex items-center gap-1.5">
                      <span className="font-semibold text-sm" style={{ color: LI_BLUE }}>{avgStars}</span>
                      <StarRow stars={Math.round(Number(avgStars))} />
                      <span className="text-xs" style={{ color: LI_MUTED }}>({reviews.length})</span>
                    </div>
                  )}
                </div>
                <div className="flex flex-col gap-4">
                  {reviews.map(r => {
                    const rName = r.user_profiles_extended?.display_name || t('training.discuss.anonymous');
                    const rRole = r.user_profiles_extended?.role || '';
                    const rDate = r.created_at ? new Date(r.created_at).toLocaleDateString('en-GB', { month: 'short', year: 'numeric' }) : '';
                    return (
                      <div key={r.id} className="rounded-lg p-4" style={{ background: LI_BG, border: `1px solid ${LI_BORDER}` }}>
                        <div className="flex items-center gap-3 mb-2">
                          <div className="w-8 h-8 rounded-full flex items-center justify-center text-xs font-bold flex-shrink-0 text-white" style={{ background: LI_BLUE }}>
                            {rName[0]?.toUpperCase() || '?'}
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className="text-xs font-semibold truncate" style={{ color: LI_TEXT }}>{rName}</p>
                            {rRole && <p className="text-[10px]" style={{ color: LI_MUTED }}>{rRole}</p>}
                          </div>
                          <div className="flex items-center gap-2 flex-shrink-0">
                            <StarRow stars={r.stars || 0} size={12} />
                            {rDate && <span className="text-[10px]" style={{ color: LI_MUTED }}>{rDate}</span>}
                          </div>
                        </div>
                        {r.review_text && (
                          <p className="text-xs leading-relaxed" style={{ color: LI_MUTED }}>{r.review_text}</p>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          {/* Nav buttons */}
          <div className="xlt-nav-bar px-5 pb-5 flex items-center justify-between gap-3 flex-shrink-0 pt-4" style={{ borderTop: `1px solid ${LI_BORDER}` }}>
            <button
              onClick={prevLesson}
              disabled={curIdx === 0 && !activeCourse}
              className="flex items-center gap-1.5 text-xs disabled:opacity-30 transition-colors px-3 py-2 rounded"
              style={{ color: LI_MUTED, background: 'transparent' }}
              onMouseOver={e => { e.currentTarget.style.background = LI_HOVER; e.currentTarget.style.color = LI_TEXT; }}
              onMouseOut={e => { e.currentTarget.style.background = 'transparent'; e.currentTarget.style.color = LI_MUTED; }}>
              <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 5l-5 5 5 5"/></svg>
              <span className="xlt-nav-label">{t('training.player.previous')}</span>
            </button>
            <span className="text-[10px]" style={{ color: LI_MUTED }}>{t('training.player.lessonOf', { current: curIdx + 1, total: cl.length })}</span>
            <button
              onClick={nextLesson}
              className="flex items-center gap-1.5 text-xs font-semibold px-4 py-2 rounded-full text-white transition-all"
              style={{ background: LI_BLUE }}
              onMouseOver={e => e.currentTarget.style.background = OCHA_DARK}
              onMouseOut={e => e.currentTarget.style.background = LI_BLUE}>
              <span className="xlt-nav-label">{curIdx < cl.length - 1 ? t('training.player.next') : t('training.player.completeAndContinue')}</span>
              <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2"><path d="M8 5l5 5-5 5"/></svg>
            </button>
          </div>
        </div>

        {/* ── RIGHT INFO PANEL ── */}
        <div className="xlt-info-panel p-4 flex flex-col gap-5" style={{ background: 'rgba(10,16,32,0.90)', backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px)', borderLeft: `1px solid ${GLASS_BORDER}` }}>
          {/* Key Takeaways */}
          {takeaways.length > 0 && (
            <div>
              <p className="text-[10px] font-bold uppercase tracking-wider mb-3" style={{ color: LI_MUTED }}>{t('training.player.keyTakeaways')}</p>
              <div className="flex flex-col gap-2">
                {takeaways.map((t, i) => (
                  <div key={i} className="flex gap-2 items-start">
                    <span className="mt-0.5 w-4 h-4 rounded-full text-[9px] flex items-center justify-center font-bold flex-shrink-0 text-white" style={{ background: LI_BLUE }}>{i + 1}</span>
                    <p className="text-xs leading-relaxed" style={{ color: LI_TEXT }}>{t}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Quick nav within course */}
          {activeCourse && (
            <div>
              <p className="text-[10px] font-bold uppercase tracking-wider mb-3" style={{ color: LI_MUTED }}>{t('training.player.inThisCourse')}</p>
              <div className="flex flex-col gap-1">
                {cl.map((l, li) => (
                  <button key={l.id}
                    onClick={() => openLesson(l.id)}
                    className="flex items-center gap-2 px-2 py-1.5 rounded text-left transition-all w-full"
                    style={{ background: l.id === activeLessonId ? LI_HOVER : 'transparent', borderLeft: l.id === activeLessonId ? `3px solid ${LI_BLUE}` : '3px solid transparent', color: l.id === activeLessonId ? LI_BLUE : LI_TEXT }}
                    onMouseOver={e => { if (l.id !== activeLessonId) e.currentTarget.style.background = LI_HOVER; }}
                    onMouseOut={e => { if (l.id !== activeLessonId) e.currentTarget.style.background = 'transparent'; }}>
                    <div className="w-4 h-4 rounded-full border flex-shrink-0 flex items-center justify-center text-[9px]"
                      style={progress.has(l.id) ? { background: '#16a34a', borderColor: '#22c55e', color: 'white' } : { borderColor: LI_BORDER, color: LI_MUTED }}>
                      {progress.has(l.id) ? '✓' : li + 1}
                    </div>
                    <span className="text-[11px] leading-snug truncate flex-1">{l.title}</span>
                    {l.duration && <span className="text-[9px] flex-shrink-0" style={{ color: LI_MUTED }}>{l.duration}</span>}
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
              <div className="pt-4" style={{ borderTop: `1px solid ${LI_BORDER}` }}>
                <p className="text-[10px] font-bold uppercase tracking-wider mb-3" style={{ color: LI_MUTED }}>{t('training.player.instructor')}</p>
                <div className="flex items-start gap-3">
                  {inst.avatar_url ? (
                    <img src={inst.avatar_url} alt={inst.name} className="w-10 h-10 rounded-full object-cover flex-shrink-0" />
                  ) : (
                    <div className="w-10 h-10 rounded-full flex items-center justify-center flex-shrink-0" style={{ background: `${LI_BLUE}15` }}>
                      <User className="w-5 h-5" style={{ color: LI_BLUE }} />
                    </div>
                  )}
                  <div className="flex-1 min-w-0">
                    <p className="text-xs font-bold" style={{ color: LI_TEXT }}>{inst.name}</p>
                    {inst.title && <p className="text-[10px] mt-0.5" style={{ color: LI_MUTED }}>{inst.title}</p>}
                    {inst.bio && <p className="text-[11px] mt-2 leading-relaxed line-clamp-4" style={{ color: LI_TEXT }}>{inst.bio}</p>}
                  </div>
                </div>
              </div>
            );
          })()}

          {/* Ask a question */}
          <div>
            <p className="text-[10px] font-bold uppercase tracking-wider mb-2" style={{ color: LI_MUTED }}>{t('training.player.askQuestion')}</p>
            <textarea
              className="w-full h-20 rounded-xl p-3 text-xs outline-none resize-none"
              style={{ background: LI_BG, border: `1px solid ${LI_BORDER}`, color: LI_TEXT }}
              placeholder={t('training.player.askPlaceholder')}
              value={askText}
              onChange={e => setAskText(e.target.value)}
              onFocus={e => e.target.style.borderColor = LI_BLUE}
              onBlur={e => e.target.style.borderColor = LI_BORDER}
            />
            <button
              onClick={() => { setAskText(''); }}
              className="mt-2 w-full text-xs rounded py-2 font-medium transition-all"
              style={{ background: LI_BG, border: `1px solid ${LI_BORDER}`, color: LI_MUTED }}
              onMouseOver={e => { e.currentTarget.style.borderColor = LI_BLUE; e.currentTarget.style.color = LI_BLUE; }}
              onMouseOut={e => { e.currentTarget.style.borderColor = LI_BORDER; e.currentTarget.style.color = LI_MUTED; }}>
              {t('training.player.submitQuestion')}
            </button>
          </div>
        </div>
      </div>
    );
  };

  /* ══════════════════════════════════════
     SESSION HUB — full page replace (LinkedIn style)
  ═══════════════════════════════════════ */
  const SessionHub = () => {
    const s = selectedSession;
    if (!s) return null;

    const zoomUrl = s.zoom_url || (s.zoom_meeting_id ? `https://zoom.us/j/${s.zoom_meeting_id}` : null);

    const DOC_ICONS = { slides: '🖥️', exercise: '✏️', template: '📄', reference: '📚', document: '📎' };

    const [expandedSecs, setExpandedSecs] = useState({});

    const hubTabs = [
      { id: 'overview',   label: 'Aperçu',           icon: '📋' },
      { id: 'sections',   label: 'Modules',           icon: '🎬' },
      { id: 'exercises',  label: 'Exercices',         icon: '✏️' },
      { id: 'assessment', label: 'Évaluation',        icon: '📊' },
      { id: 'join',       label: 'Rejoindre',         icon: '📹' },
      { id: 'chat',       label: 'Chat',              icon: '💬' },
      { id: 'resources',  label: 'Ressources',        icon: '📁' },
      { id: 'groups',     label: 'Groupes',           icon: '👥' },
      ...(s.status === 'recorded' ? [{ id: 'recording', label: 'Enregistrement', icon: '▶️' }] : []),
    ];

    const defaultTab = s.is_live ? 'join' : s.status === 'recorded' ? 'recording' : 'overview';
    const [hubTab, setHubTab] = useState(defaultTab);
    const groups = s.breakout_rooms || [];

    const scheduledDate = s.scheduled_at
      ? new Date(s.scheduled_at).toLocaleString('fr-FR', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'Africa/Lubumbashi' })
      : null;

    return (
      <div className="flex flex-col flex-1 min-h-0" style={{ background: LI_BG }}>
        {/* ── LinkedIn-style course hero banner ── */}
        <div className="flex-shrink-0" style={{ background: 'linear-gradient(135deg, rgba(0,46,110,0.95) 0%, rgba(0,73,135,0.92) 100%)', backdropFilter: 'blur(8px)', color: 'white' }}>
          <div className="max-w-5xl mx-auto px-6 py-8">
            <button onClick={() => setSelectedSession(null)}
              className="flex items-center gap-1.5 text-sm mb-5 opacity-80 hover:opacity-100 transition-opacity">
              <ArrowLeft size={16} />
              {i18n.language === 'fr' ? 'Retour' : 'Back'}
            </button>
            <div className="flex flex-col md:flex-row md:items-start gap-6">
              <div className="flex-1">
                {s.is_live && (
                  <span className="inline-flex items-center gap-1.5 text-xs font-bold px-2.5 py-1 rounded-full mb-3" style={{ background: '#dc2626', color: 'white' }}>
                    <span className="w-1.5 h-1.5 rounded-full bg-white animate-pulse" />
                    EN DIRECT
                  </span>
                )}
                {s.status === 'upcoming' && !s.is_live && (
                  <span className="inline-flex items-center gap-1 text-xs font-semibold px-2.5 py-1 rounded-full mb-3" style={{ background: 'rgba(255,255,255,0.15)', color: 'white' }}>
                    📅 À venir
                  </span>
                )}
                {s.status === 'recorded' && (
                  <span className="inline-flex items-center gap-1 text-xs font-semibold px-2.5 py-1 rounded-full mb-3" style={{ background: 'rgba(255,255,255,0.15)', color: 'white' }}>
                    ▶ Enregistré
                  </span>
                )}
                <h1 className="text-xl md:text-2xl font-semibold mb-2">{s.title}</h1>
                {s.host && <p className="text-base opacity-80 mb-1">{s.host}</p>}
                {scheduledDate && (
                  <p className="text-sm opacity-70 capitalize">{scheduledDate} · CAT</p>
                )}
              </div>
              <div className="flex-shrink-0">
                {s.is_live && zoomUrl && (
                  <a href={zoomUrl} target="_blank" rel="noreferrer"
                    className="flex items-center justify-center gap-2 font-semibold px-7 py-2.5 rounded-full text-white text-sm transition-all"
                    style={{ background: '#dc2626' }}
                    onMouseOver={e => e.currentTarget.style.background = '#b91c1c'}
                    onMouseOut={e => e.currentTarget.style.background = '#dc2626'}>
                    <Video className="w-5 h-5" />
                    Rejoindre maintenant
                  </a>
                )}
                {s.status === 'upcoming' && !s.is_live && zoomUrl && (
                  <a href={zoomUrl} target="_blank" rel="noreferrer"
                    className="flex items-center justify-center gap-2 font-semibold px-7 py-2.5 rounded-full text-white text-sm transition-all"
                    style={{ background: LI_BLUE }}
                    onMouseOver={e => e.currentTarget.style.background = '#004182'}
                    onMouseOut={e => e.currentTarget.style.background = LI_BLUE}>
                    <Video className="w-5 h-5" />
                    Rejoindre via Zoom
                  </a>
                )}
                {s.status === 'recorded' && (
                  <button
                    onClick={() => setHubTab('recording')}
                    className="flex items-center justify-center gap-2 font-semibold px-7 py-2.5 rounded-full text-white text-sm transition-all"
                    style={{ background: '#16a34a', color: 'white' }}
                    onMouseOver={e => e.currentTarget.style.background = '#15803d'}
                    onMouseOut={e => e.currentTarget.style.background = '#16a34a'}>
                    <Film className="w-5 h-5" />
                    Regarder l'enregistrement
                  </button>
                )}
                {s.status === 'upcoming' && !s.is_live && userId && (
                  <button onClick={() => requestReminder(s.id)}
                    disabled={reminderDone[s.id]}
                    className="mt-2 flex items-center justify-center gap-2 text-sm font-semibold px-6 py-2 rounded-full w-full transition-all"
                    style={reminderDone[s.id]
                      ? { background: 'rgba(255,255,255,0.15)', color: 'white' }
                      : { background: 'rgba(255,255,255,0.1)', color: 'white', border: '1px solid rgba(255,255,255,0.3)' }}>
                    {reminderDone[s.id] ? '✓ Rappel activé' : '⏰ Me rappeler'}
                  </button>
                )}
                {s.presentation_url && (
                  <a href={s.presentation_url} target="_blank" rel="noreferrer"
                    className="mt-2 flex items-center justify-center gap-2 text-sm font-semibold px-6 py-2 rounded-full w-full transition-all"
                    style={{ background: 'rgba(255,255,255,0.1)', color: 'white', border: '1px solid rgba(255,255,255,0.3)' }}
                    onMouseOver={e => e.currentTarget.style.background = 'rgba(255,255,255,0.2)'}
                    onMouseOut={e => e.currentTarget.style.background = 'rgba(255,255,255,0.1)'}>
                    <FileDown className="w-4 h-4" />
                    Télécharger la présentation
                  </a>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* ── tabs ── */}
        <div className="flex overflow-x-auto flex-shrink-0" style={{ background: 'rgba(10,16,32,0.92)', backdropFilter: 'blur(16px)', borderBottom: `1px solid ${GLASS_BORDER}`, scrollbarWidth: 'none' }}>
          <div className="max-w-5xl mx-auto w-full flex px-6">
            {hubTabs.map(t => (
              <button key={t.id} onClick={() => setHubTab(t.id)}
                className="flex items-center gap-1.5 px-4 py-3 text-sm font-semibold whitespace-nowrap border-b-2 transition-all"
                style={{ borderBottomColor: hubTab === t.id ? LI_BLUE : 'transparent', color: hubTab === t.id ? LI_BLUE : LI_MUTED }}>
                <span>{t.icon}</span>{t.label}
              </button>
            ))}
          </div>
        </div>

        {/* ── content ── */}
        <div className="flex-1 overflow-y-auto">

          {/* APERÇU */}
          {hubTab === 'overview' && (
            <div className="max-w-5xl mx-auto">

              {/* ── BIG VIDEO PLAYER (LinkedIn-style) ── */}
              {(s.stream_url || s.recording_url) ? (
                <div className="w-full overflow-hidden" style={{ background: '#000', borderBottom: '1px solid rgba(255,255,255,0.08)' }}>
                  <div style={{ position: 'relative', paddingTop: '56.25%' }}>
                    {s.is_live && s.stream_url ? (
                      isDirectVideo(s.stream_url)
                        ? <video src={s.stream_url} controls autoPlay className="absolute inset-0 w-full h-full" />
                        : <iframe src={getVideoEmbed(s.stream_url)} title={s.title} className="absolute inset-0 w-full h-full" allow="autoplay; fullscreen; picture-in-picture" allowFullScreen style={{ border: 'none' }} />
                    ) : s.recording_url ? (
                      isDirectVideo(s.recording_url)
                        ? <video src={s.recording_url} controls className="absolute inset-0 w-full h-full" />
                        : <iframe src={getVideoEmbed(s.recording_url)} title={s.title} className="absolute inset-0 w-full h-full" allow="autoplay; fullscreen; picture-in-picture" allowFullScreen style={{ border: 'none' }} />
                    ) : null}
                    {s.is_live && (
                      <div className="absolute top-4 left-4 flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-bold" style={{ background: '#dc2626', color: 'white', zIndex: 10 }}>
                        <span className="w-1.5 h-1.5 rounded-full bg-white animate-pulse" /> EN DIRECT
                      </div>
                    )}
                  </div>
                  {/* Under-player bar */}
                  <div className="flex items-center justify-between px-5 py-3" style={{ background: 'rgba(10,16,32,0.95)' }}>
                    <div>
                      <p className="text-sm font-semibold text-white">{s.title}</p>
                      {s.host && <p className="text-xs" style={{ color: LI_MUTED }}>{s.host}</p>}
                    </div>
                    <div className="flex items-center gap-3">
                      {s.participants_count > 0 && (
                        <span className="text-xs flex items-center gap-1" style={{ color: LI_MUTED }}>
                          <Users size={12} /> {s.participants_count}
                        </span>
                      )}
                      {s.is_live && zoomUrl && (
                        <a href={zoomUrl} target="_blank" rel="noreferrer"
                          className="flex items-center gap-1.5 px-4 py-1.5 rounded-full text-xs font-bold text-white"
                          style={{ background: '#dc2626' }}>
                          <Video size={12} /> Rejoindre Zoom
                        </a>
                      )}
                    </div>
                  </div>
                </div>
              ) : s.is_live && zoomUrl ? (
                /* Live but no stream URL — big Zoom join box */
                <div className="w-full flex flex-col items-center justify-center py-20" style={{ background: 'linear-gradient(135deg, rgba(220,38,38,0.15), rgba(0,0,0,0.6))', borderBottom: '1px solid rgba(220,38,38,0.3)' }}>
                  <span className="w-4 h-4 rounded-full bg-red-500 animate-pulse mb-5" />
                  <p className="text-white font-black text-2xl mb-1">En direct maintenant</p>
                  {s.participants_count > 0 && <p className="text-sm mb-6" style={{ color: LI_MUTED }}>{s.participants_count} participants connectés</p>}
                  <a href={zoomUrl} target="_blank" rel="noreferrer"
                    className="flex items-center gap-2 px-8 py-3.5 rounded-full font-bold text-white text-base"
                    style={{ background: '#dc2626', boxShadow: '0 0 32px rgba(220,38,38,0.4)' }}>
                    <Video size={18} /> Rejoindre la session en direct
                  </a>
                </div>
              ) : s.status === 'upcoming' ? (
                /* Upcoming placeholder */
                <div className="w-full flex flex-col items-center justify-center py-20" style={{ background: 'linear-gradient(135deg, rgba(0,46,110,0.4), rgba(0,0,0,0.5))', borderBottom: '1px solid rgba(0,158,219,0.2)' }}>
                  <span className="text-6xl mb-5">📅</span>
                  <p className="text-white font-black text-xl mb-2">Session à venir</p>
                  {scheduledDate && <p className="text-base capitalize font-semibold mb-6" style={{ color: LI_BLUE }}>{scheduledDate} · CAT</p>}
                  {userId && (
                    <button onClick={() => requestReminder(s.id)} disabled={reminderDone[s.id]}
                      className="flex items-center gap-2 px-7 py-3 rounded-full font-bold text-sm transition-all"
                      style={reminderDone[s.id]
                        ? { background: 'rgba(22,163,74,0.2)', color: '#4ade80', border: '1px solid rgba(22,163,74,0.4)' }
                        : { background: 'rgba(0,158,219,0.15)', color: LI_BLUE, border: `1px solid ${LI_BLUE}40` }}>
                      {reminderDone[s.id] ? '✓ Rappel activé' : '⏰ Me rappeler'}
                    </button>
                  )}
                </div>
              ) : null}

              <div className="p-5">
              <div className="flex flex-col lg:flex-row gap-6">
                {/* Left column */}
                <div className="flex-1">

              {/* ── UPCOMING reminder (only shown when no video placeholder above) ── */}
              {s.status === 'upcoming' && !s.is_live && (s.stream_url || s.recording_url) && userId && (
                <div className="mb-5 rounded-lg overflow-hidden" style={{ background: `${LI_BLUE}08`, border: `1px solid ${LI_BLUE}30` }}>
                  <div className="px-4 py-4">
                    {scheduledDate && (
                      <div className="flex items-center gap-3 mb-3">
                        <span className="text-2xl">📅</span>
                        <div>
                          <p className="font-bold text-sm capitalize" style={{ color: LI_BLUE }}>{scheduledDate}</p>
                          <p className="text-xs" style={{ color: LI_MUTED }}>Heure Bukavu / Goma (CAT)</p>
                        </div>
                      </div>
                    )}
                    {userId && (
                      <button onClick={() => requestReminder(s.id)}
                        disabled={reminderDone[s.id]}
                        className="w-full text-sm py-3 rounded font-bold transition-all"
                        style={reminderDone[s.id]
                          ? { background: 'rgba(22,163,74,0.1)', color: '#4ade80', border: '1px solid rgba(22,163,74,0.35)' }
                          : { background: 'transparent', color: LI_BLUE, border: `1px solid ${LI_BLUE}` }}>
                        {reminderDone[s.id] ? '✓ Rappel activé' : '⏰ Recevoir un rappel automatique'}
                      </button>
                    )}
                  </div>
                </div>
              )}

              {s.description && (
                <p className="text-sm leading-relaxed mb-5" style={{ color: LI_TEXT }}>{s.description}</p>
              )}
              {s.host && (
                <div className="flex items-center gap-3 p-3 rounded-xl mb-5" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
                  <div className="w-9 h-9 rounded-full flex items-center justify-center font-bold text-sm text-white"
                    style={{ background: LI_BLUE }}>
                    {s.host.split(' ').map(w => w[0]).slice(0, 2).join('')}
                  </div>
                  <div>
                    <p className="text-sm font-semibold" style={{ color: LI_TEXT }}>{s.host}</p>
                    <p className="text-xs" style={{ color: LI_MUTED }}>Formateur</p>
                  </div>
                </div>
              )}
                </div>

                {/* Right column — meeting details */}
                <div className="lg:w-72 flex-shrink-0">
                  <div className="rounded-lg p-5" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
                    <p className="text-xs font-bold uppercase tracking-wide mb-4" style={{ color: LI_MUTED }}>Détails de la réunion</p>
                    {s.zoom_meeting_id && (
                      <div className="mb-3">
                        <p className="text-xs mb-1" style={{ color: LI_MUTED }}>ID Zoom</p>
                        <p className="font-mono font-bold text-sm" style={{ color: LI_TEXT }}>
                          {String(s.zoom_meeting_id).replace(/(\d{3})(\d{4})(\d{4})/, '$1 $2 $3')}
                        </p>
                      </div>
                    )}
                    {scheduledDate && (
                      <div className="mb-3" style={{ borderTop: `1px solid ${LI_BORDER}`, paddingTop: 12, marginTop: 4 }}>
                        <p className="text-xs mb-1" style={{ color: LI_MUTED }}>Date</p>
                        <p className="text-sm capitalize" style={{ color: LI_TEXT }}>{scheduledDate}</p>
                      </div>
                    )}
                    {s.participants_count > 0 && (
                      <div className="mb-3" style={{ borderTop: `1px solid ${LI_BORDER}`, paddingTop: 12, marginTop: 4 }}>
                        <p className="text-xs mb-1" style={{ color: LI_MUTED }}>Participants</p>
                        <p className="text-sm" style={{ color: LI_TEXT }}>👥 {s.participants_count}</p>
                      </div>
                    )}
                  </div>
                </div>
              </div>
              </div>
            </div>
          )}

          {/* REJOINDRE */}
          {hubTab === 'join' && (
            <div className="p-5 max-w-xl mx-auto">
              {s.is_live ? (
                <div className="mb-5 p-4 rounded-xl flex items-center gap-3" style={{ background: 'rgba(220,38,38,0.12)', border: '1px solid rgba(220,38,38,0.4)' }}>
                  <span className="w-3 h-3 rounded-full bg-red-500 animate-pulse flex-shrink-0" />
                  <div>
                    <p className="font-semibold text-sm" style={{ color: '#dc2626' }}>Session en direct maintenant</p>
                    <p className="text-xs" style={{ color: LI_MUTED }}>{s.participants_count > 0 ? `${s.participants_count} participants` : 'Rejoignez maintenant'}</p>
                  </div>
                </div>
              ) : scheduledDate ? (
                <div className="mb-5 p-4 rounded-xl" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
                  <p className="font-semibold text-sm mb-1" style={{ color: LI_TEXT }}>Prochaine session</p>
                  <p className="text-sm capitalize" style={{ color: LI_BLUE }}>{scheduledDate}</p>
                </div>
              ) : null}

              {zoomUrl ? (
                <>
                  <a href={zoomUrl} target="_blank" rel="noreferrer"
                    className="flex items-center justify-center gap-2 w-full py-3 rounded-full font-semibold text-white text-sm transition-all mb-5"
                    style={{ background: s.is_live ? '#dc2626' : LI_BLUE }}>
                    <Video className="w-5 h-5" />
                    {s.is_live ? 'Rejoindre la session maintenant' : 'Rejoindre via Zoom'}
                  </a>
                  <div className="rounded-lg p-4 space-y-3" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
                    <p className="text-xs font-semibold uppercase tracking-wide" style={{ color: LI_MUTED }}>Détails de connexion</p>
                    {s.zoom_meeting_id && (
                      <div className="flex items-center justify-between">
                        <span className="text-xs" style={{ color: LI_MUTED }}>ID de réunion</span>
                        <span className="text-sm font-mono font-bold tracking-widest" style={{ color: LI_TEXT }}>
                          {String(s.zoom_meeting_id).replace(/(\d{3})(\d{4})(\d{4})/, '$1 $2 $3')}
                        </span>
                      </div>
                    )}
                    <div className="text-[11px] pt-1" style={{ color: LI_MUTED, borderTop: `1px solid ${LI_BORDER}` }}>
                      Ouvrez Zoom et entrez l'ID pour rejoindre directement
                    </div>
                  </div>
                </>
              ) : (
                <div className="text-center py-16" style={{ color: LI_MUTED }}>
                  <Video className="w-10 h-10 mx-auto mb-3 opacity-30" />
                  <p className="text-sm">Lien Zoom à venir</p>
                </div>
              )}
            </div>
          )}

          {/* CHAT */}
          {hubTab === 'chat' && (
            <div className="flex flex-col h-full" style={{ height: 'calc(100vh - 220px)', minHeight: 300 }}>
              <div className="flex-1 overflow-y-auto p-4 flex flex-col gap-2" style={{ background: LI_BG }}>
                {chatMessages.length === 0 && (
                  <p className="text-xs text-center mt-16" style={{ color: LI_MUTED }}>
                    {s.status === 'upcoming' ? 'Le chat s\'ouvrira lors de la session.' : 'Aucun message pour cette session.'}
                  </p>
                )}
                {chatMessages.map(m => (
                  <div key={m.id} className={`flex flex-col ${m.user_id === userId ? 'items-end' : 'items-start'}`}>
                    {m.type === 'question' && (
                      <span className="text-[9px] font-bold mb-0.5 px-1" style={{ color: LI_BLUE }}>❓ Question</span>
                    )}
                    <div className="max-w-[80%] rounded-xl px-3 py-2 text-xs"
                      style={m.user_id === userId
                        ? { background: `${LI_BLUE}20`, color: LI_TEXT }
                        : { background: 'rgba(255,255,255,0.8)', color: LI_TEXT, border: `1px solid ${GLASS_BORDER}` }}>
                      {m.user_id !== userId && <p className="text-[9px] font-bold mb-0.5" style={{ color: LI_BLUE }}>{m.display_name}</p>}
                      {m.content}
                    </div>
                  </div>
                ))}
                <div ref={chatBottomRef} />
              </div>
              {userId && (
                <div className="p-3 flex gap-2 flex-shrink-0" style={{ borderTop: `1px solid ${GLASS_BORDER}`, background: 'rgba(10,16,32,0.92)' }}>
                  <input
                    value={chatInput}
                    onChange={e => setChatInput(e.target.value)}
                    onKeyDown={e => e.key === 'Enter' && !e.shiftKey && sendChatMessage()}
                    placeholder="Votre message…"
                    className="flex-1 text-xs rounded-full px-4 py-2.5 outline-none"
                    style={{ background: LI_BG, border: `1px solid ${LI_BORDER}`, color: LI_TEXT }}
                  />
                  <button onClick={() => sendChatMessage('question')} title="Poser une question"
                    className="px-1 transition-colors text-sm" style={{ color: LI_BLUE }}>❓</button>
                  <button onClick={() => sendChatMessage()}
                    disabled={!chatInput.trim()}
                    className="disabled:opacity-30 rounded-full p-2 text-white transition-colors"
                    style={{ background: LI_BLUE }}>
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
                <div className="text-center py-16" style={{ color: LI_MUTED }}>
                  <FileText className="w-10 h-10 mx-auto mb-3 opacity-30" />
                  <p className="text-sm">Aucune ressource pour l'instant</p>
                  <p className="text-xs mt-1" style={{ color: LI_MUTED }}>Les slides, exercices et modèles apparaîtront ici</p>
                </div>
              ) : (
                <div className="space-y-3">
                  {['slides', 'exercise', 'document', 'template', 'reference'].map(type => {
                    const typeDocs = sessionDocs.filter(d => d.type === type);
                    if (!typeDocs.length) return null;
                    const labels = { slides: 'Présentations', exercise: 'Exercices', document: 'Documents', template: 'Modèles', reference: 'Références' };
                    return (
                      <div key={type}>
                        <p className="text-xs font-semibold uppercase tracking-wide mb-2" style={{ color: LI_MUTED }}>{labels[type]}</p>
                        {typeDocs.map(doc => (
                          <a key={doc.id} href={doc.url} target="_blank" rel="noreferrer"
                            className="flex items-center gap-3 p-3 rounded-xl transition-all mb-2"
                            style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}
                            onMouseOver={e => e.currentTarget.style.borderColor = LI_BLUE}
                            onMouseOut={e => e.currentTarget.style.borderColor = LI_BORDER}>
                            <span className="text-xl">{DOC_ICONS[doc.type] || '📎'}</span>
                            <div className="flex-1 min-w-0">
                              <p className="text-sm font-semibold truncate" style={{ color: LI_TEXT }}>{doc.title}</p>
                              {doc.description && <p className="text-xs truncate" style={{ color: LI_MUTED }}>{doc.description}</p>}
                            </div>
                            <FileDown className="w-4 h-4 flex-shrink-0" style={{ color: LI_MUTED }} />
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
                <div className="text-center py-16" style={{ color: LI_MUTED }}>
                  <Users className="w-10 h-10 mx-auto mb-3 opacity-30" />
                  <p className="text-sm">Groupes à configurer</p>
                </div>
              ) : (
                <div className="space-y-3">
                  <p className="text-xs mb-4" style={{ color: LI_MUTED }}>Sous-groupes de travail — sessions en salle de réunion séparée</p>
                  {groups.map((g, i) => (
                    <div key={i} className="rounded-lg overflow-hidden" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
                      <div className="flex items-center gap-3 px-4 py-3" style={{ background: LI_HOVER, borderBottom: `1px solid ${LI_BORDER}` }}>
                        <span className="w-6 h-6 rounded-full flex items-center justify-center text-xs font-bold text-white"
                          style={{ background: LI_BLUE }}>{i + 1}</span>
                        <p className="text-sm font-semibold flex-1 truncate" style={{ color: LI_TEXT }}>{g.name}</p>
                        <span className="text-[11px]" style={{ color: LI_MUTED }}>{g.members?.length || 0} membres</span>
                      </div>
                      {g.members?.length > 0 && (
                        <div className="p-3 flex flex-wrap gap-1.5">
                          {g.members.map((m, j) => (
                            <span key={j} className="text-[11px] rounded-full px-2.5 py-0.5" style={{ background: `${LI_BLUE}10`, color: LI_BLUE, border: `1px solid ${LI_BLUE}30` }}>{m}</span>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* MODULES / SECTIONS */}
          {hubTab === 'sections' && (
            <div className="p-5 max-w-3xl mx-auto">
              {sessionSections.length === 0 ? (
                <div className="text-center py-16" style={{ color: LI_MUTED }}>
                  <Monitor className="w-10 h-10 mx-auto mb-3 opacity-30" />
                  <p className="text-sm">Modules vidéo à venir</p>
                  <p className="text-xs mt-1">Les modules seront disponibles après la session</p>
                </div>
              ) : (
                <div className="space-y-4">
                  {sessionSections.map((sec, i) => {
                    const expanded = !!expandedSecs[sec.id];
                    return (
                      <div key={sec.id} className="rounded-xl overflow-hidden" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
                        <button onClick={() => setExpandedSecs(prev => ({ ...prev, [sec.id]: !prev[sec.id] }))} className="w-full flex items-center gap-3 px-4 py-3 text-left" style={{ borderBottom: expanded ? `1px solid ${LI_BORDER}` : 'none' }}>
                          <span className="w-7 h-7 rounded-full flex items-center justify-center text-xs font-bold text-white flex-shrink-0" style={{ background: LI_BLUE }}>{i + 1}</span>
                          <div className="flex-1 min-w-0">
                            <p className="text-sm font-semibold truncate" style={{ color: LI_TEXT }}>{sec.title}</p>
                            <p className="text-xs" style={{ color: LI_MUTED }}>{sec.duration_min} min</p>
                          </div>
                          {sec.video_url && <span className="text-xs px-2 py-0.5 rounded-full" style={{ background: `${LI_BLUE}20`, color: LI_BLUE }}>Vidéo</span>}
                          <span style={{ color: LI_MUTED, fontSize: 12 }}>{expanded ? '▲' : '▼'}</span>
                        </button>
                        {expanded && (
                          <div className="px-4 pb-4 pt-3">
                            {sec.content && <p className="text-sm leading-relaxed mb-4" style={{ color: LI_TEXT }}>{sec.content}</p>}
                            {sec.video_url && (
                              <div className="rounded-lg overflow-hidden aspect-video" style={{ background: '#000' }}>
                                {isDirectVideo(sec.video_url)
                                  ? <video src={sec.video_url} controls className="w-full h-full" />
                                  : <iframe src={getVideoEmbed(sec.video_url)} title={sec.title} className="w-full h-full" allow="autoplay; fullscreen" allowFullScreen style={{ border: 'none' }} />
                                }
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* EXERCICES */}
          {hubTab === 'exercises' && (
            <div className="p-5 max-w-2xl mx-auto">
              {exercises.length === 0 ? (
                <div className="text-center py-16" style={{ color: LI_MUTED }}>
                  <PenLine className="w-10 h-10 mx-auto mb-3 opacity-30" />
                  <p className="text-sm">Exercices à venir</p>
                </div>
              ) : (
                <div className="space-y-6">
                  {exercises.map(ex => {
                    const submitted = submittedExercises.has(ex.id);
                    const fields = ex.fields || [];
                    return (
                      <div key={ex.id} className="rounded-xl overflow-hidden" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
                        <div className="px-5 py-4" style={{ borderBottom: `1px solid ${LI_BORDER}`, background: `${LI_BLUE}08` }}>
                          <p className="font-semibold text-sm" style={{ color: LI_TEXT }}>{ex.title}</p>
                          {ex.description && <p className="text-xs mt-1" style={{ color: LI_MUTED }}>{ex.description}</p>}
                        </div>
                        <div className="p-5">
                          {ex.instructions && (
                            <p className="text-xs mb-4 leading-relaxed" style={{ color: LI_MUTED }}>{ex.instructions}</p>
                          )}
                          {submitted ? (
                            <div className="text-center py-6">
                              <span className="text-3xl">✅</span>
                              <p className="text-sm font-semibold mt-2" style={{ color: OCHA_GREEN }}>Exercice soumis avec succès</p>
                            </div>
                          ) : (
                            <div className="space-y-4">
                              {fields.map(f => (
                                <div key={f.key}>
                                  <label className="block text-xs font-semibold mb-1.5" style={{ color: LI_TEXT }}>
                                    {f.label}{f.required && <span style={{ color: OCHA_RED }}> *</span>}
                                  </label>
                                  {f.type === 'select' ? (
                                    <select
                                      value={exerciseAnswers[ex.id]?.[f.key] || ''}
                                      onChange={e => setExerciseAnswers(prev => ({ ...prev, [ex.id]: { ...prev[ex.id], [f.key]: e.target.value } }))}
                                      className="w-full text-xs rounded-lg px-3 py-2 outline-none"
                                      style={{ background: LI_BG, border: `1px solid ${LI_BORDER}`, color: LI_TEXT }}>
                                      <option value="">— Choisir —</option>
                                      {(f.options || []).map(o => <option key={o} value={o}>{o}</option>)}
                                    </select>
                                  ) : f.type === 'textarea' ? (
                                    <textarea
                                      rows={4}
                                      value={exerciseAnswers[ex.id]?.[f.key] || ''}
                                      onChange={e => setExerciseAnswers(prev => ({ ...prev, [ex.id]: { ...prev[ex.id], [f.key]: e.target.value } }))}
                                      placeholder={f.placeholder || ''}
                                      className="w-full text-xs rounded-lg px-3 py-2 outline-none resize-none"
                                      style={{ background: LI_BG, border: `1px solid ${LI_BORDER}`, color: LI_TEXT }} />
                                  ) : (
                                    <input
                                      type={f.type || 'text'}
                                      value={exerciseAnswers[ex.id]?.[f.key] || ''}
                                      onChange={e => setExerciseAnswers(prev => ({ ...prev, [ex.id]: { ...prev[ex.id], [f.key]: e.target.value } }))}
                                      placeholder={f.placeholder || ''}
                                      className="w-full text-xs rounded-lg px-3 py-2 outline-none"
                                      style={{ background: LI_BG, border: `1px solid ${LI_BORDER}`, color: LI_TEXT }} />
                                  )}
                                </div>
                              ))}
                              {userId && (
                                <button
                                  onClick={async () => {
                                    const { error } = await supabase.from('learning_exercise_submissions').insert({
                                      exercise_id: ex.id,
                                      user_id: userId,
                                      answers: exerciseAnswers[ex.id] || {},
                                    });
                                    if (!error) setSubmittedExercises(prev => new Set([...prev, ex.id]));
                                  }}
                                  className="w-full py-2.5 rounded-lg font-semibold text-sm text-white transition-all"
                                  style={{ background: LI_BLUE }}
                                  onMouseOver={e => e.currentTarget.style.background = '#004182'}
                                  onMouseOut={e => e.currentTarget.style.background = LI_BLUE}>
                                  Soumettre l'exercice
                                </button>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* ÉVALUATION */}
          {hubTab === 'assessment' && (
            <div className="p-5 max-w-xl mx-auto">
              {sessionQuiz.length === 0 ? (
                <div className="text-center py-16" style={{ color: LI_MUTED }}>
                  <ClipboardList className="w-10 h-10 mx-auto mb-3 opacity-30" />
                  <p className="text-sm">Questions d'évaluation à venir</p>
                </div>
              ) : sessionQuizDone ? (
                (() => {
                  const correct = sessionQuiz.filter(q => sessionQuizAnswers[q.id] === q.correct_answer).length;
                  const pct = Math.round((correct / sessionQuiz.length) * 100);
                  return (
                    <div className="text-center py-10">
                      <div className="w-24 h-24 rounded-full flex items-center justify-center mx-auto mb-4 text-2xl font-black"
                        style={{ background: pct >= 70 ? `${OCHA_GREEN}20` : `${OCHA_ORANGE}20`, color: pct >= 70 ? OCHA_GREEN : OCHA_ORANGE, border: `3px solid ${pct >= 70 ? OCHA_GREEN : OCHA_ORANGE}` }}>
                        {pct}%
                      </div>
                      <p className="font-bold text-lg mb-1" style={{ color: LI_TEXT }}>
                        {pct >= 70 ? 'Excellente maîtrise !' : 'Continuez à réviser'}
                      </p>
                      <p className="text-sm mb-6" style={{ color: LI_MUTED }}>{correct}/{sessionQuiz.length} bonnes réponses</p>
                      <div className="space-y-3 text-left mb-6">
                        {sessionQuiz.map((q, i) => {
                          const chosen = sessionQuizAnswers[q.id];
                          const ok = chosen === q.correct_answer;
                          return (
                            <div key={q.id} className="rounded-lg p-3" style={{ background: ok ? `${OCHA_GREEN}10` : `${OCHA_RED}10`, border: `1px solid ${ok ? OCHA_GREEN : OCHA_RED}30` }}>
                              <p className="text-xs font-semibold mb-1" style={{ color: ok ? OCHA_GREEN : OCHA_RED }}>{ok ? '✓' : '✗'} Q{i + 1}. {q.question}</p>
                              {!ok && <p className="text-xs" style={{ color: LI_MUTED }}>Bonne réponse : <span style={{ color: OCHA_GREEN }}>{q.correct_answer}</span></p>}
                              {q.explanation && <p className="text-xs mt-1 italic" style={{ color: LI_MUTED }}>{q.explanation}</p>}
                            </div>
                          );
                        })}
                      </div>
                      <button onClick={() => { setSessionQuizIdx(0); setSessionQuizAnswers({}); setSessionQuizDone(false); }}
                        className="px-6 py-2 rounded-full text-sm font-semibold text-white"
                        style={{ background: LI_BLUE }}>
                        Recommencer
                      </button>
                    </div>
                  );
                })()
              ) : (
                (() => {
                  const q = sessionQuiz[sessionQuizIdx];
                  const opts = [q.option_a, q.option_b, q.option_c, q.option_d].filter(Boolean);
                  const chosen = sessionQuizAnswers[q.id];
                  return (
                    <div>
                      <div className="flex items-center justify-between mb-6">
                        <p className="text-xs font-semibold uppercase tracking-wide" style={{ color: LI_MUTED }}>
                          Question {sessionQuizIdx + 1} / {sessionQuiz.length}
                        </p>
                        <div className="flex gap-1">
                          {sessionQuiz.map((_, i) => (
                            <span key={i} className="w-2 h-2 rounded-full" style={{ background: i === sessionQuizIdx ? LI_BLUE : i < sessionQuizIdx ? OCHA_GREEN : LI_BORDER }} />
                          ))}
                        </div>
                      </div>
                      <p className="text-base font-semibold mb-6 leading-snug" style={{ color: LI_TEXT }}>{q.question}</p>
                      <div className="space-y-3 mb-8">
                        {opts.map(opt => (
                          <button key={opt} onClick={() => setSessionQuizAnswers(prev => ({ ...prev, [q.id]: opt }))}
                            className="w-full text-left px-4 py-3 rounded-lg text-sm transition-all"
                            style={{
                              background: chosen === opt ? `${LI_BLUE}20` : GLASS_CARD,
                              border: `1px solid ${chosen === opt ? LI_BLUE : GLASS_BORDER}`,
                              color: LI_TEXT,
                              backdropFilter: 'blur(16px)',
                            }}>
                            {opt}
                          </button>
                        ))}
                      </div>
                      <button
                        disabled={!chosen}
                        onClick={() => {
                          if (sessionQuizIdx < sessionQuiz.length - 1) {
                            setSessionQuizIdx(i => i + 1);
                          } else {
                            setSessionQuizDone(true);
                          }
                        }}
                        className="w-full py-3 rounded-full font-semibold text-sm text-white disabled:opacity-30 transition-all"
                        style={{ background: LI_BLUE }}>
                        {sessionQuizIdx < sessionQuiz.length - 1 ? 'Question suivante' : 'Voir les résultats'}
                      </button>
                    </div>
                  );
                })()
              )}
            </div>
          )}

          {/* ENREGISTREMENT */}
          {hubTab === 'recording' && (
            <div className="p-5 max-w-2xl mx-auto">
              {s.recording_url ? (
                <div className="mb-5">
                  <div className="rounded-lg overflow-hidden aspect-video mb-4" style={{ background: '#000', border: `1px solid ${LI_BORDER}` }}>
                    {isDirectVideo(s.recording_url) ? (
                      <video src={s.recording_url} controls className="w-full h-full" />
                    ) : (
                      <iframe src={getVideoEmbed(s.recording_url)} title={s.title}
                        className="w-full h-full" allow="autoplay; fullscreen" allowFullScreen />
                    )}
                  </div>
                </div>
              ) : (
                <div className="text-center py-10 mb-5" style={{ color: LI_MUTED }}>
                  <Film className="w-10 h-10 mx-auto mb-3 opacity-30" />
                  <p className="text-sm">Enregistrement en cours de traitement</p>
                </div>
              )}
              {s.summary && (
                <div className="rounded-lg p-4 mb-4" style={{ background: `${LI_BLUE}08`, border: `1px solid ${LI_BLUE}30` }}>
                  <p className="font-bold text-xs mb-3 uppercase tracking-wide" style={{ color: LI_BLUE }}>📋 Résumé IA de la session</p>
                  <div className="text-sm leading-relaxed whitespace-pre-line" style={{ color: LI_TEXT }}>{s.summary}</div>
                </div>
              )}
              {s.transcript && (
                <details className="rounded-lg overflow-hidden" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
                  <summary className="px-4 py-3 text-xs font-semibold cursor-pointer select-none" style={{ color: LI_TEXT }}>
                    📝 Transcription complète
                  </summary>
                  <div className="px-4 pb-4 text-xs leading-relaxed whitespace-pre-line max-h-64 overflow-y-auto" style={{ color: LI_MUTED }}>
                    {s.transcript}
                  </div>
                </details>
              )}
              {s.participants_count > 0 && (
                <p className="text-xs mt-4" style={{ color: LI_MUTED }}>👥 {s.participants_count} participants à cette session</p>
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
      <div className="p-6 md:p-8 max-w-5xl">
        <h1 className="text-xl font-semibold mb-1" style={{ color: LI_TEXT }}>{t('training.live.title')}</h1>
        <p className="text-sm mb-6" style={{ color: LI_MUTED }}>{t('training.live.subtitle')}</p>

        {/* ── LIVE NOW ── */}
        {live.map(s => (
          <div key={s.id} className="mb-8 rounded-lg overflow-hidden" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: '1px solid rgba(220,38,38,0.4)', boxShadow: GLASS_SHADOW }}>
            {/* header */}
            <div className="flex items-center gap-3 px-4 py-3" style={{ background: 'rgba(220,38,38,0.12)', borderBottom: '1px solid rgba(220,38,38,0.4)' }}>
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
                <span className="text-xs font-bold tracking-widest uppercase" style={{ color: '#dc2626' }}>Live</span>
              </span>
              <button onClick={() => setSelectedSession(s)}
                className="font-bold text-sm flex-1 truncate text-left transition-colors" style={{ color: LI_TEXT }}
                onMouseOver={e => e.currentTarget.style.color = LI_BLUE}
                onMouseOut={e => e.currentTarget.style.color = LI_TEXT}>
                {s.title}
              </button>
              {s.participants_count > 0 && (
                <span className="flex items-center gap-1 text-[11px]" style={{ color: LI_MUTED }}>
                  <Users className="w-3 h-3" />{s.participants_count}
                </span>
              )}
            </div>

            {/* stream + chat */}
            <div className="flex flex-col lg:flex-row" style={{ minHeight: 420 }}>
              {/* video */}
              <div className="flex-1" style={{ background: '#000' }}>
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
                    <Radio className="w-10 h-10 animate-pulse" style={{ color: '#dc2626' }} />
                    <p className="text-white font-bold">Session en direct</p>
                    <p className="text-gray-400 text-sm">Rejoignez via Zoom pour participer</p>
                    <a href={s.zoom_url} target="_blank" rel="noreferrer"
                      className="text-white font-semibold px-6 py-2 rounded-full text-sm transition-colors"
                      style={{ background: '#dc2626' }}>
                      Ouvrir Zoom
                    </a>
                  </div>
                ) : (
                  <div className="flex items-center justify-center h-full p-8" style={{ color: '#555' }}>
                    <p className="text-sm">Flux en attente…</p>
                  </div>
                )}
              </div>

              {/* chat panel */}
              <div className="w-full lg:w-80 flex flex-col" style={{ borderTop: `1px solid ${LI_BORDER}` }}>
                <div className="px-3 py-2 flex items-center gap-2" style={{ borderBottom: `1px solid ${LI_BORDER}` }}>
                  <MessageSquare className="w-3.5 h-3.5" style={{ color: LI_BLUE }} />
                  <span className="text-xs font-bold" style={{ color: LI_TEXT }}>Chat en direct</span>
                  <span className="ml-auto text-[10px]" style={{ color: LI_MUTED }}>{chatMessages.filter(m => m.session_id === s.id).length} messages</span>
                </div>

                {/* messages */}
                <div className="flex-1 overflow-y-auto p-3 flex flex-col gap-2" style={{ maxHeight: 320, background: LI_BG }}>
                  {chatSession?.id !== s.id && (
                    <button
                      onClick={() => setChatSession(s)}
                      className="text-xs underline self-center mt-4" style={{ color: LI_BLUE }}>
                      Charger le chat
                    </button>
                  )}
                  {chatSession?.id === s.id && chatMessages.length === 0 && (
                    <p className="text-[11px] text-center mt-8" style={{ color: LI_MUTED }}>Soyez le premier à écrire…</p>
                  )}
                  {chatSession?.id === s.id && chatMessages.map(m => (
                    <div key={m.id} className={`flex flex-col ${m.user_id === userId ? 'items-end' : 'items-start'}`}>
                      {m.type === 'question' && (
                        <span className="text-[9px] font-bold mb-0.5 px-1" style={{ color: LI_BLUE }}>❓ Question</span>
                      )}
                      <div className="max-w-[85%] rounded-xl px-3 py-1.5 text-xs"
                        style={m.user_id === userId
                          ? { background: `${LI_BLUE}20`, color: LI_TEXT }
                          : { background: 'rgba(255,255,255,0.8)', color: LI_TEXT, border: `1px solid ${GLASS_BORDER}` }}>
                        {m.user_id !== userId && (
                          <p className="text-[9px] font-bold mb-0.5" style={{ color: LI_BLUE }}>{m.display_name}</p>
                        )}
                        {m.content}
                      </div>
                    </div>
                  ))}
                  <div ref={chatBottomRef} />
                </div>

                {/* input */}
                {chatSession?.id === s.id ? (
                  <div className="p-2 flex gap-2" style={{ borderTop: `1px solid ${GLASS_BORDER}`, background: 'rgba(10,16,32,0.92)' }}>
                    <input
                      value={chatInput}
                      onChange={e => setChatInput(e.target.value)}
                      onKeyDown={e => e.key === 'Enter' && !e.shiftKey && sendChatMessage()}
                      placeholder="Message…"
                      className="flex-1 text-xs rounded-full px-3 py-2 outline-none"
                      style={{ background: LI_BG, border: `1px solid ${LI_BORDER}`, color: LI_TEXT }}
                    />
                    <button
                      onClick={() => sendChatMessage('question')}
                      title="Poser une question"
                      className="transition-colors px-1" style={{ color: LI_BLUE }}>
                      ❓
                    </button>
                    <button
                      onClick={() => sendChatMessage()}
                      disabled={!chatInput.trim()}
                      className="disabled:opacity-30 rounded-full p-1.5 text-white transition-colors"
                      style={{ background: LI_BLUE }}>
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
              <p className="font-semibold text-sm" style={{ color: LI_TEXT }}>{embedTitle}</p>
              <button onClick={() => { setEmbedUrl(''); setEmbedTitle(''); }} className="text-xs transition-colors" style={{ color: LI_MUTED }}>{t('training.live.close')}</button>
            </div>
            <div className="rounded-lg overflow-hidden aspect-video" style={{ background: '#000', border: `1px solid ${LI_BORDER}` }}>
              <iframe src={embedUrl} title={embedTitle} className="w-full h-full" allow="camera; microphone; autoplay; fullscreen" />
            </div>
          </div>
        )}

        {sessions.length === 0 && (
          <div className="flex flex-col items-center justify-center gap-3 py-24" style={{ color: LI_MUTED }}>
            <Video className="w-10 h-10" style={{ color: `${OCHA_BLUE}50` }} />
            <p className="font-semibold" style={{ color: LI_TEXT }}>{t('training.live.noSessions')}</p>
            <p className="text-sm">{t('training.live.noSessionsSub')}</p>
          </div>
        )}

        {upcoming.length > 0 && (
          <div className="mb-8">
            <h2 className="text-sm font-semibold mb-3" style={{ color: LI_TEXT }}>{t('training.live.upcoming', { count: upcoming.length })}</h2>
            <div className="flex flex-col gap-3">
              {upcoming.map(s => {
                const dateStr = s.scheduled_at
                  ? new Date(s.scheduled_at).toLocaleString('fr-FR', { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZone: 'Africa/Lubumbashi' })
                  : null;
                return (
                  <button key={s.id} onClick={() => setSelectedSession(s)}
                    className="rounded-lg p-4 transition-all text-left w-full"
                    style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}
                    onMouseOver={e => { e.currentTarget.style.boxShadow = '0 8px 32px rgba(0,158,219,0.12), 0 2px 8px rgba(0,0,0,0.06)'; e.currentTarget.style.transform = 'translateY(-1px)'; }}
                    onMouseOut={e => { e.currentTarget.style.boxShadow = GLASS_SHADOW; e.currentTarget.style.transform = 'none'; }}>
                    <div className="flex items-start gap-4">
                      <div className="w-12 h-12 rounded-xl flex items-center justify-center flex-shrink-0" style={{ background: `${LI_BLUE}15` }}>
                        <Video className="w-6 h-6" style={{ color: LI_BLUE }} />
                      </div>
                      <div className="flex-1 min-w-0">
                        <p className="font-semibold text-sm mb-0.5" style={{ color: LI_TEXT }}>{s.title}</p>
                        {s.description && <p className="text-xs mb-2 line-clamp-2" style={{ color: LI_MUTED }}>{s.description}</p>}
                        <div className="flex flex-wrap gap-3 text-[11px]" style={{ color: LI_MUTED }}>
                          {s.host && <span>{s.host}</span>}
                          {dateStr && <span>📅 {dateStr} CAT</span>}
                          {reminderDone[s.id] && <span style={{ color: '#4ade80' }}>✓ Rappel activé</span>}
                        </div>
                      </div>
                      <div className="flex-shrink-0 flex flex-col items-end gap-2">
                        {(s.zoom_url || s.zoom_meeting_id) && (
                          <span className="text-[11px] font-semibold px-2.5 py-1 rounded-full" style={{ background: `${LI_BLUE}10`, color: LI_BLUE, border: `1px solid ${LI_BLUE}30` }}>
                            Zoom prêt
                          </span>
                        )}
                        <span className="text-[10px]" style={{ color: LI_MUTED }}>Ouvrir →</span>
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
            <h2 className="text-sm font-semibold mb-3" style={{ color: LI_TEXT }}>{t('training.live.recordings', { count: recorded.length })}</h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              {recorded.map(s => (
                <button key={s.id} onClick={() => setSelectedSession(s)}
                  className="rounded-lg overflow-hidden transition-all text-left"
                  style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}
                  onMouseOver={e => { e.currentTarget.style.boxShadow = '0 8px 32px rgba(0,158,219,0.12), 0 2px 8px rgba(0,0,0,0.06)'; e.currentTarget.style.transform = 'translateY(-2px)'; }}
                  onMouseOut={e => { e.currentTarget.style.boxShadow = GLASS_SHADOW; e.currentTarget.style.transform = 'none'; }}>
                  <div className="h-14 flex items-center justify-center" style={{ background: `${LI_BLUE}10` }}>
                    <Film className="w-6 h-6" style={{ color: LI_BLUE }} />
                  </div>
                  <div className="p-4">
                    <p className="font-semibold text-sm mb-1" style={{ color: LI_TEXT }}>{s.title}</p>
                    {s.description && <p className="text-[11px] mb-2 line-clamp-2" style={{ color: LI_MUTED }}>{s.description}</p>}
                    {s.participants_count > 0 && (
                      <p className="text-[10px] mb-2" style={{ color: LI_MUTED }}>👥 {s.participants_count} participant{s.participants_count > 1 ? 's' : ''}</p>
                    )}
                    <div className="flex items-center justify-between">
                      {s.host && <span className="text-[10px]" style={{ color: LI_MUTED }}>{s.host}</span>}
                      <span className="text-[11px] font-semibold px-2.5 py-1 rounded-full"
                        style={s.recording_url ? { background: `${LI_BLUE}10`, color: LI_BLUE, border: `1px solid ${LI_BLUE}30` } : { color: LI_MUTED }}>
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
        <div className="flex flex-col items-center justify-center gap-4 py-32" style={{ color: LI_MUTED }}>
          <ClipboardList className="w-10 h-10" style={{ color: `${OCHA_BLUE}50` }} />
          <p className="font-semibold" style={{ color: LI_TEXT }}>{t('training.quiz.noAssessment')}</p>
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
          <div className="w-20 h-20 rounded-full mx-auto mb-5 flex items-center justify-center" style={{ background: passed ? 'rgba(22,163,74,0.14)' : `${LI_BLUE}14` }}>
            {passed ? <Award className="w-10 h-10" style={{ color: '#4ade80' }} /> : <BookOpen className="w-10 h-10" style={{ color: LI_BLUE }} />}
          </div>
          <h2 className="text-2xl font-semibold mb-2" style={{ color: LI_TEXT }}>{passed ? t('training.quiz.congratulations') : t('training.quiz.keepStudying')}</h2>
          <p className="text-sm mb-6" style={{ color: LI_MUTED }}>
            {t('training.quiz.scoreResult', { score: quizScore, total, pct: Math.round(quizScore / total * 100) })}
            {passed ? ` ${t('training.quiz.passed')}` : ` ${t('training.quiz.needScore', { mark: passMark, total })}`}
          </p>
          <div className="flex flex-col gap-3">
            {passed && (
              <button
                onClick={() => surveyDone ? setShowCert(true) : setShowSurvey(true)}
                className="w-full font-semibold py-3 rounded-full text-white text-sm transition-all"
                style={{ background: LI_BLUE }}
                onMouseOver={e => e.currentTarget.style.background = '#004182'}
                onMouseOut={e => e.currentTarget.style.background = LI_BLUE}>
                {surveyDone ? t('training.quiz.getCertificate') : '📋 Compléter l\'évaluation finale'}
              </button>
            )}
            <button
              onClick={() => { setQuizIdx(0); setAnswers({}); setQuizDone(false); }}
              className="w-full font-semibold py-3 rounded text-sm transition-all"
              style={{ background: 'transparent', border: `1px solid ${LI_BORDER}`, color: LI_TEXT, borderRadius: 100 }}
              onMouseOver={e => { e.currentTarget.style.borderColor = LI_BLUE; e.currentTarget.style.color = LI_BLUE; }}
              onMouseOut={e => { e.currentTarget.style.borderColor = LI_BORDER; e.currentTarget.style.color = LI_TEXT; }}>
              {t('training.quiz.retry')}
            </button>
          </div>

          {/* Answer review */}
          <div className="mt-8 text-left">
            <h3 className="font-bold text-sm mb-4" style={{ color: LI_TEXT }}>{t('training.quiz.reviewAnswers')}</h3>
            <div className="flex flex-col gap-4">
              {quizQuestions.map((q, i) => {
                const userAns = answers[i];
                const correct = userAns === q.answer;
                const opts = Array.isArray(q.options) ? q.options : (typeof q.options === 'object' ? Object.values(q.options) : []);
                return (
                  <div key={q.id || i} className="rounded-lg p-4"
                    style={correct ? { background: 'rgba(22,163,74,0.1)', border: '1px solid rgba(22,163,74,0.35)' } : { background: 'rgba(220,38,38,0.08)', border: '1px solid rgba(220,38,38,0.3)' }}>
                    <p className="text-xs font-semibold mb-2" style={{ color: LI_TEXT }}>{i + 1}. {q.question}</p>
                    {opts.map((opt, oi) => (
                      <p key={oi} className="text-xs py-0.5"
                        style={{ color: oi === q.answer ? '#4ade80' : oi === userAns && !correct ? '#f87171' : LI_MUTED, fontWeight: oi === q.answer ? '600' : '400' }}>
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
      <div className="p-6 md:p-8 max-w-2xl mx-auto">
        {/* Progress header */}
        <div className="flex items-center justify-between mb-6">
          <div className="flex-1">
            <div className="flex items-center justify-between mb-1.5">
              <p className="text-xs font-medium" style={{ color: LI_MUTED }}>{t('training.quiz.question', { current: quizIdx + 1, total })}</p>
              <p className="text-xs" style={{ color: LI_MUTED }}>{t('training.quiz.pass', { mark: passMark, total })}</p>
            </div>
            <div className="w-full h-2 rounded-full overflow-hidden" style={{ background: 'rgba(0,158,219,0.12)' }}>
              <div className="h-full rounded-full transition-all duration-300" style={{ width: `${((quizIdx + 1) / total) * 100}%`, background: LI_BLUE }} />
            </div>
          </div>
        </div>

        <div className="rounded-lg p-6 mb-5" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
          <p className="font-semibold text-base leading-relaxed mb-6" style={{ color: LI_TEXT }}>{q.question}</p>
          <div className="flex flex-col gap-2.5">
            {opts.map((opt, oi) => {
              const selected = answers[quizIdx] === oi;
              return (
                <button key={oi}
                  onClick={() => setAnswers(prev => ({ ...prev, [quizIdx]: oi }))}
                  className="w-full text-left px-4 py-3 rounded-lg text-sm font-medium transition-all flex items-center gap-3"
                  style={selected
                    ? { background: `${LI_BLUE}12`, border: `1.5px solid ${LI_BLUE}`, color: LI_BLUE, boxShadow: `0 0 0 3px ${LI_BLUE}10` }
                    : { background: LI_BG, border: `1px solid ${LI_BORDER}`, color: LI_TEXT }}
                  onMouseOver={e => { if (!selected) e.currentTarget.style.borderColor = `${LI_BLUE}50`; }}
                  onMouseOut={e => { if (!selected) e.currentTarget.style.borderColor = LI_BORDER; }}>
                  <span className="inline-flex w-6 h-6 rounded-full border items-center justify-center text-[11px] flex-shrink-0 font-semibold"
                    style={selected ? { background: LI_BLUE, borderColor: LI_BLUE, color: 'white' } : { borderColor: LI_BORDER, color: LI_MUTED }}>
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
              className="flex-1 py-2.5 rounded-full text-sm font-medium transition-all"
              style={{ background: 'transparent', border: `1px solid ${LI_BORDER}`, color: LI_TEXT }}
              onMouseOver={e => { e.currentTarget.style.borderColor = LI_BLUE; e.currentTarget.style.color = LI_BLUE; }}
              onMouseOut={e => { e.currentTarget.style.borderColor = LI_BORDER; e.currentTarget.style.color = LI_TEXT; }}>
              {t('training.quiz.previous')}
            </button>
          )}
          {quizIdx < total - 1 ? (
            <button
              onClick={() => setQuizIdx(i => i + 1)}
              disabled={answers[quizIdx] === undefined}
              className="flex-1 font-semibold py-2.5 rounded-full text-white transition disabled:opacity-40 text-sm"
              style={{ background: LI_BLUE }}
              onMouseOver={e => e.currentTarget.style.background = OCHA_DARK}
              onMouseOut={e => e.currentTarget.style.background = LI_BLUE}>
              {t('training.quiz.next')}
            </button>
          ) : (
            <button
              onClick={() => setQuizDone(true)}
              disabled={answers[quizIdx] === undefined}
              className="flex-1 font-semibold py-2.5 rounded-full text-white transition disabled:opacity-40 text-sm"
              style={{ background: LI_BLUE }}
              onMouseOver={e => e.currentTarget.style.background = OCHA_DARK}
              onMouseOut={e => e.currentTarget.style.background = LI_BLUE}>
              {t('training.quiz.submit')}
            </button>
          )}
        </div>

        {/* Answered count */}
        <p className="text-center text-xs mt-3" style={{ color: LI_MUTED }}>
          {t('training.quiz.answered', { count: Object.keys(answers).length, total })}
        </p>
      </div>
    );
  };

  /* ── End-of-program survey ── */
  const SurveyView = () => {
    if (!endSurvey) return null;
    const questions = endSurvey.questions || [];
    const allRequired = questions.filter(q => q.required).every(q => {
      const a = surveyAnswers[q.id];
      if (q.type === 'checkboxes') return Array.isArray(a) && a.length > 0;
      return a !== undefined && a !== '';
    });

    const StarRating = ({ qid }) => (
      <div className="flex gap-2 mt-3">
        {[1,2,3,4,5].map(n => (
          <button key={n} onClick={() => setSurveyAnswers(p => ({ ...p, [qid]: n }))}
            className="text-2xl transition-transform hover:scale-110"
            style={{ color: (surveyAnswers[qid] || 0) >= n ? '#FFD700' : 'rgba(255,255,255,0.2)' }}>
            ★
          </button>
        ))}
      </div>
    );

    return (
      <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto p-4" style={{ background: 'rgba(0,0,0,0.85)' }}>
        <div className="w-full max-w-2xl rounded-2xl my-8 p-6" style={{ background: '#0f1420', border: '1px solid rgba(255,255,255,0.1)' }}>

          {/* Header */}
          <div className="mb-6 text-center">
            <div className="text-3xl mb-2">📋</div>
            <h2 className="text-xl font-bold" style={{ color: '#FFD700' }}>{endSurvey.title}</h2>
            <p className="text-sm mt-1" style={{ color: 'rgba(255,255,255,0.5)' }}>{endSurvey.description}</p>
          </div>

          {/* Questions */}
          <div className="flex flex-col gap-6">
            {questions.map((q, i) => (
              <div key={q.id} className="rounded-xl p-4" style={{ background: 'rgba(255,255,255,0.04)', border: '1px solid rgba(255,255,255,0.08)' }}>
                <p className="text-sm font-semibold" style={{ color: 'rgba(255,255,255,0.9)' }}>
                  {i + 1}. {q.question} {q.required && <span style={{ color: '#f87171' }}>*</span>}
                </p>

                {q.type === 'stars' && <StarRating qid={q.id} />}

                {q.type === 'radio' && (
                  <div className="flex flex-col gap-2 mt-3">
                    {(q.options || []).map(opt => (
                      <button key={opt} onClick={() => setSurveyAnswers(p => ({ ...p, [q.id]: opt }))}
                        className="text-left text-sm px-4 py-2.5 rounded-lg transition-all"
                        style={{
                          background: surveyAnswers[q.id] === opt ? 'rgba(0,158,219,0.2)' : 'rgba(255,255,255,0.04)',
                          border: `1px solid ${surveyAnswers[q.id] === opt ? '#009EDB' : 'rgba(255,255,255,0.1)'}`,
                          color: surveyAnswers[q.id] === opt ? '#009EDB' : 'rgba(255,255,255,0.7)',
                        }}>
                        {opt}
                      </button>
                    ))}
                  </div>
                )}

                {q.type === 'checkboxes' && (
                  <div className="flex flex-col gap-2 mt-3">
                    {(q.options || []).map(opt => {
                      const selected = (surveyAnswers[q.id] || []).includes(opt);
                      return (
                        <button key={opt} onClick={() => setSurveyAnswers(p => {
                          const cur = p[q.id] || [];
                          return { ...p, [q.id]: selected ? cur.filter(x => x !== opt) : [...cur, opt] };
                        })}
                          className="text-left text-sm px-4 py-2.5 rounded-lg transition-all flex items-center gap-2"
                          style={{
                            background: selected ? 'rgba(255,215,0,0.1)' : 'rgba(255,255,255,0.04)',
                            border: `1px solid ${selected ? 'rgba(255,215,0,0.4)' : 'rgba(255,255,255,0.1)'}`,
                            color: selected ? '#FFD700' : 'rgba(255,255,255,0.7)',
                          }}>
                          <span>{selected ? '☑' : '☐'}</span> {opt}
                        </button>
                      );
                    })}
                  </div>
                )}

                {q.type === 'textarea' && (
                  <textarea
                    rows={3}
                    placeholder="Votre réponse (facultatif)..."
                    value={surveyAnswers[q.id] || ''}
                    onChange={e => setSurveyAnswers(p => ({ ...p, [q.id]: e.target.value }))}
                    className="w-full mt-3 p-3 rounded-lg text-sm resize-none"
                    style={{ background: 'rgba(255,255,255,0.06)', border: '1px solid rgba(255,255,255,0.1)', color: 'rgba(255,255,255,0.8)', outline: 'none' }}
                  />
                )}
              </div>
            ))}
          </div>

          {/* Actions */}
          <div className="flex gap-3 mt-6">
            <button onClick={() => setShowSurvey(false)}
              className="flex-1 py-3 rounded-full text-sm font-medium"
              style={{ background: 'transparent', border: '1px solid rgba(255,255,255,0.15)', color: 'rgba(255,255,255,0.5)' }}>
              Plus tard
            </button>
            <button
              disabled={!allRequired || surveySubmitting}
              onClick={submitEndSurvey}
              className="flex-1 py-3 rounded-full text-sm font-bold transition-all disabled:opacity-40"
              style={{ background: allRequired ? 'linear-gradient(135deg,#FFD700,#F0A500)' : 'rgba(255,255,255,0.1)', color: allRequired ? '#0a0800' : 'rgba(255,255,255,0.4)' }}>
              {surveySubmitting ? 'Envoi...' : '🎓 Soumettre & Activer mon certificat'}
            </button>
          </div>
        </div>
      </div>
    );
  };

  /* ══════════════════════════════════════
     RENDER — LinkedIn Learning standalone layout
  ═══════════════════════════════════════ */
  return (
    <>
      <SEO title="MADINI Learning Platform" description="Learn mineral exploration, remote sensing and responsible mining with the MADINI platform by XELTIS. Courses, certifications and field tools." canonical="/training" />
    <div className="flex min-h-screen bg-black text-white font-sans">

      {/* ── BODY: training inner nav + content ── */}
      <div className="flex flex-1 h-screen">
        {/* Training-specific left nav — hidden when session is selected */}
        {!selectedSession && <LILeftSidebar />}

        {/* Main content */}
        <main className={`flex-1 flex flex-col min-w-0 ${view === 'course' && activeLesson && !selectedSession ? 'overflow-hidden' : 'overflow-y-auto'}`}>
          {selectedSession ? (
            <SessionHub />
          ) : (
            <>
              {view === 'home'       && <HomeView />}
              {view === 'path'       && <PathView />}
              {view === 'course'     && <CourseView />}
              {view === 'mylearning' && <MyLearningView />}
              {view === 'live'       && <LiveView />}
              {view === 'quiz'       && <QuizView />}
              {showSurvey && <SurveyView />}
            </>
          )}
        </main>
      </div>

      {/* ── MOBILE BOTTOM NAV ── */}
      {!selectedSession && (
        <nav className="md:hidden fixed bottom-0 left-0 right-0 z-30 safe-area-inset-bottom bg-black/95 backdrop-blur border-t border-white/10">
          <div className="flex">
            {LI_NAV.map(({ id, icon: Icon, label }) => {
              const active = liNavActive(id);
              return (
                <button key={id} onClick={() => setView(id)}
                  className="flex-1 flex flex-col items-center gap-0.5 py-2.5 transition-all">
                  <Icon size={20} className={active ? 'text-yellow-400' : 'text-gray-500'} />
                  <span className={`text-[9px] font-${active ? 'bold' : 'normal'} ${active ? 'text-yellow-400' : 'text-gray-500'}`}>
                    {label.split(' ')[0]}
                  </span>
                </button>
              );
            })}
          </div>
        </nav>
      )}

      {/* Profile panel */}
      {showProfile && (
        <div style={{ position: 'fixed', top: 0, right: 0, bottom: 0, width: 320, zIndex: 100, background: 'rgba(10,16,32,0.96)', backdropFilter: 'blur(24px)', WebkitBackdropFilter: 'blur(24px)', borderLeft: '1px solid rgba(0,158,219,0.15)', boxShadow: '-8px 0 32px rgba(0,0,0,0.1)', display: 'flex', flexDirection: 'column' }}>
          {/* Header */}
          <div style={{ padding: '20px 20px 16px', borderBottom: '1px solid rgba(0,158,219,0.1)', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ fontWeight: 600, fontSize: 15, color: OCHA_TEXT }}>Mon profil</span>
            <button onClick={() => setShowProfile(false)} style={{ background: 'none', border: 'none', cursor: 'pointer', color: OCHA_MUTED, padding: 4 }}>
              <XIcon size={18} />
            </button>
          </div>
          {/* Avatar + name */}
          <div style={{ padding: '24px 20px', textAlign: 'center', borderBottom: '1px solid rgba(0,0,0,0.06)' }}>
            {avatarUrl ? (
              <img src={avatarUrl} alt={displayName} style={{ width: 72, height: 72, borderRadius: '50%', objectFit: 'cover', margin: '0 auto 12px', display: 'block', border: `3px solid ${OCHA_BLUE}` }} />
            ) : (
              <div style={{ width: 72, height: 72, borderRadius: '50%', background: OCHA_BLUE, display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 28, fontWeight: 700, color: 'white', margin: '0 auto 12px' }}>
                {displayName?.[0]?.toUpperCase() || 'U'}
              </div>
            )}
            <p style={{ fontWeight: 600, fontSize: 16, color: OCHA_TEXT, margin: '0 0 4px' }}>{displayName}</p>
            <p style={{ fontSize: 13, color: OCHA_MUTED, margin: 0 }}>{userEmail}</p>
          </div>
          {/* Stats */}
          <div style={{ padding: '16px 20px', display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, borderBottom: '1px solid rgba(0,0,0,0.06)' }}>
            <div style={{ background: 'rgba(0,158,219,0.08)', borderRadius: 10, padding: '12px 16px', textAlign: 'center' }}>
              <p style={{ fontSize: 20, fontWeight: 700, color: OCHA_BLUE, margin: '0 0 2px' }}>{overallPct}%</p>
              <p style={{ fontSize: 11, color: OCHA_MUTED, margin: 0 }}>{i18n.language === 'fr' ? 'Complété' : 'Completed'}</p>
            </div>
            <div style={{ background: 'rgba(114,191,68,0.08)', borderRadius: 10, padding: '12px 16px', textAlign: 'center' }}>
              <p style={{ fontSize: 20, fontWeight: 700, color: '#27833A', margin: '0 0 2px' }}>{userBadges.size}</p>
              <p style={{ fontSize: 11, color: OCHA_MUTED, margin: 0 }}>{i18n.language === 'fr' ? 'Badges' : 'Badges'}</p>
            </div>
          </div>
          {/* Progress bar */}
          <div style={{ padding: '16px 20px', borderBottom: '1px solid rgba(0,0,0,0.06)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
              <span style={{ fontSize: 12, color: OCHA_MUTED }}>{i18n.language === 'fr' ? 'Progression globale' : 'Overall progress'}</span>
              <span style={{ fontSize: 12, fontWeight: 600, color: OCHA_BLUE }}>{overallPct}%</span>
            </div>
            <div style={{ height: 6, background: 'rgba(255,255,255,0.1)', borderRadius: 3, overflow: 'hidden' }}>
              <div style={{ height: '100%', width: `${overallPct}%`, background: OCHA_BLUE, borderRadius: 3, transition: 'width 0.5s ease' }} />
            </div>
          </div>
          {/* Sign out */}
          <div style={{ padding: '16px 20px', marginTop: 'auto' }}>
            <button
              onClick={async () => { await supabase.auth.signOut(); window.location.href = '/'; }}
              style={{ width: '100%', padding: '10px 0', borderRadius: 100, border: `1px solid ${OCHA_RED}20`, background: `${OCHA_RED}08`, color: OCHA_RED, fontSize: 13, fontWeight: 600, cursor: 'pointer', transition: 'all 0.2s' }}
              onMouseOver={e => { e.currentTarget.style.background = OCHA_RED; e.currentTarget.style.color = 'white'; }}
              onMouseOut={e => { e.currentTarget.style.background = `${OCHA_RED}08`; e.currentTarget.style.color = OCHA_RED; }}>
              {i18n.language === 'fr' ? 'Se déconnecter' : 'Sign out'}
            </button>
          </div>
        </div>
      )}
      {/* Profile overlay backdrop */}
      {showProfile && (
        <div onClick={() => setShowProfile(false)} style={{ position: 'fixed', inset: 0, zIndex: 99, background: 'rgba(0,0,0,0.15)' }} />
      )}

      {/* Share modal */}
      {showShare && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4" style={{ background: 'rgba(0,0,0,0.5)' }} onClick={() => setShowShare(false)}>
          <div className="rounded-lg p-6 w-full max-w-sm shadow-2xl" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }} onClick={e => e.stopPropagation()}>
            <h3 className="font-bold text-base mb-1" style={{ color: LI_TEXT }}>{t('training.share.title')}</h3>
            <p className="text-xs mb-4" style={{ color: LI_MUTED }}>{t('training.share.subtitle')}</p>
            <div className="flex gap-2">
              <input
                readOnly
                value={`${window.location.origin}/training?lesson=${activeLessonId}`}
                className="flex-1 rounded-lg px-3 py-2 text-xs outline-none"
                style={{ background: LI_BG, border: `1px solid ${LI_BORDER}`, color: LI_TEXT }}
              />
              <button
                onClick={async () => {
                  await navigator.clipboard.writeText(`${window.location.origin}/training?lesson=${activeLessonId}`);
                  setShareCopied(true);
                  setTimeout(() => setShareCopied(false), 2000);
                }}
                className="flex items-center gap-1.5 text-xs font-semibold px-3 py-2 rounded-full flex-shrink-0 text-white transition-colors"
                style={{ background: LI_BLUE }}
                onMouseOver={e => e.currentTarget.style.background = '#004182'}
                onMouseOut={e => e.currentTarget.style.background = LI_BLUE}>
                {shareCopied ? <CheckIcon className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {shareCopied ? t('training.share.copied') : t('training.share.copy')}
              </button>
            </div>
            <button onClick={() => setShowShare(false)} className="mt-4 w-full text-xs py-1 transition-colors" style={{ color: LI_MUTED }}>
              {t('training.share.close')}
            </button>
          </div>
        </div>
      )}

      {/* Badge earned toast */}
      {newBadgeAlert && (
        <div className="fixed bottom-6 right-6 z-50 rounded-lg p-4 flex items-center gap-4 shadow-2xl max-w-xs" style={{ background: GLASS_CARD, backdropFilter: 'blur(16px) saturate(180%)', WebkitBackdropFilter: 'blur(16px) saturate(180%)', border: `1px solid ${GLASS_BORDER}`, boxShadow: GLASS_SHADOW }}>
          <div className="w-12 h-12 rounded-xl flex items-center justify-center flex-shrink-0" style={{ background: `${LI_BLUE}15` }}>
            <Award className="w-6 h-6" style={{ color: LI_BLUE }} />
          </div>
          <div className="flex-1 min-w-0">
            <p className="text-[10px] font-semibold uppercase tracking-wider mb-0.5" style={{ color: LI_BLUE }}>{t('training.badge.earned')}</p>
            <p className="text-sm font-bold truncate" style={{ color: LI_TEXT }}>{newBadgeAlert.title}</p>
            {newBadgeAlert.description && <p className="text-[10px] mt-0.5 truncate" style={{ color: LI_MUTED }}>{newBadgeAlert.description}</p>}
          </div>
          <button onClick={() => setNewBadgeAlert(null)} className="flex-shrink-0 transition-colors" style={{ color: LI_MUTED }}>
            <XIcon width="14" height="14" />
          </button>
        </div>
      )}

      {/* ── HELP CHATBOT ── */}
      {helpOpen && (
        <div style={{
          position: 'fixed', bottom: 88, right: 24, zIndex: 300,
          width: 340, height: 460, display: 'flex', flexDirection: 'column',
          background: '#0d1117', border: '1px solid rgba(255,255,255,0.1)',
          borderRadius: 16, boxShadow: '0 8px 40px rgba(0,0,0,0.6)',
          overflow: 'hidden',
        }}>
          {/* Header */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '12px 16px', borderBottom: '1px solid rgba(255,255,255,0.08)', background: '#111827' }}>
            <MessageCircle size={16} style={{ color: '#009EDB', flexShrink: 0 }} />
            <span style={{ color: '#fff', fontWeight: 700, fontSize: 14, flex: 1 }}>Help &amp; Info</span>
            <button onClick={() => setHelpOpen(false)} style={{ color: 'rgba(255,255,255,0.4)', background: 'none', border: 'none', cursor: 'pointer', padding: 2, lineHeight: 1 }}>
              <XIcon size={16} />
            </button>
          </div>

          {/* Messages */}
          <div style={{ flex: 1, overflowY: 'auto', padding: '12px 14px', display: 'flex', flexDirection: 'column', gap: 10 }}>
            {helpMessages.length === 0 && (
              <div style={{ marginTop: 8 }}>
                <p style={{ color: 'rgba(255,255,255,0.4)', fontSize: 12, marginBottom: 12 }}>Hi! Ask me anything about the platform:</p>
                {['How do I find my courses?', 'Where is my certificate?', 'What is the SmartGrid?', 'How do I reset my password?'].map(q => (
                  <button key={q} onClick={() => sendHelpMessage(q)}
                    style={{ display: 'block', width: '100%', textAlign: 'left', marginBottom: 6, padding: '8px 12px', borderRadius: 8, background: 'rgba(255,255,255,0.05)', border: '1px solid rgba(255,255,255,0.08)', color: 'rgba(255,255,255,0.7)', fontSize: 12, cursor: 'pointer' }}>
                    {q}
                  </button>
                ))}
              </div>
            )}
            {helpMessages.map((m, i) => (
              <div key={i} style={{ display: 'flex', justifyContent: m.role === 'user' ? 'flex-end' : 'flex-start' }}>
                <div style={{
                  maxWidth: '82%', padding: '8px 12px', borderRadius: 10, fontSize: 13, lineHeight: 1.5,
                  background: m.role === 'user' ? '#009EDB' : 'rgba(255,255,255,0.07)',
                  color: m.role === 'user' ? '#fff' : 'rgba(255,255,255,0.85)',
                }}>
                  {m.content || (helpSending && i === helpMessages.length - 1 ? '…' : '')}
                </div>
              </div>
            ))}
            <div ref={helpBottomRef} />
          </div>

          {/* Input */}
          <div style={{ padding: '10px 12px', borderTop: '1px solid rgba(255,255,255,0.07)', display: 'flex', gap: 8 }}>
            <input
              ref={helpInputRef}
              value={helpInput}
              onChange={e => setHelpInput(e.target.value)}
              onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendHelpMessage(); } }}
              placeholder="Ask a question…"
              style={{ flex: 1, background: 'rgba(255,255,255,0.06)', border: '1px solid rgba(255,255,255,0.1)', borderRadius: 8, padding: '8px 12px', color: '#fff', fontSize: 13, outline: 'none' }}
            />
            <button onClick={() => sendHelpMessage()} disabled={helpSending || !helpInput.trim()}
              style={{ width: 36, height: 36, borderRadius: 8, background: '#009EDB', border: 'none', cursor: 'pointer', display: 'flex', alignItems: 'center', justifyContent: 'center', opacity: helpSending || !helpInput.trim() ? 0.4 : 1 }}>
              <Send size={15} color="#fff" />
            </button>
          </div>
        </div>
      )}

      {/* Help button */}
      <button
        onClick={() => setHelpOpen(o => !o)}
        title="Help & Info"
        style={{
          position: 'fixed', bottom: 28, right: 28, zIndex: 300,
          width: 52, height: 52, borderRadius: '50%',
          background: '#009EDB', border: 'none', cursor: 'pointer',
          display: 'flex', alignItems: 'center', justifyContent: 'center',
          boxShadow: '0 4px 20px rgba(0,158,219,0.5)',
        }}
      >
        <MessageCircle size={22} color="#fff" />
      </button>
    </div>
    </>
  );
}
