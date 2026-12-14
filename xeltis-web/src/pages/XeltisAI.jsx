import React, { useState, useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import AppSidebar from '../components/AppSidebar';
import { supabase } from '../lib/supabase';
import {
  Sparkles, Send, Paperclip, Mic, MicOff, Volume2,
  Mail, FileText, FileSpreadsheet, Monitor, RotateCcw,
  Loader2, X as XIcon, Plus, Copy, Check,
  MessageSquare, Zap, Globe, ClipboardList, BarChart2,
  TrendingUp, Target, PenLine, CheckCircle, Rocket,
} from 'lucide-react';

const BACKEND_URL = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';

/* ── Inline Markdown Renderer ─────────────────────────────────────── */
function inlineFormat(text) {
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
    const h3 = line.match(/^### (.+)/);
    const h2 = line.match(/^## (.+)/);
    const h1 = line.match(/^# (.+)/);
    if (h1) { elements.push(<h1 key={i} dangerouslySetInnerHTML={{ __html: inlineFormat(h1[1]) }} />); i++; continue; }
    if (h2) { elements.push(<h2 key={i} dangerouslySetInnerHTML={{ __html: inlineFormat(h2[1]) }} />); i++; continue; }
    if (h3) { elements.push(<h3 key={i} dangerouslySetInnerHTML={{ __html: inlineFormat(h3[1]) }} />); i++; continue; }
    if (/^---+$/.test(line.trim())) { elements.push(<hr key={i} />); i++; continue; }
    if (line.startsWith('> ')) { elements.push(<blockquote key={i} dangerouslySetInnerHTML={{ __html: inlineFormat(line.slice(2)) }} />); i++; continue; }
    if (line.startsWith('```')) {
      const codeLines = []; i++;
      while (i < lines.length && !lines[i].startsWith('```')) { codeLines.push(lines[i]); i++; }
      elements.push(<pre key={i}><code>{codeLines.join('\n')}</code></pre>); i++; continue;
    }
    if (line.includes('|') && lines[i + 1]?.includes('---')) {
      const headers = line.split('|').map(h => h.trim()).filter(Boolean); i += 2;
      const rows = [];
      while (i < lines.length && lines[i].includes('|')) { rows.push(lines[i].split('|').map(c => c.trim()).filter(Boolean)); i++; }
      elements.push(<table key={i}><thead><tr>{headers.map((h, j) => <th key={j} dangerouslySetInnerHTML={{ __html: inlineFormat(h) }} />)}</tr></thead><tbody>{rows.map((row, r) => <tr key={r}>{row.map((cell, j) => <td key={j} dangerouslySetInnerHTML={{ __html: inlineFormat(cell) }} />)}</tr>)}</tbody></table>);
      continue;
    }
    if (/^[-*•] /.test(line)) {
      const items = [];
      while (i < lines.length && /^[-*•] /.test(lines[i])) { items.push(<li key={i} dangerouslySetInnerHTML={{ __html: inlineFormat(lines[i].replace(/^[-*•] /, '')) }} />); i++; }
      elements.push(<ul key={i}>{items}</ul>); continue;
    }
    if (/^\d+\. /.test(line)) {
      const items = [];
      while (i < lines.length && /^\d+\. /.test(lines[i])) { items.push(<li key={i} dangerouslySetInnerHTML={{ __html: inlineFormat(lines[i].replace(/^\d+\. /, '')) }} />); i++; }
      elements.push(<ol key={i}>{items}</ol>); continue;
    }
    if (line.trim() === '') { i++; continue; }
    const paraLines = [];
    while (i < lines.length && lines[i].trim() !== '' && !lines[i].match(/^#{1,3} /) && !lines[i].startsWith('```') && !lines[i].startsWith('> ') && !/^[-*•] /.test(lines[i]) && !/^\d+\. /.test(lines[i]) && !lines[i].includes('|')) { paraLines.push(lines[i]); i++; }
    if (paraLines.length) elements.push(<p key={i} dangerouslySetInnerHTML={{ __html: inlineFormat(paraLines.join(' ')) }} />);
  }
  return <div className="xai-md">{elements}</div>;
}

export default function XeltisAI() {
  const [displayName, setDisplayName]   = useState('');
  const [avatarUrl,   setAvatarUrl]     = useState('');
  const [messages,    setMessages]      = useState([]);
  const [input,       setInput]         = useState('');
  const [sending,     setSending]       = useState(false);
  const [tab,         setTab]           = useState('chat');
  const [attachments, setAttachments]   = useState([]);
  const [uploading,   setUploading]     = useState(false);
  const [listening,   setListening]     = useState(false);
  const [speaking,    setSpeaking]      = useState(false);
  const [generating,  setGenerating]    = useState(null);
  const [emailOpen,   setEmailOpen]     = useState(false);
  const [emailTo,     setEmailTo]       = useState('');
  const [emailSending,setEmailSending]  = useState(false);
  const [emailDone,   setEmailDone]     = useState(false);
  const [copied,      setCopied]        = useState(false);
  const [deployedSlug,setDeployedSlug]  = useState(null);
  const [form,        setForm]          = useState({ name: '', group: '', description: '', prompt: '' });
  const [deploying,   setDeploying]     = useState(false);

  const bottomRef  = useRef(null);
  const inputRef   = useRef(null);
  const fileRef    = useRef(null);
  const recogRef   = useRef(null);

  useEffect(() => {
    supabase.auth.getSession().then(({ data: { session } }) => {
      const u = session?.user;
      if (!u) return;
      const name = u.user_metadata?.display_name || u.email?.split('@')[0] || 'there';
      setDisplayName(name.charAt(0).toUpperCase() + name.slice(1));
      supabase.from('user_profiles_extended').select('display_name, avatar_url').eq('id', u.id).maybeSingle()
        .then(({ data: p }) => {
          if (p?.display_name) setDisplayName(p.display_name);
          if (p?.avatar_url)   setAvatarUrl(p.avatar_url);
        });
    });
  }, []);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, sending]);

  useEffect(() => {
    if (!sending) setTimeout(() => inputRef.current?.focus(), 50);
  }, [sending]);

  /* ── File upload ── */
  async function handleFileUpload(e) {
    const files = Array.from(e.target.files || []);
    if (!files.length) return;
    setUploading(true);
    const results = [];
    for (const file of files) {
      const id = Math.random().toString(36).slice(2);
      if (file.type.startsWith('image/')) {
        const reader = new FileReader();
        await new Promise(res => { reader.onload = ev => { results.push({ id, kind: 'image', name: file.name, preview: ev.target.result, base64: ev.target.result.split(',')[1], mediaType: file.type }); res(); }; reader.readAsDataURL(file); });
      } else {
        const form = new FormData(); form.append('file', file);
        try {
          const r = await fetch(`${BACKEND_URL}/api/ai/extract-file`, { method: 'POST', body: form });
          const d = await r.json();
          results.push({ id, kind: 'doc', name: file.name, text: d.text || '' });
        } catch { results.push({ id, kind: 'error', name: file.name }); }
      }
    }
    setAttachments(prev => [...prev, ...results]);
    setUploading(false);
    if (fileRef.current) fileRef.current.value = '';
  }

  /* ── Send message (streaming) ── */
  async function sendMessage(text) {
    const typed = (text || input).trim();
    if ((!typed && attachments.length === 0) || sending) return;
    setInput('');
    const snap = [...attachments];
    setAttachments([]);

    let userContent = [];
    for (const a of snap) {
      if (a.kind === 'image') userContent.push({ type: 'image', source: { type: 'base64', media_type: a.mediaType, data: a.base64 } });
      else if (a.kind === 'doc') userContent.push({ type: 'text', text: `📎 ${a.name}\n\n${a.text}` });
    }
    if (typed) userContent.push({ type: 'text', text: typed });
    if (userContent.length === 1 && userContent[0].type === 'text') userContent = userContent[0].text;

    const userMsg = { role: 'user', content: userContent, _display: typed || snap.map(a => a.name).join(', '), _attachments: snap };
    const history = [...messages, userMsg];
    setMessages(history);
    setSending(true);
    const assistantIdx = history.length;
    setMessages(prev => [...prev, { role: 'assistant', content: '' }]);

    try {
      const res = await fetch(`${BACKEND_URL}/api/ai/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ messages: history.map(m => ({ role: m.role, content: m.content })) }),
      });
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '', full = '';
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
            if (parsed.delta) { full += parsed.delta; setMessages(prev => { const u = [...prev]; u[assistantIdx] = { role: 'assistant', content: full }; return u; }); }
            if (parsed.error) { setMessages(prev => { const u = [...prev]; u[assistantIdx] = { role: 'assistant', content: 'Erreur : ' + parsed.error }; return u; }); }
          } catch {}
        }
      }
    } catch {
      setMessages(prev => { const u = [...prev]; u[assistantIdx] = { role: 'assistant', content: 'Connexion impossible. Réessaie.' }; return u; });
    } finally { setSending(false); }
  }

  /* ── Voice ── */
  function toggleVoice() {
    if (listening) { recogRef.current?.stop(); setListening(false); return; }
    const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SR) { alert('Utilisez Chrome pour la dictée vocale.'); return; }
    const r = new SR(); r.lang = 'fr-FR'; r.continuous = false; r.interimResults = false;
    r.onresult = e => setInput(prev => prev ? prev + ' ' + e.results[0][0].transcript : e.results[0][0].transcript);
    r.onerror = () => setListening(false);
    r.onend = () => setListening(false);
    recogRef.current = r; r.start(); setListening(true);
  }

  /* ── TTS ── */
  function speak(text) {
    if (speaking) { window.speechSynthesis.cancel(); setSpeaking(false); return; }
    const u = new SpeechSynthesisUtterance(text.slice(0, 2000)); u.lang = 'fr-FR'; u.rate = 0.95;
    u.onend = () => setSpeaking(false); u.onerror = () => setSpeaking(false);
    setSpeaking(true); window.speechSynthesis.speak(u);
  }

  function lastAssistantText() {
    for (let i = messages.length - 1; i >= 0; i--) if (messages[i].role === 'assistant') return typeof messages[i].content === 'string' ? messages[i].content : '';
    return '';
  }

  /* ── Exports ── */
  async function generateDocx() {
    const text = lastAssistantText(); if (!text) return;
    setGenerating('docx');
    try {
      const res = await fetch(`${BACKEND_URL}/api/ai/generate-docx`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ content: text, title: 'Xeltis AI — Rapport' }) });
      const blob = await res.blob(); const url = URL.createObjectURL(blob);
      Object.assign(document.createElement('a'), { href: url, download: 'xeltis_rapport.docx' }).click(); URL.revokeObjectURL(url);
    } catch { alert('Erreur génération Word.'); } finally { setGenerating(null); }
  }

  async function generatePresentation() {
    const text = lastAssistantText(); if (!text) return;
    setGenerating('presentation');
    try {
      const res = await fetch(`${BACKEND_URL}/api/ai/generate-presentation`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ content: text, title: 'Xeltis AI' }) });
      const data = await res.json(); if (data.url) window.open(data.url, '_blank');
    } catch { alert('Erreur génération présentation.'); } finally { setGenerating(null); }
  }

  async function generatePptx() {
    const text = lastAssistantText(); if (!text) return;
    setGenerating('pptx');
    try {
      const res = await fetch(`${BACKEND_URL}/api/ai/generate-pptx`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ content: text, title: 'Xeltis AI' }) });
      const blob = await res.blob(); const url = URL.createObjectURL(blob);
      Object.assign(document.createElement('a'), { href: url, download: 'xeltis_presentation.pptx' }).click(); URL.revokeObjectURL(url);
    } catch { alert('Erreur génération PPTX.'); } finally { setGenerating(null); }
  }

  async function sendEmail() {
    if (!emailTo.trim()) return;
    setEmailSending(true);
    try {
      const res = await fetch(`${BACKEND_URL}/api/ai/send-email`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ to: emailTo.trim(), subject: 'Xeltis AI — Rapport', text: lastAssistantText() }) });
      const data = await res.json();
      if (data.id || data.ok) { setEmailDone(true); setTimeout(() => { setEmailOpen(false); setEmailDone(false); setEmailTo(''); }, 2500); }
      else alert('Erreur envoi : ' + (data.error || 'inconnue'));
    } catch { alert('Impossible d\'envoyer.'); } finally { setEmailSending(false); }
  }

  async function deployAi() {
    if (!form.name.trim() || !form.prompt.trim()) return;
    setDeploying(true);
    const slug = Math.random().toString(36).slice(2, 9);
    const { error } = await supabase.from('deployed_ais').insert({ slug, name: form.name.trim(), group_name: form.group.trim() || null, description: form.description.trim() || null, system_prompt: form.prompt.trim() });
    setDeploying(false);
    if (!error) setDeployedSlug(slug);
  }

  const firstName = displayName.split(' ')[0] || 'vous';

  const SUGGESTIONS = [
    { icon: Globe,         color: '#009EDB', label: 'Analyser une zone minière',        sub: 'Scan satellite & potentiel géologique', prompt: 'Analyse cette zone minière et évalue le potentiel géologique, les minéraux probables et le niveau de risque.' },
    { icon: ClipboardList, color: '#72BF44', label: 'Rapport JORC / NI 43-101',         sub: 'Standard international',               prompt: 'Génère un rapport de ressources conforme au standard JORC à partir des données disponibles. Inclus les catégories Mesuré, Indiqué et Inféré.' },
    { icon: BarChart2,     color: '#A05FB4', label: 'Synthétiser un document',           sub: 'PDF, Word, Excel, images',             prompt: 'Analyse ce document, extrais les informations clés et donne-moi une synthèse structurée avec tes recommandations.' },
    { icon: TrendingUp,    color: '#FFD700', label: 'Opportunités d\'investissement',    sub: 'Analyse de marché',                    prompt: 'Quelles sont les meilleures opportunités d\'investissement minier actuellement ? Analyse le marché et donne des recommandations argumentées.' },
    { icon: Target,        color: '#F58220', label: 'Évaluer la faisabilité',            sub: 'Projet & due diligence',               prompt: 'Aide-moi à évaluer la faisabilité d\'un projet minier. Quels sont les critères clés, les risques majeurs et les étapes de validation ?' },
    { icon: PenLine,       color: '#ED1847', label: 'Note executive',                   sub: 'Synthèse professionnelle',             prompt: 'Rédige une note executive professionnelle en 1 page sur notre projet. Mets en avant les atouts, les indicateurs clés et les prochaines étapes.' },
  ];

  return (
    <div className="flex h-screen bg-black text-white overflow-hidden">
      <AppSidebar active="xeltis-ai" />

      {/* Main — offset by sidebar */}
      <div className="flex flex-col flex-1 ml-0 lg:ml-64 overflow-hidden" style={{ background: 'linear-gradient(135deg,#06060c 0%,#0d0d18 100%)' }}>

        {/* Mobile top offset */}
        <div className="lg:hidden h-14 flex-shrink-0" />

        <div className="flex flex-1 overflow-hidden">

          {/* ── LEFT AI PANEL ── */}
          <div style={{ width: 260, flexShrink: 0, display: 'flex', flexDirection: 'column', background: 'rgba(255,255,255,0.03)', backdropFilter: 'blur(20px)', borderRight: '1px solid rgba(255,255,255,0.07)', animation: 'xaiSideIn 0.3s cubic-bezier(0.16,1,0.3,1)' }}>

            {/* Logo */}
            <div style={{ padding: '20px 16px 14px', borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 14 }}>
                <div style={{ width: 32, height: 32, borderRadius: 10, background: 'linear-gradient(135deg,#FFD700,#F0A500)', display: 'flex', alignItems: 'center', justifyContent: 'center', boxShadow: '0 4px 16px rgba(255,215,0,0.4)' }}>
                  <Sparkles size={15} color="#1a1200" />
                </div>
                <div>
                  <div style={{ fontWeight: 800, fontSize: 15, color: '#fff', letterSpacing: '-0.01em' }}>Xeltis AI</div>
                  <div style={{ fontSize: 10, color: 'rgba(255,215,0,0.5)', fontWeight: 600, letterSpacing: '0.06em' }}>POWERED BY CLAUDE</div>
                </div>
              </div>
              <button onClick={() => { setMessages([]); setAttachments([]); setTab('chat'); }}
                style={{ width: '100%', padding: '9px 12px', borderRadius: 10, border: '1px solid rgba(255,255,255,0.1)', background: 'rgba(255,255,255,0.05)', color: 'rgba(255,255,255,0.85)', fontSize: 13, fontWeight: 500, cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 8, transition: 'all 0.15s' }}
                onMouseOver={e => { e.currentTarget.style.background = 'rgba(255,255,255,0.1)'; e.currentTarget.style.borderColor = 'rgba(255,255,255,0.18)'; }}
                onMouseOut={e => { e.currentTarget.style.background = 'rgba(255,255,255,0.05)'; e.currentTarget.style.borderColor = 'rgba(255,255,255,0.1)'; }}>
                <Plus size={15} /> Nouvelle conversation
              </button>
            </div>

            {/* Tabs */}
            <div style={{ padding: '10px 8px', flex: 1 }}>
              {[{ id: 'chat', Icon: MessageSquare, label: 'Chat' }, { id: 'create', Icon: Zap, label: 'Créer mon IA' }].map(t => (
                <button key={t.id} onClick={() => setTab(t.id)}
                  style={{ width: '100%', padding: '10px 12px', borderRadius: 10, border: tab === t.id ? '1px solid rgba(255,255,255,0.1)' : '1px solid transparent', cursor: 'pointer', background: tab === t.id ? 'rgba(255,255,255,0.08)' : 'transparent', color: tab === t.id ? '#fff' : 'rgba(255,255,255,0.45)', fontSize: 13, fontWeight: tab === t.id ? 600 : 400, display: 'flex', alignItems: 'center', gap: 10, marginBottom: 3, transition: 'all 0.15s', textAlign: 'left' }}
                  onMouseOver={e => { if (tab !== t.id) { e.currentTarget.style.background = 'rgba(255,255,255,0.04)'; e.currentTarget.style.color = 'rgba(255,255,255,0.7)'; } }}
                  onMouseOut={e => { if (tab !== t.id) { e.currentTarget.style.background = 'transparent'; e.currentTarget.style.color = 'rgba(255,255,255,0.45)'; } }}>
                  <t.Icon size={15} />{t.label}
                </button>
              ))}
            </div>

            {/* Footer */}
            <div style={{ padding: '12px 14px', borderTop: '1px solid rgba(255,255,255,0.06)', fontSize: 10, color: 'rgba(255,255,255,0.18)', lineHeight: 1.7 }}>
              Xeltis Intelligence · Claude Sonnet<br />
              <span style={{ color: 'rgba(255,215,0,0.3)' }}>app.xeltis.org</span>
            </div>
          </div>

          {/* ── MAIN AREA ── */}
          <div style={{ flex: 1, display: 'flex', flexDirection: 'column', minWidth: 0, animation: 'xaiMainIn 0.3s cubic-bezier(0.16,1,0.3,1)' }}>

            {/* ── CHAT TAB ── */}
            {tab === 'chat' && (<>
              {/* Top bar */}
              <div style={{ padding: '14px 24px', borderBottom: '1px solid rgba(255,255,255,0.06)', display: 'flex', alignItems: 'center', gap: 12, flexShrink: 0, background: 'rgba(255,255,255,0.02)', backdropFilter: 'blur(12px)' }}>
                <div style={{ flex: 1, display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span style={{ fontSize: 15, fontWeight: 700, color: '#fff', letterSpacing: '-0.01em' }}>Xeltis AI</span>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5, padding: '3px 10px', borderRadius: 20, background: 'rgba(255,215,0,0.08)', border: '1px solid rgba(255,215,0,0.15)', fontSize: 11, color: 'rgba(255,215,0,0.7)', fontWeight: 600 }}>
                    <span style={{ width: 5, height: 5, borderRadius: '50%', background: '#FFD700', display: 'inline-block', animation: 'xaiLive 1.6s ease-in-out infinite' }} />
                    Claude Sonnet
                  </span>
                </div>
                {messages.length > 0 && (
                  <button onClick={() => { setMessages([]); setAttachments([]); }}
                    style={{ background: 'rgba(255,255,255,0.05)', border: '1px solid rgba(255,255,255,0.08)', cursor: 'pointer', color: 'rgba(255,255,255,0.4)', padding: '7px 12px', borderRadius: 8, display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, transition: 'all 0.15s' }}
                    onMouseOver={e => { e.currentTarget.style.background = 'rgba(255,255,255,0.1)'; e.currentTarget.style.color = '#fff'; }}
                    onMouseOut={e => { e.currentTarget.style.background = 'rgba(255,255,255,0.05)'; e.currentTarget.style.color = 'rgba(255,255,255,0.4)'; }}>
                    <RotateCcw size={13} /> Effacer
                  </button>
                )}
              </div>

              {/* Messages */}
              <div style={{ flex: 1, overflowY: 'auto', padding: '28px 0' }}>
                {messages.length === 0 ? (
                  <div style={{ maxWidth: 700, margin: '0 auto', padding: '48px 24px', animation: 'xaiWelcome 0.4s cubic-bezier(0.16,1,0.3,1)' }}>
                    <div style={{ textAlign: 'center', marginBottom: 44 }}>
                      <div style={{ position: 'relative', width: 72, height: 72, margin: '0 auto 20px' }}>
                        <div style={{ position: 'absolute', inset: -6, borderRadius: 24, background: 'rgba(255,215,0,0.12)', filter: 'blur(14px)', animation: 'xaiGlow 2.5s ease-in-out infinite alternate' }} />
                        <div style={{ width: 72, height: 72, borderRadius: 22, background: 'linear-gradient(135deg,#FFD700,#F0A500)', display: 'flex', alignItems: 'center', justifyContent: 'center', position: 'relative', boxShadow: '0 8px 32px rgba(255,215,0,0.35)' }}>
                          <Sparkles size={32} color="#1a1200" />
                        </div>
                      </div>
                      <h2 style={{ fontSize: 28, fontWeight: 800, color: '#fff', margin: '0 0 10px', letterSpacing: '-0.02em' }}>
                        Bonjour{displayName ? `, ${firstName}` : ''}
                      </h2>
                      <p style={{ fontSize: 15, color: 'rgba(255,255,255,0.4)', margin: 0, lineHeight: 1.6 }}>
                        Votre assistant IA Xeltis. Posez une question, déposez un fichier,<br />ou choisissez un point de départ.
                      </p>
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                      {SUGGESTIONS.map(({ icon: SugIcon, color, label, sub, prompt }) => (
                        <button key={label} onClick={() => sendMessage(prompt)}
                          style={{ padding: '16px 18px', borderRadius: 16, border: '1px solid rgba(255,255,255,0.08)', background: 'rgba(255,255,255,0.03)', backdropFilter: 'blur(12px)', color: 'rgba(255,255,255,0.85)', fontSize: 13, cursor: 'pointer', textAlign: 'left', transition: 'all 0.2s', display: 'flex', flexDirection: 'column', gap: 8 }}
                          onMouseOver={e => { e.currentTarget.style.background = `${color}0d`; e.currentTarget.style.borderColor = `${color}40`; e.currentTarget.style.transform = 'translateY(-2px)'; e.currentTarget.style.boxShadow = '0 8px 32px rgba(0,0,0,0.3)'; }}
                          onMouseOut={e => { e.currentTarget.style.background = 'rgba(255,255,255,0.03)'; e.currentTarget.style.borderColor = 'rgba(255,255,255,0.08)'; e.currentTarget.style.transform = 'none'; e.currentTarget.style.boxShadow = 'none'; }}>
                          <div style={{ width: 36, height: 36, borderRadius: 10, background: `${color}18`, border: `1px solid ${color}30`, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                            <SugIcon size={16} color={color} />
                          </div>
                          <span style={{ fontWeight: 600, color: '#fff', lineHeight: 1.3 }}>{label}</span>
                          <span style={{ fontSize: 11, color: 'rgba(255,255,255,0.35)' }}>{sub}</span>
                        </button>
                      ))}
                    </div>
                  </div>
                ) : (
                  <div style={{ maxWidth: 740, margin: '0 auto', padding: '0 24px' }}>
                    {messages.map((msg, i) => (
                      <div key={i} style={{ marginBottom: 24, display: 'flex', gap: 14, flexDirection: msg.role === 'user' ? 'row-reverse' : 'row', animation: 'xaiMsg 0.25s cubic-bezier(0.16,1,0.3,1)' }}>
                        <div style={{ width: 32, height: 32, borderRadius: '50%', flexShrink: 0, marginTop: 2, background: msg.role === 'user' ? '#FFD700' : 'linear-gradient(135deg,#009EDB,#0070a8)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                          {msg.role === 'user' ? <span style={{ fontSize: 13, fontWeight: 800, color: '#1a1200' }}>{(displayName?.[0] || 'U').toUpperCase()}</span> : <Sparkles size={14} color="#fff" />}
                        </div>
                        <div style={{ flex: 1, minWidth: 0 }}>
                          {msg._attachments?.filter(a => a.kind === 'image').map(a => (
                            <img key={a.id} src={a.preview} alt={a.name} style={{ maxWidth: 300, maxHeight: 240, borderRadius: 10, marginBottom: 8, display: 'block', objectFit: 'cover', border: '1px solid rgba(255,255,255,0.1)' }} />
                          ))}
                          {msg._attachments?.filter(a => a.kind === 'doc').map(a => (
                            <div key={a.id} style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '5px 10px', borderRadius: 8, background: 'rgba(255,255,255,0.08)', border: '1px solid rgba(255,255,255,0.12)', fontSize: 12, color: 'rgba(255,255,255,0.7)', marginBottom: 8, marginRight: 6 }}><FileText size={12} /> {a.name}</div>
                          ))}
                          {(msg._display || (typeof msg.content === 'string' ? msg.content : '')) && (
                            msg.role === 'user' ? (
                              <div style={{ fontSize: 15, lineHeight: 1.7, color: '#ececec', background: 'rgba(255,255,255,0.09)', backdropFilter: 'blur(12px)', border: '1px solid rgba(255,255,255,0.1)', padding: '12px 18px', borderRadius: '16px 16px 4px 16px', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                                {msg._display || msg.content}
                              </div>
                            ) : (
                              <MarkdownRenderer content={typeof msg.content === 'string' ? msg.content : ''} />
                            )
                          )}
                          {/* Action buttons on last assistant message */}
                          {msg.role === 'assistant' && i === messages.length - 1 && !sending && msg.content && (
                            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 12 }}>
                              {[
                                { icon: <FileText size={12} />, label: 'Word', action: generateDocx, key: 'docx' },
                                { icon: <Monitor size={12} />, label: 'Présentation', action: generatePresentation, key: 'presentation' },
                                { icon: <FileSpreadsheet size={12} />, label: 'PPTX', action: generatePptx, key: 'pptx' },
                                { icon: <Mail size={12} />, label: 'Envoyer', action: () => setEmailOpen(true), key: 'email' },
                                { icon: <Volume2 size={12} />, label: speaking ? 'Stop' : 'Écouter', action: () => speak(msg.content), key: 'tts' },
                              ].map(({ icon, label, action, key }) => (
                                <button key={key} onClick={action} disabled={generating !== null && generating !== key}
                                  style={{ display: 'flex', alignItems: 'center', gap: 5, padding: '5px 11px', borderRadius: 8, border: '1px solid rgba(255,255,255,0.1)', background: 'rgba(255,255,255,0.04)', color: 'rgba(255,255,255,0.6)', fontSize: 12, cursor: 'pointer', transition: 'all 0.15s' }}
                                  onMouseOver={e => { e.currentTarget.style.background = 'rgba(255,215,0,0.1)'; e.currentTarget.style.borderColor = 'rgba(255,215,0,0.4)'; e.currentTarget.style.color = '#FFD700'; }}
                                  onMouseOut={e => { e.currentTarget.style.background = 'rgba(255,255,255,0.04)'; e.currentTarget.style.borderColor = 'rgba(255,255,255,0.1)'; e.currentTarget.style.color = 'rgba(255,255,255,0.6)'; }}>
                                  {generating === key ? <Loader2 size={12} style={{ animation: 'xaiSpin 1s linear infinite' }} /> : icon}
                                  {label}
                                </button>
                              ))}
                            </div>
                          )}
                        </div>
                      </div>
                    ))}
                    {sending && messages[messages.length - 1]?.content === '' && (
                      <div style={{ display: 'flex', gap: 14, marginBottom: 24 }}>
                        <div style={{ width: 32, height: 32, borderRadius: '50%', background: 'linear-gradient(135deg,#009EDB,#0070a8)', display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                          <Sparkles size={14} color="#fff" />
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', paddingTop: 8, gap: 5 }}>
                          {[0, 1, 2].map(j => <div key={j} style={{ width: 7, height: 7, borderRadius: '50%', background: 'rgba(255,255,255,0.35)', animation: `xaiDot 1.1s ease-in-out ${j * 0.18}s infinite` }} />)}
                        </div>
                      </div>
                    )}
                    <div ref={bottomRef} />
                  </div>
                )}
              </div>

              {/* Input area */}
              <div style={{ padding: '12px 24px 24px', flexShrink: 0 }}>
                <div style={{ maxWidth: 740, margin: '0 auto' }}>
                  {attachments.length > 0 && (
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 10 }}>
                      {attachments.map(a => (
                        <div key={a.id} style={{ display: 'flex', alignItems: 'center', gap: 6, padding: '5px 10px', borderRadius: 20, background: 'rgba(255,255,255,0.09)', border: '1px solid rgba(255,255,255,0.14)', fontSize: 12, color: '#fff', maxWidth: 220 }}>
                          {a.kind === 'image' ? <img src={a.preview} alt="" style={{ width: 20, height: 20, borderRadius: 4, objectFit: 'cover' }} /> : <FileText size={14} />}
                          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: 1 }}>{a.name}</span>
                          <button onClick={() => setAttachments(p => p.filter(x => x.id !== a.id))} style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'rgba(255,255,255,0.4)', padding: 0, display: 'flex' }}><XIcon size={12} /></button>
                        </div>
                      ))}
                    </div>
                  )}
                  <div
                    style={{ background: 'rgba(255,255,255,0.06)', backdropFilter: 'blur(20px)', borderRadius: 18, border: '1px solid rgba(255,255,255,0.1)', overflow: 'hidden', boxShadow: '0 4px 24px rgba(0,0,0,0.3)', transition: 'border-color 0.2s' }}
                    onFocusCapture={e => e.currentTarget.style.borderColor = 'rgba(255,215,0,0.3)'}
                    onBlurCapture={e => e.currentTarget.style.borderColor = 'rgba(255,255,255,0.1)'}
                  >
                    <div style={{ display: 'flex', alignItems: 'flex-end', padding: '12px 12px 10px' }}>
                      <input ref={fileRef} type="file" multiple accept="image/*,.pdf,.docx,.xlsx,.xls,.csv,.txt,.md" style={{ display: 'none' }} onChange={handleFileUpload} />
                      <button onClick={() => fileRef.current?.click()} title="Joindre" disabled={uploading}
                        style={{ padding: 6, borderRadius: 8, border: 'none', cursor: 'pointer', background: 'transparent', color: 'rgba(255,255,255,0.4)', display: 'flex', flexShrink: 0, transition: 'color 0.15s' }}
                        onMouseOver={e => e.currentTarget.style.color = '#fff'} onMouseOut={e => e.currentTarget.style.color = 'rgba(255,255,255,0.4)'}>
                        {uploading ? <Loader2 size={18} style={{ animation: 'xaiSpin 1s linear infinite' }} /> : <Paperclip size={18} />}
                      </button>
                      <button onClick={toggleVoice} title={listening ? 'Arrêter' : 'Dicter'}
                        style={{ padding: 6, borderRadius: 8, border: 'none', cursor: 'pointer', background: listening ? 'rgba(255,80,80,0.15)' : 'transparent', color: listening ? '#ff5252' : 'rgba(255,255,255,0.4)', display: 'flex', flexShrink: 0, transition: 'all 0.15s' }}
                        onMouseOver={e => { if (!listening) e.currentTarget.style.color = '#fff'; }}
                        onMouseOut={e => { if (!listening) e.currentTarget.style.color = 'rgba(255,255,255,0.4)'; }}>
                        {listening ? <MicOff size={18} /> : <Mic size={18} />}
                      </button>
                      <textarea ref={inputRef} rows={1} value={input}
                        onChange={e => { setInput(e.target.value); e.target.style.height = 'auto'; e.target.style.height = Math.min(e.target.scrollHeight, 160) + 'px'; }}
                        onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMessage(); } }}
                        placeholder="Envoyer un message à Xeltis AI…"
                        style={{ flex: 1, background: 'none', border: 'none', outline: 'none', resize: 'none', color: '#fff', fontSize: 15, lineHeight: 1.5, maxHeight: 160, overflowY: 'auto', fontFamily: 'inherit', padding: '4px 10px' }}
                      />
                      <button onClick={() => sendMessage()} disabled={(!input.trim() && attachments.length === 0) || sending}
                        style={{ width: 34, height: 34, borderRadius: 9, border: 'none', cursor: 'pointer', flexShrink: 0, background: (input.trim() || attachments.length > 0) && !sending ? '#FFD700' : 'rgba(255,255,255,0.1)', color: (input.trim() || attachments.length > 0) && !sending ? '#1a1200' : 'rgba(255,255,255,0.3)', display: 'flex', alignItems: 'center', justifyContent: 'center', transition: 'all 0.2s' }}>
                        {sending ? <Loader2 size={15} style={{ animation: 'xaiSpin 1s linear infinite' }} /> : <Send size={15} />}
                      </button>
                    </div>
                    <div style={{ padding: '0 14px 8px', fontSize: 11, color: 'rgba(255,255,255,0.18)', textAlign: 'center' }}>
                      PDF · Word · Excel · Images · CSV · Entrée pour envoyer
                    </div>
                  </div>
                </div>
              </div>

              {/* Email modal */}
              {emailOpen && (
                <div style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.75)', backdropFilter: 'blur(8px)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 999 }}>
                  <div style={{ background: 'rgba(20,20,30,0.95)', backdropFilter: 'blur(20px)', borderRadius: 18, padding: 28, width: 400, maxWidth: '90%', border: '1px solid rgba(255,255,255,0.12)', boxShadow: '0 20px 60px rgba(0,0,0,0.6)' }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 20 }}>
                      <span style={{ fontSize: 16, fontWeight: 700, color: '#fff' }}>Envoyer par e-mail</span>
                      <button onClick={() => { setEmailOpen(false); setEmailTo(''); setEmailDone(false); }} style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'rgba(255,255,255,0.4)', display: 'flex' }}><XIcon size={18} /></button>
                    </div>
                    {emailDone ? (
                      <div style={{ textAlign: 'center', padding: '20px 0' }}>
                        <div style={{ width: 48, height: 48, borderRadius: 16, background: 'rgba(114,191,68,0.12)', border: '1px solid rgba(114,191,68,0.3)', display: 'flex', alignItems: 'center', justifyContent: 'center', margin: '0 auto 12px' }}>
                          <CheckCircle size={22} color="#72BF44" />
                        </div>
                        <div style={{ color: '#72BF44', fontWeight: 600 }}>E-mail envoyé !</div>
                      </div>
                    ) : (
                      <>
                        <input type="email" value={emailTo} onChange={e => setEmailTo(e.target.value)} placeholder="destinataire@exemple.com"
                          style={{ width: '100%', padding: '11px 14px', borderRadius: 10, border: '1px solid rgba(255,255,255,0.15)', background: 'rgba(255,255,255,0.06)', color: '#fff', fontSize: 14, outline: 'none', boxSizing: 'border-box', fontFamily: 'inherit', marginBottom: 16 }} />
                        <button onClick={sendEmail} disabled={!emailTo.trim() || emailSending}
                          style={{ width: '100%', padding: 12, borderRadius: 10, border: 'none', cursor: !emailTo.trim() ? 'not-allowed' : 'pointer', background: emailTo.trim() && !emailSending ? '#FFD700' : 'rgba(255,215,0,0.3)', color: '#1a1200', fontWeight: 700, fontSize: 14, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8 }}>
                          {emailSending ? <Loader2 size={16} style={{ animation: 'xaiSpin 1s linear infinite' }} /> : <Mail size={16} />}
                          {emailSending ? 'Envoi…' : 'Envoyer'}
                        </button>
                      </>
                    )}
                  </div>
                </div>
              )}
            </>)}

            {/* ── CREATE AI TAB ── */}
            {tab === 'create' && (
              <div style={{ flex: 1, overflowY: 'auto', padding: '32px 24px' }}>
                <div style={{ maxWidth: 600, margin: '0 auto' }}>
                  <h2 style={{ fontSize: 22, fontWeight: 800, color: '#fff', marginBottom: 8, letterSpacing: '-0.02em' }}>Créer & Déployer mon IA</h2>
                  <p style={{ fontSize: 14, color: 'rgba(255,255,255,0.4)', marginBottom: 28 }}>Configure ton IA, déploie-la et partage le lien. Elle sera disponible en ligne immédiatement.</p>
                  {!deployedSlug ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                      {[
                        { key: 'name', label: 'Nom de l\'IA *', placeholder: 'ex. Assistant Rapport Groupe 2', type: 'input' },
                        { key: 'group', label: 'Groupe / Équipe', placeholder: 'ex. Groupe 2', type: 'input' },
                        { key: 'description', label: 'Description courte', placeholder: 'Ce que fait cette IA en une phrase', type: 'input' },
                        { key: 'prompt', label: 'Instructions système *', placeholder: 'Décris précisément ce que ton IA doit faire, son rôle, ses règles et son domaine d\'expertise…', type: 'textarea' },
                      ].map(({ key, label, placeholder, type }) => (
                        <div key={key}>
                          <div style={{ fontSize: 12, fontWeight: 600, color: 'rgba(255,255,255,0.5)', marginBottom: 6, letterSpacing: '0.03em' }}>{label}</div>
                          {type === 'input' ? (
                            <input value={form[key]} onChange={e => setForm(f => ({ ...f, [key]: e.target.value }))} placeholder={placeholder}
                              style={{ width: '100%', padding: '12px 14px', borderRadius: 12, border: '1px solid rgba(255,255,255,0.1)', background: 'rgba(255,255,255,0.05)', color: '#fff', fontSize: 14, outline: 'none', fontFamily: 'inherit', boxSizing: 'border-box', transition: 'border-color 0.2s' }}
                              onFocus={e => e.target.style.borderColor = 'rgba(255,215,0,0.4)'} onBlur={e => e.target.style.borderColor = 'rgba(255,255,255,0.1)'} />
                          ) : (
                            <textarea value={form[key]} onChange={e => setForm(f => ({ ...f, [key]: e.target.value }))} placeholder={placeholder} rows={6}
                              style={{ width: '100%', padding: '12px 14px', borderRadius: 12, border: '1px solid rgba(255,255,255,0.1)', background: 'rgba(255,255,255,0.05)', color: '#fff', fontSize: 14, outline: 'none', fontFamily: 'inherit', boxSizing: 'border-box', resize: 'vertical', transition: 'border-color 0.2s' }}
                              onFocus={e => e.target.style.borderColor = 'rgba(255,215,0,0.4)'} onBlur={e => e.target.style.borderColor = 'rgba(255,255,255,0.1)'} />
                          )}
                        </div>
                      ))}
                      <button onClick={deployAi} disabled={!form.name.trim() || !form.prompt.trim() || deploying}
                        style={{ padding: '14px', borderRadius: 12, border: 'none', cursor: !form.name.trim() || !form.prompt.trim() ? 'not-allowed' : 'pointer', background: form.name.trim() && form.prompt.trim() && !deploying ? '#FFD700' : 'rgba(255,215,0,0.3)', color: '#1a1200', fontWeight: 800, fontSize: 15, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 10, transition: 'all 0.2s' }}>
                        {deploying ? <Loader2 size={18} style={{ animation: 'xaiSpin 1s linear infinite' }} /> : <Sparkles size={18} />}
                        {deploying ? 'Déploiement…' : 'Déployer mon IA'}
                      </button>
                    </div>
                  ) : (
                    <div style={{ padding: 28, borderRadius: 18, background: 'rgba(255,215,0,0.06)', border: '1px solid rgba(255,215,0,0.2)', textAlign: 'center' }}>
                      <div style={{ width: 56, height: 56, borderRadius: 18, background: 'rgba(255,215,0,0.15)', border: '1px solid rgba(255,215,0,0.3)', display: 'flex', alignItems: 'center', justifyContent: 'center', margin: '0 auto 16px' }}>
                        <Rocket size={26} color="#FFD700" />
                      </div>
                      <h3 style={{ color: '#FFD700', fontWeight: 800, fontSize: 18, marginBottom: 8 }}>IA déployée !</h3>
                      <p style={{ color: 'rgba(255,255,255,0.5)', fontSize: 13, marginBottom: 20 }}>Ton IA est en ligne. Partage ce lien :</p>
                      <div style={{ display: 'flex', gap: 8, marginBottom: 20 }}>
                        <input readOnly value={`${window.location.origin}/ai/${deployedSlug}`}
                          style={{ flex: 1, padding: '10px 14px', borderRadius: 10, border: '1px solid rgba(255,215,0,0.2)', background: 'rgba(255,255,255,0.05)', color: '#FFD700', fontSize: 13, outline: 'none', fontFamily: 'monospace' }} />
                        <button onClick={() => { navigator.clipboard.writeText(`${window.location.origin}/ai/${deployedSlug}`); setCopied(true); setTimeout(() => setCopied(false), 2000); }}
                          style={{ padding: '10px 14px', borderRadius: 10, border: '1px solid rgba(255,215,0,0.3)', background: 'rgba(255,215,0,0.1)', color: '#FFD700', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 6, fontSize: 13, fontWeight: 600 }}>
                          {copied ? <Check size={14} /> : <Copy size={14} />} {copied ? 'Copié !' : 'Copier'}
                        </button>
                      </div>
                      <div style={{ display: 'flex', gap: 10, justifyContent: 'center' }}>
                        <a href={`/ai/${deployedSlug}`} target="_blank" rel="noreferrer"
                          style={{ padding: '12px 24px', borderRadius: 10, background: '#FFD700', color: '#1a1200', fontWeight: 700, textDecoration: 'none', fontSize: 14 }}>Ouvrir →</a>
                        <button onClick={() => { setDeployedSlug(null); setForm({ name: '', group: '', description: '', prompt: '' }); }}
                          style={{ padding: '12px 24px', borderRadius: 10, background: 'rgba(255,255,255,0.08)', border: '1px solid rgba(255,255,255,0.1)', color: '#fff', fontWeight: 600, cursor: 'pointer', fontSize: 14 }}>Créer une autre</button>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      <style>{`
        .xai-md { font-size: 15px; line-height: 1.75; color: #e8e8e8; word-break: break-word; }
        .xai-md p { margin: 0 0 12px; } .xai-md p:last-child { margin-bottom: 0; }
        .xai-md h1, .xai-md h2, .xai-md h3 { color: #fff; font-weight: 700; margin: 20px 0 10px; }
        .xai-md h1 { font-size: 20px; } .xai-md h2 { font-size: 17px; padding-bottom: 6px; border-bottom: 1px solid rgba(255,255,255,0.08); } .xai-md h3 { font-size: 15px; color: #FFD700; }
        .xai-md strong { color: #fff; font-weight: 700; } .xai-md em { color: rgba(255,255,255,0.7); }
        .xai-md ul, .xai-md ol { margin: 8px 0 12px; padding-left: 22px; } .xai-md li { margin-bottom: 5px; } .xai-md li::marker { color: #FFD700; }
        .xai-md blockquote { margin: 12px 0; padding: 10px 16px; border-left: 3px solid #FFD700; background: rgba(255,215,0,0.05); border-radius: 0 8px 8px 0; color: rgba(255,255,255,0.75); font-style: italic; }
        .xai-md code { background: rgba(255,255,255,0.1); padding: 2px 7px; border-radius: 5px; font-family: monospace; font-size: 13px; color: #FFD700; }
        .xai-md pre { background: rgba(0,0,0,0.4); border: 1px solid rgba(255,255,255,0.08); border-radius: 10px; padding: 14px 18px; overflow-x: auto; margin: 12px 0; }
        .xai-md pre code { background: none; padding: 0; color: #e8e8e8; }
        .xai-md table { width: 100%; border-collapse: collapse; margin: 14px 0; font-size: 14px; }
        .xai-md th { background: rgba(255,215,0,0.1); color: #FFD700; font-weight: 700; padding: 9px 14px; border: 1px solid rgba(255,255,255,0.1); text-align: left; }
        .xai-md td { padding: 8px 14px; border: 1px solid rgba(255,255,255,0.07); color: rgba(255,255,255,0.8); }
        .xai-md tr:nth-child(even) td { background: rgba(255,255,255,0.03); }
        .xai-md hr { border: none; border-top: 1px solid rgba(255,255,255,0.08); margin: 18px 0; }
        @keyframes xaiSideIn { from { opacity: 0; transform: translateX(-18px); } to { opacity: 1; transform: translateX(0); } }
        @keyframes xaiMainIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
        @keyframes xaiWelcome { from { opacity: 0; transform: translateY(16px); } to { opacity: 1; transform: translateY(0); } }
        @keyframes xaiMsg { from { opacity: 0; transform: translateY(8px); } to { opacity: 1; transform: translateY(0); } }
        @keyframes xaiGlow { from { opacity: 0.6; transform: scale(0.95); } to { opacity: 1; transform: scale(1.05); } }
        @keyframes xaiLive { 0%,100% { opacity: 0.4; transform: scale(0.85); } 50% { opacity: 1; transform: scale(1.15); } }
        @keyframes xaiDot { 0%,80%,100% { opacity: 0.2; transform: scale(0.8); } 40% { opacity: 1; transform: scale(1.2); } }
        @keyframes xaiSpin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
      `}</style>
    </div>
  );
}
