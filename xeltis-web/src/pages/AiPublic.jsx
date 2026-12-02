import React, { useState, useEffect, useRef } from 'react';
import { useParams } from 'react-router-dom';
import { supabase } from '../lib/supabase';
import { Bot, Send, Loader2, Sparkles, RotateCcw, AlertCircle } from 'lucide-react';

const BACKEND = import.meta.env.VITE_API_BASE || 'https://nova7-backend-382117221028.us-central1.run.app';

export default function AiPublic() {
  const { slug } = useParams();
  const [config, setConfig]     = useState(null);
  const [notFound, setNotFound] = useState(false);
  const [messages, setMessages] = useState([]);
  const [input, setInput]       = useState('');
  const [sending, setSending]   = useState(false);
  const bottomRef = useRef(null);
  const inputRef  = useRef(null);

  useEffect(() => {
    supabase
      .from('deployed_ais')
      .select('*')
      .eq('slug', slug)
      .maybeSingle()
      .then(({ data, error }) => {
        if (!data || error) { setNotFound(true); return; }
        setConfig(data);
        supabase.from('deployed_ais').update({ use_count: (data.use_count || 0) + 1 }).eq('slug', slug);
      });
  }, [slug]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, sending]);

  async function send(text) {
    const content = (text || input).trim();
    if (!content || sending) return;
    setInput('');
    const history = [...messages, { role: 'user', content }];
    setMessages(history);
    setSending(true);
    try {
      const res = await fetch(`${BACKEND}/api/ai/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          messages: history.map(m => ({ role: m.role, content: m.content })),
          custom_system_prompt: config.system_prompt,
        }),
      });
      const data = await res.json();
      setMessages(prev => [...prev, { role: 'assistant', content: data.content || data.error || 'Erreur.' }]);
    } catch {
      setMessages(prev => [...prev, { role: 'assistant', content: '⚠️ Connexion impossible. Réessaie.' }]);
    } finally {
      setSending(false);
      setTimeout(() => inputRef.current?.focus(), 50);
    }
  }

  if (notFound) return (
    <div style={{ minHeight: '100vh', background: '#080f1a', display: 'flex', alignItems: 'center', justifyContent: 'center', flexDirection: 'column', gap: 16, color: '#fff', fontFamily: 'system-ui, sans-serif' }}>
      <AlertCircle size={48} color="#ED1847" />
      <div style={{ fontSize: 20, fontWeight: 700 }}>IA introuvable</div>
      <div style={{ color: 'rgba(255,255,255,0.4)', fontSize: 14 }}>Ce lien ne correspond à aucune IA déployée.</div>
    </div>
  );

  if (!config) return (
    <div style={{ minHeight: '100vh', background: '#080f1a', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
      <Loader2 size={32} color="#009EDB" style={{ animation: 'spin 1s linear infinite' }} />
      <style>{`@keyframes spin{from{transform:rotate(0deg)}to{transform:rotate(360deg)}}`}</style>
    </div>
  );

  return (
    <div style={{ minHeight: '100vh', background: '#080f1a', display: 'flex', flexDirection: 'column', fontFamily: 'system-ui, sans-serif' }}>
      <style>{`@keyframes spin{from{transform:rotate(0deg)}to{transform:rotate(360deg)}} * { box-sizing: border-box; } ::-webkit-scrollbar{width:4px} ::-webkit-scrollbar-track{background:transparent} ::-webkit-scrollbar-thumb{background:rgba(0,158,219,0.3);border-radius:4px}`}</style>

      {/* Header */}
      <div style={{ padding: '16px 24px', borderBottom: '1px solid rgba(0,158,219,0.2)', background: 'rgba(0,158,219,0.05)', display: 'flex', alignItems: 'center', gap: 14, flexShrink: 0 }}>
        <div style={{ width: 42, height: 42, borderRadius: 12, background: 'linear-gradient(135deg,#009EDB,#0070a8)', display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
          <Bot size={20} color="#fff" />
        </div>
        <div style={{ flex: 1 }}>
          <div style={{ fontSize: 18, fontWeight: 800, color: '#fff', letterSpacing: '-0.3px' }}>{config.name}</div>
          {config.description && <div style={{ fontSize: 12, color: 'rgba(255,255,255,0.4)', marginTop: 2 }}>{config.description}</div>}
        </div>
        {config.group_name && (
          <div style={{ padding: '4px 12px', borderRadius: 100, background: 'rgba(0,158,219,0.15)', border: '1px solid rgba(0,158,219,0.3)', color: '#009EDB', fontSize: 11, fontWeight: 600 }}>
            {config.group_name}
          </div>
        )}
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <div style={{ width: 7, height: 7, borderRadius: '50%', background: '#72BF44', boxShadow: '0 0 6px #72BF44' }} />
          <span style={{ fontSize: 11, color: 'rgba(255,255,255,0.4)' }}>En ligne</span>
        </div>
      </div>

      {/* Powered by */}
      <div style={{ textAlign: 'center', padding: '8px 0', borderBottom: '1px solid rgba(255,255,255,0.04)', background: 'rgba(0,0,0,0.3)' }}>
        <span style={{ fontSize: 10, color: 'rgba(255,255,255,0.2)', letterSpacing: '0.1em', textTransform: 'uppercase' }}>
          Propulsé par <span style={{ color: 'rgba(0,158,219,0.5)' }}>Xeltis AI</span> · Claude Sonnet
        </span>
      </div>

      {/* Messages */}
      <div style={{ flex: 1, overflowY: 'auto', padding: '24px 24px 16px', maxWidth: 720, margin: '0 auto', width: '100%' }}>
        {messages.length === 0 && (
          <div style={{ textAlign: 'center', paddingTop: 60 }}>
            <div style={{ width: 64, height: 64, borderRadius: 20, margin: '0 auto 16px', background: 'linear-gradient(135deg,rgba(0,158,219,0.2),rgba(0,112,168,0.1))', border: '1px solid rgba(0,158,219,0.3)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
              <Sparkles size={28} color="#009EDB" />
            </div>
            <div style={{ fontSize: 16, fontWeight: 700, color: '#fff', marginBottom: 8 }}>Bonjour ! Je suis {config.name}.</div>
            <div style={{ fontSize: 13, color: 'rgba(255,255,255,0.4)', lineHeight: 1.6, maxWidth: 400, margin: '0 auto' }}>
              {config.description || 'Pose-moi ta première question pour commencer.'}
            </div>
          </div>
        )}

        {messages.map((msg, i) => (
          <div key={i} style={{ display: 'flex', flexDirection: msg.role === 'user' ? 'row-reverse' : 'row', gap: 10, marginBottom: 16 }}>
            {msg.role === 'assistant' && (
              <div style={{ width: 32, height: 32, borderRadius: 10, flexShrink: 0, marginTop: 2, background: 'linear-gradient(135deg,#009EDB,#0070a8)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                <Bot size={16} color="#fff" />
              </div>
            )}
            <div style={{
              maxWidth: '78%', padding: '12px 16px',
              borderRadius: msg.role === 'user' ? '18px 4px 18px 18px' : '4px 18px 18px 18px',
              background: msg.role === 'user' ? 'linear-gradient(135deg,#009EDB,#0070a8)' : 'rgba(255,255,255,0.07)',
              color: '#fff', fontSize: 14, lineHeight: 1.65,
              whiteSpace: 'pre-wrap', wordBreak: 'break-word',
              border: msg.role === 'assistant' ? '1px solid rgba(255,255,255,0.08)' : 'none',
            }}>
              {msg.content}
            </div>
          </div>
        ))}

        {sending && (
          <div style={{ display: 'flex', gap: 10, marginBottom: 16 }}>
            <div style={{ width: 32, height: 32, borderRadius: 10, background: 'linear-gradient(135deg,#009EDB,#0070a8)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
              <Bot size={16} color="#fff" />
            </div>
            <div style={{ padding: '12px 16px', borderRadius: '4px 18px 18px 18px', background: 'rgba(255,255,255,0.07)', border: '1px solid rgba(255,255,255,0.08)', display: 'flex', alignItems: 'center', gap: 8 }}>
              <Loader2 size={14} color="#009EDB" style={{ animation: 'spin 1s linear infinite' }} />
              <span style={{ fontSize: 13, color: 'rgba(255,255,255,0.4)' }}>En train de réfléchir…</span>
            </div>
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      {/* Input */}
      <div style={{ padding: '16px 24px 24px', borderTop: '1px solid rgba(255,255,255,0.08)', background: 'rgba(0,0,0,0.4)' }}>
        <div style={{ maxWidth: 720, margin: '0 auto', display: 'flex', gap: 10, alignItems: 'flex-end', background: 'rgba(255,255,255,0.06)', borderRadius: 16, border: '1px solid rgba(255,255,255,0.1)', padding: '10px 10px 10px 16px' }}>
          <textarea
            ref={inputRef}
            autoFocus
            rows={1}
            value={input}
            onChange={e => { setInput(e.target.value); e.target.style.height = 'auto'; e.target.style.height = Math.min(e.target.scrollHeight, 140) + 'px'; }}
            onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); } }}
            placeholder="Tape ta question ici…"
            style={{ flex: 1, background: 'none', border: 'none', outline: 'none', resize: 'none', color: '#fff', fontSize: 14, lineHeight: 1.5, maxHeight: 140, overflowY: 'auto', fontFamily: 'inherit' }}
          />
          {messages.length > 0 && (
            <button onClick={() => setMessages([])} title="Réinitialiser" style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'rgba(255,255,255,0.3)', padding: '6px', borderRadius: 8, flexShrink: 0 }} onMouseOver={e => e.currentTarget.style.color = '#fff'} onMouseOut={e => e.currentTarget.style.color = 'rgba(255,255,255,0.3)'}>
              <RotateCcw size={15} />
            </button>
          )}
          <button
            onClick={() => send()}
            disabled={!input.trim() || sending}
            style={{ width: 38, height: 38, borderRadius: 10, border: 'none', cursor: input.trim() && !sending ? 'pointer' : 'not-allowed', flexShrink: 0, background: input.trim() && !sending ? 'linear-gradient(135deg,#009EDB,#0070a8)' : 'rgba(255,255,255,0.08)', color: input.trim() && !sending ? '#fff' : 'rgba(255,255,255,0.3)', display: 'flex', alignItems: 'center', justifyContent: 'center', transition: 'all 0.2s' }}
          >
            <Send size={16} />
          </button>
        </div>
        <div style={{ textAlign: 'center', marginTop: 8, fontSize: 11, color: 'rgba(255,255,255,0.15)' }}>
          Entrée pour envoyer · Maj+Entrée pour nouvelle ligne
        </div>
      </div>
    </div>
  );
}
