import { createClient } from '@supabase/supabase-js';

const supabaseUrl =
  import.meta.env.VITE_SUPABASE_URL ||
  'https://weabfpujnqiefcoypybf.supabase.co';

// Public anon key — intentional, Supabase RLS is the security boundary // gitleaks:allow
const supabaseAnonKey =
  import.meta.env.VITE_SUPABASE_ANON_KEY ||
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6IndlYWJmcHVqbnFpZWZjb3lweWJmIiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzA0MzgzMTcsImV4cCI6MjA4NjAxNDMxN30.WvkYDssgvPRSVghDwPsioNQu5Z9ecPpiNCpSMPQiEd0'; // gitleaks:allow

// Clear stale auth session from previous API key rotation (2026-02-07)
try {
  const KEY = `sb-${supabaseUrl.split('//')[1].split('.')[0]}-auth-token`;
  const raw = localStorage.getItem(KEY);
  if (raw) {
    const s = JSON.parse(raw);
    // Tokens issued before key rotation (epoch 1770438317) will always fail to refresh
    if (!s?.expires_at || s.expires_at < 1770000000) localStorage.removeItem(KEY);
  }
} catch {}

export const supabase = createClient(supabaseUrl, supabaseAnonKey);
