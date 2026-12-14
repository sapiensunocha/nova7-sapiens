import { createClient } from '@supabase/supabase-js';

const supabaseUrl =
  import.meta.env.VITE_SUPABASE_URL ||
  'https://weabfpujnqiefcoypybf.supabase.co';

// Public anon key — intentional, Supabase RLS is the security boundary // gitleaks:allow
const supabaseAnonKey =
  import.meta.env.VITE_SUPABASE_ANON_KEY ||
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6IndlYWJmcHVqbnFpZWZjb3lweWJmIiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzA0MzgzMTcsImV4cCI6MjA4NjAxNDMxN30.WvkYDssgvPRSVghDwPsioNQu5Z9ecPpiNCpSMPQiEd0'; // gitleaks:allow

export const supabase = createClient(supabaseUrl, supabaseAnonKey);
