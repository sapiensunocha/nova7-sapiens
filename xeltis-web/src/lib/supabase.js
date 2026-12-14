import { createClient } from '@supabase/supabase-js';

const supabaseUrl =
  import.meta.env.VITE_SUPABASE_URL ||
  'https://weabfpujnqiefcoypybf.supabase.co';

// Public anon key — intentional, Supabase RLS is the security boundary // gitleaks:allow
const supabaseAnonKey =
  import.meta.env.VITE_SUPABASE_ANON_KEY ||
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6IndlYWJmcHVqbnFpZWZjb3lwemJmIiwicm9sZSI6ImFub24iLCJpYXQiOjE3MTg4ODQ2NjcsImV4cCI6MjAzNDQ2MDY2N30.Rk3SgwHFi2vQhHWrJyLnP6b0wlC_FXa2Fgz8_G-N7RA'; // gitleaks:allow

export const supabase = createClient(supabaseUrl, supabaseAnonKey);
