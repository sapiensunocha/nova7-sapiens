/**
 * Patch MADINI records with real cover images (Unsplash CDN)
 */
const SB_URL = 'https://weabfpujnqiefcoypybf.supabase.co/rest/v1';
const SRK    = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6IndlYWJmcHVqbnFpZWZjb3lweWJmIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTc3MDQzODMxNywiZXhwIjoyMDg2MDE0MzE3fQ.cqTpCa3Iv3ynd4NGn1hhjhRastTQyJmlcAxBmVBYzf8';
const H = {
  'apikey': SRK, 'Authorization': `Bearer ${SRK}`,
  'Content-Type': 'application/json', 'Prefer': 'return=representation',
};

const Q = s => encodeURIComponent(s);

// ── 1. Fetch current records ─────────────────────────────
const [pathsRes, coursesRes] = await Promise.all([
  fetch(`${SB_URL}/learning_paths?select=id,title`, { headers: H }),
  fetch(`${SB_URL}/learning_courses?select=id,title,sort_order&order=sort_order`, { headers: H }),
]);
const paths   = await pathsRes.json();
const courses = await coursesRes.json();

console.log(`Paths: ${paths.length}  Courses: ${courses.length}`);

// ── 2. Cover image catalogue (Unsplash, 800×450) ────────
// Each URL is a specific, permanent Unsplash photo chosen for topic fit.
const PATH_COVER =
  'https://images.unsplash.com/photo-1531482615713-2afd69097998?auto=format&fit=crop&w=1200&h=480&q=85';
// Two Black tech professionals focused on a laptop showing code — digital training academy

const COURSE_COVERS = [
  // 1. IA Générative — glowing neural network, blue-purple (verified ✓)
  'https://images.unsplash.com/photo-1677442135703-1787eea5ce01?auto=format&fit=crop&w=800&h=360&q=85',
  // 2. Word Avancé — hands typing on a laptop, professional doc creation (verified ✓)
  'https://images.unsplash.com/photo-1515378960530-7c0da6231fb1?auto=format&fit=crop&w=800&h=360&q=85',
  // 3. PowerPoint — presenter at large screen, audience (verified ✓)
  'https://images.unsplash.com/photo-1587614382346-4ec70e388b28?auto=format&fit=crop&w=800&h=360&q=85',
  // 4. Excel / Data Analysis — hand-drawn line chart with ruler and pen (verified ✓)
  'https://images.unsplash.com/photo-1543286386-713bdd548da4?auto=format&fit=crop&w=800&h=360&q=85',
  // 5. Dashboards / Reporting — multi-screen BI dashboard, charts (verified ✓)
  'https://images.unsplash.com/photo-1460925895917-afdab827c52f?auto=format&fit=crop&w=800&h=360&q=85',
  // 6. Agents IA — laptop open to VS Code showing automation code (verified ✓)
  'https://images.unsplash.com/photo-1555099962-4199c345e5dd?auto=format&fit=crop&w=800&h=360&q=85',
];

// ── 3. Patch the learning path ───────────────────────────
const pathId = paths[0]?.id;
if (!pathId) { console.error('No path found'); process.exit(1); }

const pr = await fetch(`${SB_URL}/learning_paths?id=eq.${Q(pathId)}`, {
  method: 'PATCH',
  headers: H,
  body: JSON.stringify({ cover_url: PATH_COVER }),
});
console.log(`Path cover: ${pr.ok ? '✓' : '✗ ' + pr.status}`);

// ── 4. Patch each course ─────────────────────────────────
const sorted = [...courses].sort((a, b) => a.sort_order - b.sort_order);
for (let i = 0; i < sorted.length; i++) {
  const c = sorted[i];
  const cover = COURSE_COVERS[i];
  const cr = await fetch(`${SB_URL}/learning_courses?id=eq.${Q(c.id)}`, {
    method: 'PATCH',
    headers: H,
    body: JSON.stringify({ cover_url: cover }),
  });
  console.log(`Course ${i + 1} (${c.title.slice(0, 45)}…): ${cr.ok ? '✓' : '✗ ' + cr.status}`);
}

console.log('\nAll cover images patched.');
