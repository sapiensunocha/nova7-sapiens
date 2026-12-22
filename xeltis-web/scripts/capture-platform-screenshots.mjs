/**
 * Platform screenshot capture — Playwright
 * Injects a mock session, skips the onboarding modal, then screenshots
 * every key NOVA7 page at 1440×900 desktop resolution.
 * Output: xeltis-web/public/platform-screenshots/<name>.png
 *
 * Usage:  node scripts/capture-platform-screenshots.mjs
 * Requires: dev server already running on http://localhost:5175
 */

import { chromium } from 'playwright';
import { mkdirSync } from 'fs';
import { fileURLToPath } from 'url';
import path from 'path';

const BASE = 'http://localhost:5175';
const OUT  = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../public/platform-screenshots');
mkdirSync(OUT, { recursive: true });

const MOCK_SESSION = {
  access_token: 'mock_access_token_for_testing',
  refresh_token: 'mock_refresh_token',
  expires_at: Math.floor(Date.now() / 1000) + 86400,
  token_type: 'bearer',
  user: {
    id: 'test-user-id',
    email: 'test@xeltis.org',
    email_confirmed_at: new Date().toISOString(),
    role: 'authenticated',
    user_metadata: { full_name: 'Test User' },
  },
};

async function inject(page) {
  await page.goto(BASE, { waitUntil: 'domcontentloaded' });
  await page.evaluate((session) => {
    // Inject Supabase auth token
    localStorage.setItem('sb-weabfpujnqiefcoypybf-auth-token', JSON.stringify(session));
    // Skip onboarding modal for this user ID
    localStorage.setItem(`xeltis_onboarding_v1_${session.user.id}`, '1');
    localStorage.setItem('xeltis_onboarding_v1', '1');
  }, MOCK_SESSION);
}

async function snap(page, route, name, { fullPage = true, waitFor = null } = {}) {
  await page.goto(`${BASE}${route}`, { waitUntil: 'networkidle', timeout: 30_000 });
  if (waitFor) await page.waitForSelector(waitFor, { timeout: 10_000 }).catch(() => {});
  // Dismiss any modal that might have appeared
  const closeBtn = page.locator('button[aria-label="Close"], button:has-text("Skip"), button:has-text("Skip for now")');
  if (await closeBtn.count() > 0) await closeBtn.first().click().catch(() => {});
  await page.waitForTimeout(800);
  const file = path.join(OUT, `${name}.png`);
  await page.screenshot({ path: file, fullPage });
  console.log(`  ✓  ${name}.png  →  ${route}`);
  return file;
}

(async () => {
  const browser = await chromium.launch({ headless: true });
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();

  console.log('\n📸  NOVA7 Platform Screenshot Capture\n');

  // ── 1. Inject session ──────────────────────────────────────────────────────
  await inject(page);

  // ── 2. Protected platform pages ───────────────────────────────────────────
  const routes = [
    { route: '/map',       name: 'platform-map',       waitFor: '.leaflet-container, canvas, [class*="map"]' },
    { route: '/dashboard', name: 'platform-dashboard',  waitFor: null },
    { route: '/twin',      name: 'platform-twin',       waitFor: 'canvas, [class*="three"], [class*="viewer"]' },
    { route: '/chain',     name: 'platform-chain',      waitFor: null },
    { route: '/field',     name: 'platform-field',      waitFor: null },
    { route: '/devices',   name: 'platform-devices',    waitFor: null },
    { route: '/defense',   name: 'platform-defense',    waitFor: null },
    { route: '/xeltis-standard', name: 'platform-standard', waitFor: null },
    { route: '/xeltis-ai', name: 'platform-xeltisai',   waitFor: null },
    { route: '/stockpile', name: 'platform-stockpile',  waitFor: null },
    { route: '/agriculture', name: 'platform-agriculture', waitFor: null },
    { route: '/rock-scanner', name: 'platform-rockscanner', waitFor: null },
    { route: '/land-intel',   name: 'platform-landintel',   waitFor: null },
  ];

  for (const r of routes) {
    try {
      await snap(page, r.route, r.name, { fullPage: false, waitFor: r.waitFor });
    } catch (e) {
      console.warn(`  ⚠  ${r.name}: ${e.message.split('\n')[0]}`);
    }
  }

  // ── 2b. Special: JORC page — dismiss the pre-JORC modal first ─────────────
  try {
    await page.goto(`${BASE}/jorc`, { waitUntil: 'networkidle', timeout: 30_000 });
    await page.waitForTimeout(1000);
    // Click the X close button on the pre-JORC modal
    const closeBtn = page.locator('button[aria-label="Close"], button:has-text("×"), button:has-text("✕"), [class*="close"]').first();
    if (await closeBtn.count() > 0) await closeBtn.click();
    // Try clicking the X in the top-right corner of a dialog
    await page.keyboard.press('Escape');
    await page.waitForTimeout(800);
    await page.screenshot({ path: path.join(OUT, 'platform-jorc-form.png'), fullPage: false });
    console.log('  ✓  platform-jorc-form.png  →  /jorc (modal dismissed)');
  } catch (e) {
    console.warn(`  ⚠  platform-jorc-form: ${e.message.split('\n')[0]}`);
  }

  // ── 2c. NI43-101 page ──────────────────────────────────────────────────────
  try {
    await page.goto(`${BASE}/ni43101`, { waitUntil: 'networkidle', timeout: 30_000 });
    await page.waitForTimeout(800);
    await page.screenshot({ path: path.join(OUT, 'platform-ni43101.png'), fullPage: false });
    console.log('  ✓  platform-ni43101.png  →  /ni43101');
  } catch (e) {
    console.warn(`  ⚠  platform-ni43101: ${e.message.split('\n')[0]}`);
  }

  // ── 2d. XELTIS STANDARD scrolled to show the pillar grid ──────────────────
  try {
    await page.goto(`${BASE}/xeltis-standard`, { waitUntil: 'networkidle', timeout: 30_000 });
    await page.waitForTimeout(800);
    await page.evaluate(() => window.scrollBy(0, 500));
    await page.waitForTimeout(400);
    await page.screenshot({ path: path.join(OUT, 'platform-standard-pillars.png'), fullPage: false });
    console.log('  ✓  platform-standard-pillars.png  →  /xeltis-standard (scrolled)');
  } catch (e) {
    console.warn(`  ⚠  platform-standard-pillars: ${e.message.split('\n')[0]}`);
  }

  // ── 2e. Stockpile page scrolled to show the satellite map fully ────────────
  try {
    await page.goto(`${BASE}/stockpile`, { waitUntil: 'networkidle', timeout: 30_000 });
    await page.waitForTimeout(1000);
    // Click "Satellite" toggle if present
    const satBtn = page.locator('button:has-text("Satellite"), label:has-text("Satellite")').first();
    if (await satBtn.count() > 0) await satBtn.click();
    await page.waitForTimeout(1000);
    await page.screenshot({ path: path.join(OUT, 'platform-satellite-map.png'), fullPage: false });
    console.log('  ✓  platform-satellite-map.png  →  /stockpile (satellite mode)');
  } catch (e) {
    console.warn(`  ⚠  platform-satellite-map: ${e.message.split('\n')[0]}`);
  }

  // ── 3. Public pages (no session needed) ───────────────────────────────────
  const publicRoutes = [
    { route: '/',                 name: 'public-home' },
    { route: '/nova7',            name: 'public-nova7' },
    { route: '/mineral-exploration', name: 'public-mineral-exploration' },
    { route: '/methodology',      name: 'public-methodology' },
    { route: '/pricing',          name: 'public-pricing' },
  ];

  for (const r of publicRoutes) {
    try {
      await snap(page, r.route, r.name, { fullPage: false });
    } catch (e) {
      console.warn(`  ⚠  ${r.name}: ${e.message.split('\n')[0]}`);
    }
  }

  await browser.close();
  console.log(`\n✅  Done — screenshots saved to:\n   ${OUT}\n`);
})();
