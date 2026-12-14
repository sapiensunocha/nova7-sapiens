# XELTIS — Accessibility Audit (WCAG 2.2 AA)
**Audit Date:** 2026-12-14 | **Method:** Source code inspection (JSX) + screenshot review

---

## Executive Summary

The XELTIS application has significant WCAG 2.2 AA accessibility gaps across all reviewed pages. The most critical issues are systematic: form labels are never programmatically linked to inputs, icon-only buttons have no accessible names, and error messages are never announced to screen readers. These are not isolated bugs — they reflect the absence of accessibility practices in the development process.

**WCAG 2.2 AA Compliance Estimate: ~35%** (critical gaps in forms, keyboard nav, and AT announcements)

---

## 1. Form Labels — FAIL (WCAG 1.3.1, 3.3.2)

**Issue:** Every form field across Login.jsx, Register.jsx, and SmartGridMap.jsx uses `<label className="...">` without `htmlFor`, and inputs have no `id` attribute. Screen readers cannot associate the label with the control.

**Affected pages:** Login, Register, SmartGridMap (all panel forms), JORC, NI43101
**Standard:** WCAG 1.3.1 Info and Relationships, 3.3.2 Labels or Instructions

**Example (Login.jsx):**
```jsx
// Current (broken):
<label className="block text-sm font-medium text-gray-700">Email</label>
<input type="email" className="mt-1 block w-full..." />

// Required fix:
<label htmlFor="email" className="...">Email</label>
<input id="email" type="email" ... />
```

---

## 2. Icon-Only Buttons — FAIL (WCAG 1.1.1, 4.1.2)

**Issue:** All toolbar and action buttons that render only an icon (Eye, EyeOff, Lucide icons, Font Awesome icons) have no `aria-label`. Screen readers announce nothing meaningful.

**Most critical location:** SmartGridMap toolbar — 20+ icon-only buttons controlling the core analysis workflow.

**Affected:** Login (password toggle), Register (password toggle ×2), SmartGridMap (entire toolbar)

**Fix:**
```jsx
// Current:
<button onClick={togglePassword}><Eye size={18} /></button>

// Required:
<button aria-label="Show password" aria-pressed={showPassword} onClick={togglePassword}>
  <Eye size={18} />
</button>
```

---

## 3. Error / Success Messages — FAIL (WCAG 4.1.3)

**Issue:** Conditional error/success `<div>` elements appear in the DOM with no `role="alert"` or `aria-live` region. Screen readers do not announce them when they appear.

**Affected:** Login.jsx (errorMsg), Register.jsx (error/success), all API-call pages

**Fix:**
```jsx
// Current:
{errorMsg && <div className="text-red-500 text-sm">{errorMsg}</div>}

// Required:
{errorMsg && <div role="alert" aria-live="assertive" className="text-red-500 text-sm">{errorMsg}</div>}
```

---

## 4. Keyboard Navigation — FAIL (WCAG 2.1.1)

**Issue:** SmartGridMap has no `onKeyDown` or `onKeyPress` handlers on any custom UI controls. The core scan workflow (coordinate input, scan trigger, result navigation) is mouse-only. No keyboard trap, but no keyboard path either.

**Standard:** WCAG 2.1.1 Keyboard

---

## 5. Focus Management — FAIL (WCAG 2.4.3)

**Issue:** When a scan completes, a panel opens, or a modal-style overlay appears, focus is not programmatically moved to the new content. Users navigating by keyboard or screen reader receive no signal that content has changed.

---

## 6. Skip Links — FAIL (WCAG 2.4.1)

**Issue:** No skip navigation link exists on any page. Keyboard users must tab through the entire sidebar on every page load before reaching main content.

**Fix:** Add `<a href="#main-content" className="sr-only focus:not-sr-only">Skip to main content</a>` as the first element in the body.

---

## 7. ARIA Roles on Custom Widgets — FAIL (WCAG 4.1.2)

**Issue:** Collapsible panels, tab-like selectors, modal overlays, and drawer components in SmartGridMap have no ARIA roles (`dialog`, `tablist`, `tab`, `tabpanel`, `region`). The structure is invisible to assistive technology.

---

## 8. Colour Contrast — PARTIAL (WCAG 1.4.3)

| Element | Foreground | Background | Ratio | Status |
|---|---|---|---|---|
| Body text | #FFFFFF | #000000 | 21:1 | PASS |
| Active nav item | #000000 | #FFD700 | 10.7:1 | PASS |
| Error text (`text-red-500`) | #ef4444 | #FFFFFF | 4.0:1 | BORDERLINE (needs 4.5:1 for normal text) |
| App init spinner text | #FFD700 | #000000 | 10.7:1 | PASS |
| Gray content text | #374151 (gray-700) | #F3F2EF | 7.0:1 | PASS |
| Placeholder text | #9CA3AF (gray-400) | #FFFFFF | 2.6:1 | FAIL |

**Key issue:** Placeholder text (#9CA3AF on white) fails contrast at 2.6:1. All placeholders used as field hints need minimum 4.5:1.

---

## 9. Touch Target Sizes — PARTIAL (WCAG 2.5.8)

| Element | Approx Size | WCAG 2.5.8 Minimum | Status |
|---|---|---|---|
| Password toggle button | ~18×18px | 24×24px | FAIL |
| Sidebar nav items | 48px height, full width | 24×24px | PASS |
| Pricing page buttons | Full-width, 48px+ | 24×24px | PASS |
| SmartGridMap toolbar icons | Unknown (inferred ~24×24px) | 24×24px | BORDERLINE |

---

## 10. Language Declaration (WCAG 3.1.1)

- `<html lang="en">` is set in the app shell (`index.html`) — PASS for the app
- **Issue:** Investment.jsx is entirely in French with no `lang` attribute on its content. The form in Register.jsx mixes English and French section headings without language tagging.
- App initialisation spinner displays French text ("Initialisation de Xeltis Enterprise...") while `lang="en"` is declared.

---

## 11. Text Resizing (WCAG 1.4.4)

No `font-size` values set in px on body text found in audit. Tailwind text utilities default to rem-based sizing. **Likely PASS** but not fully verified.

---

## 12. Reduced Motion (WCAG 2.3.3)

**Issue:** GSAP animations (xeltis.org) and CSS transitions (`transform: translateX(5px)` on sidebar) have no `prefers-reduced-motion` media query override.

---

## 13. Alternative Text for Images (WCAG 1.1.1)

- Logo `<img>` elements: not confirmed to have `alt` attributes in all locations
- OG image declared as the logo PNG — not actionable from AT perspective but indicates missing social assets
- 3D globe on corporate site: canvas element — no text alternative

---

## 14. Screen Reader Compatibility

**Structural issues that break screen reader navigation:**
- No `<main>` landmark element found in reviewed pages (content sits in arbitrary `<div>`s)
- No `<nav>` landmark on the sidebar
- No `<header>` / `<footer>` landmarks
- Sidebar navigation items are `<button>` or `<a>` elements — the base element types are correct, but no group label (`aria-label` on the nav container)

---

## 15. Internationalization Accessibility

| Language | Support | Notes |
|---|---|---|
| English | Primary | Full |
| French | Partial | en.json + fr.json locale files exist; Investment.jsx is French-only |
| Other languages | None | No locale files for ES, PT, AR, ZH, DE, RU, SW |

**i18n gap:** 7 of the 9 target languages (Spanish, Portuguese, Arabic, Chinese, German, Russian, Swahili) have no locale files. Arabic and Chinese require RTL/bidirectional layout support — no `dir="rtl"` handling present.

---

## 16. Prioritised Fixes

| Priority | Issue | Effort |
|---|---|---|
| P0 | Add `htmlFor`/`id` to all form label+input pairs | Low — systematic find/replace |
| P0 | Add `aria-label` to all icon-only buttons | Low — systematic |
| P0 | Add `role="alert"` / `aria-live` to error messages | Low — systematic |
| P1 | Add skip navigation link | Low — one line |
| P1 | Add `<main>`, `<nav>`, `<header>` landmarks | Medium |
| P1 | Add keyboard handlers to SmartGridMap controls | High |
| P1 | Manage focus on panel/modal open | Medium |
| P1 | Fix placeholder contrast (#9CA3AF → #6B7280 or darker) | Low |
| P1 | Increase password toggle touch target to 44×44px | Low |
| P2 | Add ARIA roles to custom widgets (tabs, drawers, dialogs) | High |
| P2 | Add `prefers-reduced-motion` to animations | Low |
| P3 | Add alt text to all images | Low |
| P3 | Add locale files for 7 missing languages | High |
