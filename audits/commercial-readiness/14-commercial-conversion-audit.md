# XELTIS — Commercial Conversion Audit
**Audit Date:** 2026-12-14

---

## Executive Summary

XELTIS has a fully functional backend Stripe integration (12 price IDs, working webhook, Supabase subscription tracking) but **zero self-serve revenue is possible today**. Every monetisation path currently requires a manual email exchange with `sapiens@xeltis.org`. This is the highest-priority commercial fix before any marketing campaign.

---

## 1. Discovery to First Impression

### From Google Search
1. User searches "AI mineral exploration Africa" or "JORC report online"
2. `app.xeltis.org` may appear in results (SPA SEO is weak)
3. User clicks → sees `Initialisation de Xeltis Enterprise...` spinner → redirected to `/login`
4. User sees a login form with no product context

**Conversion impact:** Immediate abandonment risk. The user does not know what they registered for.

### From xeltis.org
1. User visits corporate site
2. Reads "Sovereign Earth Intelligence & Asset Monitoring"
3. Navigates to nova7.html — learns about the product
4. Clicks link → `app.xeltis.org` → sees login wall

**Conversion impact:** Better context, but still hits login wall without trying the product.

---

## 2. Homepage Assessment

**Current state of `app.xeltis.org/`:** A session router. The only visible content is a black screen, yellow spinner, and "Initialisation de Xeltis Enterprise..." before redirecting to `/login`.

**Missing elements:**
- Product headline / value proposition
- Product screenshots or demo video
- Feature highlights
- Social proof (testimonials, case studies, partner logos)
- Pricing preview
- Primary CTA ("Try a free scan" / "Get started" / "See it work")
- Secondary CTA ("Contact sales" / "Book a demo")
- Trust signals (security, privacy, scientific methodology)

**Recommended homepage structure:**
```
1. Hero: "Screen any mineral prospect in 60 seconds" + map screenshot + CTA
2. How it works: 3 steps (pick location → scan → get JORC report)
3. Sample output: redacted JORC PDF preview
4. Pricing: plan cards with working checkout buttons
5. Social proof: 1-2 testimonials or case studies
6. Trust section: methodology link, E0 limitations, privacy
7. Footer: links, legal, contact
```

---

## 3. Pricing Page Assessment

The pricing page exists and is well-structured. Plans are clearly presented:

| Plan | Price | CTA | CTA Status |
|---|---|---|---|
| Scout | $65/mo | "Get Started" | ❌ Dead button |
| Explorer | $199/mo | "Get Started" | ❌ Dead button |
| Junior Miner | $499/mo | "Subscribe" | ❌ Dead button |
| Enterprise | Custom | "Contact Sales" | ⚠️ Opens mailto |
| Basic Scan | $2 | "Order Now" | ❌ Dead button (assumed) |
| JORC Report | $99 | "Order Now" | ❌ Dead button (assumed) |
| Ground Truth Lite | $42,000 | "Request Program" | ⚠️ Opens mailto |
| Ground Truth Standard | $145,000 | "Request Program" | ⚠️ Opens mailto |

**All 8 primary CTAs are non-functional for self-service.** The backend is complete — fixing the frontend connection is a small engineering task.

**Missing from pricing page:**
- FAQ section ("What happens after I subscribe?", "Can I cancel?", "Is there a free trial?")
- Sample output download (see a real JORC report)
- Comparison table vs competitors
- Annual billing option (typically 20% discount)
- Starter plan ($0 free tier) to remove friction

---

## 4. Registration Friction Analysis

**Current registration flow: 12+ mandatory fields**

| Field | Category | Recommendation |
|---|---|---|
| Full name | Keep | Needed |
| Email | Keep | Needed |
| Password | Keep | Needed |
| Phone number | Defer | Ask at checkout, not registration |
| Country | Defer | Collect on first scan or profile |
| City | Remove | Not needed for core product |
| Date of birth | Defer | Only needed for compliance — ask at checkout |
| Professional role | Keep | 1 dropdown — high value for segmentation |
| Organisation name | Defer | Ask after first scan |
| Organisation type | Defer | Ask after first scan |
| Activity description | Remove | Too much at registration |
| 3 consent checkboxes | Keep | Required |

**Recommended minimum registration:** Email, password, full name, role (dropdown) + 2 consent checkboxes = **5 fields**. Everything else collected progressively.

**Industry benchmark:** Figma: 3 fields. Notion: 2 fields. Linear: 2 fields. XELTIS: 12+.

---

## 5. Stripe Integration Gap Analysis

| Component | Status |
|---|---|
| `stripe` Python SDK | ✅ Installed |
| Stripe Secret Key | ✅ From env var |
| Webhook Secret | ✅ From env var |
| `/api/payments/create-checkout` | ✅ Creates real Stripe session |
| `/api/payments/webhook` | ✅ Handles completion, subscription update/delete |
| Supabase subscription tables | ✅ Written on webhook completion |
| Scan credit management | ✅ Written on webhook completion |
| **Frontend CTA → checkout session** | ❌ **MISSING** |
| Stripe.js / `@stripe/stripe-js` | ❌ Not in package.json |

**What's needed:**
```jsx
// In Pricing.jsx, for each plan button:
const handleSubscribe = async (priceId) => {
  const res = await fetch('/api/payments/create-checkout', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ price_id: priceId, user_email: session.user.email })
  });
  const { url } = await res.json();
  window.location.href = url; // Redirect to Stripe Checkout
};
```

This is approximately 10 lines of code per button. The backend session creation already works.

---

## 6. Free Tier / Trial Assessment

**Current:** No free tier. No free trial. No demo scan.

**Impact:** Users must pay $2 (Basic Scan) before experiencing the core product value. The payment path for that $2 scan is currently broken. This means zero users can try the product without manually contacting the team.

**Recommendation:** Implement a free tier with:
- 2 basic scans per month (no credit card required)
- Results shown in-app with a "Export PDF" upsell
- Registration required (captures lead)
- Automatic email sequence after 2 free scans

This eliminates the most significant conversion barrier while still creating a path to paid conversion.

---

## 7. Trust Indicators Assessment

| Trust Signal | Present | Notes |
|---|---|---|
| Company name and legal status | Partial | "Xeltis International Ltd" in schema |
| Contact email | ✅ | contact@xeltis.org, sapiens@xeltis.org |
| Privacy policy | ✅ | /privacy-policy exists |
| Terms of service | ✅ | /terms-of-service exists |
| Named QP / Competent Person | ❌ | Named internally but not publicly |
| Customer testimonials | ❌ | None found |
| Case studies | ❌ | None found |
| Partner logos | ❌ | None found |
| Security certifications | ❌ | None found |
| "As seen in" press | ❌ | None found |
| Sample reports for download | ❌ | None found |
| Scientific methodology documentation | ❌ | Not public |
| Response time SLA | ❌ | Not stated |
| Money-back guarantee | ❌ | Not stated |

**For a $42K–$145K Ground Truth program**, the absence of any trust signals is a critical gap. No enterprise or institutional buyer will commit without social proof, methodology documentation, and verifiable credentials.

---

## 8. Enterprise Conversion Path

| Step | Current State | Required State |
|---|---|---|
| Discover enterprise plan | ✅ Pricing page shows "Enterprise: Custom" | ✅ |
| Initiate contact | ⚠️ Opens mailto — no form, no calendar | Calendar booking (Calendly/Cal.com) |
| Receive proposal | Unknown — manual | Templated proposal via email |
| Data room access | ❌ Not found | Dedicated secure link with product demo |
| Contract | ❌ Not found | DocuSign integration |
| Onboarding | ❌ No enterprise onboarding | Dedicated CSM touchpoint |

---

## 9. Conversion Funnel Summary

| Stage | Drop-off Risk | Current State |
|---|---|---|
| Awareness → Visit | High | No SEO content; login wall |
| Visit → Register | High | No landing page; 12+ fields |
| Register → First scan | Medium | Map is accessible post-login |
| First scan → Report | Low | JORC/NI43-101 work |
| Report → Payment | Critical | Checkout broken |
| Payment → Retention | Unknown | No retention mechanisms |

**Estimated current conversion rate from visit to paid customer: near 0%** due to broken checkout, absent landing page, and no free trial.

---

## 10. Priority Conversion Fixes

| Priority | Fix | Effort | Expected Impact |
|---|---|---|---|
| P0 | Wire Pricing CTA buttons to `/api/payments/create-checkout` | 1–2 hours | Enables all self-serve revenue |
| P0 | Create a public landing page at `/` (replace Home.jsx session router) | 2–3 days | Reduces bounce from cold visitors |
| P0 | Implement 2 free scans per month (no card required) | 1–2 days | Removes biggest registration friction |
| P1 | Reduce registration form to 5 fields | 2–4 hours | Doubles registration conversion |
| P1 | Add calendar booking link to Enterprise CTA | 30 minutes | Improves enterprise conversion |
| P1 | Add downloadable sample JORC PDF to pricing page | 1 hour | Increases Ground Truth conversions |
| P1 | Add FAQ section to pricing page | 2–3 hours | Reduces support emails, improves SEO |
| P2 | Add 1–3 testimonials or case studies | 1–2 days | Increases trust |
| P2 | Publish named QP on website | 30 minutes | Critical for professional audience |
| P2 | Add annual billing option (20% discount) | 2–3 hours | Increases ARPU |
| P3 | Add in-app scan usage counter + upgrade prompt | 1 day | Conversion from free to paid |
