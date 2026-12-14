# XELTIS — AI Search Discoverability Audit
**Audit Date:** 2026-12-14
**Note:** Live AI search results cannot be verified without web access. This audit evaluates what AI systems would likely find about XELTIS based on publicly accessible content, structured data, and content quality. Claims about actual AI citations are marked as estimated.

---

## 1. What AI Search Systems Need

For a platform to appear in AI Overviews (Google), ChatGPT Search, Perplexity, Gemini, Copilot, or Claude web:

| Requirement | XELTIS Status |
|---|---|
| Publicly crawlable content explaining what the product is | PARTIAL (xeltis.org exists; app.xeltis.org is auth-gated SPA) |
| Clear entity definition (name, type, purpose) | PARTIAL (JSON-LD present on both domains) |
| Scientific methodology documentation | MISSING (no public /methodology page) |
| FAQs on the public website | MISSING |
| Scientific publications or citations | MISSING |
| Third-party references (press, analyst reports) | UNKNOWN |
| Consistent entity across domains | PARTIAL (xeltis.org ↔ app.xeltis.org schema `sameAs`) |
| robots.txt allowing crawlers | ✅ (app.xeltis.org allows all) |
| No AI crawler blocking (GPTBot, anthropic-ai, etc.) | ✅ (robots.txt only blocks /api/) |

---

## 2. Current Public Content Available to AI Crawlers

### app.xeltis.org (SPA — JavaScript rendering required)
- `index.html` meta description: "Xeltis is a verified mineral intelligence platform and commodity marketplace connecting global buyers with African suppliers."
- JSON-LD: Organization, WebSite, Service (13 products listed)
- Public pages with static content: `/pricing`, `/marketplace`, `/pitch-deck`, `/privacy-policy`, `/terms-of-service`
- Public pages that are thin/redirect: `/`, `/login`, `/register`

### xeltis.org (Static multi-page site — better crawlability)
- 17 static HTML pages
- JSON-LD: Corporation schema
- Pages: homepage, nova7, reports, mission, discover, projects, career, contact, geotrace, mozgis, drc, launches

**AI summary of likely discoverability:**
An AI system crawling xeltis.org would likely understand XELTIS as: a corporation offering Earth intelligence and mineral exploration services, with NOVA7 as a product, targeting DRC and Africa. The description "Sovereign Earth Intelligence" is distinct and memorable.

An AI system crawling app.xeltis.org would struggle: the homepage serves a React SPA that redirects to login, so the substance of the product (satellite scanning, JORC reports, ML prospectivity) is buried behind authentication.

---

## 3. Entity Consistency Audit

| Fact | xeltis.org | app.xeltis.org | Consistent? |
|---|---|---|---|
| Company name | XELTIS LTD | Xeltis International Ltd | ⚠️ Different legal names |
| Contact email | sapiens@xeltis.org | contact@xeltis.org | ⚠️ Different emails |
| tagline | Sovereign Earth Intelligence | Mineral Intelligence & Commodity Marketplace | ⚠️ Different (intentional?) |
| URL relationship | sameAs: app.xeltis.org | sameAs: xeltis.org | ✅ Linked |
| LinkedIn | linkedin.com/company/xeltis | Not declared | ⚠️ Only on xeltis.org |

**Recommendation:** Align legal name and contact email across both JSON-LD schemas. Two different names for the same entity creates ambiguity that AI systems may misinterpret.

---

## 4. What AI Systems Would Currently Answer

Based on available public content, here is what AI search would likely say about XELTIS:

| Question | Expected AI Answer | Quality |
|---|---|---|
| "What is XELTIS?" | "XELTIS (or Xeltis International Ltd) is an Earth intelligence and mineral exploration platform focused on Africa, particularly DRC and Central Africa. They provide satellite-based mineral analysis, commodity trading, and geological reporting services." | Reasonable |
| "What is NOVA7?" | "NOVA7 is Xeltis's main product — an AI-powered mineral intelligence platform that uses satellite data for mineral prospectivity mapping and report generation." | Limited detail |
| "What is the XELTIS STANDARD?" | Likely not known — no public page explains it | Missing |
| "How does XELTIS work?" | Very limited — no public methodology page | Missing |
| "XELTIS pricing" | "$65/mo Scout, $199/mo Explorer, $499/mo Junior Miner, $99 JORC report" | Partial (pricing page is indexable) |
| "XELTIS vs Goldspot" | Insufficient public content to compare | Missing |

---

## 5. Structured Data Assessment for AI Entities

### Strengths
- `Organization` schema with `knowsAbout` array (13 domains listed) — helps AI categorise XELTIS correctly
- `Service` schema with product catalog (13 offers) — helps AI understand commercial scope
- `sameAs` linking between xeltis.org and app.xeltis.org — establishes entity equivalence

### Gaps
- No `FAQPage` schema — missed opportunity for direct AI answer extraction
- No `HowTo` schema — could explain the scan workflow
- No `SoftwareApplication` schema — AI search may not recognise XELTIS as a software product
- No `Review` or `AggregateRating` schema (though no reviews currently exist)
- No `Article` or `BlogPosting` indexed content — no long-form content for AI to cite
- No `scienceAffiliation` or `researchOrganization` signals — limits credibility for scientific queries

---

## 6. Crawler Access Policy

| AI Crawler | Allowed by robots.txt? |
|---|---|
| Googlebot | ✅ (Allow: /) |
| GPTBot (OpenAI) | ✅ (not blocked) |
| anthropic-ai (Claude) | ✅ (not blocked) |
| Google-Extended (AI training) | ✅ (not blocked) |
| PerplexityBot | ✅ (not blocked) |
| BingBot | ✅ (not blocked) |

All AI crawlers are permitted. If XELTIS wants to be cited by AI search systems, the current policy is correct. If there is concern about training data use, `Disallow: /` for specific AI training crawlers (Google-Extended, GPTBot) can be added — but this reduces discoverability.

---

## 7. Strategy for Increasing Legitimate AI Citations

### Short-term (Low effort, High impact)
1. **Create a public `/about` or `/nova7` page** on `app.xeltis.org` with a clear explanation of: what XELTIS is, how NOVA7 works, what the XELTIS STANDARD is, evidence class framework (E0–E5)
2. **Add FAQPage JSON-LD** to the pricing page answering: "What is XELTIS?", "How much does a JORC report cost?", "Is XELTIS satellite analysis accurate?", "What minerals can XELTIS detect?"
3. **Align entity names** across both domains (legal name consistency)
4. **Publish a methodology page** explaining: Sentinel-2 spectral indices, MCDA, ML evidence class, E0 limitations

### Medium-term (Medium effort)
5. **Publish scientific blog posts** (3–5 articles) on:
   - "How satellite data detects iron oxide alteration zones"
   - "JORC 2012 vs NI 43-101: what African miners need to know"
   - "Machine learning prospectivity models: methods, limitations, E0 class"
6. **Add `SoftwareApplication` schema** to describe NOVA7 as a software product with features, pricing, and operating system
7. **Seek third-party mentions** — press coverage, LinkedIn articles, academic conference abstracts — that link to xeltis.org

### Long-term
8. **Publish a scientific validation report** of the ML model (after full 758-location training) — this would be a credible, citable document
9. **Submit to relevant directories**: G2, Capterra, Product Hunt, GetApp — third-party citations dramatically increase AI discoverability
10. **LinkedIn Company Page** — ensure it matches the website entity and links back
