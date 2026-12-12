# XELTIS / NOVA7 — EXISTING SYSTEM AUDIT
**Priority 0 — Engineering Checkpoint**
Audited: 2026-12-11 | Branch: main | Tag: audit-checkpoint-20261211
Auditor: Xeltis Engineering (via CLAUDE.md directive)

---

## 1. SYSTEM INVENTORY OVERVIEW

| Component | File | Lines | Status |
|---|---|---|---|
| Main server / route aggregator | `app.py` | 1,476 | Operational |
| Core scan engine | `gold.py` | ~1,500 | Operational with defects |
| Multi-AI consensus engine | `consensus_engine.py` | 318 | Operational |
| NI 43-101 report generator | `ni43101_reporter.py` | 881 | Operational |
| JORC report generator | `jorc_reporter.py` | 933 | Operational |
| Earth intelligence (Omni-sector) | `master_engine.py` | 266 | Operational with defects |
| Sentinel watch engine | `sentinel_engine.py` | 60 | DEFECTIVE — hallucination engine |
| Geologist agent | `agents/geologist_agent.py` | 35 | Partial (LLM wrapper only) |
| Spectral agent | `agents/spectral_agent.py` | 34 | Partial (LLM wrapper only) |
| Financial agent | `agents/financial_agent.py` | 37 | Partial (LLM wrapper only) |
| Dual standard reporter | `dual_standard_reporter.py` | — | Operational |
| Carbon reporter | `carbon_reporter.py` | — | Operational |
| Defense reporter | `defense_reporter.py` | — | Operational |
| Infrastructure reporter | `infrastructure_reporter.py` | — | Operational |
| Operations reporter | `operations_reporter.py` | — | Operational |
| Strategic reporter | `strategic_reporter.py` | — | Operational |
| Agriculture engine | `agriculture_engine.py` | — | Operational |
| Disaster engine | `disaster.py` | — | Operational |
| Mineral analysis | `mineral_analysis.py` | — | Operational |
| Stockpile API | `stockpile_api.py` | — | Operational |
| MICA cadastre | `mica_cadastre.py` | — | Operational |
| Marketplace API | `marketplace_api.py` | — | Operational |
| Shapefile upload | `shp_upload_engine.py` | — | Operational |
| CUAS engine | `cuas_engine.py` | — | Operational |
| Workforce | `xeltis_workforce.py` | — | Operational |

**React web frontend** (`xeltis-web/`): Full Vite/React SPA — Operational
**Android app** (`nova7-android/`): React Native/Expo — deployed Play Store, Operational
**Database**: Google Cloud SQL (PostgreSQL) + Supabase — Operational
**Deployment**: Google Cloud Run via `deploy.sh` — Operational

---

## 2. PRIORITY 0 DEFECTS — SCIENTIFIC AND TECHNICAL

### DEFECT D-01 — sentinel_engine.py: HALLUCINATION ENGINE (CRITICAL)

**File:** `sentinel_engine.py` | **Status:** Operational with defects → FRAUDULENT output

**What it claims to do:**
Persistent satellite change detection ("Sentinel Persistence Engine"). Activated via `/api/sentinel/activate`, checked via `/api/sentinel/check`.

**What it actually does:**
`/api/sentinel/check` sends a prompt to Groq asking it to *fabricate* a JSON object describing "a detected change." There is no satellite image comparison, no temporal analysis, no GEE query. The LLM is explicitly told to return `"change_detected": true` with made-up `delta_description`, `confidence_score`, and `alert_level`. The active_sentinels dictionary is in-memory only (lost on every restart).

**Specific code:**
```python
# sentinel_engine.py:38-50 — LLM told to invent a change detection result
prompt = f"""...Return ONLY a valid JSON object... "change_detected": true,
  "delta_description": "Provide a tactical description of the newly detected activity..."
```

**Impact:** Any client calling `/api/sentinel/check` receives convincing-looking JSON that is entirely fabricated by an LLM with no satellite data backing it. This is not a data limitation — it is by design. The endpoint presents hallucinated military intelligence as real satellite evidence.

**Classification:** Operational with defects — **Requires complete replacement with real multi-temporal GEE analysis before any client use.**

**Proposed fix:** Use GEE `ee.ImageCollection` diff between T1 and T2 composites; compute NDVI/SAR delta; threshold-based real change detection.

---

### DEFECT D-02 — master_engine.py: RANDOM CONFIDENCE SCORES (HIGH)

**File:** `master_engine.py:186-193` | **Status:** Operational with defects

**What it does:** The `/api/earth_intelligence` endpoint extracts REAL satellite pixel data via GEE (SRTM elevation, slope, Sentinel-2 NDVI/NDWI — which is good), then classifies points as ANOMALY or BASELINE based on NDVI deviation (which is a reasonable heuristic), then assigns:

```python
"confidence": random.randint(85, 99) if not is_anomaly else random.randint(65, 84),
"area": f"{round(random.uniform(10.0, 500.0), 1)} Acres",
```

Both values are **random numbers** with no relationship to the actual data. The area in acres is especially dangerous — it implies quantitative survey-grade measurement of a randomly generated number.

**Impact:** The confidence score returned to users has no scientific basis. The area figure is meaningless.

**Classification:** Operational with defects — fix by removing `random.*` and computing deterministic values from real pixel data.

---

### DEFECT D-03 — master_engine.py SECTOR_MAPPING for Mining (MEDIUM)

**File:** `master_engine.py:53-62`

The `SECTOR_MAPPING` for `"Mining / Geology"` maps to `("Elevation (m)", "elevation_m", "Terrain Slope (°)", "slope_deg")`. Elevation and slope are topographic metrics, not geological prospectivity indicators. The actual mining scan engine (`gold.py`) computes 20+ proper spectral and geophysical proxies (Iron Oxide, Hydroxyl, Silica, SAR Structural Complexity, ASTER TIR, Landsat Thermal, etc.). The master_engine's mining scan uses none of these.

**Impact:** When users use the GeoAI / Earth Intelligence endpoint for Mining/Geology, they receive elevation and slope — not the spectral alteration mapping that the gold.py engine provides.

**Proposed fix:** Route Mining/Geology sector through `gold.py`'s `compute_multimineral_proxies()` or add Iron/Clay/Silica index computation to master_engine.py for the mining sector.

---

### DEFECT D-04 — GEE Tile "alteration" Layer: WRONG BAND RATIO (HIGH)

**File:** `gold.py:273-275`

```python
elif layer_mode == 'alteration':
    s2 = ...
    image = s2.select('B4').divide(s2.select('B2'))  # B4/B2 = Red/Blue
```

B4/B2 is the **Red/Blue ratio** — it highlights red-colored soils and vegetation stress. It is **not** a hydrothermal alteration index. True alteration detection requires SWIR bands:
- Clay/Hydroxyl alteration: B11/B8A (confirmed correct in `compute_multimineral_proxies`)
- Iron oxide gossan: B4/B2 (acceptable as a proxy only — not labeled "alteration")
- Silicification: B12/B11

The tile is labeled "alteration" and shown to users as an alteration proxy, but it is a simple color ratio with no specific mineralogical meaning. The vis_params (`palette: ['blue','green','yellow','red']`) exaggerate any variation to look like systematic alteration zoning.

**Impact:** Users interpreting the alteration tile for exploration targeting are looking at a misleadingly-colored Red/Blue ratio.

**Proposed fix:** Replace with `s2.select('B11').divide(s2.select('B8A'))` for a true clay/hydroxyl index, or `s2.select('B12').divide(s2.select('B11'))` for silica index. Update label accordingly.

---

### DEFECT D-05 — Agents: LLM WRAPPERS WITH NO QUANTITATIVE ANALYSIS (MEDIUM)

**Files:** `agents/spectral_agent.py`, `agents/geologist_agent.py`, `agents/financial_agent.py`

All three agents are thin Groq API wrappers (~35 lines each). They send satellite stats as a text string to an LLM and ask it to reason about them. No mathematical computation is performed:

- **SpectralAgent:** Does not compute spectral correlation coefficients, does not compare indices against known mineral spectra libraries (USGS spectral library, ASTER mineral spectral signatures), does not apply SAM (Spectral Angle Mapper) or any quantitative spectral matching.
- **GeologistAgent:** Does not access the geological database directly — receives `historical_context` as a text string and passes it to the LLM.
- **FinancialAgent:** Does not perform deterministic NPV, IRR, or CapEx calculations. Asks the LLM to "calculate" these, which produces narrative financial language, not mathematical results.

The `ConsensusEngine` calls these agents but their outputs are not aggregated mathematically into the final MCDA score — the MCDA is computed separately in `assess_mineral_potential()` in `gold.py`. The agent outputs appear only in the AI narrative, not in the numerical confidence score.

**Classification:** Partial implementation — agents exist as narrative enrichment tools, not quantitative analysis engines. The directive requires true quantitative agents.

---

### DEFECT D-06 — Financial Model: GOLD-HARDCODED ASSUMPTIONS (MEDIUM)

**Files:** `ni43101_reporter.py`, `jorc_reporter.py`

The financial model uses:
- Gold price: $3,300/oz (hardcoded assumption — not fetched from live market)
- Recovery: 88% (gold CIL — not adjusted per commodity)
- Production: 2,500 tpd
- OPEX: $32/t
- Royalty: 5%
- CIT: 35%

For non-gold minerals (copper, cobalt, lithium, etc.), using gold's 88% CIL recovery, $32/t OPEX, and $/oz pricing unit is scientifically incorrect. Copper is priced in $/lb/tonne, lithium in $/tonne LCE, cobalt in $/lb. Recovery rates vary from 65% (some refractory golds) to 95%+ (copper SX-EW cathode).

**Impact:** Reports for non-gold minerals will contain financially incorrect valuations. NPV figures will be wrong in sign-off documents.

**Proposed fix:** Commodity-specific pricing units ($/oz for Au/Ag/PGE, $/tonne for Cu/Li/Co/REE etc.), commodity-specific recovery rates, and live price fetch via commodity API.

---

### DEFECT D-07 — IRR Solver: MISSING (MEDIUM)

The financial engine computes NPV but no code for IRR (Internal Rate of Return) calculation exists. `FinancialAgent` asks the LLM to "use IRR" in its prompt, but no mathematical root-solving is implemented. IRR requires numerical methods (bisection, Newton-Raphson) applied to the NPV=0 equation over a cash-flow series.

**Classification:** Not implemented.

---

### DEFECT D-08 — Sentinel-2 Date Range: HISTORICAL DATA ONLY (LOW)

**File:** `gold.py:736`, `master_engine.py:93`

Both engines filter Sentinel-2 to `filterDate('2021-01-01', '2024-12-31')`. As of 2026-12-11, this excludes 2 years of recent imagery. The 3-year composite approach is good for cloud clearing, but should include 2025 and 2026.

**Proposed fix:** Use `filterDate('2022-01-01', ee.Date(Date.now()))` to always include the most recent available imagery.

---

### DEFECT D-09 — ECI vs MCDA Naming Inconsistency (LOW)

The `CLAUDE.md` and UI documentation refer to "ECI (Evidence Convergence Index)" as a 9-factor model. The actual code in `gold.py` uses `Calculated_Confidence` as the output of `assess_mineral_potential()`. The NI43-101 reporter uses this as the ECI value. These are the same number, but the naming is inconsistent — `Calculated_Confidence` in the data payload, `ECI` in the report narrative. No documentation maps one to the other.

---

## 3. COMPONENTS CLASSIFIED BY STATUS

### OPERATIONAL (no changes needed)

| Component | Notes |
|---|---|
| `app.py` — Route aggregator + CORS | Clean, modular, fault-tolerant. All engines isolated. |
| `consensus_engine.py` — Multi-AI fallback | Excellent: Groq (multi-key) → Gemini → Ollama → HuggingFace |
| `gold.py` — `compute_multimineral_proxies()` | Scientifically rigorous. 20+ satellite bands with peer-reviewed citations. IGRF-13, WDPA, OSM infra, mine proximity. |
| `gold.py` — `assess_mineral_potential()` | 50+ mineral-specific MCDA weight tables with published references. |
| `gold.py` — `get_country_risk()` | World Bank WGI + Fraser Institute sourced. Well-documented thresholds. |
| `gold.py` — `score_infrastructure()` | Real OSM Overpass query. Documented weighting. |
| `gold.py` — `score_mine_proximity()` | Real OSM data. Haversine distance. Sound scoring. |
| `gold.py` — `get_magnetic_character()` | Real IGRF-13 via ppigrf. Correctly clamped to valid range. |
| `gold.py` — `check_protected_areas()` | Real WDPA July 2023 via GEE. IUCN penalty tiers documented. |
| `ni43101_reporter.py` | AI-first (Claude Opus 4.7) with Groq/Gemini fallback. 23 HTML sections. |
| `jorc_reporter.py` | Parallel to NI 43-101. JORC 2012-compliant structure. |
| `app.py` — Claude AI chat (`/api/ai/chat`) | Streams from claude-sonnet-4-6. Good system prompt. |
| `app.py` — Public chat (`/api/chat`) | Claude Haiku. Appropriate for xeltis.org chatbot. |
| `app.py` — Contact endpoint | Resend email. Input validated. |
| `master_engine.py` — `extract_real_pixel_grid()` | Real GEE extraction. Dynamic scaling. 400-point limit. |
| `master_engine.py` — `/api/earth_intelligence` NDVI/slope analysis | Real data, good anomaly detection heuristic. |
| Deployment (`deploy.sh`, `Dockerfile`, `cloudbuild.yaml`) | Cloud Run deployment pipeline is correct. |

### OPERATIONAL WITH DEFECTS (fix before next client delivery)

| Component | Defect Ref | Required Fix |
|---|---|---|
| `master_engine.py` — confidence/area | D-02 | Replace `random.*` with deterministic values |
| `master_engine.py` — Mining sector mapping | D-03 | Add spectral band computation for Mining sector |
| `gold.py` — GEE tile `alteration` layer | D-04 | Replace B4/B2 with B11/B8A or B12/B11 |
| `ni43101_reporter.py` / `jorc_reporter.py` — financial model | D-06 | Add commodity-specific pricing + recovery |
| `gold.py` — Sentinel-2 date filter | D-08 | Extend to current date |
| Naming: Calculated_Confidence / ECI | D-09 | Standardize in payload + docs |

### NOT IMPLEMENTED (required by directive)

| Capability | Priority |
|---|---|
| XELTIS STANDARD — 20-pillar standards schema (677 criteria) | P1 |
| Workflow enforcement engine (20 lifecycle stages) | P1 |
| Professional verification / XELTIS Assurance | P1 |
| XELTIS Chain (blockchain mineral certificate ledger) | P2 |
| XELTIS Connect — device adapter framework (30+ device types) | P2 |
| Quantitative spectral matching (SAM, spectral libraries) | P2 |
| XELTIS Connect Box — edge gateway (offline sync) | P3 |
| XELTIS Field — surface guidance system | P3 |
| Geological modelling: drillhole databases, block models, variography | P4 |
| XELTIS Twin — 3D digital twin | P4 |
| XELTIS Underground — GPS-denied operations | P4 |
| XELTIS Guardian — ESG, human rights, national development | P5 |
| XELTIS Trace — blood mineral / mine-to-market traceability | P5 |
| Integrated risk engine (25 categories R01-R25) | P6 |
| Monte Carlo simulation for resource uncertainty | P6 |
| IRR root-solving (Newton-Raphson or bisection) | P6 |
| Unified report engine — 90 chapters, 34 appendices | P7 |
| Qualification barriers — 20 barriers QB01-QB20 | P7 |
| Customer / Government / Auditor / Partner portals | P7 |
| Comprehensive test suite (14 categories A-N) | P8 |
| Staging environment | P8 |

### REQUIRES SCIENTIFIC VALIDATION

| Component | Issue |
|---|---|
| `sentinel_engine.py` | Completely defective — LLM hallucination presented as satellite change detection (D-01) |
| `agents/spectral_agent.py` | No quantitative spectral matching. LLM narrative only. |
| `agents/financial_agent.py` | LLM-generated financial numbers, not mathematical computation. |
| `consensus_engine.py` — `calculate_dci()` | DCI formula (25+50+25) is an internal heuristic not validated against any external dataset. |

### REQUIRES PROFESSIONAL APPROVAL

| Component | Issue |
|---|---|
| NI 43-101 / JORC reports with AI-generated geological interpretation | AI output must be reviewed and certified by a registered QP (Qualified Person) before submission to securities regulators or investors. The QP certificate in reports currently signs off on AI-generated text — this requires the QP to have independently reviewed the AI output per NI 43-101 Section 4. |
| Financial valuations in reports | All NPV/IRR figures require a Competent Person sign-off per JORC 2012 and NI 43-101 §19. |

### REQUIRES EXTERNAL ACTIVATION

| Component | Condition |
|---|---|
| ppigrf (IGRF-13 magnetic) | Must be in requirements.txt and installed. Currently not listed. |
| `googlesearch-python` | Optional live web search. Listed in requirements.txt. |
| Ollama fallback | Requires `OLLAMA_BASE_URL` env var + running Ollama server. |
| Multi-key Groq rotation | Requires `GROK_API_KEY_2`, `GROQ_API_KEY_3`, `GROQ_API_KEY_4` in env.yaml |

---

## 4. SECURITY FINDINGS

| Risk | File | Severity | Note |
|---|---|---|---|
| `ee_creds.json` committed to repo root | `ee_creds.json` | HIGH | Service account private key in git history. Rotate key immediately via GCP IAM. |
| `jovial-style-470913-i9-2fa18b2326a2.json` committed | Root | HIGH | GCP service account credentials file. Rotate and add to .gitignore. |
| `ee_creds_base64.txt` committed | Root | HIGH | Base64-encoded credentials. Same risk as above. |
| `.env` in root (gitignored — but check history) | Root | MEDIUM | Confirm not in git history: `git log --all --full-history -- .env` |
| Groq client created with single GROQ_API_KEY in agents | `agents/*.py` | LOW | Does not use multi-key rotation from consensus_engine. Fails silently on rate limit. |
| Contact form: no rate limiting on `/api/contact` | `app.py:253` | LOW | No IP throttle. Subject to email spam if discovered. |
| `subprocess.Popen([sys.executable, "global_ingestor.py", ...])` | `gold.py:204` | MEDIUM | User-supplied location string passed to subprocess. Sanitize before use. |

---

## 5. DEPENDENCY GAPS

Missing from `requirements.txt`:

| Package | Required by | Action |
|---|---|---|
| `ppigrf` | `gold.py` — IGRF-13 magnetic character | Add to requirements.txt |
| `python-multipart` | File upload endpoints (`/api/ai/extract-file`) | Verify Flask handles multipart; add if not |

---

## 6. IMMEDIATE PRIORITY 0 ACTIONS (in order)

1. **[SECURITY]** Add `ee_creds.json`, `ee_creds_base64.txt`, `jovial-*.json` to `.gitignore` immediately. Rotate GCP service account keys via GCP IAM console. These are live credentials in the git repo.

2. **[D-01 CRITICAL]** Replace `sentinel_engine.py:38-60` with real multi-temporal GEE change detection. Until then, disable the `/api/sentinel/check` endpoint or add a prominent disclaimer that output is AI-generated simulation.

3. **[D-02 HIGH]** Remove `random.randint` and `random.uniform` from `master_engine.py:186-193`. Replace confidence with a deterministic NDVI anomaly score. Replace area with the actual AOI area in acres computed from the polygon.

4. **[D-04 HIGH]** Fix GEE tile alteration layer: replace `s2.select('B4').divide(s2.select('B2'))` with `s2.select('B11').divide(s2.select('B8A'))` (clay/hydroxyl index) and update the vis_params accordingly.

5. **[D-06 MEDIUM]** Add commodity-specific pricing and recovery to financial model in ni43101_reporter.py and jorc_reporter.py.

6. **[D-08 LOW]** Extend Sentinel-2 date range to current date in both gold.py and master_engine.py.

7. **[DEP]** Add `ppigrf` to requirements.txt.

---

## 7. WHAT IS PRODUCTION-READY AND MUST BE PRESERVED

The following components are scientifically rigorous, commercially operational, and must not be disturbed during any refactoring:

- `gold.py` — `compute_multimineral_proxies()` (lines ~733–852) — entire function
- `gold.py` — `assess_mineral_potential()` (lines ~956–end) — MCDA + mineral weight library
- `gold.py` — `get_country_risk()` — country risk framework
- `gold.py` — `score_infrastructure()`, `score_mine_proximity()`, `get_magnetic_character()`, `check_protected_areas()`
- `consensus_engine.py` — entire AI fallback chain
- `ni43101_reporter.py` — 23-section report structure
- `jorc_reporter.py` — JORC 2012 structure
- `app.py` — CORS configuration, engine merge pattern, all existing routes
- Supabase `geo_document_matrix` table and database schema
- Android app — GPS scan, offline queue, all existing screens

---

*End of EXISTING_SYSTEM_AUDIT.md — Priority 0 complete.*
*Next: Execute fixes D-01 through D-04 in order of severity.*
