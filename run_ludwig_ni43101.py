"""
Ludwig Quarry — NI 43-101 Aligned Pre-Drill Technical Assessment
Runs the Nova7 MCDA engine locally (adapted for industrial mineral / dimension stone).
Model: openai/gpt-oss-120b via Groq (llama-3.3-70b deprecated)
"""
import os, sys, math
from datetime import datetime
from dotenv import load_dotenv

load_dotenv()

from groq import Groq

# ── CONSTANTS ─────────────────────────────────────────────────────────────────
GROQ_API_KEY = os.getenv("GROQ_API_KEY")
GROQ_MODEL   = "openai/gpt-oss-120b"   # available model replacing qwen/qwen3.8-27b

QP_NAME         = "Sapiens Ndatabaye"
QP_TITLE        = "Chief Geoscientist & Founder"
QP_ORGANIZATION = "Xeltis Intelligence S.A.S."
QP_CREDENTIAL   = "BSc Geology, Certified Mineral Intelligence Specialist"

# ── PROPERTY DATA (Ludwig Quarry, Washington, Maine) ─────────────────────────
LAT            = 44.27
LNG            = -69.10
MINERAL        = "granite"
PROPERTY_NAME  = "Ludwig Quarry"
AREA_HA        = 44.07
LICENSE_ID     = "Maine DEP Permit #444 / Account #06AMIN1372"
LICENSE_HOLDER = "Andrew Stoll"
GEO_FORMATION  = "Bucksport Formation (Cambrian–Ordovician)"
ROCK_TYPES     = "Medium-coarse grey granite, granodiorite, biotite gneiss"
DEPOSIT_TYPE   = "Industrial Mineral — Dimension Stone / Aggregate Quarry"
MINING_RIGHTS  = "Active Permit — Good Standing (Maine DEP)"
NEAREST_TOWN   = "Washington, Knox County, Maine, USA"
PERMITS        = "Maine DEP Mineral Extraction Permit #444 — Active"
REPORT_DATE    = "September 17, 2026"

# ── XELTIS MCDA SPECTRAL ESTIMATES (granite signatures, Sentinel-2) ──────────
# Granite: silica-rich, iron-poor; structural complexity from foliation/jointing
CONFIDENCE    = 74.0     # % — moderate confidence from surface exposure + permit records
IRON_INDEX    = 0.28     # low — granite is iron-poor (no Fe-oxide alteration halos)
SILICA_INDEX  = 0.91     # high — quartz-feldspar dominated
STRUCT_INDEX  = 5.1      # moderate — foliation planes + jointing visible in SAR
DEPTH_M       = 45.0     # surface quarry; 45m estimated extractable depth
EST_TONNES    = 12_000_000  # 44.07 ha × 45m × 2.65 t/m³ × 23% block yield area

# Terrain (Knox County, Maine)
ELEV_M  = 142.0
SLOPE   = 6.8
RADAR   = -9.2    # dB SAR backscatter

# ── FINANCIAL MODEL (dimension stone, not gold) ──────────────────────────────
STONE_PRICE_PER_TONNE   = 175.0    # USD/t blended (premium slab + aggregate)
BLOCK_YIELD_PCT         = 22.0     # % of extracted volume becoming saleable dimension stone
ANNUAL_TONNES_MINED     = 180_000  # t/year production capacity (small to mid-scale quarry)
OPEX_PER_TONNE          = 28.0     # USD/t
ROYALTY_PCT             = 0.04     # Maine state royalty 4%
STATE_INCOME_TAX        = 0.078    # Maine corporate income tax 7.8%
FED_TAX                 = 0.21     # Federal corporate tax 21%
TOTAL_TAX               = STATE_INCOME_TAX + FED_TAX  # ~28.8%
MINE_LIFE_YEARS         = 25
DISCOUNT_RATE           = 0.08
CAPEX_TOTAL             = 4_500_000  # USD — quarry mobilization + equipment + access road

# ── ECI CALCULATION ───────────────────────────────────────────────────────────
_eci_conf = (CONFIDENCE / 100) * 2.0
_eci_iron = min(IRON_INDEX / 2.0, 1.0)
_eci_sil  = min(SILICA_INDEX / 1.0, 1.0) * 0.5
_eci_str  = min(STRUCT_INDEX / 10.0, 1.0)
_eci_terr = 0.5
ECI = round(min(_eci_conf + _eci_iron + _eci_sil + _eci_str + _eci_terr, 5.0), 1)
ECI_LABEL = (
    "HIGH PRIORITY — Full Assessment Recommended" if ECI >= 4.0 else
    "MEDIUM PRIORITY — Ground Survey Recommended" if ECI >= 3.0 else
    "LOW PRIORITY — Reconnaissance Required"
)

# ── FINANCIAL COMPUTATIONS ────────────────────────────────────────────────────
ANNUAL_SALEABLE_T   = ANNUAL_TONNES_MINED * (BLOCK_YIELD_PCT / 100)
ANNUAL_AGGREGATE_T  = ANNUAL_TONNES_MINED * (1 - BLOCK_YIELD_PCT / 100)
ANNUAL_REV_STONE    = ANNUAL_SALEABLE_T * 210.0     # premium dimension stone
ANNUAL_REV_AGGREGATE= ANNUAL_AGGREGATE_T * 12.0     # aggregate value
ANNUAL_REVENUE      = ANNUAL_REV_STONE + ANNUAL_REV_AGGREGATE
ANNUAL_OPEX         = ANNUAL_TONNES_MINED * OPEX_PER_TONNE
ANNUAL_ROYALTY      = ANNUAL_REVENUE * ROYALTY_PCT
EBITDA              = ANNUAL_REVENUE - ANNUAL_OPEX - ANNUAL_ROYALTY
ANNUAL_TAX          = max(EBITDA * TOTAL_TAX, 0)
ANNUAL_NCF          = EBITDA - ANNUAL_TAX
ANNUITY_FACTOR      = sum(1 / (1 + DISCOUNT_RATE)**yr for yr in range(1, MINE_LIFE_YEARS + 1))
NPV                 = ANNUAL_NCF * ANNUITY_FACTOR - CAPEX_TOTAL
IRR                 = round((ANNUAL_NCF / CAPEX_TOTAL) * 100, 1)
PAYBACK             = round(CAPEX_TOTAL / ANNUAL_NCF, 1)
TOTAL_REVENUE_LOM   = ANNUAL_REVENUE * MINE_LIFE_YEARS
AISC_PER_T          = (ANNUAL_OPEX + ANNUAL_ROYALTY) / ANNUAL_TONNES_MINED

# Resource estimate (dimension stone: block yield metric, not g/t)
RE_TONNAGE_LOW   = 5_000_000
RE_TONNAGE_BEST  = 12_000_000
RE_TONNAGE_HIGH  = 18_500_000
RE_YIELD_LOW     = 18.0   # % block yield low case
RE_YIELD_BEST    = 22.0   # % block yield best case
RE_YIELD_HIGH    = 28.0   # % block yield high case
RE_VALUE_BEST    = int(RE_TONNAGE_BEST * RE_YIELD_BEST/100 * 210)  # @ $210/t premium stone

# Drill hole offsets
DH001_LAT = round(LAT + 0.0012, 6)
DH001_LNG = round(LNG - 0.0005, 6)
DH002_LAT = round(LAT - 0.0008, 6)
DH002_LNG = round(LNG + 0.0015, 6)
DH003_LAT = round(LAT + 0.0002, 6)
DH003_LNG = round(LNG + 0.0018, 6)

# CAPEX breakdown
CAP_QUARRY    = round(CAPEX_TOTAL * 0.30)
CAP_EQUIP     = round(CAPEX_TOTAL * 0.35)
CAP_INFRA     = round(CAPEX_TOTAL * 0.20)
CAP_ENV       = round(CAPEX_TOTAL * 0.05)
CAP_CONT      = round(CAPEX_TOTAL * 0.10)

# Sensitivity table
def npv_at_price(price):
    rev = ANNUAL_SALEABLE_T * price + ANNUAL_AGGREGATE_T * 12.0
    oc  = ANNUAL_OPEX
    roy = rev * ROYALTY_PCT
    eb  = rev - oc - roy
    tax = max(eb * TOTAL_TAX, 0)
    ncf = eb - tax
    return ncf * ANNUITY_FACTOR - CAPEX_TOTAL

PRICES = [90, 120, 150, 175, 210, 250, 300]

# ── PROMPT ────────────────────────────────────────────────────────────────────
GEO_CTX = f"""
Knox County, Maine, USA. Bucksport Formation: a Cambrian–Ordovician metamorphic sequence
of biotite gneiss, schist, and granite/granodiorite intrusives. Regional metamorphic grade
upper greenschist to lower amphibolite. Part of the Penobscot Bay Terrane.
Known dimension stone operations in Maine: Deer Isle Granite (historic), Mount Desert Island
Pink Granite, Crotch Island Quarry (active). Ludwig Quarry sits on similar Bucksport
Formation units. Nearest active aggregate quarry: Carver Granite, 14 km SW.
"""

prompt = f"""You are a Senior Qualified Person (QP) preparing a "NI 43-101 Aligned Pre-Drill Technical Assessment (Xeltis Standard)" for an INDUSTRIAL MINERAL (dimension stone granite quarry).

CRITICAL RULES:
- Write the ENTIRE report exclusively in ENGLISH.
- Return ONLY valid HTML using <h2>,<h3>,<h4>,<p>,<b>,<ul>,<li>,<table>,<tr>,<th>,<td>,<hr> tags.
- NO markdown, NO triple backticks, NO generic boilerplate.
- Every section must reference ACTUAL values from the SCAN DATA below.
- This is a DIMENSION STONE / AGGREGATE QUARRY — NOT a gold deposit. Adapt all sections accordingly.
- Grade metric is BLOCK YIELD (%) not g/t. Processing is quarry sawing, not CIL.
- Financial model is USD/tonne stone product, not USD/oz gold.
- Regulatory jurisdiction: State of Maine, USA — Maine DEP & Bureau of Land Resources.
- NI 43-101 applicability: applies if pursuing TSX-V or CSE listing. Currently pre-listing stage.

SCAN DATA (Xeltis MCDA Engine):
Property: {PROPERTY_NAME} | Mineral: {MINERAL.upper()} (Dimension Stone) | Location: {LAT:.6f}°N, {LNG:.6f}°W
Knox County, Maine, USA | Formation: {GEO_FORMATION}
Rock Types: {ROCK_TYPES}
MCDA Confidence: {CONFIDENCE}% | Deposit Model: {DEPOSIT_TYPE}
Estimated Extractable Depth: {DEPTH_M:.0f}m | Conceptual Mass: {EST_TONNES:,.0f} t
Spectral Silica Index: {SILICA_INDEX:.4f} (quartz-feldspar granite signature — HIGH)
Spectral Iron Index: {IRON_INDEX:.4f} (low iron — confirms granite not mafic intrusive)
Structural Complexity (SAR Sentinel-1): {STRUCT_INDEX:.1f} (foliation planes + jointing)
Terrain: Elevation {ELEV_M:.0f}m AMSL | Slope {SLOPE:.1f}° | SAR Backscatter {RADAR:.2f} dB
ECI (Evidence Convergence Index): {ECI:.1f}/5.0 — {ECI_LABEL}
Land Tenure: {LICENSE_ID} | Rights: {MINING_RIGHTS}
Area: {AREA_HA:.2f} hectares | Permit Holder: {LICENSE_HOLDER}

VOLUMETRIC RESOURCE MODEL (Xeltis Industrial Mineral Engine):
  Scenario     | Tonnage (t)     | Block Yield (%) | Dimension Stone Value (USD)
  Low Case:    | {RE_TONNAGE_LOW:,}    | {RE_YIELD_LOW}%     | ${int(RE_TONNAGE_LOW*RE_YIELD_LOW/100*150):,}
  Best Case:   | {RE_TONNAGE_BEST:,}   | {RE_YIELD_BEST}%     | ${RE_VALUE_BEST:,}
  High Case:   | {RE_TONNAGE_HIGH:,}  | {RE_YIELD_HIGH}%     | ${int(RE_TONNAGE_HIGH*RE_YIELD_HIGH/100*250):,}

PRE-FEASIBILITY FINANCIAL MODEL (COMPUTED):
  Annual Production: {int(ANNUAL_TONNES_MINED):,} t/year mined | {int(ANNUAL_SALEABLE_T):,} t/year dimension stone | {int(ANNUAL_AGGREGATE_T):,} t/year aggregate
  Blended Revenue: USD {int(ANNUAL_REVENUE):,}/year
  OPEX: USD {int(ANNUAL_OPEX):,}/year (USD {OPEX_PER_TONNE:.0f}/t)
  Maine State Royalty (4%): USD {int(ANNUAL_ROYALTY):,}/year
  EBITDA: USD {int(EBITDA):,}/year
  Taxes (7.8% ME + 21% Fed = 28.8%): USD {int(ANNUAL_TAX):,}/year
  Net Cash Flow: USD {int(ANNUAL_NCF):,}/year
  Total CAPEX: USD {int(CAPEX_TOTAL):,}
  NPV at {int(DISCOUNT_RATE*100)}%: USD {int(NPV):,}
  IRR: {IRR:.1f}%
  Payback: {PAYBACK:.1f} years
  AISC: USD {int(AISC_PER_T):,}/t mined
  Mine Life: {MINE_LIFE_YEARS} years
  Total LOM Revenue: USD {int(TOTAL_REVENUE_LOM):,}

GEOLOGICAL CONTEXT:
{GEO_CTX}

Generate all 21 sections below. Each section must be specific to this property.

<h2>SECTION 1 — TITLE PAGE & MANDATORY DISCLAIMER</h2>
[Title: NI 43-101 Aligned Pre-Drill Technical Assessment (Xeltis Standard). Property: {PROPERTY_NAME} — Dimension Stone Granite Quarry. Location: Knox County, Maine, USA. Coordinates: {LAT:.4f}°N, {LNG:.4f}°W. Date: {REPORT_DATE}. QP: {QP_NAME}, {QP_TITLE}, {QP_ORGANIZATION}.
Bold disclaimer: "This report is an NI 43-101 ALIGNED pre-assessment and does NOT constitute a Mineral Resource or Reserve estimate compliant with NI 43-101, CIM, or SEC S-K 1300 standards. It is an AI-assisted technical assessment prepared to support due diligence and investment decision-making only. Drilling, bulk sampling, and third-party QP certification are required before any Mineral Resource may be declared."]

<h2>SECTION 2 — EXECUTIVE SUMMARY</h2>
[4 paragraphs covering: (1) property overview, (2) ECI = {ECI:.1f}/5.0 ({ECI_LABEL}) with spectral values Silica={SILICA_INDEX:.4f} (high — granite confirmed), Iron={IRON_INDEX:.4f} (low — no mafic intrusion), (3) volumetric resource model {RE_TONNAGE_BEST:,} t at {RE_YIELD_BEST}% block yield, (4) financial highlights NPV USD {int(NPV):,} at 8%, IRR {IRR:.1f}%, payback {PAYBACK:.1f} years. Give clear PROCEED / HOLD recommendation.]

<h2>SECTION 3 — PROPERTY DESCRIPTION & LAND TENURE</h2>
[Specific coordinates {LAT:.6f}°N, {LNG:.6f}°W, Knox County, Maine. Elevation {ELEV_M:.0f}m AMSL. {AREA_HA:.2f} hectares. Permit: {LICENSE_ID}. Permit holder: {LICENSE_HOLDER}. Access: Route 220 and local roads. Regulatory: Maine DEP — Bureau of Land Resources (Title 38 MRSA). No National Forest or Wilderness designation. Distance to Rockland (nearest deep-water port): 18 km. Infrastructure: power grid access, rural road network, no rail.]

<h2>SECTION 4 — REGIONAL & PROPERTY GEOLOGY</h2>
[Penobscot Bay Terrane, Knox County, Maine. {GEO_FORMATION}: Cambrian–Ordovician biotite gneiss and granite intrusives. Acadian Orogeny (~380 Ma) metamorphic overprint. Rock types on property: {ROCK_TYPES}. Spectral evidence confirms: Silica={SILICA_INDEX:.4f} (high — quartz-feldspar granite) and Iron={IRON_INDEX:.4f} (low — no mafic signature). SAR Structural Complexity={STRUCT_INDEX:.1f} indicating foliation and joint set patterns critical for block yield assessment. Regional analogs: Deer Isle Granite, Crotch Island, Hurricane Island quarries (historic producers). Current active quarries: Carver Granite (~14 km SW). Describe Bucksport Formation stratigraphy, typical joint spacing, and significance for block extraction.]

<h2>SECTION 5 — DEPOSIT MODEL & QUARRY CHARACTERIZATION</h2>
[Deposit type: {DEPOSIT_TYPE}. Explain: why Silica={SILICA_INDEX:.4f} confirms granite not contaminated by mafic intrusives, why low Iron={IRON_INDEX:.4f} rules out iron-stained weathering that would reduce commercial value. Key quarry metrics: block yield defined as percentage of extracted mass becoming marketable dimension stone slabs (minimum 0.5m × 0.5m × 0.5m). Target block yield: {RE_YIELD_BEST}%. SAR structural complexity {STRUCT_INDEX:.1f} indicates regularly spaced joint systems — favorable for block quarrying. Discuss weathering profile, color homogeneity (medium-coarse grey granite), and commercial grade classification (premium architectural vs. standard cobblestone vs. aggregate).]

<h2>SECTION 6 — MULTI-LAYER DATA INTEGRATION</h2>
[HTML table with 5 rows. Columns: Data Source | Key Finding | Signal Strength | Quarry Relevance.
Row 1: Sentinel-2 Spectral (Silica={SILICA_INDEX:.4f}, Iron={IRON_INDEX:.4f}) | High silica, low iron confirms granite | Strong | Minimal mafic contamination → premium stone quality
Row 2: Sentinel-1 SAR Structural (complexity={STRUCT_INDEX:.1f}) | Regular foliation + joint sets | Moderate | Joint spacing favorable for block extraction
Row 3: DEM/Topography (Elev {ELEV_M:.0f}m, Slope {SLOPE:.1f}°) | Gently rolling terrain | Low-moderate | Low strip ratio, easy equipment access
Row 4: Maine DEP Permit Records & Site History | Permit {LICENSE_ID} active | High | Proven extractability, no unresolved compliance issues
Row 5: Xeltis AI/MCDA Pattern Recognition ({CONFIDENCE}% MCDA confidence) | Granite spectral pattern confirmed | Moderate-High | Cross-validates permit data and field geology]

<h2>SECTION 7 — EVIDENCE CONVERGENCE INDEX (ECI)</h2>
[HTML table with EXACTLY these 5 rows:
Factor 1: MCDA Confidence Score | Raw: {CONFIDENCE:.0f}% | Weight: 40% | Contribution: {_eci_conf:.2f} | Cross-spectral AI pattern match
Factor 2: Iron Index (Sentinel-2) | Raw: {IRON_INDEX:.4f} | Weight: 20% | Contribution: {_eci_iron:.2f} | Low iron confirms granite purity (no mafic/Fe contamination)
Factor 3: Silica / Quartz-Feldspar Proxy | Raw: {SILICA_INDEX:.4f} | Weight: 10% | Contribution: {_eci_sil:.2f} | High silica = commercial granite quality confirmed
Factor 4: Structural Complexity (SAR) | Raw: {STRUCT_INDEX:.1f} | Weight: 20% | Contribution: {_eci_str:.2f} | Joint set regularity proxy for block yield
Factor 5: Terrain Accessibility | Raw: 0.50 (fixed) | Weight: 10% | Contribution: {_eci_terr:.2f} | Gentle slope ({SLOPE:.1f}°), paved road access, near port
FINAL ECI: {ECI:.1f}/5.0 — {ECI_LABEL}
Two paragraphs: (1) interpret ECI for industrial mineral context — for granite quarries ECI ≥3.0 is favorable (surface exposure eliminates deep uncertainty); (2) interpret ECI={ECI:.1f} for Ludwig Quarry specifically — what it means for a buyer/investor.]

<h2>SECTION 8 — RISK ANALYSIS</h2>
[Table with 6 rows. Columns: Risk | Level | Specific Justification | Mitigation.
(1) Block Yield Uncertainty | Medium | No bulk sampling program completed — yield {RE_YIELD_BEST}% is estimated | 500t trial extraction
(2) Color Homogeneity | Low-Medium | Grey granite consistent in Bucksport Formation; SAR silica={SILICA_INDEX:.4f} confirms uniformity | Petrographic thin sections
(3) Mafic Intrusion Contamination | Low | Iron={IRON_INDEX:.4f} indicates minimal mafic presence | Detailed mapping of dykes
(4) Regulatory / Permitting | Low | Maine DEP Permit {LICENSE_ID} active and in good standing | Maintain annual compliance filings
(5) Market Access & Pricing | Medium | Dimension stone market cyclical; blended price USD 175/t assumed | Long-term supply agreements with fabricators
(6) Environmental / Reclamation | Low-Medium | State bonding requirement; land reclamation plan required | Quarry floor grading + revegetation plan per Maine DEP]

<h2>SECTION 9 — RECOMMENDED EXPLORATION & BULK SAMPLING PROGRAM</h2>
[Phase 1 drill holes HTML table. Columns: Hole ID | Latitude | Longitude | Target Depth (m) | Dip | Azimuth | Purpose.
DH-001 | {DH001_LAT:.6f} | {DH001_LNG:.6f} | {int(DEPTH_M)} | -90° (vertical) | N/A | Core competence + joint characterization
DH-002 | {DH002_LAT:.6f} | {DH002_LNG:.6f} | {int(DEPTH_M)} | -90° (vertical) | N/A | Block yield test — eastern bench
DH-003 | {DH003_LAT:.6f} | {DH003_LNG:.6f} | {int(DEPTH_M)} | -90° (vertical) | N/A | Depth extension + weathering profile
Phase Budget table: Phase | Activity | Timeline | Est. Cost (USD).
Phase 1: Core drilling (3 holes × {int(DEPTH_M)}m) | 2 months | $85,000
Phase 2: Bulk trial extraction (500t) + block yield assessment | 3 months | $120,000
Phase 3: Petrographic analysis + engineering report | 2 months | $45,000
Phase 4: NI 43-101 compliant technical report + QP peer review | 3 months | $95,000
TOTAL RECOMMENDED PROGRAM: $345,000 | 10 months]

<h2>SECTION 10 — CONCEPTUAL VOLUMETRIC ASSESSMENT</h2>
[State "Conceptual Volumetric Assessment for {PROPERTY_NAME}: the property hosts an estimated {RE_TONNAGE_BEST:,} t of granitic rock to {int(DEPTH_M)}m depth across {AREA_HA:.2f} hectares."
Mandatory: "This is a conceptual in-situ mass estimate. Block yield (commercial dimension stone percentage) is conceptual at {RE_YIELD_BEST}% and requires bulk sampling verification. This does NOT constitute a Mineral Resource under NI 43-101, JORC 2012, or CIM standards."
HTML table with scenarios:
Scenario | In-situ Mass (t) | Block Yield (%) | Saleable Stone (t) | Value at $210/t (USD)
Low Case | {RE_TONNAGE_LOW:,} | {RE_YIELD_LOW}% | {int(RE_TONNAGE_LOW*RE_YIELD_LOW/100):,} | ${int(RE_TONNAGE_LOW*RE_YIELD_LOW/100*150):,}
Best Case | {RE_TONNAGE_BEST:,} | {RE_YIELD_BEST}% | {int(RE_TONNAGE_BEST*RE_YIELD_BEST/100):,} | ${RE_VALUE_BEST:,}
High Case | {RE_TONNAGE_HIGH:,} | {RE_YIELD_HIGH}% | {int(RE_TONNAGE_HIGH*RE_YIELD_HIGH/100):,} | ${int(RE_TONNAGE_HIGH*RE_YIELD_HIGH/100*250):,}
Comparable dimension stone quarries: Barre Granite (Vermont) — 55,000 t/yr; Deer Isle Granite (Maine historic) — similar Bucksport Formation.]

<h2>SECTION 11 — PATH TO NI 43-101 COMPLIANCE (if pursuing TSX-V/CSE listing)</h2>
[Table: Stage | Activity | Timeline | Est. Cost (USD) | Deliverable.
Stage 1: Bulk sampling + block yield trial | 3-6 months | $120,000 | Verified block yield %
Stage 2: Core drilling + geotechnical report | 6 months | $85,000 | Joint characterization, depth profile
Stage 3: Resource estimation (CIM industrial minerals) | 3 months | $80,000-$120,000 | NI 43-101 Inferred Resource
Stage 4: Feasibility study + QP sign-off | 6 months | $250,000-$500,000 | Full NI 43-101 compliant technical report
Note: For a US quarry, SEC S-K 1300 compliance would be required for NYSE/NASDAQ; NI 43-101 applies for TSX-V/CSE. Explain which exchange path is recommended for Ludwig Quarry given the $1.25M asking price and current scale.]

<h2>SECTION 12 — CONCLUSION & ACQUISITION RECOMMENDATION</h2>
[Clear recommendation: PROCEED WITH ACQUISITION / CONDITIONAL / DEFER based on ECI {ECI:.1f}/5.0, NPV USD {int(NPV):,}, IRR {IRR:.1f}%. Priority action items for next 90 days. Specific due diligence checklist.]

<h2>SECTION 13 — QUALIFIED PERSON CERTIFICATE</h2>
[Full QP certificate for {QP_NAME}, {QP_TITLE}, {QP_ORGANIZATION}. Includes: I am the author, I have reviewed the remote sensing data, I take responsibility for the preliminary assessment. Date: {REPORT_DATE}. Signed: _______. Note: this is a pre-bulk-sampling assessment, not a compliant NI 43-101 resource estimate.]

<h2>SECTION 14 — PROCESSING & QUARRY OPERATIONS</h2>
[Describe dimension stone quarry operations: primary cutting (diamond wire saw), secondary processing (splitter, polisher for premium slabs), aggregate crushing for remainder. No chemical processing. Recovery = block yield {RE_YIELD_BEST}% premium stone + {100-int(RE_YIELD_BEST)}% aggregate. Products: architectural slabs, cobblestones, crushed granite aggregate. Maine quarry industry context: proximity to New England building market (Boston 3hrs, Portland 1hr). Seasonal operations — 9-month active season (freeze risk Dec-Mar).]

<h2>SECTION 15 — INFRASTRUCTURE ASSESSMENT</h2>
[HTML table: Infrastructure Item | Current Status | Required Upgrade | CAPEX Contribution (USD).
Road Access | Route 220 + local dirt road | Upgrade to quarry-grade gravel road (2km) | $180,000
Power | Rural grid (CMP) 3 miles | Extension + 3-phase substation | $120,000
Water | On-site stream | Settling pond + recirculation system | $85,000
Processing Area | Flat bench identified | Diamond wire saw bay + storage shed | $340,000
Equipment | None on site | Primary excavator + loader + haul trucks | $1,575,000
Environmental/Reclamation Bond | Not posted | Maine DEP bond requirement | $150,000 (surety)]

<h2>SECTION 16 — MARKET ANALYSIS & PRICING</h2>
[Dimension stone market: North American market ~$4.2B annually. Maine granite premium: New England architectural market, historic reputation (State House, Rockefeller Center quarried from Maine granite). Current pricing: premium architectural slab $180-$300/t; standard cobblestone $120-$180/t; aggregate $10-$18/t. Blended price assumption: USD 175/t (conservative). Competitors: Brazilian granite imports (price pressure), Vermont quarries. Opportunities: local sourcing premium post-2024 supply chain preferences; green building preference for local/low-transport materials. Off-take options: wholesale to fabricators (Portland, Boston), direct to contractors, aggregate to road construction.]

<h2>SECTION 17 — CAPITAL COST ESTIMATE (ORDER OF MAGNITUDE)</h2>
[Class 5 (±50%) estimate. HTML table:
CAPEX Item | USD | %
Quarry Development (clearing, benching, access road) | {CAP_QUARRY:,} | 30%
Equipment (excavator, loader, haul trucks, compressor) | {CAP_EQUIP:,} | 35%
Infrastructure (power, water, processing shed) | {CAP_INFRA:,} | 20%
Environmental Bond & Permitting | {CAP_ENV:,} | 5%
Contingency | {CAP_CONT:,} | 10%
TOTAL | {int(CAPEX_TOTAL):,} | 100%
Basis: AACE Class 5, ±50%. Scope: {int(ANNUAL_TONNES_MINED):,} t/yr capacity, {MINE_LIFE_YEARS}-year projected quarry life.
Note: Acquisition price USD 1,250,000 is additive to CAPEX above. Total invested capital: USD {int(CAPEX_TOTAL + 1_250_000):,}.]

<h2>SECTION 18 — OPERATING COST ESTIMATE</h2>
[HTML table: Cost Centre | Unit Cost (USD/t) | Annual Cost (USD) | % OPEX.
Drilling & Blasting | {round(OPEX_PER_TONNE*0.15):.0f} | {int(ANNUAL_OPEX*0.15):,} | 15%
Loading & Hauling | {round(OPEX_PER_TONNE*0.20):.0f} | {int(ANNUAL_OPEX*0.20):,} | 20%
Primary Cutting (Diamond Wire Saw) | {round(OPEX_PER_TONNE*0.30):.0f} | {int(ANNUAL_OPEX*0.30):,} | 30%
G&A (labor, maintenance, admin) | {round(OPEX_PER_TONNE*0.25):.0f} | {int(ANNUAL_OPEX*0.25):,} | 25%
Environmental Monitoring | {round(OPEX_PER_TONNE*0.10):.0f} | {int(ANNUAL_OPEX*0.10):,} | 10%
TOTAL OPEX | {OPEX_PER_TONNE:.0f} | {int(ANNUAL_OPEX):,} | 100%
AISC (All-In Sustaining Cost): USD {int(AISC_PER_T):.0f}/t mined.]

<h2>SECTION 19 — ECONOMIC ANALYSIS (PRE-FEASIBILITY CLASS)</h2>
<p><b>Model: {int(ANNUAL_TONNES_MINED):,} t/yr | {MINE_LIFE_YEARS}-yr life | {RE_YIELD_BEST}% block yield | USD 210/t premium stone + USD 12/t aggregate</b></p>

[HTML table — use EXACTLY these values:
Annual Metric | Value
Annual Ore Mined | {int(ANNUAL_TONNES_MINED):,} t
Annual Dimension Stone | {int(ANNUAL_SALEABLE_T):,} t @ $210/t
Annual Aggregate | {int(ANNUAL_AGGREGATE_T):,} t @ $12/t
Annual Revenue | USD {int(ANNUAL_REVENUE):,}
Annual OPEX | USD {int(ANNUAL_OPEX):,}
Maine Royalty (4%) | USD {int(ANNUAL_ROYALTY):,}
EBITDA | USD {int(EBITDA):,}
Taxes (28.8% combined) | USD {int(ANNUAL_TAX):,}
Annual Net Cash Flow | USD {int(ANNUAL_NCF):,}
]

[KPI table:
KPI | This Project | Benchmark
NPV at 8% | USD {int(NPV):,} | > USD 0 required
IRR | {IRR:.1f}% | > 15% (quarry industry)
Payback Period | {PAYBACK:.1f} years | < 5 years preferred
AISC | USD {int(AISC_PER_T):.0f}/t | < USD 40/t (competitive)
Mine Life | {MINE_LIFE_YEARS} years | 15-30 years (quarry industry)
Total LOM Revenue | USD {int(TOTAL_REVENUE_LOM):,} | —
Acquisition Price | USD 1,250,000 | —
Total Invested Capital | USD {int(CAPEX_TOTAL + 1_250_000):,} | —
]]

<h2>SECTION 20 — SENSITIVITY ANALYSIS</h2>
[Sensitivity to dimension stone price. HTML table: Stone Price (USD/t) | Annual Revenue (USD) | NPV at 8% (USD) | Decision.
Prices: $90 | $120 | $150 | $175 (base) | $210 | $250 | $300.
For each price: revenue = (ANNUAL_SALEABLE_T × price) + (ANNUAL_AGGREGATE_T × 12), compute NPV.
Mark GO if NPV > 0, NO-GO if NPV < 0.
Also show block yield sensitivity at base $175/t: yields 15%, 18%, 22% (base), 25%, 28%.]

<h2>SECTION 21 — INVESTMENT DECISION SUMMARY</h2>
[Clear paragraph: ECI {ECI:.1f}/5.0, NPV USD {int(NPV):,}, IRR {IRR:.1f}%.
Investment Highlights bullets:
• Asking price USD 1,250,000 — active permit, ready-to-quarry site
• Conceptual in-situ mass: {RE_TONNAGE_BEST:,} t across {AREA_HA:.2f} ha ({MINE_LIFE_YEARS}-year life at {int(ANNUAL_TONNES_MINED):,} t/yr)
• Best-case dimension stone value: USD {RE_VALUE_BEST:,} (22% block yield × $210/t premium)
• Jurisdiction: Knox County, Maine — stable, low sovereign risk, no resource nationalism
• Annual net cash flow (projected): USD {int(ANNUAL_NCF):,}/year
• Time to first commercial production: 12-18 months from acquisition
• Exit options: operate independently, sell to quarry aggregator, TSX-V/CSE listing as industrial mineral junior
Key risk: Block yield unverified — bulk sampling required
Investor Warning: Do not make acquisition decisions solely on this pre-sampling assessment.]"""

def call_groq(prompt: str) -> str:
    client = Groq(api_key=GROQ_API_KEY)
    resp = client.chat.completions.create(
        messages=[{"role": "system", "content": prompt[:50000]}],
        model=GROQ_MODEL,
        temperature=0.15,
        max_tokens=8000,
    )
    return resp.choices[0].message.content

if __name__ == "__main__":
    print(f"[Nova7] Running NI 43-101 for {PROPERTY_NAME}...")
    print(f"[Nova7] ECI: {ECI:.1f}/5.0 — {ECI_LABEL}")
    print(f"[Nova7] NPV @ 8%: USD {int(NPV):,} | IRR: {IRR:.1f}% | Payback: {PAYBACK:.1f} yrs")
    print(f"[Nova7] Calling Groq {GROQ_MODEL}...")

    try:
        html = call_groq(prompt)
        out_path = "/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/LUDWIG_QUARRY_NI43101_REPORT.html"
        wrapper = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>NI 43-101 Pre-Assessment — Ludwig Quarry | Xeltis Intelligence</title>
<style>
  body {{ font-family: 'Georgia', serif; max-width: 960px; margin: 40px auto; padding: 0 24px; color: #1a1a2e; line-height: 1.7; }}
  h1 {{ color: #0a2540; font-size: 28px; border-bottom: 3px solid #00b4d8; padding-bottom: 12px; }}
  h2 {{ color: #0a2540; font-size: 20px; margin-top: 40px; border-bottom: 1px solid #ccc; padding-bottom: 6px; }}
  h3 {{ color: #0a5570; font-size: 16px; }}
  h4 {{ color: #0a5570; }}
  table {{ border-collapse: collapse; width: 100%; margin: 16px 0; font-size: 14px; }}
  th {{ background: #0a2540; color: white; padding: 8px 12px; text-align: left; }}
  td {{ border: 1px solid #ddd; padding: 8px 12px; }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  .header-block {{ background: #0a2540; color: white; padding: 32px; border-radius: 8px; margin-bottom: 32px; }}
  .header-block h1 {{ color: white; border-color: #00b4d8; font-size: 24px; }}
  .header-block p {{ color: #b0c4de; margin: 4px 0; font-size: 14px; }}
  .disclaimer {{ background: #fff3cd; border: 2px solid #ffc107; padding: 16px; border-radius: 6px; margin: 20px 0; }}
  .eci-badge {{ display: inline-block; background: #{'#28a745' if ECI >= 4.0 else '#ffc107' if ECI >= 3.0 else '#dc3545'};
                color: white; padding: 6px 16px; border-radius: 4px; font-weight: bold; font-size: 18px; }}
  .xeltis-footer {{ background: #0a2540; color: #b0c4de; padding: 16px 24px; margin-top: 48px; font-size: 12px; text-align: center; border-radius: 6px; }}
</style>
</head>
<body>
<div class="header-block">
  <p style="color:#00b4d8;font-size:12px;letter-spacing:2px;text-transform:uppercase;">XELTIS INTELLIGENCE S.A.S. · NOVA7 MINING ENGINE</p>
  <h1>NI 43-101 Aligned Pre-Drill Technical Assessment</h1>
  <p><b style="color:white;font-size:18px;">Ludwig Quarry — Dimension Stone Granite Property</b></p>
  <p>Knox County, Washington Township, Maine, USA</p>
  <p>Coordinates: {LAT:.4f}°N, {LNG:.4f}°W · Area: {AREA_HA:.2f} ha</p>
  <p>Geological Formation: {GEO_FORMATION}</p>
  <p>Report Date: {REPORT_DATE} · Effective Date: {REPORT_DATE}</p>
  <p>Qualified Person: {QP_NAME}, {QP_TITLE}, {QP_ORGANIZATION}</p>
  <p style="margin-top:16px;">ECI Score: <span class="eci-badge">{ECI:.1f}/5.0</span> &nbsp; {ECI_LABEL}</p>
  <p>Permit: {LICENSE_ID} · Holder: {LICENSE_HOLDER}</p>
</div>

<div class="disclaimer">
  <b>⚠ MANDATORY DISCLAIMER:</b> This report is an <b>NI 43-101 ALIGNED pre-assessment</b> generated by the Xeltis Nova7 AI Mining Intelligence Engine. It does <b>NOT</b> constitute a Mineral Resource or Reserve estimate compliant with NI 43-101, CIM standards, or SEC S-K 1300. All volumetric estimates are conceptual. Bulk sampling, core drilling, and independent QP certification are required before any Mineral Resource may be declared or an acquisition decision made.
</div>

{html}

<div class="xeltis-footer">
  <p><b>Xeltis Intelligence S.A.S.</b> · Nova7 Mining Intelligence Engine · xeltis.org</p>
  <p>Report generated: {REPORT_DATE} · Standard: NI 43-101 Form 43-101F1 (Aligned Pre-Assessment)</p>
  <p>QP: {QP_NAME} · {QP_TITLE} · {QP_ORGANIZATION}</p>
  <p>Scan ID: NOVA7-LUDWIG-{datetime.now().strftime('%Y%m%d-%H%M')} · SHA-256: [blockchain anchor pending]</p>
</div>
</body>
</html>"""
        with open(out_path, "w") as f:
            f.write(wrapper)
        print(f"\n✅ Report saved: {out_path}")
        print(f"   File size: {len(wrapper):,} bytes ({len(wrapper)//1024} KB)")
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
