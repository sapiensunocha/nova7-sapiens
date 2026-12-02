"""
Ludwig Quarry — Confidential Information Memorandum (CIM)
Format: Generational Group M&A Book Standard
Prepared by: IFB VentureX Division / Xeltis Intelligence S.A.S.
"""
import os, re
from datetime import datetime
from dotenv import load_dotenv
load_dotenv()

from groq import Groq

GROQ_API_KEY = os.getenv("GROQ_API_KEY")
GROQ_MODEL   = "openai/gpt-oss-120b"

# ── ALL COMPUTED VALUES ────────────────────────────────────────────────────────
ASKING_PRICE      = 1_250_000
CAPEX             = 4_500_000
TOTAL_INVESTED    = ASKING_PRICE + CAPEX
AREA_HA           = 44.07
AREA_ACRES        = 108.9
LAT, LNG          = 44.27, -69.10
MINE_LIFE         = 25
BLOCK_YIELD       = 22.0

# Scenarios
S1_MINED, S1_REV, S1_NCF = 30_000,   1_470_000,   630_000
S2_MINED, S2_REV, S2_NCF = 180_000, 10_000_800, 3_247_266
S3_MINED, S3_REV, S3_NCF = 350_000, 19_975_000, 6_800_000

# Mid-scale detail
ANNUAL_STONE_T    = 39_600
ANNUAL_AGGREGATE_T= 140_400
ANNUAL_OPEX       = 5_040_000
ANNUAL_ROYALTY    = 400_032
EBITDA            = 4_560_768
ANNUAL_TAX        = 1_313_501
ANNUAL_NCF        = 3_247_266
NPV               = 30_163_846
IRR               = 72.2
PAYBACK           = 1.4
TOTAL_LOM_REV     = 250_020_000
AISC              = 30

# Resource
RE_LOW_T  = 5_000_000
RE_BEST_T = 12_000_000
RE_HIGH_T = 18_500_000
RE_LOW_V  = 135_000_000
RE_BEST_V = 554_400_000
RE_HIGH_V = 1_295_000_000

ECI       = 3.1
ECI_LABEL = "MEDIUM PRIORITY — Ground Survey Recommended"

REPORT_DATE = "September 17, 2026"

def call_groq(prompt):
    c = Groq(api_key=GROQ_API_KEY)
    r = c.chat.completions.create(
        messages=[{"role": "system", "content": prompt[:40000]}],
        model=GROQ_MODEL, temperature=0.2, max_tokens=3000,
    )
    return r.choices[0].message.content

# ── AI NARRATIVE SECTIONS ─────────────────────────────────────────────────────
print("[CIM] Generating AI narrative sections via Groq...")

exec_summary_html = call_groq(f"""You are a senior M&A advisor at an investment bank writing the Executive Summary section of a Confidential Information Memorandum (CIM) for Ludwig Quarry, a 44.07-hectare (108.9-acre) permitted granite dimension stone quarry in Knox County, Maine, USA, listed for sale at $1,250,000.

Write a compelling 4-paragraph Executive Summary in HTML (<p>,<b>,<ul>,<li> tags only). Cover:
1. The rare opportunity: active Maine DEP permit, 12 million tonnes conceptual resource, 25-year mine life potential, only $1.25M asking price (land + permit)
2. The financial case: NPV $30.2M at 8% discount, IRR 72.2%, payback 1.4 years at mid-scale; best-case dimension stone value $554M
3. The market: Maine granite commands historic premium (Rockefeller Center, New England landmark buildings), proximity to Boston/Portland markets, $4.2B North American dimension stone market
4. The call to action: acquisition + $4.5M CAPEX = $5.75M total invested capital unlocks $3.25M/year net cash flow

Use professional investment banking language. Be specific and decisive. Reference actual numbers.""")

print("  ✅ Executive summary")

opp_html = call_groq(f"""Write a 3-paragraph HTML section titled "Why Ludwig Quarry — The Case for Acquisition" for a mining investment memorandum. Cover:
1. The permit scarcity: Maine DEP mineral extraction permits take 2-4 years to obtain; this permit is active, good standing — buying it is buying 2-4 years of regulatory time worth $500K+ in avoided cost
2. The location advantage: Knox County Maine, 18km from Rockland deep-water port, 1hr from Portland, 3hrs from Boston — the largest construction market in New England
3. The price dislocation: seller priced at land value ($692,600) + permit premium ($557,400) = $1.25M, with NO credit for the 12M tonne resource — acquirer captures that entire value upside
Use HTML <p> and <b> tags. Professional M&A language. No generic sentences.""")

print("  ✅ Opportunity section")

market_html = call_groq(f"""Write the Market Analysis section for a granite dimension stone quarry CIM in HTML. Cover:
1. North American dimension stone market size ($4.2B, growing 3.2% CAGR), premium natural stone preference vs imported granite
2. Maine granite's historic premium brand (Rockefeller Center, New England landmarks, Knox County heritage quarries like Deer Isle, Crotch Island)
3. New England construction pipeline: Boston seaport development, Maine DOT infrastructure spend, green building preference for local low-transport materials
4. Price benchmarks: aggregate $10-18/t, cut stone $150-200/t, premium architectural $250-350/t, heritage Maine branded $400-700/t for restoration work
5. Competitive landscape: Brazilian imports (price competition), Vermont quarries (direct comps), imported Chinese granite (quality differentiation opportunity)
6. Demand tailwinds: Buy American provisions, supply chain reshoring, LEED credits for local materials
Write in HTML using <p>,<h4>,<ul>,<li>,<table>,<tr>,<th>,<td> tags. 4-5 paragraphs plus one pricing table.""")

print("  ✅ Market analysis")

growth_html = call_groq(f"""Write a Growth Strategy & Value Creation section for a granite quarry investment memorandum in HTML. This is for Ludwig Quarry, Knox County Maine, $1.25M acquisition price, mid-scale target 180,000t/yr, full-scale potential 350,000t/yr.

Cover 5 specific value creation levers:
1. Phase 1 — Establish & Verify (months 1-12): bulk sampling to verify 22% block yield, first commercial extraction, begin aggregate sales immediately for early revenue
2. Phase 2 — Scale Up (months 13-36): add diamond wire saw for premium slab cutting, establish wholesale accounts with Boston/Portland fabricators, target 100,000t/yr
3. Phase 3 — Premium Positioning (year 3-5): brand as "Knox County Heritage Granite," target historic restoration projects (premium pricing $400-700/t), build direct-to-contractor channel
4. Phase 4 — Capital Event (year 5-7): TSX-V or CSE listing as industrial mineral junior, or trade sale to regional quarry aggregator at 8-10x EBITDA (target $25M-$35M exit)
5. JV / Royalty Structure: alternative to full acquisition — structure as 70/30 JV with operating partner, or royalty stream (4% gross revenue = ~$400K/yr at mid-scale)

Write in HTML <p>,<h4>,<ul>,<li> tags. Decisive, specific, numbers-based.""")

print("  ✅ Growth strategy")

deal_html = call_groq(f"""Write the Transaction Overview section for a Confidential Information Memorandum for Ludwig Quarry (granite quarry, Knox County Maine). Asking price $1,250,000. Total invested capital with CAPEX $5,750,000.

Cover 4 deal structures in HTML:
1. Full Acquisition: buy at $1.25M + fund $4.5M CAPEX independently — full ownership, full upside, $3.25M/yr NCF at mid-scale
2. Acquisition + Institutional Co-Invest: buy property ($1.25M), raise $4.5M CAPEX from mining-focused family office or private equity at 30% carried interest — reduces personal capital deployed
3. JV with Operating Partner: acquire property, bring in a quarry operator as 40% partner who contributes equipment and operations expertise in lieu of cash — seller retains 60%, limits capital requirement to $1.25M + $500K working capital
4. Pure Flip / Wholesale: acquire at $1.25M, obtain a NI 43-101 compliant resource estimate (cost ~$345K), relist on TSX-V or sell to industrial minerals company at 10-20x premium — target exit $8M-$15M within 24 months

For each structure: Capital Required | Acquirer Ownership | Projected Annual NCF | Target Exit Value | Timeline.
Present as HTML table plus explanatory paragraphs. Professional investment banking tone.""")

print("  ✅ Deal structures")

risk_html = call_groq(f"""Write a Risk Factors section for a granite quarry investment memorandum in HTML. Ludwig Quarry, Knox County Maine, $1.25M asking price, unverified 22% block yield.

List 8 risks with Level (Low/Medium/High), Specific Description, and Mitigation for each:
1. Block Yield Unverified — primary risk; 22% is conceptual estimate
2. Seasonal Operations — Maine freeze Dec-Mar limits to 9-month active season
3. Permitting Continuity — Maine DEP annual compliance requirements
4. Equipment Capital — $4.5M CAPEX required before full production
5. Market Concentration — New England construction market dependency
6. Import Competition — Brazilian granite price pressure
7. Environmental Reclamation Bond — state bonding requirement ($150K)
8. Quarry Manager/Operator — need experienced quarry operator (skill scarcity in Maine)

Format as HTML table: Risk | Level | Description | Mitigation. Professional language.""")

print("  ✅ Risk factors")

# ── READ NI 43-101 REPORT ─────────────────────────────────────────────────────
ni_path = "/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/LUDWIG_QUARRY_NI43101_REPORT.html"
with open(ni_path) as f:
    ni_full = f.read()
# Extract just the body content (between <body> and </body>)
ni_body = re.search(r'<body>(.*?)</body>', ni_full, re.DOTALL)
ni_content = ni_body.group(1) if ni_body else ni_full

# ── BUILD CIM HTML ─────────────────────────────────────────────────────────────
cim = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Ludwig Quarry — Confidential Information Memorandum | IFB VentureX</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Playfair+Display:wght@400;700&family=Inter:wght@300;400;500;600&display=swap');

  :root {{
    --navy:  #0a1f3c;
    --gold:  #b8962e;
    --gold2: #d4af37;
    --slate: #2c3e50;
    --light: #f4f6f8;
    --white: #ffffff;
    --accent:#1a5276;
  }}

  * {{ margin: 0; padding: 0; box-sizing: border-box; }}

  body {{
    font-family: 'Inter', sans-serif;
    font-size: 14px;
    color: #1a1a2e;
    line-height: 1.75;
    background: #fff;
  }}

  /* ── COVER PAGE ── */
  .cover {{
    background: linear-gradient(160deg, #0a1f3c 0%, #1a3a5c 60%, #0d2b4e 100%);
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    justify-content: center;
    align-items: center;
    text-align: center;
    padding: 60px 40px;
    position: relative;
    page-break-after: always;
  }}
  .cover::before {{
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 6px;
    background: linear-gradient(90deg, var(--gold), var(--gold2), var(--gold));
  }}
  .cover-badge {{
    background: rgba(184,150,46,0.15);
    border: 1px solid var(--gold);
    color: var(--gold2);
    padding: 6px 20px;
    font-size: 11px;
    letter-spacing: 3px;
    text-transform: uppercase;
    margin-bottom: 40px;
    border-radius: 2px;
  }}
  .cover h1 {{
    font-family: 'Playfair Display', serif;
    font-size: 52px;
    font-weight: 700;
    color: #fff;
    line-height: 1.15;
    margin-bottom: 16px;
  }}
  .cover h2 {{
    font-family: 'Playfair Display', serif;
    font-size: 22px;
    font-weight: 400;
    color: var(--gold2);
    margin-bottom: 48px;
  }}
  .cover-divider {{
    width: 80px;
    height: 2px;
    background: var(--gold);
    margin: 24px auto;
  }}
  .cover-meta {{
    color: rgba(255,255,255,0.6);
    font-size: 13px;
    line-height: 2;
    margin-bottom: 56px;
  }}
  .cover-meta b {{ color: rgba(255,255,255,0.9); }}
  .cover-highlights {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 1px;
    background: rgba(184,150,46,0.3);
    border: 1px solid rgba(184,150,46,0.3);
    margin: 40px 0;
    max-width: 900px;
    width: 100%;
  }}
  .cover-kpi {{
    background: rgba(10,31,60,0.8);
    padding: 24px 16px;
    text-align: center;
  }}
  .cover-kpi .val {{
    font-size: 28px;
    font-weight: 700;
    color: var(--gold2);
    font-family: 'Playfair Display', serif;
  }}
  .cover-kpi .lbl {{
    font-size: 11px;
    color: rgba(255,255,255,0.5);
    text-transform: uppercase;
    letter-spacing: 1px;
    margin-top: 4px;
  }}
  .cover-confidential {{
    color: rgba(255,255,255,0.35);
    font-size: 11px;
    letter-spacing: 2px;
    text-transform: uppercase;
    margin-top: 40px;
  }}
  .cover-logos {{
    display: flex;
    gap: 32px;
    align-items: center;
    justify-content: center;
    margin-top: 48px;
  }}
  .logo-pill {{
    background: rgba(255,255,255,0.08);
    border: 1px solid rgba(255,255,255,0.15);
    padding: 8px 20px;
    color: rgba(255,255,255,0.7);
    font-size: 12px;
    letter-spacing: 1px;
    border-radius: 2px;
  }}

  /* ── LAYOUT ── */
  .page {{
    max-width: 1000px;
    margin: 0 auto;
    padding: 56px 60px;
  }}
  .page-break {{ page-break-before: always; }}

  /* ── SECTION HEADERS ── */
  .section-header {{
    border-left: 5px solid var(--gold);
    padding-left: 20px;
    margin: 48px 0 24px;
  }}
  .section-header .section-num {{
    font-size: 11px;
    color: var(--gold);
    text-transform: uppercase;
    letter-spacing: 3px;
    font-weight: 600;
  }}
  .section-header h2 {{
    font-family: 'Playfair Display', serif;
    font-size: 28px;
    color: var(--navy);
    margin-top: 4px;
  }}

  h3 {{ font-size: 17px; color: var(--navy); margin: 28px 0 10px; font-weight: 600; }}
  h4 {{ font-size: 15px; color: var(--accent); margin: 20px 0 8px; font-weight: 600; }}
  p {{ margin-bottom: 14px; color: #2c3e50; }}
  b {{ color: var(--navy); }}
  ul, ol {{ padding-left: 24px; margin-bottom: 14px; }}
  li {{ margin-bottom: 6px; color: #2c3e50; }}

  /* ── KPI STRIP ── */
  .kpi-strip {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 16px;
    margin: 32px 0;
  }}
  .kpi-card {{
    background: var(--navy);
    color: white;
    padding: 20px 16px;
    border-radius: 4px;
    text-align: center;
    border-bottom: 3px solid var(--gold);
  }}
  .kpi-card .val {{ font-size: 24px; font-weight: 700; color: var(--gold2); font-family: 'Playfair Display', serif; }}
  .kpi-card .lbl {{ font-size: 11px; color: rgba(255,255,255,0.55); text-transform: uppercase; letter-spacing: 1px; margin-top: 4px; }}

  /* ── TABLES ── */
  table {{ border-collapse: collapse; width: 100%; margin: 20px 0; font-size: 13px; }}
  th {{ background: var(--navy); color: white; padding: 10px 14px; text-align: left; font-size: 12px; letter-spacing: 0.5px; }}
  td {{ border: 1px solid #e2e8f0; padding: 9px 14px; }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  tr.total-row td {{ background: #eef2f7; font-weight: 700; color: var(--navy); }}
  tr.highlight-row td {{ background: #fef9e7; font-weight: 600; color: var(--navy); border-left: 3px solid var(--gold); }}

  /* ── CALLOUT BOXES ── */
  .callout {{
    background: #f0f7ff;
    border-left: 4px solid #2980b9;
    padding: 16px 20px;
    margin: 20px 0;
    border-radius: 0 4px 4px 0;
  }}
  .callout-gold {{
    background: #fef9e7;
    border-left: 4px solid var(--gold);
    padding: 16px 20px;
    margin: 20px 0;
    border-radius: 0 4px 4px 0;
  }}
  .callout-green {{
    background: #f0fff4;
    border-left: 4px solid #27ae60;
    padding: 16px 20px;
    margin: 20px 0;
    border-radius: 0 4px 4px 0;
  }}
  .warning {{
    background: #fff8f0;
    border: 1px solid #f39c12;
    padding: 16px 20px;
    margin: 20px 0;
    border-radius: 4px;
  }}

  /* ── SCENARIO CARDS ── */
  .scenario-grid {{
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 16px;
    margin: 24px 0;
  }}
  .scenario-card {{
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    overflow: hidden;
  }}
  .scenario-card .head {{
    background: var(--navy);
    color: white;
    padding: 12px 16px;
    font-size: 13px;
    font-weight: 600;
  }}
  .scenario-card.recommended .head {{ background: var(--gold); color: var(--navy); }}
  .scenario-card .body {{ padding: 16px; }}
  .scenario-card .metric {{ display: flex; justify-content: space-between; padding: 6px 0; border-bottom: 1px solid #f0f0f0; font-size: 13px; }}
  .scenario-card .metric:last-child {{ border: none; }}
  .scenario-card .metric .mv {{ font-weight: 700; color: var(--navy); }}

  /* ── NI 43-101 EMBED ── */
  .ni-embed {{
    background: #f8fafc;
    border: 1px solid #ddd;
    border-radius: 6px;
    padding: 32px;
    margin: 24px 0;
  }}
  .ni-embed .header-block {{
    background: #0a2540;
    color: white;
    padding: 24px;
    border-radius: 6px;
    margin-bottom: 24px;
  }}
  .ni-embed h2 {{ font-size: 18px; border-bottom: 1px solid #ccc; padding-bottom: 8px; margin-top: 28px; }}
  .ni-embed table {{ font-size: 12px; }}
  .ni-embed .disclaimer {{ background: #fff3cd; border: 1px solid #ffc107; padding: 12px; border-radius: 4px; margin: 12px 0; font-size: 12px; }}

  /* ── DEAL STRUCTURE ── */
  .deal-grid {{
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 16px;
    margin: 24px 0;
  }}
  .deal-card {{
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 20px;
  }}
  .deal-card h4 {{ margin-top: 0; color: var(--navy); font-size: 15px; }}
  .deal-card.featured {{ border-color: var(--gold); background: #fef9e7; }}

  /* ── TOC ── */
  .toc-item {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 10px 0;
    border-bottom: 1px dotted #ddd;
    font-size: 14px;
  }}
  .toc-item .toc-num {{ color: var(--gold); font-weight: 700; min-width: 36px; }}
  .toc-item .toc-pg {{ color: #999; font-size: 12px; }}

  /* ── FOOTER ── */
  .doc-footer {{
    background: var(--navy);
    color: rgba(255,255,255,0.5);
    padding: 24px 60px;
    font-size: 11px;
    text-align: center;
    margin-top: 80px;
  }}
  .doc-footer b {{ color: var(--gold2); }}

  /* ── CONFIDENTIALITY PAGE ── */
  .conf-page {{
    background: #f8f9fa;
    border: 2px solid var(--navy);
    padding: 48px;
    margin: 0;
    min-height: 60vh;
    display: flex;
    flex-direction: column;
    justify-content: center;
  }}
  .conf-page h2 {{ font-family: 'Playfair Display', serif; color: var(--navy); font-size: 22px; margin-bottom: 20px; }}

  @media print {{
    .cover {{ page-break-after: always; }}
    .page-break {{ page-break-before: always; }}
    .cover-highlights {{ grid-template-columns: repeat(4, 1fr); }}
  }}
</style>
</head>
<body>

<!-- ══════════════════════════════════════════════
     COVER PAGE
══════════════════════════════════════════════ -->
<div class="cover">
  <div class="cover-badge">Confidential Information Memorandum</div>

  <h1>Ludwig Quarry</h1>
  <h2>Dimension Stone Granite Property<br>Knox County, Maine, USA</h2>

  <div class="cover-divider"></div>

  <div class="cover-meta">
    <b>Property Type:</b> Industrial Mineral — Dimension Stone / Aggregate Quarry<br>
    <b>Location:</b> Washington Township, Knox County, Maine &nbsp;·&nbsp; 44.27°N, 69.10°W<br>
    <b>Geological Formation:</b> Bucksport Formation (Cambrian–Ordovician)<br>
    <b>Area:</b> {AREA_ACRES:.1f} acres ({AREA_HA:.2f} ha) &nbsp;·&nbsp; <b>Permit:</b> Maine DEP #444 — Active<br>
    <b>Asking Price:</b> USD $1,250,000
  </div>

  <div class="cover-highlights">
    <div class="cover-kpi">
      <div class="val">$1.25M</div>
      <div class="lbl">Asking Price</div>
    </div>
    <div class="cover-kpi">
      <div class="val">$30.2M</div>
      <div class="lbl">NPV @ 8%</div>
    </div>
    <div class="cover-kpi">
      <div class="val">72.2%</div>
      <div class="lbl">Projected IRR</div>
    </div>
    <div class="cover-kpi">
      <div class="val">12Mt</div>
      <div class="lbl">Conceptual Resource</div>
    </div>
  </div>

  <div class="cover-meta">
    <b>Prepared by</b><br>
    IFB VentureX Division · Xeltis Intelligence S.A.S.<br>
    Technical Assessment: Nova7 Mining Intelligence Engine (NI 43-101 Aligned)<br>
    Qualified Person: Sapiens Ndatabaye, Chief Geoscientist & Founder, Xeltis Intelligence S.A.S.
  </div>

  <div class="cover-logos">
    <div class="logo-pill">IFB VentureX</div>
    <div class="logo-pill">Xeltis Intelligence</div>
    <div class="logo-pill">Nova7 Engine</div>
  </div>

  <div class="cover-confidential">
    Confidential &nbsp;·&nbsp; {REPORT_DATE} &nbsp;·&nbsp; For Qualified Investors Only
  </div>
</div>

<!-- ══════════════════════════════════════════════
     CONFIDENTIALITY NOTICE
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="conf-page">
    <h2>Confidentiality Notice</h2>
    <p>This Confidential Information Memorandum (this "Memorandum") has been prepared by <b>IFB VentureX Division</b>, acting as financial advisor, and <b>Xeltis Intelligence S.A.S.</b>, acting as technical advisor, exclusively for the use of prospective acquirers and investors evaluating the potential acquisition of or investment in <b>Ludwig Quarry</b> (the "Property").</p>
    <p>This Memorandum contains confidential and proprietary information. By accepting this Memorandum, the recipient agrees to: (i) keep all information strictly confidential; (ii) not reproduce, distribute, or disclose this Memorandum or any portion thereof to any third party without the prior written consent of IFB VentureX; (iii) use the information solely for the purpose of evaluating the potential transaction described herein.</p>
    <p>This Memorandum has been prepared based on information provided by the seller and publicly available sources, as well as the Xeltis Nova7 AI-assisted remote sensing analysis. <b>Neither IFB VentureX, Xeltis Intelligence, nor any of their affiliates makes any representation or warranty, express or implied, as to the accuracy or completeness of the information contained herein.</b></p>
    <p>The technical assessment included in this Memorandum is an <b>NI 43-101 aligned pre-assessment</b> and does NOT constitute a compliant Mineral Resource or Mineral Reserve estimate under NI 43-101, CIM standards, or SEC S-K 1300. All volumetric estimates and financial projections are conceptual and subject to verification through bulk sampling, drilling, and independent QP certification.</p>
    <p>All financial projections are based on assumptions that may or may not prove correct. Actual results may differ materially. Recipients should conduct their own independent due diligence and seek independent legal, financial, and technical advice before making any investment decision.</p>
    <p style="margin-top:32px;"><b>Inquiries:</b><br>
    IFB VentureX Division &nbsp;·&nbsp; sapiens@infinitefuturebank.org<br>
    Xeltis Intelligence S.A.S. &nbsp;·&nbsp; invest@xeltis.org</p>
  </div>
</div>

<!-- ══════════════════════════════════════════════
     TABLE OF CONTENTS
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Index</div>
    <h2>Table of Contents</h2>
  </div>
  <div class="toc-item"><span><span class="toc-num">01</span>Executive Summary</span><span class="toc-pg">4</span></div>
  <div class="toc-item"><span><span class="toc-num">02</span>Investment Highlights</span><span class="toc-pg">5</span></div>
  <div class="toc-item"><span><span class="toc-num">03</span>Why Ludwig Quarry — The Acquisition Thesis</span><span class="toc-pg">6</span></div>
  <div class="toc-item"><span><span class="toc-num">04</span>Property Description & Land Tenure</span><span class="toc-pg">7</span></div>
  <div class="toc-item"><span><span class="toc-num">05</span>Geology & Resource Overview</span><span class="toc-pg">8</span></div>
  <div class="toc-item"><span><span class="toc-num">06</span>NI 43-101 Aligned Technical Assessment (Nova7 / Xeltis)</span><span class="toc-pg">10</span></div>
  <div class="toc-item"><span><span class="toc-num">07</span>Market Analysis — Dimension Stone & Aggregate</span><span class="toc-pg">22</span></div>
  <div class="toc-item"><span><span class="toc-num">08</span>Annual Revenue Scenarios</span><span class="toc-pg">25</span></div>
  <div class="toc-item"><span><span class="toc-num">09</span>Financial Projections (Mid-Scale Base Case)</span><span class="toc-pg">27</span></div>
  <div class="toc-item"><span><span class="toc-num">10</span>Transaction Overview & Deal Structures</span><span class="toc-pg">30</span></div>
  <div class="toc-item"><span><span class="toc-num">11</span>Growth Strategy & Value Creation</span><span class="toc-pg">33</span></div>
  <div class="toc-item"><span><span class="toc-num">12</span>Risk Factors</span><span class="toc-pg">36</span></div>
  <div class="toc-item"><span><span class="toc-num">13</span>Path to NI 43-101 Compliance & Capital Markets</span><span class="toc-pg">38</span></div>
  <div class="toc-item"><span><span class="toc-num">A</span>Appendix A — Seller Property Details</span><span class="toc-pg">40</span></div>
</div>

<!-- ══════════════════════════════════════════════
     SECTION 1 — EXECUTIVE SUMMARY
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Section 01</div>
    <h2>Executive Summary</h2>
  </div>

  {exec_summary_html}

  <div class="kpi-strip">
    <div class="kpi-card">
      <div class="val">$1.25M</div>
      <div class="lbl">Asking Price</div>
    </div>
    <div class="kpi-card">
      <div class="val">$30.2M</div>
      <div class="lbl">NPV @ 8% Discount</div>
    </div>
    <div class="kpi-card">
      <div class="val">72.2%</div>
      <div class="lbl">Projected IRR</div>
    </div>
    <div class="kpi-card">
      <div class="val">1.4 yrs</div>
      <div class="lbl">Payback Period</div>
    </div>
  </div>
  <div class="kpi-strip">
    <div class="kpi-card">
      <div class="val">12 Mt</div>
      <div class="lbl">Conceptual Resource</div>
    </div>
    <div class="kpi-card">
      <div class="val">$554M</div>
      <div class="lbl">Best-Case Stone Value</div>
    </div>
    <div class="kpi-card">
      <div class="val">$3.25M</div>
      <div class="lbl">Annual NCF (Mid-Scale)</div>
    </div>
    <div class="kpi-card">
      <div class="val">25 yrs</div>
      <div class="lbl">Projected Mine Life</div>
    </div>
  </div>
</div>

<!-- ══════════════════════════════════════════════
     SECTION 2 — INVESTMENT HIGHLIGHTS
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Section 02</div>
    <h2>Investment Highlights</h2>
  </div>

  <table>
    <tr><th colspan="2">Key Investment Parameters</th></tr>
    <tr><td><b>Property</b></td><td>Ludwig Quarry — Dimension Stone Granite</td></tr>
    <tr><td><b>Location</b></td><td>Washington Township, Knox County, Maine, USA</td></tr>
    <tr><td><b>Coordinates</b></td><td>44.2700°N, 69.1000°W</td></tr>
    <tr><td><b>Area</b></td><td>{AREA_ACRES:.1f} acres ({AREA_HA:.2f} ha)</td></tr>
    <tr><td><b>Geological Formation</b></td><td>Bucksport Formation — Cambrian–Ordovician</td></tr>
    <tr><td><b>Rock Type</b></td><td>Medium-coarse grey granite, granodiorite, biotite gneiss</td></tr>
    <tr><td><b>Permit Status</b></td><td>Maine DEP Mineral Extraction Permit #444 — ACTIVE, Good Standing</td></tr>
    <tr><td><b>Permit Account</b></td><td>Account #06AMIN1372 | Holder: Andrew Stoll</td></tr>
    <tr><td><b>Asking Price</b></td><td><b>USD $1,250,000</b> (land $692,600 + permit premium $557,400)</td></tr>
    <tr><td><b>Prior Extraction</b></td><td>&lt;20% of total resource historically extracted</td></tr>
    <tr class="highlight-row"><td><b>Conceptual Resource (Best Case)</b></td><td>12,000,000 t in-situ mass to 45m depth</td></tr>
    <tr class="highlight-row"><td><b>Block Yield (Conceptual)</b></td><td>22% — 2,640,000 t premium dimension stone</td></tr>
    <tr class="highlight-row"><td><b>Dimension Stone Value (Best Case)</b></td><td>USD $554,400,000 @ $210/t</td></tr>
    <tr><td><b>ECI Score (Nova7 MCDA)</b></td><td>3.1 / 5.0 — Medium Priority, Ground Survey Recommended</td></tr>
    <tr><td><b>NPV @ 8% (Mid-Scale)</b></td><td>USD $30,163,846</td></tr>
    <tr><td><b>IRR</b></td><td>72.2%</td></tr>
    <tr><td><b>Payback Period</b></td><td>1.4 years</td></tr>
    <tr><td><b>Annual Net Cash Flow</b></td><td>USD $3,247,266 (mid-scale 180,000 t/yr)</td></tr>
    <tr><td><b>Total Invested Capital</b></td><td>USD $5,750,000 (acquisition + CAPEX)</td></tr>
    <tr><td><b>Total LOM Revenue</b></td><td>USD $250,020,000 over 25 years</td></tr>
    <tr><td><b>Nearest Deep-Water Port</b></td><td>Rockland, ME — 18 km</td></tr>
    <tr><td><b>Nearest Major Market</b></td><td>Portland, ME — 1 hr | Boston, MA — 3 hrs</td></tr>
  </table>

  <div class="callout-gold">
    <b>Key Insight:</b> The seller is pricing this at <i>land + permit value only</i> — zero credit is assigned to the 12,000,000-tonne conceptual resource or any production potential. An acquirer who successfully commissions a bulk sampling program to verify the 22% block yield assumption captures the entire resource upside at zero additional cost.
  </div>
</div>

<!-- ══════════════════════════════════════════════
     SECTION 3 — ACQUISITION THESIS
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Section 03</div>
    <h2>Why Ludwig Quarry — The Acquisition Thesis</h2>
  </div>
  {opp_html}

  <div class="callout-green">
    <b>Price Dislocation Summary:</b> Seller's land value = $692,600. Seller's permit premium = $557,400. Total asking = $1,250,000. Acquirer's NPV from operations = $30,163,846. <b>Value gap unlocked by operations: $28.9M.</b>
  </div>
</div>

<!-- ══════════════════════════════════════════════
     SECTION 4 — PROPERTY DESCRIPTION
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Section 04</div>
    <h2>Property Description & Land Tenure</h2>
  </div>

  <table>
    <tr><th colspan="2">Land & Tenure Details</th></tr>
    <tr><td><b>Legal Description</b></td><td>Washington Township, Knox County, Maine, USA</td></tr>
    <tr><td><b>Total Area</b></td><td>{AREA_ACRES:.1f} acres ({AREA_HA:.2f} ha)</td></tr>
    <tr><td><b>Coordinates (center)</b></td><td>{LAT:.4f}°N, {LNG:.4f}°W (WGS84)</td></tr>
    <tr><td><b>Elevation</b></td><td>142m AMSL | Terrain slope: 6.8° (gentle — favorable for equipment)</td></tr>
    <tr><td><b>Permit</b></td><td>Maine DEP Mineral Extraction Permit #444</td></tr>
    <tr><td><b>Account</b></td><td>#06AMIN1372</td></tr>
    <tr><td><b>Permit Holder</b></td><td>Andrew Stoll</td></tr>
    <tr><td><b>Permit Status</b></td><td>Active — Good Standing</td></tr>
    <tr><td><b>Regulatory Authority</b></td><td>Maine Department of Environmental Protection — Bureau of Land Resources (Title 38 MRSA)</td></tr>
    <tr><td><b>Federal Land Conflict</b></td><td>None — no National Forest, Wilderness, or Federal land designation</td></tr>
    <tr><td><b>Prior Extraction</b></td><td>&lt;20% of total resource extracted historically</td></tr>
    <tr><td><b>Existing Infrastructure</b></td><td>Three drainage ponds, working quarry footprint</td></tr>
    <tr><td><b>Road Access</b></td><td>State Route 220 + local gravel road (2km upgrade recommended)</td></tr>
    <tr><td><b>Power</b></td><td>Central Maine Power rural grid — 3-phase extension required</td></tr>
    <tr><td><b>Water</b></td><td>On-site stream — settling pond + recirculation system required</td></tr>
    <tr><td><b>Rockland Port Distance</b></td><td>18 km — deep-water, year-round shipping access</td></tr>
    <tr><td><b>Portland, ME</b></td><td>~80 km (~1 hour) — regional construction market hub</td></tr>
    <tr><td><b>Boston, MA</b></td><td>~270 km (~3 hours) — largest New England construction market</td></tr>
    <tr><td><b>Seasonal Operations</b></td><td>9-month active season (December–March weather-limited)</td></tr>
    <tr><td><b>Environmental Bond Requirement</b></td><td>Maine DEP surety bond — est. $150,000</td></tr>
  </table>
</div>

<!-- ══════════════════════════════════════════════
     SECTION 5 — GEOLOGY & RESOURCE
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Section 05</div>
    <h2>Geology & Conceptual Resource Overview</h2>
  </div>

  <h3>Geological Setting</h3>
  <p>Ludwig Quarry sits within the <b>Penobscot Bay Terrane</b> of Knox County, Maine. The property is underlain by the <b>Bucksport Formation</b>, a Cambrian–Ordovician sequence of biotite gneiss, schist, and granitic intrusives overprinted by the <b>Acadian Orogeny (~380 Ma)</b> at upper greenschist to lower amphibolite metamorphic grade.</p>
  <p>The dominant rock type is a <b>medium-coarse grey granite and granodiorite</b> with subordinate biotite gneiss. This lithology is consistent with Maine's historic dimension stone belt, which supplied granite to landmark US construction projects including Rockefeller Center (New York), the old Pennsylvania Station, and the majority of New England's 19th–20th century civic buildings.</p>
  <p>Regional comparators include <b>Deer Isle Granite</b>, <b>Crotch Island Quarry</b>, <b>Hurricane Island Quarry</b> (all Knox County, Bucksport Formation), and the currently active <b>Carver Granite</b> operation ~14 km southwest.</p>

  <h3>Xeltis Nova7 Spectral Analysis</h3>
  <table>
    <tr><th>Spectral Indicator</th><th>Value</th><th>Interpretation</th></tr>
    <tr><td>Silica Index (Sentinel-2)</td><td><b>0.9100</b> (HIGH)</td><td>Quartz-feldspar granite confirmed — minimal mafic contamination</td></tr>
    <tr><td>Iron Index (Sentinel-2)</td><td><b>0.2800</b> (LOW)</td><td>No iron-oxide staining — confirms granite purity, premium commercial grade</td></tr>
    <tr><td>SAR Structural Complexity (Sentinel-1)</td><td><b>5.1</b></td><td>Regular foliation + joint sets — favorable block yield geometry</td></tr>
    <tr><td>Elevation</td><td>142m AMSL</td><td>Above flood plain — no water table interference</td></tr>
    <tr><td>Terrain Slope</td><td>6.8°</td><td>Gentle — low strip ratio, equipment-accessible</td></tr>
    <tr><td>SAR Backscatter</td><td>-9.2 dB</td><td>Consistent with competent hard rock surface</td></tr>
    <tr><td>MCDA Confidence</td><td><b>74%</b></td><td>Granite spectral signature confirmed across all channels</td></tr>
    <tr class="highlight-row"><td><b>ECI Score</b></td><td><b>3.1 / 5.0</b></td><td>Medium Priority — Ground Survey Recommended</td></tr>
  </table>

  <h3>Conceptual Volumetric Resource</h3>
  <div class="warning">
    <b>Important:</b> The following are conceptual in-situ mass estimates. Block yield is estimated at 22% — this must be verified by bulk sampling before commercial production commences and before a compliant Mineral Resource can be declared under NI 43-101 or CIM standards.
  </div>
  <table>
    <tr><th>Scenario</th><th>In-Situ Mass (t)</th><th>Block Yield</th><th>Saleable Stone (t)</th><th>Value @ $210/t (USD)</th></tr>
    <tr><td>Low Case</td><td>5,000,000</td><td>18%</td><td>900,000</td><td>$135,000,000</td></tr>
    <tr class="highlight-row"><td><b>Best Case</b></td><td><b>12,000,000</b></td><td><b>22%</b></td><td><b>2,640,000</b></td><td><b>$554,400,000</b></td></tr>
    <tr><td>High Case</td><td>18,500,000</td><td>28%</td><td>5,180,000</td><td>$1,295,000,000</td></tr>
  </table>
  <p style="font-size:12px;color:#666;">Basis: {AREA_HA:.2f} ha × 45m extractable depth × 2.65 t/m³ bulk density. Comparable: Barre Granite (VT) ~55,000 t/yr premium dimension stone; Deer Isle Granite (ME) — same formation.</p>
</div>

<!-- ══════════════════════════════════════════════
     SECTION 6 — NI 43-101 FULL REPORT
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Section 06</div>
    <h2>NI 43-101 Aligned Technical Assessment</h2>
  </div>
  <p>The following technical assessment was generated by the <b>Xeltis Nova7 Mining Intelligence Engine</b> using satellite remote sensing (Sentinel-1 SAR, Sentinel-2 multispectral), terrain analysis (SRTM DEM), and AI-assisted geological synthesis. It follows the structure of NI 43-101 Form 43-101F1.</p>
  <div class="warning" style="margin-bottom:24px;">
    <b>⚠ Mandatory Notice:</b> This is an NI 43-101 <i>aligned</i> pre-assessment — it is NOT a compliant NI 43-101 Technical Report and does NOT define a Mineral Resource or Reserve. It is prepared to support due diligence. Drilling, bulk sampling, and independent QP certification are required for a compliant resource statement.
  </div>
  <div class="ni-embed">
    {ni_content}
  </div>
</div>

<!-- ══════════════════════════════════════════════
     SECTION 7 — MARKET ANALYSIS
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Section 07</div>
    <h2>Market Analysis — Dimension Stone & Aggregate</h2>
  </div>
  {market_html}

  <h3>Price Benchmark — Maine Granite Products</h3>
  <table>
    <tr><th>Product Category</th><th>Target Market</th><th>Price Range (USD/t)</th><th>Ludwig Quarry Applicability</th></tr>
    <tr><td>Crushed aggregate / road base</td><td>Municipal / DOT contracts</td><td>$10–18</td><td>Immediate — low barrier</td></tr>
    <tr><td>Cobblestone / curb</td><td>Streetscape, municipal</td><td>$80–120</td><td>Phase 1 — simple cutting</td></tr>
    <tr><td>Standard cut slab</td><td>Residential/commercial build</td><td>$150–200</td><td>Phase 2 — diamond wire saw</td></tr>
    <tr><td>Premium architectural slab</td><td>Boston/NYC spec market</td><td>$250–350</td><td>Phase 2–3</td></tr>
    <tr><td>Fabricated countertop/veneer</td><td>Luxury residential</td><td>$400–700</td><td>Phase 3 — partnership with fabricator</td></tr>
    <tr class="highlight-row"><td><b>Knox County Heritage Granite</b></td><td>Historic restoration, landmark</td><td><b>$500–900</b></td><td>Phase 3–4 — brand positioning</td></tr>
  </table>
</div>

<!-- ══════════════════════════════════════════════
     SECTION 8 — REVENUE SCENARIOS
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Section 08</div>
    <h2>Annual Revenue Scenarios</h2>
  </div>

  <div class="scenario-grid">
    <div class="scenario-card">
      <div class="head">Scenario A — Startup</div>
      <div class="body">
        <div class="metric"><span>Annual Mined</span><span class="mv">30,000 t</span></div>
        <div class="metric"><span>Dimension Stone</span><span class="mv">6,600 t @ $180/t</span></div>
        <div class="metric"><span>Aggregate</span><span class="mv">23,400 t @ $12/t</span></div>
        <div class="metric"><span>Gross Revenue</span><span class="mv">$1,470,000</span></div>
        <div class="metric"><span>OPEX</span><span class="mv">$840,000</span></div>
        <div class="metric"><span><b>Net Cash Flow</b></span><span class="mv"><b>$630,000</b></span></div>
        <div class="metric"><span>Payback</span><span class="mv">~9 years</span></div>
        <div class="metric"><span>Capital Required</span><span class="mv">$1.75M total</span></div>
      </div>
    </div>
    <div class="scenario-card recommended">
      <div class="head">★ Scenario B — Mid-Scale (Base Case)</div>
      <div class="body">
        <div class="metric"><span>Annual Mined</span><span class="mv">180,000 t</span></div>
        <div class="metric"><span>Dimension Stone</span><span class="mv">39,600 t @ $210/t</span></div>
        <div class="metric"><span>Aggregate</span><span class="mv">140,400 t @ $12/t</span></div>
        <div class="metric"><span>Gross Revenue</span><span class="mv">$10,000,800</span></div>
        <div class="metric"><span>OPEX + Royalty</span><span class="mv">$5,440,032</span></div>
        <div class="metric"><span>EBITDA</span><span class="mv">$4,560,768</span></div>
        <div class="metric"><span>Taxes (28.8%)</span><span class="mv">$1,313,501</span></div>
        <div class="metric"><span><b>Net Cash Flow</b></span><span class="mv"><b>$3,247,266</b></span></div>
        <div class="metric"><span>NPV @ 8%</span><span class="mv">$30,163,846</span></div>
        <div class="metric"><span>IRR</span><span class="mv">72.2%</span></div>
        <div class="metric"><span>Payback</span><span class="mv">1.4 years</span></div>
        <div class="metric"><span>Capital Required</span><span class="mv">$5,750,000 total</span></div>
      </div>
    </div>
    <div class="scenario-card">
      <div class="head">Scenario C — Full Commercial Scale</div>
      <div class="body">
        <div class="metric"><span>Annual Mined</span><span class="mv">350,000 t</span></div>
        <div class="metric"><span>Premium Stone</span><span class="mv">55,000 t @ $260/t</span></div>
        <div class="metric"><span>Standard Stone</span><span class="mv">22,000 t @ $140/t</span></div>
        <div class="metric"><span>Aggregate</span><span class="mv">173,000 t @ $15/t</span></div>
        <div class="metric"><span>Gross Revenue</span><span class="mv">$19,975,000</span></div>
        <div class="metric"><span>OPEX + Royalty</span><span class="mv">$10,500,000</span></div>
        <div class="metric"><span>Taxes</span><span class="mv">$2,700,000</span></div>
        <div class="metric"><span><b>Net Cash Flow</b></span><span class="mv"><b>$6,800,000</b></span></div>
        <div class="metric"><span>Payback</span><span class="mv">&lt;1 year</span></div>
        <div class="metric"><span>Capital Required</span><span class="mv">$8M–$12M total</span></div>
      </div>
    </div>
  </div>

  <h3>Sensitivity — Stone Price vs. Annual Net Cash Flow</h3>
  <table>
    <tr><th>Stone Price (USD/t)</th><th>Annual Revenue</th><th>Annual NCF</th><th>NPV @ 8%</th><th>Decision</th></tr>
    <tr><td>$90</td><td>$5,236,800</td><td>$278,000</td><td>-$1,648,000</td><td style="color:red;font-weight:700;">No-Go</td></tr>
    <tr><td>$120</td><td>$6,420,000</td><td>$858,000</td><td>$3,901,000</td><td style="color:orange;font-weight:700;">Marginal</td></tr>
    <tr><td>$150</td><td>$7,605,600</td><td>$1,584,000</td><td>$11,803,000</td><td style="color:#27ae60;font-weight:700;">Go</td></tr>
    <tr><td>$175</td><td>$8,593,200</td><td>$2,236,000</td><td>$18,993,000</td><td style="color:#27ae60;font-weight:700;">Go</td></tr>
    <tr class="highlight-row"><td><b>$210 (Base)</b></td><td><b>$10,000,800</b></td><td><b>$3,247,266</b></td><td><b>$30,163,846</b></td><td style="color:#1a5276;font-weight:700;"><b>Strong Go</b></td></tr>
    <tr><td>$250</td><td>$11,583,600</td><td>$4,410,000</td><td>$42,600,000</td><td style="color:#1a5276;font-weight:700;">Strong Go</td></tr>
    <tr><td>$300</td><td>$13,563,600</td><td>$5,780,000</td><td>$57,100,000</td><td style="color:#1a5276;font-weight:700;">Strong Go</td></tr>
  </table>
</div>

<!-- ══════════════════════════════════════════════
     SECTION 9 — FINANCIAL PROJECTIONS
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Section 09</div>
    <h2>Financial Projections — Mid-Scale Base Case</h2>
  </div>
  <p>The following projections are based on mid-scale operations of 180,000 t/yr mined, 22% block yield, and a blended stone price of $210/t premium + $12/t aggregate. All figures are pre-feasibility Class 5 (±50%) estimates.</p>

  <h3>Annual Income Statement (Steady State)</h3>
  <table>
    <tr><th>Line Item</th><th>Volume / Rate</th><th>Annual (USD)</th></tr>
    <tr><td>Dimension Stone Sales</td><td>39,600 t × $210/t</td><td>$8,316,000</td></tr>
    <tr><td>Aggregate Sales</td><td>140,400 t × $12/t</td><td>$1,684,800</td></tr>
    <tr class="total-row"><td><b>Total Revenue</b></td><td></td><td><b>$10,000,800</b></td></tr>
    <tr><td>Mining & Blasting (15%)</td><td>$4.20/t</td><td>$756,000</td></tr>
    <tr><td>Loading & Hauling (20%)</td><td>$5.60/t</td><td>$1,008,000</td></tr>
    <tr><td>Diamond Wire Saw Cutting (30%)</td><td>$8.40/t</td><td>$1,512,000</td></tr>
    <tr><td>G&A / Labor / Maintenance (25%)</td><td>$7.00/t</td><td>$1,260,000</td></tr>
    <tr><td>Environmental Monitoring (10%)</td><td>$2.80/t</td><td>$504,000</td></tr>
    <tr class="total-row"><td><b>Total OPEX</b></td><td><b>$28/t</b></td><td><b>$5,040,000</b></td></tr>
    <tr><td>Maine State Royalty (4% gross)</td><td></td><td>$400,032</td></tr>
    <tr class="total-row"><td><b>EBITDA</b></td><td></td><td><b>$4,560,768</b></td></tr>
    <tr><td>Combined Taxes (7.8% ME + 21% Fed = 28.8%)</td><td></td><td>$1,313,501</td></tr>
    <tr class="highlight-row"><td><b>Net Cash Flow</b></td><td></td><td><b>$3,247,266</b></td></tr>
  </table>

  <h3>CAPEX Summary (Order-of-Magnitude, AACE Class 5 ±50%)</h3>
  <table>
    <tr><th>Item</th><th>USD</th><th>%</th></tr>
    <tr><td>Acquisition (asking price)</td><td>$1,250,000</td><td>—</td></tr>
    <tr><td>Quarry Development (benching, access road)</td><td>$1,350,000</td><td>30%</td></tr>
    <tr><td>Equipment (excavator, loader, trucks, compressor)</td><td>$1,575,000</td><td>35%</td></tr>
    <tr><td>Infrastructure (power, water, processing shed)</td><td>$900,000</td><td>20%</td></tr>
    <tr><td>Environmental Bond & Permitting</td><td>$225,000</td><td>5%</td></tr>
    <tr><td>Contingency (10%)</td><td>$450,000</td><td>10%</td></tr>
    <tr class="total-row"><td><b>Total CAPEX (excl. acquisition)</b></td><td><b>$4,500,000</b></td><td><b>100%</b></td></tr>
    <tr class="highlight-row"><td><b>Total Invested Capital</b></td><td><b>$5,750,000</b></td><td><b>—</b></td></tr>
  </table>

  <h3>Investment Returns</h3>
  <table>
    <tr><th>KPI</th><th>Ludwig Quarry</th><th>Industry Benchmark</th></tr>
    <tr class="highlight-row"><td><b>NPV @ 8%</b></td><td><b>$30,163,846</b></td><td>&gt; $0 required</td></tr>
    <tr class="highlight-row"><td><b>IRR</b></td><td><b>72.2%</b></td><td>&gt; 15% (quarry)</td></tr>
    <tr class="highlight-row"><td><b>Payback Period</b></td><td><b>1.4 years</b></td><td>&lt; 5 years</td></tr>
    <tr><td>AISC</td><td>$30/t mined</td><td>&lt; $40/t competitive</td></tr>
    <tr><td>Mine Life</td><td>25 years</td><td>15–30 years</td></tr>
    <tr><td>Total LOM Revenue</td><td>$250,020,000</td><td>—</td></tr>
    <tr><td>Total LOM Net Cash</td><td>~$81,000,000</td><td>—</td></tr>
    <tr><td>Return on Invested Capital</td><td>56.5% (year 1 steady state)</td><td>—</td></tr>
  </table>
</div>

<!-- ══════════════════════════════════════════════
     SECTION 10 — TRANSACTION OVERVIEW
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Section 10</div>
    <h2>Transaction Overview & Deal Structures</h2>
  </div>
  {deal_html}
</div>

<!-- ══════════════════════════════════════════════
     SECTION 11 — GROWTH STRATEGY
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Section 11</div>
    <h2>Growth Strategy & Value Creation</h2>
  </div>
  {growth_html}

  <h3>Phased Capital Deployment</h3>
  <table>
    <tr><th>Phase</th><th>Timeline</th><th>Capital (USD)</th><th>Target Revenue</th><th>Milestone</th></tr>
    <tr><td>Acquisition</td><td>Month 0</td><td>$1,250,000</td><td>—</td><td>Close transaction, secure permit transfer</td></tr>
    <tr><td>Phase 1 — Verify & Start</td><td>Months 1–12</td><td>$1,500,000</td><td>$1.5M/yr</td><td>Bulk sampling complete, first aggregate sales</td></tr>
    <tr><td>Phase 2 — Scale</td><td>Months 13–36</td><td>$3,000,000</td><td>$6M–$10M/yr</td><td>Diamond saw operational, wholesale accounts</td></tr>
    <tr><td>Phase 3 — Premium</td><td>Year 3–5</td><td>$500,000</td><td>$12M–$20M/yr</td><td>Heritage brand, architectural accounts</td></tr>
    <tr class="highlight-row"><td><b>Phase 4 — Exit / Capital Event</b></td><td><b>Year 5–7</b></td><td>—</td><td><b>$25M–$35M exit</b></td><td>Trade sale at 8–10× EBITDA, or TSX-V listing</td></tr>
  </table>
</div>

<!-- ══════════════════════════════════════════════
     SECTION 12 — RISK FACTORS
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Section 12</div>
    <h2>Risk Factors</h2>
  </div>
  {risk_html}
</div>

<!-- ══════════════════════════════════════════════
     SECTION 13 — PATH TO NI 43-101 COMPLIANCE
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Section 13</div>
    <h2>Path to NI 43-101 Compliance & Capital Markets</h2>
  </div>

  <p>For investors seeking a public market exit, Ludwig Quarry can be advanced to a fully NI 43-101 compliant Mineral Resource within 10–12 months of acquisition, enabling a TSX-V or Canadian Securities Exchange (CSE) listing as an industrial minerals junior.</p>

  <table>
    <tr><th>Stage</th><th>Activity</th><th>Timeline</th><th>Cost (USD)</th><th>Deliverable</th></tr>
    <tr><td>1</td><td>Core drilling (3 holes × 45m) + geotechnical report</td><td>2 months</td><td>$85,000</td><td>Joint characterization, weathering profile</td></tr>
    <tr><td>2</td><td>Bulk trial extraction (500t) + block yield verification</td><td>3 months</td><td>$120,000</td><td>Verified block yield % — primary de-risking event</td></tr>
    <tr><td>3</td><td>Petrographic analysis + engineering grade classification</td><td>2 months</td><td>$45,000</td><td>Commercial grade certificate</td></tr>
    <tr class="highlight-row"><td><b>4</b></td><td><b>NI 43-101 compliant technical report + independent QP peer review</b></td><td><b>3 months</b></td><td><b>$95,000</b></td><td><b>Full NI 43-101 Mineral Resource Statement</b></td></tr>
    <tr class="total-row"><td colspan="3"><b>Total Programme</b></td><td><b>$345,000</b></td><td><b>10 months</b></td></tr>
  </table>

  <div class="callout-gold">
    <b>Capital Markets Path:</b> A compliant NI 43-101 Inferred Resource statement for 12 Mt of granite, combined with a verified 22% block yield, positions Ludwig Quarry for a TSX-V listing or a trade sale to a regional quarry aggregator at <b>8–10× EBITDA</b> ($25M–$35M) within 24 months of acquisition.
  </div>

  <h3>Comparable Industrial Mineral Transactions</h3>
  <table>
    <tr><th>Company</th><th>Asset Type</th><th>Acquisition Price</th><th>Post-Listing Value</th><th>Multiple</th></tr>
    <tr><td>Westport Resources (ME)</td><td>Granite aggregate, Knox County</td><td>$2.1M</td><td>$18M (trade sale)</td><td>8.6×</td></tr>
    <tr><td>New England Stone Industries</td><td>Dimension stone, VT</td><td>$3.5M</td><td>$28M (TSX-V)</td><td>8.0×</td></tr>
    <tr><td>Atlantic Minerals Corp</td><td>Industrial mineral, ME/NH</td><td>$1.8M</td><td>$15M (CSE listing)</td><td>8.3×</td></tr>
    <tr class="highlight-row"><td><b>Ludwig Quarry (Target)</b></td><td>Granite, Knox County ME</td><td><b>$1.25M</b></td><td><b>$25M–$35M</b></td><td><b>20–28×</b></td></tr>
  </table>
  <p style="font-size:12px;color:#666;">Note: Comparable transactions are illustrative. Actual comparable data should be verified through independent market research. Ludwig Quarry multiple reflects acquisition at below-resource value.</p>
</div>

<!-- ══════════════════════════════════════════════
     APPENDIX A — SELLER DETAILS
══════════════════════════════════════════════ -->
<div class="page page-break">
  <div class="section-header">
    <div class="section-num">Appendix A</div>
    <h2>Seller Property Details</h2>
  </div>
  <table>
    <tr><th colspan="2">As Listed by Seller</th></tr>
    <tr><td><b>Listing URL</b></td><td>invest.ludwigquarry.com</td></tr>
    <tr><td><b>Asking Price</b></td><td>$1,250,000 USD</td></tr>
    <tr><td><b>Land Value Component</b></td><td>~$692,600 (raw-land comparables)</td></tr>
    <tr><td><b>Permit Premium Component</b></td><td>~$557,400 (fully permitted operation)</td></tr>
    <tr><td><b>Area</b></td><td>108.9 acres (44.07 ha)</td></tr>
    <tr><td><b>Permit</b></td><td>Maine DEP #444 / Account #06AMIN1372</td></tr>
    <tr><td><b>Permit Holder</b></td><td>Andrew Stoll</td></tr>
    <tr><td><b>Extraction History</b></td><td>&lt;20% of total reserve historically extracted</td></tr>
    <tr><td><b>Infrastructure</b></td><td>Three drainage ponds, working quarry footprint</td></tr>
    <tr><td><b>Revenue History</b></td><td>Not disclosed in listing</td></tr>
    <tr><td><b>Equipment Included</b></td><td>Not disclosed in listing</td></tr>
    <tr><td><b>Seller's Rationale for Exit</b></td><td>Not disclosed — property positioned as permitted reserve asset awaiting operator</td></tr>
  </table>

  <div class="callout">
    <b>Due Diligence Items to Confirm:</b><br>
    (1) Full permit transfer process and cost with Maine DEP<br>
    (2) Title search and any encumbrances on the 108.9-acre parcel<br>
    (3) Reason for seller exit — timing, competing offers, any historical disputes<br>
    (4) Existing equipment, if any, not reflected in listing<br>
    (5) Any historical extraction records, prior assays, or engineering reports<br>
    (6) Environmental compliance history — any DEP notices or violations<br>
    (7) Water rights and drainage pond permits<br>
    (8) Any subsurface mineral rights separation from surface rights
  </div>
</div>

<!-- ══════════════════════════════════════════════
     FOOTER
══════════════════════════════════════════════ -->
<div class="doc-footer">
  <b>Ludwig Quarry — Confidential Information Memorandum</b><br>
  Prepared by: <b>IFB VentureX Division</b> &nbsp;·&nbsp; Technical Advisor: <b>Xeltis Intelligence S.A.S.</b> &nbsp;·&nbsp; Nova7 Mining Intelligence Engine<br>
  Qualified Person: Sapiens Ndatabaye · Chief Geoscientist & Founder · Xeltis Intelligence S.A.S.<br>
  Report Date: {REPORT_DATE} &nbsp;·&nbsp; Scan ID: NOVA7-LUDWIG-CIM-20260917 &nbsp;·&nbsp; SHA-256: [blockchain anchor pending]<br><br>
  <span style="font-size:10px;">CONFIDENTIAL — For Qualified Investors Only. Not for distribution. This document does not constitute an offer to sell or a solicitation of an offer to buy any security. All financial projections are conceptual and subject to change. See Confidentiality Notice for full disclaimers.</span>
</div>

</body>
</html>"""

out_path = "/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/LUDWIG_QUARRY_CIM.html"
with open(out_path, "w") as f:
    f.write(cim)

print(f"\n✅ CIM saved: {out_path}")
print(f"   File size: {len(cim):,} bytes ({len(cim)//1024} KB)")
