import os
import random
import hashlib
import json
import logging
import requests as _http
from datetime import datetime, timedelta, timezone
from flask import Flask, jsonify, request

# Live commodity price fetcher (Tier 1 + Tier 2)
try:
    from commodity_prices import get_all_prices as _get_live_prices, get_currency_rates as _get_currency_rates
    _PRICES_AVAILABLE = True
except ImportError:
    _PRICES_AVAILABLE = False
    def _get_live_prices(**kwargs):
        return {}
    def _get_currency_rates():
        return {}

# Commodity deals engine (RFQ → Quote → Deal → IFB → Skyhol)
try:
    from deals_api import deals_bp
    _DEALS_AVAILABLE = True
except ImportError:
    deals_bp = None
    _DEALS_AVAILABLE = False

logger = logging.getLogger("XELTIS_MARKETPLACE")

app = Flask(__name__)

# Register deals blueprint
if deals_bp is not None:
    app.register_blueprint(deals_bp)

# ── Skyhol Delivery Integration ───────────────────────────────────────────────
SKYHOL_API_URL = "https://nfztdpyygfrpbjbhidxe.supabase.co/functions/v1/partner-api"
SKYHOL_API_KEY = os.environ.get("SKYHOL_API_KEY", "XLTMKT-94AFAB79-A33C-47D0-8141-90A0AC089CC6")

# ── Stripe setup (lazy import so engine loads even without stripe installed) ──
def get_stripe():
    try:
        import stripe
        stripe.api_key = os.environ.get("STRIPE_SECRET_KEY", "")
        return stripe
    except ImportError:
        logger.error("stripe package not installed — run: pip install stripe")
        return None

# ── Supabase admin client (service role) ──
def get_supabase():
    try:
        from supabase import create_client
        url  = os.environ.get("SUPABASE_URL", "https://weabfpujnqiefcoypybf.supabase.co")
        key  = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")
        return create_client(url, key)
    except Exception as e:
        logger.error(f"Supabase admin client error: {e}")
        return None

# ── Blockchain helpers ────────────────────────────────────────────────────────
def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()

def create_blockchain_block(supabase, block_type: str, entity_id: str, entity_type: str, data: dict, verified_by: str = None):
    """Insert a new block into blockchain_blocks, chaining from the last block."""
    try:
        last = supabase.table("blockchain_blocks").select("block_number,block_hash").order("block_number", desc=True).limit(1).execute()
        if last.data:
            prev_block_number = last.data[0]["block_number"]
            prev_hash         = last.data[0]["block_hash"]
        else:
            prev_block_number = 0
            prev_hash         = "0" * 64  # genesis

        block_number = prev_block_number + 1
        timestamp    = datetime.now(timezone.utc).isoformat()
        raw          = f"{prev_hash}{block_type}{entity_id}{json.dumps(data, sort_keys=True)}{timestamp}"
        block_hash   = sha256_hex(raw)

        row = {
            "block_number": block_number,
            "block_hash":   block_hash,
            "prev_hash":    prev_hash,
            "block_type":   block_type,
            "entity_id":    entity_id,
            "entity_type":  entity_type,
            "data_json":    data,
            "created_at":   timestamp,
        }
        if verified_by:
            row["verified_by"] = verified_by
            row["verified_at"] = timestamp

        result = supabase.table("blockchain_blocks").insert(row).execute()
        return result.data[0] if result.data else None
    except Exception as e:
        logger.error(f"Blockchain block creation failed: {e}")
        return None

# ── Supplier contact registry (backend-only, code-protected) ─────────────────
# Update phone/WhatsApp with direct numbers after each supplier call
SUPPLIER_CONTACTS = {
    "Sulfur": [
        {
            "name": "Saudi Aramco Sulfur Products",
            "region": "Saudi Arabia — Ras Tanura / Jubail",
            "verified": True,
            "contact_person": "Global Trading Company (GTC) — Chemicals Desk",
            "email": "chemicals.trading@aramco.com",
            "whatsapp": "+966-13-872-0115",
            "phone": "+966-13-872-0115",
            "website": "https://www.aramco.com/en/products-and-services/chemicals",
            "notes": "World's largest single-site sulfur source. Annual capacity ~6.5 MT (USGS 2024, Saudi Arabia #3 global). Available: 10,000–100,000 t/month. Ask for GTC directly. Update contact after call.",
        },
        {
            "name": "ADNOC Sulfur — Ruwais Refinery",
            "region": "UAE — Abu Dhabi",
            "verified": True,
            "contact_person": "ADNOC Trading — Chemicals Export",
            "email": "chemicals@adnoc.ae",
            "whatsapp": "+971-2-602-0000",
            "phone": "+971-2-602-0000",
            "website": "https://www.adnoc.ae",
            "notes": "Annual capacity ~3.2 MT (UAE, USGS 2024). FOB Jebel Ali / Ruwais. Ask for ADNOC Trading division directly. Update WhatsApp with direct desk after call.",
        },
        {
            "name": "Suez Canal Chemical Corp (SCCC)",
            "region": "Egypt — Suez Industrial Zone",
            "verified": True,
            "contact_person": "Export Department",
            "email": "export@sccc.com.eg",
            "whatsapp": "+20-62-336-0000",
            "phone": "+20-62-336-0000",
            "website": "https://www.sccc.com.eg",
            "notes": "Good for 500–5,000 MT. FOB Port Said. Update direct contact after call.",
        },
        {
            "name": "KazMunayGaz Sulfur Division",
            "region": "Kazakhstan — Tengiz / Kashagan",
            "verified": False,
            "contact_person": "KMG Trading Department — Astana HQ",
            "email": "trading@kmg.kz",
            "whatsapp": "+7-7172-974-000",
            "phone": "+7-7172-974-000",
            "website": "https://www.kmg.kz",
            "notes": "NOT YET VERIFIED by Xeltis. Annual capacity ~7.8 MT (Kazakhstan #2 global, USGS 2024 — Tengiz + Kashagan fields). Black Sea / European route. FOB Aktau. Confirm availability before quoting.",
        },
    ],
    "Cobalt": [
        {
            "name": "Glencore — Katanga Mining / Mutanda",
            "region": "DRC — Katanga Province",
            "verified": True,
            "contact_person": "Marketing & Trading — Cobalt Desk",
            "email": "cobalt@glencore.com",
            "whatsapp": "+41-41-709-2000",
            "phone": "+41-41-709-2000",
            "website": "https://www.glencore.com",
            "notes": "Major DRC cobalt producer. Update with direct desk contact after call.",
        },
    ],
    "Copper": [
        {
            "name": "Zambia Consolidated Copper Mines (ZCCM-IH)",
            "region": "Zambia — Copperbelt",
            "verified": True,
            "contact_person": "Commercial & Sales Division",
            "email": "info@zccm-ih.com.zm",
            "whatsapp": "+260-211-228-780",
            "phone": "+260-211-228-780",
            "website": "https://www.zccm-ih.com.zm",
            "notes": "State-owned Zambian copper. LME Grade A cathode. Update after call.",
        },
    ],
}

def _stamp_doc(doc_type: str, ref_num: str, data: dict) -> dict:
    """Compute blockchain stamp for a document. Writes to ledger if Supabase available."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    local_raw  = f"{doc_type}|{ref_num}|{json.dumps(data, sort_keys=True)}|{ts}"
    local_hash = sha256_hex(local_raw)
    try:
        sb = get_supabase()
        if sb:
            block = create_blockchain_block(
                sb, block_type=doc_type, entity_id=ref_num,
                entity_type="xeltis_document",
                data={**data, "doc_hash": local_hash},
                verified_by="XELTIS_MARKETPLACE"
            )
            if block:
                h = block.get("block_hash", local_hash)
                n = block.get("block_number", 0)
                return {"hash": h, "block_number": n, "ts": ts, "display": f"{h[:18]}…{h[-8:]}"}
    except Exception as e:
        logger.warning(f"Blockchain write skipped: {e}")
    return {"hash": local_hash, "block_number": 0, "ts": ts, "display": f"{local_hash[:18]}…{local_hash[-8:]}"}

def _blockchain_html(stamp: dict, doc_type: str = "DOCUMENT") -> str:
    n_label = f"Block #{stamp['block_number']}" if stamp["block_number"] else "Local hash"
    return (
        f'<tr><td style="background:#071207;border-top:2px solid #16a34a;padding:12px 36px;">'
        f'<table width="100%" cellpadding="0" cellspacing="0"><tr>'
        f'<td>'
        f'<div style="font-size:8px;color:#16a34a;text-transform:uppercase;letter-spacing:2px;font-weight:bold;margin-bottom:5px">'
        f'&#9741; Blockchain Verified — Xeltis Immutable Ledger</div>'
        f'<div style="font-family:monospace;font-size:9px;color:#2d7a2d;word-break:break-all">{stamp["display"]}</div>'
        f'<div style="font-size:8px;color:#2a4a2a;margin-top:3px">{n_label} &middot; {stamp["ts"]} UTC &middot; SHA-256</div>'
        f'</td>'
        f'<td align="right" valign="middle" style="padding-left:16px">'
        f'<div style="background:#16a34a;border-radius:50%;width:10px;height:10px;margin:0 0 3px auto"></div>'
        f'<div style="font-size:7px;color:#16a34a;font-weight:bold;text-align:right">VERIFIED</div>'
        f'</td>'
        f'</tr></table>'
        f'</td></tr>'
    )

def calculate_transport_allocation(total_value: float) -> float:
    """Transport never exceeds 12% and seller always clears at least $500."""
    if total_value <= 0:
        return 0.0
    max_transport = min(total_value * 0.12, total_value - 500)
    return max(0.0, round(max_transport, 2))


def _dispatch_skyhol(order_id: str, title: str, from_address: str, to_address: str,
                     reward: float, mineral: str, quantity: float, unit: str) -> dict:
    """Post a delivery package to Skyhol's partner API. Returns {package_id, tracking_url} or {}."""
    try:
        body = {
            "title":        f"{quantity} {unit} of {mineral} — Xeltis Order #{order_id[:8]}",
            "from_address": from_address or "Seller location — to be confirmed",
            "to_address":   to_address   or "Buyer location — to be confirmed",
            "reward":       round(min(max(reward, 4.0), reward), 2),
            "description":  f"Mining commodity: {title}. Qty: {quantity} {unit}. Mineral: {mineral}. Order: {order_id}",
            "size":         "large" if quantity > 100 else "medium",
            "partner_ref":  order_id,
            "is_international": True,
            "customs_category": "Raw Minerals / Mining Commodities",
        }
        res = _http.post(
            f"{SKYHOL_API_URL}/packages",
            json=body,
            headers={"x-api-key": SKYHOL_API_KEY, "Content-Type": "application/json"},
            timeout=15,
        )
        if res.status_code == 200:
            data = res.json()
            logger.info(f"✅ Skyhol dispatch OK: {data.get('package_id')}")
            return {"package_id": data.get("package_id", ""), "tracking_url": data.get("tracking_url", "")}
        logger.warning(f"⚠️ Skyhol dispatch HTTP {res.status_code}: {res.text[:200]}")
        return {}
    except Exception as exc:
        logger.error(f"❌ Skyhol dispatch error: {exc}")
        return {}


# ── Pre-built product catalog ─────────────────────────────────────────────────
PRODUCT_CATALOG = [
    # ── Minerals ──────────────────────────────────────────────────────────────
    {
        "id": "gold-dore-bar",
        "category": "Minerals", "name": "Gold Dore Bar", "mineral_type": "Gold", "unit": "oz", "typical_price": 3300,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/d/d7/Gold-crystals.jpg/330px-Gold-crystals.jpg",
        "description": "Investment-grade gold dore bars, fire-assayed, 85–92% Au purity. LBMA-eligible after refining.",
        "origin_regions": ["Ghana", "Mali", "DRC", "Ivory Coast", "Burkina Faso", "Tanzania"],
        "specifications": {
            "Purity": "85–92% Au (dore); 99.5%+ post-refining",
            "Form": "Cast bar / ingot",
            "Weight per bar": "1–12 kg",
            "Assay method": "Fire assay — gravimetric finish",
            "Silver content": "5–12% Ag (co-product)",
            "LBMA eligible": "Yes, after further refining to 99.5%",
        },
        "suppliers": [
            {"name": "Xeltis West Africa Partners", "region": "Ghana / Ivory Coast", "type": "Artisanal & small-scale producer network", "verified": True},
            {"name": "Kibali Goldfields Offtake Desk", "region": "DRC — Ituri Province", "type": "Large-scale industrial", "verified": True},
            {"name": "Fekola Corridor Cooperative", "region": "Mali — Kéniéba", "type": "Mid-tier miner", "verified": False},
        ],
        "logistics": {
            "incoterms": "FOB Tema / Abidjan / Dar es Salaam",
            "lead_time_days": "7–21",
            "transport_modes": ["Air freight (parcels <50 kg)", "Armoured road courier", "Sea freight FCL"],
            "key_ports": ["Tema (Ghana)", "Abidjan (Ivory Coast)", "Mombasa (Kenya)", "Durban (South Africa)"],
            "notes": "Export permit required from origin country. EU/UK import tariff 0% on dore. Full chain-of-custody documentation provided.",
        },
        "certifications": ["LBMA Good Delivery (post-refining)", "SGS Fire Assay Certificate", "KYC/AML seller verification", "OECD Conflict-Mineral Due Diligence"],
        "qty_range": {"min": 10, "max": 50000, "unit": "oz"},
        "price_reference": "LBMA Gold AM Fix + 1.5–3% premium",
        "source": "LBMA, USGS Mineral Commodity Summaries 2024, World Gold Council",
    },
    {
        "id": "copper-concentrate",
        "category": "Minerals", "name": "Copper Concentrate", "mineral_type": "Copper", "unit": "tonnes", "typical_price": 2600,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/4/48/Chino_copper_mine.jpg/330px-Chino_copper_mine.jpg",
        "description": "High-grade copper concentrate, 28–35% Cu. Suitable for smelting. SGS certificates of analysis available.",
        "origin_regions": ["DRC", "Zambia", "Peru", "Chile", "Kazakhstan"],
        "specifications": {
            "Cu grade": "28–35%",
            "Form": "Wet filter cake (~8% moisture)",
            "Fe content": "25–30%",
            "S content": "28–32%",
            "Pb/As penalties": "Per Escondida benchmark payable schedule",
        },
        "suppliers": [
            {"name": "Copperbelt Concentrate Offtake", "region": "Zambia — Copperbelt Province", "type": "Large-scale smelter", "verified": True},
            {"name": "DRC Copper Consortium", "region": "DRC — Katanga", "type": "Mid-tier miner", "verified": True},
            {"name": "Andean Trading S.A.", "region": "Peru — Junín / Pasco", "type": "Concentrate trader", "verified": False},
        ],
        "logistics": {
            "incoterms": "CIF Durban / CFR Ningbo",
            "lead_time_days": "21–45",
            "transport_modes": ["Bulk truck road (to port)", "Sea freight bulk/container"],
            "key_ports": ["Durban (South Africa)", "Dar es Salaam (Tanzania)", "Mombasa (Kenya)", "Ningbo (China)"],
            "notes": "Non-hazardous IMSBC Group C cargo. SGS draft survey at load port. TC/RC per annual benchmark.",
        },
        "certifications": ["SGS Certificate of Analysis", "ITRI iTSCi chain-of-custody (DRC/Rwanda)", "ISO 9001 smelter accreditation"],
        "qty_range": {"min": 50, "max": 10000, "unit": "tonnes"},
        "price_reference": "LME Copper Grade A (3-month) × payable Cu% — TC/RC deducted",
        "source": "LME, ICSG Copper Bulletin 2024",
    },
    {
        "id": "copper-cathode",
        "category": "Minerals", "name": "LME Grade A Copper Cathode", "mineral_type": "Cathode", "unit": "tonnes", "typical_price": 9400,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/f/f0/NatCopper.jpg",
        "description": "99.99% pure electrolytic copper cathode conforming to BS EN 1978:1998. LME registered brand available.",
        "origin_regions": ["Zambia", "DRC", "Chile", "Poland"],
        "specifications": {
            "Cu purity": "99.99% min (Grade A)",
            "Form": "Full plate cathode (~125 kg each)",
            "Standard": "BS EN 1978:1998 / ASTM B115",
            "Impurities": "Pb <5 ppm, Fe <10 ppm, S <15 ppm",
            "LME registered": "Available (select brands)",
        },
        "suppliers": [
            {"name": "Mopani Copper Mines", "region": "Zambia — Kitwe", "type": "Large-scale smelter/refiner", "verified": True},
            {"name": "Tenke Fungurume Refinery", "region": "DRC — Lualaba", "type": "Large-scale", "verified": True},
            {"name": "KGHM International", "region": "Poland / South America", "type": "LME brand holder", "verified": True},
        ],
        "logistics": {
            "incoterms": "EXW Refinery / FOB Durban",
            "lead_time_days": "14–30",
            "transport_modes": ["Flat-bed truck (plant to port)", "Ro-Ro / container sea freight"],
            "key_ports": ["Durban (South Africa)", "Dar es Salaam (Tanzania)"],
            "notes": "Cathodes ~125 kg each, banded in 1-tonne bundles. No hazmat classification.",
        },
        "certifications": ["LME Brand Registration", "SGS Weight Certificate", "SGS Purity Certificate", "ISO 9001"],
        "qty_range": {"min": 25, "max": 5000, "unit": "tonnes"},
        "price_reference": "LME Copper Grade A (cash settlement) ± premium/discount",
        "source": "LME, ICSG, Fastmarkets",
    },
    {
        "id": "cobalt-hydroxide",
        "category": "Minerals", "name": "Cobalt Hydroxide", "mineral_type": "Cobalt", "unit": "tonnes", "typical_price": 11500,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/a/a8/Kobalt_electrolytic_and_1cm3_cube.jpg/330px-Kobalt_electrolytic_and_1cm3_cube.jpg",
        "description": "Battery-grade cobalt hydroxide, 38–42% Co. ICP-MS certified. Suitable for EV battery precursor (pCAM/CAM).",
        "origin_regions": ["DRC", "Zambia", "Morocco", "Philippines"],
        "specifications": {
            "Co content": "38–42%",
            "Form": "Mixed hydroxide precipitate (MHP) / filter cake",
            "Moisture": "~35%",
            "Ni content": "<1%",
            "Mn content": "<0.5%",
            "Application": "EV battery precursor — pCAM/CAM pathway",
        },
        "suppliers": [
            {"name": "Glencore Mutanda / KCC Offtake", "region": "DRC — Kolwezi", "type": "Large-scale miner", "verified": True},
            {"name": "ERG Africa — Chambishi Metals", "region": "Zambia — Copperbelt", "type": "Refiner", "verified": True},
            {"name": "DRC Cobalt Cooperative (ASM)", "region": "DRC — South Kivu / Lualaba", "type": "Aggregator — artisanal", "verified": False},
        ],
        "logistics": {
            "incoterms": "FOB Durban",
            "lead_time_days": "21–60",
            "transport_modes": ["200L drum or IBC — road/rail", "Container sea freight (20ft FCL)"],
            "key_ports": ["Durban (South Africa)", "Dar es Salaam (Tanzania)"],
            "notes": "Certificate of non-radioactivity required for some destinations. OECD Cobalt Due Diligence (RMAP) mandatory.",
        },
        "certifications": ["ICP-MS Certificate of Analysis", "REACH SVHC declaration", "OECD Cobalt RMAP Due Diligence", "RJC Chain of Custody"],
        "qty_range": {"min": 5, "max": 1000, "unit": "tonnes"},
        "price_reference": "Fastmarkets Co hydroxide standard-grade CIF China + premium",
        "source": "Fastmarkets, Cobalt Institute, DRC Ministry of Mines",
    },
    {
        "id": "coltan",
        "category": "Minerals", "name": "Coltan (Tantalite-Columbite)", "mineral_type": "Coltan", "unit": "kg", "typical_price": 85,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/a/af/Ferrocolumbite-Manganotantalite-rh3-36a.jpg",
        "description": "Mixed tantalite-columbite ore, 30%+ Ta₂O₅+Nb₂O₅. ITRI iTSCi conflict-free certification available.",
        "origin_regions": ["DRC", "Rwanda", "Nigeria", "Mozambique", "Brazil"],
        "specifications": {
            "Grade": "30–60% Ta₂O₅+Nb₂O₅ combined",
            "Ta₂O₅": "15–40% (varies by deposit)",
            "Nb₂O₅": "10–30%",
            "Form": "Ore concentrate / powder",
            "Moisture": "<2%",
            "U+Th": "<0.1% (regulatory compliance threshold)",
        },
        "suppliers": [
            {"name": "SAKIMA — DRC State Miner", "region": "DRC — North Kivu / South Kivu", "type": "State-owned + ASM aggregator", "verified": True},
            {"name": "RwandAir Minerals Ltd", "region": "Rwanda — Northern Province", "type": "Conflict-free aggregator", "verified": True},
            {"name": "Jos Plateau Coltan Coop", "region": "Nigeria — Plateau State", "type": "Artisanal cooperative", "verified": False},
        ],
        "logistics": {
            "incoterms": "FOB Kigali / Kampala",
            "lead_time_days": "14–30",
            "transport_modes": ["Air freight (drums <500 kg)", "Road + sea (full container)"],
            "key_ports": ["Kigali Airport (RW)", "Entebbe Airport (UG)", "Mombasa (Kenya)"],
            "notes": "OECD 3TG due diligence mandatory. ITRI iTSCi or BGS Bag & Tag required for conflict-free. Radioactivity test required before shipment.",
        },
        "certifications": ["ITRI iTSCi Chain-of-Custody", "Conflict Minerals Declaration (Dodd-Frank / EU 2017/821)", "XRF or ICP assay certificate", "Radioactivity clearance certificate"],
        "qty_range": {"min": 100, "max": 50000, "unit": "kg"},
        "price_reference": "Fastmarkets Ta₂O₅ price (USD/lb) × contained Ta₂O₅",
        "source": "Fastmarkets, USGS, ITRI",
    },
    {
        "id": "spodumene",
        "category": "Minerals", "name": "Spodumene Lithium Concentrate (SC6)", "mineral_type": "Lithium", "unit": "tonnes", "typical_price": 1800,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/d/df/Spodumene-usa59abg.jpg/330px-Spodumene-usa59abg.jpg",
        "description": "SC6 spodumene concentrate, 6% Li₂O. Battery-grade pathway to lithium hydroxide conversion.",
        "origin_regions": ["Zimbabwe", "Mali", "Ghana", "Australia", "Brazil", "DRC"],
        "specifications": {
            "Li₂O content": "6.0% min (SC6 grade)",
            "Form": "Dense crystalline concentrate",
            "Fe₂O₃": "<1.0%",
            "Moisture": "<1%",
            "Particle size": "P80 150 µm (typical)",
            "Pathway": "Pyrometallurgical conversion to LiOH·H₂O",
        },
        "suppliers": [
            {"name": "Bikita Minerals", "region": "Zimbabwe — Masvingo Province", "type": "Large-scale miner", "verified": True},
            {"name": "Goulamina Lithium Project", "region": "Mali — Bougouni", "type": "Pre-production offtake", "verified": True},
            {"name": "Ewoyaa Lithium Project", "region": "Ghana — Central Region", "type": "Development stage", "verified": False},
        ],
        "logistics": {
            "incoterms": "FOB Beira / Durban / Tema",
            "lead_time_days": "30–60",
            "transport_modes": ["Bulk bags (1t) on flatbed road", "Container sea freight 20ft or 40ft"],
            "key_ports": ["Beira (Mozambique)", "Durban (South Africa)", "Tema (Ghana)"],
            "notes": "Non-hazardous. Long-term offtake contracts preferred by producers. Check destination import tariffs: China 0%, EU varies.",
        },
        "certifications": ["XRD Mineralogy Report", "ICP-OES Certificate of Analysis", "ISO 9001 (major producers)", "Battery-grade declaration"],
        "qty_range": {"min": 100, "max": 50000, "unit": "tonnes"},
        "price_reference": "Fastmarkets Li spodumene SC6 CIF China (USD/t)",
        "source": "Fastmarkets, Benchmark Mineral Intelligence, USGS 2024",
    },
    {
        "id": "rough-diamond",
        "category": "Minerals", "name": "Rough Diamond Parcel", "mineral_type": "Diamond", "unit": "carats", "typical_price": 420,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/b/b7/Rough_Diamond.jpg/330px-Rough_Diamond.jpg",
        "description": "Rough gem-quality diamonds, 1–5ct range. Kimberley Process certified. Graded by accredited gemologist.",
        "origin_regions": ["Botswana", "Angola", "Zimbabwe", "Sierra Leone", "DRC"],
        "specifications": {
            "Size range": "1–5 ct main parcel; mixed sizes on request",
            "Colour": "D–J range typical",
            "Clarity": "SI1–VS2 average",
            "Shape": "Octahedra, dodecahedra, mixed",
            "Gem quality": "60–75% gem/near-gem; industrial balance",
            "Grading method": "GIA Rough Diamond Grading protocol",
        },
        "suppliers": [
            {"name": "Okavango Diamond Company (ODC)", "region": "Botswana — Gaborone", "type": "State-controlled sales desk", "verified": True},
            {"name": "Angola Diamond Trading Co. (SDM)", "region": "Angola — Lunda Norte", "type": "Government-licensed trader", "verified": True},
            {"name": "Marange Resource Corp.", "region": "Zimbabwe — Manicaland", "type": "Government entity", "verified": False},
        ],
        "logistics": {
            "incoterms": "DDP Antwerp / Dubai / Mumbai",
            "lead_time_days": "7–14",
            "transport_modes": ["High-security air freight — Malca-Amit, Brink's, G4S Diamond Services"],
            "key_ports": ["O.R. Tambo Intl Airport (JNB)", "Harare Airport (HRE)", "Luanda Airport (LAD)"],
            "notes": "Kimberley Process Certificate MANDATORY. Insurance at 100% replacement value. Dual-lock tamper-evident parcel packaging required.",
        },
        "certifications": ["Kimberley Process Certificate (KPC)", "GIA Rough Diamond Grading Report", "CIBJO compliance", "Seller KYC / beneficial ownership declaration"],
        "qty_range": {"min": 50, "max": 100000, "unit": "carats"},
        "price_reference": "Rapaport Rough Index adjusted for polished yield",
        "source": "Kimberley Process Statistics, Rapaport Diamond Report, GIA",
    },
    {
        "id": "tin-concentrate",
        "category": "Minerals", "name": "Tin Concentrate", "mineral_type": "Tin", "unit": "tonnes", "typical_price": 17500,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/2/2b/Sn-Alpha-Beta.jpg/330px-Sn-Alpha-Beta.jpg",
        "description": "Tin concentrate, 60–72% Sn. LME-trackable via registered smelter. Full assay + ITRI chain-of-custody.",
        "origin_regions": ["DRC", "Rwanda", "Nigeria", "Bolivia", "Myanmar"],
        "specifications": {
            "Sn grade": "60–72%",
            "Form": "Dried concentrate powder",
            "Moisture": "<1%",
            "Fe content": "<2%",
            "Pb content": "<0.5%",
            "Bi content": "<0.1%",
        },
        "suppliers": [
            {"name": "Alphamin Bisie Mining", "region": "DRC — North Kivu (Walikale)", "type": "Large-scale underground mine", "verified": True},
            {"name": "ITSCI Rwanda Aggregator", "region": "Rwanda — Southern Province", "type": "Conflict-free aggregator", "verified": True},
            {"name": "Jos Tin Mining Co.", "region": "Nigeria — Plateau State", "type": "Mid-tier miner", "verified": False},
        ],
        "logistics": {
            "incoterms": "FOB Mombasa",
            "lead_time_days": "21–45",
            "transport_modes": ["Drums (200 kg) on road to port", "Container sea freight 20ft"],
            "key_ports": ["Mombasa (Kenya)", "Dar es Salaam (Tanzania)", "Kigali Cargo (air for small lots)"],
            "notes": "ITRI iTSCi mandatory for DRC/Rwanda material. LME warrant issuable after smelting at registered smelter.",
        },
        "certifications": ["ITRI iTSCi Chain-of-Custody", "SGS Certificate of Analysis", "REACH compliance", "LME registered smelter certificate"],
        "qty_range": {"min": 5, "max": 500, "unit": "tonnes"},
        "price_reference": "LME Tin (3-month) × payable Sn% — penalties for Pb/Bi/As",
        "source": "LME, ITRI, USGS",
    },
    {
        "id": "iron-ore-fines",
        "category": "Minerals", "name": "Iron Ore (DSO Fines)", "mineral_type": "Iron", "unit": "tonnes", "typical_price": 110,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/2/2e/HematitaEZ.jpg/330px-HematitaEZ.jpg",
        "description": "Direct Shipping Ore fines, 62–65% Fe. Low impurities. SGS-certified. Platts IODEX-referenced.",
        "origin_regions": ["Guinea", "Liberia", "Sierra Leone", "South Africa", "Mauritania"],
        "specifications": {
            "Fe content": "62–65% (dry basis)",
            "SiO₂": "<4%",
            "Al₂O₃": "<2%",
            "P content": "<0.08%",
            "S content": "<0.02%",
            "Particle size": "Fines: <6.3 mm / Lump: 6.3–31.5 mm",
        },
        "suppliers": [
            {"name": "Simandou JV (Rio Tinto / SMB-Winning)", "region": "Guinea — Simandou Range", "type": "World-class project — ramp-up 2025", "verified": True},
            {"name": "Liberia Iron Ore Ltd", "region": "Liberia — Bong Mines", "type": "Mid-tier", "verified": True},
            {"name": "Assmang Black Rock", "region": "South Africa — Northern Cape", "type": "Large-scale", "verified": True},
        ],
        "logistics": {
            "incoterms": "FOB Conakry / Buchanan / Port Elizabeth",
            "lead_time_days": "14–30",
            "transport_modes": ["Rail to export port", "Capesize / Panamax bulk carrier sea freight"],
            "key_ports": ["Conakry (Guinea)", "Buchanan Port (Liberia)", "Port Elizabeth (South Africa)", "Nouadhibou (Mauritania)"],
            "notes": "Price index-linked to Platts IODEX 62% Fe CFR China. Draft survey + moisture determination at load port mandatory.",
        },
        "certifications": ["SGS Certificate of Analysis (moisture + chemistry)", "World Steel Association DRI specification", "Radiation check certificate"],
        "qty_range": {"min": 5000, "max": 200000, "unit": "tonnes"},
        "price_reference": "Platts IODEX 62% Fe CFR China ± grade premium/discount",
        "source": "Platts, World Steel Association, USGS",
    },
    {
        "id": "zinc-concentrate",
        "category": "Minerals", "name": "Zinc Concentrate", "mineral_type": "Zinc", "unit": "tonnes", "typical_price": 1100,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/f/f9/Zinc_fragment_sublimed_and_1cm3_cube.jpg/330px-Zinc_fragment_sublimed_and_1cm3_cube.jpg",
        "description": "Zinc concentrate, 50–55% Zn. Penalty-free below benchmark. TC/RC negotiable. Assay split available.",
        "origin_regions": ["DRC", "Namibia", "South Africa", "Peru", "Kazakhstan"],
        "specifications": {
            "Zn grade": "50–55%",
            "Pb content": "<2% (penalty threshold)",
            "Fe content": "<8%",
            "Cu content": "<0.5%",
            "Moisture": "<10%",
        },
        "suppliers": [
            {"name": "Glencore Zinc Africa (Rosh Pinah)", "region": "Namibia — Keetmanshoop", "type": "Large-scale", "verified": True},
            {"name": "DRC Zinc & Lead Co.", "region": "DRC — Katanga", "type": "Mid-tier", "verified": True},
            {"name": "Gamsberg Zinc Mine (Vedanta)", "region": "South Africa — Northern Cape", "type": "Large-scale", "verified": True},
        ],
        "logistics": {
            "incoterms": "FOB Walvis Bay / Durban",
            "lead_time_days": "21–45",
            "transport_modes": ["Bulk bags on flatbed", "Container sea freight", "Rail (Namibia / South Africa)"],
            "key_ports": ["Walvis Bay (Namibia)", "Durban (South Africa)", "Port Elizabeth (South Africa)"],
            "notes": "Not hazardous for sea transport (non-hazmat). TC/RC structured per annual benchmark or spot negotiation.",
        },
        "certifications": ["SGS Certificate of Analysis", "GFMS / Wood Mackenzie assay verification", "ISO 9001"],
        "qty_range": {"min": 50, "max": 5000, "unit": "tonnes"},
        "price_reference": "LME Zinc SHG × payable Zn% — TC/RC",
        "source": "LME, ILZSG Zinc Bulletin",
    },
    {
        "id": "uranium-oxide",
        "category": "Minerals", "name": "Uranium Oxide (U₃O₈)", "mineral_type": "Uranium", "unit": "lbs", "typical_price": 90,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/d/d8/HEUraniumC.jpg/330px-HEUraniumC.jpg",
        "description": "Nuclear-grade U₃O₈ (yellowcake). IAEA safeguards documentation. NRC/Euratom export/import licence required.",
        "origin_regions": ["Namibia", "Niger", "Kazakhstan", "Uzbekistan", "Canada"],
        "specifications": {
            "U₃O₈ content": ">84% (nuclear-grade yellowcake)",
            "Form": "Powder in US DOT 17H steel drums (55 gal)",
            "Natural U enrichment": "0.711% U-235 (natural)",
            "Packaging": "Type A certified transport package",
        },
        "suppliers": [
            {"name": "Rössing Uranium (CNNC / Rio Tinto)", "region": "Namibia — Erongo Region", "type": "Large-scale open-pit", "verified": True},
            {"name": "Orano (SOMAIR/COMINAK)", "region": "Niger — Agadez Region", "type": "Large-scale (force majeure risk — verify status)", "verified": True},
            {"name": "NAC Kazatomprom JSC", "region": "Kazakhstan — South Kazakhstan", "type": "World's largest U producer", "verified": True},
        ],
        "logistics": {
            "incoterms": "CIF Buyer's port",
            "lead_time_days": "30–90",
            "transport_modes": ["Certified nuclear cargo sea freight (Type A package)", "Secure air freight for small quantities"],
            "key_ports": ["Walvis Bay (Namibia)", "Cotonou (Benin — transit)", "Aqtau (Kazakhstan — Caspian)"],
            "notes": "STRICT: Buyer must hold NRC import licence (USA) / Euratom permit (EU) / national nuclear authority approval. IAEA Safeguards Agreement mandatory.",
        },
        "certifications": ["IAEA Safeguards documentation", "NRC/Euratom export licence", "ASTM C967 nuclear-grade spec", "IAEA TS-R-1 Type A transport package certification"],
        "qty_range": {"min": 5000, "max": 1000000, "unit": "lbs U₃O₈"},
        "price_reference": "UxC Uranium Weekly Spot Price (USD/lb U₃O₈)",
        "source": "UxC LLC, World Nuclear Association, IAEA PRIS",
    },
    {
        "id": "rare-earth-carbonate",
        "category": "Minerals", "name": "Mixed Rare Earth Carbonate", "mineral_type": "REE", "unit": "tonnes", "typical_price": 12000,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/1/10/RareEarthOreUSGOV.jpg/330px-RareEarthOreUSGOV.jpg",
        "description": "Mixed REE carbonate, TREO 46–52% (La, Ce, Nd, Pr). Suitable for separation plant feed.",
        "origin_regions": ["Malawi", "Tanzania", "South Africa", "Burundi", "Madagascar"],
        "specifications": {
            "TREO": "46–52% Total Rare Earth Oxides",
            "La₂O₃": "~25% of TREO",
            "CeO₂": "~48% of TREO",
            "Nd₂O₃": "~15% of TREO",
            "Pr₆O₁₁": "~5% of TREO",
            "Form": "Carbonate precipitate (wet or dried)",
        },
        "suppliers": [
            {"name": "Mkango Resources — Songwe Hill", "region": "Malawi — Southern Region", "type": "Development-stage mine", "verified": True},
            {"name": "Ngualla REE Project (Peak Rare Earths)", "region": "Tanzania — Shinyanga Region", "type": "Pre-production", "verified": True},
            {"name": "Steenkampskraal (SRE Minerals)", "region": "South Africa — Western Cape", "type": "Historic mine restart", "verified": False},
        ],
        "logistics": {
            "incoterms": "FOB Beira / Dar es Salaam",
            "lead_time_days": "45–90",
            "transport_modes": ["Bulk bag (1t) road to port", "Container sea freight"],
            "key_ports": ["Beira (Mozambique)", "Dar es Salaam (Tanzania)", "Durban (South Africa)"],
            "notes": "Non-hazardous unless ThO₂/U content exceeds regulatory thresholds — verify radioactivity. Long-term offtake typically required.",
        },
        "certifications": ["ICP-MS Certificate of Analysis (TREO breakdown)", "Radioactivity clearance (<1 Bq/g)", "Chinese GB/T standard compliance", "REACH registration (EU)"],
        "qty_range": {"min": 10, "max": 2000, "unit": "tonnes"},
        "price_reference": "Fastmarkets REO individual oxide prices × TREO composition",
        "source": "Fastmarkets, Adamas Intelligence, USGS REE Survey",
    },
    {
        "id": "silver-grain",
        "category": "Minerals", "name": "Silver Grain", "mineral_type": "Silver", "unit": "oz", "typical_price": 31,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/5/55/Silver_crystal.jpg/330px-Silver_crystal.jpg",
        "description": "99.9% pure silver grain, London Good Delivery standard. Ideal for industrial buyers and investors.",
        "origin_regions": ["Mexico", "Peru", "Bolivia", "South Africa", "DRC"],
        "specifications": {
            "Ag purity": "99.9% (999 fine) or 99.99% on request",
            "Form": "Shot / granule (2–5 mm)",
            "Packaging": "5 kg sealed bags in 25 kg cartons",
            "LBMA eligible": "Yes (Good Delivery bars at higher weight)",
        },
        "suppliers": [
            {"name": "Rand Refinery", "region": "South Africa — Johannesburg", "type": "LBMA-accredited refiner", "verified": True},
            {"name": "Metalor Technologies", "region": "Switzerland / South Africa", "type": "LBMA Good Delivery refiner", "verified": True},
            {"name": "Copperbelt By-product Silver", "region": "Zambia / DRC", "type": "By-product from copper smelting", "verified": True},
        ],
        "logistics": {
            "incoterms": "DDP Buyer's vault",
            "lead_time_days": "3–10",
            "transport_modes": ["Armoured logistics — Brink's, Malca-Amit, G4S", "Insured air freight"],
            "key_ports": ["O.R. Tambo Airport (JNB)", "Zürich Airport (ZRH)", "Dubai (DXB)"],
            "notes": "Insurance at spot value + 10% mandatory. LBMA Good Delivery certificate for bars >30 kg.",
        },
        "certifications": ["LBMA Good Delivery accreditation (refiner)", "SGS Purity Certificate", "Chain-of-Custody documentation"],
        "qty_range": {"min": 500, "max": 1000000, "unit": "oz"},
        "price_reference": "LBMA Silver Price (USD/oz troy) ± small premium",
        "source": "LBMA, The Silver Institute, USGS",
    },
    {
        "id": "manganese-ore",
        "category": "Minerals", "name": "Manganese Ore", "mineral_type": "Manganese", "unit": "tonnes", "typical_price": 220,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/1/1d/Manganese_electrolytic_and_1cm3_cube.jpg/330px-Manganese_electrolytic_and_1cm3_cube.jpg",
        "description": "Manganese ore, 42–48% Mn. Low Fe and Si. Suitable for ferroalloy production and steelmaking.",
        "origin_regions": ["South Africa", "Gabon", "Ghana", "Australia", "Ivory Coast"],
        "specifications": {
            "Mn content": "42–48%",
            "Fe content": "<6%",
            "SiO₂": "<8%",
            "P content": "<0.1%",
            "Form": "Lump (75–150 mm) or fines (<6 mm)",
        },
        "suppliers": [
            {"name": "South32 GEMCO", "region": "Australia — Northern Territory (Groote Eylandt)", "type": "World's largest Mn mine", "verified": True},
            {"name": "COMILOG / Eramet", "region": "Gabon — Moanda", "type": "Large-scale", "verified": True},
            {"name": "AngloAmerican Hotazel Mines", "region": "South Africa — Northern Cape", "type": "Large-scale", "verified": True},
        ],
        "logistics": {
            "incoterms": "CFR Tianjin / CIF ARA (Europe)",
            "lead_time_days": "21–45",
            "transport_modes": ["Bulk carrier (Panamax) sea freight", "Rail to export port"],
            "key_ports": ["Port Elizabeth (South Africa)", "Owendo (Gabon)", "Tema (Ghana)"],
            "notes": "Non-hazardous bulk cargo. Price index-linked to CRU Manganese Ore Index (CIF China 44% Mn).",
        },
        "certifications": ["SGS Certificate of Analysis", "ISO 4297:2016 (Mn ore sampling)", "Radiation check"],
        "qty_range": {"min": 1000, "max": 100000, "unit": "tonnes"},
        "price_reference": "CRU Mn Ore 44% Mn CIF China index",
        "source": "CRU Group, Eramet, USGS",
    },
    {
        "id": "nickel-sulphide",
        "category": "Minerals", "name": "Nickel Sulphide Concentrate", "mineral_type": "Nickel", "unit": "tonnes", "typical_price": 1200,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/6/6a/Nickel_electrolytic_and_1cm3_cube.jpg/330px-Nickel_electrolytic_and_1cm3_cube.jpg",
        "description": "Pentlandite-rich nickel sulphide concentrate, 8–12% Ni. Battery-grade pathway available.",
        "origin_regions": ["Zimbabwe", "South Africa", "Botswana", "Tanzania", "Finland"],
        "specifications": {
            "Ni content": "8–12%",
            "Co content": "0.3–0.8% (co-product)",
            "Cu content": "1–4%",
            "Fe content": "30–40%",
            "S content": "25–35%",
            "Mineralogy": "Pentlandite + chalcopyrite + pyrrhotite",
        },
        "suppliers": [
            {"name": "Zimplats Holdings (Impala Platinum)", "region": "Zimbabwe — Great Dyke", "type": "Large-scale PGM+Ni mine", "verified": True},
            {"name": "Nkomati Nickel (ARM / Norilsk JV)", "region": "South Africa — Mpumalanga", "type": "Large-scale", "verified": True},
            {"name": "BCL Mine — Selebi-Phikwe", "region": "Botswana — Central District", "type": "Care & maintenance / restart", "verified": False},
        ],
        "logistics": {
            "incoterms": "FOB Durban",
            "lead_time_days": "21–45",
            "transport_modes": ["Bulk bags on flatbed road", "Container sea freight"],
            "key_ports": ["Durban (South Africa)", "Beira (Mozambique)", "Dar es Salaam (Tanzania)"],
            "notes": "IMSBC Group C — non-hazardous for sea transport. TC/RC per annual smelter benchmark.",
        },
        "certifications": ["SGS Certificate of Analysis", "ICP-MS full suite", "Battery-grade Ni pathway declaration"],
        "qty_range": {"min": 50, "max": 3000, "unit": "tonnes"},
        "price_reference": "LME Nickel (3-month) × payable Ni% — TC/RC + Co credit",
        "source": "LME, Fastmarkets, Nickel Institute",
    },
    {
        "id": "bauxite-ore",
        "category": "Minerals", "name": "Bauxite Ore", "mineral_type": "Bauxite", "unit": "tonnes", "typical_price": 55,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/1/11/Bauxite_h%C3%A9rault.JPG/330px-Bauxite_h%C3%A9rault.JPG",
        "description": "Gibbsite bauxite, 45–50% Al₂O₃, <5% reactive SiO₂. Suitable for alumina refinery direct feed.",
        "origin_regions": ["Guinea", "Sierra Leone", "Ghana", "Mozambique", "Tanzania"],
        "specifications": {
            "Al₂O₃ (available)": "45–50%",
            "Reactive SiO₂": "<5%",
            "Fe₂O₃": "3–8%",
            "TiO₂": "<3%",
            "Moisture (as-shipped)": "~18–25%",
        },
        "suppliers": [
            {"name": "CBG — Compagnie des Bauxites de Guinée", "region": "Guinea — Boké Region", "type": "Large-scale (world's highest-grade bauxite)", "verified": True},
            {"name": "SIERRAMIN", "region": "Sierra Leone — Port Loko", "type": "Mid-tier", "verified": True},
            {"name": "Ghana Bauxite Company", "region": "Ghana — Awaso, Western Region", "type": "State-linked miner", "verified": True},
        ],
        "logistics": {
            "incoterms": "FOB Kamsar / Freetown / Takoradi",
            "lead_time_days": "21–45",
            "transport_modes": ["Conveyor to berth / truck", "Bulk carrier Panamax/Capesize sea freight"],
            "key_ports": ["Kamsar (Guinea)", "Freetown (Sierra Leone)", "Takoradi (Ghana)"],
            "notes": "IMSBC Group A — high moisture can liquefy under vibration. TML (Transportable Moisture Limit) test certificate mandatory.",
        },
        "certifications": ["SGS Certificate of Analysis", "IMSBC TML Test Certificate", "Radiation clearance"],
        "qty_range": {"min": 5000, "max": 500000, "unit": "tonnes"},
        "price_reference": "Platts Bauxite Index (CIF China, $/dry mt)",
        "source": "Platts, World Aluminium, USGS",
    },
    {
        "id": "elemental-sulfur",
        "category": "Minerals", "name": "Elemental Sulfur (Granular / Prilled)", "mineral_type": "Sulfur", "unit": "tonnes", "typical_price": 350,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/8/88/Sulfur_-_El_Desierto_mine%2C_San_Pablo_de_Napa%2C_Daniel_Campos_Province%2C_Potos%C3%AD%2C_Bolivia.jpg/330px-Sulfur_-_El_Desierto_mine%2C_San_Pablo_de_Napa%2C_Daniel_Campos_Province%2C_Potos%C3%AD%2C_Bolivia.jpg",
        "description": "High-purity elemental sulfur from sour gas processing. Standard grade: 99.5% S. Minimum accepted: 95.0% S. Granular and prilled forms. Key applications: H₂SO₄ production (phosphate fertilizers), copper leaching (SX-EW), rubber vulcanization.",
        "origin_regions": ["Saudi Arabia", "UAE", "Egypt", "Kazakhstan", "Poland", "Canada"],
        "specifications": {
            "S purity (standard)": "99.5% min",
            "S purity (min accepted)": "95.0% min — partners require 95%+",
            "Form": "Granular (2–6 mm) or Prilled (1–4 mm)",
            "Ash content": "<0.05%",
            "Moisture": "<0.1%",
            "Acidity (as H₂SO₄)": "<0.003%",
            "Carbon content": "<0.03%",
            "Colour": "Bright yellow",
            "Melting point": "115.2°C",
            "Typical quantity available": "10,000–100,000 t/month per supplier",
        },
        "suppliers": [
            {
                "name": "Saudi Aramco Sulfur Products — Ras Tanura / Jubail",
                "region": "Saudi Arabia — Eastern Province",
                "type": "Sour gas processing by-product",
                "verified": True,
                "annual_capacity_mt": "6,500,000",
                "usgs_rank": "#3 country producer (Saudi Arabia: 6.5 MT/yr, USGS 2024)",
                "note": "World's largest single-site sulfur source. FOB Jubail Industrial Port.",
            },
            {
                "name": "ADNOC Sulfur — Ruwais Refinery",
                "region": "UAE — Abu Dhabi",
                "type": "Gas processing by-product",
                "verified": True,
                "annual_capacity_mt": "3,200,000",
                "usgs_rank": "UAE: ~3.2 MT/yr (USGS 2024)",
                "note": "FOB Jebel Ali / Ruwais port. UAE ranks among top 6 global producers.",
            },
            {
                "name": "Suez Canal Chemical Corp (SCCC)",
                "region": "Egypt — Suez Industrial Zone",
                "type": "Regional supplier / trader",
                "verified": True,
                "annual_capacity_mt": "400,000",
                "usgs_rank": "Egypt: ~0.4 MT/yr (USGS 2024 est.)",
                "note": "Good for 500–5,000 MT parcels. FOB Port Said.",
            },
            {
                "name": "KazMunayGaz Sulfur Division — Tengiz / Kashagan",
                "region": "Kazakhstan",
                "type": "Sour gas by-product",
                "verified": False,
                "annual_capacity_mt": "7,800,000",
                "usgs_rank": "#2 country producer (Kazakhstan: 7.8 MT/yr, USGS 2024)",
                "note": "NOT YET VERIFIED by Xeltis. Black Sea / European route. FOB Aktau. Confirm availability before quoting.",
            },
        ],
        "logistics": {
            "incoterms": "FOB Jubail / Jebel Ali / Port Said; CFR Mombasa / Dar es Salaam / Tema",
            "lead_time_days": "14–35",
            "transport_modes": ["Bulk vessel Handysize/Supramax (solid granular)", "ISO tank (molten sulfur)", "Bulk bags (1t) for smaller quantities"],
            "key_ports": ["Jubail Industrial Port (Saudi Arabia)", "Jebel Ali (UAE)", "Port Said (Egypt)", "Mombasa (Kenya)", "Dar es Salaam (Tanzania)", "Tema (Ghana)"],
            "notes": "HAZMAT: UN2448 (molten sulfur — flammable liquid) or UN1350 (solid sulfur — flammable solid). Keep away from moisture and heat. Granular is safest for breakbulk. Buyer must confirm end-use. Dedicated vessel compartment or ISO tank required for molten.",
        },
        "certifications": ["SGS / Saybolt Certificate of Analysis", "ISO 6289:2010 (sulfur determination)", "REACH registration (EU)", "MSDS/SDS (UN2448 / UN1350)", "Fumigation certificate (where required)"],
        "qty_range": {"min": 100, "max": 100000, "unit": "tonnes"},
        "price_reference": "ICIS Sulfur CFR Tampa / NW Europe (spot and contract); Black Sea contract benchmark",
        "source": "ICIS, CRU Group, IFA (International Fertilizer Association), USGS Mineral Commodity Summaries 2024",
    },
    # ── Equipment ─────────────────────────────────────────────────────────────
    {
        "id": "xrf-analyser-rental",
        "category": "Equipment", "name": "Portable XRF Analyser (Rental)", "mineral_type": "Other", "unit": "day", "typical_price": 380,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/6/68/LDAutoXRFPic.jpg/330px-LDAutoXRFPic.jpg",
        "description": "Olympus Vanta M-series / Bruker Tracer handheld XRF. 40+ elements, 2-second readings. Operator and calibration standards included.",
        "origin_regions": ["South Africa", "Ghana", "Kenya", "Nigeria"],
        "specifications": {
            "Models available": "Olympus Vanta M-series or Bruker Tracer 5g",
            "Elements detected": "40+ (Mg to U)",
            "Analysis time": "2–10 seconds per reading",
            "Detection limits": "ppm level for most transition metals",
            "Battery life": "10+ hours field use",
            "IP rating": "IP54 (dust and splash resistant)",
        },
        "suppliers": [
            {"name": "Xeltis Field Services — Ghana Hub", "region": "Ghana — Accra", "type": "Equipment rental + operator", "verified": True},
            {"name": "SGS Geochemistry Services Africa", "region": "South Africa / Kenya", "type": "Lab + field services", "verified": True},
            {"name": "Bureau Veritas Minerals — Nairobi", "region": "Kenya — Nairobi", "type": "Field assay services", "verified": True},
        ],
        "logistics": {
            "incoterms": "DAP Site",
            "lead_time_days": "2–7",
            "transport_modes": ["Air freight + ground courier", "Self-drive delivery within country"],
            "key_ports": ["Kotoka Airport Accra (GH)", "JKIA Nairobi (KE)", "O.R. Tambo Johannesburg (ZA)"],
            "notes": "Includes: instrument, carry case, 2× batteries, calibration standards, operator (optional). Radioactive X-ray source — IAEA Category 5. Country-specific import licence may be required.",
        },
        "certifications": ["IAEA Radioactive Source Registration (Class 5)", "Manufacturer factory calibration certificate", "Operator competency certificate"],
        "qty_range": {"min": 1, "max": 365, "unit": "days"},
        "price_reference": "Day rate; weekly/monthly discounts 20–35%",
        "source": "Olympus IMS, Bruker Corporation product specs",
    },
    {
        "id": "core-drill-rig",
        "category": "Equipment", "name": "Diamond Core Drill Rig (Rental)", "mineral_type": "Other", "unit": "day", "typical_price": 2400,
        "image_url": "https://upload.wikimedia.org/wikipedia/en/thumb/c/c3/Layne_Rig57.jpg/330px-Layne_Rig57.jpg",
        "description": "Mobile diamond core drill rig, 300m depth capacity. HQ/NQ/PQ core sizes. Day rate includes driller + 2 helpers.",
        "origin_regions": ["South Africa", "Ghana", "DRC", "Tanzania"],
        "specifications": {
            "Depth capacity": "300 m (HQ) / 200 m (PQ)",
            "Core diameter": "HQ 63.5 mm, NQ 47.6 mm, PQ 85 mm",
            "Power": "Diesel engine (180 HP)",
            "Rig type": "Track-mounted or skid-mounted",
            "Core recovery": "Typically >90% in competent rock",
            "Crew included": "1 driller + 2 helpers",
        },
        "suppliers": [
            {"name": "African Drilling Services (ADS)", "region": "South Africa — Johannesburg", "type": "Drilling contractor", "verified": True},
            {"name": "Major Drilling Africa", "region": "Ghana / West Africa", "type": "International drilling contractor", "verified": True},
            {"name": "DRC Drilling Coop", "region": "DRC — Kinshasa", "type": "Local contractor", "verified": False},
        ],
        "logistics": {
            "incoterms": "DAP Site",
            "lead_time_days": "7–21",
            "transport_modes": ["Flatbed truck rig mobilization", "Air freight for drill bits / consumables"],
            "key_ports": ["Johannesburg (ZA)", "Accra (GH)", "Dar es Salaam (TZ)"],
            "notes": "Day rate includes rig, crew, drill rods, core boxes. Excludes: diamond bits (at cost), water supply, site access roads. Mobilization fee >200 km.",
        },
        "certifications": ["SACNASP / GSSA driller certification", "OHSAS 18001 (major contractors)", "Country-specific mining permit compliance"],
        "qty_range": {"min": 5, "max": 365, "unit": "days"},
        "price_reference": "Day rate + mobilization fee; per-metre rate negotiable for long campaigns",
        "source": "PDAC, Major Drilling Group, African Drilling Services",
    },
    {
        "id": "gold-centrifugal-concentrator",
        "category": "Equipment", "name": "Gold Centrifugal Concentrator", "mineral_type": "Gold", "unit": "unit", "typical_price": 18500,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/5/59/Processing_gold.jpg/330px-Processing_gold.jpg",
        "description": "Knelson-type centrifugal concentrator, 30 tph feed. Recovers free gold to 50 microns. CE certified.",
        "origin_regions": ["China", "Canada", "South Africa"],
        "specifications": {
            "Model": "KC-CVD30 (Knelson / Sepro equivalent)",
            "Feed capacity": "30 tph",
            "Particle size recovery": "Down to 50 microns (fine free gold)",
            "Bowl diameter": "24 inch",
            "Fluidisation water": "100–150 L/min",
            "Power": "11 kW (bowl motor)",
            "Gold recovery": "95%+ (free gold fraction)",
        },
        "suppliers": [
            {"name": "Sepro Mineral Systems (formerly Knelson)", "region": "Canada — Langley, BC", "type": "OEM manufacturer", "verified": True},
            {"name": "JXSC Mining Equipment", "region": "China — Jiangxi Province", "type": "OEM equivalent — cost-competitive", "verified": True},
            {"name": "Gravity Mining Ltd", "region": "South Africa — Johannesburg", "type": "Distributor + service", "verified": True},
        ],
        "logistics": {
            "incoterms": "CIF Tema / Mombasa / Durban",
            "lead_time_days": "21–60",
            "transport_modes": ["Sea freight 20ft container", "Air freight for critical spares"],
            "key_ports": ["Vancouver (Canada)", "Ningbo / Shanghai (China)", "Durban (South Africa)"],
            "notes": "12-month warranty. Specify voltage (220V/380V/440V) at order. Spare bowl and flush valve kit available.",
        },
        "certifications": ["CE Marking (EU Machinery Directive)", "ISO 9001:2015 (manufacturer)", "SGS pre-shipment inspection on request"],
        "qty_range": {"min": 1, "max": 10, "unit": "units"},
        "price_reference": "EXW factory + shipping; refurbished 30–50% less than new",
        "source": "Sepro Mineral Systems, JXSC product catalog, CIM benchmarks",
    },
    {
        "id": "ball-mill",
        "category": "Equipment", "name": "Ball Mill (Used, 50 tpd)", "mineral_type": "Other", "unit": "unit", "typical_price": 42000,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/9/94/Marcy_Ball_Mill_-_Shenandoah-Dives_Mill%2C_135_County_Road_2%2C_Silverton%2C_San_Juan_County%2C_CO_HAER_CO-91_%28sheet_21_of_27%29_%28cropped%29.png/330px-Marcy_Ball_Mill_-_Shenandoah-Dives_Mill%2C_135_County_Road_2%2C_Silverton%2C_San_Juan_County%2C_CO_HAER_CO-91_%28sheet_21_of_27%29_%28cropped%29.png",
        "description": "2.4m × 3.0m ball mill, overhauled 2024. 50 tpd grinding capacity. Girth gear NDT-inspected. FAT available.",
        "origin_regions": ["South Africa", "Ghana", "Australia"],
        "specifications": {
            "Size": "2.4 m diameter × 3.0 m EGL",
            "Capacity": "~50 tpd (ore dependent)",
            "Liner material": "Rubber liners (replaced 2024)",
            "Girth gear": "NDT-inspected, within tolerance",
            "Discharge": "Overflow",
            "Motor": "130 kW (new 2024)",
        },
        "suppliers": [
            {"name": "African Mining Surplus", "region": "South Africa — Johannesburg", "type": "Used equipment dealer", "verified": True},
            {"name": "Mining Equipment Exchange (MEX)", "region": "Australia / Global", "type": "Online auction + brokerage", "verified": True},
        ],
        "logistics": {
            "incoterms": "EXW Yard",
            "lead_time_days": "14–30",
            "transport_modes": ["Flatbed or lowboy truck (oversize load)", "Sea freight RoRo or flat-rack container"],
            "key_ports": ["Durban (South Africa)", "Tema (Ghana)"],
            "notes": "Dismantling and loading by seller. Oversize load permits required for road transport. FAT available on site.",
        },
        "certifications": ["Pre-sale inspection report", "Motor test certificate", "Girth gear NDT report"],
        "qty_range": {"min": 1, "max": 3, "unit": "units"},
        "price_reference": "Negotiated; replacement new cost ~$250,000",
        "source": "Mining Equipment Exchange, South African Mining Equipment Association",
    },
    {
        "id": "magnetic-separator",
        "category": "Equipment", "name": "Magnetic Separator (Wet LIMS)", "mineral_type": "Iron", "unit": "unit", "typical_price": 28000,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/8/86/Magnetite-118736.jpg/330px-Magnetite-118736.jpg",
        "description": "Wet drum low-intensity magnetic separator for magnetite recovery. 100 tph capacity. Eriez-equivalent specification.",
        "origin_regions": ["China", "Sweden", "South Africa"],
        "specifications": {
            "Type": "Wet drum LIMS",
            "Drum diameter": "1050 mm",
            "Drum length": "2400 mm",
            "Capacity": "~100 tph slurry",
            "Field intensity": "800–1200 Gauss",
            "Drive": "5.5 kW motor",
        },
        "suppliers": [
            {"name": "Eriez Manufacturing", "region": "USA / South Africa", "type": "OEM manufacturer", "verified": True},
            {"name": "Metso Outotec (Sala Magnetics)", "region": "Sweden / Finland / South Africa", "type": "OEM manufacturer", "verified": True},
            {"name": "Longi Magnet Co.", "region": "China — Shenyang", "type": "OEM — high volume, cost-competitive", "verified": True},
        ],
        "logistics": {
            "incoterms": "CIF Durban / Tema",
            "lead_time_days": "30–90",
            "transport_modes": ["Sea freight (20ft flat-rack or container)"],
            "key_ports": ["Durban (South Africa)", "Tema (Ghana)"],
            "notes": "Strong permanent magnets — maintain 1 m+ clearance from ferrous objects and pacemakers. Demagnetization during shipping.",
        },
        "certifications": ["CE Marking", "ISO 9001:2015", "Pre-shipment inspection on request"],
        "qty_range": {"min": 1, "max": 5, "unit": "units"},
        "price_reference": "CIF price; new $35,000–$85,000 depending on make / size",
        "source": "Eriez, Metso Outotec product catalogs",
    },
    {
        "id": "drone-survey",
        "category": "Equipment", "name": "Drone Survey Package (LiDAR + Multispectral)", "mineral_type": "Other", "unit": "km²", "typical_price": 850,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/1/12/MQ-9_Reaper_UAV_%28cropped%29.jpg/330px-MQ-9_Reaper_UAV_%28cropped%29.jpg",
        "description": "Full drone survey service: LiDAR DEM + 5-band multispectral. Deliverables: DSM, DTM, orthomosaic, GeoTIFF, shapefile.",
        "origin_regions": ["Ghana", "South Africa", "Kenya", "Rwanda"],
        "specifications": {
            "Platform": "DJI Matrice 350 RTK / Wingtra WingtraOne (large areas)",
            "LiDAR sensor": "Zenmuse L2 — vertical accuracy ±5 cm",
            "Multispectral": "Micasense RedEdge-MX (5-band NDVI/NDRE)",
            "GSD": "5–10 cm ortho; 10 pts/m² point cloud",
            "Coverage per day": "~30 km² rotary; ~150 km² fixed-wing",
            "Deliverables": "DSM, DTM, Orthomosaic, Classified Point Cloud, Shapefiles, GeoTIFF",
        },
        "suppliers": [
            {"name": "Xeltis Remote Sensing Division", "region": "Ghana — Accra", "type": "Geospatial survey service", "verified": True},
            {"name": "Aerobotics", "region": "South Africa — Cape Town", "type": "UAV survey company", "verified": True},
            {"name": "Flying Labs Rwanda", "region": "Rwanda — Kigali", "type": "UAV operations", "verified": True},
        ],
        "logistics": {
            "incoterms": "N/A — on-site service",
            "lead_time_days": "5–14",
            "transport_modes": ["Ground team mobilization", "Air freight for equipment"],
            "key_ports": ["N/A — site service"],
            "notes": "CAA/DGCA flight permit required in all countries. Weather window: <15 m/s wind, <50% cloud cover. Digital deliverables within 5 business days of data collection.",
        },
        "certifications": ["CAA/DGCA Remote Pilot Licence", "ISO 9001 (major providers)", "ASPRS LiDAR Accuracy Standards"],
        "qty_range": {"min": 1, "max": 10000, "unit": "km²"},
        "price_reference": "Per km² rate; mobilization + day rate alternative for remote sites",
        "source": "ASPRS LiDAR Standards, DJI Zenmuse L2 specs",
    },
    # ── Chemicals & Reagents ─────────────────────────────────────────────────
    {
        "id": "sodium-cyanide",
        "category": "Chemicals", "name": "Sodium Cyanide (NaCN) Briquettes", "mineral_type": "Gold", "unit": "tonnes", "typical_price": 2800,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/d/df/Gold_heap_leaching.jpeg/330px-Gold_heap_leaching.jpeg",
        "description": "98% purity NaCN, ICMC-certified. UN1689 Class 6.1. ADR transport documentation included. Min order 5t.",
        "origin_regions": ["South Africa", "Germany", "Australia", "China"],
        "specifications": {
            "NaCN content": "≥98.0%",
            "Form": "Briquettes (~25 × 15 mm)",
            "Packaging": "50 kg sealed HDPE-lined steel drums OR 1t FIBCs",
            "Moisture": "<0.5%",
            "NaOH alkalinity": "<1.5%",
        },
        "suppliers": [
            {"name": "Chemours — Vault brand", "region": "USA / South Africa distribution", "type": "Global manufacturer", "verified": True},
            {"name": "Sasol Chemical Industries", "region": "South Africa — Sasolburg", "type": "Regional manufacturer", "verified": True},
            {"name": "Anhui Shuguang Chemical Group", "region": "China — Anhui Province", "type": "Large-scale manufacturer", "verified": True},
        ],
        "logistics": {
            "incoterms": "CIF Mine Site / FOB Durban",
            "lead_time_days": "14–28",
            "transport_modes": ["Dedicated hazmat road tanker or drums truck", "ISO container (on deck) sea freight"],
            "key_ports": ["Durban (South Africa)", "Tema (Ghana)", "Mombasa (Kenya)"],
            "notes": "UN1689 — POISONOUS SOLID Class 6.1 PG I. ADR transport certificate required for road. On-deck stowage mandatory at sea. In-country transit permits typically required. CHEMTREC 24/7 emergency contact mandatory.",
        },
        "certifications": ["ICMC (International Cyanide Management Code)", "UN1689 transport classification", "REACH registration (EU)", "ISO 9001", "SDS GHS format"],
        "qty_range": {"min": 5, "max": 500, "unit": "tonnes"},
        "price_reference": "Spot CFR mine site or annual contract (energy-cost linked)",
        "source": "ICMC, Chemours, Sasol Chemical product sheets",
    },
    {
        "id": "quicklime",
        "category": "Chemicals", "name": "Quicklime (CaO) for CIL/CIP", "mineral_type": "Gold", "unit": "tonnes", "typical_price": 180,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/e/e0/Limestone_quarry.jpg/330px-Limestone_quarry.jpg",
        "description": "High-calcium quicklime, 92% CaO. pH regulation for cyanide leach circuits. ISO 9001 certified supplier.",
        "origin_regions": ["South Africa", "Zimbabwe", "Zambia", "Kenya", "Nigeria"],
        "specifications": {
            "CaO content": "≥92%",
            "MgO content": "<3% (not dolomitic)",
            "SiO₂": "<2%",
            "Reactivity (t60)": "<60 seconds (high reactivity)",
            "Form": "Lump (20–80 mm) or hydrated powder",
            "Packaging": "Bulk tipping truck or 50 kg bags",
        },
        "suppliers": [
            {"name": "Afrimat Lime Division", "region": "South Africa — Northern Cape", "type": "Large-scale producer", "verified": True},
            {"name": "Zimbabwe Lime Company (Zim Lime)", "region": "Zimbabwe — Bulawayo", "type": "Mid-tier producer", "verified": True},
            {"name": "East African Portland Cement — lime division", "region": "Kenya — Nairobi", "type": "By-product supplier", "verified": True},
        ],
        "logistics": {
            "incoterms": "CPT Mine site / DAP site",
            "lead_time_days": "3–14",
            "transport_modes": ["Bulk tipper truck", "Bagged on flatbed (smaller quantities)"],
            "key_ports": ["N/A — primarily overland supply"],
            "notes": "Hygroscopic — keep dry; reacts exothermically with water. Store in covered bunker. Delivered site price.",
        },
        "certifications": ["ISO 9001:2015", "SANS 802:2009 (South Africa lime standard)", "Certificate of Analysis (CaO, reactivity)"],
        "qty_range": {"min": 20, "max": 5000, "unit": "tonnes/month"},
        "price_reference": "Delivered site price; energy-cost sensitive (rotary kiln fuel)",
        "source": "Afrimat, Minerals Council South Africa",
    },
    {
        "id": "activated-carbon",
        "category": "Chemicals", "name": "Activated Carbon (Virgin, 2×4 mesh)", "mineral_type": "Gold", "unit": "kg", "typical_price": 4.2,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/2/2d/Activated_Carbon.jpg/330px-Activated_Carbon.jpg",
        "description": "Coconut shell activated carbon, 1100+ iodine number, 2×4 mesh. For CIL and CIP gold circuits.",
        "origin_regions": ["Sri Lanka", "Philippines", "Indonesia", "China", "South Africa"],
        "specifications": {
            "Raw material": "Coconut shell",
            "Mesh size": "2×4 US mesh (4.75–9.5 mm)",
            "Iodine number": "≥1100 mg/g",
            "Hardness": "≥95% (ball-pan hardness)",
            "Moisture": "<5%",
            "Ash content": "<3%",
            "Gold adsorption": ">90% in 1 hour (CIL circuit conditions)",
        },
        "suppliers": [
            {"name": "Norit / Cabot Corp. — DARCO range", "region": "Netherlands / USA / South Africa", "type": "Global manufacturer", "verified": True},
            {"name": "Jacobi Carbons (Chemviron)", "region": "Sweden / Sri Lanka / China", "type": "Global manufacturer", "verified": True},
            {"name": "DESOTEC", "region": "Belgium / South Africa", "type": "Regional manufacturer", "verified": True},
        ],
        "logistics": {
            "incoterms": "CIF Durban / Tema / Mombasa",
            "lead_time_days": "21–45",
            "transport_modes": ["25 kg bags on pallets in containers", "Sea freight 20ft FCL"],
            "key_ports": ["Durban (South Africa)", "Tema (Ghana)", "Mombasa (Kenya)"],
            "notes": "Non-hazardous but combustible — avoid open flame. Keep dry. Virgin carbon for fresh CIL; reactivated carbon available at lower cost for established plants.",
        },
        "certifications": ["ISO 9001:2015", "AWWA B604 (water treatment grade)", "Certificate of Analysis", "SGS pre-shipment inspection"],
        "qty_range": {"min": 500, "max": 200000, "unit": "kg"},
        "price_reference": "CIF price per tonne; annual contract vs. spot varies significantly",
        "source": "Norit/Cabot, Jacobi Carbons product sheets",
    },
    {
        "id": "flotation-reagent",
        "category": "Chemicals", "name": "Froth Flotation Reagent Kit", "mineral_type": "Copper", "unit": "kg", "typical_price": 12,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/d/d0/Flotation_cell.jpg/330px-Flotation_cell.jpg",
        "description": "PAX collector + MIBC frother + pH modifier kit for sulphide flotation. Technical datasheets included.",
        "origin_regions": ["South Africa", "Australia", "China", "USA"],
        "specifications": {
            "Collector": "Potassium Amyl Xanthate (PAX) — 70% active",
            "Frother": "MIBC (Methyl Isobutyl Carbinol) — 99%+ pure",
            "pH modifier": "Lime (CaO) or soda ash (Na₂CO₃)",
            "Application": "Cu, Pb, Zn sulphide flotation; pyrite depression",
            "Dosage": "PAX 30–80 g/t; MIBC 30–60 g/t typical",
        },
        "suppliers": [
            {"name": "Senmin International", "region": "South Africa — Johannesburg", "type": "Leading African reagent manufacturer", "verified": True},
            {"name": "Cytec Solvay Solutions", "region": "USA / Belgium / South Africa", "type": "Global OEM manufacturer", "verified": True},
            {"name": "Nouryon (Huntsman Performance Products)", "region": "Netherlands / Australia / South Africa", "type": "Global manufacturer", "verified": True},
        ],
        "logistics": {
            "incoterms": "DAP Mine site",
            "lead_time_days": "7–21",
            "transport_modes": ["Road tanker (liquids)", "Drums/IBC on flatbed", "Sea freight for international"],
            "key_ports": ["Durban (South Africa)", "Tema (Ghana)"],
            "notes": "PAX Class 6.1/3 — flammable + toxic. MIBC Class 3 — flammable liquid. ADR transport required. Keep separate from oxidizing agents.",
        },
        "certifications": ["REACH registration", "SDS GHS format", "ISO 9001", "Certificate of Analysis"],
        "qty_range": {"min": 100, "max": 100000, "unit": "kg"},
        "price_reference": "Per kg blend; PAX ~$2.50/kg, MIBC ~$4.50/kg ex-works",
        "source": "Senmin, Cytec/Solvay product catalogs, SME Mineral Processing Handbook",
    },
    {
        "id": "sulfuric-acid",
        "category": "Chemicals", "name": "Sulfuric Acid (H₂SO₄, 96–98%)", "mineral_type": "Copper", "unit": "tonnes", "typical_price": 240,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/3/31/Paolo_Monti_-_Servizio_fotografico_%28Legnano%2C_1958%29_-_BEIC_6361475.jpg/330px-Paolo_Monti_-_Servizio_fotografico_%28Legnano%2C_1958%29_-_BEIC_6361475.jpg",
        "description": "96–98% technical-grade H₂SO₄ for SX-EW copper leaching, phosphate fertilizer, acid mine drainage. UN1830. Min 5t IBC.",
        "origin_regions": ["South Africa", "Zambia", "Namibia", "Morocco", "Germany"],
        "specifications": {
            "H₂SO₄ content": "96–98%",
            "SO₂ (free)": "<0.01%",
            "Fe content": "<5 ppm",
            "Density": "1.84 g/mL at 25°C",
            "Packaging": "IBC (1000 L), road tanker (20–30 t), ISO tank",
        },
        "suppliers": [
            {"name": "BASF SE", "region": "Germany — global distribution", "type": "Global chemical manufacturer", "verified": True},
            {"name": "Omnia Holdings / Protea Chemicals", "region": "South Africa — Johannesburg", "type": "Major African distributor", "verified": True},
            {"name": "Chambishi Metals / Copperbelt Acid Plant", "region": "Zambia — Copperbelt", "type": "Smelter by-product", "verified": True},
        ],
        "logistics": {
            "incoterms": "DAP Mine site / FOB Durban",
            "lead_time_days": "7–21",
            "transport_modes": ["Dedicated acid road tanker (rubber-lined)", "ISO tank sea freight", "Rail tanker (South Africa / Zambia)"],
            "key_ports": ["Durban (South Africa)", "Walvis Bay (Namibia)"],
            "notes": "UN1830, Class 8 — Corrosive. Reacts violently with water (exothermic). HDPE/rubber-lined or 316L stainless tanks only. CHEMTREC 24/7 emergency contact.",
        },
        "certifications": ["UN1830 transport classification", "REACH registration (EU)", "ISO 9001", "SDS GHS Hazard Category Skin Corrosion 1A", "Certificate of Analysis"],
        "qty_range": {"min": 5, "max": 5000, "unit": "tonnes"},
        "price_reference": "Spot CFR Mombasa / FOB Durban; linked to sulfur price and energy costs",
        "source": "ICIS, CRU, Omnia product catalog",
    },
    # ── Lab Services ──────────────────────────────────────────────────────────
    {
        "id": "fire-assay",
        "category": "Lab Services", "name": "Gold Fire Assay (per sample)", "mineral_type": "Gold", "unit": "sample", "typical_price": 28,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/e/ee/Tombstone_courthouse_assay_lab.jpg/330px-Tombstone_courthouse_assay_lab.jpg",
        "description": "Fire assay by gravimetric finish. LOD ±0.01 g/t. Sample prep included. 5-day standard TAT. ISO/IEC 17025 accredited.",
        "origin_regions": ["South Africa", "Ghana", "Tanzania", "Kenya", "Australia"],
        "specifications": {
            "Method": "Lead collection fire assay, gravimetric finish (Ag cupellation)",
            "LOD": "0.01 g/t Au",
            "Precision": "±5% relative at 1 g/t",
            "Sample prep": "Crush, split, pulverise to 85% <75 µm",
            "Assay weight": "30 g or 50 g charge",
            "Turnaround": "5 business days standard; 2-day rush (+50%)",
        },
        "suppliers": [
            {"name": "Intertek Minerals", "region": "South Africa / Tanzania / Ghana", "type": "ISO 17025 accredited lab", "verified": True},
            {"name": "Bureau Veritas Minerals", "region": "South Africa / Ghana / Ivory Coast", "type": "ISO 17025 accredited lab", "verified": True},
            {"name": "SGS Minerals Services", "region": "South Africa / Ghana / DRC / Tanzania", "type": "ISO 17025 accredited lab", "verified": True},
        ],
        "logistics": {
            "incoterms": "N/A — sample courier",
            "lead_time_days": "5–10",
            "transport_modes": ["DHL / FedEx courier", "Local courier within country"],
            "key_ports": ["N/A — courier hubs"],
            "notes": "Secure tamper-evident sample bags required. Pulps retained 6 months. Chain-of-custody form required with each submission.",
        },
        "certifications": ["ISO/IEC 17025 accreditation (SANAS/UKAS/DAkkS)", "QAQC: CRMs + blanks + duplicates in every batch"],
        "qty_range": {"min": 1, "max": 10000, "unit": "samples/batch"},
        "price_reference": "Per-sample rate; volume discounts >100 samples/week",
        "source": "ISO/IEC 17025, JORC Code analytical requirements, SGS/Bureau Veritas rate cards",
    },
    {
        "id": "icp-ms-package",
        "category": "Lab Services", "name": "ICP-MS Multi-Element Package (48 elements)", "mineral_type": "Other", "unit": "sample", "typical_price": 55,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/b/bb/PerkinElmerICP-768x576.jpg/330px-PerkinElmerICP-768x576.jpg",
        "description": "48-element ICP-MS scan, 4-acid digest. Covers Li, Co, Ni, Cu, Zn, As, REE suite, Pb, Bi, U + more. ISO/IEC 17025.",
        "origin_regions": ["South Africa", "Ghana", "Australia", "Canada"],
        "specifications": {
            "Method": "4-acid digest (HF/HNO₃/HCl/HClO₄) + ICP-MS",
            "Elements": "48: Li, Be, Sc, V, Cr, Co, Ni, Cu, Zn, Ga, Ge, As, Se, Rb, Sr, Y, Zr, Nb, Mo, Ag, Cd, In, Sn, Sb, Te, Cs, Ba, La–Lu (REE), Hf, Ta, W, Pb, Bi, U",
            "LOD": "0.001 ppm typical (matrix-dependent)",
            "Turnaround": "10 business days standard",
        },
        "suppliers": [
            {"name": "Intertek Minerals", "region": "South Africa / Ghana", "type": "ISO 17025 lab", "verified": True},
            {"name": "SGS Minerals Services", "region": "South Africa / DRC / Tanzania", "type": "ISO 17025 lab", "verified": True},
            {"name": "ALS Geochemistry Africa", "region": "South Africa / Ghana / Tanzania", "type": "ISO 17025 lab", "verified": True},
        ],
        "logistics": {
            "incoterms": "N/A — sample courier",
            "lead_time_days": "10–15",
            "transport_modes": ["DHL / FedEx sample courier"],
            "key_ports": ["N/A"],
            "notes": "HF digest = complete dissolution. Suitable for hard-rock exploration, soil geochemistry, REE. QAQC: CRMs + blanks + duplicates at 1:10 ratio.",
        },
        "certifications": ["ISO/IEC 17025 accreditation", "JORC & NI 43-101 compliant protocols", "QAQC reporting included"],
        "qty_range": {"min": 1, "max": 5000, "unit": "samples/batch"},
        "price_reference": "Per-sample; package includes prep. Volume tiers: 1–50, 51–200, 200+ samples",
        "source": "ALS, SGS, Intertek rate cards; JORC Code analytical requirements",
    },
    {
        "id": "xrd-analysis",
        "category": "Lab Services", "name": "XRD Mineralogy Analysis", "mineral_type": "Other", "unit": "sample", "typical_price": 120,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/3/30/Freezed_XRD.jpg/330px-Freezed_XRD.jpg",
        "description": "Quantitative XRD by Rietveld refinement. Phase ID + wt% for 10+ minerals. 7-day turnaround. ISO/IEC 17025.",
        "origin_regions": ["South Africa", "Australia", "Canada"],
        "specifications": {
            "Method": "X-ray diffractometry — Rietveld quantitative refinement",
            "Output": "Phase identification + weight% per mineral",
            "Detection limit": "~0.5–1 wt%",
            "Sample prep": "Micronise to <10 µm",
            "Diffractometer": "Bruker D8 Advance or PANalytical Empyrean",
            "Turnaround": "7 business days",
        },
        "suppliers": [
            {"name": "Mineralogy Pty (Murdoch University)", "region": "Australia — Perth", "type": "Specialist mineralogy lab", "verified": True},
            {"name": "SGS Minerals Services — XRD division", "region": "South Africa / Australia", "type": "ISO 17025 lab", "verified": True},
            {"name": "Mintek (DST lab)", "region": "South Africa — Johannesburg", "type": "State research + commercial lab", "verified": True},
        ],
        "logistics": {
            "incoterms": "N/A — sample courier",
            "lead_time_days": "7–14",
            "transport_modes": ["DHL / FedEx (international)", "Local courier (South Africa)"],
            "key_ports": ["N/A"],
            "notes": "Provide >20 g pulverisate (<75 µm). Critical for metallurgical testing: identifies clay minerals, iron mineralogy, carbonate content.",
        },
        "certifications": ["ISO/IEC 17025 accreditation", "ICDD PDF-4+ database licence (phase ID)", "JORC/NI 43-101 compliant reporting"],
        "qty_range": {"min": 1, "max": 1000, "unit": "samples"},
        "price_reference": "Per-sample flat rate; rush +50%. Add MLA automated mineralogy at +$350/sample",
        "source": "Bruker AXS, PANalytical, SGS, Mintek",
    },
    {
        "id": "metallurgical-testwork",
        "category": "Lab Services", "name": "Metallurgical Testwork (Gravity + CIL Bottle Roll)", "mineral_type": "Gold", "unit": "batch", "typical_price": 4500,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/5/59/Processing_gold.jpg/330px-Processing_gold.jpg",
        "description": "Knelson gravity GRG test + 48h CIL bottle roll on composite sample. Full recovery curve, residue assays, mass balance report.",
        "origin_regions": ["South Africa", "Australia", "Ghana", "Canada"],
        "specifications": {
            "Test scope": "Stage 1: Knelson GRG gravity concentration. Stage 2: 48h CIL bottle roll at 500 ppm NaCN, pH 10.5",
            "Input": "10–50 kg representative composite sample",
            "P80 target": "75 µm (standard grind)",
            "Outputs": "GRG%, CIL extraction curve, residue assay (Au, Ag), full mass balance",
            "Report": "Full metallurgical report with recovery summary and recommendations",
        },
        "suppliers": [
            {"name": "Mintek", "region": "South Africa — Johannesburg (Randburg)", "type": "State metallurgical + commercial lab", "verified": True},
            {"name": "ALS Metallurgy", "region": "Australia / South Africa", "type": "Commercial metallurgical lab", "verified": True},
            {"name": "SGS Metallurgy Services", "region": "South Africa / Ghana", "type": "Commercial metallurgical lab", "verified": True},
        ],
        "logistics": {
            "incoterms": "N/A — sample courier or air freight",
            "lead_time_days": "21–45",
            "transport_modes": ["Air freight (>5 kg mineral samples)", "Road courier within country"],
            "key_ports": ["N/A"],
            "notes": "Composite must be representative of the full deposit. Provide geological logs for sample selection. Add-ons: fine grind (IsaMill), leach optimization, flotation screening.",
        },
        "certifications": ["ISO/IEC 17025 accreditation", "JORC / NI 43-101 compliant metallurgical reporting", "Full QA/QC with repeat tests and sample size adequacy"],
        "qty_range": {"min": 1, "max": 50, "unit": "composite batches"},
        "price_reference": "Fixed per composite; add-ons (elution, electrowinning, refining) priced separately",
        "source": "Mintek, ALS Metallurgy, CIM Metallurgical Testing Guidelines",
    },
    # ── Transport Services ────────────────────────────────────────────────────
    {
        "id": "road-minerals-logistics",
        "category": "Transport", "name": "Minerals Logistics (Road, Africa)", "mineral_type": "Other", "unit": "tonne", "typical_price": 85,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/0/0c/Liebherr_t282_1.jpg/330px-Liebherr_t282_1.jpg",
        "description": "Bonded road transport for minerals — DRC–Mombasa / DRC–Durban corridors. Customs brokerage, GPS tracking, Skyhol delivery network integrated.",
        "origin_regions": ["DRC", "Zambia", "Zimbabwe", "Tanzania", "Rwanda"],
        "specifications": {
            "Payload": "30 tonnes per truck (standard 30t flatbed)",
            "Route — East": "DRC (Kolwezi) → Lusaka → Dar es Salaam: ~2,500 km",
            "Route — South": "DRC (Lubumbashi) → Lusaka → Durban: ~2,800 km",
            "Transit time": "5–10 days (road condition dependent)",
            "Tracking": "GPS every 30 min (Skyhol integrated)",
            "Bonding": "TIR carnet or national transit bond",
        },
        "suppliers": [
            {"name": "Skyhol Logistics Network (partner)", "region": "DRC / Zambia / Zimbabwe / Tanzania / Kenya", "type": "P2P delivery marketplace (integrated with Xeltis)", "verified": True},
            {"name": "Imperial Logistics Africa", "region": "South Africa / Regional", "type": "Large-scale freight forwarder", "verified": True},
            {"name": "Bolloré Transport & Logistics", "region": "West + East Africa", "type": "Pan-African logistics group", "verified": True},
        ],
        "logistics": {
            "incoterms": "DAP Destination port / mine site",
            "lead_time_days": "5–14",
            "transport_modes": ["30t flatbed road truck", "Hazmat-certified trucks for chemicals", "Armoured for high-value parcels"],
            "key_ports": ["Dar es Salaam (Tanzania)", "Mombasa (Kenya)", "Durban (South Africa)", "Beira (Mozambique)"],
            "notes": "Skyhol P2P integrated: real-time GPS, blockchain checkpoints, escrow release on delivery. Customs brokerage (DRC, Zambia, Tanzania, South Africa) included. COMESA certificate of origin available.",
        },
        "certifications": ["TIR Carnet", "COMESA Certificate of Origin", "ADR hazmat certification (chemicals)", "Skyhol verified carrier badge", "FIATA Bill of Lading"],
        "qty_range": {"min": 1, "max": 10000, "unit": "tonnes per shipment"},
        "price_reference": "Per tonne per km rate (~$0.08–$0.12/t/km) + customs fees",
        "source": "Skyhol Logistics, FIATA, COMESA trade data",
    },
    {
        "id": "bulk-ore-charter",
        "category": "Transport", "name": "Bulk Ore Charter (Handymax vessel)", "mineral_type": "Other", "unit": "tonne", "typical_price": 22,
        "image_url": "https://upload.wikimedia.org/wikipedia/commons/thumb/d/d4/Sabrina_I_cropped.jpg/330px-Sabrina_I_cropped.jpg",
        "description": "Spot bulk carrier charter, 20,000–60,000 DWT Handymax/Supramax. West Africa–Asia or Europe routes. B/L included.",
        "origin_regions": ["Guinea", "Sierra Leone", "Ghana", "South Africa", "Mozambique"],
        "specifications": {
            "Vessel size": "Handymax: 20,000–35,000 DWT | Supramax: 35,000–60,000 DWT",
            "Cargo types": "Iron ore fines, bauxite, manganese, phosphate, grain bulk",
            "Loading rate": "5,000–10,000 tpd (port crane dependent)",
            "Draft": "10–12.5 m (port dependent)",
            "Voyage — W.Africa → China": "25–35 days",
            "Voyage — W.Africa → Europe": "12–18 days",
        },
        "suppliers": [
            {"name": "Clarksons Platou (chartering broker)", "region": "London / Singapore / South Africa", "type": "Global shipbroker", "verified": True},
            {"name": "Banchero Costa (Bancosta)", "region": "Genoa / South Africa", "type": "Shipbroker", "verified": True},
            {"name": "MSC Bulk", "region": "Geneva / Global", "type": "Bulk carrier owner/operator", "verified": True},
        ],
        "logistics": {
            "incoterms": "FOB Load port / CFR Discharge port",
            "lead_time_days": "10–30",
            "transport_modes": ["Handymax or Supramax bulk carrier"],
            "key_ports": ["Kamsar / Conakry (Guinea)", "Port Elizabeth / Durban (South Africa)", "Tema (Ghana)", "Beira (Mozambique)"],
            "notes": "Charter party: GENCON or NORGRAIN form. Laytime: 24 SHINC. Demurrage ~$8,000–$12,000/day. SGS draft survey at load and discharge ports.",
        },
        "certifications": ["Lloyd's Register / DNV-GL vessel classification", "IMSBC compliance certificate", "SGS draft survey", "Bill of Lading (B/L)", "Certificate of Origin"],
        "qty_range": {"min": 5000, "max": 60000, "unit": "tonnes per cargo"},
        "price_reference": "Baltic Supramax Index (BSI) or negotiated voyage charter (USD/tonne or USD/day)",
        "source": "Baltic Exchange BSI, Clarksons World Fleet Register",
    },
]


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/api/marketplace/payment-intent", methods=["POST"])
def create_payment_intent():
    """
    Create a Stripe PaymentIntent with manual capture (escrow).
    Body: { listing_id, quantity, buyer_id, seller_id }
    """
    stripe = get_stripe()
    if not stripe or not stripe.api_key:
        return jsonify({"error": "Payment system not configured"}), 503

    supabase = get_supabase()
    data = request.get_json() or {}
    listing_id = data.get("listing_id")
    quantity   = float(data.get("quantity", 1))
    buyer_id   = data.get("buyer_id")
    seller_id  = data.get("seller_id")

    if not all([listing_id, buyer_id, seller_id, quantity > 0]):
        return jsonify({"error": "Missing required fields"}), 400

    try:
        # Fetch listing
        listing_resp = supabase.table("marketplace_listings").select("*").eq("id", listing_id).single().execute()
        if not listing_resp.data:
            return jsonify({"error": "Listing not found"}), 404

        listing = listing_resp.data
        if listing["status"] != "active":
            return jsonify({"error": "Listing is not active"}), 409
        if quantity > listing["quantity"]:
            return jsonify({"error": "Requested quantity exceeds available stock"}), 409

        price_per_unit = float(listing["price_per_unit"])
        total_value    = round(price_per_unit * quantity, 2)
        transport_amt  = calculate_transport_allocation(total_value)
        amount_cents   = int(total_value * 100)

        # Create PaymentIntent (manual capture = escrow)
        intent = stripe.PaymentIntent.create(
            amount=amount_cents,
            currency=listing.get("currency", "usd").lower(),
            capture_method="manual",
            metadata={
                "listing_id": listing_id,
                "buyer_id":   buyer_id,
                "seller_id":  seller_id,
                "quantity":   str(quantity),
                "mineral":    listing.get("mineral_type", ""),
            },
        )

        # Create order record
        order_data = {
            "listing_id":           listing_id,
            "buyer_id":             buyer_id,
            "seller_id":            seller_id,
            "quantity":             quantity,
            "total_price":          total_value,
            "transport_allocation": transport_amt,
            "stripe_payment_intent_id": intent.id,
            "stripe_status":        "requires_payment_method",
            "status":               "pending_payment",
        }
        order_resp = supabase.table("marketplace_orders").insert(order_data).execute()
        order      = order_resp.data[0] if order_resp.data else {}
        order_id   = order.get("id", "")

        # Smart contract
        auto_release = (datetime.now(timezone.utc) + timedelta(days=15)).isoformat()
        terms = {
            "listing_id": listing_id,
            "buyer_id":   buyer_id,
            "seller_id":  seller_id,
            "quantity":   quantity,
            "unit":       listing.get("unit"),
            "mineral":    listing.get("mineral_type"),
            "price_per_unit": price_per_unit,
            "total_value":    total_value,
            "transport":      transport_amt,
            "auto_release":   auto_release,
        }
        terms_hash = sha256_hex(json.dumps(terms, sort_keys=True))

        supabase.table("marketplace_contracts").insert({
            "order_id":           order_id,
            "buyer_id":           buyer_id,
            "seller_id":          seller_id,
            "mineral_type":       listing.get("mineral_type"),
            "quantity":           quantity,
            "unit":               listing.get("unit"),
            "price_per_unit":     price_per_unit,
            "total_value":        total_value,
            "transport_allocation": transport_amt,
            "escrow_amount":      total_value,
            "terms_hash":         terms_hash,
            "status":             "pending",
            "auto_release_at":    auto_release,
        }).execute()

        # First blockchain block
        if supabase and order_id:
            create_blockchain_block(
                supabase, "ORDER_CREATED", order_id, "order",
                {"order_id": order_id, "listing_id": listing_id,
                 "total_value": total_value, "mineral": listing.get("mineral_type"),
                 "quantity": quantity, "transport_allocation": transport_amt}
            )

        return jsonify({
            "client_secret":       intent.client_secret,
            "payment_intent_id":   intent.id,
            "order_id":            order_id,
            "total_price":         total_value,
            "transport_allocation":transport_amt,
            "terms_hash":          terms_hash,
            "auto_release_at":     auto_release,
        })

    except Exception as e:
        logger.error(f"Payment intent error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/confirm-payment", methods=["POST"])
def confirm_payment():
    """Called after Stripe payment confirmed on client. Captures the PaymentIntent."""
    stripe   = get_stripe()
    supabase = get_supabase()
    data = request.get_json() or {}
    payment_intent_id = data.get("payment_intent_id")
    order_id          = data.get("order_id")

    if not payment_intent_id or not order_id:
        return jsonify({"error": "Missing payment_intent_id or order_id"}), 400

    try:
        # Capture (escrow → held)
        intent = stripe.PaymentIntent.capture(payment_intent_id)

        supabase.table("marketplace_orders").update({
            "stripe_status": intent.status,
            "status":        "escrowed",
        }).eq("id", order_id).execute()

        supabase.table("marketplace_contracts").update({"status": "active"}).eq("order_id", order_id).execute()

        create_blockchain_block(
            supabase, "PAYMENT_ESCROWED", order_id, "order",
            {"payment_intent_id": payment_intent_id, "status": intent.status, "order_id": order_id}
        )

        # Reduce listing quantity
        order_resp = supabase.table("marketplace_orders").select("listing_id,quantity,total_price,transport_allocation,buyer_location,seller_location,marketplace_listings(title,mineral_type,unit)").eq("id", order_id).single().execute()
        skyhol_result = {}
        if order_resp.data:
            o2     = order_resp.data
            lid    = o2["listing_id"]
            qty    = o2["quantity"]
            listing_info = o2.get("marketplace_listings") or {}
            cur_listing = supabase.table("marketplace_listings").select("quantity").eq("id", lid).single().execute()
            if cur_listing.data:
                new_qty = max(0, cur_listing.data["quantity"] - qty)
                new_status = "sold" if new_qty == 0 else "active"
                supabase.table("marketplace_listings").update({"quantity": new_qty, "status": new_status}).eq("id", lid).execute()

            # Auto-dispatch delivery to Skyhol
            reward = calculate_transport_allocation(float(o2.get("total_price", 0)))
            skyhol_result = _dispatch_skyhol(
                order_id=order_id,
                title=listing_info.get("title", "Mining Commodity"),
                from_address=o2.get("seller_location") or "Seller — TBC",
                to_address=o2.get("buyer_location")   or "Buyer — TBC",
                reward=max(reward, 4.0),
                mineral=listing_info.get("mineral_type", "Mineral"),
                quantity=qty,
                unit=listing_info.get("unit", "unit"),
            )
            if skyhol_result.get("package_id"):
                supabase.table("marketplace_orders").update({
                    "skyhol_package_id":   skyhol_result["package_id"],
                    "skyhol_tracking_url": skyhol_result["tracking_url"],
                }).eq("id", order_id).execute()
                create_blockchain_block(
                    supabase, "DELIVERY_DISPATCHED", order_id, "order",
                    {"provider": "Skyhol", "package_id": skyhol_result["package_id"],
                     "tracking_url": skyhol_result["tracking_url"], "order_id": order_id}
                )

        return jsonify({
            "success": True,
            "status": intent.status,
            "order_id": order_id,
            "skyhol_dispatched": bool(skyhol_result.get("package_id")),
            "skyhol_tracking_url": skyhol_result.get("tracking_url", ""),
        })
    except Exception as e:
        logger.error(f"Confirm payment error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/assign-delivery", methods=["POST"])
def assign_delivery():
    """Accept a delivery bid and assign the provider."""
    supabase = get_supabase()
    data = request.get_json() or {}
    order_id    = data.get("order_id")
    bid_id      = data.get("bid_id")
    provider_id = data.get("provider_id")
    price       = data.get("price", 0)

    try:
        supabase.table("marketplace_orders").update({
            "delivery_provider_id": provider_id,
            "status":               "delivery_assigned",
        }).eq("id", order_id).execute()

        supabase.table("delivery_bids").update({"status": "accepted"}).eq("id", bid_id).execute()
        supabase.table("delivery_bids").update({"status": "rejected"}).eq("order_id", order_id).neq("id", bid_id).execute()

        create_blockchain_block(
            supabase, "DELIVERY_BID_ACCEPTED", order_id, "order",
            {"bid_id": bid_id, "provider_id": provider_id, "price": price, "order_id": order_id}
        )
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/checkpoint", methods=["POST"])
def add_checkpoint():
    """Delivery provider adds a checkpoint (location + notes)."""
    supabase = get_supabase()
    data = request.get_json() or {}
    order_id = data.get("order_id")
    payload  = {
        "order_id":    order_id,
        "lat":         data.get("lat"),
        "lng":         data.get("lng"),
        "location":    data.get("location_name"),
        "notes":       data.get("notes"),
        "provider_id": data.get("provider_id"),
        "timestamp":   datetime.now(timezone.utc).isoformat(),
    }

    # First checkpoint → mark in_transit
    order = supabase.table("marketplace_orders").select("status").eq("id", order_id).single().execute()
    if order.data and order.data["status"] == "delivery_assigned":
        supabase.table("marketplace_orders").update({"status": "in_transit"}).eq("id", order_id).execute()
        create_blockchain_block(supabase, "DELIVERY_PICKUP", order_id, "order", payload)
    else:
        create_blockchain_block(supabase, "DELIVERY_CHECKPOINT", order_id, "order", payload)

    return jsonify({"success": True})


@app.route("/api/marketplace/confirm-delivery", methods=["POST"])
def confirm_delivery():
    """Buyer confirms receipt → triggers fund release after grace period."""
    supabase = get_supabase()
    data = request.get_json() or {}
    order_id     = data.get("order_id")
    confirmed_by = data.get("confirmed_by")

    try:
        supabase.table("marketplace_orders").update({"status": "delivered"}).eq("id", order_id).execute()
        create_blockchain_block(
            supabase, "DELIVERY_COMPLETE", order_id, "order",
            {"confirmed_by": confirmed_by, "order_id": order_id,
             "timestamp": datetime.now(timezone.utc).isoformat()}
        )
        # Auto-release timer already set in smart_contract.auto_release_at (15 days)
        # In production: queue a Celery task or Cloud Scheduler job to call release-funds after 15 days
        return jsonify({"success": True, "message": "Funds will release in 15 days unless disputed"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/release-funds", methods=["POST"])
def release_funds():
    """Release escrowed funds to seller (called by auto-release job or manually after 15 days)."""
    stripe   = get_stripe()
    supabase = get_supabase()
    data = request.get_json() or {}
    order_id = data.get("order_id")

    try:
        order = supabase.table("marketplace_orders").select("*").eq("id", order_id).single().execute()
        if not order.data:
            return jsonify({"error": "Order not found"}), 404

        o = order.data
        if o["status"] not in ("delivered", "escrowed"):
            return jsonify({"error": f"Cannot release funds for order in status {o['status']}"}), 409

        # In full Stripe Connect implementation: stripe.Transfer.create(amount=..., destination=seller_stripe_account_id)
        # For now: mark as completed and create the blockchain event
        supabase.table("marketplace_orders").update({
            "status":       "completed",
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }).eq("id", order_id).execute()

        supabase.table("marketplace_contracts").update({"status": "completed"}).eq("order_id", order_id).execute()

        # Update seller stats
        supabase.table("user_profiles_extended").update(
            supabase.rpc("increment_sales", {"uid": o["seller_id"]})
        ) if False else None  # RPC call placeholder

        create_blockchain_block(
            supabase, "FUNDS_RELEASED", order_id, "order",
            {"order_id": order_id, "seller_id": o["seller_id"],
             "amount": o["total_price"], "transport": o["transport_allocation"]}
        )

        return jsonify({"success": True, "amount_released": o["total_price"]})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/dispute", methods=["POST"])
def raise_dispute():
    """Buyer or seller raises a dispute."""
    supabase = get_supabase()
    data = request.get_json() or {}
    order_id   = data.get("order_id")
    reason     = data.get("reason", "")
    raised_by  = data.get("raised_by")

    try:
        supabase.table("marketplace_orders").update({"status": "disputed"}).eq("id", order_id).execute()
        supabase.table("marketplace_contracts").update({
            "status":            "disputed",
            "dispute_reason":    reason,
            "dispute_raised_at": datetime.now(timezone.utc).isoformat(),
        }).eq("order_id", order_id).execute()

        create_blockchain_block(
            supabase, "COMPLIANCE_CHECK", order_id, "order",
            {"event": "DISPUTE_RAISED", "raised_by": raised_by, "reason": reason, "order_id": order_id}
        )
        return jsonify({"success": True, "message": "Dispute filed. Xeltis team will review within 48h."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/bid", methods=["POST"])
def submit_delivery_bid():
    """Delivery provider submits a bid for an order."""
    supabase = get_supabase()
    data = request.get_json() or {}
    try:
        bid = supabase.table("delivery_bids").insert({
            "order_id":          data.get("order_id"),
            "bidder_id":         data.get("bidder_id"),
            "proposed_price":    data.get("proposed_price"),
            "estimated_days":    data.get("estimated_days"),
            "route_description": data.get("route_description", ""),
            "status":            "pending",
        }).execute()
        return jsonify({"success": True, "bid": bid.data[0] if bid.data else {}})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/transport-estimate", methods=["POST"])
def transport_estimate():
    """Calculate maximum transport allocation for a given order value."""
    data        = request.get_json() or {}
    total_value = float(data.get("total_value", 0))
    allocation  = calculate_transport_allocation(total_value)
    return jsonify({
        "total_value":           total_value,
        "transport_allocation":  allocation,
        "seller_minimum_net":    round(total_value - allocation, 2),
        "allocation_pct":        round((allocation / total_value * 100) if total_value > 0 else 0, 1),
    })


@app.route("/api/marketplace/validate-project-stage", methods=["POST"])
def validate_project_stage():
    """Superuser validates a mining project stage — creates blockchain block."""
    supabase = get_supabase()
    data = request.get_json() or {}
    stage_id     = data.get("stage_id")
    project_id   = data.get("project_id")
    validator_id = data.get("validator_id")
    stage_data   = data.get("stage_data", {})
    action       = data.get("action", "validate")  # validate or reject
    notes        = data.get("notes", "")

    try:
        now = datetime.now(timezone.utc).isoformat()
        new_status = "validated" if action == "validate" else "rejected"

        block = create_blockchain_block(
            supabase, "PROJECT_STAGE", stage_id, "stage",
            {"stage_id": stage_id, "project_id": project_id,
             "action": action, "validator": validator_id, "notes": notes, **stage_data}
        )

        supabase.table("project_stages").update({
            "status":           new_status,
            "validated_by":     validator_id,
            "validated_at":     now,
            "data_json":        stage_data,
            "blockchain_block_id": block["id"] if block else None,
        }).eq("id", stage_id).execute()

        # If validated, unlock next stage
        if action == "validate":
            stage_resp = supabase.table("project_stages").select("stage_number").eq("id", stage_id).single().execute()
            if stage_resp.data:
                next_num = stage_resp.data["stage_number"] + 1
                supabase.table("project_stages").update({"status": "in_progress"}).eq("project_id", project_id).eq("stage_number", next_num).execute()
                supabase.table("mining_projects").update({"current_stage": next_num}).eq("id", project_id).execute()

        if action == "validate" and stage_resp.data and stage_resp.data["stage_number"] == 14:
            create_blockchain_block(
                supabase, "CERTIFICATE_ISSUED", project_id, "project",
                {"project_id": project_id, "stage": "COMMERCIAL_SALE",
                 "certified_by": validator_id, "timestamp": now}
            )
            supabase.table("mining_projects").update({"status": "completed"}).eq("id", project_id).execute()

        return jsonify({"success": True, "block_hash": block["block_hash"] if block else None})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/blockchain/<entity_id>", methods=["GET"])
def get_blockchain(entity_id):
    """Return all blockchain blocks for an entity (order or project)."""
    supabase = get_supabase()
    try:
        blocks = supabase.table("blockchain_blocks").select("*").eq("entity_id", entity_id).order("block_number").execute()
        return jsonify({"blocks": blocks.data or [], "count": len(blocks.data or [])})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/verify-chain/<entity_id>", methods=["GET"])
def verify_chain(entity_id):
    """Re-hash every block and verify the chain integrity."""
    supabase = get_supabase()
    try:
        blocks = supabase.table("blockchain_blocks").select("*").eq("entity_id", entity_id).order("block_number").execute()
        chain  = blocks.data or []
        if not chain:
            return jsonify({"valid": True, "blocks": 0, "message": "No blocks found"})

        for i, block in enumerate(chain):
            raw = f"{block['prev_hash']}{block['block_type']}{block['entity_id']}{json.dumps(block['data_json'], sort_keys=True)}{block['created_at']}"
            expected = sha256_hex(raw)
            if expected != block["block_hash"]:
                return jsonify({"valid": False, "broken_at_block": block["block_number"],
                                "message": f"Hash mismatch at block #{block['block_number']}"})
            if i > 0 and block["prev_hash"] != chain[i-1]["block_hash"]:
                return jsonify({"valid": False, "broken_at_block": block["block_number"],
                                "message": f"Chain break at block #{block['block_number']}"})

        return jsonify({"valid": True, "blocks": len(chain),
                        "latest_hash": chain[-1]["block_hash"][:16] + "...",
                        "message": "Chain integrity verified ✓"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/marketplace/skyhol-tracking/<order_id>", methods=["GET"])
def skyhol_tracking(order_id):
    """Proxy Skyhol live tracking data for an order."""
    supabase = get_supabase()
    try:
        order = supabase.table("marketplace_orders").select("skyhol_package_id,skyhol_tracking_url,status").eq("id", order_id).single().execute()
        if not order.data or not order.data.get("skyhol_package_id"):
            return jsonify({"dispatched": False, "message": "No Skyhol delivery linked to this order"})

        pkg_id = order.data["skyhol_package_id"]
        res = _http.get(
            f"{SKYHOL_API_URL}/package/{pkg_id}/track",
            headers={"x-api-key": SKYHOL_API_KEY},
            timeout=10,
        )
        if res.status_code == 200:
            tracking = res.json()
            return jsonify({
                "dispatched":    True,
                "tracking_url":  order.data.get("skyhol_tracking_url", ""),
                "package_id":    pkg_id,
                "skyhol_status": tracking.get("status"),
                "carrier":       tracking.get("carrier"),
                "checkpoints":   tracking.get("checkpoints", []),
                "delivery":      tracking.get("delivery", {}),
            })
        return jsonify({"dispatched": True, "tracking_url": order.data.get("skyhol_tracking_url", ""), "package_id": pkg_id, "skyhol_status": "pending"})
    except Exception as exc:
        logger.error(f"Skyhol tracking error: {exc}")
        return jsonify({"dispatched": False, "error": str(exc)}), 500


@app.route("/api/marketplace/live-prices", methods=["GET"])
def get_live_prices():
    """
    Live commodity prices — Tier 1 (free APIs) + Tier 2 (ScraperAPI scraping).
    Returns {mineral: {price, unit, source, source_type, updated_at}}.
    source_type: 'live' | 'monthly' | 'static'
    """
    use_scraper = request.args.get("scraper", "true").lower() != "false"
    try:
        prices = _get_live_prices(use_scraper=use_scraper)
        return jsonify({"prices": prices, "count": len(prices), "ok": True})
    except Exception as exc:
        logger.error(f"live-prices error: {exc}")
        return jsonify({"prices": {}, "count": 0, "ok": False, "error": str(exc)}), 200


@app.route("/api/currency/rates", methods=["GET"])
def currency_rates():
    """Live currency exchange rates vs USD. Cached 6h. Source: fawazahmed0."""
    try:
        rates = _get_currency_rates()
        return jsonify({"rates": rates, "base": "USD", "ok": True, "count": len(rates)})
    except Exception as exc:
        logger.error(f"currency-rates error: {exc}")
        return jsonify({"rates": {}, "base": "USD", "ok": False}), 200


@app.route("/api/marketplace/catalog", methods=["GET"])
def get_catalog():
    """Return product catalog enriched with live prices where available."""
    category = request.args.get("category")
    live     = request.args.get("live", "true").lower() != "false"

    if category:
        filtered = [p for p in PRODUCT_CATALOG if p["category"].lower() == category.lower()]
    else:
        filtered = PRODUCT_CATALOG

    # Enrich with live prices
    if live:
        try:
            live_prices = _get_live_prices(use_scraper=True)
        except Exception:
            live_prices = {}
    else:
        live_prices = {}

    enriched = []
    for p in filtered:
        item = dict(p)
        mineral = item.get("mineral_type")
        if mineral and mineral in live_prices:
            lp = live_prices[mineral]
            item["live_price"]       = lp["price"]
            item["live_price_unit"]  = lp["unit"]
            item["live_price_source"]= lp["source"]
            item["live_source_type"] = lp["source_type"]
            item["live_updated_at"]  = lp["updated_at"]
        enriched.append(item)

    by_category = {}
    for p in enriched:
        by_category.setdefault(p["category"], []).append(p)

    return jsonify({
        "catalog":     enriched,
        "categories":  list(by_category.keys()),
        "by_category": by_category,
        "total":       len(enriched),
        "live_prices": live_prices,
    })


def _gemini_loa_narrative(item: dict, recipient: dict, terms: dict, price_display: str) -> str:
    """Call Gemini to write the LOA body narrative. Falls back to a static template."""
    try:
        from google import genai as _genai
        key = os.getenv("GEMINI_API_KEY", "")
        if not key:
            raise ValueError("no key")
        client = _genai.Client(api_key=key)
        mineral  = item.get("mineral_type", "commodity")
        origins  = ", ".join(item.get("origin_regions") or []) or "Central and West Africa"
        qty      = f"{int(float(terms.get('quantity') or 0)):,} MT" if terms.get("quantity") else "as negotiated"
        r_first  = (recipient.get("name") or "").split()[0] or "Sir/Madam"
        r_co     = recipient.get("company") or ""
        inco     = f"{terms.get('incoterms','CIF')} — {terms.get('port','Port TBD')}"
        payment  = terms.get("payment", "Irrevocable LC at Sight")

        prompt = f"""You are a senior commodity trading specialist at Xeltis International Ltd, a mining intelligence company active in West and Central Africa.

Write exactly 3 short professional paragraphs for the body of a Letter of Availability (LOA) addressed to {recipient.get('name') or 'the buyer'}{f' of {r_co}' if r_co else ''}:

Commodity: {item.get('name', mineral)} ({mineral})
Indicative Price: {price_display}
Quantity: {qty}
Incoterms: {inco}
Payment: {payment}
Origin: {origins}

Paragraph 1 — Formal opening: Confirm Xeltis's availability of the stated commodity through its verified supply network and express pleasure in presenting this LOA.
Paragraph 2 — Commodity & Xeltis positioning: Brief strategic importance of {mineral} in global markets; mention Africa sourcing advantage, quality assurance (SGS / Intertek inspection at load port), and Xeltis's compliance standards.
Paragraph 3 — Next steps: Invite {r_first} to reply confirming intention to proceed, and state Xeltis will issue a full commercial Sales & Purchase Agreement upon receipt of standard buyer documentation.

Rules: Professional formal English only. No greetings, no sign-off. Plain paragraphs separated by double newlines. No markdown."""

        response = client.models.generate_content(model="gemini-2.0-flash", contents=prompt)
        return (response.text or "").strip()
    except Exception as exc:
        logger.warning(f"Gemini LOA narrative skipped: {exc}")
        # Fallback to Groq (llama) — already configured in env
        try:
            from groq import Groq as _Groq
            groq_key = os.getenv("GROQ_API_KEY") or os.getenv("GROK_API_KEY_2") or ""
            if not groq_key:
                raise ValueError("no groq key")
            mineral  = item.get("mineral_type", "commodity")
            origins  = ", ".join(item.get("origin_regions") or []) or "Central and West Africa"
            qty      = f"{int(float(terms.get('quantity') or 0)):,} MT" if terms.get("quantity") else "as negotiated"
            r_first  = (recipient.get("name") or "").split()[0] or "Sir/Madam"
            r_co     = recipient.get("company") or ""
            inco     = f"{terms.get('incoterms','FOB')} — {terms.get('port','Port TBD')}"
            payment  = terms.get("payment", "Irrevocable LC at Sight")
            groq_prompt = f"""You are a senior commodity trading specialist at Xeltis International Ltd.\n\nWrite exactly 3 short professional paragraphs for a Letter of Availability addressed to {recipient.get('name') or 'the buyer'}{f' of {r_co}' if r_co else ''}:\n\nCommodity: {item.get('name', mineral)} ({mineral})\nPrice: {price_display}\nQty: {qty}\nIncoterms: {inco}\nPayment: {payment}\nOrigin: {origins}\n\nParagraph 1: Confirm Xeltis availability and express pleasure presenting this LOA.\nParagraph 2: Strategic importance of {mineral}; Africa sourcing; SGS/Intertek inspection.\nParagraph 3: Invite {r_first} to reply confirming intent; Xeltis will issue SPA upon buyer documentation.\n\nFormal English. No greeting. No sign-off. No markdown. Paragraphs separated by double newlines."""
            gc = _Groq(api_key=groq_key)
            res = gc.chat.completions.create(
                model="llama-3.3-70b-versatile",
                messages=[{"role": "user", "content": groq_prompt}],
                temperature=0.6, max_tokens=600,
            )
            return (res.choices[0].message.content or "").strip()
        except Exception as groq_exc:
            logger.warning(f"Groq LOA narrative skipped: {groq_exc}")
        mineral  = item.get("mineral_type", "commodity")
        origins  = ", ".join(item.get("origin_regions") or []) or "Central and West Africa"
        r_first  = (recipient.get("name") or "").split()[0] or "Sir/Madam"
        return (
            f"We are pleased to present this Letter of Availability for the commodity listed herein. "
            f"Xeltis International Ltd confirms the availability of the specified {mineral} through its verified supply network, "
            f"sourced from certified producing regions across {origins}.\n\n"
            f"{mineral} occupies a strategic position in global industrial and market dynamics. "
            f"All material supplied through Xeltis undergoes independent third-party inspection — SGS or Intertek — at the load port, "
            f"ensuring full specification compliance and traceability in line with international trading standards.\n\n"
            f"We invite {r_first} to review the enclosed terms and reply at the earliest convenience to confirm your intention to proceed. "
            f"Upon receipt of confirmation and standard buyer due-diligence documentation, "
            f"Xeltis is prepared to issue a formal Sales & Purchase Agreement for your review and execution."
        )


@app.route("/api/marketplace/generate-loa", methods=["POST"])
def generate_loa():
    """Generate LOA email HTML using Gemini for the narrative body."""
    data      = request.get_json(force=True)
    item      = data.get("item", {})
    lp        = data.get("lp")
    recipient = data.get("recipient", {})
    terms     = data.get("terms", {})
    ref_num   = data.get("ref_num") or f"XLT-LOA-{datetime.now().year}-{random.randint(100000, 999999)}"

    date_str    = datetime.now().strftime("%B %d, %Y")
    validity    = int(terms.get("validity") or 30)
    valid_until = (datetime.now() + timedelta(days=validity)).strftime("%B %d, %Y")

    mineral  = item.get("mineral_type", "Commodity")
    r_name   = recipient.get("name", "")
    r_company = recipient.get("company", "")

    # Blockchain stamp computed before HTML so hash appears in the document
    stamp      = _stamp_doc("LOA_ISSUED", ref_num, {"mineral": mineral, "recipient": r_name, "company": r_company, "date": date_str})
    bc_row_html = _blockchain_html(stamp, "LOA")

    if lp and lp.get("price"):
        price_display = f"USD {float(lp['price']):,.2f} / {lp.get('unit','MT')}"
        source_label  = {"live": "Live market price", "proxy": "Derived market estimate"}.get(lp.get("source_type",""), "Market reference")
    elif item.get("typical_price"):
        price_display = f"USD {float(item['typical_price']):,.2f} / {item.get('unit','MT')}"
        source_label  = "Market reference"
    else:
        price_display = "Price on Application (POA)"
        source_label  = ""

    narrative = _gemini_loa_narrative(item, recipient, terms, price_display)
    # Convert plain text paragraphs → HTML paragraphs
    narrative_html = "".join(
        f'<p style="font-size:13px;color:#333;line-height:1.85;margin:0 0 14px">{p.strip()}</p>'
        for p in narrative.split("\n\n") if p.strip()
    )

    r_title     = recipient.get("title", "")
    r_first     = r_name.split()[0] if r_name else "Sir/Madam"
    ins_label   = {"seller": "Covered by Seller", "buyer": "Buyer to Arrange", "shared": "All Risk — ICC(A)"}.get(terms.get("insurance","seller"), "As agreed")
    qty_label   = f"{int(float(terms.get('quantity') or 0)):,} Metric Tons" if terms.get("quantity") else "Subject to confirmation"
    inco_label  = f"{terms.get('incoterms','CIF')}{(' — ' + terms.get('port','')) if terms.get('port') else ''}"

    rows = [
        ("Reference No.", ref_num),
        ("Product",       item.get("name", mineral)),
        ("Quantity",      qty_label),
        ("Incoterms",     inco_label),
        ("Payment Terms", terms.get("payment", "Irrevocable LC at Sight")),
        ("Insurance",     ins_label),
        ("Origin",        ", ".join(item.get("origin_regions") or []) or "—"),
        ("Valid Until",   valid_until),
    ]
    rows_html = "".join(
        f'<tr style="background:{"#fafafa" if i%2==0 else "#fff"}">'
        f'<td style="font-size:12px;color:#888;padding:9px 12px 9px 0;border-bottom:1px solid #f0f0f0;width:36%">{k}</td>'
        f'<td style="font-size:12px;color:#222;font-weight:bold;padding:9px 0 9px 12px;border-bottom:1px solid #f0f0f0">{v}</td></tr>'
        for i, (k, v) in enumerate(rows)
    )
    notes_html = (
        f'<table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-left:3px solid #B8960C;background:#f9f9f9;margin-bottom:28px;">'
        f'<tr><td style="padding:14px 18px;font-size:12px;color:#555;line-height:1.7"><strong style="color:#333">Additional Notes:</strong><br/>{terms.get("notes","")}</td></tr></table>'
    ) if terms.get("notes") else ""
    source_html = f'<div style="font-size:10px;color:#a07800;margin-top:4px">{source_label}</div>' if source_label else ""

    email_html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"/></head>
<body style="margin:0;padding:0;background:#f0f0f0;font-family:Arial,Helvetica,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f0f0f0;padding:24px 0;">
<tr><td align="center">
<table width="600" cellpadding="0" cellspacing="0" border="0" style="background:#fff;border-radius:8px;overflow:hidden;">
  <tr><td style="background:#111;padding:28px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      <td>
        <div style="display:inline-block;background:#F5C842;border-radius:8px;width:40px;height:40px;text-align:center;line-height:40px;font-size:18px;font-weight:900;color:#000;vertical-align:middle;margin-right:10px">X</div>
        <span style="font-size:20px;font-weight:900;color:#F5C842;letter-spacing:3px;vertical-align:middle">XELTIS</span><br/>
        <span style="font-size:9px;color:#555;letter-spacing:2px;text-transform:uppercase;display:block;margin-top:3px;padding-left:50px">Mining Intelligence · Commodity Markets</span>
      </td>
      <td align="right" valign="top">
        <span style="display:inline-block;background:#F5C842;border-radius:4px;padding:4px 10px;font-size:8px;font-weight:bold;color:#000;letter-spacing:2px;text-transform:uppercase">LETTER OF AVAILABILITY</span>
      </td>
    </tr></table>
  </td></tr>
  <tr><td style="background:#B8960C;height:3px;font-size:0;">&nbsp;</td></tr>
  <tr><td style="padding:32px 36px;">
    <p style="font-size:14px;color:#333;margin:0 0 6px">Dear {r_first},</p>
    {narrative_html}
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#fffbe6;border:1.5px solid #B8960C;border-radius:6px;margin:24px 0;">
    <tr><td style="padding:18px 24px;">
      <table width="100%" cellpadding="0" cellspacing="0"><tr>
        <td valign="top">
          <div style="font-size:10px;color:#7a5c00;text-transform:uppercase;letter-spacing:1.5px;font-weight:bold;margin-bottom:4px">Indicative Unit Price</div>
          <div style="font-size:22px;font-weight:900;color:#7a5c00;line-height:1.2">{price_display}</div>
          {source_html}
        </td>
        <td align="right" valign="top">
          <div style="font-size:10px;color:#7a5c00;text-transform:uppercase;letter-spacing:1.5px;font-weight:bold;margin-bottom:4px">Commodity</div>
          <div style="font-size:20px;font-weight:900;color:#7a5c00">{mineral}</div>
          <div style="font-size:10px;color:#a07800;margin-top:2px">{item.get('category','Mineral')}</div>
        </td>
      </tr></table>
    </td></tr></table>
    <div style="font-size:10px;font-weight:bold;color:#B8960C;text-transform:uppercase;letter-spacing:2px;margin-bottom:8px;padding-bottom:6px;border-bottom:2px solid #B8960C">Key Commercial Terms</div>
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:28px;">{rows_html}</table>
    {notes_html}
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#111;border-radius:8px;margin-bottom:28px;">
    <tr><td style="padding:28px;text-align:center;">
      <div style="font-size:12px;color:#F5C842;font-weight:bold;letter-spacing:1.5px;text-transform:uppercase;margin-bottom:6px">Please Reply to This Email</div>
      <div style="font-size:12px;color:#888;margin-bottom:20px">Indicate your intention regarding this offer:</div>
      <table align="center" cellpadding="0" cellspacing="0"><tr>
        <td style="padding:0 8px"><div style="background:#16a34a;border-radius:6px;padding:11px 24px;"><span style="color:#fff;font-weight:bold;font-size:13px">✅ Good to Move</span></div></td>
        <td style="padding:0 8px"><div style="background:#dc2626;border-radius:6px;padding:11px 24px;"><span style="color:#fff;font-weight:bold;font-size:13px">❌ Not at this time</span></div></td>
      </tr></table>
      <div style="font-size:10px;color:#555;margin-top:16px">Simply reply with your choice — our team will follow up within 24 hours.</div>
    </td></tr></table>
    <p style="font-size:10px;color:#aaa;line-height:1.7;margin:0">This LOA constitutes a preliminary soft offer only and does not represent a legally binding contract. All terms are subject to final management approval and execution of a formal Sales &amp; Purchase Agreement. Prices are indicative market references as of the date of issue. Ref: <strong>{ref_num}</strong>.</p>
  </td></tr>
  {bc_row_html}
  <tr><td style="background:#0d0d0d;padding:18px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      <td><span style="font-size:13px;font-weight:900;color:#F5C842;letter-spacing:2px">XELTIS</span><span style="font-size:11px;color:#444"> · Mining Intelligence</span><br/><a href="mailto:contact@xeltis.org" style="color:#666;font-size:10px;text-decoration:none">contact@xeltis.org</a><span style="color:#333;font-size:10px;"> · www.xeltis.org</span></td>
      <td align="right"><span style="color:#333;font-size:10px;line-height:1.6">Ref: {ref_num}<br/>{date_str}<br/>CONFIDENTIAL</span></td>
    </tr></table>
  </td></tr>
</table>
</td></tr></table>
</body></html>"""

    return jsonify({"ok": True, "ref_num": ref_num, "email_html": email_html, "block_hash": stamp["hash"], "block_number": stamp["block_number"]})


@app.route("/api/marketplace/send-loa-email", methods=["POST"])
def send_loa_email():
    """Send LOA email via Resend API with CC to sapiens@xeltis.org."""
    data      = request.get_json(force=True)
    to_email  = (data.get("recipient_email") or "").strip()
    to_name   = (data.get("recipient_name") or "").strip()
    subject   = (data.get("subject") or "Letter of Availability — Xeltis").strip()
    html_body = data.get("html_body", "")
    ref_num   = data.get("ref_num", "")

    if not to_email:
        return jsonify({"ok": False, "error": "recipient_email is required"}), 400

    api_key  = os.environ.get("RESEND_API_KEY", "")
    from_addr = os.environ.get("RESEND_FROM_EMAIL", "Xeltis Intelligence <noreply@xeltis.org>")
    CC       = "sapiens@xeltis.org"

    if not api_key:
        return jsonify({"ok": False, "error": "RESEND_API_KEY not configured on server"}), 503

    try:
        import resend
        resend.api_key = api_key
        to_field = f"{to_name} <{to_email}>" if to_name else to_email
        resend.Emails.send({
            "from":     from_addr,
            "to":       [to_field],
            "cc":       [CC],
            "reply_to": CC,
            "subject":  subject,
            "html":     html_body,
        })
        logger.info(f"LOA email sent via Resend: {ref_num} → {to_email}")
        return jsonify({"ok": True, "ref": ref_num})
    except Exception as exc:
        logger.error(f"Resend LOA error: {exc}")
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.route("/api/marketplace/generate-coa", methods=["POST"])
def generate_coa():
    """Generate Certificate of Analysis email HTML using Groq."""
    data      = request.get_json(force=True)
    item      = data.get("item", {})
    recipient = data.get("recipient", {})
    loa_ref   = data.get("loa_ref", "")
    ref_num   = data.get("ref_num") or f"XLT-COA-{datetime.now().year}-{random.randint(100000, 999999)}"
    date_str  = datetime.now().strftime("%B %d, %Y")

    mineral      = item.get("mineral_type", "Commodity")
    product_name = item.get("name", mineral)
    specs        = item.get("specifications", {})
    certs        = item.get("certifications", [])
    verified_sup = [s.get("name", "") for s in (item.get("suppliers") or []) if s.get("verified")]
    origin       = ", ".join(item.get("origin_regions") or []) or "—"
    r_name       = recipient.get("name", "Sir/Madam")
    r_first      = r_name.split()[0] if r_name else "Sir/Madam"
    r_company    = recipient.get("company", "")

    # Blockchain stamp before HTML
    stamp       = _stamp_doc("COA_ISSUED", ref_num, {"mineral": mineral, "product": product_name, "recipient": r_name, "company": r_company, "loa_ref": loa_ref, "date": date_str})
    bc_row_html = _blockchain_html(stamp, "CoA")

    specs_str = "; ".join(f"{k}: {v}" for k, v in specs.items()) if specs else "Standard grade"
    certs_str = ", ".join(certs[:4]) if certs else "Independent inspection"
    sup_str   = ", ".join(verified_sup[:3]) if verified_sup else "certified origin suppliers"

    groq_prompt = (
        f"Write a professional Certificate of Analysis cover letter (3 concise paragraphs, no headers or bullets) "
        f"for {product_name} ({mineral}) being provided to {r_company} (attn: {r_first}). "
        f"Specifications: {specs_str}. Certifications: {certs_str}. Verified suppliers: {sup_str}. "
        f"Cover: (1) confirmation product meets all specs, (2) inspection methodology and certifying bodies, "
        f"(3) commitment to fresh analysis per shipment. Professional commodity trade tone. No formatting tokens."
    )
    narrative = ""
    try:
        from groq import Groq as _Groq
        groq_key = os.getenv("GROQ_API_KEY") or os.getenv("GROK_API_KEY_2")
        gc = _Groq(api_key=groq_key)
        res = gc.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": groq_prompt}],
            temperature=0.6, max_tokens=400,
        )
        narrative = res.choices[0].message.content.strip()
    except Exception as exc:
        logger.warning(f"Groq CoA narrative skipped: {exc}")
        narrative = (
            f"We confirm that {product_name} supplied to {r_company} meets all commercial and technical specifications "
            f"detailed herein. Our quality assurance programme is conducted in accordance with {certs_str} standards "
            f"to ensure the highest product integrity at point of origin.\n\n"
            f"All analytical parameters are determined by accredited independent inspection agencies using "
            f"internationally recognised methodologies. Sampling and analysis comply with applicable ISO standards "
            f"at the loading port prior to vessel nomination.\n\n"
            f"A fresh Certificate of Analysis will be issued for each shipment lot, co-signed by the independent "
            f"inspector at origin. We remain available for any technical clarification at your convenience."
        )

    narrative_html = "".join(
        f'<p style="font-size:13px;color:#333;line-height:1.85;margin:0 0 14px">{p.strip()}</p>'
        for p in narrative.split("\n\n") if p.strip()
    )

    # Specs table rows
    specs_rows = ""
    for i, (k, v) in enumerate(specs.items()):
        bg = "#fafafa" if i % 2 == 0 else "#fff"
        specs_rows += (
            f'<tr style="background:{bg}">'
            f'<td style="font-size:12px;color:#555;padding:9px 12px 9px 0;border-bottom:1px solid #f0f0f0;width:42%">{k}</td>'
            f'<td style="font-size:12px;color:#222;font-weight:bold;padding:9px 12px;border-bottom:1px solid #f0f0f0;width:32%;text-align:center">{v}</td>'
            f'<td style="font-size:12px;color:#16a34a;font-weight:bold;padding:9px 0 9px 12px;border-bottom:1px solid #f0f0f0;width:26%;text-align:center">&#10003; Meets Spec</td></tr>'
        )

    # Certification badges
    cert_badges = "".join(
        f'<span style="display:inline-block;background:#f3f0ff;color:#6d28d9;border:1px solid #c4b5fd;'
        f'border-radius:20px;padding:4px 12px;font-size:11px;font-weight:bold;margin:3px 4px 3px 0">{c}</span>'
        for c in certs
    )

    # HAZMAT note if any UN/MSDS codes in certifications
    hazmat_items = [c for c in certs if any(x in c for x in ("UN", "MSDS", "HAZMAT", "ADR", "IMDG"))]
    hazmat_html = ""
    if hazmat_items:
        hazmat_html = (
            f'<table width="100%" cellpadding="0" cellspacing="0" border="0" '
            f'style="background:#fff8f0;border-left:3px solid #ea8a00;margin:20px 0;">'
            f'<tr><td style="padding:14px 18px;">'
            f'<div style="font-size:10px;font-weight:bold;color:#ea8a00;text-transform:uppercase;letter-spacing:1.5px;margin-bottom:6px">'
            f'&#9888; Hazardous Materials / Transport</div>'
            f'<div style="font-size:12px;color:#555;line-height:1.7">{" &middot; ".join(hazmat_items)}</div>'
            f'<div style="font-size:11px;color:#888;margin-top:4px">Product must be handled, stored, and transported '
            f'in accordance with applicable IMDG/ADR/RID regulations. Full MSDS available on request.</div>'
            f'</td></tr></table>'
        )

    loa_ref_row = (
        f'<tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0;width:36%">LOA Reference</td>'
        f'<td style="font-size:12px;color:#222;font-weight:bold;padding:6px 0 6px 12px">{loa_ref}</td></tr>'
    ) if loa_ref else ""

    verified_sup_str = ", ".join(verified_sup) if verified_sup else "Certified origin suppliers on file"

    email_html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"/></head>
<body style="margin:0;padding:0;background:#f0f0f0;font-family:Arial,Helvetica,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f0f0f0;padding:24px 0;">
<tr><td align="center">
<table width="600" cellpadding="0" cellspacing="0" border="0" style="background:#fff;border-radius:8px;overflow:hidden;">
  <tr><td style="background:#111;padding:28px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      <td>
        <div style="display:inline-block;background:#F5C842;border-radius:8px;width:40px;height:40px;text-align:center;line-height:40px;font-size:18px;font-weight:900;color:#000;vertical-align:middle;margin-right:10px">X</div>
        <span style="font-size:20px;font-weight:900;color:#F5C842;letter-spacing:3px;vertical-align:middle">XELTIS</span><br/>
        <span style="font-size:9px;color:#555;letter-spacing:2px;text-transform:uppercase;display:block;margin-top:3px;padding-left:50px">Mining Intelligence &middot; Commodity Markets</span>
      </td>
      <td align="right" valign="top">
        <span style="display:inline-block;background:#16a34a;border-radius:4px;padding:4px 10px;font-size:8px;font-weight:bold;color:#fff;letter-spacing:2px;text-transform:uppercase">CERTIFICATE OF ANALYSIS</span>
      </td>
    </tr></table>
  </td></tr>
  <tr><td style="background:#16a34a;height:3px;font-size:0;">&nbsp;</td></tr>
  <tr><td style="padding:32px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f9f9f9;border:1px solid #eee;border-radius:6px;margin-bottom:24px;">
    <tr><td style="padding:16px 20px;">
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0;width:36%">CoA Reference</td><td style="font-size:12px;color:#222;font-weight:bold;padding:6px 0 6px 12px">{ref_num}</td></tr>
        {loa_ref_row}
        <tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0">Product</td><td style="font-size:12px;color:#222;font-weight:bold;padding:6px 0 6px 12px">{product_name}</td></tr>
        <tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0">Origin</td><td style="font-size:12px;color:#222;font-weight:bold;padding:6px 0 6px 12px">{origin}</td></tr>
        <tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0">Issued To</td><td style="font-size:12px;color:#222;font-weight:bold;padding:6px 0 6px 12px">{r_name}{(" &mdash; " + r_company) if r_company else ""}</td></tr>
        <tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0">Date of Issue</td><td style="font-size:12px;color:#222;font-weight:bold;padding:6px 0 6px 12px">{date_str}</td></tr>
      </table>
    </td></tr></table>
    <p style="font-size:14px;color:#333;margin:0 0 6px">Dear {r_first},</p>
    {narrative_html}
    <div style="font-size:10px;font-weight:bold;color:#15803d;text-transform:uppercase;letter-spacing:2px;margin:24px 0 10px;padding-bottom:6px;border-bottom:2px solid #16a34a">Analytical Results</div>
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:8px;">
      <tr style="background:#f0fdf4">
        <th style="font-size:10px;color:#15803d;font-weight:bold;text-transform:uppercase;letter-spacing:1px;padding:8px 12px 8px 0;text-align:left;border-bottom:2px solid #16a34a">Parameter</th>
        <th style="font-size:10px;color:#15803d;font-weight:bold;text-transform:uppercase;letter-spacing:1px;padding:8px 12px;text-align:center;border-bottom:2px solid #16a34a">Specification</th>
        <th style="font-size:10px;color:#15803d;font-weight:bold;text-transform:uppercase;letter-spacing:1px;padding:8px 0 8px 12px;text-align:center;border-bottom:2px solid #16a34a">Status</th>
      </tr>
      {specs_rows}
    </table>
    <p style="font-size:10px;color:#888;font-style:italic;margin:6px 0 20px">* Specifications as per verified supplier quality documentation. Final CoA with shipment lot values issued per vessel.</p>
    <div style="font-size:10px;font-weight:bold;color:#6d28d9;text-transform:uppercase;letter-spacing:2px;margin:20px 0 10px;padding-bottom:6px;border-bottom:2px solid #c4b5fd">Certifications &amp; Compliance</div>
    <div style="margin-bottom:20px">{cert_badges}</div>
    {hazmat_html}
    <div style="background:#f0fdf4;border:1px solid #bbf7d0;border-radius:6px;padding:14px 18px;margin-bottom:24px;">
      <div style="font-size:10px;font-weight:bold;color:#15803d;text-transform:uppercase;letter-spacing:1.5px;margin-bottom:8px">Verified Suppliers</div>
      <div style="font-size:12px;color:#333">{verified_sup_str}</div>
    </div>
    <p style="font-size:10px;color:#aaa;line-height:1.7;margin:0">This Certificate of Analysis is issued by Xeltis Intelligence as a market reference document. The final shipment CoA will be issued by an accredited independent inspection agency (SGS, Bureau Veritas, or equivalent) at origin and co-signed at loading port. This document does not constitute a legally binding guarantee of product composition. Ref: <strong>{ref_num}</strong>.</p>
  </td></tr>
  {bc_row_html}
  <tr><td style="background:#0d0d0d;padding:18px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      <td><span style="font-size:13px;font-weight:900;color:#F5C842;letter-spacing:2px">XELTIS</span><span style="font-size:11px;color:#444"> &middot; Mining Intelligence</span><br/><a href="mailto:contact@xeltis.org" style="color:#666;font-size:10px;text-decoration:none">contact@xeltis.org</a><span style="color:#333;font-size:10px;"> &middot; www.xeltis.org</span></td>
      <td align="right"><span style="color:#333;font-size:10px;line-height:1.6">Ref: {ref_num}<br/>{date_str}<br/>CONFIDENTIAL</span></td>
    </tr></table>
  </td></tr>
</table>
</td></tr></table>
</body></html>"""

    return jsonify({"ok": True, "ref_num": ref_num, "email_html": email_html, "block_hash": stamp["hash"], "block_number": stamp["block_number"]})


@app.route("/api/marketplace/supplier-contacts", methods=["POST"])
def supplier_contacts():
    """Return supplier contact registry for a given mineral (code-protected)."""
    data     = request.get_json(force=True)
    code     = (data.get("code") or "").strip()
    mineral  = (data.get("mineral") or "").strip()

    expected = os.environ.get("XELTIS_VERIFY_CODE", "XLTIS-VFY-2026")
    if code != expected:
        logger.warning(f"Supplier contacts: invalid code attempt for {mineral}")
        return jsonify({"ok": False, "error": "Invalid access code"}), 403

    contacts = SUPPLIER_CONTACTS.get(mineral, [])
    if not contacts:
        # Try partial match
        for k, v in SUPPLIER_CONTACTS.items():
            if mineral.lower() in k.lower() or k.lower() in mineral.lower():
                contacts = v
                break

    return jsonify({"ok": True, "mineral": mineral, "suppliers": contacts, "count": len(contacts)})


@app.route("/api/marketplace/send-supplier-verification", methods=["POST"])
def send_supplier_verification():
    """
    Send a professional supplier verification inquiry FROM sapiens@xeltis.org
    TO the supplier's email address. Groq writes the email body.
    """
    data            = request.get_json(force=True)
    supplier_name   = data.get("supplier_name", "")
    supplier_email  = data.get("supplier_email", "")
    contact_person  = data.get("contact_person", "Trading Desk")
    mineral         = data.get("mineral", "Commodity")
    item_name       = data.get("item_name", mineral)
    quantity        = data.get("quantity", "30,000 MT")
    incoterms       = data.get("incoterms", "CIF")
    destination     = data.get("destination", "buyer's port")
    specs           = data.get("specs", "")
    certifications  = data.get("certifications", "SGS / Saybolt CoA")
    ref_num         = data.get("ref_num") or f"XLT-VFY-{datetime.now().year}-{random.randint(100000, 999999)}"
    date_str        = datetime.now().strftime("%B %d, %Y")

    if not supplier_email:
        return jsonify({"ok": False, "error": "Supplier email is required"}), 400

    # AI-generated inquiry body
    groq_prompt = (
        f"Write a professional supplier inquiry email (3 short paragraphs, no subject line, no headers) "
        f"FROM Sapiens Ndatabaye, Director at Xeltis International Ltd, TO the trading desk at {supplier_name}. "
        f"Purpose: verify current availability and pricing for {item_name} ({mineral}), quantity {quantity}, "
        f"terms {incoterms} to {destination}. "
        f"Paragraphs: "
        f"(1) Brief introduction — Xeltis International Ltd is a verified commodity trading platform and we have "
        f"a confirmed buyer inquiry for {quantity} of {item_name}. We are contacting {supplier_name} as a known "
        f"verified producer to request a formal offer. "
        f"(2) Specific questions: (a) current availability of {quantity} {item_name}, "
        f"(b) FOB/CIF unit price in USD per MT, (c) loading port and earliest vessel nomination date, "
        f"(d) standard specifications and purity (grades available), "
        f"(e) required inspection: {certifications}. "
        f"(3) Professional close: request they respond to this email or contact us directly. "
        f"Mention Xeltis reference {ref_num}. Warm but professional commodity trading tone. No formatting tokens."
    )
    body_text = ""
    try:
        from groq import Groq as _Groq
        gc = _Groq(api_key=os.getenv("GROQ_API_KEY") or os.getenv("GROK_API_KEY_2"))
        res = gc.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": groq_prompt}],
            temperature=0.5, max_tokens=450,
        )
        body_text = res.choices[0].message.content.strip()
    except Exception as exc:
        logger.warning(f"Groq supplier verification skipped: {exc}")
        body_text = (
            f"Dear {contact_person},\n\n"
            f"My name is Sapiens Ndatabaye, Director of Xeltis International Ltd, a verified mineral intelligence "
            f"and commodity trading platform. We currently have a confirmed buyer inquiry for {quantity} of "
            f"{item_name} and are reaching out to {supplier_name} as a known verified producer to request "
            f"a formal offer.\n\n"
            f"We kindly request confirmation on the following: (a) current availability of {quantity} {item_name}, "
            f"(b) FOB/CIF unit price per MT in USD, (c) loading port and earliest vessel nomination date, "
            f"(d) standard product specifications and available grades, and (e) inspection requirements — "
            f"we require {certifications}. Delivery terms: {incoterms} to {destination}.\n\n"
            f"Please respond to this email at your earliest convenience. Our reference for this inquiry is "
            f"{ref_num}. We look forward to establishing a commercial relationship and are prepared to move "
            f"quickly upon receipt of your offer.\n\n"
            f"Best regards,\nSapiens Ndatabaye\nDirector, Xeltis International Ltd\n"
            f"sapiens@xeltis.org | www.xeltis.org"
        )

    # Build HTML email (clean plain-text style so it reaches trading desks)
    body_html_paras = "".join(
        f'<p style="margin:0 0 14px;font-size:14px;color:#1a1a1a;line-height:1.75">{p.strip()}</p>'
        for p in body_text.split("\n\n") if p.strip()
    )
    email_html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"/></head>
<body style="margin:0;padding:0;background:#f8f8f8;font-family:Arial,Helvetica,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f8f8f8;padding:24px 0;">
<tr><td align="center">
<table width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:6px;border:1px solid #e0e0e0;overflow:hidden;">
  <tr><td style="background:#0a0a0a;padding:20px 32px;">
    <span style="font-size:18px;font-weight:900;color:#F5C842;letter-spacing:3px">XELTIS</span>
    <span style="font-size:11px;color:#555;margin-left:10px;letter-spacing:1px">Mining Intelligence · Commodity Markets</span>
  </td></tr>
  <tr><td style="background:#F5C842;height:3px;font-size:0">&nbsp;</td></tr>
  <tr><td style="padding:28px 32px 8px">
    <table style="background:#f4f4f4;border:1px solid #e0e0e0;border-radius:4px;width:100%;margin-bottom:20px;">
    <tr><td style="padding:12px 16px">
      <table width="100%">
        <tr><td style="font-size:11px;color:#888;width:80px;padding:3px 0">From</td><td style="font-size:12px;color:#333;font-weight:bold">Sapiens Ndatabaye — Xeltis International Ltd &lt;sapiens@xeltis.org&gt;</td></tr>
        <tr><td style="font-size:11px;color:#888;padding:3px 0">To</td><td style="font-size:12px;color:#333">{contact_person} — {supplier_name} &lt;{supplier_email}&gt;</td></tr>
        <tr><td style="font-size:11px;color:#888;padding:3px 0">Re</td><td style="font-size:12px;color:#333;font-weight:bold">Supplier Availability Inquiry — {item_name} — {quantity} — Ref: {ref_num}</td></tr>
        <tr><td style="font-size:11px;color:#888;padding:3px 0">Date</td><td style="font-size:12px;color:#333">{date_str}</td></tr>
      </table>
    </td></tr></table>
    {body_html_paras}
    <table style="border-top:1px solid #e0e0e0;margin-top:20px;width:100%"><tr><td style="padding:16px 0 0">
      <p style="font-size:13px;color:#333;margin:0;font-weight:bold">Sapiens Ndatabaye</p>
      <p style="font-size:12px;color:#666;margin:2px 0">Director, Xeltis International Ltd</p>
      <p style="font-size:12px;color:#888;margin:2px 0">sapiens@xeltis.org &nbsp;|&nbsp; www.xeltis.org</p>
      <p style="font-size:11px;color:#aaa;margin:4px 0">Ref: {ref_num}</p>
    </td></tr></table>
  </td></tr>
  <tr><td style="background:#f4f4f4;padding:12px 32px;border-top:1px solid #e0e0e0">
    <p style="font-size:10px;color:#aaa;margin:0">This inquiry is sent on behalf of Xeltis International Ltd. All information is strictly confidential.</p>
  </td></tr>
</table>
</td></tr></table>
</body></html>"""

    # Send via Resend FROM sapiens@xeltis.org
    try:
        import resend as _resend
        _resend.api_key = os.environ.get("RESEND_API_KEY", "")
        subject = f"Supplier Availability Inquiry — {item_name} — {quantity} — Ref: {ref_num}"
        _resend.Emails.send({
            "from": "Sapiens Ndatabaye — Xeltis <sapiens@xeltis.org>",
            "to": [supplier_email],
            "reply_to": "sapiens@xeltis.org",
            "subject": subject,
            "html": email_html,
        })
        logger.info(f"Supplier verification sent to {supplier_email} ref {ref_num}")
        return jsonify({"ok": True, "ref_num": ref_num, "sent_to": supplier_email, "email_html": email_html})
    except Exception as exc:
        logger.error(f"Resend supplier verification failed: {exc}")
        return jsonify({"ok": False, "error": str(exc), "email_html": email_html}), 500


@app.route("/api/marketplace/send-bulk-outreach", methods=["POST"])
def send_bulk_outreach():
    """
    Send a bulk sourcing request FROM sapiens@xeltis.org to ALL suppliers for a mineral.
    One email per company. CC: sapiens@xeltis.org, sapiens@infinitefuturebank.org, abraham@xeltis.org.
    Groq writes each email personalized to the supplier (company name, region, capacity notes).
    """
    data            = request.get_json(force=True)
    mineral         = data.get("mineral", "")
    item_name       = data.get("item_name", mineral)
    quantity        = data.get("quantity", "50,000 MT")
    destination     = data.get("destination", "buyer's designated port")
    incoterms       = data.get("incoterms", "CIF")
    deadline        = data.get("deadline", "Q4 2026")
    payment_terms   = data.get("payment_terms", "Irrevocable LC at sight")
    min_purity      = data.get("min_purity", "")
    inspection      = data.get("inspection", "SGS / Saybolt CoA at load port")
    buyer_country   = data.get("buyer_country", "")
    custom_note     = data.get("custom_note", "")
    sender_name     = "Sapiens Ndatabaye"
    sender_title    = "Director, Xeltis International Ltd"
    date_str        = datetime.now().strftime("%B %d, %Y")
    batch_ref       = f"XLT-BULK-{datetime.now().year}-{random.randint(100000,999999)}"

    CC_ADDRESSES = ["sapiens@xeltis.org", "sapiens@infinitefuturebank.org", "abraham@xeltis.org"]

    suppliers = SUPPLIER_CONTACTS.get(mineral, [])
    if not suppliers:
        for k, v in SUPPLIER_CONTACTS.items():
            if mineral.lower() in k.lower() or k.lower() in mineral.lower():
                suppliers = v
                break

    if not suppliers:
        return jsonify({"ok": False, "error": f"No suppliers found for {mineral}"}), 404

    # Deduplicate by company name (keep first occurrence)
    seen = set()
    unique_suppliers = []
    for s in suppliers:
        key = s.get("name", "").lower().strip()
        if key and key not in seen:
            seen.add(key)
            unique_suppliers.append(s)

    resend_api_key = os.environ.get("RESEND_API_KEY", "")
    if not resend_api_key:
        return jsonify({"ok": False, "error": "RESEND_API_KEY not configured"}), 503

    results = []

    for s in unique_suppliers:
        supplier_name    = s.get("name", "")
        supplier_email   = s.get("email", "")
        contact_person   = s.get("contact_person", "Trading Desk")
        supplier_region  = s.get("region", "")
        supplier_notes   = s.get("notes", "")
        ref_num          = f"{batch_ref}-{supplier_name[:3].upper()}"

        if not supplier_email:
            results.append({"supplier": supplier_name, "ok": False, "error": "No email on file"})
            continue

        # ── Premium AI email generation ──────────────────────────────────────
        specs_line = f"Minimum purity: {min_purity}. " if min_purity else ""
        buyer_line = f"The consignee is based in {buyer_country}. " if buyer_country else ""
        custom_line = f"\nAdditional instruction from our director: {custom_note}" if custom_note else ""
        capacity_line = (f" Our records indicate {supplier_name} operates in {supplier_region}"
                         + (f" — {supplier_notes[:180]}..." if len(supplier_notes) > 30 else "") + ".")

        groq_prompt = (
            f"You are writing a formal commodity sourcing letter on behalf of Sapiens Ndatabaye, Director of "
            f"Xeltis International Ltd (www.xeltis.org), a verified international mineral intelligence and commodity "
            f"trading platform. Write a VERY PROFESSIONAL, complete, and compelling sourcing request email "
            f"addressed personally to the trading desk at {supplier_name} ({supplier_region}). "
            f"This is a REAL procurement inquiry — not spam. Xeltis has a confirmed buyer order and is now sourcing supply.\n\n"
            f"STRICT FORMAT: Write EXACTLY 4 paragraphs separated by blank lines. No subject line. No bullet lists. "
            f"No markdown. No headers. Pure flowing professional prose only.\n\n"
            f"PARAGRAPH 1 — INTRODUCTION & CREDIBILITY: Introduce Sapiens Ndatabaye and Xeltis International Ltd. "
            f"Briefly establish legitimacy: Xeltis is a verified AI-powered mineral trading and intelligence platform "
            f"operating globally, connecting verified producers with institutional buyers. State that we have a "
            f"CONFIRMED BUYER ORDER for {quantity} of {item_name} and we are now approaching {supplier_name} as a "
            f"priority verified source.{capacity_line}\n\n"
            f"PARAGRAPH 2 — EXACT REQUEST (full procurement details): "
            f"State precisely what we need: {quantity} of {item_name}, "
            f"delivery terms {incoterms} to {destination}, {buyer_line}"
            f"required delivery window {deadline}, payment terms {payment_terms}. "
            f"{specs_line}"
            f"Inspection/certification required: {inspection}. "
            f"Request the following from {supplier_name}: "
            f"(a) current confirmed availability for the stated quantity, "
            f"(b) unit price per MT in USD ({incoterms} basis), "
            f"(c) loading port and earliest vessel nomination date, "
            f"(d) product specification sheet and CoA for the available grade, "
            f"(e) any minimum order quantity constraints or alternative tonnage they can commit to.{custom_line}\n\n"
            f"PARAGRAPH 3 — XELTIS PROCESS & NEXT STEPS: Explain our process: upon receipt of their offer, "
            f"Xeltis will present it to the confirmed buyer within 48 hours. If accepted, we move to LOI/SPA "
            f"execution within 5 business days. We are prepared to issue an ICPO upon receipt of FCO. "
            f"Emphasize speed: our buyer is ready and this is time-sensitive. "
            f"Express genuine commercial interest in establishing a long-term supply relationship.\n\n"
            f"PARAGRAPH 4 — PROFESSIONAL CLOSE: Warm but assertive close. Request they reply to this email "
            f"directly at sapiens@xeltis.org or reach us by phone. Mention reference {ref_num}. "
            f"Sign off as Sapiens Ndatabaye, Director — Xeltis International Ltd, sapiens@xeltis.org.\n\n"
            f"Tone: senior commodity trading professional to senior commodity trading professional. "
            f"Warm, confident, precise, no filler phrases. Every sentence must add value. "
            f"This must read like the best sourcing email ever written."
        )

        body_text = ""
        try:
            from groq import Groq as _Groq
            gc = _Groq(api_key=os.getenv("GROQ_API_KEY") or os.getenv("GROK_API_KEY_2"))
            res_g = gc.chat.completions.create(
                model="llama-3.3-70b-versatile",
                messages=[{"role": "user", "content": groq_prompt}],
                temperature=0.45, max_tokens=700,
            )
            body_text = res_g.choices[0].message.content.strip()
        except Exception as exc:
            logger.warning(f"Groq bulk outreach skipped for {supplier_name}: {exc}")
            body_text = (
                f"Dear {contact_person},\n\n"
                f"My name is Sapiens Ndatabaye, Director of Xeltis International Ltd, a verified AI-powered "
                f"mineral intelligence and commodity trading platform. We currently hold a confirmed buyer order "
                f"for {quantity} of {item_name} and are approaching {supplier_name} as a priority verified "
                f"source of supply given your recognised standing in the {supplier_region} market.\n\n"
                f"We require the following: {quantity} of {item_name}, {incoterms} to {destination}, "
                f"delivery by {deadline}, payment terms {payment_terms}. {specs_line}"
                f"Inspection requirement: {inspection}. Please confirm: (a) availability for the stated "
                f"quantity, (b) unit price per MT (USD, {incoterms}), (c) loading port and earliest vessel "
                f"nomination, (d) product specification sheet and CoA, (e) any minimum order or "
                f"tonnage constraints. Reference: {ref_num}.\n\n"
                f"Upon receipt of your offer, Xeltis will present it to the buyer within 48 hours. If "
                f"accepted, we proceed to LOI/SPA within 5 business days and are ready to issue ICPO on "
                f"receipt of your FCO. This inquiry is time-sensitive — our buyer is fully committed.\n\n"
                f"Please reply directly to sapiens@xeltis.org at your earliest convenience. We look forward "
                f"to establishing a strong commercial relationship with {supplier_name}.\n\n"
                f"Best regards,\nSapiens Ndatabaye\nDirector, Xeltis International Ltd\n"
                f"sapiens@xeltis.org | www.xeltis.org | Ref: {ref_num}"
            )

        # ── Build premium HTML email ─────────────────────────────────────────
        body_html_paras = "".join(
            f'<p style="margin:0 0 16px;font-size:14px;color:#1a1a1a;line-height:1.8;font-family:Georgia,serif">{p.strip()}</p>'
            for p in body_text.split("\n\n") if p.strip()
        )
        verified_badge = (
            '<span style="display:inline-block;background:#e8f5e9;color:#2e7d32;font-size:10px;'
            'font-weight:bold;padding:2px 8px;border-radius:10px;margin-left:8px;vertical-align:middle">'
            '✓ VERIFIED SUPPLIER</span>'
        ) if s.get("verified") else ""

        email_html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Xeltis Sourcing Inquiry — {item_name}</title></head>
<body style="margin:0;padding:0;background:#f2f2f2;font-family:Arial,Helvetica,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f2f2f2;padding:32px 0;">
<tr><td align="center">
<table width="620" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;border:1px solid #d8d8d8;overflow:hidden;box-shadow:0 2px 12px rgba(0,0,0,0.08)">

  <!-- HEADER -->
  <tr><td style="background:#0a0a0a;padding:22px 36px;">
    <table width="100%"><tr>
      <td><span style="font-size:22px;font-weight:900;color:#F5C842;letter-spacing:4px;font-family:Arial,sans-serif">XELTIS</span>
        <span style="font-size:10px;color:#666;margin-left:12px;letter-spacing:1.5px;text-transform:uppercase">International Ltd · Commodity Markets</span>
      </td>
      <td align="right"><span style="font-size:10px;color:#444;background:#1a1a1a;padding:4px 10px;border-radius:3px;letter-spacing:1px">PRIORITY SOURCING INQUIRY</span></td>
    </tr></table>
  </td></tr>
  <tr><td style="background:linear-gradient(90deg,#F5C842,#e8a800);height:3px;font-size:0">&nbsp;</td></tr>

  <!-- EMAIL META TABLE -->
  <tr><td style="padding:28px 36px 0">
    <table style="background:#fafafa;border:1px solid #e8e8e8;border-radius:6px;width:100%;margin-bottom:28px;">
    <tr><td style="padding:16px 20px">
      <table width="100%" style="border-collapse:collapse">
        <tr>
          <td style="font-size:11px;color:#999;width:70px;padding:4px 0;font-weight:bold;text-transform:uppercase;vertical-align:top">From</td>
          <td style="font-size:13px;color:#1a1a1a;padding:4px 0;font-weight:bold">{sender_name} — {sender_title} &lt;sapiens@xeltis.org&gt;</td>
        </tr>
        <tr>
          <td style="font-size:11px;color:#999;padding:4px 0;font-weight:bold;text-transform:uppercase;vertical-align:top">To</td>
          <td style="font-size:13px;color:#1a1a1a;padding:4px 0">{contact_person} — {supplier_name}{verified_badge} &lt;{supplier_email}&gt;</td>
        </tr>
        <tr>
          <td style="font-size:11px;color:#999;padding:4px 0;font-weight:bold;text-transform:uppercase;vertical-align:top">CC</td>
          <td style="font-size:12px;color:#555;padding:4px 0">{', '.join(CC_ADDRESSES)}</td>
        </tr>
        <tr>
          <td style="font-size:11px;color:#999;padding:4px 0;font-weight:bold;text-transform:uppercase;vertical-align:top">Subject</td>
          <td style="font-size:13px;color:#1a1a1a;padding:4px 0;font-weight:bold">Sourcing Inquiry — {item_name} — {quantity} — {incoterms} — Ref: {ref_num}</td>
        </tr>
        <tr>
          <td style="font-size:11px;color:#999;padding:4px 0;font-weight:bold;text-transform:uppercase">Date</td>
          <td style="font-size:12px;color:#555;padding:4px 0">{date_str}</td>
        </tr>
      </table>
    </td></tr></table>

    <!-- BODY -->
    <div style="padding:0 4px">
      {body_html_paras}
    </div>

    <!-- PROCUREMENT BOX -->
    <table style="background:#f8f8f8;border:1px solid #e0e0e0;border-left:4px solid #F5C842;border-radius:4px;width:100%;margin:20px 0 24px">
    <tr><td style="padding:16px 20px">
      <p style="font-size:11px;font-weight:bold;color:#888;text-transform:uppercase;letter-spacing:1px;margin:0 0 10px">Procurement Summary</p>
      <table width="100%" style="border-collapse:collapse">
        <tr><td style="font-size:12px;color:#555;padding:3px 0;width:140px">Commodity</td><td style="font-size:12px;color:#1a1a1a;font-weight:bold;padding:3px 0">{item_name}</td></tr>
        <tr><td style="font-size:12px;color:#555;padding:3px 0">Quantity</td><td style="font-size:12px;color:#1a1a1a;font-weight:bold;padding:3px 0">{quantity}</td></tr>
        <tr><td style="font-size:12px;color:#555;padding:3px 0">Terms</td><td style="font-size:12px;color:#1a1a1a;font-weight:bold;padding:3px 0">{incoterms} — {destination}</td></tr>
        <tr><td style="font-size:12px;color:#555;padding:3px 0">Delivery</td><td style="font-size:12px;color:#1a1a1a;font-weight:bold;padding:3px 0">{deadline}</td></tr>
        <tr><td style="font-size:12px;color:#555;padding:3px 0">Payment</td><td style="font-size:12px;color:#1a1a1a;font-weight:bold;padding:3px 0">{payment_terms}</td></tr>
        {f'<tr><td style="font-size:12px;color:#555;padding:3px 0">Min. Purity</td><td style="font-size:12px;color:#1a1a1a;font-weight:bold;padding:3px 0">{min_purity}</td></tr>' if min_purity else ''}
        <tr><td style="font-size:12px;color:#555;padding:3px 0">Inspection</td><td style="font-size:12px;color:#1a1a1a;font-weight:bold;padding:3px 0">{inspection}</td></tr>
        <tr><td style="font-size:12px;color:#555;padding:3px 0">Reference</td><td style="font-size:12px;color:#F5C842;font-weight:bold;padding:3px 0">{ref_num}</td></tr>
      </table>
    </td></tr></table>

    <!-- SIGNATURE -->
    <table style="border-top:2px solid #F5C842;margin-top:4px;width:100%"><tr><td style="padding:20px 0 0">
      <p style="font-size:14px;color:#1a1a1a;margin:0;font-weight:bold">{sender_name}</p>
      <p style="font-size:12px;color:#444;margin:3px 0">{sender_title}</p>
      <p style="font-size:12px;color:#666;margin:2px 0">sapiens@xeltis.org &nbsp;·&nbsp; www.xeltis.org</p>
      <p style="font-size:11px;color:#999;margin:4px 0">Ref: {ref_num} &nbsp;·&nbsp; Batch: {batch_ref}</p>
    </td></tr></table>
  </td></tr>

  <!-- FOOTER -->
  <tr><td style="background:#f8f8f8;padding:14px 36px;border-top:1px solid #e0e0e0;margin-top:24px">
    <p style="font-size:10px;color:#aaa;margin:0;line-height:1.6">
      This sourcing inquiry is sent on behalf of Xeltis International Ltd. All information contained herein is strictly
      confidential and intended solely for the named recipient. Xeltis International Ltd is a verified mineral
      intelligence and commodity trading platform. To unsubscribe from future communications, reply with
      "Unsubscribe" in the subject line.
    </p>
  </td></tr>
</table>
</td></tr></table>
</body></html>"""

        # ── Send via Resend ──────────────────────────────────────────────────
        try:
            import resend as _resend
            _resend.api_key = resend_api_key
            subject = f"Sourcing Inquiry — {item_name} — {quantity} — {incoterms} — Ref: {ref_num}"
            _resend.Emails.send({
                "from": f"{sender_name} — Xeltis International Ltd <sapiens@xeltis.org>",
                "to": [supplier_email],
                "cc": CC_ADDRESSES,
                "reply_to": "sapiens@xeltis.org",
                "subject": subject,
                "html": email_html,
            })
            logger.info(f"Bulk outreach sent to {supplier_name} <{supplier_email}> ref {ref_num}")
            results.append({"supplier": supplier_name, "email": supplier_email, "ref_num": ref_num,
                            "ok": True, "email_html": email_html})
        except Exception as exc:
            logger.error(f"Bulk outreach failed for {supplier_name}: {exc}")
            results.append({"supplier": supplier_name, "email": supplier_email, "ref_num": ref_num,
                            "ok": False, "error": str(exc), "email_html": email_html})

    sent_count = sum(1 for r in results if r.get("ok"))
    preview_html = next((r.get("email_html") for r in results if r.get("ok")), None)
    return jsonify({
        "ok": sent_count > 0,
        "batch_ref": batch_ref,
        "sent": sent_count,
        "total": len(results),
        "results": results,
        "preview_html": preview_html,
    })


@app.route("/api/marketplace/generate-spc", methods=["POST"])
def generate_spc():
    """Generate Supplier Confirmation Letter (SPC) email HTML using Groq."""
    data            = request.get_json(force=True)
    item            = data.get("item", {})
    recipient       = data.get("recipient", {})
    confirmed_price = data.get("confirmed_price", "Price on Application")
    available_qty   = data.get("available_qty", "Subject to confirmation")
    loading_port    = data.get("loading_port", "As agreed")
    lead_time       = data.get("lead_time", "21–28 days from contract")
    ref_num         = data.get("ref_num") or f"XLT-SPC-{datetime.now().year}-{random.randint(100000, 999999)}"
    date_str        = datetime.now().strftime("%B %d, %Y")

    mineral   = item.get("mineral_type", "Commodity")
    r_name    = recipient.get("name", "Sir/Madam")
    r_first   = r_name.split()[0] if r_name else "Sir/Madam"
    r_company = recipient.get("company", "")
    origin    = ", ".join(item.get("origin_regions") or []) or "verified origin"

    # Blockchain stamp
    stamp       = _stamp_doc("SPC_ISSUED", ref_num, {"mineral": mineral, "recipient": r_name, "company": r_company, "confirmed_price": confirmed_price, "date": date_str})
    bc_row_html = _blockchain_html(stamp, "SPC")

    groq_prompt = (
        f"Write a professional Supplier Confirmation Letter (3 concise paragraphs, no headers or bullets) "
        f"from Xeltis International Ltd to {r_company} (attn: {r_first}). "
        f"Confirm that Xeltis has conducted due diligence and confirmed with a verified {mineral} producer "
        f"based in {origin} that the product is available at the specified commercial terms: "
        f"price {confirmed_price}, quantity {available_qty}, loading port {loading_port}, lead time {lead_time}. "
        f"Paragraphs: (1) purpose of letter and that supply has been verified with a certified producer, "
        f"(2) confirmed commercial terms and next steps, "
        f"(3) professional close inviting ICPO submission. Professional commodity trade tone. No formatting tokens."
    )
    narrative = ""
    try:
        from groq import Groq as _Groq
        groq_key = os.getenv("GROQ_API_KEY") or os.getenv("GROK_API_KEY_2")
        gc = _Groq(api_key=groq_key)
        res = gc.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": groq_prompt}],
            temperature=0.6, max_tokens=400,
        )
        narrative = res.choices[0].message.content.strip()
    except Exception as exc:
        logger.warning(f"Groq SPC narrative skipped: {exc}")
        narrative = (
            f"Following our due diligence process and direct engagement with our certified supply network, "
            f"Xeltis International Ltd is pleased to confirm that {mineral} is available for supply to {r_company} "
            f"on the terms outlined herein. Our verification process included direct contact with the producing facility "
            f"and confirmation of stock availability at the origin.\n\n"
            f"The confirmed commercial terms are as follows: price at {confirmed_price}, available quantity of {available_qty}, "
            f"loading port at {loading_port}, with an estimated lead time of {lead_time}. All material is subject to "
            f"independent inspection at origin by SGS or Bureau Veritas prior to shipment, with full chain-of-custody "
            f"documentation provided at each stage of the transaction.\n\n"
            f"We now invite {r_first} to submit your buyer's Irrevocable Corporate Purchase Order (ICPO) "
            f"to allow us to proceed to the issuance of our Full Corporate Offer (FCO). "
            f"Our team remains available at your convenience to address any further clarifications."
        )

    narrative_html = "".join(
        f'<p style="font-size:13px;color:#333;line-height:1.85;margin:0 0 14px">{p.strip()}</p>'
        for p in narrative.split("\n\n") if p.strip()
    )

    confirmed_rows = [
        ("Confirmed Price",    confirmed_price),
        ("Available Quantity", available_qty),
        ("Loading Port",       loading_port),
        ("Lead Time",          lead_time),
        ("Origin",             origin),
        ("Inspection",         "SGS / Bureau Veritas at origin"),
        ("Next Step",          "Awaiting your buyer's ICPO to proceed to FCO issuance"),
    ]
    confirmed_rows_html = "".join(
        f'<tr style="background:{"#fffbe6" if i%2==0 else "#fff"}">'
        f'<td style="font-size:12px;color:#7a5c00;padding:9px 12px 9px 0;border-bottom:1px solid #f0e8c0;width:36%">{k}</td>'
        f'<td style="font-size:12px;color:#222;font-weight:bold;padding:9px 0 9px 12px;border-bottom:1px solid #f0e8c0">{v}</td></tr>'
        for i, (k, v) in enumerate(confirmed_rows)
    )

    email_html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"/></head>
<body style="margin:0;padding:0;background:#f0f0f0;font-family:Arial,Helvetica,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f0f0f0;padding:24px 0;">
<tr><td align="center">
<table width="600" cellpadding="0" cellspacing="0" border="0" style="background:#fff;border-radius:8px;overflow:hidden;">
  <tr><td style="background:#111;padding:28px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      <td>
        <div style="display:inline-block;background:#F5C842;border-radius:8px;width:40px;height:40px;text-align:center;line-height:40px;font-size:18px;font-weight:900;color:#000;vertical-align:middle;margin-right:10px">X</div>
        <span style="font-size:20px;font-weight:900;color:#F5C842;letter-spacing:3px;vertical-align:middle">XELTIS</span><br/>
        <span style="font-size:9px;color:#555;letter-spacing:2px;text-transform:uppercase;display:block;margin-top:3px;padding-left:50px">Mining Intelligence &middot; Commodity Markets</span>
      </td>
      <td align="right" valign="top">
        <span style="display:inline-block;background:#B8960C;border-radius:4px;padding:4px 10px;font-size:8px;font-weight:bold;color:#fff;letter-spacing:2px;text-transform:uppercase">SUPPLIER CONFIRMATION</span>
      </td>
    </tr></table>
  </td></tr>
  <tr><td style="background:#B8960C;height:3px;font-size:0;">&nbsp;</td></tr>
  <tr><td style="padding:32px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f9f9f9;border:1px solid #eee;border-radius:6px;margin-bottom:24px;">
    <tr><td style="padding:16px 20px;">
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0;width:36%">SPC Reference</td><td style="font-size:12px;color:#222;font-weight:bold;padding:6px 0 6px 12px">{ref_num}</td></tr>
        <tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0">Product</td><td style="font-size:12px;color:#222;font-weight:bold;padding:6px 0 6px 12px">{item.get("name", mineral)}</td></tr>
        <tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0">Issued To</td><td style="font-size:12px;color:#222;font-weight:bold;padding:6px 0 6px 12px">{r_name}{(" &mdash; " + r_company) if r_company else ""}</td></tr>
        <tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0">Date of Issue</td><td style="font-size:12px;color:#222;font-weight:bold;padding:6px 0 6px 12px">{date_str}</td></tr>
      </table>
    </td></tr></table>
    <p style="font-size:14px;color:#333;margin:0 0 6px">Dear {r_first},</p>
    {narrative_html}
    <div style="font-size:10px;font-weight:bold;color:#B8960C;text-transform:uppercase;letter-spacing:2px;margin:24px 0 10px;padding-bottom:6px;border-bottom:2px solid #B8960C">Confirmed Terms</div>
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:24px;background:#fffdf5;border:1px solid #e8d890;border-radius:6px;">
      {confirmed_rows_html}
    </table>
    <p style="font-size:10px;color:#aaa;line-height:1.7;margin:0">This Supplier Confirmation Letter is issued by Xeltis International Ltd following direct verification with the producing facility. All terms remain subject to formal contract execution. This document is confidential and intended solely for the named recipient. Ref: <strong>{ref_num}</strong>.</p>
  </td></tr>
  {bc_row_html}
  <tr><td style="background:#0d0d0d;padding:18px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      <td><span style="font-size:13px;font-weight:900;color:#F5C842;letter-spacing:2px">XELTIS</span><span style="font-size:11px;color:#444"> &middot; Mining Intelligence</span><br/><a href="mailto:contact@xeltis.org" style="color:#666;font-size:10px;text-decoration:none">contact@xeltis.org</a><span style="color:#333;font-size:10px;"> &middot; www.xeltis.org</span></td>
      <td align="right"><span style="color:#333;font-size:10px;line-height:1.6">Ref: {ref_num}<br/>{date_str}<br/>CONFIDENTIAL</span></td>
    </tr></table>
  </td></tr>
</table>
</td></tr></table>
</body></html>"""

    return jsonify({"ok": True, "ref_num": ref_num, "email_html": email_html, "block_hash": stamp["hash"], "block_number": stamp["block_number"]})


@app.route("/api/marketplace/generate-icpo-request", methods=["POST"])
def generate_icpo_request():
    """Generate ICPO Request email HTML using Groq."""
    data      = request.get_json(force=True)
    item      = data.get("item", {})
    recipient = data.get("recipient", {})
    deadline  = data.get("deadline", "48 hours")
    ref_num   = data.get("ref_num") or f"XLT-ICPO-REQ-{datetime.now().year}-{random.randint(100000, 999999)}"
    date_str  = datetime.now().strftime("%B %d, %Y")

    mineral   = item.get("mineral_type", "Commodity")
    r_name    = recipient.get("name", "Sir/Madam")
    r_first   = r_name.split()[0] if r_name else "Sir/Madam"
    r_company = recipient.get("company", "")

    # Blockchain stamp
    stamp       = _stamp_doc("ICPO_REQUEST_ISSUED", ref_num, {"mineral": mineral, "recipient": r_name, "company": r_company, "deadline": deadline, "date": date_str})
    bc_row_html = _blockchain_html(stamp, "ICPO")

    groq_prompt = (
        f"Write a professional ICPO Request letter (3 concise paragraphs, no headers or bullets) "
        f"from Xeltis International Ltd to {r_company} (attn: {r_first}). "
        f"Request the buyer's Irrevocable Corporate Purchase Order (ICPO) to proceed to FCO stage for {mineral}. "
        f"Tone: firm but professional. Paragraphs: (1) explain purpose and that supply has been confirmed, "
        f"(2) explain why ICPO is required in international commodity trading (FCO issuance, bank verification, SPA), "
        f"(3) firm call to action — submit ICPO within {deadline} to proceed. No formatting tokens."
    )
    narrative = ""
    try:
        from groq import Groq as _Groq
        groq_key = os.getenv("GROQ_API_KEY") or os.getenv("GROK_API_KEY_2")
        gc = _Groq(api_key=groq_key)
        res = gc.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": groq_prompt}],
            temperature=0.6, max_tokens=400,
        )
        narrative = res.choices[0].message.content.strip()
    except Exception as exc:
        logger.warning(f"Groq ICPO narrative skipped: {exc}")
        narrative = (
            f"Further to our Supplier Confirmation Letter and the confirmed availability of {mineral} through our "
            f"verified supply network, Xeltis International Ltd hereby formally requests the submission of your buyer's "
            f"Irrevocable Corporate Purchase Order (ICPO) in order to proceed to the next stage of this transaction.\n\n"
            f"In accordance with standard international commodity trading procedures, the ICPO is a prerequisite for "
            f"the issuance of our Full Corporate Offer (FCO). The FCO constitutes a binding commercial offer and forms "
            f"the basis upon which both parties may execute a formal Sales and Purchase Agreement. Without a duly "
            f"executed ICPO bearing authorised signatory, we are unable to issue the FCO or engage our banking instruments.\n\n"
            f"We respectfully request that {r_first} arrange for your buyer to submit the required ICPO within "
            f"{deadline} of receipt of this communication. Failure to do so may result in the reallocation of the "
            f"confirmed supply. Please do not hesitate to contact us should you require a template or further guidance."
        )

    narrative_html = "".join(
        f'<p style="font-size:13px;color:#333;line-height:1.85;margin:0 0 14px">{p.strip()}</p>'
        for p in narrative.split("\n\n") if p.strip()
    )

    icpo_rows = [
        ("Buyer Company",         "Full legal name + registration number"),
        ("Authorized Signatory",  "Name + title + wet signature"),
        ("Quantity Required",     "MT/month + total contract quantity"),
        ("Destination Port",      "CIF / CFR — full port name"),
        ("Target Price Range",    "USD per MT (indicative)"),
        ("Intended Use",          "End use / sector"),
        ("Payment Instrument",    "LC / SBLC — issuing bank name"),
        ("Bank Coordinates",      "Bank name + address + SWIFT"),
    ]
    icpo_rows_html = "".join(
        f'<tr style="background:{"#eff6ff" if i%2==0 else "#fff"}">'
        f'<td style="font-size:12px;color:#1e40af;padding:9px 12px 9px 0;border-bottom:1px solid #dbeafe;width:42%">{k}</td>'
        f'<td style="font-size:12px;color:#444;padding:9px 0 9px 12px;border-bottom:1px solid #dbeafe">{v}</td></tr>'
        for i, (k, v) in enumerate(icpo_rows)
    )

    email_html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"/></head>
<body style="margin:0;padding:0;background:#f0f0f0;font-family:Arial,Helvetica,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f0f0f0;padding:24px 0;">
<tr><td align="center">
<table width="600" cellpadding="0" cellspacing="0" border="0" style="background:#fff;border-radius:8px;overflow:hidden;">
  <tr><td style="background:#111;padding:28px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      <td>
        <div style="display:inline-block;background:#F5C842;border-radius:8px;width:40px;height:40px;text-align:center;line-height:40px;font-size:18px;font-weight:900;color:#000;vertical-align:middle;margin-right:10px">X</div>
        <span style="font-size:20px;font-weight:900;color:#F5C842;letter-spacing:3px;vertical-align:middle">XELTIS</span><br/>
        <span style="font-size:9px;color:#555;letter-spacing:2px;text-transform:uppercase;display:block;margin-top:3px;padding-left:50px">Mining Intelligence &middot; Commodity Markets</span>
      </td>
      <td align="right" valign="top">
        <span style="display:inline-block;background:#3B82F6;border-radius:4px;padding:4px 10px;font-size:8px;font-weight:bold;color:#fff;letter-spacing:2px;text-transform:uppercase">ICPO REQUEST</span>
      </td>
    </tr></table>
  </td></tr>
  <tr><td style="background:#3B82F6;height:3px;font-size:0;">&nbsp;</td></tr>
  <tr><td style="padding:32px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f9f9f9;border:1px solid #eee;border-radius:6px;margin-bottom:24px;">
    <tr><td style="padding:16px 20px;">
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0;width:36%">ICPO Request Ref</td><td style="font-size:12px;color:#222;font-weight:bold;padding:6px 0 6px 12px">{ref_num}</td></tr>
        <tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0">Commodity</td><td style="font-size:12px;color:#222;font-weight:bold;padding:6px 0 6px 12px">{item.get("name", mineral)}</td></tr>
        <tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0">Requested From</td><td style="font-size:12px;color:#222;font-weight:bold;padding:6px 0 6px 12px">{r_name}{(" &mdash; " + r_company) if r_company else ""}</td></tr>
        <tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0">Date of Issue</td><td style="font-size:12px;color:#222;font-weight:bold;padding:6px 0 6px 12px">{date_str}</td></tr>
        <tr><td style="font-size:12px;color:#888;padding:6px 12px 6px 0">Deadline</td><td style="font-size:12px;color:#1d4ed8;font-weight:bold;padding:6px 0 6px 12px">Within {deadline} of receipt</td></tr>
      </table>
    </td></tr></table>
    <p style="font-size:14px;color:#333;margin:0 0 6px">Dear {r_first},</p>
    {narrative_html}
    <div style="font-size:10px;font-weight:bold;color:#3B82F6;text-transform:uppercase;letter-spacing:2px;margin:24px 0 10px;padding-bottom:6px;border-bottom:2px solid #3B82F6">Required ICPO Contents</div>
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:24px;background:#f8faff;border:1px solid #bfdbfe;border-radius:6px;">
      {icpo_rows_html}
    </table>
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#1e3a5f;border-radius:8px;margin-bottom:24px;">
    <tr><td style="padding:20px 24px;text-align:center;">
      <div style="font-size:12px;color:#93c5fd;font-weight:bold;letter-spacing:1.5px;text-transform:uppercase;margin-bottom:6px">Action Required</div>
      <div style="font-size:14px;color:#fff;font-weight:bold;">Please submit your buyer's ICPO within <span style="color:#F5C842">{deadline}</span> to proceed.</div>
      <div style="font-size:11px;color:#60a5fa;margin-top:8px">Reply to this email with the signed ICPO attached</div>
    </td></tr></table>
    <p style="font-size:10px;color:#aaa;line-height:1.7;margin:0">This ICPO Request is issued by Xeltis International Ltd as part of the standard international commodity trading procedure. The ICPO must be issued on official company letterhead, signed by an authorised representative, and submitted within the stated deadline. This document is confidential. Ref: <strong>{ref_num}</strong>.</p>
  </td></tr>
  {bc_row_html}
  <tr><td style="background:#0d0d0d;padding:18px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      <td><span style="font-size:13px;font-weight:900;color:#F5C842;letter-spacing:2px">XELTIS</span><span style="font-size:11px;color:#444"> &middot; Mining Intelligence</span><br/><a href="mailto:contact@xeltis.org" style="color:#666;font-size:10px;text-decoration:none">contact@xeltis.org</a><span style="color:#333;font-size:10px;"> &middot; www.xeltis.org</span></td>
      <td align="right"><span style="color:#333;font-size:10px;line-height:1.6">Ref: {ref_num}<br/>{date_str}<br/>CONFIDENTIAL</span></td>
    </tr></table>
  </td></tr>
</table>
</td></tr></table>
</body></html>"""

    return jsonify({"ok": True, "ref_num": ref_num, "email_html": email_html, "block_hash": stamp["hash"], "block_number": stamp["block_number"]})


@app.route("/api/marketplace/generate-fco", methods=["POST"])
def generate_fco():
    """Generate Full Corporate Offer (FCO) email HTML using Groq."""
    data            = request.get_json(force=True)
    item            = data.get("item", {})
    recipient       = data.get("recipient", {})
    unit_price      = data.get("unit_price", "Price on Application")
    total_quantity  = data.get("total_quantity", "Subject to ICPO")
    destination_port = data.get("destination_port", "CIF — As agreed")
    validity_days   = int(data.get("validity_days") or 7)
    payment_terms   = data.get("payment_terms", "Irrevocable LC at Sight")
    ref_num         = data.get("ref_num") or f"XLT-FCO-{datetime.now().year}-{random.randint(100000, 999999)}"
    date_str        = datetime.now().strftime("%B %d, %Y")
    expiry_date     = (datetime.now() + timedelta(days=validity_days)).strftime("%B %d, %Y")

    mineral   = item.get("mineral_type", "Commodity")
    r_name    = recipient.get("name", "Sir/Madam")
    r_first   = r_name.split()[0] if r_name else "Sir/Madam"
    r_company = recipient.get("company", "")
    origin    = ", ".join(item.get("origin_regions") or []) or "verified origin"

    # Blockchain stamp
    stamp       = _stamp_doc("FCO_ISSUED", ref_num, {"mineral": mineral, "recipient": r_name, "company": r_company, "unit_price": unit_price, "total_quantity": total_quantity, "date": date_str})
    bc_row_html = _blockchain_html(stamp, "FCO")

    groq_prompt = (
        f"Write a professional Full Corporate Offer (FCO) cover letter (3 concise paragraphs, no headers or bullets) "
        f"from Xeltis International Ltd to {r_company} (attn: {r_first}) for {mineral}. "
        f"This is a firm, binding offer valid until {expiry_date}. "
        f"Unit price: {unit_price}. Total quantity: {total_quantity}. Terms: {destination_port}, {payment_terms}. "
        f"Paragraphs: (1) state this is a firm binding FCO issued following receipt of ICPO, "
        f"(2) summarise key commercial terms and inspection (SGS/Saybolt at origin), "
        f"(3) urgency — offer expires {expiry_date}, instruct to countersign and return to proceed to SPA. "
        f"Professional commodity trade tone. No formatting tokens."
    )
    narrative = ""
    try:
        from groq import Groq as _Groq
        groq_key = os.getenv("GROQ_API_KEY") or os.getenv("GROK_API_KEY_2")
        gc = _Groq(api_key=groq_key)
        res = gc.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": groq_prompt}],
            temperature=0.6, max_tokens=400,
        )
        narrative = res.choices[0].message.content.strip()
    except Exception as exc:
        logger.warning(f"Groq FCO narrative skipped: {exc}")
        narrative = (
            f"Following receipt of your buyer's Irrevocable Corporate Purchase Order, Xeltis International Ltd "
            f"hereby issues this Full Corporate Offer (FCO) for {mineral} on behalf of our verified producing partner. "
            f"This FCO constitutes a firm and binding commercial offer, issued in good faith and subject to the terms and "
            f"conditions set forth herein. All representations made are duly authorised by Xeltis International Ltd.\n\n"
            f"The commercial terms are as follows: unit price at {unit_price} for a total quantity of {total_quantity}, "
            f"delivered on {destination_port} terms, with payment by {payment_terms}. "
            f"All shipments are subject to independent inspection by SGS or Saybolt at origin, with full quality "
            f"certificates, weight certificates, and phytosanitary documentation provided prior to vessel nomination.\n\n"
            f"This FCO expires on {expiry_date}. To proceed, please countersign this offer and return it to "
            f"Xeltis International Ltd, after which we shall issue the draft Sales and Purchase Agreement "
            f"for your legal review and execution. Time is of the essence — please act promptly to secure these terms."
        )

    narrative_html = "".join(
        f'<p style="font-size:13px;color:#e0c060;line-height:1.85;margin:0 0 14px">{p.strip()}</p>'
        for p in narrative.split("\n\n") if p.strip()
    )

    fco_rows = [
        ("Product",         item.get("name", mineral)),
        ("Unit Price",      unit_price),
        ("Total Quantity",  total_quantity),
        ("Incoterms / Port", destination_port),
        ("Payment",         payment_terms),
        ("Inspection",      "SGS / Saybolt at origin"),
        ("Validity",        f"Expires {expiry_date}"),
        ("Authorization",   "Duly authorised representative of Xeltis International Ltd"),
    ]
    fco_rows_html = ""
    for i, (k, v) in enumerate(fco_rows):
        bg = "#1a1a1a" if i % 2 == 0 else "#111"
        price_style = ' style="font-size:16px;color:#F5C842;font-weight:900"' if k == "Unit Price" else ' style="font-size:12px;color:#e0e0e0;font-weight:bold"'
        fco_rows_html += (
            f'<tr style="background:{bg}">'
            f'<td style="font-size:12px;color:#888;padding:10px 12px 10px 0;border-bottom:1px solid #2a2a2a;width:36%">{k}</td>'
            f'<td{price_style};padding:10px 0 10px 12px;border-bottom:1px solid #2a2a2a">{v}</td></tr>'
        )

    email_html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"/></head>
<body style="margin:0;padding:0;background:#111;font-family:Arial,Helvetica,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#111;padding:24px 0;">
<tr><td align="center">
<table width="600" cellpadding="0" cellspacing="0" border="0" style="background:#0a0a0a;border-radius:8px;overflow:hidden;border:1px solid #2a2a2a;">
  <tr><td style="background:#0a0a0a;padding:28px 36px;border-bottom:1px solid #1a1a1a;">
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      <td>
        <div style="display:inline-block;background:#F5C842;border-radius:8px;width:40px;height:40px;text-align:center;line-height:40px;font-size:18px;font-weight:900;color:#000;vertical-align:middle;margin-right:10px">X</div>
        <span style="font-size:20px;font-weight:900;color:#F5C842;letter-spacing:3px;vertical-align:middle">XELTIS</span><br/>
        <span style="font-size:9px;color:#555;letter-spacing:2px;text-transform:uppercase;display:block;margin-top:3px;padding-left:50px">Mining Intelligence &middot; Commodity Markets</span>
      </td>
      <td align="right" valign="top">
        <span style="display:inline-block;background:#F5C842;border-radius:4px;padding:4px 10px;font-size:8px;font-weight:bold;color:#000;letter-spacing:2px;text-transform:uppercase">FULL CORPORATE OFFER</span>
      </td>
    </tr></table>
  </td></tr>
  <tr><td style="background:#F5C842;height:3px;font-size:0;">&nbsp;</td></tr>
  <tr><td style="padding:32px 36px;background:#0a0a0a;">
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#141414;border:1px solid #2a2a2a;border-radius:6px;margin-bottom:24px;">
    <tr><td style="padding:16px 20px;">
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr><td style="font-size:12px;color:#666;padding:6px 12px 6px 0;width:36%">FCO Reference</td><td style="font-size:12px;color:#F5C842;font-weight:bold;padding:6px 0 6px 12px">{ref_num}</td></tr>
        <tr><td style="font-size:12px;color:#666;padding:6px 12px 6px 0">Commodity</td><td style="font-size:12px;color:#e0e0e0;font-weight:bold;padding:6px 0 6px 12px">{item.get("name", mineral)}</td></tr>
        <tr><td style="font-size:12px;color:#666;padding:6px 12px 6px 0">Issued To</td><td style="font-size:12px;color:#e0e0e0;font-weight:bold;padding:6px 0 6px 12px">{r_name}{(" &mdash; " + r_company) if r_company else ""}</td></tr>
        <tr><td style="font-size:12px;color:#666;padding:6px 12px 6px 0">Date of Issue</td><td style="font-size:12px;color:#e0e0e0;font-weight:bold;padding:6px 0 6px 12px">{date_str}</td></tr>
        <tr><td style="font-size:12px;color:#666;padding:6px 12px 6px 0">Offer Expires</td><td style="font-size:12px;color:#ef4444;font-weight:bold;padding:6px 0 6px 12px">{expiry_date}</td></tr>
      </table>
    </td></tr></table>
    <p style="font-size:14px;color:#aaa;margin:0 0 6px">Dear {r_first},</p>
    {narrative_html}
    <div style="font-size:10px;font-weight:bold;color:#F5C842;text-transform:uppercase;letter-spacing:2px;margin:24px 0 10px;padding-bottom:6px;border-bottom:2px solid #F5C842">Offer Terms</div>
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:24px;background:#111;border:1px solid #2a2a2a;border-radius:6px;">
      {fco_rows_html}
    </table>
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#1a0a00;border:1.5px solid #F5C842;border-radius:8px;margin-bottom:24px;">
    <tr><td style="padding:20px 24px;text-align:center;">
      <div style="font-size:10px;color:#a07800;text-transform:uppercase;letter-spacing:2px;font-weight:bold;margin-bottom:6px">Urgent — Binding Offer</div>
      <div style="font-size:14px;color:#F5C842;font-weight:bold;">This FCO expires on <span style="color:#ef4444">{expiry_date}</span>.</div>
      <div style="font-size:12px;color:#888;margin-top:8px">Please countersign and return to proceed to SPA.</div>
    </td></tr></table>
    <p style="font-size:10px;color:#555;line-height:1.7;margin:0">This Full Corporate Offer is issued by Xeltis International Ltd and constitutes a firm, binding commercial offer valid until the expiry date stated above. Countersignature by an authorised representative of the Buyer shall constitute acceptance of all terms herein. This document is strictly confidential. Ref: <strong style="color:#888">{ref_num}</strong>.</p>
  </td></tr>
  {bc_row_html}
  <tr><td style="background:#050505;padding:18px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      <td><span style="font-size:13px;font-weight:900;color:#F5C842;letter-spacing:2px">XELTIS</span><span style="font-size:11px;color:#333"> &middot; Mining Intelligence</span><br/><a href="mailto:contact@xeltis.org" style="color:#444;font-size:10px;text-decoration:none">contact@xeltis.org</a><span style="color:#222;font-size:10px;"> &middot; www.xeltis.org</span></td>
      <td align="right"><span style="color:#333;font-size:10px;line-height:1.6">Ref: {ref_num}<br/>{date_str}<br/>STRICTLY CONFIDENTIAL</span></td>
    </tr></table>
  </td></tr>
</table>
</td></tr></table>
</body></html>"""

    return jsonify({"ok": True, "ref_num": ref_num, "email_html": email_html, "block_hash": stamp["hash"], "block_number": stamp["block_number"]})


@app.route("/api/marketplace/generate-sco", methods=["POST"])
def generate_sco():
    """
    Generate Soft Corporate Offer (SCO) with explicit Xeltis commission breakdown.
    Shows: Supplier Base Price + Xeltis Commission % = Total Buyer Price.
    This goes to the broker/buyer BEFORE they send an ICPO.
    """
    data             = request.get_json(force=True)
    item             = data.get("item", {})
    recipient        = data.get("recipient", {})
    supplier_price   = float(data.get("supplier_price") or 0)
    commission_pct   = float(data.get("commission_pct") or 5)
    quantity         = data.get("quantity", "Subject to ICPO")
    incoterms        = data.get("incoterms", "CIF Rotterdam")
    validity_days    = int(data.get("validity_days") or 5)
    payment_terms    = data.get("payment_terms", "Irrevocable LC at Sight")
    lead_time        = data.get("lead_time", "21–28 days from contract execution")
    ref_num          = data.get("ref_num") or f"XLT-SCO-{datetime.now().year}-{random.randint(100000, 999999)}"
    date_str         = datetime.now().strftime("%B %d, %Y")
    expiry_date      = (datetime.now() + timedelta(days=validity_days)).strftime("%B %d, %Y")

    mineral   = item.get("mineral_type", "Commodity")
    unit      = item.get("unit", "MT")
    r_name    = recipient.get("name", "Sir/Madam")
    r_first   = r_name.split()[0] if r_name else "Sir/Madam"
    r_company = recipient.get("company", "")
    origin    = ", ".join(item.get("origin_regions") or []) or "Verified origin"

    # Commission calculations
    commission_per_unit = round(supplier_price * commission_pct / 100, 2)
    buyer_price         = round(supplier_price + commission_per_unit, 2)

    # Try to parse qty for total value
    try:
        qty_num = float(str(quantity).replace(",", "").split()[0])
        total_value = f"USD {qty_num * buyer_price:,.2f}"
    except Exception:
        total_value = "As per contract"

    price_fmt = lambda p: f"USD {p:,.2f} / {unit}" if p else "On application"

    # Blockchain stamp
    stamp       = _stamp_doc("SCO_ISSUED", ref_num, {
        "mineral": mineral, "recipient": r_name, "company": r_company,
        "supplier_price": supplier_price, "commission_pct": commission_pct,
        "buyer_price": buyer_price, "quantity": quantity, "date": date_str,
    })
    bc_row_html = _blockchain_html(stamp, "SCO")

    groq_prompt = (
        f"Write a professional Soft Corporate Offer (SCO) cover letter (3 short paragraphs, no headers or bullets) "
        f"from Xeltis International Ltd to {r_company or 'the buyer'} (attn: {r_first}) for {mineral}. "
        f"Xeltis acts as an authorised trading intermediary. The buyer price is {price_fmt(buyer_price)} ({incoterms}), "
        f"which includes a {commission_pct}% Xeltis service commission on top of the verified supplier base price. "
        f"Paragraphs: (1) introduce this SCO as a non-binding preliminary offer prior to receiving the buyer's ICPO, "
        f"(2) highlight that the price is fully transparent with commission disclosed, supply is confirmed from a verified "
        f"producing partner, and SGS/Saybolt inspection applies at origin, "
        f"(3) call to action — buyer should issue their ICPO to receive the binding FCO within 48h. "
        f"Offer expires {expiry_date}. Professional commodity trade tone. No formatting tokens."
    )
    narrative = ""
    try:
        from groq import Groq as _Groq
        groq_key = os.getenv("GROQ_API_KEY") or os.getenv("GROK_API_KEY_2")
        gc = _Groq(api_key=groq_key)
        res = gc.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": groq_prompt}],
            temperature=0.6, max_tokens=380,
        )
        narrative = res.choices[0].message.content.strip()
    except Exception as exc:
        logger.warning(f"Groq SCO narrative skipped: {exc}")
        narrative = (
            f"Xeltis International Ltd is pleased to present this Soft Corporate Offer (SCO) for {mineral} on behalf "
            f"of our verified producing partner. This is a non-binding preliminary offer issued ahead of receipt of the "
            f"buyer's Irrevocable Corporate Purchase Order (ICPO). All commercial terms stated herein are indicative and "
            f"shall be formalised in the binding Full Corporate Offer (FCO) issued within 48 hours of ICPO receipt.\n\n"
            f"In the interest of full transparency, the offer price of {price_fmt(buyer_price)} ({incoterms}) "
            f"is structured as follows: the verified supplier base price (FOB origin) plus a {commission_pct}% Xeltis "
            f"intermediary service commission, as detailed in the commission breakdown table below. "
            f"Supply availability has been confirmed with our producing partner. All shipments are subject to "
            f"independent quality and weight inspection by SGS or Saybolt at origin prior to vessel nomination.\n\n"
            f"To proceed, please issue your Irrevocable Corporate Purchase Order (ICPO) addressed to Xeltis International Ltd, "
            f"referencing this SCO number {ref_num}. Upon receipt of your ICPO, Xeltis shall issue the binding Full Corporate "
            f"Offer (FCO) within 48 working hours. This soft offer expires on {expiry_date}. "
            f"We look forward to a successful and transparent commercial relationship."
        )

    narrative_html = "".join(
        f'<p style="font-size:13px;color:#e0c060;line-height:1.85;margin:0 0 14px">{p.strip()}</p>'
        for p in narrative.split("\n\n") if p.strip()
    )

    # Commission breakdown table (the core value of this document)
    commission_rows = [
        ("Supplier Base Price (FOB origin)", price_fmt(supplier_price), "#e0e0e0", "normal"),
        (f"Xeltis Service Commission ({commission_pct}%)", f"+ {price_fmt(commission_per_unit)}", "#a0c0ff", "normal"),
        ("TOTAL OFFER PRICE (CIF Buyer)", price_fmt(buyer_price), "#F5C842", "bold"),
    ]
    commission_html = ""
    for label, val, color, weight in commission_rows:
        is_total = weight == "bold"
        bg = "#1a1200" if is_total else "#111"
        border = "#F5C842" if is_total else "#2a2a2a"
        commission_html += (
            f'<tr style="background:{bg};border-bottom:1px solid {border}">'
            f'<td style="font-size:{"13" if is_total else "12"}px;color:#888;padding:{"12" if is_total else "10"}px 12px;width:55%;{"font-weight:bold" if is_total else ""}">{label}</td>'
            f'<td style="font-size:{"15" if is_total else "13"}px;color:{color};font-weight:{"900" if is_total else "600"};padding:{"12" if is_total else "10"}px 12px;text-align:right">{val}</td>'
            f'</tr>'
        )

    # Terms table
    terms_rows = [
        ("Commodity",       item.get("name", mineral)),
        ("Quantity",        quantity),
        ("Origin",          origin),
        ("Incoterms / Port", incoterms),
        ("Payment Terms",   payment_terms),
        ("Inspection",      "SGS / Saybolt at origin — CoA, weight cert, SGS report"),
        ("Lead Time",       lead_time),
        ("Shipment",        "Bulk vessel Handysize/Supramax or ISO tank (where applicable)"),
        ("Validity",        f"Offer expires: {expiry_date}"),
    ]
    terms_html = ""
    for i, (k, v) in enumerate(terms_rows):
        bg = "#1a1a1a" if i % 2 == 0 else "#111"
        terms_html += (
            f'<tr style="background:{bg}">'
            f'<td style="font-size:11px;color:#888;padding:9px 12px 9px 0;border-bottom:1px solid #1e1e1e;width:38%">{k}</td>'
            f'<td style="font-size:12px;color:#e0e0e0;font-weight:600;padding:9px 0 9px 12px;border-bottom:1px solid #1e1e1e">{v}</td>'
            f'</tr>'
        )

    email_html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"/></head>
<body style="margin:0;padding:0;background:#111;font-family:Arial,Helvetica,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#111;padding:24px 0;">
<tr><td align="center">
<table width="620" cellpadding="0" cellspacing="0" border="0" style="background:#0a0a0a;border-radius:8px;overflow:hidden;border:1px solid #2a2a2a;">
  <!-- Header -->
  <tr><td style="background:#0a0a0a;padding:28px 36px;border-bottom:1px solid #1a1a1a;">
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      <td>
        <div style="display:inline-block;background:#F5C842;border-radius:8px;width:40px;height:40px;text-align:center;line-height:40px;font-size:18px;font-weight:900;color:#000;vertical-align:middle;margin-right:10px">X</div>
        <span style="font-size:20px;font-weight:900;color:#F5C842;letter-spacing:3px;vertical-align:middle">XELTIS</span><br/>
        <span style="font-size:9px;color:#555;letter-spacing:2px;text-transform:uppercase;display:block;margin-top:3px;padding-left:50px">Mining Intelligence &middot; Commodity Markets</span>
      </td>
      <td align="right" valign="top">
        <span style="display:inline-block;background:#1a1200;border:1.5px solid #F5C842;border-radius:4px;padding:5px 12px;font-size:8px;font-weight:bold;color:#F5C842;letter-spacing:2px;text-transform:uppercase">SOFT CORPORATE OFFER</span>
      </td>
    </tr></table>
  </td></tr>
  <tr><td style="background:#F5C842;height:3px;font-size:0;">&nbsp;</td></tr>

  <!-- Document meta -->
  <tr><td style="padding:24px 36px 0;background:#0a0a0a;">
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#141414;border:1px solid #2a2a2a;border-radius:6px;margin-bottom:20px;">
    <tr><td style="padding:14px 20px;">
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr><td style="font-size:11px;color:#666;padding:5px 12px 5px 0;width:38%">SCO Reference</td><td style="font-size:12px;color:#F5C842;font-weight:bold;padding:5px 0 5px 12px">{ref_num}</td></tr>
        <tr><td style="font-size:11px;color:#666;padding:5px 12px 5px 0">Commodity</td><td style="font-size:12px;color:#e0e0e0;font-weight:bold;padding:5px 0 5px 12px">{item.get("name", mineral)}</td></tr>
        <tr><td style="font-size:11px;color:#666;padding:5px 12px 5px 0">Issued To</td><td style="font-size:12px;color:#e0e0e0;font-weight:bold;padding:5px 0 5px 12px">{r_name}{(" &mdash; " + r_company) if r_company else ""}</td></tr>
        <tr><td style="font-size:11px;color:#666;padding:5px 12px 5px 0">Date</td><td style="font-size:12px;color:#e0e0e0;padding:5px 0 5px 12px">{date_str}</td></tr>
        <tr><td style="font-size:11px;color:#666;padding:5px 12px 5px 0">Expires</td><td style="font-size:12px;color:#ef4444;font-weight:bold;padding:5px 0 5px 12px">{expiry_date}</td></tr>
        <tr><td style="font-size:11px;color:#666;padding:5px 12px 5px 0">Total Contract Value</td><td style="font-size:12px;color:#F5C842;font-weight:bold;padding:5px 0 5px 12px">{total_value}</td></tr>
      </table>
    </td></tr></table>
  </td></tr>

  <!-- Narrative -->
  <tr><td style="padding:0 36px 20px;background:#0a0a0a;">
    <p style="font-size:14px;color:#aaa;margin:0 0 12px">Dear {r_first},</p>
    {narrative_html}
  </td></tr>

  <!-- Commission Breakdown (highlighted section) -->
  <tr><td style="padding:0 36px 20px;background:#0a0a0a;">
    <div style="font-size:10px;font-weight:bold;color:#F5C842;text-transform:uppercase;letter-spacing:2px;margin-bottom:10px;padding-bottom:6px;border-bottom:2px solid #F5C842">Price &amp; Commission Breakdown</div>
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#111;border:1.5px solid #2a2a2a;border-radius:6px;overflow:hidden;margin-bottom:8px;">
      {commission_html}
    </table>
    <p style="font-size:10px;color:#555;margin:6px 0 0">Commission of {commission_pct}% is Xeltis International Ltd's service fee for sourcing, verification, document handling, and trade facilitation. This fee is earned only upon deal completion.</p>
  </td></tr>

  <!-- Commercial Terms -->
  <tr><td style="padding:0 36px 24px;background:#0a0a0a;">
    <div style="font-size:10px;font-weight:bold;color:#F5C842;text-transform:uppercase;letter-spacing:2px;margin-bottom:10px;padding-bottom:6px;border-bottom:2px solid #F5C842">Commercial Terms</div>
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#111;border:1px solid #2a2a2a;border-radius:6px;overflow:hidden;margin-bottom:20px;">
      {terms_html}
    </table>

    <!-- Next step call-to-action -->
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#0d1a0d;border:1.5px solid #22c55e;border-radius:8px;margin-bottom:20px;">
    <tr><td style="padding:18px 22px">
      <div style="font-size:10px;color:#16a34a;text-transform:uppercase;letter-spacing:2px;font-weight:bold;margin-bottom:6px">&#9654; Next Step — Buyer</div>
      <div style="font-size:13px;color:#86efac;font-weight:bold;margin-bottom:4px">Issue your ICPO to receive the binding FCO within 48h</div>
      <div style="font-size:11px;color:#555;line-height:1.6">Address your Irrevocable Corporate Purchase Order to:<br/>
        <strong style="color:#888">Xeltis International Ltd</strong> &mdash; contact@xeltis.org<br/>
        Reference: <strong style="color:#F5C842">{ref_num}</strong>
      </div>
    </td></tr></table>

    <p style="font-size:10px;color:#444;line-height:1.7;margin:0">This Soft Corporate Offer is issued by Xeltis International Ltd in good faith on behalf of our verified producing partner and is subject to supplier confirmation and final contract execution. It is non-binding until countersigned by both parties as a Full Corporate Offer (FCO). This document is strictly confidential and intended solely for the named recipient. Ref: <strong style="color:#666">{ref_num}</strong>.</p>
  </td></tr>

  {bc_row_html}

  <!-- Footer -->
  <tr><td style="background:#050505;padding:18px 36px;">
    <table width="100%" cellpadding="0" cellspacing="0"><tr>
      <td><span style="font-size:13px;font-weight:900;color:#F5C842;letter-spacing:2px">XELTIS</span><span style="font-size:11px;color:#333"> &middot; Mining Intelligence</span><br/><a href="mailto:contact@xeltis.org" style="color:#444;font-size:10px;text-decoration:none">contact@xeltis.org</a><span style="color:#222;font-size:10px;"> &middot; www.xeltis.org</span></td>
      <td align="right"><span style="color:#333;font-size:10px;line-height:1.6">Ref: {ref_num}<br/>{date_str}<br/>STRICTLY CONFIDENTIAL</span></td>
    </tr></table>
  </td></tr>
</table>
</td></tr></table>
</body></html>"""

    return jsonify({
        "ok": True,
        "ref_num": ref_num,
        "email_html": email_html,
        "block_hash": stamp["hash"],
        "block_number": stamp["block_number"],
        "buyer_price": buyer_price,
        "commission_per_unit": commission_per_unit,
        "supplier_price": supplier_price,
    })


@app.route("/api/marketplace/stripe-webhook", methods=["POST"])
def stripe_webhook():
    """Stripe webhook endpoint for async payment events."""
    stripe = get_stripe()
    payload   = request.data
    sig_header = request.headers.get("Stripe-Signature", "")
    webhook_secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "")

    try:
        if webhook_secret:
            event = stripe.Webhook.construct_event(payload, sig_header, webhook_secret)
        else:
            event = stripe.Event.construct_from(json.loads(payload), stripe.api_key)

        if event["type"] == "payment_intent.succeeded":
            pi = event["data"]["object"]
            order_id = pi["metadata"].get("listing_id")  # use to look up order
            logger.info(f"PaymentIntent succeeded: {pi['id']}")

        elif event["type"] == "payment_intent.payment_failed":
            pi = event["data"]["object"]
            logger.warning(f"PaymentIntent failed: {pi['id']}")

        return jsonify({"received": True})
    except Exception as e:
        logger.error(f"Webhook error: {e}")
        return jsonify({"error": str(e)}), 400
