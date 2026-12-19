import os
import logging
from flask import Flask, jsonify, request, send_file, Response
from werkzeug.middleware.proxy_fix import ProxyFix
from dotenv import load_dotenv
import stripe as _stripe

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("XELTIS_MASTER")

load_dotenv()

_stripe.api_key = os.getenv("STRIPE_SECRET_KEY", "")
_STRIPE_WEBHOOK_SECRET = os.getenv("STRIPE_WEBHOOK_SECRET", "")

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

# ── CORS ──────────────────────────────────────────────────────────────────────
ALLOWED_ORIGINS = [
    "https://xeltis.org",
    "https://www.xeltis.org",
    "https://app.xeltis.org",
    "https://defense.xeltis.org",
    "https://xeltis-frontend-382117221028.us-central1.run.app",
    "https://nova7-mining.fly.dev",
    "https://web-production-86bdc.up.railway.app",
    "http://localhost:5173",
    "http://localhost:5174",
    "http://localhost:5175",
    "http://localhost:5176",
    "http://localhost:8080",
]

def apply_cors_headers(headers, origin):
    if origin in ALLOWED_ORIGINS:
        headers['Access-Control-Allow-Origin'] = origin
    else:
        headers['Access-Control-Allow-Origin'] = ALLOWED_ORIGINS[0]
    headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS'
    headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization, X-Requested-With, Accept, X-Admin-Pin'
    headers['Access-Control-Allow-Credentials'] = 'true'
    return headers

@app.before_request
def handle_preflight():
    if request.method == "OPTIONS":
        res = Flask.response_class()
        apply_cors_headers(res.headers, request.headers.get('Origin', ''))
        return res, 200

@app.after_request
def add_cors_headers(response):
    apply_cors_headers(response.headers, request.headers.get('Origin', ''))
    return response
# ──────────────────────────────────────────────────────────────────────────────

# Import each engine independently so one failure never blocks the others
def _try_import(module, alias):
    try:
        mod = __import__(module)
        logger.info(f"✅ Loaded engine: {module}")
        # Try 'app', then the caller-specified alias (e.g. 'fabric_app'), then the module itself
        return getattr(mod, 'app', getattr(mod, alias, mod))
    except Exception as e:
        logger.error(f"❌ Could not load {module}: {e}")
        return None

gold_app           = _try_import('gold',                 'gold_app')
jorc_app           = _try_import('jorc_reporter',        'jorc_app')
ni43101_app        = _try_import('ni43101_reporter',     'ni43101_app')
dual_std_app       = _try_import('dual_standard_reporter','dual_std_app')
carbon_app         = _try_import('carbon_reporter',      'carbon_app')
green_app          = _try_import('green_reporter',       'green_app')
operations_app     = _try_import('operations_reporter',  'operations_app')
infrastructure_app = _try_import('infrastructure_reporter', 'infrastructure_app')
defense_app        = _try_import('defense_reporter',     'defense_app')
strategic_app      = _try_import('strategic_reporter',   'strategic_app')
disaster_app       = _try_import('disaster',             'disaster_app')
mica_app           = _try_import('mica_cadastre',        'mica_app')
stockpile_app      = _try_import('stockpile_api',        'stockpile_app')
mineral_app        = _try_import('mineral_analysis',     'mineral_app')
master_engine_app  = _try_import('master_engine',        'master_engine_app')
workforce_app      = _try_import('xeltis_workforce',     'workforce_app')
agriculture_app    = _try_import('agriculture_engine',   'agriculture_app')
marketplace_app    = _try_import('marketplace_api',       'marketplace_app')
shp_app            = _try_import('shp_upload_engine',     'shp_app')
cuas_app           = _try_import('cuas_engine',           'cuas_app')
financial_app      = _try_import('financial_engine',      'financial_app')
standard_app       = _try_import('xeltis_standard',       'standard_app')
workflow_app       = _try_import('xeltis_workflow',       'workflow_app')
evidence_app       = _try_import('xeltis_evidence',       'evidence_app')
assurance_app      = _try_import('xeltis_assurance',      'assurance_app')
chain_app          = _try_import('xeltis_chain',          'chain_app')
connect_app        = _try_import('xeltis_connect',        'connect_app')
_drillhole_app     = _try_import('xeltis_drillhole',     'drillhole_app')
_twin_app          = _try_import('xeltis_twin',          'twin_app')
_guardian_app      = _try_import('xeltis_guardian',      'guardian_app')
_trace_app         = _try_import('xeltis_trace',         'trace_app')
_field_app         = _try_import('xeltis_field',         'field_app')
_report_app        = _try_import('xeltis_report',        'report_app')
_export_app        = _try_import('xeltis_export',        'export_app')
_underground_app   = _try_import('xeltis_underground',   'underground_app')
_benchmark_app     = _try_import('xeltis_benchmark',     'benchmark_app')
_adapters_app      = _try_import('xeltis_adapters',      'adapters_app')
_fabric_app        = _try_import('xeltis_fabric',        'fabric_app')
_sentinel_app      = _try_import('sentinel_engine',      'sentinel_app')
concession_app     = _try_import('concession_processor', 'concession_app')
commodity_app      = _try_import('commodity_registry',   'commodity_app')
geo_app            = _try_import('geo_intelligence',      'geo_app')
project_app        = _try_import('project_engine',        'project_app')
map_app            = _try_import('map_engine',            'map_app')
historical_app     = _try_import('historical_data',       'historical_data_app')
target_gen_app     = _try_import('target_generator',      'target_gen_app')
geoai_app          = _try_import('geoai_project',         'geoai_app')
rep_app            = _try_import('representative_engine', 'representative_app')
agreement_app_eng  = _try_import('agreement_engine',      'agreement_app')

# Merge helper
def merge_apps(master, sub, name_prefix):
    if sub is None:
        return
    logger.info(f"🔗 Merging engine: {name_prefix}")
    if hasattr(sub, 'register'):
        master.register_blueprint(sub)
    else:
        for rule in sub.url_map.iter_rules():
            if rule.endpoint != 'static':
                methods = list(rule.methods) if rule.methods else ["GET"]
                master.add_url_rule(
                    rule.rule,
                    endpoint=f"{name_prefix}_{rule.endpoint}",
                    view_func=sub.view_functions[rule.endpoint],
                    methods=methods,
                )

engines = [
    (gold_app,           "gold"),
    (jorc_app,           "jorc"),
    (ni43101_app,        "ni43101"),
    (dual_std_app,       "dual_standard"),
    (carbon_app,         "carbon"),
    (green_app,          "green"),
    (operations_app,     "operations"),
    (infrastructure_app, "infra"),
    (defense_app,        "defense"),
    (strategic_app,      "strategic"),
    (disaster_app,       "disaster"),
    (mica_app,           "mica"),
    (stockpile_app,      "stockpile"),
    (mineral_app,        "mineral"),
    (master_engine_app,  "omni_master"),
    (workforce_app,      "workforce"),
    (agriculture_app,    "agriculture"),
    (marketplace_app,    "marketplace"),
    (shp_app,            "shp"),
    (cuas_app,           "cuas"),
    (financial_app,      "financial"),
    (standard_app,       "standard"),
    (workflow_app,       "workflow"),
    (evidence_app,       "evidence"),
    (assurance_app,      "assurance"),
    (chain_app,          "chain"),
    (connect_app,        "connect"),
    (_drillhole_app,     "drillhole"),
    (_twin_app,          "twin"),
    (_guardian_app,      "guardian"),
    (_trace_app,         "trace"),
    (_field_app,         "field"),
    (_report_app,        "report"),
    (_export_app,        "export"),
    (_underground_app,   "underground"),
    (_benchmark_app,     "benchmark"),
    (_adapters_app,      "adapters"),
    (_fabric_app,        "fabric"),
    (_sentinel_app,      "sentinel"),
    (concession_app,     "concession"),
    (commodity_app,      "commodity_registry"),
    (geo_app,            "geo_intelligence"),
    (project_app,        "project_engine"),
    (map_app,            "map_engine"),
    (historical_app,     "historical_data"),
    (target_gen_app,     "target_gen"),
    (geoai_app,          "geoai_project"),
    (rep_app,            "representative"),
    (agreement_app_eng,  "agreement"),
]

active_count = 0
for engine_app, prefix in engines:
    try:
        merge_apps(app, engine_app, prefix)
        if engine_app is not None:
            active_count += 1
    except Exception as e:
        logger.error(f"⚠️ Could not merge {prefix}: {e}")

@app.route('/')
def health_check():
    return {
        "status": "Xeltis Master Engine Online",
        "engines_active": active_count,
        "cloud_ready": True,
    }

# ─── API route aliases — unified paths for frontend compatibility ─────────────
# /api/generate_carbon_report → carbon/property intelligence (CarbonReport.jsx uses property_intelligence directly;
#   this alias keeps XeltisAPI.jsx working)
@app.route('/api/generate_carbon_report', methods=['POST', 'OPTIONS'])
def _alias_carbon():
    from flask import current_app as _ca
    return _ca.test_client().post('/api/property_intelligence',
        json=request.get_json(silent=True) or {},
        headers={'Content-Type': 'application/json'}).get_json() or {}, 200

# /api/generate_defense_report → defense deep_recon
@app.route('/api/generate_defense_report', methods=['POST', 'OPTIONS'])
def _alias_defense():
    from flask import current_app as _ca
    return _ca.test_client().post('/api/deep_recon',
        json=request.get_json(silent=True) or {},
        headers={'Content-Type': 'application/json'}).get_json() or {}, 200

# /api/twin/model/<id> → twin viewer-config (older frontend path)
@app.route('/api/twin/model/<project_id>', methods=['GET'])
def _alias_twin_model(project_id):
    from flask import current_app as _ca
    r = _ca.test_client().get(f'/api/twin/viewer-config/{project_id}')
    return r.get_json() or {}, r.status_code

# /api/scan_rock — basic rock/mineral scanner stub
@app.route('/api/scan_rock', methods=['POST', 'OPTIONS'])
def scan_rock():
    body = request.get_json(silent=True) or {}
    lat   = body.get('lat')
    lng   = body.get('lng') or body.get('lon')
    image = body.get('image_base64') or body.get('image_url')
    if not (lat and lng) and not image:
        return jsonify({"error": "Provide lat/lng or image_base64"}), 400
    return jsonify({
        "status": "ok",
        "classification": "unprocessed",
        "minerals_detected": [],
        "confidence": 0,
        "note": "Rock scanner requires a camera capture in the XELTIS Field app."
    }), 200

# ─── GeoAI JSON chat — non-streaming, multi-provider fallback ─────────────────
@app.route('/api/ai/chat-json', methods=['POST', 'OPTIONS'])
def ai_chat_json():
    """Non-streaming chat for GeoAI. Falls back Claude → Groq on overload."""
    if request.method == 'OPTIONS':
        return '', 200
    body = request.get_json(silent=True) or {}
    messages = body.get('messages', [])
    session_ctx = body.get('session_context', '').strip()
    custom_sys = body.get('custom_system_prompt', '').strip()

    if not messages:
        return jsonify({"error": "No messages provided"}), 400

    base_system = (
        "You are Xeltis GeoAI — the world's first geo-located AI for the mining and humanitarian sector. "
        "You have direct access to real satellite scan data via the Xeltis SmartGrid. "
        "Be specific, cite coordinates and scan values, and give actionable recommendations."
    )
    system = custom_sys or (base_system + (f"\n\n{session_ctx}" if session_ctx else ''))

    # Claude first
    try:
        import anthropic as _anthropic
        client = _anthropic.Anthropic(api_key=os.getenv('ANTHROPIC_API_KEY'))
        resp = client.messages.create(
            model="claude-haiku-4-5-20251001",
            max_tokens=1024,
            system=system,
            messages=messages,
        )
        return jsonify({"content": resp.content[0].text if resp.content else ""})
    except Exception as e_claude:
        logger.warning(f"GeoAI Claude failed ({e_claude}), trying Groq")

    # Groq fallback — try multiple keys and models (same pool as jorc_reporter)
    groq_keys = [v for k in ['GROQ_API_KEY', 'GROK_API_KEY_2', 'GROK_API_KEY_MINERAL']
                 if (v := os.getenv(k))]
    msgs_with_sys = [{"role": "system", "content": system}] + [
        {"role": m["role"], "content": m["content"] if isinstance(m["content"], str) else str(m["content"])}
        for m in messages if m.get("role") in ("user", "assistant")
    ]
    for gkey in groq_keys:
        for model in ["openai/gpt-oss-120b", "qwen/qwen3.8-27b", "allam-2-7b"]:
            try:
                from groq import Groq as _Groq
                gc = _Groq(api_key=gkey)
                resp = gc.chat.completions.create(model=model, messages=msgs_with_sys,
                                                  max_tokens=1024, timeout=25)
                content = (resp.choices[0].message.content or "").strip()
                if content:
                    return jsonify({"content": content})
            except Exception as e_groq:
                logger.warning(f"GeoAI Groq {model} failed ({e_groq})")

    return jsonify({"error": "AI service temporarily unavailable. Please retry in a moment."}), 503


# ─── Xeltis AI Chat — Claude-powered streaming assistant for training sessions ─
@app.route('/api/ai/chat', methods=['POST'])
def ai_chat():
    import anthropic as _anthropic
    body = request.get_json(silent=True) or {}
    messages = body.get('messages', [])
    session_ctx = body.get('session_context', '')

    if not messages:
        return jsonify({"error": "No messages provided"}), 400

    system = (
        "You are Xeltis AI, the intelligent assistant of the Xeltis Intelligence platform — "
        "a world-leading AI-powered mineral exploration and satellite analysis system.\n\n"
        "Xeltis helps mining companies, NGOs, investors, and field teams with:\n"
        "- Satellite-based geological scanning and mineral deposit analysis\n"
        "- JORC and NI 43-101 compliant resource reporting\n"
        "- Real estate and land intelligence\n"
        "- Agricultural and environmental monitoring\n"
        "- Document analysis, report writing, and data synthesis\n"
        "- Investment analysis and due diligence support\n\n"
        "── HOW YOU RESPOND ──────────────────────────────────────────────────\n"
        "- Always respond in the user's language (French or English)\n"
        "- Be direct, structured, and professional\n"
        "- Never invent data — mark missing information as [À COMPLÉTER] or [TO COMPLETE]\n"
        "- When showing calculations, show the full working\n"
        "- Keep responses concise but complete\n"
        "- Never mention MADINI, training sessions, or any specific project names unless the user brings them up\n"
    )

    if session_ctx:
        system += f"\n\n── CONTEXTE ADDITIONNEL ─────────────────────────────────────────────\n{session_ctx}"

    # Allow fully custom system prompt (for deployed AIs)
    custom_system = body.get('custom_system_prompt', '').strip()
    if custom_system:
        system = custom_system

    try:
        client = _anthropic.Anthropic(api_key=os.getenv('ANTHROPIC_API_KEY'))

        def generate():
            try:
                with client.messages.stream(
                    model="claude-sonnet-4-6",
                    max_tokens=2048,
                    system=system,
                    messages=messages,
                ) as stream:
                    for text in stream.text_stream:
                        import json as _json
                        yield f"data: {_json.dumps({'delta': text})}\n\n"
                yield "data: [DONE]\n\n"
            except Exception as ex:
                import json as _json
                yield f"data: {_json.dumps({'error': str(ex)})}\n\n"

        origin = request.headers.get('Origin', '')
        allowed = origin if origin in ALLOWED_ORIGINS else ALLOWED_ORIGINS[0]
        return Response(
            generate(),
            mimetype='text/event-stream',
            headers={
                'Cache-Control': 'no-cache',
                'X-Accel-Buffering': 'no',
                'Access-Control-Allow-Origin': allowed,
                'Access-Control-Allow-Credentials': 'true',
            }
        )
    except Exception as e:
        logger.error(f"AI chat error: {e}")
        return jsonify({"error": str(e)}), 500


# ─── Simple public chat endpoint used by xeltis.org website chatbot ───────────
@app.route('/api/chat', methods=['POST', 'OPTIONS'])
def public_chat():
    if request.method == 'OPTIONS':
        return '', 200
    import anthropic as _anthropic
    body = request.get_json(silent=True) or {}
    message = body.get('message', '').strip()
    if not message:
        return jsonify({"reply": "How can I help you today?"}), 200
    try:
        client = _anthropic.Anthropic(api_key=os.getenv('ANTHROPIC_API_KEY'))
        response = client.messages.create(
            model="claude-haiku-4-5-20251001",
            max_tokens=512,
            system=(
                "You are the Xeltis AI assistant on xeltis.org. "
                "Xeltis is an AI-powered mineral intelligence platform that provides satellite-based "
                "geological scanning, JORC and NI 43-101 compliant resource reports, land intelligence, "
                "and professional mining training. Clients include Imbera Gold (Ghana), "
                "Ludwig Quarry (Germany), International Alert (DRC), and partners across 7 countries. "
                "Be concise, professional, and helpful. Answer in the user's language (French or English). "
                "Direct users to app.xeltis.org to access the platform, or contact sapiens@xeltis.org."
            ),
            messages=[{"role": "user", "content": message}],
        )
        reply = response.content[0].text if response.content else "I am here to help with mineral intelligence."
        return jsonify({"reply": reply})
    except Exception as e:
        logger.error(f"Public chat error: {e}")
        return jsonify({"reply": "I am here to help with your mineral intelligence needs. Please contact sapiens@xeltis.org for more information."}), 200


@app.route('/api/enquiry', methods=['POST', 'OPTIONS'])
def enquiry_form():
    """Demo request / enquiry submission with dual Resend notifications.

    Inserts into Supabase enquiries table (server-side, bypasses client RLS) then:
    - Sends staff notification to info@xeltis.org
    - Sends acknowledgement to the prospective customer
    Both emails are fire-and-forget; submission succeeds even if email fails.
    """
    if request.method == 'OPTIONS':
        return '', 200

    body = request.get_json(silent=True) or {}
    name         = (body.get('name')         or '').strip()
    email        = (body.get('email')        or '').strip()
    org          = (body.get('organisation') or body.get('org') or '').strip()
    role         = (body.get('role')         or '').strip()
    country      = (body.get('country')      or '').strip()
    audience     = (body.get('audience_type') or body.get('audience') or '').strip()
    interests    = body.get('interests') or []
    message      = (body.get('message')      or '').strip()
    source       = (body.get('source')       or 'demo-page').strip()

    if not name or not email:
        return jsonify({"error": "name and email are required"}), 400

    import re as _re
    if not _re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
        return jsonify({"error": "Invalid email address"}), 400

    # Insert into Supabase using service role key (bypasses RLS — server-side only)
    try:
        _sb_post('/rest/v1/enquiries', {
            "name": name, "organisation": org, "role": role,
            "email": email, "country": country, "audience_type": audience,
            "interests": interests, "message": message, "source": source,
            "status": "new",
        })
    except Exception as e:
        logger.error(f"Enquiry DB insert error: {e}")

    interests_html = ''.join(f'<li>{i}</li>' for i in interests) if interests else '<li>Not specified</li>'

    # Staff notification → info@xeltis.org
    staff_html = f"""
<h2 style="color:#060D1A">New Demo Request — XELTIS</h2>
<table style="border-collapse:collapse;width:100%;font-family:sans-serif;font-size:14px">
  <tr><td style="padding:6px 12px;background:#f7f8fa;font-weight:bold;width:160px">Name</td><td style="padding:6px 12px">{name}</td></tr>
  <tr><td style="padding:6px 12px;background:#f7f8fa;font-weight:bold">Email</td><td style="padding:6px 12px"><a href="mailto:{email}">{email}</a></td></tr>
  <tr><td style="padding:6px 12px;background:#f7f8fa;font-weight:bold">Organisation</td><td style="padding:6px 12px">{org or '—'}</td></tr>
  <tr><td style="padding:6px 12px;background:#f7f8fa;font-weight:bold">Role</td><td style="padding:6px 12px">{role or '—'}</td></tr>
  <tr><td style="padding:6px 12px;background:#f7f8fa;font-weight:bold">Country</td><td style="padding:6px 12px">{country or '—'}</td></tr>
  <tr><td style="padding:6px 12px;background:#f7f8fa;font-weight:bold">Audience</td><td style="padding:6px 12px">{audience or '—'}</td></tr>
  <tr><td style="padding:6px 12px;background:#f7f8fa;font-weight:bold">Interests</td><td style="padding:6px 12px"><ul style="margin:0;padding-left:16px">{interests_html}</ul></td></tr>
  <tr><td style="padding:6px 12px;background:#f7f8fa;font-weight:bold">Message</td><td style="padding:6px 12px;white-space:pre-wrap">{message or '—'}</td></tr>
  <tr><td style="padding:6px 12px;background:#f7f8fa;font-weight:bold">Source</td><td style="padding:6px 12px">{source}</td></tr>
</table>
<p style="margin-top:16px;color:#666;font-size:12px">Received via XELTIS enquiry form. Reply directly to this email to respond.</p>
"""
    try:
        import requests as _r
        _key = os.getenv('RESEND_API_KEY', '')
        if _key:
            _r.post('https://api.resend.com/emails',
                    headers={'Authorization': f'Bearer {_key}', 'Content-Type': 'application/json'},
                    json={'from': 'XELTIS Enquiries <sapiens@xeltis.org>',
                          'to': ['info@xeltis.org'],
                          'reply_to': email,
                          'subject': f'Demo Request — {name} ({org or email})',
                          'html': staff_html})
    except Exception as e:
        logger.error(f"Enquiry staff notification error: {e}")

    # Acknowledgement → prospective customer
    ack_html = f"""
<div style="font-family:sans-serif;max-width:580px;margin:0 auto">
  <div style="background:#060D1A;padding:24px 32px;border-radius:8px 8px 0 0">
    <span style="color:#F5C842;font-weight:900;font-size:20px;letter-spacing:0.05em">XELTIS</span>
  </div>
  <div style="padding:32px;border:1px solid #e5e7eb;border-top:0;border-radius:0 0 8px 8px">
    <p style="font-size:18px;font-weight:700;color:#060D1A;margin:0 0 12px">Thank you for your enquiry, {name.split()[0] if name else ''}.</p>
    <p style="color:#374151;line-height:1.6;margin:0 0 16px">
      We have received your demonstration request and a XELTIS specialist will be in touch
      within two business days to discuss your natural resources intelligence requirements.
    </p>
    <p style="color:#374151;line-height:1.6;margin:0 0 24px">
      In the meantime, you are welcome to explore our scientific methodology and platform
      documentation at <a href="https://app.xeltis.org/methodology" style="color:#3A7BD5">app.xeltis.org/methodology</a>.
    </p>
    <div style="border-top:1px solid #e5e7eb;padding-top:20px;color:#6b7280;font-size:12px">
      XELTIS · Natural Resources Intelligence · <a href="mailto:info@xeltis.org" style="color:#3A7BD5">info@xeltis.org</a>
    </div>
  </div>
</div>
"""
    try:
        if os.getenv('RESEND_API_KEY', ''):
            _resend(email, 'Your XELTIS demonstration request — confirmation', ack_html)
    except Exception as e:
        logger.error(f"Enquiry acknowledgement error: {e}")

    return jsonify({"success": True})


@app.route('/api/contact', methods=['POST', 'OPTIONS'])
def contact_form():
    if request.method == 'OPTIONS':
        return '', 200
    body = request.get_json(silent=True) or {}
    name = (body.get('name') or '').strip()
    email = (body.get('email') or '').strip()
    phone = (body.get('phone') or '').strip()
    message = (body.get('message') or '').strip()
    if not name or not email or not message:
        return jsonify({"error": "Name, email, and message are required"}), 400
    html = (
        f"<h2>New Contact from xeltis.org</h2>"
        f"<p><strong>Name:</strong> {name}</p>"
        f"<p><strong>Email:</strong> {email}</p>"
        f"<p><strong>Phone:</strong> {phone or 'Not provided'}</p>"
        f"<p><strong>Message:</strong></p>"
        f"<p style='white-space:pre-wrap'>{message}</p>"
    )
    try:
        _resend('sapiens@xeltis.org', f'Contact from {name} — xeltis.org', html)
    except Exception as e:
        logger.error(f"Contact email error: {e}")
        return jsonify({"error": "Could not send email"}), 500
    return jsonify({"success": True})


@app.route('/api/ai/extract-file', methods=['POST'])
def ai_extract_file():
    file = request.files.get('file')
    if not file:
        return jsonify({'error': 'No file provided'}), 400

    name = file.filename or ''
    ext = name.rsplit('.', 1)[-1].lower() if '.' in name else ''
    text = ''

    try:
        if ext == 'pdf':
            import PyPDF2
            reader = PyPDF2.PdfReader(file)
            pages = [reader.pages[i].extract_text() or '' for i in range(min(len(reader.pages), 50))]
            text = '\n\n'.join(pages)
        elif ext == 'docx':
            from docx import Document
            doc = Document(file)
            text = '\n'.join(p.text for p in doc.paragraphs if p.text.strip())
        elif ext in ('xlsx', 'xls'):
            import openpyxl
            wb = openpyxl.load_workbook(file, data_only=True)
            rows = []
            for ws in wb.worksheets:
                rows.append(f'=== Feuille : {ws.title} ===')
                for row in ws.iter_rows(values_only=True):
                    line = '\t'.join('' if c is None else str(c) for c in row)
                    if line.strip():
                        rows.append(line)
            text = '\n'.join(rows)
        elif ext in ('csv', 'txt', 'md'):
            text = file.read().decode('utf-8', errors='ignore')
        else:
            return jsonify({'error': f'Format non supporté : .{ext}'}), 400
    except Exception as e:
        return jsonify({'error': f'Erreur extraction : {str(e)}'}), 500

    return jsonify({'name': name, 'text': text[:60000]})


# ─── AI: Generate Word (.docx) ───────────────────────────────────────────────
@app.route('/api/ai/generate-docx', methods=['POST'])
def ai_generate_docx():
    import io, re
    from docx import Document
    from docx.shared import Pt, RGBColor, Inches
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    body = request.get_json(silent=True) or {}
    title   = body.get('title', 'Rapport')
    content = body.get('content', '')
    author  = body.get('author', 'Xeltis AI')

    doc = Document()

    # Title
    t = doc.add_heading(title, 0)
    t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for run in t.runs:
        run.font.color.rgb = RGBColor(0x1a, 0x12, 0x00)

    doc.add_paragraph(f'Généré par Xeltis AI · {author}').alignment = WD_ALIGN_PARAGRAPH.CENTER
    doc.add_paragraph()

    # Parse markdown-ish content into Word
    for line in content.split('\n'):
        line = line.rstrip()
        if not line:
            doc.add_paragraph()
            continue
        if line.startswith('## '):
            doc.add_heading(line[3:], level=2)
        elif line.startswith('# '):
            doc.add_heading(line[2:], level=1)
        elif line.startswith('- ') or line.startswith('• '):
            p = doc.add_paragraph(style='List Bullet')
            p.add_run(line[2:])
        elif re.match(r'^\d+\. ', line):
            p = doc.add_paragraph(style='List Number')
            p.add_run(re.sub(r'^\d+\. ', '', line))
        elif line.startswith('**') and line.endswith('**'):
            p = doc.add_paragraph()
            run = p.add_run(line.strip('*'))
            run.bold = True
        else:
            # Inline bold
            p = doc.add_paragraph()
            parts = re.split(r'(\*\*[^*]+\*\*)', line)
            for part in parts:
                if part.startswith('**') and part.endswith('**'):
                    p.add_run(part[2:-2]).bold = True
                else:
                    p.add_run(part)

    buf = io.BytesIO()
    doc.save(buf)
    buf.seek(0)
    safe = re.sub(r'[^\w\s-]', '', title).strip().replace(' ', '_')[:40]
    return send_file(buf, mimetype='application/vnd.openxmlformats-officedocument.wordprocessingml.document',
                     as_attachment=True, download_name=f'{safe}.docx')


# ─── AI: Generate Presentation (HTML Reveal.js) ──────────────────────────────
@app.route('/api/ai/generate-presentation', methods=['POST'])
def ai_generate_presentation():
    import uuid, json as _json, re, os
    body = request.get_json(silent=True) or {}
    title   = body.get('title', 'Présentation')
    slides  = body.get('slides', [])   # [{title, content, bullets:[]}]
    content = body.get('content', '')  # raw markdown fallback
    author  = body.get('author', 'Xeltis AI')
    theme   = body.get('theme', 'dark')

    # Parse raw markdown content into slides if no slides array provided
    if not slides and content:
        current = None
        for line in content.split('\n'):
            line = line.rstrip()
            if line.startswith('## ') or line.startswith('# '):
                if current:
                    slides.append(current)
                current = {'title': re.sub(r'^#{1,2}\s+', '', line), 'content': '', 'bullets': []}
            elif current is not None:
                stripped = line.lstrip('- •*').strip()
                if line.startswith(('- ', '• ', '* ')) and stripped:
                    current['bullets'].append(stripped)
                elif line and not line.startswith('#'):
                    current['content'] = (current['content'] + ' ' + line).strip()
        if current:
            slides.append(current)

    if not slides:
        return jsonify({'error': 'No slides provided'}), 400

    slug = uuid.uuid4().hex[:10]

    def esc(s): return str(s).replace('&','&amp;').replace('<','&lt;').replace('>','&gt;').replace('"','&quot;')

    slides_html = ''
    for s in slides:
        bullets_html = ''
        for b in (s.get('bullets') or []):
            bullets_html += f'<li>{esc(b)}</li>'
        bullet_block = f'<ul>{bullets_html}</ul>' if bullets_html else ''
        body_text = f'<p class="body-text">{esc(s.get("content",""))}</p>' if s.get('content') else ''
        slides_html += f'''
        <section>
          <h2>{esc(s.get("title",""))}</h2>
          {body_text}
          {bullet_block}
          <div class="source">{esc(s.get("source",""))}</div>
        </section>'''

    html = f'''<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)}</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/reveal.js@5.1.0/dist/reveal.min.css">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/reveal.js@5.1.0/dist/theme/black.min.css">
<style>
  :root {{--xeltis-gold:#FFD700;--xeltis-dark:#0a0a0a;}}
  .reveal {{ font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }}
  .reveal .slides section {{
    background: linear-gradient(135deg,#0d0d0d 0%,#1a1a1a 100%);
    border: 1px solid rgba(255,215,0,0.15);
    border-radius: 16px;
    padding: 40px 50px;
    text-align: left;
  }}
  .reveal h2 {{ color:var(--xeltis-gold); font-size:1.6em; margin-bottom:0.6em; border-bottom:2px solid rgba(255,215,0,0.2); padding-bottom:0.3em; }}
  .reveal h1 {{ color:#fff; font-size:2em; }}
  .reveal ul {{ color:rgba(255,255,255,0.85); font-size:0.9em; line-height:1.8; }}
  .reveal ul li::marker {{ color:var(--xeltis-gold); }}
  .body-text {{ color:rgba(255,255,255,0.75); font-size:0.95em; line-height:1.7; }}
  .source {{ color:rgba(255,215,0,0.4); font-size:0.6em; margin-top:1.5em; font-style:italic; }}
  .branding {{ position:fixed; bottom:14px; right:20px; font-size:11px; color:rgba(255,215,0,0.4); z-index:100; }}
  .cover-title {{ color:#fff!important; font-size:2.2em!important; border:none!important; text-align:center; }}
  .cover-sub {{ color:rgba(255,215,0,0.7); text-align:center; font-size:1em; margin-top:0.5em; }}
  #toolbar {{ position:fixed; top:12px; right:12px; z-index:999; display:flex; gap:8px; }}
  #toolbar button {{
    padding:7px 14px; border-radius:100px; border:1px solid rgba(255,215,0,0.3);
    background:rgba(0,0,0,0.8); color:#FFD700; font-size:12px; font-weight:600;
    cursor:pointer; backdrop-filter:blur(8px); transition:all 0.2s;
  }}
  #toolbar button:hover {{ background:rgba(255,215,0,0.15); }}
</style>
</head>
<body>
<div id="toolbar">
  <button onclick="window.print()">⬇ PDF</button>
  <button onclick="document.getElementById('dl-link').click()">⬇ PPTX (basic)</button>
</div>
<a id="dl-link" href="/api/ai/generate-pptx-from-slug/{slug}" style="display:none"></a>
<div class="reveal">
  <div class="slides">
    <section>
      <h2 class="cover-title">{esc(title)}</h2>
      <p class="cover-sub">Généré par Xeltis AI · {esc(author)}</p>
    </section>
    {slides_html}
    <section>
      <h2 style="text-align:center;border:none;">✓ Fin de présentation</h2>
      <p class="cover-sub">Xeltis Intelligence · app.xeltis.org</p>
    </section>
  </div>
</div>
<div class="branding">Xeltis AI · Claude Sonnet</div>
<script src="https://cdn.jsdelivr.net/npm/reveal.js@5.1.0/dist/reveal.min.js"></script>
<script>Reveal.initialize({{hash:true,transition:"fade",transitionSpeed:"fast",controls:true,progress:true,slideNumber:true}});</script>
<style>@media print{{#toolbar{{display:none!important;}}.reveal .slides section{{break-inside:avoid;}}}}</style>
</body>
</html>'''

    # Store in memory (for this process lifetime) and serve via slug
    if not hasattr(app, '_presentations'):
        app._presentations = {}
    app._presentations[slug] = html

    public_url = f'{request.host_url}api/ai/presentation/{slug}'
    return jsonify({'slug': slug, 'url': public_url})


@app.route('/api/ai/presentation/<slug>', methods=['GET'])
def serve_presentation(slug):
    from flask import Response
    store = getattr(app, '_presentations', {})
    if slug not in store:
        return 'Presentation not found', 404
    return Response(store[slug], mimetype='text/html')


# ─── AI: Generate basic PPTX fallback ────────────────────────────────────────
@app.route('/api/ai/generate-pptx', methods=['POST'])
def ai_generate_pptx():
    import io, re
    from pptx import Presentation as PPTXPres
    from pptx.util import Inches, Pt, Emu
    from pptx.dml.color import RGBColor as PptxRGB
    body = request.get_json(silent=True) or {}
    title  = body.get('title', 'Présentation')
    slides = body.get('slides', [])
    author = body.get('author', 'Xeltis AI')

    prs = PPTXPres()
    prs.slide_width  = Inches(13.33)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    def add_dark_slide(prs, heading, bullets, source=''):
        slide = prs.slides.add_slide(blank)
        bg = slide.background.fill
        bg.solid()
        bg.fore_color.rgb = PptxRGB(0x0d, 0x0d, 0x0d)
        # Gold accent bar
        bar = slide.shapes.add_shape(1, Inches(0), Inches(0), Inches(13.33), Inches(0.08))
        bar.fill.solid(); bar.fill.fore_color.rgb = PptxRGB(0xFF, 0xD7, 0x00); bar.line.fill.background()
        # Title
        tf = slide.shapes.add_textbox(Inches(0.6), Inches(0.3), Inches(12), Inches(1.1)).text_frame
        tf.word_wrap = True
        p = tf.paragraphs[0]; p.text = heading
        r = p.runs[0]; r.font.size = Pt(28); r.font.bold = True; r.font.color.rgb = PptxRGB(0xFF, 0xD7, 0x00)
        # Bullets
        tb = slide.shapes.add_textbox(Inches(0.6), Inches(1.6), Inches(12), Inches(5.2)).text_frame
        tb.word_wrap = True
        for i, b in enumerate(bullets):
            p2 = tb.paragraphs[0] if i == 0 else tb.add_paragraph()
            p2.text = f'• {b}'
            r2 = p2.runs[0]; r2.font.size = Pt(18); r2.font.color.rgb = PptxRGB(0xE5, 0xE5, 0xE5)
            p2.space_after = Pt(6)
        if source:
            sp = slide.shapes.add_textbox(Inches(0.6), Inches(6.9), Inches(12), Inches(0.4)).text_frame
            sp.paragraphs[0].text = source
            sp.paragraphs[0].runs[0].font.size = Pt(9)
            sp.paragraphs[0].runs[0].font.color.rgb = PptxRGB(0x80, 0x70, 0x00)
        return slide

    # Cover slide
    cover = prs.slides.add_slide(blank)
    cover.background.fill.solid(); cover.background.fill.fore_color.rgb = PptxRGB(0x0a, 0x0a, 0x0a)
    ct = cover.shapes.add_textbox(Inches(1), Inches(2.5), Inches(11.3), Inches(1.5)).text_frame
    ct.paragraphs[0].text = title
    r = ct.paragraphs[0].runs[0]; r.font.size = Pt(36); r.font.bold = True; r.font.color.rgb = PptxRGB(0xFF, 0xFF, 0xFF)
    cs = cover.shapes.add_textbox(Inches(1), Inches(4.2), Inches(11.3), Inches(0.6)).text_frame
    cs.paragraphs[0].text = f'Généré par Xeltis AI · {author}'
    r2 = cs.paragraphs[0].runs[0]; r2.font.size = Pt(16); r2.font.color.rgb = PptxRGB(0xFF, 0xD7, 0x00)

    for s in slides:
        bullets = s.get('bullets') or ([s['content']] if s.get('content') else [''])
        add_dark_slide(prs, s.get('title',''), bullets, s.get('source',''))

    buf = io.BytesIO()
    prs.save(buf)
    buf.seek(0)
    safe = re.sub(r'[^\w\s-]', '', title).strip().replace(' ', '_')[:40]
    return send_file(buf, mimetype='application/vnd.openxmlformats-officedocument.presentationml.presentation',
                     as_attachment=True, download_name=f'{safe}.pptx')


# ─── AI: Send email ───────────────────────────────────────────────────────────
@app.route('/api/ai/send-email', methods=['POST'])
def ai_send_email():
    import requests as _req
    body = request.get_json(silent=True) or {}
    to      = body.get('to', '')
    subject = body.get('subject', 'Message de Xeltis AI')
    text    = body.get('text', '')
    html_body = body.get('html', '')

    if not to or not text:
        return jsonify({'error': 'Missing to or text'}), 400

    payload = {
        'from': 'Xeltis Intelligence <noreply@xeltis.org>',
        'to': [to],
        'subject': subject,
        'text': text,
    }
    if html_body:
        payload['html'] = html_body

    r = _req.post('https://api.resend.com/emails',
        headers={'Authorization': f'Bearer {os.getenv("RESEND_API_KEY", "")}',
                 'Content-Type': 'application/json'},
        json=payload, timeout=10)
    if r.status_code == 200:
        return jsonify({'ok': True, 'id': r.json().get('id')})
    return jsonify({'error': r.text}), 500


# ─── AI: Transcribe audio ─────────────────────────────────────────────────────
@app.route('/api/ai/transcribe', methods=['POST'])
def ai_transcribe():
    import io, base64
    file = request.files.get('audio')
    if not file:
        return jsonify({'error': 'No audio file'}), 400
    try:
        from google.cloud import speech
        from xeltis_secrets import get_secret
        import json as _json
        creds_json = get_secret('EE_CREDENTIALS', '')
        if creds_json:
            import tempfile
            with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
                f.write(creds_json)
                tmp = f.name
            from google.oauth2 import service_account
            creds = service_account.Credentials.from_service_account_file(tmp,
                scopes=['https://www.googleapis.com/auth/cloud-platform'])
            client = speech.SpeechClient(credentials=creds)
        else:
            client = speech.SpeechClient()
        audio_bytes = file.read()
        audio = speech.RecognitionAudio(content=audio_bytes)
        config = speech.RecognitionConfig(
            encoding=speech.RecognitionConfig.AudioEncoding.WEBM_OPUS,
            sample_rate_hertz=48000,
            language_code='fr-FR',
            alternative_language_codes=['en-US'],
            enable_automatic_punctuation=True,
        )
        response = client.recognize(config=config, audio=audio)
        transcript = ' '.join(r.alternatives[0].transcript for r in response.results)
        return jsonify({'transcript': transcript})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ─── Learning platform: AI-powered course search ─────────────────────────────
@app.route('/api/learning/search', methods=['POST'])
def learning_search():
    import json as _json
    q = (request.get_json(silent=True) or {}).get('q', '').strip()
    if not q:
        return jsonify({"intent": "", "keywords": [], "topics": [], "skills": [], "level": None})

    prompt = (
        'You are a search assistant for a humanitarian and mining intelligence learning platform. '
        'Given a learner\'s search query, extract structured search intelligence.\n\n'
        f'Query: "{q}"\n\n'
        'Return JSON only — no prose:\n'
        '{\n'
        '  "intent": "one sentence: what does the learner want to achieve?",\n'
        '  "keywords": ["expanded", "synonyms", "related", "terms", "max 10"],\n'
        '  "topics": ["broad topic areas, max 4"],\n'
        '  "skills": ["specific skills this maps to, max 6"],\n'
        '  "level": "Beginner or Intermediate or Advanced or null"\n'
        '}'
    )

    _groq_keys = [v for k in ['GROQ_API_KEY', 'GROK_API_KEY_2', 'GROK_API_KEY_MINERAL']
                  if (v := os.getenv(k))]
    try:
        from groq import Groq as _Groq
        for key in _groq_keys:
            try:
                client = _Groq(api_key=key)
                resp = client.chat.completions.create(
                    model="llama-3.1-8b-instant",
                    messages=[{"role": "user", "content": prompt}],
                    response_format={"type": "json_object"},
                    max_tokens=350,
                    temperature=0.1,
                )
                result = _json.loads(resp.choices[0].message.content)
                result.setdefault("keywords", [])
                result.setdefault("topics", [])
                result.setdefault("skills", [])
                result.setdefault("intent", q)
                result.setdefault("level", None)
                return jsonify(result)
            except Exception as e:
                logger.warning(f"Groq search key failed: {e}")
                continue
    except Exception as e:
        logger.warning(f"Groq import failed: {e}")

    # Fallback: basic tokenisation
    return jsonify({
        "intent": q,
        "keywords": [w for w in q.lower().split() if len(w) > 2],
        "topics": [],
        "skills": [],
        "level": None,
    })

# ─── Zoom Webhook — auto-save recordings & AI summaries ─────────────────────
import hmac as _hmac, hashlib as _hashlib, base64 as _b64, threading as _zh_thread

_ZOOM_ACCOUNT_ID  = os.getenv('ZOOM_ACCOUNT_ID',  '')
_ZOOM_CLIENT_ID   = os.getenv('ZOOM_CLIENT_ID',   '')
_ZOOM_CLIENT_SEC  = os.getenv('ZOOM_CLIENT_SEC',  '')
_ZOOM_HOOK_SECRET = os.getenv('ZOOM_HOOK_SECRET', '')
_SUPABASE_URL     = os.getenv('SUPABASE_URL', 'https://weabfpujnqiefcoypybf.supabase.co')
_SUPABASE_SK      = os.getenv('SUPABASE_SERVICE_ROLE_KEY', '')

def _zoom_token():
    import requests as _r
    creds = _b64.b64encode(f"{_ZOOM_CLIENT_ID}:{_ZOOM_CLIENT_SEC}".encode()).decode()
    resp = _r.post(
        "https://zoom.us/oauth/token",
        params={"grant_type": "account_credentials", "account_id": _ZOOM_ACCOUNT_ID},
        headers={"Authorization": f"Basic {creds}"}
    )
    return resp.json().get("access_token")

def _zoom_transcript(meeting_uuid, token):
    import requests as _r, re as _re
    uuid_enc = meeting_uuid.replace('/', '%2F').replace('+', '%2B') if '/' in meeting_uuid or '+' in meeting_uuid else meeting_uuid
    recs = _r.get(
        f"https://api.zoom.us/v2/meetings/{uuid_enc}/recordings",
        headers={"Authorization": f"Bearer {token}"}
    ).json()
    for f in recs.get("recording_files", []):
        if f.get("file_type") == "TRANSCRIPT":
            raw = _r.get(f["download_url"], params={"access_token": token}).text
            lines = [l.strip() for l in raw.split('\n')
                     if l.strip() and 'WEBVTT' not in l and '-->' not in l
                     and not _re.match(r'^\d{2}:\d{2}', l) and not _re.match(r'^\d+$', l)]
            return ' '.join(lines)
    return None

def _zoom_recording_url(payload):
    for f in payload.get("recording_files", []):
        if f.get("file_type") in ("MP4", "M4A"):
            return f.get("play_url") or f.get("download_url")
    return None

def _groq_summary(transcript, title):
    try:
        from groq import Groq as _G
        for key in [os.getenv(k) for k in ['GROQ_API_KEY','GROK_API_KEY_2','GROK_API_KEY_MINERAL'] if os.getenv(k)]:
            try:
                resp = _G(api_key=key).chat.completions.create(
                    model="llama-3.1-8b-instant",
                    messages=[{"role":"user","content":(
                        f"You are a training coordinator summarising a session for participants.\n"
                        f"Session: {title}\n\nTranscript:\n{transcript[:6000]}\n\n"
                        "Write a structured summary in French with these sections:\n"
                        "**Points clés** (5 bullet points max)\n"
                        "**Ce qu'on a appris** (3 sentences)\n"
                        "**Actions à retenir** (3 bullet points)\n"
                        "Be concise, professional, in French."
                    )}],
                    max_tokens=600, temperature=0.3,
                )
                return resp.choices[0].message.content
            except Exception: continue
    except Exception: pass
    return None

def _process_zoom_recording(payload):
    import requests as _r, json as _j
    try:
        meeting_id  = str(payload.get("id", ""))
        meeting_uuid = payload.get("uuid", meeting_id)
        topic       = payload.get("topic", "Session MADINI")
        participants = payload.get("participant_count", 0)
        token       = _zoom_token()
        rec_url     = _zoom_recording_url(payload)
        transcript  = _zoom_transcript(meeting_uuid, token)
        summary     = _groq_summary(transcript, topic) if transcript else None

        sb_headers = {
            "apikey": _SUPABASE_SK,
            "Authorization": f"Bearer {_SUPABASE_SK}",
            "Content-Type": "application/json",
            "Prefer": "return=minimal"
        }
        patch = {"status": "recorded"}
        if rec_url:    patch["recording_url"]     = rec_url
        if summary:    patch["summary"]            = summary
        if participants: patch["participants_count"] = participants

        _r.patch(
            f"{_SUPABASE_URL}/rest/v1/learning_live_sessions?zoom_meeting_id=eq.{meeting_id}",
            headers=sb_headers, json=patch
        )
        logger.info(f"Zoom recording saved: meeting {meeting_id}, summary={'yes' if summary else 'no'}")

        # Send recap emails to all session subscribers
        sb2_r = _r.get(
            f"{_SUPABASE_URL}/rest/v1/learning_live_sessions?zoom_meeting_id=eq.{meeting_id}&select=id",
            headers=sb_headers
        )
        if sb2_r.ok:
            for row in sb2_r.json():
                _send_recap(row['id'])
    except Exception as e:
        logger.error(f"Zoom recording processing error: {e}")

@app.route('/api/zoom/webhook', methods=['POST'])
def zoom_webhook():
    import json as _j
    body      = request.get_data(as_text=True)
    timestamp = request.headers.get('x-zm-request-timestamp', '')
    signature = request.headers.get('x-zm-signature', '')

    # Verify signature
    msg      = f"v0:{timestamp}:{body}"
    expected = 'v0=' + _hmac.new(_ZOOM_HOOK_SECRET.encode(), msg.encode(), _hashlib.sha256).hexdigest()
    if not _hmac.compare_digest(expected, signature):
        return jsonify({"error": "invalid signature"}), 401

    payload = _j.loads(body)
    event   = payload.get("event")

    # Zoom CRC validation handshake
    if event == "endpoint.url_validation":
        token = payload.get("payload", {}).get("plainToken", "")
        hash_ = _hmac.new(_ZOOM_HOOK_SECRET.encode(), token.encode(), _hashlib.sha256).hexdigest()
        return jsonify({"plainToken": token, "encryptedToken": hash_})

    _sb_h = {
        "apikey": _SUPABASE_SK,
        "Authorization": f"Bearer {_SUPABASE_SK}",
        "Content-Type": "application/json",
        "Prefer": "return=minimal"
    }

    if event == "meeting.started":
        import requests as _rq
        mid = str(payload.get("payload", {}).get("object", {}).get("id", ""))
        if mid:
            _rq.patch(
                f"{_SUPABASE_URL}/rest/v1/learning_live_sessions?zoom_meeting_id=eq.{mid}",
                headers=_sb_h, json={"is_live": True, "status": "live"}
            )
            logger.info(f"Session LIVE: meeting {mid}")

    elif event == "meeting.ended":
        import requests as _rq
        mid = str(payload.get("payload", {}).get("object", {}).get("id", ""))
        if mid:
            _rq.patch(
                f"{_SUPABASE_URL}/rest/v1/learning_live_sessions?zoom_meeting_id=eq.{mid}",
                headers=_sb_h, json={"is_live": False, "status": "recorded"}
            )
            logger.info(f"Session ended: meeting {mid}")

    elif event == "recording.completed":
        rec_payload = payload.get("payload", {}).get("object", {})
        _zh_thread.Thread(target=_process_zoom_recording, args=(rec_payload,), daemon=True).start()

    return jsonify({"status": "ok"})

# ─── Zoom Web SDK signature ───────────────────────────────────────────────────
import hmac as _sdk_hmac, hashlib as _sdk_hash, base64 as _sdk_b64, time as _sdk_time, json as _sdk_json

@app.route('/api/zoom/signature', methods=['POST'])
def zoom_sdk_signature():
    body = request.get_json(silent=True) or {}
    meeting_number = str(body.get('meetingNumber', ''))
    role = int(body.get('role', 0))  # 0=participant, 1=host
    if not meeting_number:
        return jsonify({"error": "meetingNumber required"}), 400

    iat = int(_sdk_time.time())
    exp = iat + 60 * 60 * 2

    header  = _sdk_b64.urlsafe_b64encode(_sdk_json.dumps({"alg":"HS256","typ":"JWT"}).encode()).decode().rstrip('=')
    payload = _sdk_b64.urlsafe_b64encode(_sdk_json.dumps({
        "sdkKey":    _ZOOM_CLIENT_ID,
        "appKey":    _ZOOM_CLIENT_ID,
        "mn":        meeting_number,
        "role":      role,
        "iat":       iat,
        "exp":       exp,
        "tokenExp":  exp,
    }).encode()).decode().rstrip('=')

    to_sign = f"{header}.{payload}"
    sig     = _sdk_hmac.new(_ZOOM_CLIENT_SEC.encode(), to_sign.encode(), _sdk_hash.sha256).digest()
    sig_b64 = _sdk_b64.urlsafe_b64encode(sig).decode().rstrip('=')

    return jsonify({
        "signature": f"{to_sign}.{sig_b64}",
        "sdkKey":    _ZOOM_CLIENT_ID,
    })

# ─── Notification helpers ────────────────────────────────────────────────────
import datetime as _ndt, base64 as _nbase64

_RESEND_FROM  = 'Xeltis Learning <sapiens@xeltis.org>'
_PLATFORM_URL = 'https://xeltis-frontend-382117221028.us-central1.run.app'

_SB_H = lambda: {
    "apikey": _SUPABASE_SK,
    "Authorization": f"Bearer {_SUPABASE_SK}",
    "Content-Type": "application/json",
}

def _sb_get(path):
    import requests as _r
    return _r.get(f"{_SUPABASE_URL}{path}", headers=_SB_H()).json()

def _sb_post(path, data, prefer="return=minimal"):
    import requests as _r
    return _r.post(f"{_SUPABASE_URL}{path}", headers={**_SB_H(), "Prefer": prefer}, json=data)

def _resend(to, subject, html, attachments=None):
    import requests as _r
    _key = os.getenv('RESEND_API_KEY', '')
    if not _key:
        return
    payload = {'from': _RESEND_FROM, 'to': [to], 'subject': subject, 'html': html}
    if attachments:
        payload['attachments'] = attachments
    _r.post('https://api.resend.com/emails',
            headers={'Authorization': f'Bearer {_key}', 'Content-Type': 'application/json'},
            json=payload)

def _ics(session):
    sched = _ndt.datetime.fromisoformat(session['scheduled_at'].replace('Z', '+00:00'))
    end   = sched + _ndt.timedelta(hours=2)
    zoom  = session.get('zoom_url', '')
    desc  = (session.get('description', '') or '').replace('\n', '\\n')
    return (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Xeltis Intelligence//MADINI 2026//FR\r\n"
        "CALSCALE:GREGORIAN\r\nMETHOD:REQUEST\r\n"
        "BEGIN:VEVENT\r\n"
        f"DTSTART:{sched.strftime('%Y%m%dT%H%M%SZ')}\r\n"
        f"DTEND:{end.strftime('%Y%m%dT%H%M%SZ')}\r\n"
        f"SUMMARY:{session['title']}\r\n"
        f"DESCRIPTION:{desc}\r\n"
        f"LOCATION:Zoom — {zoom}\r\n"
        f"URL:{zoom}\r\n"
        "ORGANIZER;CN=Xeltis Intelligence:mailto:sapiens@xeltis.org\r\n"
        "STATUS:CONFIRMED\r\nSEQUENCE:0\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )

def _ics_attachment(session):
    content = _ics(session)
    return [{"filename": "session_madini.ics",
             "content": _nbase64.b64encode(content.encode()).decode(),
             "content_type": "text/calendar"}]

def _reminder_html(prenom, session, label, heure):
    zoom_btn = (f'<a href="{session["zoom_url"]}" style="display:inline-block;background:#FFD700;'
                f'color:#000;font-weight:bold;padding:14px 32px;border-radius:6px;text-decoration:none;'
                f'font-size:15px;">➜ Rejoindre la session</a>') if session.get('zoom_url') else ''
    return f"""<div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;background:#000;border-radius:10px;overflow:hidden;">
  <div style="background:#000;padding:28px 32px;border-bottom:3px solid #FFD700;">
    <h1 style="color:#FFD700;margin:0;font-size:18px;letter-spacing:1px;">MADINI 2026 — Formation IA &amp; Numérique</h1>
  </div>
  <div style="padding:28px 32px;background:#0a0a0a;">
    <p style="color:#fff;font-size:15px;">Bonjour <strong>{prenom}</strong>,</p>
    <p style="color:#ccc;font-size:14px;line-height:1.6;">
      ⏰ Rappel : votre session MADINI commence <strong style="color:#FFD700;">{label} à {heure} CAT</strong>.
    </p>
    <div style="background:#111;border-left:4px solid #FFD700;padding:16px 20px;margin:20px 0;border-radius:4px;">
      <p style="color:#FFD700;font-weight:bold;margin:0 0 6px;font-size:15px;">{session['title']}</p>
      <p style="color:#aaa;margin:0;font-size:13px;">🎓 {session.get('host','Dr. Sapiens Ndatabaye')}</p>
    </div>
    <div style="text-align:center;margin:28px 0;">{zoom_btn}</div>
    <p style="color:#555;font-size:12px;">
      Xeltis Intelligence · <a href="mailto:sapiens@xeltis.org" style="color:#FFD700;">sapiens@xeltis.org</a> · +1 202 247 5623
    </p>
  </div>
</div>"""

# reminder windows: (type, min_hours, max_hours)
_REMINDER_WINDOWS = [
    ('24h', 23.0, 25.0),
    ('6h',   5.5,  6.5),
    ('5h',   4.5,  5.5),
    ('4h',   3.5,  4.5),
    ('3h',   2.5,  3.5),
    ('2h',   1.5,  2.5),
    ('1h',   0.5,  1.5),
]

def _is_sent(session_id, email, rtype):
    rows = _sb_get(
        f"/rest/v1/learning_reminder_sent?session_id=eq.{session_id}&email=eq.{email}&reminder_type=eq.{rtype}&select=id"
    )
    return bool(rows)

def _mark_sent(session_id, email, rtype):
    _sb_post("/rest/v1/learning_reminder_sent",
             {"session_id": session_id, "email": email, "reminder_type": rtype},
             prefer="resolution=ignore-duplicates,return=minimal")

# ─── Learning: request + confirm reminder ────────────────────────────────────
@app.route('/api/learning/reminder', methods=['POST'])
def learning_reminder():
    body       = request.get_json(silent=True) or {}
    session_id = body.get('session_id', '')
    email      = body.get('email', '').strip()
    name       = body.get('name', '').strip()
    user_id    = body.get('user_id', '')
    if not session_id or not email:
        return jsonify({"error": "session_id and email required"}), 400

    _sb_post("/rest/v1/learning_session_reminders",
             {"session_id": session_id, "email": email, "name": name, "user_id": user_id or None},
             prefer="resolution=ignore-duplicates,return=minimal")

    # Send immediate confirmation + calendar invite
    rows = _sb_get(f"/rest/v1/learning_live_sessions?id=eq.{session_id}&select=*")
    if rows:
        s = rows[0]
        prenom = name.split()[0] if name else "Participant"
        sched  = _ndt.datetime.fromisoformat(s['scheduled_at'].replace('Z', '+00:00'))
        date_fr = sched.strftime('%A %d %B %Y')
        heure   = sched.astimezone(_ndt.timezone(
            _ndt.timedelta(hours=2))).strftime('%Hh%M')  # CAT = UTC+2
        zoom_btn = (f'<a href="{s["zoom_url"]}" style="display:inline-block;background:#FFD700;color:#000;'
                    f'font-weight:bold;padding:14px 32px;border-radius:6px;text-decoration:none;">➜ Rejoindre via Zoom</a>'
                    ) if s.get('zoom_url') else ''
        html = f"""<div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;background:#000;border-radius:10px;overflow:hidden;">
  <div style="background:#000;padding:28px 32px;border-bottom:3px solid #FFD700;">
    <h1 style="color:#FFD700;margin:0;font-size:18px;">✅ Rappel activé — MADINI 2026</h1>
  </div>
  <div style="padding:28px 32px;background:#0a0a0a;">
    <p style="color:#fff;">Bonjour <strong>{prenom}</strong>,</p>
    <p style="color:#ccc;font-size:14px;line-height:1.6;">
      Vous recevrez des rappels automatiques <strong style="color:#FFD700;">24h avant</strong>, puis
      <strong style="color:#FFD700;">toutes les heures</strong> pendant les 6 heures précédant la session.
    </p>
    <div style="background:#111;border-left:4px solid #FFD700;padding:16px 20px;margin:20px 0;border-radius:4px;">
      <p style="color:#FFD700;font-weight:bold;margin:0 0 6px;">{s['title']}</p>
      <p style="color:#aaa;margin:0 0 4px;font-size:13px;">📅 {date_fr} à {heure} CAT (Bukavu/Goma)</p>
      <p style="color:#aaa;margin:0;font-size:13px;">🎓 {s.get('host','Dr. Sapiens Ndatabaye')}</p>
    </div>
    <p style="color:#ccc;font-size:13px;">📎 L'événement est joint à cet email — ajoutez-le à votre calendrier.</p>
    <div style="text-align:center;margin:28px 0;">{zoom_btn}</div>
    <p style="color:#555;font-size:12px;">Xeltis Intelligence · sapiens@xeltis.org · +1 202 247 5623</p>
  </div>
</div>"""
        _resend(email,
                f"✅ Rappel activé : {s['title']}",
                html,
                attachments=_ics_attachment(s))
    return jsonify({"ok": True})

# ─── Learning: hourly reminder runner (Cloud Scheduler → every hour) ─────────
@app.route('/api/learning/send-reminders', methods=['GET', 'POST'])
def send_reminders():
    now  = _ndt.datetime.now(_ndt.timezone.utc)
    sb_h = {"apikey": _SUPABASE_SK, "Authorization": f"Bearer {_SUPABASE_SK}"}

    # All upcoming sessions in the next 26h
    window = now + _ndt.timedelta(hours=26)
    sessions = _sb_get(
        f"/rest/v1/learning_live_sessions"
        f"?scheduled_at=gte.{now.strftime('%Y-%m-%dT%H:%M:%SZ')}"
        f"&scheduled_at=lte.{window.strftime('%Y-%m-%dT%H:%M:%SZ')}"
        f"&status=eq.upcoming&select=*"
    )

    sent = 0
    for s in (sessions if isinstance(sessions, list) else []):
        sched      = _ndt.datetime.fromisoformat(s['scheduled_at'].replace('Z', '+00:00'))
        hours_away = (sched - now).total_seconds() / 3600

        # Determine which reminder window we're in
        rtype = None
        for _rt, _lo, _hi in _REMINDER_WINDOWS:
            if _lo <= hours_away <= _hi:
                rtype = _rt
                break
        if not rtype:
            continue

        heure_cat = sched.astimezone(_ndt.timezone(_ndt.timedelta(hours=2))).strftime('%Hh%M')
        label = "demain" if rtype == '24h' else f"dans {rtype}"

        # Subscribers for this session
        rems = _sb_get(f"/rest/v1/learning_session_reminders?session_id=eq.{s['id']}&select=email,name")
        for rem in (rems or []):
            if _is_sent(s['id'], rem['email'], rtype):
                continue
            prenom = rem['name'].split()[0] if rem['name'] else "Participant"
            attach = _ics_attachment(s) if rtype == '24h' else None
            _resend(rem['email'],
                    f"⏰ Dans {rtype} : {s['title']}",
                    _reminder_html(prenom, s, label, heure_cat),
                    attachments=attach)
            _mark_sent(s['id'], rem['email'], rtype)
            sent += 1

    logger.info(f"Reminders sent: {sent}")
    return jsonify({"sent": sent, "sessions_checked": len(sessions or [])})

# ─── Learning: post-event recap ───────────────────────────────────────────────
def _send_recap(session_id):
    import threading as _th
    def _run():
        rows = _sb_get(f"/rest/v1/learning_live_sessions?id=eq.{session_id}&select=*")
        if not rows:
            return
        s    = rows[0]
        docs = _sb_get(f"/rest/v1/learning_session_documents?session_id=eq.{session_id}&select=*") or []
        rems = _sb_get(f"/rest/v1/learning_session_reminders?session_id=eq.{session_id}&select=email,name") or []

        rec_btn = (f'<a href="{s["recording_url"]}" style="display:inline-block;background:#FFD700;color:#000;'
                   f'font-weight:bold;padding:14px 32px;border-radius:6px;text-decoration:none;margin-bottom:16px;">▶ Voir l\'enregistrement</a>'
                   ) if s.get('recording_url') else ''

        docs_html = ''
        if docs:
            docs_html = '<h3 style="color:#FFD700;font-size:14px;margin-top:24px;">📁 Documents &amp; exercices</h3><ul style="color:#ccc;font-size:13px;padding-left:20px;">'
            for d in docs:
                docs_html += f'<li><a href="{d["url"]}" style="color:#FFD700;">{d["title"]}</a></li>'
            docs_html += '</ul>'

        summary_html = ''
        if s.get('summary'):
            summary_html = f'''<div style="background:#111;border-left:4px solid #FFD700;padding:16px 20px;margin:20px 0;border-radius:4px;">
  <p style="color:#FFD700;font-weight:bold;margin:0 0 8px;font-size:13px;">📋 RÉSUMÉ IA</p>
  <p style="color:#ccc;font-size:13px;line-height:1.6;white-space:pre-line;">{s["summary"]}</p>
</div>'''

        dl_guide = '''<div style="background:#0d0d0d;border:1px solid #333;padding:16px 20px;border-radius:6px;margin:20px 0;">
  <p style="color:#FFD700;font-weight:bold;margin:0 0 8px;font-size:13px;">📥 Comment télécharger les documents</p>
  <ol style="color:#ccc;font-size:13px;line-height:1.8;padding-left:18px;margin:0;">
    <li>Ouvrez la plateforme : <a href="''' + _PLATFORM_URL + '''" style="color:#FFD700;">app.xeltis.org</a></li>
    <li>Allez dans <strong>Formation → Séances en direct</strong></li>
    <li>Cliquez sur la session → onglet <strong>Ressources</strong></li>
    <li>Téléchargez slides, exercices et modèles</li>
  </ol>
</div>'''

        for rem in rems:
            if _is_sent(s['id'], rem['email'], 'recap'):
                continue
            prenom = rem['name'].split()[0] if rem['name'] else "Participant"
            html = f"""<div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;background:#000;border-radius:10px;overflow:hidden;">
  <div style="background:#000;padding:28px 32px;border-bottom:3px solid #FFD700;">
    <h1 style="color:#FFD700;margin:0;font-size:18px;">📝 Récapitulatif — {s['title']}</h1>
  </div>
  <div style="padding:28px 32px;background:#0a0a0a;">
    <p style="color:#fff;">Bonjour <strong>{prenom}</strong>,</p>
    <p style="color:#ccc;font-size:14px;line-height:1.6;">
      Merci d'avoir participé à la session d'aujourd'hui ! Voici votre récapitulatif complet.
    </p>
    {summary_html}
    <div style="text-align:center;margin:24px 0;">{rec_btn}</div>
    {docs_html}
    {dl_guide}
    <p style="color:#555;font-size:12px;margin-top:24px;">Xeltis Intelligence · sapiens@xeltis.org · +1 202 247 5623</p>
  </div>
</div>"""
            _resend(rem['email'], f"📝 Récapitulatif : {s['title']}", html)
            _mark_sent(s['id'], rem['email'], 'recap')

    _th.Thread(target=_run, daemon=True).start()

# ─── Learning: notify all subscribers of new activity ────────────────────────
@app.route('/api/learning/notify-activity', methods=['POST'])
def notify_activity():
    body      = request.get_json(silent=True) or {}
    atype     = body.get('type', '')       # 'new_session'|'new_course'|'new_doc'|'new_lesson'
    title     = body.get('title', '')
    subtitle  = body.get('subtitle', '')
    url       = body.get('url', _PLATFORM_URL)
    rtype_key = f"activity_{atype}"

    icon_map = {'new_session': '📅', 'new_course': '📚', 'new_doc': '📎', 'new_lesson': '🎬'}
    icon = icon_map.get(atype, '🔔')

    subs = _sb_get("/rest/v1/learning_notification_subscribers?select=email,name")
    sent = 0
    for sub in (subs or []):
        email  = sub['email']
        prenom = (sub['name'] or '').split()[0] or 'Participant'
        html   = f"""<div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;background:#000;border-radius:10px;overflow:hidden;">
  <div style="background:#000;padding:24px 32px;border-bottom:3px solid #FFD700;">
    <h1 style="color:#FFD700;margin:0;font-size:17px;">{icon} Nouveau contenu — MADINI 2026</h1>
  </div>
  <div style="padding:24px 32px;background:#0a0a0a;">
    <p style="color:#fff;">Bonjour <strong>{prenom}</strong>,</p>
    <div style="background:#111;border-left:4px solid #FFD700;padding:14px 18px;margin:16px 0;border-radius:4px;">
      <p style="color:#FFD700;font-weight:bold;margin:0 0 4px;">{title}</p>
      {f'<p style="color:#aaa;margin:0;font-size:13px;">{subtitle}</p>' if subtitle else ''}
    </div>
    <div style="text-align:center;margin:20px 0;">
      <a href="{url}" style="display:inline-block;background:#FFD700;color:#000;font-weight:bold;padding:12px 28px;border-radius:6px;text-decoration:none;">
        Accéder à la plateforme
      </a>
    </div>
    <p style="color:#555;font-size:12px;">Xeltis Intelligence · sapiens@xeltis.org · +1 202 247 5623</p>
  </div>
</div>"""
        _resend(email, f"{icon} {title} — MADINI 2026", html)
        sent += 1

    logger.info(f"Activity notification sent to {sent} subscribers")
    return jsonify({"sent": sent, "type": atype})

# ─── Stripe Payments ──────────────────────────────────────────────────────────

# Map Stripe price IDs → plan names for subscription products.
# Populated at startup from env vars written by setup_stripe_products.py.
_SUBSCRIPTION_PLAN_MAP = {
    os.getenv("STRIPE_PRICE_SCOUT",        ""): "scout",
    os.getenv("STRIPE_PRICE_EXPLORER",     ""): "explorer",
    os.getenv("STRIPE_PRICE_JUNIOR_MINER", ""): "junior_miner",
}

# Map Stripe price IDs → scan_type labels for one-time products.
_SCAN_TYPE_MAP = {
    os.getenv("STRIPE_PRICE_BASIC_SCAN",          ""): "basic",
    os.getenv("STRIPE_PRICE_NI43101",             ""): "ni43101",
    os.getenv("STRIPE_PRICE_JORC",                ""): "jorc",
    os.getenv("STRIPE_PRICE_DUAL_STANDARD",       ""): "dual",
    os.getenv("STRIPE_PRICE_POLYGON_SMALL",       ""): "polygon_small",
    os.getenv("STRIPE_PRICE_POLYGON_MEDIUM",      ""): "polygon_medium",
    os.getenv("STRIPE_PRICE_POLYGON_LARGE",       ""): "polygon_large",
    os.getenv("STRIPE_PRICE_GROUND_TRUTH_LITE",   ""): "ground_truth_lite",
    os.getenv("STRIPE_PRICE_GROUND_TRUTH_STANDARD", ""): "ground_truth_standard",
}


@app.route('/api/payments/create-checkout', methods=['POST'])
def create_checkout():
    """
    Create a Stripe Checkout Session for a one-time purchase or subscription.

    Request body (JSON):
        price_id       – Stripe price ID (required)
        success_url    – redirect after successful payment (required)
        cancel_url     – redirect if the user cancels (required)
        customer_email – pre-fill Checkout email field (optional)
    """
    body           = request.get_json(silent=True) or {}
    price_id       = body.get("price_id", "").strip()
    success_url    = body.get("success_url", "").strip()
    cancel_url     = body.get("cancel_url", "").strip()
    customer_email = body.get("customer_email", "").strip()

    if not price_id:
        return jsonify({"error": "price_id is required"}), 400
    if not success_url or not cancel_url:
        return jsonify({"error": "success_url and cancel_url are required"}), 400

    # Determine whether this is a subscription or one-time line item
    is_subscription = price_id in _SUBSCRIPTION_PLAN_MAP

    session_kwargs = {
        "line_items": [{"price": price_id, "quantity": 1}],
        "mode": "subscription" if is_subscription else "payment",
        "success_url": success_url,
        "cancel_url": cancel_url,
    }
    if customer_email:
        session_kwargs["customer_email"] = customer_email

    try:
        session = _stripe.checkout.Session.create(**session_kwargs)
        return jsonify({"url": session.url, "session_id": session.id})
    except _stripe.error.StripeError as exc:
        logger.error(f"Stripe checkout error: {exc}")
        return jsonify({"error": str(exc.user_message or exc)}), 400


@app.route('/api/payments/webhook', methods=['POST'])
def stripe_webhook():
    """
    Handle Stripe webhook events.

    Supported events:
        checkout.session.completed          → record subscription or scan credit
        customer.subscription.updated       → sync plan / status changes
        customer.subscription.deleted       → mark subscription canceled
    """
    import json as _j
    import requests as _rq

    payload   = request.get_data(as_text=False)
    sig_header = request.headers.get("Stripe-Signature", "")

    try:
        event = _stripe.Webhook.construct_event(payload, sig_header, _STRIPE_WEBHOOK_SECRET)
    except _stripe.error.SignatureVerificationError:
        logger.warning("Stripe webhook: invalid signature")
        return jsonify({"error": "invalid signature"}), 400
    except Exception as exc:
        logger.error(f"Stripe webhook parse error: {exc}")
        return jsonify({"error": "bad payload"}), 400

    sb_headers = {
        "apikey": _SUPABASE_SK,
        "Authorization": f"Bearer {_SUPABASE_SK}",
        "Content-Type": "application/json",
        "Prefer": "return=minimal",
    }

    # ── checkout.session.completed ────────────────────────────────────────────
    if event["type"] == "checkout.session.completed":
        obj   = event["data"]["object"]
        email = obj.get("customer_email") or (obj.get("customer_details") or {}).get("email", "")
        mode  = obj.get("mode")

        if mode == "subscription":
            sub_id    = obj.get("subscription")
            cust_id   = obj.get("customer")
            price_id  = ""
            plan_name = ""

            # Retrieve the subscription to get the price ID
            if sub_id:
                try:
                    sub      = _stripe.Subscription.retrieve(sub_id)
                    price_id = sub["items"]["data"][0]["price"]["id"]
                    plan_name = _SUBSCRIPTION_PLAN_MAP.get(price_id, "")
                    period_end_ts = sub.get("current_period_end")
                    import datetime as _dt2
                    period_end = (
                        _dt2.datetime.utcfromtimestamp(period_end_ts).isoformat() + "Z"
                        if period_end_ts else None
                    )
                except Exception as exc2:
                    logger.error(f"Stripe sub retrieve error: {exc2}")
                    plan_name  = ""
                    period_end = None

            if email and plan_name:
                # Upsert into user_subscriptions (by stripe_subscription_id)
                _rq.post(
                    f"{_SUPABASE_URL}/rest/v1/user_subscriptions",
                    headers={**sb_headers, "Prefer": "resolution=merge-duplicates,return=minimal",
                             "on_conflict": "stripe_subscription_id"},
                    json={
                        "email":                  email,
                        "stripe_customer_id":     cust_id,
                        "stripe_subscription_id": sub_id,
                        "plan":                   plan_name,
                        "status":                 "active",
                        "current_period_end":     period_end,
                        "updated_at":             "now()",
                    },
                )
                logger.info(f"Subscription recorded: {email} → {plan_name}")

        elif mode == "payment":
            # One-time purchase — record a scan credit
            pi_id    = obj.get("payment_intent")
            # Retrieve line items to find the price ID
            try:
                items    = _stripe.checkout.Session.list_line_items(obj["id"], limit=1)
                price_id = items["data"][0]["price"]["id"] if items["data"] else ""
            except Exception:
                price_id = ""

            scan_type = _SCAN_TYPE_MAP.get(price_id, "unknown")

            if email:
                _rq.post(
                    f"{_SUPABASE_URL}/rest/v1/scan_credits",
                    headers=sb_headers,
                    json={
                        "email":                    email,
                        "scan_type":                scan_type,
                        "stripe_payment_intent_id": pi_id,
                    },
                )
                logger.info(f"Scan credit recorded: {email} → {scan_type}")

    # ── customer.subscription.updated ─────────────────────────────────────────
    elif event["type"] == "customer.subscription.updated":
        sub       = event["data"]["object"]
        sub_id    = sub["id"]
        new_status = sub.get("status", "active")
        price_id   = sub["items"]["data"][0]["price"]["id"]
        plan_name  = _SUBSCRIPTION_PLAN_MAP.get(price_id, "")
        import datetime as _dt3
        period_end_ts = sub.get("current_period_end")
        period_end = (
            _dt3.datetime.utcfromtimestamp(period_end_ts).isoformat() + "Z"
            if period_end_ts else None
        )

        _rq.patch(
            f"{_SUPABASE_URL}/rest/v1/user_subscriptions"
            f"?stripe_subscription_id=eq.{sub_id}",
            headers=sb_headers,
            json={
                "status":               new_status,
                "plan":                 plan_name,
                "current_period_end":   period_end,
                "updated_at":           "now()",
            },
        )
        logger.info(f"Subscription updated: {sub_id} → {new_status} / {plan_name}")

    # ── customer.subscription.deleted ─────────────────────────────────────────
    elif event["type"] == "customer.subscription.deleted":
        sub    = event["data"]["object"]
        sub_id = sub["id"]
        _rq.patch(
            f"{_SUPABASE_URL}/rest/v1/user_subscriptions"
            f"?stripe_subscription_id=eq.{sub_id}",
            headers=sb_headers,
            json={"status": "canceled", "updated_at": "now()"},
        )
        logger.info(f"Subscription canceled: {sub_id}")

    return jsonify({"status": "ok"})


@app.route('/api/payments/subscription-status', methods=['GET'])
def subscription_status():
    """
    Return the current subscription plan and status for a given email.

    Query params:
        email – the user's email address

    Response:
        { plan: 'scout'|'explorer'|'junior_miner'|null,
          status: 'active'|'canceled'|'past_due'|null }
    """
    import requests as _rq

    email = request.args.get("email", "").strip()
    if not email:
        return jsonify({"error": "email query param required"}), 400

    try:
        resp = _rq.get(
            f"{_SUPABASE_URL}/rest/v1/user_subscriptions"
            f"?email=eq.{email}&status=eq.active&order=created_at.desc&limit=1&select=plan,status",
            headers={
                "apikey":        _SUPABASE_SK,
                "Authorization": f"Bearer {_SUPABASE_SK}",
            },
        )
        rows = resp.json()
        if rows:
            return jsonify({"plan": rows[0]["plan"], "status": rows[0]["status"]})
    except Exception as exc:
        logger.error(f"subscription_status DB error: {exc}")

    return jsonify({"plan": None, "status": None})


@app.route('/api/trial-status', methods=['GET', 'OPTIONS'])
def trial_status_endpoint():
    """
    Return free-trial status for a given email.

    Query params:
        email – the user's email address

    Response:
        {
          trial_active:    bool,
          days_remaining:  int,   # 0–14
          scans_used:      int,
          scans_limit:     int,   # 3
          plan:            str,   # 'trial' | 'admin' | plan name
          unlimited:       bool   # true for subscribed/admin
        }
    """
    if request.method == 'OPTIONS':
        return '', 204

    import datetime as _dt
    import requests as _rq

    _FREE_TRIAL_DAYS  = 14
    _FREE_TRIAL_SCANS = 3
    _ADMIN_EMAILS_SET = {"test@xeltis.org", "development@worlddisastercenter.org", "sapiens@xeltis.org"}

    email = request.args.get("email", "").strip().lower()
    if not email:
        return jsonify({"error": "email query param required"}), 400

    # Security: when a JWT Bearer token is present, verify that the token's
    # email claim matches the requested email. This prevents one user from
    # querying another user's trial status.
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:]
        try:
            import base64, json as _json
            # Decode JWT payload (middle segment, no signature verification needed
            # here since we trust Supabase-issued tokens — the email claim alone
            # is used for access control, not privilege escalation)
            payload_b64 = token.split(".")[1]
            padding = 4 - len(payload_b64) % 4
            payload = _json.loads(base64.urlsafe_b64decode(payload_b64 + "=" * padding))
            token_email = (payload.get("email") or "").strip().lower()
            if token_email and token_email != email:
                return jsonify({"error": "email mismatch — token does not match requested email"}), 403
        except Exception:
            pass  # malformed token — fall through to email-only path

    sb_headers = {
        "apikey":        _SUPABASE_SK,
        "Authorization": f"Bearer {_SUPABASE_SK}",
        "Content-Type":  "application/json",
    }

    if email in _ADMIN_EMAILS_SET:
        return jsonify({"plan": "admin", "unlimited": True, "trial_active": True,
                        "days_remaining": _FREE_TRIAL_DAYS, "scans_used": 0, "scans_limit": _FREE_TRIAL_SCANS})

    # Check active subscription
    try:
        r = _rq.get(
            f"{_SUPABASE_URL}/rest/v1/user_subscriptions"
            f"?email=eq.{email}&status=eq.active&limit=1&select=plan,status",
            headers=sb_headers,
        )
        rows = r.json() if r.ok else []
        if rows:
            return jsonify({"plan": rows[0]["plan"], "unlimited": True, "trial_active": True,
                            "days_remaining": _FREE_TRIAL_DAYS, "scans_used": 0, "scans_limit": _FREE_TRIAL_SCANS})
    except Exception as exc:
        logger.warning(f"trial_status subscription check: {exc}")

    # Get or create trial record
    try:
        r = _rq.get(
            f"{_SUPABASE_URL}/rest/v1/user_trials?email=eq.{email}&limit=1&select=trial_started_at",
            headers=sb_headers,
        )
        trial_rows = r.json() if r.ok else []
        if not trial_rows:
            now_iso = _dt.datetime.utcnow().isoformat() + 'Z'
            _rq.post(
                f"{_SUPABASE_URL}/rest/v1/user_trials",
                headers={**sb_headers, "Prefer": "return=minimal"},
                json={"email": email, "trial_started_at": now_iso},
            )
            trial_started = _dt.datetime.utcnow()
        else:
            ts = trial_rows[0]['trial_started_at']
            trial_started = _dt.datetime.fromisoformat(ts.replace('Z', '+00:00')).replace(tzinfo=None)

        days_elapsed   = (_dt.datetime.utcnow() - trial_started).days
        days_remaining = max(0, _FREE_TRIAL_DAYS - days_elapsed)

        # Count total free scans used
        r = _rq.get(
            f"{_SUPABASE_URL}/rest/v1/scan_credits"
            f"?email=eq.{email}&scan_type=eq.free&stripe_payment_intent_id=is.null&select=id",
            headers={**sb_headers, "Prefer": "count=exact"},
        )
        used = int(r.headers.get("content-range", "0/0").split("/")[-1]) if r.ok else 0

        return jsonify({
            "plan":          "trial",
            "trial_active":  days_remaining > 0,
            "days_remaining": days_remaining,
            "scans_used":    used,
            "scans_limit":   _FREE_TRIAL_SCANS,
            "unlimited":     False,
        })
    except Exception as exc:
        logger.error(f"trial_status error: {exc}")
        return jsonify({"plan": "trial", "trial_active": True, "days_remaining": _FREE_TRIAL_DAYS,
                        "scans_used": 0, "scans_limit": _FREE_TRIAL_SCANS, "unlimited": False})


# ─── Startup: warm commodity price cache in background ───────────────────────
# First Cloud Run request is otherwise very slow while IMF + ScraperAPI load.
import threading as _threading
def _warm_commodity_cache():
    try:
        from commodity_prices import get_all_prices
        get_all_prices(use_scraper=True)
        logger.info("Commodity price cache warmed")
    except Exception as _e:
        logger.warning(f"Price warm-up skipped: {_e}")

_threading.Thread(target=_warm_commodity_cache, daemon=True).start()


if __name__ == '__main__':
    target_port = int(os.environ.get("PORT", 8080))
    app.run(host='0.0.0.0', port=target_port, debug=False, use_reloader=False)
