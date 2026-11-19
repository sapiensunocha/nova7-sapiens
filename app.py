import os
import logging
from flask import Flask, jsonify, request
from werkzeug.middleware.proxy_fix import ProxyFix
from dotenv import load_dotenv

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("XELTIS_MASTER")

load_dotenv()

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

# ── CORS ──────────────────────────────────────────────────────────────────────
ALLOWED_ORIGINS = [
    "https://app.xeltis.org",
    "https://defense.xeltis.org",
    "https://nova7-mining.fly.dev",
    "https://web-production-86bdc.up.railway.app",
    "http://localhost:5173",
    "http://localhost:5174",
    "http://localhost:8080",
]

def apply_cors_headers(headers, origin):
    if origin in ALLOWED_ORIGINS:
        headers['Access-Control-Allow-Origin'] = origin
    else:
        headers['Access-Control-Allow-Origin'] = ALLOWED_ORIGINS[0]
    headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS'
    headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization, X-Requested-With, Accept'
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
        return getattr(mod, 'app', mod)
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

_ZOOM_ACCOUNT_ID  = os.getenv('ZOOM_ACCOUNT_ID',  '2PQ7fQ4eS4C7HhSiTHJFHg')
_ZOOM_CLIENT_ID   = os.getenv('ZOOM_CLIENT_ID',   'Zr19rgQZQ4qmT_TMyi4mtw')
_ZOOM_CLIENT_SEC  = os.getenv('ZOOM_CLIENT_SEC',  'w7JB2f87OONfwmPGeNQdEFx0y2n8mbxp')
_ZOOM_HOOK_SECRET = os.getenv('ZOOM_HOOK_SECRET', '_N8zHNpkTKqFDTAMRyarqQ')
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
