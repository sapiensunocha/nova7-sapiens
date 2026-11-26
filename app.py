import os
import logging
from flask import Flask, jsonify, request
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

# ─── Xeltis AI Chat — Claude-powered assistant for training sessions ──────────
@app.route('/api/ai/chat', methods=['POST'])
def ai_chat():
    import anthropic as _anthropic
    body = request.get_json(silent=True) or {}
    messages = body.get('messages', [])
    session_ctx = body.get('session_context', '')

    if not messages:
        return jsonify({"error": "No messages provided"}), 400

    system = (
        "You are Xeltis AI, an intelligent assistant specialized in humanitarian data analysis, "
        "reporting, and AI-assisted productivity for NGO and development sector professionals.\n\n"
        "Today you are supporting the MADINI training session on AI + Word + PowerPoint "
        "(26 November 2026, 15h30–17h30, Goma/Bukavu, led by Dr. Sapiens Ndatabaye Kanyunyi).\n\n"
        "── MADINI EXERCISE DATA (fictitious) ────────────────────────────────\n"
        "Indicateur          | Prévu  | Réalisé | Taux\n"
        "Ateliers            | 12     | 10      | 83.3 %\n"
        "Participants        | 240    | 218     | 90.8 % (dont 126 femmes)\n"
        "Budget (USD)        | 25 000 | 21 400  | 85.6 % — Restant : 3 600 USD\n"
        "Plaintes traitées   | 45     | 38      | 84.4 %\n"
        "3 missions reportées pour difficultés logistiques.\n\n"
        "── ERREURS VOLONTAIRES DANS V2 (à détecter) ────────────────────────\n"
        "Ateliers : 11 (correct : 10) | Participation : 95 % (correct : 90.8 %) | "
        "Dépenses : 22 400 USD (correct : 21 400) | Plaintes : 40 (correct : 38)\n\n"
        "── CE QUE TU PEUX FAIRE ─────────────────────────────────────────────\n"
        "1. Rédiger un rapport MADINI à partir de données brutes\n"
        "2. Détecter les incohérences entre V1 et V2\n"
        "3. Générer un résumé exécutif (max 150 mots)\n"
        "4. Créer un plan de diapositives PowerPoint\n"
        "5. Vérifier les taux et calculs\n"
        "6. Croiser plusieurs sources de données\n"
        "7. Remplir un modèle institutionnel section par section\n"
        "8. Répondre à toute question sur IA / Word / PowerPoint\n\n"
        "── RÈGLES ABSOLUES ──────────────────────────────────────────────────\n"
        "- Réponds dans la langue de l'utilisateur (français ou anglais)\n"
        "- Cite toujours la source (fichier, cellule ou rubrique) pour chaque chiffre\n"
        "- N'invente aucune donnée absente — marque [À COMPLÉTER]\n"
        "- Ne corrige jamais silencieusement une erreur : signale-la explicitement\n"
        "- Si on te demande de calculer un taux, montre le calcul\n"
    )

    if session_ctx:
        system += f"\n\n── CONTEXTE ADDITIONNEL ─────────────────────────────────────────────\n{session_ctx}"

    try:
        client = _anthropic.Anthropic(api_key=os.getenv('ANTHROPIC_API_KEY'))
        response = client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=1500,
            system=system,
            messages=messages,
        )
        return jsonify({"content": response.content[0].text})
    except Exception as e:
        logger.error(f"AI chat error: {e}")
        return jsonify({"error": str(e)}), 500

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
    for s in (sessions or []):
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
