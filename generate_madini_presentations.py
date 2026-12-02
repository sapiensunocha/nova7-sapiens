"""
Generate 7 professional HTML presentations for MADINI sessions.
Uploads each to GCS, links in Supabase learning_session_documents.
"""
import os, base64, requests, subprocess, json, tempfile
from pathlib import Path
from dotenv import load_dotenv
load_dotenv()

URL = os.getenv("SUPABASE_URL")
KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY")
H   = {"apikey": KEY, "Authorization": f"Bearer {KEY}", "Content-Type": "application/json", "Prefer": "return=minimal"}
H_rep = {**H, "Prefer": "return=representation"}

LOGO = "https://xeltis-frontend-382117221028.us-central1.run.app/xeltis-logo.png"
GCS_BUCKET = "wdc-portal-media"
GCS_PREFIX = "madini/presentations"

def get_sessions():
    r = requests.get(f"{URL}/rest/v1/learning_live_sessions?select=id,title&order=scheduled_at", headers=H)
    return r.json()

sessions_data = get_sessions()
S_MAP = {s["title"][:30]: s["id"] for s in sessions_data}

def sid(partial):
    for t, i in S_MAP.items():
        if partial.lower() in t.lower():
            return i
    raise ValueError(f"Not found: {partial}")

# ─── CSS base ──────────────────────────────────────────────────────────────────
CSS = """
<style>
  @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800;900&display=swap');
  :root {
    --blue: #0a2e6e;
    --gold: #c9a84c;
    --accent: #009edb;
    --bg: #f0f4f8;
    --white: #ffffff;
    --text: #1a2744;
    --muted: #6b7a99;
    --border: #d1dbe8;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Inter', Arial, sans-serif; background: var(--bg); color: var(--text); }

  .slide {
    width: 297mm; min-height: 167mm;
    background: white;
    margin: 12mm auto;
    padding: 0;
    border-radius: 4px;
    box-shadow: 0 4px 24px rgba(0,0,0,.12);
    overflow: hidden;
    page-break-inside: avoid;
    position: relative;
  }

  /* ── cover slide ── */
  .slide.cover {
    background: linear-gradient(135deg, #0a2e6e 0%, #0d3d8c 60%, #1a5276 100%);
    min-height: 185mm;
    display: flex; flex-direction: column;
  }
  .cover-header { padding: 10mm 14mm 0; display: flex; align-items: center; justify-content: space-between; }
  .cover-logo { height: 18mm; }
  .cover-tag { background: rgba(201,168,76,.2); border: 1px solid var(--gold); color: var(--gold);
               font-size: 10px; font-weight: 700; letter-spacing: 2px; padding: 4px 10px; border-radius: 2px; }
  .cover-body { flex: 1; padding: 10mm 14mm; display: flex; flex-direction: column; justify-content: center; }
  .cover-label { font-size: 11px; font-weight: 600; letter-spacing: 3px; color: var(--accent); text-transform: uppercase; margin-bottom: 6mm; }
  .cover-title { font-size: 32px; font-weight: 900; color: white; line-height: 1.15; margin-bottom: 5mm; }
  .cover-sub { font-size: 13px; color: rgba(255,255,255,.65); line-height: 1.6; max-width: 200mm; }
  .cover-footer { padding: 7mm 14mm; display: flex; align-items: center; justify-content: space-between;
                  border-top: 1px solid rgba(255,255,255,.12); }
  .cover-org { font-size: 10px; color: rgba(255,255,255,.5); }
  .cover-date { font-size: 10px; color: rgba(255,255,255,.5); }

  /* ── agenda slide ── */
  .slide.agenda { padding: 10mm 14mm; }
  .section-tag { display: inline-block; background: var(--accent); color: white;
                 font-size: 9px; font-weight: 700; letter-spacing: 2px; padding: 3px 8px;
                 border-radius: 2px; margin-bottom: 4mm; text-transform: uppercase; }
  .slide-title { font-size: 24px; font-weight: 800; color: var(--blue); margin-bottom: 7mm; line-height: 1.2; }
  .agenda-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 4mm; }
  .agenda-item { display: flex; align-items: flex-start; gap: 3mm; padding: 4mm;
                  border-radius: 3px; background: var(--bg); border-left: 3px solid var(--accent); }
  .agenda-num { font-size: 18px; font-weight: 900; color: var(--accent); line-height: 1; min-width: 7mm; }
  .agenda-text { font-size: 11px; font-weight: 600; color: var(--blue); line-height: 1.4; }

  /* ── content slide ── */
  .slide.content { display: flex; flex-direction: column; }
  .slide-top-bar { height: 2mm; background: linear-gradient(90deg, var(--blue), var(--accent)); }
  .slide-inner { padding: 8mm 14mm; flex: 1; }
  .content-cols { display: grid; grid-template-columns: 1fr 1fr; gap: 8mm; align-items: start; }
  .content-cols.single { grid-template-columns: 1fr; }
  .content-cols.thirds { grid-template-columns: 1fr 1fr 1fr; gap: 5mm; }

  .bullet-list { list-style: none; }
  .bullet-list li { display: flex; align-items: flex-start; gap: 3mm; margin-bottom: 3mm; font-size: 11.5px; line-height: 1.55; color: var(--text); }
  .bullet-list li::before { content: "▸"; color: var(--accent); font-size: 10px; margin-top: 2px; flex-shrink: 0; }
  .bullet-list li strong { color: var(--blue); }

  .info-box { background: linear-gradient(135deg, #e8f4fd, #f0f8ff); border-left: 3px solid var(--accent);
              padding: 4mm 5mm; border-radius: 0 3px 3px 0; margin-top: 4mm; }
  .info-box p { font-size: 11px; color: var(--text); line-height: 1.6; }

  .highlight-box { background: linear-gradient(135deg, #fff8e7, #fffbf0); border-left: 3px solid var(--gold);
                   padding: 4mm 5mm; border-radius: 0 3px 3px 0; margin-top: 4mm; }
  .highlight-box p { font-size: 11px; color: var(--text); line-height: 1.6; }

  .kpi-card { background: var(--blue); color: white; padding: 5mm; border-radius: 3px; text-align: center; }
  .kpi-value { font-size: 28px; font-weight: 900; color: var(--gold); line-height: 1; }
  .kpi-label { font-size: 10px; color: rgba(255,255,255,.7); margin-top: 2mm; }

  .step-card { background: var(--bg); border-top: 3px solid var(--accent); padding: 4mm; border-radius: 0 0 3px 3px; }
  .step-num { font-size: 20px; font-weight: 900; color: var(--accent); }
  .step-title { font-size: 11px; font-weight: 700; color: var(--blue); margin-top: 1mm; }
  .step-text { font-size: 10px; color: var(--muted); margin-top: 1mm; line-height: 1.4; }

  .exercise-box { background: linear-gradient(135deg, #f0f8f0, #e8f5e8); border: 1px solid #a8d5a8;
                  border-radius: 4px; padding: 5mm; }
  .exercise-title { font-size: 12px; font-weight: 700; color: #2d7d2d; display: flex; align-items: center; gap: 2mm; }
  .exercise-title::before { content: "✏️"; }
  .exercise-text { font-size: 11px; color: var(--text); margin-top: 2mm; line-height: 1.6; }

  /* ── section divider ── */
  .slide.divider { background: linear-gradient(135deg, #0a2e6e, #0d3d8c); display: flex;
                    align-items: center; justify-content: center; min-height: 100mm; }
  .divider-inner { text-align: center; }
  .divider-num { font-size: 72px; font-weight: 900; color: rgba(255,255,255,.08); line-height: 1; }
  .divider-title { font-size: 26px; font-weight: 800; color: white; margin-top: -20px; }
  .divider-sub { font-size: 13px; color: rgba(255,255,255,.5); margin-top: 3mm; }

  /* ── closing slide ── */
  .slide.closing { background: linear-gradient(135deg, #0a2e6e, #0d3d8c); display: flex;
                   flex-direction: column; align-items: center; justify-content: center;
                   min-height: 140mm; padding: 14mm; }
  .closing img { height: 20mm; margin-bottom: 8mm; }
  .closing h2 { font-size: 26px; font-weight: 900; color: white; text-align: center; margin-bottom: 4mm; }
  .closing p { font-size: 12px; color: rgba(255,255,255,.65); text-align: center; line-height: 1.7; max-width: 200mm; }
  .closing-cta { margin-top: 7mm; display: flex; gap: 4mm; }
  .cta-btn { padding: 3mm 7mm; border-radius: 2px; font-size: 11px; font-weight: 700; cursor: pointer; }
  .cta-primary { background: var(--gold); color: var(--blue); }
  .cta-secondary { background: transparent; border: 1px solid rgba(255,255,255,.4); color: white; }

  /* ── slide footer ── */
  .slide-footer { padding: 3mm 14mm; display: flex; align-items: center; justify-content: space-between;
                  border-top: 1px solid var(--border); background: var(--bg); }
  .footer-left { font-size: 9px; color: var(--muted); }
  .footer-right { font-size: 9px; color: var(--muted); }

  @media print {
    body { background: white; }
    .slide { margin: 0; box-shadow: none; border-radius: 0; page-break-after: always; }
    @page { margin: 0; size: A4 landscape; }
  }
</style>
"""

def header(logo=LOGO):
    return f'<img src="{logo}" class="cover-logo" alt="Xeltis" onerror="this.style.display=\'none\'">'

def footer(title, page_num, total):
    return f'''
<div class="slide-footer">
  <span class="footer-left">MADINI — {title}</span>
  <span class="footer-right">International Alert RDC · BEST RDC · Xeltis &nbsp;|&nbsp; {page_num}/{total}</span>
</div>'''

def wrap(title, num_pages, *slides):
    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>MADINI — {title}</title>
{CSS}
</head>
<body>
{''.join(slides)}
</body>
</html>"""
    return html

# ══════════════════════════════════════════════════════════════════════════════
#  PRESENTATIONS
# ══════════════════════════════════════════════════════════════════════════════

PRESENTATIONS = {}

# helper — single content slide
def slide(tag, title, body, page_num, total, session_title):
    return f'''<div class="slide content">
  <div class="slide-top-bar"></div>
  <div class="slide-inner">
    <span class="section-tag">{tag}</span>
    <div class="slide-title">{title}</div>
    {body}
  </div>
  {footer(session_title, page_num, total)}
</div>'''

def cover_slide(session_num, tag, title, subtitle, org="International Alert RDC · BEST RDC · Xeltis", logo=LOGO):
    return f'''<div class="slide cover">
  <div class="cover-header">
    <img src="{logo}" class="cover-logo" alt="Xeltis" onerror="this.style.display:none">
    <span class="cover-tag">MADINI · {tag}</span>
  </div>
  <div class="cover-body">
    <div class="cover-label">Session {session_num}</div>
    <div class="cover-title">{title}</div>
    <div class="cover-sub">{subtitle}</div>
  </div>
  <div class="cover-footer">
    <span class="cover-org">{org}</span>
    <span class="cover-date">Programme MADINI 2026</span>
  </div>
</div>'''

def agenda_slide(session_title, items, page_num, total):
    rows = "".join(f'<div class="agenda-item"><span class="agenda-num">{i+1}</span><span class="agenda-text">{it}</span></div>' for i,it in enumerate(items))
    return f'''<div class="slide agenda">
  <span class="section-tag">Aperçu de la session</span>
  <div class="slide-title">Au programme aujourd\'hui</div>
  <div class="agenda-grid">{rows}</div>
  {footer(session_title, page_num, total)}
</div>'''

def closing_slide(next_session, cta1="Exercices en ligne", cta2="Quiz d'évaluation", logo=LOGO):
    return f'''<div class="slide closing">
  <img src="{logo}" alt="Xeltis" onerror="this.style.display:none">
  <h2>Continuez à pratiquer !</h2>
  <p>{next_session}<br>Complétez les exercices en ligne et le quiz sur la plateforme MADINI.</p>
  <div class="closing-cta">
    <span class="cta-btn cta-primary">{cta1}</span>
    <span class="cta-btn cta-secondary">{cta2}</span>
  </div>
  <p style="margin-top:8mm;font-size:10px;opacity:.4">International Alert RDC · BEST RDC · Xeltis · Programme MADINI 2026</p>
</div>'''

# ──────────────────────────────────────────────────────────────────────────────
#  UPLOAD TO GCS + LINK IN SUPABASE
# ══════════════════════════════════════════════════════════════════════════════

def upload_presentation(key, pdata):
    filename = pdata["filename"]
    html_content = pdata["html"]
    session_id = pdata["session_id"]
    title = pdata["title"]
    gcs_path = f"{GCS_PREFIX}/{filename}"

    # Write temp file
    with tempfile.NamedTemporaryFile(mode='w', suffix='.html', delete=False, encoding='utf-8') as f:
        f.write(html_content)
        tmp_path = f.name

    # Upload to GCS
    result = subprocess.run([
        "gcloud", "storage", "cp", tmp_path,
        f"gs://{GCS_BUCKET}/{gcs_path}",
        "--project=white-setting-405903"
    ], capture_output=True, text=True)

    if result.returncode != 0:
        print(f"  ❌ GCS upload failed: {result.stderr[:200]}")
        return None

    # Make public
    subprocess.run([
        "gcloud", "storage", "objects", "update",
        f"gs://{GCS_BUCKET}/{gcs_path}",
        "--add-acl-grant=entity=allUsers,role=READER",
        "--project=white-setting-405903"
    ], capture_output=True)

    public_url = f"https://storage.googleapis.com/{GCS_BUCKET}/{gcs_path}"

    # Update presentation_url on session
    requests.patch(
        f"{URL}/rest/v1/learning_live_sessions?id=eq.{session_id}",
        headers=H, json={"presentation_url": public_url}
    )

    # Link in learning_session_documents
    doc = {
        "session_id": session_id,
        "title": f"Présentation complète — {title.split('—')[1].strip() if '—' in title else title}",
        "url": public_url,
        "type": "presentation",
        "description": "Présentation complète téléchargeable (HTML → imprimer en PDF)",
    }
    r = requests.post(f"{URL}/rest/v1/learning_session_documents", headers=H, json=doc)
    if r.status_code not in (200, 201):
        print(f"  ⚠️  Doc link failed: {r.text[:100]}")

    import os
    os.unlink(tmp_path)
    print(f"  ✅ {filename} → {public_url[:60]}...")
    return public_url

print("\n── Generating & uploading presentations ──")
# ──────────────────────────────────────────────────────────────────────────────
# SESSION 0 — Cadrage & Diagnostic  (15 slides)
# ──────────────────────────────────────────────────────────────────────────────
_s0 = "Cadrage & Diagnostic"
_T0 = 15
def _f0(n): return footer(_s0, n, _T0)

PRESENTATIONS["session0"] = {
  "session_id": sid("cadrage"),
  "title": "Session 0 — Cadrage & Diagnostic",
  "filename": "MADINI_Session0_Cadrage_Diagnostic.html",
  "html": wrap(_s0, _T0,
    cover_slide(0, "PROGRAMME", "Cadrage &amp; Diagnostic<br>du Programme MADINI",
      "Bienvenue dans MADINI — Mécanisme d'Appui au Développement des Industries Numériques et Informatiques. Cette session inaugure notre parcours de transformation numérique commun : présentation du programme, diagnostic des niveaux et constitution des groupes de travail.",
    ),
    agenda_slide(_s0, [
      "Qu'est-ce que MADINI ? — Objectifs et partenaires",
      "Calendrier et modalités pratiques",
      "Référentiel CRCN — 5 compétences numériques",
      "Constitution des 7 groupes métiers",
      "Diagnostic participatif des compétences",
      "Aperçu Microsoft 365 et de l'IA générative",
      "Vos objectifs personnels et pacte d'engagement",
    ], 2, _T0),

    slide("Le Programme", "Qu'est-ce que le Programme MADINI ?",
      '''<div class="content-cols">
  <div>
    <ul class="bullet-list">
      <li><strong>MADINI</strong> = Mécanisme d'Appui au Développement des Industries Numériques et Informatiques</li>
      <li>Initiative portée par <strong>International Alert RDC</strong> et <strong>BEST RDC</strong>, mise en œuvre par <strong>Xeltis</strong></li>
      <li>Cible : <strong>38 professionnels</strong> du secteur extractif et de la gouvernance en RDC</li>
      <li><strong>7 sessions</strong> de formation intensive sur les outils numériques avancés et l'IA générative</li>
      <li>Approche pédagogique <strong>participative et terrain</strong> — partir des réalités quotidiennes</li>
      <li>Résultat attendu : autonomie numérique et <strong>gains de productivité mesurables</strong></li>
    </ul>
  </div>
  <div>
    <div class="kpi-card"><div class="kpi-value">38</div><div class="kpi-label">Professionnels formés en 7 sessions</div></div>
    <div class="kpi-card" style="margin-top:4mm"><div class="kpi-value">7</div><div class="kpi-label">Groupes métiers — Finance, MEAL, Achats, Plaintes, Gouvernance, Gestion de projet, Direction</div></div>
    <div class="info-box" style="margin-top:4mm"><p>💡 MADINI s'inscrit dans la stratégie de transformation numérique d'International Alert RDC pour renforcer l'impact des programmes extractifs.</p></div>
  </div>
</div>''', 3, _T0, _s0),

    slide("Partenaires", "Les Partenaires du Programme",
      '''<div class="content-cols thirds">
  <div class="step-card" style="border-top-color:var(--blue)">
    <div class="step-num">🌍</div>
    <div class="step-title">International Alert RDC</div>
    <div class="step-text">Organisation internationale de consolidation de la paix. Commanditaire principal du programme et porteur institutionnel.</div>
  </div>
  <div class="step-card" style="border-top-color:var(--gold)">
    <div class="step-num">🏢</div>
    <div class="step-title">BEST RDC</div>
    <div class="step-text">Bureau d'Études et de Services Techniques — partenaire d'implémentation terrain et ancrage local.</div>
  </div>
  <div class="step-card" style="border-top-color:var(--accent)">
    <div class="step-num">💡</div>
    <div class="step-title">Xeltis</div>
    <div class="step-text">Entreprise spécialisée en transformation numérique — conception pédagogique, formation et plateforme d'apprentissage MADINI.</div>
  </div>
</div>
<div class="info-box" style="margin-top:5mm"><p>📋 <strong>Gouvernance du programme :</strong> Comité de pilotage trimestriel International Alert + BEST + Xeltis. Évaluation continue via la plateforme MADINI (exercices, quiz, présence).</p></div>''', 4, _T0, _s0),

    slide("Le Parcours", "7 Sessions — Du Diagnostic à l'Intégration",
      '''<div class="content-cols single">
  <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:3mm;margin-bottom:5mm">
    <div style="background:var(--blue);color:white;padding:4mm;border-radius:3px;text-align:center">
      <div style="font-size:18px;font-weight:900">S0</div>
      <div style="font-size:9px;margin-top:1mm;opacity:.8">Cadrage &amp; Diagnostic</div>
    </div>
    <div style="background:var(--accent);color:white;padding:4mm;border-radius:3px;text-align:center">
      <div style="font-size:18px;font-weight:900">S1</div>
      <div style="font-size:9px;margin-top:1mm;opacity:.8">IA Générative</div>
    </div>
    <div style="background:var(--accent);color:white;padding:4mm;border-radius:3px;text-align:center">
      <div style="font-size:18px;font-weight:900">S2</div>
      <div style="font-size:9px;margin-top:1mm;opacity:.8">Word Avancé</div>
    </div>
    <div style="background:var(--accent);color:white;padding:4mm;border-radius:3px;text-align:center">
      <div style="font-size:18px;font-weight:900">S3</div>
      <div style="font-size:9px;margin-top:1mm;opacity:.8">PowerPoint Avancé</div>
    </div>
  </div>
  <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:3mm">
    <div style="background:var(--accent);color:white;padding:4mm;border-radius:3px;text-align:center">
      <div style="font-size:18px;font-weight:900">S4</div>
      <div style="font-size:9px;margin-top:1mm;opacity:.8">Excel Avancé</div>
    </div>
    <div style="background:var(--accent);color:white;padding:4mm;border-radius:3px;text-align:center">
      <div style="font-size:18px;font-weight:900">S5</div>
      <div style="font-size:9px;margin-top:1mm;opacity:.8">Dashboards Excel</div>
    </div>
    <div style="background:var(--gold);color:var(--blue);padding:4mm;border-radius:3px;text-align:center">
      <div style="font-size:18px;font-weight:900">S6</div>
      <div style="font-size:9px;margin-top:1mm;opacity:.7">Intégration &amp; Certification</div>
    </div>
  </div>
  <div class="highlight-box" style="margin-top:4mm"><p>⏱️ <strong>Format :</strong> 1 session = demi-journée (3-4h). Alternance exposé + démonstration + atelier pratique en groupes métiers. Exercices en ligne à compléter entre les sessions.</p></div>
</div>''', 5, _T0, _s0),

    slide("Modalités", "Organisation Pratique de la Formation",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Format pédagogique</p>
    <ul class="bullet-list">
      <li><strong>30%</strong> Apports théoriques et conceptuels</li>
      <li><strong>50%</strong> Démonstrations et ateliers pratiques</li>
      <li><strong>20%</strong> Exercices en ligne sur la plateforme MADINI</li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:3mm;">Outils requis</p>
    <ul class="bullet-list">
      <li>Ordinateur portable avec <strong>Microsoft Office 365</strong> (Word, Excel, PowerPoint)</li>
      <li>Accès à <strong>Internet</strong> (plateforme MADINI + outils IA)</li>
      <li>Compte <strong>Microsoft</strong> personnel ou organisationnel</li>
    </ul>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">La plateforme MADINI</p>
    <ul class="bullet-list">
      <li>Accès aux <strong>présentations</strong> de chaque session à télécharger</li>
      <li><strong>Exercices en ligne</strong> à soumettre après chaque session</li>
      <li><strong>Quiz d'évaluation</strong> par session (8 questions)</li>
      <li>Enregistrements vidéo des sessions disponibles</li>
      <li>Chat et discussion avec le groupe</li>
    </ul>
    <div class="info-box" style="margin-top:3mm"><p>🏆 <strong>Attestation :</strong> Remise à ceux ayant complété les exercices de 4 sessions sur 7 et obtenu ≥ 60% au quiz final.</p></div>
  </div>
</div>''', 6, _T0, _s0),

    slide("CRCN", "Référentiel de Compétences Numériques — CRCN",
      '''<div class="content-cols single">
  <p style="font-size:11px;color:var(--muted);margin-bottom:5mm;">Le CRCN (Cadre de Référence des Compétences Numériques) définit 5 domaines et 7 niveaux de maîtrise. MADINI couvre les domaines 1 à 3 avec un focus sur les niveaux 3 à 5.</p>
  <div style="display:grid;grid-template-columns:repeat(5,1fr);gap:3mm">
    <div style="background:var(--bg);border-top:3px solid var(--blue);padding:4mm;border-radius:0 0 3px 3px">
      <div style="font-size:9px;font-weight:700;color:var(--blue);text-transform:uppercase;letter-spacing:1px">Domaine 1</div>
      <div style="font-size:11px;font-weight:700;color:var(--text);margin-top:2mm">Information &amp; Données</div>
      <div style="font-size:10px;color:var(--muted);margin-top:2mm">Trouver, évaluer, organiser l'information numérique</div>
    </div>
    <div style="background:var(--bg);border-top:3px solid var(--accent);padding:4mm;border-radius:0 0 3px 3px">
      <div style="font-size:9px;font-weight:700;color:var(--accent);text-transform:uppercase;letter-spacing:1px">Domaine 2</div>
      <div style="font-size:11px;font-weight:700;color:var(--text);margin-top:2mm">Communication &amp; Collaboration</div>
      <div style="font-size:10px;color:var(--muted);margin-top:2mm">Partager, interagir, co-produire en ligne</div>
    </div>
    <div style="background:var(--bg);border-top:3px solid var(--gold);padding:4mm;border-radius:0 0 3px 3px">
      <div style="font-size:9px;font-weight:700;color:var(--gold);text-transform:uppercase;letter-spacing:1px">Domaine 3 ★</div>
      <div style="font-size:11px;font-weight:700;color:var(--text);margin-top:2mm">Création de Contenu</div>
      <div style="font-size:10px;color:var(--muted);margin-top:2mm">Documents, présentations, feuilles de calcul</div>
    </div>
    <div style="background:var(--bg);border-top:3px solid #9b59b6;padding:4mm;border-radius:0 0 3px 3px">
      <div style="font-size:9px;font-weight:700;color:#9b59b6;text-transform:uppercase;letter-spacing:1px">Domaine 4</div>
      <div style="font-size:11px;font-weight:700;color:var(--text);margin-top:2mm">Protection &amp; Sécurité</div>
      <div style="font-size:10px;color:var(--muted);margin-top:2mm">Données personnelles, confidentialité, éthique IA</div>
    </div>
    <div style="background:var(--bg);border-top:3px solid #27ae60;padding:4mm;border-radius:0 0 3px 3px">
      <div style="font-size:9px;font-weight:700;color:#27ae60;text-transform:uppercase;letter-spacing:1px">Domaine 5</div>
      <div style="font-size:11px;font-weight:700;color:var(--text);margin-top:2mm">Environnement Technique</div>
      <div style="font-size:10px;color:var(--muted);margin-top:2mm">Matériel, logiciels, dépannage courant</div>
    </div>
  </div>
  <div class="highlight-box" style="margin-top:4mm"><p>⭐ <strong>Focus MADINI :</strong> Domaine 3 (Création de Contenu) aux niveaux 3-5 — de l'utilisation basique à l'automatisation avancée de Word, Excel, PowerPoint et IA.</p></div>
</div>''', 7, _T0, _s0),

    slide("Groupes Métiers", "Les 7 Groupes de Travail MADINI",
      '''<div class="content-cols single">
  <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:3mm;margin-bottom:4mm">
    <div style="border:1px solid var(--border);border-radius:3px;padding:3mm">
      <div style="font-size:9px;font-weight:700;color:var(--accent);text-transform:uppercase">Groupe 1</div>
      <div style="font-size:11px;font-weight:700;color:var(--blue);margin-top:1mm">Finance &amp; Comptabilité</div>
      <div style="font-size:10px;color:var(--muted);margin-top:1mm">Budgets, dépenses, rapports financiers bailleurs</div>
    </div>
    <div style="border:1px solid var(--border);border-radius:3px;padding:3mm">
      <div style="font-size:9px;font-weight:700;color:var(--accent);text-transform:uppercase">Groupe 2</div>
      <div style="font-size:11px;font-weight:700;color:var(--blue);margin-top:1mm">MEAL</div>
      <div style="font-size:10px;color:var(--muted);margin-top:1mm">Suivi-évaluation, indicateurs, qualité des données</div>
    </div>
    <div style="border:1px solid var(--border);border-radius:3px;padding:3mm">
      <div style="font-size:9px;font-weight:700;color:var(--accent);text-transform:uppercase">Groupe 3</div>
      <div style="font-size:11px;font-weight:700;color:var(--blue);margin-top:1mm">Achats &amp; Logistique</div>
      <div style="font-size:10px;color:var(--muted);margin-top:1mm">RFQ, analyse fournisseurs, conformité achats</div>
    </div>
    <div style="border:1px solid var(--border);border-radius:3px;padding:3mm">
      <div style="font-size:9px;font-weight:700;color:var(--accent);text-transform:uppercase">Groupe 4</div>
      <div style="font-size:11px;font-weight:700;color:var(--blue);margin-top:1mm">Redevabilité &amp; Plaintes</div>
      <div style="font-size:10px;color:var(--muted);margin-top:1mm">Mécanismes de plainte, catégorisation, suivi</div>
    </div>
  </div>
  <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:3mm">
    <div style="border:1px solid var(--border);border-radius:3px;padding:3mm">
      <div style="font-size:9px;font-weight:700;color:var(--accent);text-transform:uppercase">Groupe 5</div>
      <div style="font-size:11px;font-weight:700;color:var(--blue);margin-top:1mm">Gouvernance &amp; Conformité</div>
      <div style="font-size:10px;color:var(--muted);margin-top:1mm">ITIE, standards EITI/ICMM, rapports conformité</div>
    </div>
    <div style="border:1px solid var(--border);border-radius:3px;padding:3mm">
      <div style="font-size:9px;font-weight:700;color:var(--accent);text-transform:uppercase">Groupe 6</div>
      <div style="font-size:11px;font-weight:700;color:var(--blue);margin-top:1mm">Gestion de Projet</div>
      <div style="font-size:10px;color:var(--muted);margin-top:1mm">Planification, suivi activités, coordination multi-sites</div>
    </div>
    <div style="border:1px solid var(--border);border-radius:3px;padding:3mm">
      <div style="font-size:9px;font-weight:700;color:var(--accent);text-transform:uppercase">Groupe 7</div>
      <div style="font-size:11px;font-weight:700;color:var(--blue);margin-top:1mm">Direction &amp; Coordination</div>
      <div style="font-size:10px;color:var(--muted);margin-top:1mm">Communication institutionnelle, présentations stratégiques</div>
    </div>
  </div>
  <div class="exercise-box" style="margin-top:4mm"><div class="exercise-title">Exercice 1 en ligne — Diagnostic initial</div><div class="exercise-text">Remplissez votre auto-évaluation des compétences numériques sur la plateforme MADINI (10 min). Évaluez votre niveau sur Word, Excel, PowerPoint, IA de 1 (débutant) à 5 (expert).</div></div>
</div>''', 8, _T0, _s0),

    slide("Diagnostic", "Auto-Évaluation Collective des Compétences",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Échelle de maîtrise (1-5)</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Débutant</div><div class="step-text">J'utilise rarement cet outil. Je connais son existence mais ai besoin d'aide.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Basique</div><div class="step-text">J'effectue les tâches simples seul(e). Je crée des documents, je tape des données.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Intermédiaire</div><div class="step-text">J'utilise les fonctions courantes. Je peux former un débutant sur les bases.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#2d7d2d"><div class="step-num">4</div><div class="step-title">Avancé</div><div class="step-text">J'utilise les fonctions avancées. Je crée des modèles réutilisables.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#8B44AC"><div class="step-num">5</div><div class="step-title">Expert</div><div class="step-text">Je maîtrise toutes les fonctions. Je peux former et dépanner d'autres utilisateurs.</div></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Outils évalués</p>
    <ul class="bullet-list">
      <li><strong>Microsoft Word</strong> — Rédaction, styles, modèles, révision</li>
      <li><strong>Microsoft Excel</strong> — Formules, tableaux croisés, graphiques</li>
      <li><strong>Microsoft PowerPoint</strong> — Présentations, masque, animations</li>
      <li><strong>Outils IA</strong> — ChatGPT, Copilot, utilisation professionnelle</li>
      <li><strong>OneDrive / Teams</strong> — Partage et collaboration en ligne</li>
    </ul>
    <div class="info-box" style="margin-top:3mm"><p>📊 Les résultats collectifs guident le contenu des sessions suivantes — plus de temps sur les points faibles identifiés.</p></div>
  </div>
</div>''', 9, _T0, _s0),

    slide("Microsoft 365", "Tour d'Horizon — Microsoft 365",
      '''<div class="content-cols single">
  <div style="display:grid;grid-template-columns:repeat(5,1fr);gap:3mm;margin-bottom:4mm">
    <div style="text-align:center;padding:4mm;background:var(--bg);border-radius:3px">
      <div style="font-size:22px">📝</div>
      <div style="font-size:11px;font-weight:700;color:var(--blue);margin-top:2mm">Word</div>
      <div style="font-size:9px;color:var(--muted);margin-top:1mm">Rapports professionnels, modèles, publipostage</div>
    </div>
    <div style="text-align:center;padding:4mm;background:var(--bg);border-radius:3px">
      <div style="font-size:22px">📊</div>
      <div style="font-size:11px;font-weight:700;color:var(--blue);margin-top:2mm">Excel</div>
      <div style="font-size:9px;color:var(--muted);margin-top:1mm">Données, formules, TCD, dashboards</div>
    </div>
    <div style="text-align:center;padding:4mm;background:var(--bg);border-radius:3px">
      <div style="font-size:22px">🎯</div>
      <div style="font-size:11px;font-weight:700;color:var(--blue);margin-top:2mm">PowerPoint</div>
      <div style="font-size:9px;color:var(--muted);margin-top:1mm">Présentations institutionnelles, bailleurs</div>
    </div>
    <div style="text-align:center;padding:4mm;background:var(--bg);border-radius:3px">
      <div style="font-size:22px">💬</div>
      <div style="font-size:11px;font-weight:700;color:var(--blue);margin-top:2mm">Teams</div>
      <div style="font-size:9px;color:var(--muted);margin-top:1mm">Réunions, chat, collaboration temps réel</div>
    </div>
    <div style="text-align:center;padding:4mm;background:var(--bg);border-radius:3px">
      <div style="font-size:22px">☁️</div>
      <div style="font-size:11px;font-weight:700;color:var(--blue);margin-top:2mm">OneDrive</div>
      <div style="font-size:9px;color:var(--muted);margin-top:1mm">Stockage cloud, partage, co-édition</div>
    </div>
  </div>
  <div class="content-cols">
    <div class="info-box"><p>🤖 <strong>Microsoft Copilot</strong> — L'assistant IA intégré à tout Microsoft 365. Disponible dans Word, Excel, PowerPoint, Outlook et Teams. Nécessite une licence Copilot M365.</p></div>
    <div class="highlight-box"><p>⭐ <strong>Conseil :</strong> Commencez par OneDrive — sauvegardez tous vos documents dans le cloud avant la formation. Accès de partout, zéro risque de perte.</p></div>
  </div>
</div>''', 10, _T0, _s0),

    slide("IA Générative", "L'Intelligence Artificielle — 1ère Approche",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Qu'est-ce que l'IA générative ?</p>
    <ul class="bullet-list">
      <li>Un logiciel capable de <strong>créer du contenu</strong> (texte, images, code) à partir d'instructions en langage naturel</li>
      <li>Entraîné sur des <strong>milliards de documents</strong> — livres, articles, sites web</li>
      <li>Prédit le texte le plus probable en réponse à votre question</li>
      <li>Ce n'est <strong>pas une intelligence humaine</strong> — c'est un outil statistique puissant</li>
    </ul>
    <div class="highlight-box" style="margin-top:3mm"><p>🔑 <strong>Règle fondamentale :</strong> L'efficacité de l'IA dépend à 80% de la qualité de vos instructions (les "prompts").</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Outils couverts dans MADINI</p>
    <ul class="bullet-list">
      <li><strong>ChatGPT</strong> (OpenAI) — Rédaction, analyse, résumé</li>
      <li><strong>Claude</strong> (Anthropic) — Documents longs, analyse approfondie</li>
      <li><strong>Gemini</strong> (Google) — Intégration Google Workspace</li>
      <li><strong>Copilot</strong> (Microsoft) — Intégré à Office 365</li>
    </ul>
    <div class="kpi-card" style="margin-top:4mm"><div class="kpi-value">40%</div><div class="kpi-label">Gain de productivité moyen rapporté par les utilisateurs réguliers d'IA</div></div>
  </div>
</div>''', 11, _T0, _s0),

    slide("Objectifs", "Définir Vos Objectifs Personnels",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">La méthode SMART pour vos objectifs</p>
    <div class="step-card"><div class="step-num">S</div><div class="step-title">Spécifique</div><div class="step-text">"Je veux créer un modèle de rapport mensuel en Word" plutôt que "améliorer Word"</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">M</div><div class="step-title">Mesurable</div><div class="step-text">"Réduire le temps de rédaction de 2h à 30 minutes par rapport"</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">A</div><div class="step-title">Atteignable</div><div class="step-text">Réaliste en 7 sessions — pas "devenir expert en programmation"</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#2d7d2d"><div class="step-num">T</div><div class="step-title">Temporel</div><div class="step-text">"D'ici la fin de la formation" ou "Dans les 30 jours après"</div></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Exemples d'objectifs par métier</p>
    <ul class="bullet-list">
      <li><strong>Finance :</strong> Créer un modèle Excel de suivi budgétaire avec alertes automatiques</li>
      <li><strong>MEAL :</strong> Produire un dashboard de suivi des indicateurs en 1h vs 1 journée</li>
      <li><strong>Achats :</strong> Automatiser l'analyse comparative de devis avec l'IA</li>
      <li><strong>Gouvernance :</strong> Structurer un rapport ITIE avec styles Word professionnels</li>
      <li><strong>Direction :</strong> Créer des présentations bailleurs en moins de 2h</li>
    </ul>
    <div class="exercise-box" style="margin-top:3mm"><div class="exercise-title">Exercice 2 en ligne</div><div class="exercise-text">Rédigez vos 3 objectifs SMART sur la plateforme MADINI avant la prochaine session.</div></div>
  </div>
</div>''', 12, _T0, _s0),

    slide("Pacte", "Pacte d'Engagement — Les Règles du Jeu",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Nos engagements réciproques</p>
    <p style="font-size:11px;font-weight:600;color:var(--accent);margin-bottom:2mm;">Les formateurs s'engagent à :</p>
    <ul class="bullet-list">
      <li>Partir de <strong>vos réalités terrain</strong> — exemples concrets de votre secteur</li>
      <li>Avancer au <strong>rythme du groupe</strong> — pas de participant laissé de côté</li>
      <li>Mettre à disposition tous les <strong>supports et enregistrements</strong> sur la plateforme</li>
    </ul>
    <p style="font-size:11px;font-weight:600;color:var(--blue);margin-top:4mm;margin-bottom:2mm;">Les participants s'engagent à :</p>
    <ul class="bullet-list">
      <li>Apporter leur <strong>ordinateur et participer activement</strong></li>
      <li>Compléter les <strong>exercices en ligne</strong> entre les sessions</li>
      <li>Partager leurs <strong>difficultés</strong> — il n'y a pas de question idiote</li>
    </ul>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Règles pratiques</p>
    <ul class="bullet-list">
      <li>🔇 Téléphones en mode silencieux pendant les sessions</li>
      <li>💻 Ordinateurs ouverts pour les exercices pratiques uniquement</li>
      <li>🤝 Entraide entre participants encouragée — vous avez des niveaux complémentaires</li>
      <li>❓ Questions à tout moment — levez la main ou posez sur le chat Teams</li>
      <li>📸 Photos des slides autorisées — les supports seront disponibles en ligne</li>
    </ul>
    <div class="highlight-box" style="margin-top:3mm"><p>🎯 <strong>Notre philosophie :</strong> Vous repartez avec des outils immédiatement utilisables dans votre travail — pas seulement des connaissances théoriques.</p></div>
  </div>
</div>''', 13, _T0, _s0),

    slide("Quiz Aperçu", "Quiz de Positionnement — Question Exemple",
      '''<div class="content-cols single">
  <div style="background:var(--bg);border-radius:4px;padding:6mm">
    <p style="font-size:13px;font-weight:700;color:var(--blue);margin-bottom:5mm;">❓ Lequel de ces outils permet de créer automatiquement une table des matières dans Microsoft Word ?</p>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:3mm">
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">A. Insertion → Tableau</div>
      <div style="padding:4mm;border-radius:3px;background:var(--accent);color:white;font-weight:600;font-size:11px">B. Références → Table des matières ✓</div>
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">C. Révision → Résumé automatique</div>
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">D. Affichage → Plan du document</div>
    </div>
    <div class="info-box" style="margin-top:4mm"><p>✅ Le quiz complet de cette session (8 questions) est disponible sur la plateforme MADINI dans l'onglet <strong>Évaluation</strong>.</p></div>
  </div>
</div>''', 14, _T0, _s0),

    closing_slide("Prochaine session : Intelligence Artificielle Générative &amp; Productivité Numérique — Comment utiliser ChatGPT, Claude et Copilot pour transformer votre quotidien professionnel."),
  )
}

# ──────────────────────────────────────────────────────────────────────────────
# SESSION 1 — IA Générative & Productivité Numérique  (22 slides)
# Real content: 42-slide session on 19 Nov 2026 — LLMs, ROCDFC, Copilot, Apps
# ──────────────────────────────────────────────────────────────────────────────
_s1 = "IA Générative & Productivité"
_T1 = 22
def _f1(n): return footer(_s1, n, _T1)

PRESENTATIONS["session1"] = {
  "session_id": sid("artificielle"),
  "title": "Session 1 — IA Générative & Productivité Numérique",
  "filename": "MADINI_Session1_IA_Generative.html",
  "html": wrap(_s1, _T1,
    cover_slide(1, "SESSION 1", "Intelligence Artificielle Générative<br>&amp; Productivité Numérique",
      "Comprendre le fonctionnement des LLMs, maîtriser la méthode ROCDFC, utiliser ChatGPT, Claude, Gemini et Microsoft Copilot pour transformer votre productivité dans le secteur extractif."),
    agenda_slide(_s1, [
      "Fondamentaux des LLMs — Définition et fonctionnement",
      "Vocabulaire clé — Token, contexte, température",
      "Panorama des outils — ChatGPT, Claude, Gemini, Copilot",
      "La méthode ROCDFC — Structure d'un prompt efficace",
      "Applications pratiques — Rapports, budgets, formules Excel",
      "IA Responsable — Hallucinations, biais, confidentialité",
      "Assistants IA par métier — Finance, MEAL, Achats, Gouvernance",
    ], 2, _T1),

    slide("Fondamentaux", "Qu'est-ce qu'une IA Générative ?",
      '''<div class="content-cols">
  <div>
    <ul class="bullet-list">
      <li>Un <strong>LLM (Large Language Model)</strong> est un réseau de neurones entraîné sur des milliards de textes</li>
      <li>Il prédit le <strong>token</strong> (unité de texte) le plus probable à partir du contexte précédent</li>
      <li>Il <strong>génère</strong> du contenu original — texte, analyse, code, traductions — pas de recherche dans une base de données</li>
      <li>Différent de l'IA classique qui <strong>classe</strong> ou <strong>reconnaît</strong> des patterns connus</li>
      <li>En 2026 : <strong>multimodal</strong> — traite texte, images, audio, vidéo, documents</li>
    </ul>
    <div class="highlight-box" style="margin-top:3mm"><p>⚠️ <strong>Important :</strong> L'IA générative ne "sait" pas — elle <em>prédit</em>. D'où les hallucinations : réponses fausses mais confiantes.</p></div>
  </div>
  <div>
    <div class="kpi-card"><div class="kpi-value">175B+</div><div class="kpi-label">Paramètres dans GPT-4 (estimation) — chaque paramètre = une connexion apprise</div></div>
    <div class="kpi-card" style="margin-top:4mm"><div class="kpi-value">1 token</div><div class="kpi-label">≈ 4 caractères en anglais / 3 caractères en français — limite de contexte = longueur d'une conversation</div></div>
    <div class="info-box" style="margin-top:4mm"><p>💡 Exemple concret : Vous envoyez un email de 200 mots → l'IA "lit" environ 300 tokens. Un rapport de 10 pages = ~6 000 tokens.</p></div>
  </div>
</div>''', 3, _T1, _s1),

    slide("Fondamentaux", "Comment Fonctionne un LLM — Architecture Transformer",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Le processus en 4 étapes</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Tokenisation</div><div class="step-text">Votre texte est découpé en tokens (mots, parties de mots). "MADINI" = 1 token, "RECHERCHEV" = 2 tokens.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Mécanisme d'Attention</div><div class="step-text">Le modèle pondère chaque token par rapport aux autres pour comprendre le contexte. "La mine est fermée" vs "Le compte est fermé" — même mot, sens différent.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Prédiction</div><div class="step-text">Le modèle génère une distribution de probabilité sur tous les tokens possibles. Il choisit le plus probable (ou un peu aléatoire si température > 0).</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#2d7d2d"><div class="step-num">4</div><div class="step-title">Génération itérative</div><div class="step-text">Ce processus se répète token par token jusqu'à produire la réponse complète.</div></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Paramètres clés à connaître</p>
    <ul class="bullet-list">
      <li><strong>Fenêtre de contexte :</strong> Quantité de texte que le modèle peut "lire" à la fois (Claude 3.5 : 200K tokens = ~150 000 mots)</li>
      <li><strong>Température (0-1) :</strong> 0 = réponse déterministe/constante. 1 = réponse créative/variée. Finance → 0. Brainstorming → 0.8</li>
      <li><strong>Fine-tuning :</strong> Entraînement supplémentaire sur des données spécialisées (médical, juridique, minier)</li>
    </ul>
    <div class="info-box" style="margin-top:3mm"><p>📌 Pour vos usages : Pas besoin de comprendre l'architecture. L'essentiel — donnez un maximum de <strong>contexte</strong> dans votre prompt.</p></div>
  </div>
</div>''', 4, _T1, _s1),

    slide("Outils IA", "Panorama — ChatGPT, Claude, Gemini, Copilot",
      '''<div class="content-cols single">
  <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:3mm">
    <div style="border:1px solid var(--border);border-radius:3px;padding:4mm">
      <div style="font-size:11px;font-weight:800;color:var(--blue)">ChatGPT</div>
      <div style="font-size:9px;color:var(--muted);margin-bottom:2mm">OpenAI</div>
      <ul style="list-style:none;padding:0;font-size:10px;color:var(--text)">
        <li style="margin-bottom:1mm">✅ Rédaction créative</li>
        <li style="margin-bottom:1mm">✅ Génération d'images (DALL-E)</li>
        <li style="margin-bottom:1mm">✅ Code et formules</li>
        <li style="margin-bottom:1mm">⚠️ Hallucinations fréquentes</li>
        <li style="color:var(--muted)">Free / GPT-4 payant</li>
      </ul>
    </div>
    <div style="border:2px solid var(--accent);border-radius:3px;padding:4mm">
      <div style="font-size:11px;font-weight:800;color:var(--blue)">Claude</div>
      <div style="font-size:9px;color:var(--muted);margin-bottom:2mm">Anthropic ⭐ Recommandé</div>
      <ul style="list-style:none;padding:0;font-size:10px;color:var(--text)">
        <li style="margin-bottom:1mm">✅ Documents longs (200K tokens)</li>
        <li style="margin-bottom:1mm">✅ Analyse de rapports PDF/Word</li>
        <li style="margin-bottom:1mm">✅ Raisonnement approfondi</li>
        <li style="margin-bottom:1mm">✅ Moins d'hallucinations</li>
        <li style="color:var(--muted)">Free / Pro payant</li>
      </ul>
    </div>
    <div style="border:1px solid var(--border);border-radius:3px;padding:4mm">
      <div style="font-size:11px;font-weight:800;color:var(--blue)">Gemini</div>
      <div style="font-size:9px;color:var(--muted);margin-bottom:2mm">Google</div>
      <ul style="list-style:none;padding:0;font-size:10px;color:var(--text)">
        <li style="margin-bottom:1mm">✅ Intégré Google Workspace</li>
        <li style="margin-bottom:1mm">✅ Vidéo et audio multimodal</li>
        <li style="margin-bottom:1mm">✅ Recherche web en temps réel</li>
        <li style="margin-bottom:1mm">⚠️ Moins précis sur texte long</li>
        <li style="color:var(--muted)">Free / Advanced payant</li>
      </ul>
    </div>
    <div style="border:1px solid var(--border);border-radius:3px;padding:4mm">
      <div style="font-size:11px;font-weight:800;color:var(--blue)">Copilot M365</div>
      <div style="font-size:9px;color:var(--muted);margin-bottom:2mm">Microsoft</div>
      <ul style="list-style:none;padding:0;font-size:10px;color:var(--text)">
        <li style="margin-bottom:1mm">✅ Natif dans Word/Excel/PPT</li>
        <li style="margin-bottom:1mm">✅ Accède à vos fichiers OneDrive</li>
        <li style="margin-bottom:1mm">✅ Résumé de réunions Teams</li>
        <li style="margin-bottom:1mm">⚠️ Licence payante requise</li>
        <li style="color:var(--muted)">30$/mois par utilisateur</li>
      </ul>
    </div>
  </div>
  <div class="highlight-box" style="margin-top:4mm"><p>🎯 <strong>Recommandation MADINI :</strong> Commencez avec <strong>ChatGPT Free</strong> ou <strong>Claude Free</strong>. Utilisez <strong>Copilot</strong> si votre organisation a une licence M365. Ces outils sont complémentaires.</p></div>
</div>''', 5, _T1, _s1),

    slide("Copilot M365", "Microsoft Copilot — L'IA dans Office 365",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Copilot dans Word</p>
    <ul class="bullet-list">
      <li>"<strong>Rédige une introduction</strong> pour ce rapport basée sur mes notes…"</li>
      <li>"<strong>Résume ce document</strong> en 5 points clés"</li>
      <li>"<strong>Reformule ce paragraphe</strong> en ton plus formel pour un bailleur"</li>
      <li>"<strong>Génère une table des matières</strong> basée sur ce contenu"</li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:3mm;">Copilot dans Excel</p>
    <ul class="bullet-list">
      <li>"<strong>Analyse ce tableau</strong> et identifie les tendances principales"</li>
      <li>"<strong>Crée une formule</strong> pour calculer les écarts budgétaires par ligne"</li>
      <li>"<strong>Visualise ces données</strong> — quel graphique recommandes-tu ?"</li>
    </ul>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Copilot dans PowerPoint</p>
    <ul class="bullet-list">
      <li>"<strong>Crée une présentation de 8 slides</strong> sur la production minière T3"</li>
      <li>"<strong>Résume ce rapport Word</strong> en présentation visuelle"</li>
      <li>"<strong>Améliore le design</strong> de cette présentation"</li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:3mm;">Copilot dans Teams</p>
    <ul class="bullet-list">
      <li>Résumer une réunion de 2h en points d'action</li>
      <li>Rattraper une réunion manquée en 30 secondes</li>
      <li>Générer les minutes de réunion automatiquement</li>
    </ul>
    <div class="info-box" style="margin-top:3mm"><p>📋 <strong>Prérequis :</strong> Licence M365 Business Premium + module Copilot. Vérifiez avec votre IT si disponible.</p></div>
  </div>
</div>''', 6, _T1, _s1),

    slide("ROCDFC", "La Méthode ROCDFC — Structure d'un Prompt Efficace",
      '''<div class="content-cols single">
  <p style="font-size:11px;color:var(--muted);margin-bottom:5mm;">La méthode ROCDFC est le framework de référence du Programme MADINI pour structurer des prompts professionnels efficaces. 6 composantes — chacune améliore significativement la qualité de la réponse.</p>
  <div style="display:grid;grid-template-columns:repeat(6,1fr);gap:3mm">
    <div style="text-align:center;padding:4mm;border-radius:3px" class="step-card">
      <div class="step-num" style="font-size:28px">R</div>
      <div class="step-title">Rôle</div>
      <div class="step-text">"Tu es un analyste budgétaire senior ONG..."</div>
    </div>
    <div style="text-align:center;padding:4mm;border-radius:3px" class="step-card" style="border-top-color:var(--gold)">
      <div class="step-num" style="font-size:28px;color:var(--gold)">O</div>
      <div class="step-title">Objectif</div>
      <div class="step-text">"Identifier les écarts budgétaires critiques..."</div>
    </div>
    <div style="text-align:center;padding:4mm;border-radius:3px" class="step-card" style="border-top-color:var(--accent)">
      <div class="step-num" style="font-size:28px;color:var(--accent)">C</div>
      <div class="step-title">Contexte</div>
      <div class="step-text">"Projet USAID, rapport Q2, 38 bénéficiaires..."</div>
    </div>
    <div style="text-align:center;padding:4mm;border-radius:3px" class="step-card" style="border-top-color:#2d7d2d">
      <div class="step-num" style="font-size:28px;color:#2d7d2d">D</div>
      <div class="step-title">Données</div>
      <div class="step-text">"Fichier Excel joint. Colonnes : Activité, Budget, Réel..."</div>
    </div>
    <div style="text-align:center;padding:4mm;border-radius:3px" class="step-card" style="border-top-color:#8B44AC">
      <div class="step-num" style="font-size:28px;color:#8B44AC">F</div>
      <div class="step-title">Format</div>
      <div class="step-text">"Tableau : Ligne | Budget | Réel | Écart | % | Alerte"</div>
    </div>
    <div style="text-align:center;padding:4mm;border-radius:3px" class="step-card" style="border-top-color:#e74c3c">
      <div class="step-num" style="font-size:28px;color:#e74c3c">C</div>
      <div class="step-title">Contrôle</div>
      <div class="step-text">"Citez le numéro de ligne Excel pour chaque chiffre"</div>
    </div>
  </div>
  <div class="info-box" style="margin-top:5mm"><p>✅ <strong>Résultat :</strong> Un prompt ROCDFC complet réduit les hallucinations, améliore la précision et donne des réponses directement utilisables dans vos rapports.</p></div>
</div>''', 7, _T1, _s1),

    slide("ROCDFC", "R — Rôle &amp; O — Objectif",
      '''<div class="content-cols">
  <div>
    <p style="font-size:14px;font-weight:800;color:var(--blue);margin-bottom:3mm;">R — Rôle</p>
    <p style="font-size:11px;color:var(--muted);margin-bottom:3mm;">Définissez l'expertise que l'IA doit incarner. Plus précis = meilleure réponse.</p>
    <div style="background:#1a2744;border-radius:3px;padding:4mm;font-family:monospace;font-size:10px;color:#a8d8ea;margin-bottom:3mm">
      ✅ "Tu es un expert en gouvernance minière ITIE avec 10 ans d'expérience en RDC"<br><br>
      ❌ "Tu es un assistant"
    </div>
    <ul class="bullet-list">
      <li>Finance : "<strong>analyste budgétaire senior ONG USAID/UE</strong>"</li>
      <li>MEAL : "<strong>spécialiste MEAL vérifiant la qualité des données terrain</strong>"</li>
      <li>Achats : "<strong>responsable achats conformité USAID procurement</strong>"</li>
      <li>Direction : "<strong>conseiller stratégique présentant à des bailleurs institutionnels</strong>"</li>
    </ul>
  </div>
  <div>
    <p style="font-size:14px;font-weight:800;color:var(--gold);margin-bottom:3mm;">O — Objectif</p>
    <p style="font-size:11px;color:var(--muted);margin-bottom:3mm;">La décision ou le livrable attendu — spécifique et mesurable.</p>
    <div style="background:#1a2744;border-radius:3px;padding:4mm;font-family:monospace;font-size:10px;color:#a8d8ea;margin-bottom:3mm">
      ✅ "Identifier les 3 écarts budgétaires > 10% et proposer des ajustements pour rester dans le budget annuel"<br><br>
      ❌ "Analyser le budget"
    </div>
    <ul class="bullet-list">
      <li>MEAL : "<strong>Identifier les indicateurs suspects et prioriser les visites de vérification</strong>"</li>
      <li>Achats : "<strong>Scorer les 5 soumissions et recommander le fournisseur avec justification</strong>"</li>
      <li>Plaintes : "<strong>Catégoriser 50 plaintes et générer le rapport mensuel de redevabilité</strong>"</li>
    </ul>
  </div>
</div>''', 8, _T1, _s1),

    slide("ROCDFC", "C — Contexte &amp; D — Données",
      '''<div class="content-cols">
  <div>
    <p style="font-size:14px;font-weight:800;color:var(--accent);margin-bottom:3mm;">C — Contexte</p>
    <p style="font-size:11px;color:var(--muted);margin-bottom:3mm;">L'environnement organisationnel, les contraintes et l'audience finale.</p>
    <div style="background:#1a2744;border-radius:3px;padding:4mm;font-family:monospace;font-size:10px;color:#a8d8ea;margin-bottom:3mm">
      "Projet de gouvernance minière à Bukavu. 38 participants en 7 bureaux régionaux. Rapport dû vendredi à USAID Washington. Montants en USD, période Jan-Jun 2026."
    </div>
    <ul class="bullet-list">
      <li>Nomme le <strong>bailleur et ses exigences</strong> (USAID, UE, FCDO)</li>
      <li>Précise le <strong>pays/région</strong> (contexte légal local)</li>
      <li>Mentionne les <strong>délais</strong> et contraintes</li>
      <li>Indique l'<strong>audience finale</strong> (direction, partenaires, bénéficiaires)</li>
    </ul>
  </div>
  <div>
    <p style="font-size:14px;font-weight:800;color:#2d7d2d;margin-bottom:3mm;">D — Données</p>
    <p style="font-size:11px;color:var(--muted);margin-bottom:3mm;">Décrivez ou joignez les données sources et leur structure.</p>
    <div style="background:#1a2744;border-radius:3px;padding:4mm;font-family:monospace;font-size:10px;color:#a8d8ea;margin-bottom:3mm">
      "Fichier Excel joint avec 3 onglets : (1) Budget annuel par ligne, (2) Dépenses mensuelles Jan-Jun, (3) Prévisions révisées. Colonne A = code activité, B = description, C = budget annuel, D-I = dépenses par mois."
    </div>
    <ul class="bullet-list">
      <li>Décrivez la <strong>structure</strong> (colonnes, lignes, format)</li>
      <li>Signalez les <strong>problèmes de qualité</strong> (valeurs manquantes, doublons)</li>
      <li>Précisez les <strong>unités</strong> (USD, CDF, %, nombre de bénéficiaires)</li>
    </ul>
  </div>
</div>''', 9, _T1, _s1),

    slide("ROCDFC", "F — Format &amp; C — Contrôle",
      '''<div class="content-cols">
  <div>
    <p style="font-size:14px;font-weight:800;color:#8B44AC;margin-bottom:3mm;">F — Format</p>
    <p style="font-size:11px;color:var(--muted);margin-bottom:3mm;">Spécifiez exactement la structure de sortie attendue.</p>
    <div style="background:#1a2744;border-radius:3px;padding:4mm;font-family:monospace;font-size:10px;color:#a8d8ea;margin-bottom:3mm">
      "Format de sortie :<br>1) Tableau : Ligne budgétaire | Budget | Réel | Écart | % | Statut (OK/ALERTE/CRITIQUE)<br>2) Narration : 300 mots max expliquant les 3 écarts principaux<br>3) Recommandations : 5 points d'action numérotés"
    </div>
    <ul class="bullet-list">
      <li>Spécifiez les <strong>colonnes d'un tableau</strong> avec noms exacts</li>
      <li>Donnez la <strong>longueur attendue</strong> (max X mots, X pages)</li>
      <li>Précisez le <strong>ton</strong> (formel bailleur, technique interne, accessible bénéficiaires)</li>
      <li>Demandez des <strong>sections spécifiques</strong> (résumé exécutif, annexes)</li>
    </ul>
  </div>
  <div>
    <p style="font-size:14px;font-weight:800;color:#e74c3c;margin-bottom:3mm;">C — Contrôle</p>
    <p style="font-size:11px;color:var(--muted);margin-bottom:3mm;">Mécanismes de vérification pour éviter les erreurs.</p>
    <div style="background:#1a2744;border-radius:3px;padding:4mm;font-family:monospace;font-size:10px;color:#a8d8ea;margin-bottom:3mm">
      "Pour chaque chiffre cité, référencez la ligne Excel source (ex: ligne 15, colonne D). Évaluez votre confiance : HAUTE (données directes), MOYENNE (calcul), FAIBLE (estimation). Signalez toute ambiguïté."
    </div>
    <ul class="bullet-list">
      <li>Demandez des <strong>sources/références</strong> pour chaque affirmation</li>
      <li>Exigez un <strong>score de confiance</strong> (Haut/Moyen/Faible)</li>
      <li>Demandez de <strong>signaler les incertitudes</strong> ou données manquantes</li>
      <li>Vérifiez toujours les <strong>chiffres critiques</strong> manuellement</li>
    </ul>
  </div>
</div>''', 10, _T1, _s1),

    slide("ROCDFC", "Exemple ROCDFC Complet — Rapport ITIE",
      '''<div class="content-cols single">
  <div style="background:#1a2744;border-radius:4px;padding:5mm;font-family:monospace;font-size:10px;color:#a8d8ea;line-height:1.7">
    <span style="color:#f9ca24;font-weight:bold">[RÔLE]</span> Tu es un expert en conformité ITIE (Initiative pour la Transparence des Industries Extractives) avec 10 ans d'expérience en RDC et Afrique centrale.<br><br>
    <span style="color:#ff9f43;font-weight:bold">[OBJECTIF]</span> Rédige l'introduction du rapport de conformité semestriel pour soumettre à l'administration minière de Kinshasa.<br><br>
    <span style="color:#48dbfb;font-weight:bold">[CONTEXTE]</span> Société minière artisanale à Rubaya (Nord-Kivu). Production de coltan et cassitérite. Période couverte : janvier-juin 2026. Audience : Direction Générale des Mines + coordinateur ITIE RDC.<br><br>
    <span style="color:#6bcb77;font-weight:bold">[DONNÉES]</span> Production déclarée : 450 tonnes coltan, 120 tonnes cassitérite. Revenus : 2,8M USD. Taxes payées : 280K USD (10%). 3 incidents sécurité mineure documentés. 0 incident environnemental.<br><br>
    <span style="color:#a29bfe;font-weight:bold">[FORMAT]</span> Introduction de 400 mots max. Structure : contexte opérationnel (100 mots) → données clés (150 mots) → conformité ITIE (150 mots). Ton formel administratif congolais.<br><br>
    <span style="color:#fd79a8;font-weight:bold">[CONTRÔLE]</span> Citez chaque chiffre avec sa source (données fournies ci-dessus). Signalez si un élément habituel d'une introduction ITIE manque dans les données fournies.
  </div>
  <div class="highlight-box" style="margin-top:4mm"><p>🏆 <strong>Résultat :</strong> Ce prompt ROCDFC génère une introduction professionnelle, citée, structurée — prête à intégrer dans le rapport. Économie estimée : 1-2 heures de rédaction.</p></div>
</div>''', 11, _T1, _s1),

    slide("Applications", "Rédiger des Rapports et Comptes-Rendus",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Usages immédiats — Rédaction</p>
    <ul class="bullet-list">
      <li><strong>Transformer des notes de réunion</strong> en compte-rendu formel (5 min → 30 secondes)</li>
      <li><strong>Rédiger des emails institutionnels</strong> à des bailleurs — ton et format corrects</li>
      <li><strong>Résumer un document de 50 pages</strong> en executive summary de 1 page</li>
      <li><strong>Traduire un rapport technique</strong> anglais → français avec terminologie sectorielle</li>
      <li><strong>Structurer un rapport</strong> à partir de données brutes non organisées</li>
    </ul>
    <div class="exercise-box" style="margin-top:3mm">
      <div class="exercise-title">Exercice 1 en ligne</div>
      <div class="exercise-text">Rédigez 3 prompts ROCDFC pour des cas concrets de votre groupe métier sur la plateforme MADINI.</div>
    </div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Workflow recommandé</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Préparez vos notes brutes</div><div class="step-text">Quelques puces, chiffres clés, points discutés — pas besoin de rédiger</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Rédigez votre prompt ROCDFC</div><div class="step-text">Avec contexte, format et contraintes de longueur</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Générez et vérifiez</div><div class="step-text">Relisez TOUJOURS — l'IA peut inventer des détails</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#2d7d2d"><div class="step-num">4</div><div class="step-title">Affinez par itérations</div><div class="step-text">"Reformule le 2ème paragraphe plus concis" / "Ajoute une recommandation sur X"</div></div>
  </div>
</div>''', 12, _T1, _s1),

    slide("Applications", "Analyser des Budgets et Données Financières",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Analyse budgétaire avec l'IA</p>
    <div style="background:#1a2744;border-radius:3px;padding:4mm;font-family:monospace;font-size:10px;color:#a8d8ea;margin-bottom:3mm">
"Tu es un analyste financier ONG USAID. Analyse ce tableau de dépenses Q2 et identifie les lignes avec écart > 10%. Pour chaque écart, génère une explication d'une phrase et une recommandation.<br>Format : Tableau [Ligne | Budget | Réel | Écart% | Explication | Recommandation]"
    </div>
    <p style="font-size:11px;font-weight:600;color:var(--blue);margin-top:3mm;margin-bottom:2mm;">Résultat type généré par l'IA :</p>
    <div style="border:1px solid var(--border);border-radius:3px;overflow:hidden;font-size:9px">
      <div style="display:grid;grid-template-columns:2fr 1fr 1fr 1fr;background:var(--blue);color:white;padding:2mm 3mm;gap:2mm;font-weight:700">
        <span>Ligne</span><span>Budget</span><span>Réel</span><span>Écart</span>
      </div>
      <div style="display:grid;grid-template-columns:2fr 1fr 1fr 1fr;padding:2mm 3mm;gap:2mm;background:#fff8e7;border-bottom:1px solid var(--border)">
        <span>Carburant</span><span>5 000$</span><span>7 200$</span><span style="color:#e74c3c;font-weight:700">+44% ⚠️</span>
      </div>
      <div style="display:grid;grid-template-columns:2fr 1fr 1fr 1fr;padding:2mm 3mm;gap:2mm">
        <span>Formation</span><span>8 000$</span><span>6 000$</span><span style="color:#27ae60;font-weight:700">-25%</span>
      </div>
    </div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Autres analyses possibles</p>
    <ul class="bullet-list">
      <li><strong>Taux d'exécution budgétaire :</strong> "À ce rythme de dépenses, finira-t-on le budget annuel ?"</li>
      <li><strong>Analyse de burn rate :</strong> "Dans combien de mois serons-nous à 0 budget ?"</li>
      <li><strong>Catégorisation automatique :</strong> "Classe ces 200 lignes de dépenses par catégorie comptable"</li>
      <li><strong>Narration pour rapport :</strong> "Rédige le commentaire budgétaire pour USAID en 300 mots"</li>
    </ul>
    <div class="highlight-box" style="margin-top:3mm"><p>⚠️ <strong>Règle d'or :</strong> Vérifiez TOUJOURS les chiffres générés par l'IA contre la source originale. Ne soumettez jamais un rapport financier sans vérification manuelle des totaux.</p></div>
  </div>
</div>''', 13, _T1, _s1),

    slide("Applications", "Générer des Formules Excel avec l'IA",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">De la question à la formule</p>
    <div style="background:#1a2744;border-radius:3px;padding:4mm;font-family:monospace;font-size:10px;color:#a8d8ea;margin-bottom:3mm">
Prompt : "J'ai un tableau Excel avec les colonnes : A=Date, B=Site, C=Produit, D=Quantité(kg), E=Prix/kg. Donne-moi une formule pour calculer le total des ventes d'Or sur le Site de Rubaya en juin 2026."
    </div>
    <div style="background:#1a2744;border-radius:3px;padding:4mm;font-family:monospace;font-size:10px;color:#6bcb77;margin-bottom:3mm">
Réponse IA :<br>=SOMMEPROD((B2:B1000="Rubaya")*(C2:C1000="Or")*(MOIS(A2:A1000)=6)*(ANNEE(A2:A1000)=2026)*D2:D1000*E2:E1000)
    </div>
    <div class="info-box"><p>📌 L'IA explique aussi la formule ligne par ligne si vous demandez "Explique chaque partie de cette formule".</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Autres formules générées par l'IA</p>
    <ul class="bullet-list">
      <li><strong>RECHERCHEX</strong> pour trouver un employé dans une base RH</li>
      <li><strong>INDEX+EQUIV</strong> pour des recherches bidirectionnelles complexes</li>
      <li><strong>MISE EN FORME CONDITIONNELLE</strong> avec formule personnalisée</li>
      <li><strong>Nettoyage de données</strong> : supprimer espaces, corriger casses, unifier formats</li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:3mm;">Questions utiles à poser à l'IA</p>
    <ul class="bullet-list">
      <li>"Pourquoi cette formule retourne #N/A ?" → Diagnostic d'erreur</li>
      <li>"Optimise cette formule pour qu'elle soit plus lisible"</li>
      <li>"Quelle est la différence entre RECHERCHEV et RECHERCHEX ?"</li>
    </ul>
  </div>
</div>''', 14, _T1, _s1),

    slide("Applications", "Préparer des Présentations PowerPoint",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Génération de plan et contenu</p>
    <div style="background:#1a2744;border-radius:3px;padding:4mm;font-family:monospace;font-size:10px;color:#a8d8ea;margin-bottom:3mm">
"Crée un plan de présentation de 10 slides pour un bailleur USAID sur les résultats du projet de gouvernance minière à Rubaya pour T2 2026. Chaque slide : titre + 3 points clés + 1 donnée chiffrée. Ton : professionnel institutionnel."
    </div>
    <ul class="bullet-list">
      <li>L'IA génère le <strong>plan complet</strong> avec titres et messages clés</li>
      <li>Vous <strong>copiez dans PowerPoint</strong> et ajoutez visuels et données</li>
      <li>Ou utilisez <strong>Copilot PPT</strong> pour créer directement les slides</li>
    </ul>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Autres usages PowerPoint + IA</p>
    <ul class="bullet-list">
      <li>"<strong>Résume ce rapport de 30 pages</strong> en 8 slides avec titres percutants"</li>
      <li>"<strong>Génère 3 options de titre</strong> pour cette slide sur la production minière"</li>
      <li>"<strong>Reformule ce texte de slide</strong> en 3 puces max — règle 6×6"</li>
      <li>"<strong>Crée une story</strong> narrative autour de ces données chiffrées"</li>
      <li>"<strong>Adapte ce contenu</strong> pour une présentation à des bénéficiaires (non-technique)"</li>
    </ul>
    <div class="exercise-box" style="margin-top:3mm">
      <div class="exercise-title">Exercice 2 en ligne</div>
      <div class="exercise-text">Créez un prompt ROCDFC pour générer un plan de présentation sur un projet réel de votre organisation. Testez-le sur ChatGPT ou Claude et soumettez le résultat.</div>
    </div>
  </div>
</div>''', 15, _T1, _s1),

    slide("IA Responsable", "Hallucinations et Biais — Les Limites de l'IA",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:#c0392b;margin-bottom:3mm;">⚠️ Qu'est-ce qu'une hallucination ?</p>
    <ul class="bullet-list">
      <li>L'IA invente des faits <strong>plausibles mais faux</strong> avec une confiance totale</li>
      <li>Exemple réel : L'IA cite un article scientifique qui <strong>n'existe pas</strong> avec un titre, auteur et journal inventés</li>
      <li>Exemple MADINI : "Le code ITIE de la RDC article 47 stipule..." → <strong>vérifiez toujours</strong></li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:#c0392b;margin-top:4mm;margin-bottom:3mm;">3 types d'hallucinations</p>
    <ul class="bullet-list">
      <li><strong>Factuelle :</strong> Chiffres, dates, noms inventés</li>
      <li><strong>Structurelle :</strong> Citations de lois ou standards qui n'existent pas</li>
      <li><strong>Contextuelle :</strong> L'IA extrapole au-delà de vos données</li>
    </ul>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Biais à connaître</p>
    <ul class="bullet-list">
      <li><strong>Biais géographique :</strong> Modèles surtout entraînés sur données occidentales — moins précis sur RDC, droit congolais, contexte local</li>
      <li><strong>Biais temporel :</strong> Données d'entraînement avec une date limite — les événements récents peuvent être absents</li>
      <li><strong>Biais de confirmation :</strong> L'IA tend à valider votre prémisse si vous la formulez comme un fait</li>
    </ul>
    <div class="highlight-box" style="margin-top:3mm"><p>🛡️ <strong>Mitigation :</strong> Utilisez la méthode ROCDFC (composante Contrôle), demandez des sources, vérifiez tous les chiffres, et ne publiez jamais sans relecture humaine.</p></div>
  </div>
</div>''', 16, _T1, _s1),

    slide("IA Responsable", "Confidentialité et Protection des Données",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:#c0392b;margin-bottom:3mm;">🚫 Ne JAMAIS soumettre à une IA publique</p>
    <ul class="bullet-list">
      <li>Noms et coordonnées de <strong>bénéficiaires</strong> (surtout populations vulnérables)</li>
      <li>Données d'<strong>identification nationale</strong> ou bancaires</li>
      <li><strong>Stratégies internes</strong> non publiques de l'organisation</li>
      <li>Détails de <strong>localisation précise</strong> de moniteurs en zone de conflit</li>
      <li>Chiffres de <strong>production commerciaux</strong> ou prix de négociation</li>
    </ul>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:#2d7d2d;margin-bottom:3mm;">✅ Anonymisation avant soumission</p>
    <div style="background:#1a2744;border-radius:3px;padding:4mm;font-family:monospace;font-size:10px;color:#a8d8ea;margin-bottom:3mm">
"Ahmed Hassan, village de Kasai" → "Bénéficiaire_001, zone Kasai"<br>"Budget confidentiel 450K USD" → "Budget X USD"<br>"Site minier coordonnées GPS" → "Site A, Nord-Kivu"
    </div>
    <ul class="bullet-list">
      <li>Utilisez des <strong>versions anonymisées</strong> des données pour les prompts</li>
      <li>Préférez les <strong>données agrégées</strong> aux données individuelles</li>
      <li>Utilisez les versions <strong>Enterprise</strong> (Microsoft Copilot) pour données sensibles — pas de réutilisation en entraînement</li>
    </ul>
    <div class="exercise-box" style="margin-top:3mm"><div class="exercise-title">Exercice 3 en ligne</div><div class="exercise-text">Anonymisez un jeu de données réel de votre travail selon les règles MADINI et décrivez votre processus.</div></div>
  </div>
</div>''', 17, _T1, _s1),

    slide("Assistants Métier", "L'IA par Groupe Métier — Templates Prêts à Utiliser",
      '''<div class="content-cols single">
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:4mm">
    <div style="border:1px solid var(--border);border-radius:3px;padding:4mm">
      <p style="font-size:11px;font-weight:700;color:var(--blue);margin-bottom:2mm;">📊 Finance — Analyse budgétaire</p>
      <div style="background:var(--bg);border-radius:2px;padding:3mm;font-size:9px;font-family:monospace;color:var(--text)">"Tu es analyste financier ONG USAID. Identifie les écarts > 10% dans ce tableau budgétaire. Format : Tableau Ligne | Budget | Réel | Écart% | Statut | Recommandation."</div>
    </div>
    <div style="border:1px solid var(--border);border-radius:3px;padding:4mm">
      <p style="font-size:11px;font-weight:700;color:var(--blue);margin-bottom:2mm;">📋 MEAL — Qualité des données</p>
      <div style="background:var(--bg);border-radius:2px;padding:3mm;font-size:9px;font-family:monospace;color:var(--text)">"Tu es spécialiste MEAL. Pour chaque indicateur, évalue : Qualité (Excellente/Acceptable/Suspect/Rejeter) + raison + action requise."</div>
    </div>
    <div style="border:1px solid var(--border);border-radius:3px;padding:4mm">
      <p style="font-size:11px;font-weight:700;color:var(--blue);margin-bottom:2mm;">🛒 Achats — Scoring fournisseurs</p>
      <div style="background:var(--bg);border-radius:2px;padding:3mm;font-size:9px;font-family:monospace;color:var(--text)">"Tu es responsable achats USAID. Score les 5 soumissions selon critères : Prix (40%), Capacité (30%), Références (20%), Conformité (10%). Recommande le meilleur fournisseur."</div>
    </div>
    <div style="border:1px solid var(--border);border-radius:3px;padding:4mm">
      <p style="font-size:11px;font-weight:700;color:var(--blue);margin-bottom:2mm;">📣 Redevabilité — Catégorisation plaintes</p>
      <div style="background:var(--bg);border-radius:2px;padding:3mm;font-size:9px;font-family:monospace;color:var(--text)">"Tu es responsable accountability. Catégorise chaque plainte (Distribution/Qualité/Corruption/Processus), détermine l'urgence et le responsable d'enquête."</div>
    </div>
  </div>
  <div class="info-box" style="margin-top:4mm"><p>💡 Ces templates sont disponibles dans la section <strong>Ressources</strong> de chaque session sur la plateforme MADINI — copiez et adaptez à votre contexte.</p></div>
</div>''', 18, _T1, _s1),

    slide("Atelier", "Atelier Pratique — Vos Premiers Prompts ROCDFC",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Instructions de l'atelier (20 min)</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Choisissez un cas réel (5 min)</div><div class="step-text">Un document que vous devez produire cette semaine : rapport, email, analyse... Choisissez quelque chose de concret.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Rédigez votre prompt ROCDFC (8 min)</div><div class="step-text">Complétez chacune des 6 composantes sur papier ou dans le chat de la plateforme.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Testez sur ChatGPT ou Claude (5 min)</div><div class="step-text">Copiez votre prompt, observez le résultat. Est-il utilisable directement ?</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#2d7d2d"><div class="step-num">4</div><div class="step-title">Partagez avec le groupe (2 min)</div><div class="step-text">Présentez votre prompt et le résultat obtenu — ce qui a marché et ce qui reste à améliorer.</div></div>
  </div>
  <div>
    <div class="kpi-card"><div class="kpi-value">42</div><div class="kpi-label">diapositives dans la session réelle du 19 novembre 2026 — Retrouvez le contenu complet sur la plateforme MADINI</div></div>
    <div class="exercise-box" style="margin-top:4mm">
      <div class="exercise-title">Exercice 1 — Soumission en ligne</div>
      <div class="exercise-text">Rédigez et soumettez vos 3 prompts ROCDFC sur la plateforme MADINI dans les 48h suivant la session. Évaluation : pertinence du contexte, précision du format, mécanisme de contrôle.</div>
    </div>
    <div class="highlight-box" style="margin-top:3mm"><p>📚 <strong>Ressources :</strong> Les templates ROCDFC par métier sont disponibles dans l'onglet Ressources de cette session sur la plateforme.</p></div>
  </div>
</div>''', 19, _T1, _s1),

    slide("Quiz", "Quiz d'Évaluation — Exemple de Question",
      '''<div class="content-cols single">
  <div style="background:var(--bg);border-radius:4px;padding:6mm">
    <p style="font-size:13px;font-weight:700;color:var(--blue);margin-bottom:5mm;">❓ Dans la méthode ROCDFC, que signifie la composante "C — Contrôle" ?</p>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:3mm">
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">A. Contrôler la longueur de la réponse de l'IA</div>
      <div style="padding:4mm;border-radius:3px;background:var(--accent);color:white;font-weight:600;font-size:11px">B. Mécanismes de vérification (sources, scores de confiance, signalement d'incertitudes) ✓</div>
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">C. Vérifier que l'IA n'utilise pas vos données pour s'entraîner</div>
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">D. Contrôler le nombre de tokens utilisés dans le prompt</div>
    </div>
    <div class="info-box" style="margin-top:4mm"><p>✅ Le quiz complet de la Session 1 (8 questions sur les LLMs, ROCDFC, Copilot et l'IA responsable) est disponible dans l'onglet <strong>Évaluation</strong> de la plateforme MADINI.</p></div>
  </div>
</div>''', 20, _T1, _s1),

    slide("Prochaine Session", "Préparer la Session 2 — Microsoft Word Avancé",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Ce que vous allez apprendre</p>
    <ul class="bullet-list">
      <li><strong>Styles institutionnels</strong> — créer et appliquer les styles USAID, UE, FCDO</li>
      <li><strong>Table des matières automatique</strong> — génération en un clic</li>
      <li><strong>Modèles professionnels</strong> (.dotx) — rapport, compte-rendu, lettre officielle</li>
      <li><strong>Publipostage</strong> — générer 50 certificats personnalisés en 5 minutes</li>
      <li><strong>Révision collaborative</strong> — suivi des modifications et co-rédaction</li>
    </ul>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">À faire avant la Session 2</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Exercice 1 (plateforme)</div><div class="step-text">Soumettez vos 3 prompts ROCDFC avec résultats</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Quiz Session 1</div><div class="step-text">8 questions sur la plateforme — IA, ROCDFC, Copilot</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Préparer un document</div><div class="step-text">Apportez un rapport Word récent de votre organisation — nous l'améliorerons ensemble</div></div>
    <div class="highlight-box" style="margin-top:3mm"><p>💡 Installez Microsoft Word (Office 365) sur votre ordinateur et créez-vous un compte Microsoft si ce n'est pas fait.</p></div>
  </div>
</div>''', 21, _T1, _s1),

    closing_slide("Prochaine session : Microsoft Word Avancé &amp; Professionnel — Rapports aux standards des bailleurs USAID, UE, FCDO, publipostage et révision collaborative.",
      cta1="Quiz Session 1", cta2="Exercices en ligne"),
  )
}

# ──────────────────────────────────────────────────────────────────────────────
# SESSION 2 — Microsoft Word Avancé & Professionnel  (22 slides)
# Standards bailleurs USAID/UE/FCDO, styles, publipostage, révision collaborative
# ──────────────────────────────────────────────────────────────────────────────
_s2 = "Microsoft Word Avancé"
_T2 = 22
def _f2(n): return footer(_s2, n, _T2)

PRESENTATIONS["session2"] = {
  "session_id": sid("word"),
  "title": "Session 2 — Microsoft Word Avancé & Professionnel",
  "filename": "MADINI_Session2_Word_Avance.html",
  "html": wrap(_s2, _T2,
    cover_slide(2, "SESSION 2", "Microsoft Word Avancé<br>&amp; Rapports Professionnels",
      "Normaliser les rapports aux standards des bailleurs USAID, UE et FCDO/DFID. Maîtriser les styles institutionnels, la table des matières automatique, le publipostage et la révision collaborative."),
    agenda_slide(_s2, [
      "Styles et mise en forme avancée — Charte typographique",
      "Standards bailleurs — USAID, UE, FCDO/DFID",
      "Table des matières automatique et navigation",
      "Modèles professionnels (.dotx) et versioning",
      "Publipostage — Certificats, invitations, lettres en masse",
      "Suivi des modifications et révision collaborative",
      "Accessibilité et publication PDF professionnelle",
    ], 2, _T2),

    slide("Styles Word", "Le Système des Styles — Fondation de tout Document Professionnel",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Pourquoi les styles ?</p>
    <ul class="bullet-list">
      <li>Un style = <strong>police + taille + espacement + couleur</strong> sauvegardés sous un nom</li>
      <li>Modifier le style <strong>Titre 1</strong> → tous les titres du document se mettent à jour instantanément</li>
      <li>Les styles <strong>Titre 1 / Titre 2 / Titre 3</strong> génèrent automatiquement la table des matières</li>
      <li>Sans styles : chaque titre formaté manuellement = <strong>incohérence + 10x plus de temps</strong></li>
    </ul>
    <div class="highlight-box" style="margin-top:3mm"><p>🔑 <strong>Règle absolue MADINI :</strong> Ne formatez JAMAIS un titre manuellement (gras + taille + couleur). Utilisez toujours un style nommé.</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Styles essentiels à maîtriser</p>
    <div style="border:1px solid var(--border);border-radius:3px;overflow:hidden;font-size:10px">
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr;background:var(--blue);color:white;padding:2mm 3mm;font-weight:700">
        <span>Style</span><span>Format</span><span>Raccourci</span>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr;padding:2mm 3mm;border-bottom:1px solid var(--border)">
        <span style="font-weight:700">Titre 1</span><span>14pt Bold Bleu</span><span>Ctrl+Alt+1</span>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr;padding:2mm 3mm;border-bottom:1px solid var(--border);background:var(--bg)">
        <span style="font-weight:700">Titre 2</span><span>12pt Bold Gris</span><span>Ctrl+Alt+2</span>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr;padding:2mm 3mm;border-bottom:1px solid var(--border)">
        <span>Normal</span><span>11pt Calibri</span><span>Ctrl+Alt+N</span>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr;padding:2mm 3mm;background:var(--bg)">
        <span>Citation</span><span>10pt Italique</span><span>—</span>
      </div>
    </div>
    <div class="info-box" style="margin-top:3mm"><p>💡 Accès rapide : Volet Styles → Ctrl+Shift+S. Modifiez un style : clic droit → Modifier.</p></div>
  </div>
</div>''', 3, _T2, _s2),

    slide("Styles Word", "Créer une Charte Typographique Institutionnelle",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Étapes de création d'une charte</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Identifier les exigences du bailleur</div><div class="step-text">USAID : Times New Roman 12pt, marges 2.5cm. UE : Calibri 11pt. FCDO : Arial 11pt. Vérifiez les guidelines officiels.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Modifier les styles de base</div><div class="step-text">Clic droit sur le style → Modifier. Définir police, taille, espacement avant/après, couleur.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Créer des styles personnalisés</div><div class="step-text">Style "Recommandation" : encadré vert à gauche. Style "Résultat clé" : fond bleu clair.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#2d7d2d"><div class="step-num">4</div><div class="step-title">Enregistrer dans un modèle</div><div class="step-text">Fichier → Enregistrer sous → Word Template (.dotx). Tous les documents créés depuis ce modèle héritent des styles.</div></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Standards typographiques par bailleur</p>
    <div style="border:1px solid var(--border);border-radius:3px;overflow:hidden;font-size:9.5px">
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr 1fr;background:var(--blue);color:white;padding:2mm 3mm;font-weight:700">
        <span>Bailleur</span><span>Police corps</span><span>Taille</span><span>Marges</span>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr 1fr;padding:2mm 3mm;border-bottom:1px solid var(--border)">
        <span>USAID</span><span>Times New Roman</span><span>12pt</span><span>2.5cm</span>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr 1fr;padding:2mm 3mm;border-bottom:1px solid var(--border);background:var(--bg)">
        <span>Union Européenne</span><span>Calibri</span><span>11pt</span><span>2cm</span>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr 1fr;padding:2mm 3mm">
        <span>FCDO/DFID</span><span>Arial</span><span>11pt</span><span>2.5cm</span>
      </div>
    </div>
    <div class="exercise-box" style="margin-top:4mm"><div class="exercise-title">Exercice 1 en ligne</div><div class="exercise-text">Créez un document de 2 pages avec styles Titre 1/2 et table des matières automatique sur la plateforme MADINI.</div></div>
  </div>
</div>''', 4, _T2, _s2),

    slide("Table des Matières", "Table des Matières Automatique — Génération en 1 Clic",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Prérequis : styles Titre appliqués</p>
    <ul class="bullet-list">
      <li>Chaque section → style <strong>Titre 1</strong> appliqué</li>
      <li>Chaque sous-section → style <strong>Titre 2</strong></li>
      <li>Sous-sous-section → <strong>Titre 3</strong></li>
      <li>⚠️ Ne JAMAIS utiliser format manuel (gras+couleur) pour les titres — ils n'apparaîtront pas dans la TDM</li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:3mm;">Insertion de la TDM</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Références → Table des matières</div><div class="step-text">Choisir "Table automatique 1" ou "Table automatique 2"</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Mise à jour</div><div class="step-text">Clic droit sur TDM → Mettre à jour les champs → "Mettre à jour toute la table"</div></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Personnalisation avancée</p>
    <ul class="bullet-list">
      <li><strong>Niveaux :</strong> Références → TDM → Options → Choisir jusqu'à quel niveau (1, 2 ou 3)</li>
      <li><strong>Format visuel :</strong> Changer la police et les tabulations dans les styles TDM 1/2/3</li>
      <li><strong>Liens cliquables :</strong> En PDF, chaque entrée TDM est un lien hypertexte vers la section</li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:3mm;">Volet de navigation</p>
    <ul class="bullet-list">
      <li>Affichage → Volet de navigation → onglet "Titres"</li>
      <li>Navigation instantanée dans un rapport de 50 pages</li>
      <li>Réorganiser les sections par glisser-déposer</li>
    </ul>
    <div class="info-box"><p>💡 Raccourci TDM : Ctrl+clic sur un titre dans la TDM → accès direct à la section correspondante.</p></div>
  </div>
</div>''', 5, _T2, _s2),

    slide("Modèles", "Créer un Modèle Organisationnel Professionnel",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Structure d'un modèle de rapport type</p>
    <ul class="bullet-list">
      <li><strong>Page de couverture :</strong> Logo organisation + logo bailleur, titre, date, niveau de confidentialité</li>
      <li><strong>Page des mentions légales :</strong> "Ce rapport a été produit avec le soutien de [Bailleur]"</li>
      <li><strong>Résumé exécutif :</strong> 1-2 pages, encadré stylisé</li>
      <li><strong>Table des matières automatique</strong></li>
      <li><strong>Corps du rapport</strong> avec styles Titre 1/2/3 pré-configurés</li>
      <li><strong>Annexes :</strong> section avec saut de page automatique</li>
      <li><strong>Page de signatures :</strong> lignes + rôles pré-remplis</li>
    </ul>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Éléments d'en-tête et pied de page</p>
    <ul class="bullet-list">
      <li><strong>En-tête :</strong> Logo organisation (gauche) + "CONFIDENTIEL" si nécessaire (droite)</li>
      <li><strong>Pied de page :</strong> Numéro de page centré | Date de mise à jour | Niveau de version</li>
      <li>Différencier <strong>1ère page</strong> (couverture sans en-tête/pied) des pages suivantes</li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:3mm;margin-bottom:3mm;">Enregistrement et distribution</p>
    <ul class="bullet-list">
      <li>Fichier → Enregistrer sous → <strong>Modèle Word (.dotx)</strong></li>
      <li>Nommage : <code>NOMORG_RapportType_BAILLEUR_v2.dotx</code></li>
      <li>Partager sur <strong>OneDrive organisationnel</strong> — tout le monde part du même modèle</li>
    </ul>
    <div class="highlight-box"><p>⭐ Économie estimée : 20-30 minutes par rapport créé grâce au modèle pré-configuré.</p></div>
  </div>
</div>''', 6, _T2, _s2),

    slide("Versioning", "Conventions de Nommage et Versioning des Documents",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Convention de nommage recommandée</p>
    <div style="background:#1a2744;border-radius:3px;padding:4mm;font-family:monospace;font-size:11px;color:#a8d8ea;margin-bottom:3mm">
      AAAA-MM-JJ_Organisation_Type_Description_v1.0.docx<br><br>
      Exemples :<br>
      2026-11-15_IA-RDC_Rapport_GouvernanceQ3_v1.0.docx<br>
      2026-11-20_IA-RDC_Rapport_GouvernanceQ3_v2.3_FINAL.docx
    </div>
    <ul class="bullet-list">
      <li><strong>AAAA-MM-JJ</strong> → tri chronologique automatique dans l'explorateur</li>
      <li><strong>v1.0, v1.1, v2.0</strong> → majeure = changement de fond, mineure = corrections</li>
      <li>Ne jamais <strong>écraser une version</strong> — créez toujours un nouveau fichier</li>
      <li>"<strong>FINAL</strong>" = version validée, prête à soumettre — ne plus modifier</li>
    </ul>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Gestion des révisions avec OneDrive</p>
    <ul class="bullet-list">
      <li>OneDrive conserve automatiquement <strong>l'historique des versions</strong> — 180 jours</li>
      <li>Clic droit sur fichier → Historique des versions → Restaurer une ancienne version</li>
      <li>Partage avec <strong>contrôle d'accès</strong> : Lecture seule vs. Modification</li>
      <li>Co-édition en <strong>temps réel</strong> : plusieurs personnes sur le même fichier simultanément</li>
    </ul>
    <div class="info-box" style="margin-top:3mm"><p>📌 <strong>Bonne pratique MADINI :</strong> Archivez les versions intermédiaires importantes dans un dossier "Archives" OneDrive. Ne stockez que la version courante dans le dossier principal.</p></div>
  </div>
</div>''', 7, _T2, _s2),

    slide("Publipostage", "Fusion et Publipostage — De A à Z",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Le publipostage en 4 étapes</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Préparer la source Excel</div><div class="step-text">1 ligne = 1 personne. Colonnes : Prénom | Nom | Organisation | Poste | Email. Pas de lignes vides, pas de cellules fusionnées.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Créer le document principal Word</div><div class="step-text">Publipostage → Sélectionner les destinataires → Utiliser une liste existante → Choisir le fichier Excel.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Insérer les champs de fusion</div><div class="step-text">Publipostage → Insérer un champ de fusion → «Prénom» «Nom» s'affichent dans le texte.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#2d7d2d"><div class="step-num">4</div><div class="step-title">Finaliser et générer</div><div class="step-text">Aperçu des résultats → Terminer et fusionner → Modifier les documents individuels (ou imprimer).</div></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Exemple — Source de données</p>
    <div style="border:1px solid var(--border);border-radius:3px;overflow:hidden;font-size:9px">
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr;background:var(--blue);color:white;padding:2mm 3mm;font-weight:700">
        <span>Prénom</span><span>Nom</span><span>Organisation</span>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr;padding:2mm 3mm;border-bottom:1px solid var(--border)">
        <span>Jean</span><span>Muhindo</span><span>International Alert</span>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr;padding:2mm 3mm;background:var(--bg)">
        <span>Marie</span><span>Kabila</span><span>BEST RDC</span>
      </div>
    </div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:2mm;">Résultat dans Word</p>
    <div style="background:#1a2744;border-radius:3px;padding:4mm;font-family:monospace;font-size:10px;color:#a8d8ea">
      Monsieur/Madame «Prénom» «Nom»,<br>
      «Organisation» vous invite à...<br>
      → Génère 38 lettres personnalisées en 30 secondes
    </div>
  </div>
</div>''', 8, _T2, _s2),

    slide("Publipostage", "Cas d'Usage — Certificats et Convocations MADINI",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">1. Certificats de participation</p>
    <ul class="bullet-list">
      <li>Source : Liste des 38 participants avec Prénom, Nom, Organisation, Date</li>
      <li>Modèle : Design certificat avec logo + "Certifie que «Prénom» «Nom» de «Organisation» a suivi..."</li>
      <li>Résultat : <strong>38 certificats PDF individuels</strong> en 5 minutes</li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:3mm;">2. Convocations personnalisées</p>
    <ul class="bullet-list">
      <li>Source : Liste participants + date + salle + heure spécifique</li>
      <li>Modèle : Lettre convocation officielle avec référence du programme</li>
      <li>Résultat : <strong>Convocation personnalisée</strong> par bénéficiaire</li>
    </ul>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">3. Rapports de suivi individuels</p>
    <ul class="bullet-list">
      <li>Source : Données MEAL par bénéficiaire (indicateurs, résultats, recommandations)</li>
      <li>Modèle : Fiche individuelle de suivi</li>
      <li>Résultat : <strong>Fiche personnalisée par bénéficiaire</strong></li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:3mm;">Dépannage courant</p>
    <ul class="bullet-list">
      <li>Champ vide → Vérifiez que le nom de colonne Excel = nom exact du champ Word</li>
      <li>Dates mal formatées → Ajoutez <code>\@ "dd/MM/yyyy"</code> dans le champ</li>
      <li>Nombre mal formaté → Ajoutez <code>\# "# ##0,00"</code> pour les montants</li>
    </ul>
    <div class="exercise-box" style="margin-top:3mm"><div class="exercise-title">Exercice 2 en ligne</div><div class="exercise-text">Créez 5 certificats de participation via publipostage à partir du modèle fourni sur la plateforme MADINI.</div></div>
  </div>
</div>''', 9, _T2, _s2),

    slide("Révision Collaborative", "Suivi des Modifications — Réviser sans Perdre",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Activer le suivi des modifications</p>
    <ul class="bullet-list">
      <li>Révision → <strong>Suivi des modifications</strong> → Activer (Ctrl+Maj+E)</li>
      <li>Mode "Pour moi" : seules vos modifications sont suivies</li>
      <li>Mode "Pour tout le monde" : idéal pour documents partagés</li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:3mm;">Ce que vous voyez</p>
    <ul class="bullet-list">
      <li>Insertions : texte coloré souligné (couleur différente par auteur)</li>
      <li>Suppressions : texte barré (ou affiché dans les bulles latérales)</li>
      <li>Commentaires : bulles jaunes dans la marge</li>
      <li>Déplacements : flèches vertes montrant l'ancien et nouveau emplacement</li>
    </ul>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Workflow de révision recommandé</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Réviseur 1 → Document_v1_Rev1.docx</div><div class="step-text">Suivi activé. Modifications visibles en rouge. Commentaires pour les questions.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Auteur principal révise</div><div class="step-text">Révision → Accepter ou Rejeter chaque modification. Répond aux commentaires.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Version finale nettoyée</div><div class="step-text">Révision → Accepter tout → Supprimer tous les commentaires → Enregistrer comme FINAL.</div></div>
    <div class="highlight-box" style="margin-top:3mm"><p>⚠️ N'utilisez JAMAIS "Accepter tout" sans avoir lu chaque modification — vous perdriez du contenu original important.</p></div>
  </div>
</div>''', 10, _T2, _s2),

    slide("Révision Collaborative", "Co-rédaction en Temps Réel et Protection de Document",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Co-rédaction via OneDrive</p>
    <ul class="bullet-list">
      <li>Partagez le document via OneDrive → <strong>plusieurs auteurs simultanément</strong></li>
      <li>Chaque auteur voit le curseur des autres en temps réel (couleur différente)</li>
      <li>Modifications <strong>synchronisées en continu</strong> — plus de conflits de versions</li>
      <li>Historique des modifications conservé → Fichier → Historique des versions</li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:3mm;">Combiner plusieurs révisions</p>
    <ul class="bullet-list">
      <li>Réviseur A et B travaillent sur des copies séparées</li>
      <li>Révision → <strong>Comparer</strong> → Combiner → Sélectionner les deux fichiers</li>
      <li>Word génère un document avec toutes les modifications des deux réviseurs</li>
    </ul>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Protéger un document en révision</p>
    <ul class="bullet-list">
      <li>Révision → <strong>Restreindre la modification</strong></li>
      <li>Option : "Autoriser uniquement le suivi des modifications" → empêche de désactiver le suivi</li>
      <li>Mot de passe optionnel → seul l'auteur peut accepter/rejeter</li>
      <li>Idéal pour : <strong>rapports soumis aux bailleurs</strong>, documents légaux</li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:2mm;">Commentaires et discussions</p>
    <ul class="bullet-list">
      <li>Surligner du texte → Révision → <strong>Nouveau commentaire</strong></li>
      <li>Répondre dans le fil de discussion du commentaire</li>
      <li>Marquer comme résolu : commentaire → "Marquer comme terminé"</li>
    </ul>
  </div>
</div>''', 11, _T2, _s2),

    slide("Accessibilité", "Accessibilité et Publication PDF Professionnelle",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Vérificateur d'accessibilité Word</p>
    <ul class="bullet-list">
      <li>Révision → <strong>Vérifier l'accessibilité</strong> → liste des problèmes détectés</li>
      <li>Problèmes courants :<br>
        — Images sans texte alternatif<br>
        — Niveaux de titres sautés (Titre 1 → Titre 3 sans Titre 2)<br>
        — Tableaux sans ligne d'en-tête définie<br>
        — Contraste insuffisant (texte clair sur fond clair)</li>
    </ul>
    <div class="highlight-box" style="margin-top:3mm"><p>🌍 <strong>Pourquoi l'accessibilité ?</strong> Partenaires internationaux (OMS, UNICEF, UE) exigent des documents accessibles. Les lecteurs d'écran (pour malvoyants) dépendent des titres et textes alternatifs.</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Export PDF professionnel</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Fichier → Enregistrer sous → PDF</div><div class="step-text">NE PAS utiliser "Imprimer en PDF" — perd les liens et la structure</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Options importantes</div><div class="step-text">✅ Créer des signets (depuis les titres) ✅ Accessibilité ✅ Qualité Standard (envoi) ou Haute qualité (impression)</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Vérifier le PDF</div><div class="step-text">Ouvrir dans Acrobat Reader → TDM cliquable → liens fonctionnels → signets visibles</div></div>
    <div class="exercise-box" style="margin-top:3mm"><div class="exercise-title">Exercice 3 en ligne</div><div class="exercise-text">Créez un modèle Word complet pour un document récurrent de votre organisation (rapport mensuel, compte-rendu...) et décrivez sa structure sur la plateforme.</div></div>
  </div>
</div>''', 12, _T2, _s2),

    slide("Checklist", "Checklist Avant Publication — 10 Points Essentiels",
      '''<div class="content-cols single">
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:4mm">
    <div style="border-radius:3px;padding:4mm;background:var(--bg);border-left:3px solid var(--accent)">
      <p style="font-size:11px;font-weight:700;color:var(--blue);margin-bottom:2mm;">📝 Structure et styles</p>
      <ul style="list-style:none;padding:0;font-size:10px;color:var(--text);line-height:1.8">
        <li>☐ Tous les titres utilisent les styles Titre 1/2/3</li>
        <li>☐ Table des matières mise à jour</li>
        <li>☐ Numérotation des pages correcte</li>
        <li>☐ En-tête/pied de page avec logo</li>
      </ul>
    </div>
    <div style="border-radius:3px;padding:4mm;background:var(--bg);border-left:3px solid var(--gold)">
      <p style="font-size:11px;font-weight:700;color:var(--blue);margin-bottom:2mm;">📊 Contenu et données</p>
      <ul style="list-style:none;padding:0;font-size:10px;color:var(--text);line-height:1.8">
        <li>☐ Tous les chiffres vérifiés contre source originale</li>
        <li>☐ Tableaux avec en-têtes définis</li>
        <li>☐ Images avec texte alternatif</li>
        <li>☐ Résumé exécutif cohérent avec le corps</li>
      </ul>
    </div>
    <div style="border-radius:3px;padding:4mm;background:var(--bg);border-left:3px solid #2d7d2d">
      <p style="font-size:11px;font-weight:700;color:var(--blue);margin-bottom:2mm;">✅ Révision finale</p>
      <ul style="list-style:none;padding:0;font-size:10px;color:var(--text);line-height:1.8">
        <li>☐ Suivi des modifications : accepter tout avant envoi</li>
        <li>☐ Commentaires supprimés</li>
        <li>☐ Orthographe et grammaire vérifiées</li>
        <li>☐ Nommage du fichier : AAAA-MM-JJ_..._FINAL.docx</li>
      </ul>
    </div>
    <div style="border-radius:3px;padding:4mm;background:var(--bg);border-left:3px solid #8B44AC">
      <p style="font-size:11px;font-weight:700;color:var(--blue);margin-bottom:2mm;">📄 PDF et envoi</p>
      <ul style="list-style:none;padding:0;font-size:10px;color:var(--text);line-height:1.8">
        <li>☐ Export PDF via Enregistrer sous (pas Imprimer)</li>
        <li>☐ TDM cliquable dans le PDF</li>
        <li>☐ Taille du fichier < 10 MB (images compressées)</li>
        <li>☐ Accessibilité vérifiée (Révision → Vérifier)</li>
      </ul>
    </div>
  </div>
  <div class="info-box" style="margin-top:4mm"><p>💡 Cette checklist est disponible en téléchargement dans les Ressources de la Session 2 sur la plateforme MADINI.</p></div>
</div>''', 13, _T2, _s2),

    slide("Atelier", "Atelier Pratique — Votre Rapport Type Organisationnel",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Mission de l'atelier (25 min)</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Partez d'un rapport existant (5 min)</div><div class="step-text">Ouvrez un rapport récent de votre organisation. Identifiez les problèmes : formats manuels, pas de TDM, titres incohérents.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Appliquez les styles (10 min)</div><div class="step-text">Sélectionnez chaque titre → Appliquez Titre 1 / Titre 2. Insérez la table des matières automatique.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Créez votre modèle (5 min)</div><div class="step-text">Ajoutez en-tête avec logo. Enregistrez sous → .dotx</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#2d7d2d"><div class="step-num">4</div><div class="step-title">Partagez avec le groupe (5 min)</div><div class="step-text">Montrez votre avant/après. Partagez votre modèle sur OneDrive équipe.</div></div>
  </div>
  <div>
    <div class="kpi-card"><div class="kpi-value">57</div><div class="kpi-label">diapositives dans la session réelle du 20 novembre 2026 (Ingénierie des prompts)</div></div>
    <div class="highlight-box" style="margin-top:4mm"><p>🤖 <strong>Utilisez l'IA pour Word !</strong><br>Prompt : "Tu es un expert Word. Mon rapport a des titres formatés manuellement. Donne-moi les 5 étapes pour les remplacer par des styles et générer une table des matières automatique."</p></div>
    <div class="exercise-box" style="margin-top:3mm"><div class="exercise-title">Exercice 2 — Publipostage</div><div class="exercise-text">Sur la plateforme MADINI : créez 5 certificats personnalisés à partir du modèle fourni. Soumettez une capture de votre résultat.</div></div>
  </div>
</div>''', 14, _T2, _s2),

    slide("Quiz", "Quiz d'Évaluation — Question Exemple",
      '''<div class="content-cols single">
  <div style="background:var(--bg);border-radius:4px;padding:6mm">
    <p style="font-size:13px;font-weight:700;color:var(--blue);margin-bottom:5mm;">❓ Vous souhaitez envoyer 50 invitations personnalisées à des participants. Quelle fonctionnalité Word utilisez-vous ?</p>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:3mm">
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">A. Insertion → Champs → Personnaliser</div>
      <div style="padding:4mm;border-radius:3px;background:var(--accent);color:white;font-weight:600;font-size:11px">B. Publipostage → Sélectionner les destinataires → Utiliser une liste existante ✓</div>
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">C. Révision → Suivi des modifications → Variables</div>
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">D. Affichage → Macros → Publipostage automatique</div>
    </div>
    <div class="info-box" style="margin-top:4mm"><p>✅ Le quiz complet de la Session 2 (8 questions sur les styles, publipostage, révision et PDF) est dans l'onglet <strong>Évaluation</strong> de la plateforme MADINI.</p></div>
  </div>
</div>''', 15, _T2, _s2),

    closing_slide("Prochaine session : Microsoft PowerPoint Avancé &amp; Storytelling Visuel — Masque des diapositives, structure narrative, graphiques dynamiques liés à Excel.",
      cta1="Quiz Session 2", cta2="Exercices en ligne"),
  )
}

# ──────────────────────────────────────────────────────────────────────────────
# SESSION 3 — Microsoft PowerPoint Avancé & Storytelling Visuel  (20 slides)
# Masque des diapositives, structure narrative 3 actes, graphiques dynamiques
# ──────────────────────────────────────────────────────────────────────────────
_s3 = "PowerPoint Avancé & Storytelling"
_T3 = 20
def _f3(n): return footer(_s3, n, _T3)

PRESENTATIONS["session3"] = {
  "session_id": sid("PowerPoint"),
  "title": "Session 3 — Microsoft PowerPoint Avancé & Storytelling Visuel",
  "filename": "MADINI_Session3_PowerPoint_Avance.html",
  "html": wrap(_s3, _T3,
    cover_slide(3, "SESSION 3", "Microsoft PowerPoint Avancé<br>&amp; Storytelling Visuel",
      "Maîtriser le Masque des diapositives, construire une narrative en 3 actes, lier les graphiques Excel et présenter avec impact devant un auditoire international."),
    agenda_slide(_s3, [
      "Masque des diapositives — charte graphique institutionnelle",
      "Règle d'or : 1 diapositive = 1 message",
      "Structure narrative en 3 actes — Contexte / Conflit / Résolution",
      "Types de graphiques — choisir, lier depuis Excel",
      "Animations et transitions — les bonnes pratiques",
      "Morph et Zoom — transitions dynamiques professionnelles",
      "Mode Présentateur et accessibilité",
      "Présenter avec impact — verbal, non-verbal, gestion des questions",
    ], 2, _T3),

    slide("Masque", "Le Masque des Diapositives — Charte Graphique en Un Clic",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Accès et structure</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Affichage → Masque des diapositives</div><div class="step-text">Le masque parent (diapo 1 de la liste) contrôle TOUTES les autres. Les masques enfants héritent du parent sauf modification locale.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Logo et couleurs institutionnels</div><div class="step-text">Insérez le logo sur le masque parent → il apparaît sur chaque diapo. Définissez les couleurs du thème : Conception → Variantes → Couleurs.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Polices et espaces réservés</div><div class="step-text">Définissez la police du titre (Calibri Bold 28pt) et du corps (Calibri 18pt) dans le masque. Les espaces réservés positionnent automatiquement le contenu.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#2d7d2d"><div class="step-num">4</div><div class="step-title">Enregistrement du modèle</div><div class="step-text">Fichier → Enregistrer sous → PowerPoint Template (.potx). Partager sur OneDrive équipe → uniformité garantie.</div></div>
  </div>
  <div>
    <div class="kpi-card"><div class="kpi-value">3</div><div class="kpi-label">clics pour appliquer la charte graphique à toute la présentation via le masque</div></div>
    <div class="highlight-box" style="margin-top:4mm"><p>🎨 <strong>Thème USAID :</strong> Bleu #002F6C + Rouge #BA0C2F, police Gill Sans MT. UNICEF : Bleu #1CABE2 + blanc, police Arial. Toujours utiliser les couleurs officielles dans le masque.</p></div>
    <table class="data-table" style="margin-top:4mm;font-size:9px">
      <tr><th>Élément</th><th>Masque parent</th><th>Masque enfant</th></tr>
      <tr><td>Logo</td><td>✅ Modifié ici</td><td>Hérité</td></tr>
      <tr><td>Couleurs</td><td>✅ Thème</td><td>Peut varier</td></tr>
      <tr><td>Pied de page</td><td>✅ Date/numéro</td><td>Hérité</td></tr>
      <tr><td>Mise en page</td><td>Largeur/hauteur</td><td>Hérité</td></tr>
    </table>
  </div>
</div>''', 3, _T3, _s3),

    slide("Règle d'or", "1 Diapositive = 1 Message — La Règle Fondamentale",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Pourquoi cette règle ?</p>
    <ul class="bullet-list">
      <li>Le cerveau humain traite <strong>un seul concept à la fois</strong> avec pleine attention</li>
      <li>Diapos surchargées → audience lit au lieu d'écouter</li>
      <li>Règle de McKinsey : <strong>"So What ?"</strong> — chaque diapo doit répondre à cette question</li>
      <li>Titre = affirmation complète, pas un thème vague : ✅ "Le budget Q3 dépasse de 15% la prévision" / ❌ "Budget Q3"</li>
    </ul>
    <div class="highlight-box" style="margin-top:3mm"><p>📐 <strong>Règle 6×6 :</strong> Max 6 lignes par diapo, max 6 mots par ligne. En pratique dans les ONG : 4×5 est encore mieux.</p></div>
    <ul class="bullet-list" style="margin-top:3mm">
      <li><strong>Zone de titre :</strong> 1 phrase d'action (sujet + verbe + résultat)</li>
      <li><strong>Zone de corps :</strong> 3-4 points max qui prouvent le titre</li>
      <li><strong>Zone visuelle :</strong> 1 image ou graphique qui illustre le message</li>
    </ul>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Test du "titre seul"</p>
    <div class="step-card"><div class="step-num">✓</div><div class="step-title">Si vous lisez uniquement les titres dans l'ordre…</div><div class="step-text">…vous devez comprendre l'essentiel du message. C'est le test de la "diapo fantôme" utilisé dans les organisations comme la Banque Mondiale et McKinsey.</div></div>
    <div class="kpi-card" style="margin-top:4mm"><div class="kpi-value">40%</div><div class="kpi-label">de la compréhension d'une présentation vient des titres seuls (étude Nielsen)</div></div>
    <table class="data-table" style="margin-top:4mm;font-size:9px">
      <tr><th>❌ À éviter</th><th>✅ À faire</th></tr>
      <tr><td>Titre vague : "Résultats"</td><td>Titre actif : "Les indicateurs P3 dépassent les cibles de 23%"</td></tr>
      <tr><td>Bullet points = phrases complètes</td><td>Bullet points = fragments d'information</td></tr>
      <tr><td>Police < 18pt</td><td>Corps min 18pt, titre min 28pt</td></tr>
      <tr><td>Plus de 2 couleurs de texte</td><td>1 couleur principale + 1 accentuation</td></tr>
    </table>
  </div>
</div>''', 4, _T3, _s3),

    slide("Storytelling", "Structure Narrative en 3 Actes — La Méthode des Grands Cabinets",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Le modèle Situation–Complication–Résolution</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">CONTEXTE — La situation actuelle (20% des diapos)</div><div class="step-text">Établissez la situation que l'audience comprend déjà. Ancrez dans leur réalité : "Votre organisation gère 12 projets avec 3 outils différents…"</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">CONFLIT — La complication (30% des diapos)</div><div class="step-text">Introduisez le problème, la tension, le gap entre la situation et l'objectif. Les données chiffrées renforcent ici : "…ce qui génère 8h de rapportage manuel par semaine."</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">RÉSOLUTION — La solution et l'appel à l'action (50% des diapos)</div><div class="step-text">Présentez votre solution, les bénéfices quantifiés, le plan d'action concret. Terminez toujours par un CTA clair : "Approuvez le pilote de 90 jours."</div></div>
  </div>
  <div>
    <div class="highlight-box"><p>💡 <strong>La Pyramide de Minto :</strong> Commencez par la conclusion (Recommandation), puis les arguments, puis les preuves. C'est l'inverse de la logique scientifique — mais c'est ce que les décideurs veulent entendre en premier.</p></div>
    <p style="font-size:11px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:2mm;">Application dans les rapports de projets</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Acte</th><th>Contenu rapport ONG</th><th>Nb diapos (20 total)</th></tr>
      <tr><td>Contexte</td><td>Zone d'intervention, bénéficiaires, période</td><td>3-4</td></tr>
      <tr><td>Conflit</td><td>Défis rencontrés, écarts vs. cibles</td><td>5-6</td></tr>
      <tr><td>Résolution</td><td>Réalisations, recommandations, budget restant</td><td>10-11</td></tr>
    </table>
    <div class="exercise-box" style="margin-top:3mm"><div class="exercise-title">Exercice 1 — Restructurer une présentation</div><div class="exercise-text">Prenez votre dernier rapport de projet. Identifiez le Contexte / Conflit / Résolution. Réorganisez les 3 premières diapos selon la Pyramide de Minto.</div></div>
  </div>
</div>''', 5, _T3, _s3),

    slide("Graphiques", "Choisir le Bon Graphique — Données vs. Message",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">La règle du choix de graphique</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Message à transmettre</th><th>Type recommandé</th><th>À éviter</th></tr>
      <tr><td>Évolution dans le temps</td><td>Courbe (Line chart)</td><td>Histogramme 3D</td></tr>
      <tr><td>Comparaison entre catégories</td><td>Barres horizontales</td><td>Camembert > 5 parts</td></tr>
      <tr><td>Proportion d'un tout</td><td>Anneau (Donut) ou barres empilées 100%</td><td>Camembert 3D</td></tr>
      <tr><td>Corrélation entre 2 variables</td><td>Nuage de points (XY)</td><td>Aires 3D</td></tr>
      <tr><td>Distribution géographique</td><td>Carte de chaleur ou carte choroplèthe</td><td>Tableau de chiffres</td></tr>
      <tr><td>Tableau de bord / KPI</td><td>Carte KPI + sparkline</td><td>Tableau Excel copié-collé</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p>🔴 <strong>Jamais de graphiques 3D :</strong> la troisième dimension déforme visuellement les proportions — un interlocuteur peut surestimer une valeur de 40% sur un camembert 3D (source : Edward Tufte, "The Visual Display of Quantitative Information").</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Lier un graphique depuis Excel</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Dans Excel : sélectionnez le graphique → Copier</div><div class="step-text"></div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Dans PowerPoint : Accueil → Coller → Collage spécial</div><div class="step-text">Choisissez "Lier les données" → le graphique se met à jour quand Excel change.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Mise à jour automatique</div><div class="step-text">Clic droit sur graphique → Mettre à jour le lien. Ou : Fichier → Modifier les liens → Mettre à jour maintenant.</div></div>
    <div class="kpi-card" style="margin-top:3mm"><div class="kpi-value">OLE</div><div class="kpi-label">Object Linking and Embedding — le protocole Microsoft qui synchronise Excel ↔ PowerPoint</div></div>
  </div>
</div>''', 6, _T3, _s3),

    slide("SmartArt", "SmartArt & Icônes — Visualiser les Processus et Structures",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">SmartArt — Insertion → SmartArt</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Catégorie</th><th>Usage</th><th>Exemple NGO</th></tr>
      <tr><td>Processus</td><td>Étapes séquentielles</td><td>Cycle de projet USAID (5 phases)</td></tr>
      <tr><td>Hiérarchie</td><td>Organigramme</td><td>Structure équipe terrain</td></tr>
      <tr><td>Cycle</td><td>Processus récurrent</td><td>Cycle PDCA qualité</td></tr>
      <tr><td>Relation</td><td>Venn, convergence</td><td>Intersection partenaires</td></tr>
      <tr><td>Matrice</td><td>Quadrant 2×2</td><td>Matrice risques probabilité/impact</td></tr>
      <tr><td>Pyramide</td><td>Hiérarchie de besoins</td><td>Pyramide de Maslow / priorités</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p>💡 <strong>Convertir du texte en SmartArt :</strong> Sélectionnez une liste à puces → clic droit → Convertir en SmartArt → choisissez la disposition. PowerPoint crée automatiquement le graphique.</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Icônes et illustrations</p>
    <ul class="bullet-list">
      <li>Insertion → Icônes → bibliothèque de 500+ pictogrammes Microsoft</li>
      <li>Icônes SVG → redimensionnables sans pixelisation, colorisables</li>
      <li>Format → Remplissage graphique → changer la couleur d'une icône</li>
      <li>Grouper icône + texte pour déplacer ensemble</li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:2mm;">Images professionnelles</p>
    <ul class="bullet-list">
      <li>Insertion → Images en ligne → recherche Creative Commons</li>
      <li>Recadrer en forme (Ovals, cercles) pour les photos de personnes</li>
      <li>Format → Compresser les images avant envoi (cible : &lt; 2 MB total)</li>
      <li>Alt-text obligatoire pour l'accessibilité (clic droit → Modifier le texte de remplacement)</li>
    </ul>
  </div>
</div>''', 7, _T3, _s3),

    slide("Animations", "Animations & Transitions — Ce qui Impressionne vs. Ce qui Distrait",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Principe fondamental</p>
    <div class="highlight-box"><p>🎯 <strong>L'animation doit servir le message, jamais le décore.</strong> Si vous supprimez l'animation et le message reste aussi clair, supprimez l'animation.</p></div>
    <p style="font-size:11px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:2mm;">Animations recommandées (subtiles)</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Animation</th><th>Usage</th></tr>
      <tr><td>Apparition (Fade)</td><td>Révéler des points un à un</td></tr>
      <tr><td>Balayage (Wipe)</td><td>Graphiques qui "se remplissent"</td></tr>
      <tr><td>Zoom (Grow/Shrink)</td><td>Mettre en valeur un KPI</td></tr>
      <tr><td>Trajectoire (Motion path)</td><td>Flèches sur une carte</td></tr>
    </table>
    <p style="font-size:11px;font-weight:700;color:var(--blue);margin-top:3mm;margin-bottom:2mm;">Animations à bannir</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>❌ Animation</th><th>Pourquoi</th></tr>
      <tr><td>Rebond (Bounce)</td><td>Non professionnel, distrait</td></tr>
      <tr><td>Tourbillon (Spin)</td><td>Donne le vertige</td></tr>
      <tr><td>Effets sonores</td><td>Désastreux en salle de conf.</td></tr>
    </table>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Transitions professionnelles</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Transition</th><th>Effet</th><th>Quand utiliser</th></tr>
      <tr><td>Aucune</td><td>Coupe nette</td><td>Présentations formelles, rapports</td></tr>
      <tr><td>Fondu (Fade)</td><td>Doux, neutre</td><td>Général — le meilleur défaut</td></tr>
      <tr><td>Morphose (Morph)</td><td>Transformation fluide</td><td>Comparatifs avant/après</td></tr>
      <tr><td>Zoom</td><td>Zoom vers un élément</td><td>Infographies détaillées</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p>✨ <strong>Transition Morphose</strong> : Dupliquez une diapo, déplacez/redimensionnez des éléments sur la copie → PowerPoint anime automatiquement le déplacement. Très professionnel pour comparer des budgets avant/après.</p></div>
    <div class="kpi-card" style="margin-top:3mm"><div class="kpi-value">0,3s</div><div class="kpi-label">durée idéale d'une transition ou animation (assez rapide pour ne pas être perçue comme une attente)</div></div>
  </div>
</div>''', 8, _T3, _s3),

    slide("Morph & Zoom", "Morphose et Zoom — Les Transitions Professionnelles Avancées",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Transition Morphose (Morph)</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Dupliquez la diapositive (Ctrl+D)</div><div class="step-text">La diapo originale = état A. La copie = état B.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Modifiez les éléments sur la copie</div><div class="step-text">Déplacez, redimensionnez, changez la couleur d'un élément. PowerPoint détecte les mêmes formes et crée l'animation automatiquement.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Transitions → Morphose sur la diapo B</div><div class="step-text">Ajustez la durée : 0,5 à 1s maximum. Testez en mode présentateur.</div></div>
    <div class="highlight-box" style="margin-top:3mm"><p>💡 <strong>Nommage des formes :</strong> Pour que Morphose fonctionne entre deux diapos différentes (non dupliquées), nommez les formes identiquement : Format → Volet de sélection → renommez "rect_budget_2024" et "rect_budget_2024" sur les deux diapos.</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Zoom de section</p>
    <ul class="bullet-list">
      <li>Insertion → Zoom → Zoom de section → crée une vignette cliquable</li>
      <li>Cliquez la vignette en présentation → zoom vers cette section</li>
      <li>Idéal pour les présentations non-linéaires (FAQ, navigation libre)</li>
      <li>Zoom récapitulatif (Summary Zoom) → vue d'ensemble de toutes les sections</li>
    </ul>
    <table class="data-table" style="margin-top:3mm;font-size:9px">
      <tr><th>Type de Zoom</th><th>Usage</th></tr>
      <tr><td>Zoom de diapositive</td><td>Lien vers une diapo spécifique</td></tr>
      <tr><td>Zoom de section</td><td>Navigation vers une section</td></tr>
      <tr><td>Zoom récapitulatif</td><td>Page d'accueil interactive</td></tr>
    </table>
    <div class="exercise-box" style="margin-top:3mm"><div class="exercise-title">Exercice 2 — Morphose avant/après</div><div class="exercise-text">Créez une comparaison avant/après de votre budget 2024 vs 2025 avec la transition Morphose. Chaque barre de graphique doit s'animer individuellement.</div></div>
  </div>
</div>''', 9, _T3, _s3),

    slide("Mode Présentateur", "Mode Présentateur et Accessibilité — Présenter en Professionnel",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Mode Présentateur (Presenter View)</p>
    <ul class="bullet-list">
      <li>Diaporama → Utiliser le mode Présentateur (ou touche <code>Alt+F5</code>)</li>
      <li>Votre écran : diapo actuelle + <strong>notes</strong> + chronomètre + diapo suivante</li>
      <li>Écran projecteur : diapo propre sans vos notes</li>
      <li>Zoom pendant présentation : <code>Ctrl + clic</code> sur n'importe quelle zone</li>
      <li>Pointeur laser virtuel : maintenez <code>Ctrl + clic gauche</code></li>
      <li>Passage à une diapo précise : tapez le numéro + Entrée</li>
    </ul>
    <div class="highlight-box" style="margin-top:3mm"><p>📝 <strong>Notes de présentateur :</strong> N'écrivez pas le texte de la diapo dans les notes. Écrivez les chiffres à mentionner, les anecdotes, les transitions verbales ("Maintenant que nous avons vu X, parlons de Y").</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Accessibilité — Vérificateur intégré</p>
    <ul class="bullet-list">
      <li>Révision → Vérifier l'accessibilité → liste des problèmes</li>
      <li><strong>Texte de remplacement (Alt-text)</strong> : toutes les images et graphiques</li>
      <li><strong>Contraste suffisant</strong> : ratio min 4,5:1 (WCAG 2.1 AA) — outil : WebAIM Contrast Checker</li>
      <li><strong>Ordre de lecture</strong> : Format → Volet de sélection → vérifier l'ordre des formes</li>
      <li><strong>Polices sans empattement</strong> (Arial, Calibri, Gill Sans) pour la lisibilité</li>
    </ul>
    <table class="data-table" style="margin-top:3mm;font-size:9px">
      <tr><th>Vérification</th><th>Standard</th></tr>
      <tr><td>Taille police corps</td><td>Min 18pt en salle, 24pt pour grandes salles</td></tr>
      <tr><td>Couleurs de fond sombre</td><td>Texte blanc ou jaune pâle</td></tr>
      <tr><td>Images floues/pixelisées</td><td>Min 150 DPI pour projecteur</td></tr>
      <tr><td>Liens hypertextes</td><td>Texte descriptif, pas "cliquez ici"</td></tr>
    </table>
  </div>
</div>''', 10, _T3, _s3),

    slide("Impact", "Présenter avec Impact — Verbal, Non-Verbal et Gestion des Questions",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Communication verbale</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Technique</th><th>Application concrète</th></tr>
      <tr><td>Accroche (Hook)</td><td>Commencez par une statistique choc, une question ou une anecdote — jamais par "Bonjour, je m'appelle..."</td></tr>
      <tr><td>Rythme et pauses</td><td>Faites des pauses de 2-3 secondes après chaque point clé — elles renforcent l'impact</td></tr>
      <tr><td>Transitions verbales</td><td>"Ce qui nous amène à..." / "La conséquence directe est..." / "Pour résoudre cela..."</td></tr>
      <tr><td>Chiffres marquants</td><td>Arrondissez et contextualisez : "1,2 million — c'est la population de Kinshasa" plutôt que "1 234 567"</td></tr>
      <tr><td>Synthèse finale</td><td>Résumez en 3 points max + 1 appel à l'action clair</td></tr>
    </table>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Communication non-verbale</p>
    <ul class="bullet-list">
      <li><strong>Contact visuel :</strong> balayez la salle en 3-4 secondes par personne, pas le projecteur</li>
      <li><strong>Posture :</strong> debout, stable, non appuyé — projette la confiance</li>
      <li><strong>Gestes :</strong> illustrez les tailles, directions, comparaisons — évitez les gestes répétitifs nerveux</li>
      <li><strong>Voix :</strong> variez l'intonation, baissez le ton pour les informations importantes</li>
    </ul>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:3mm;margin-bottom:2mm;">Gestion des questions</p>
    <div class="step-card"><div class="step-num">HEAR</div><div class="step-title">Écoutez la question jusqu'à la fin</div><div class="step-text">Reformulez : "Si je comprends bien, vous demandez si..." — confirme la compréhension et gagne du temps.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">PARK</div><div class="step-title">Questions hors-sujet</div><div class="step-text">"Excellente question — je la note pour y revenir après la présentation" ou "Je vous enverrai une réponse par email ce soir."</div></div>
  </div>
</div>''', 11, _T3, _s3),

    slide("Checklist PPT", "Checklist Présentation Professionnelle",
      '''<div class="content-cols">
  <div>
    <div style="border-radius:3px;padding:4mm;background:var(--bg);border-left:3px solid var(--blue)">
      <p style="font-size:11px;font-weight:700;color:var(--blue);margin-bottom:2mm;">📐 Conception</p>
      <ul style="list-style:none;padding:0;font-size:10px;color:var(--text);line-height:1.8">
        <li>☐ Masque des diapositives configuré avec logo et couleurs</li>
        <li>☐ Police corps ≥ 18pt, titre ≥ 28pt</li>
        <li>☐ Max 6 lignes par diapo, max 6 mots par ligne</li>
        <li>☐ 1 message par diapo, titre = phrase d'action</li>
        <li>☐ Pas de graphiques 3D, pas de Clipart</li>
        <li>☐ Toutes les images ont un Alt-text</li>
      </ul>
    </div>
    <div style="border-radius:3px;padding:4mm;background:var(--bg);border-left:3px solid var(--gold);margin-top:3mm">
      <p style="font-size:11px;font-weight:700;color:var(--blue);margin-bottom:2mm;">📊 Données</p>
      <ul style="list-style:none;padding:0;font-size:10px;color:var(--text);line-height:1.8">
        <li>☐ Graphiques liés depuis Excel (pas copiés en image)</li>
        <li>☐ Source des données citée sur chaque graphique</li>
        <li>☐ Echelle Y commence à 0 (sauf exception justifiée)</li>
        <li>☐ Légende lisible sans zoom</li>
      </ul>
    </div>
  </div>
  <div>
    <div style="border-radius:3px;padding:4mm;background:var(--bg);border-left:3px solid var(--accent)">
      <p style="font-size:11px;font-weight:700;color:var(--blue);margin-bottom:2mm;">🎤 Présentation</p>
      <ul style="list-style:none;padding:0;font-size:10px;color:var(--text);line-height:1.8">
        <li>☐ Notes de présentateur rédigées pour chaque diapo</li>
        <li>☐ Testé en Mode Présentateur sur l'écran du projecteur</li>
        <li>☐ Chrono : 1,5–2 min par diapositive en moyenne</li>
        <li>☐ Slide de titre + slide de clôture avec contact</li>
      </ul>
    </div>
    <div style="border-radius:3px;padding:4mm;background:var(--bg);border-left:3px solid #2d7d2d;margin-top:3mm">
      <p style="font-size:11px;font-weight:700;color:var(--blue);margin-bottom:2mm;">📁 Fichier</p>
      <ul style="list-style:none;padding:0;font-size:10px;color:var(--text);line-height:1.8">
        <li>☐ Nommage : AAAA-MM-JJ_Titre_Orga_v1.pptx</li>
        <li>☐ Images compressées (Fichier → Compresser les médias)</li>
        <li>☐ Version PDF sauvegardée pour les environnements sans PPT</li>
        <li>☐ Polices incorporées (Fichier → Options → Enregistrement)</li>
      </ul>
    </div>
    <div class="info-box" style="margin-top:3mm"><p>💡 Checklist disponible en téléchargement dans les Ressources Session 3 sur la plateforme MADINI.</p></div>
  </div>
</div>''', 12, _T3, _s3),

    slide("Atelier PPT", "Atelier Pratique — Reconstruire un Rapport de Projet en Storytelling",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Mission de l'atelier (30 min)</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Configurez le Masque (5 min)</div><div class="step-text">Ouvrez un fichier PPT existant. Accédez au Masque. Ajoutez le logo de votre organisation + palette de couleurs institutionnelle.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Restructurez en 3 actes (10 min)</div><div class="step-text">Réorganisez vos diapos selon Contexte → Conflit → Résolution. Réécrire les titres comme des phrases d'action.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Ajoutez la Morphose (10 min)</div><div class="step-text">Choisissez deux diapos consécutives. Dupliquez la première. Déplacez un graphique ou un tableau. Appliquez Morphose.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#2d7d2d"><div class="step-num">4</div><div class="step-title">Présentez 3 min au groupe (5 min)</div><div class="step-text">Utilisez le Mode Présentateur. Appliquez : Hook, 3 actes, 1 appel à l'action clair.</div></div>
  </div>
  <div>
    <div class="kpi-card"><div class="kpi-value">3 min</div><div class="kpi-label">durée de présentation par participant — discipline de synthèse essentielle dans les ONG</div></div>
    <div class="highlight-box" style="margin-top:4mm"><p>🤖 <strong>IA + PowerPoint :</strong><br>Prompt : "Tu es un expert en communication pour les organisations humanitaires. Mon rapport de projet contient 25 diapos. Restructure-le en 3 actes (5 diapos Contexte, 7 Conflit, 13 Résolution) et réécris chaque titre comme une phrase d'action avec verbe + résultat chiffré."</p></div>
    <div class="exercise-box" style="margin-top:3mm"><div class="exercise-title">Exercice 3 (plateforme)</div><div class="exercise-text">Soumettez votre présentation reconstruite (PDF ou lien OneDrive). Évaluation sur : 1 message/diapo, structure narrative, qualité des transitions.</div></div>
  </div>
</div>''', 13, _T3, _s3),

    slide("Quiz PPT", "Quiz d'Évaluation — Session 3",
      '''<div class="content-cols single">
  <div style="background:var(--bg);border-radius:4px;padding:6mm">
    <p style="font-size:13px;font-weight:700;color:var(--blue);margin-bottom:5mm;">❓ Vous créez une présentation comparant les résultats 2023 vs 2024. Pour animer la transformation d'un graphique barres en graphique courbe entre deux diapositives, quelle transition utilisez-vous ?</p>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:3mm">
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">A. Fondu (Fade) — disparaît et réapparaît</div>
      <div style="padding:4mm;border-radius:3px;background:var(--accent);color:white;font-weight:600;font-size:11px">B. Morphose (Morph) — transformation fluide des éléments communs ✓</div>
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">C. Zoom — agrandissement depuis le centre</div>
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">D. Poussée (Push) — diapositive suivante pousse la précédente</div>
    </div>
    <div class="info-box" style="margin-top:4mm"><p>✅ Le quiz complet de la Session 3 (8 questions sur le Masque, le storytelling, les graphiques et les transitions) est dans l'onglet <strong>Évaluation</strong> de la plateforme MADINI.</p></div>
  </div>
</div>''', 14, _T3, _s3),

    closing_slide("Prochaine session : Microsoft Excel Avancé — RECHERCHEV, INDEX/EQUIV, tableaux croisés dynamiques et automatisation avec macros VBA.",
      cta1="Quiz Session 3", cta2="Exercices en ligne"),
  )
}

# ──────────────────────────────────────────────────────────────────────────────
# SESSION 4 — Microsoft Excel Avancé  (22 slides)
# RECHERCHEV, INDEX/EQUIV, TCD, macros VBA, scénarios, tableaux de bord
# ──────────────────────────────────────────────────────────────────────────────
_s4 = "Excel Avancé"
_T4 = 22
def _f4(n): return footer(_s4, n, _T4)

PRESENTATIONS["session4"] = {
  "session_id": sid("excel"),
  "title": "Session 4 — Microsoft Excel Avancé",
  "filename": "MADINI_Session4_Excel_Avance.html",
  "html": wrap(_s4, _T4,
    cover_slide(4, "SESSION 4", "Microsoft Excel Avancé",
      "Maîtriser les formules de recherche, les tableaux croisés dynamiques, la validation des données, les macros VBA et les outils d'analyse What-If pour le reporting des projets humanitaires."),
    agenda_slide(_s4, [
      "RECHERCHEV — syntaxe complète et cas d'usage",
      "INDEX/EQUIV — la solution professionnelle à RECHERCHEV",
      "SOMMEPROD et formules matricielles",
      "Validation des données et listes déroulantes",
      "Tableau Croisé Dynamique (TCD) — workflow complet",
      "Segments, chronologies et tableaux de bord TCD",
      "Mise en forme conditionnelle avancée",
      "Macros VBA — enregistreur et personnalisation",
      "Gestionnaire de scénarios et Valeur Cible",
      "Gestion des erreurs et audit de formules",
    ], 2, _T4),

    slide("RECHERCHEV", "RECHERCHEV — Syntaxe, Pièges et Cas d'Usage Humanitaires",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Syntaxe complète</p>
    <div class="highlight-box"><p style="font-family:monospace;font-size:11px">=RECHERCHEV(<strong>valeur_cherchée</strong> ; <strong>table_matrice</strong> ; <strong>no_index_col</strong> ; <strong>valeur_proche</strong>)<br><br>Exemple : =RECHERCHEV(A2 ; Ref!$A:$D ; 3 ; FAUX)<br>→ Cherche A2 dans la colonne A de la feuille Ref, retourne la colonne 3 (C), correspondance exacte (FAUX).</p></div>
    <p style="font-size:11px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:2mm;">Les 4 pièges courants</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Piège</th><th>Symptôme</th><th>Solution</th></tr>
      <tr><td>VRAI au lieu de FAUX</td><td>Retourne la valeur approchante</td><td>Toujours mettre FAUX pour les codes/ID</td></tr>
      <tr><td>Table non verrouillée</td><td>Décalage lors de la copie</td><td>Utiliser $A$1:$D$500 (F4)</td></tr>
      <tr><td>Valeur cherchée à droite</td><td>#N/A — VLOOKUP ne cherche qu'à gauche</td><td>Utiliser INDEX/EQUIV</td></tr>
      <tr><td>Espaces dans les cellules</td><td>#N/A malgré valeur visible</td><td>SUPPRESPACE() autour de la valeur cherchée</td></tr>
    </table>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Cas d'usage ONG typiques</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Lier les bénéficiaires à leurs projets</div><div class="step-text">=RECHERCHEV(ID_Bénéficiaire ; Table_Projets ; Col_Projet ; FAUX) → Retrouve le projet assigné à chaque bénéficiaire depuis une base de données séparée.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Lier taux de change depuis une table de référence</div><div class="step-text">=RECHERCHEV(Devise ; RéfTaux ; 2 ; FAUX) → Convertit automatiquement les budgets locaux en USD.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Associer codes budgétaires aux catégories USAID</div><div class="step-text">=RECHERCHEV(CodeBudget ; TableChapitres ; 3 ; FAUX) → Classe automatiquement chaque dépense.</div></div>
  </div>
</div>''', 3, _T4, _s4),

    slide("INDEX/EQUIV", "INDEX/EQUIV — La Solution Professionnelle à RECHERCHEV",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Pourquoi préférer INDEX/EQUIV ?</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Critère</th><th>RECHERCHEV</th><th>INDEX/EQUIV</th></tr>
      <tr><td>Direction de recherche</td><td>Gauche vers droite uniquement</td><td>N'importe quelle direction</td></tr>
      <tr><td>Insertion de colonnes</td><td>Casse la formule</td><td>Résistant</td></tr>
      <tr><td>Performance sur grands fichiers</td><td>Plus lent</td><td>Plus rapide</td></tr>
      <tr><td>Flexibilité colonne retournée</td><td>Numéro fixe</td><td>Dynamique</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p style="font-family:monospace;font-size:10px">=INDEX(<strong>plage_retour</strong> ; EQUIV(<strong>valeur_cherchée</strong> ; <strong>plage_recherche</strong> ; 0))<br><br>Exemple : =INDEX(C2:C100 ; EQUIV(A2 ; A2:A100 ; 0))<br>→ EQUIV trouve la position de la ligne, INDEX retourne la valeur à cette position.</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Combinaisons avancées</p>
    <div class="step-card"><div class="step-num">★</div><div class="step-title">INDEX/EQUIV double (lignes + colonnes)</div><div class="step-text">=INDEX(B2:E100 ; EQUIV(A2 ; A2:A100 ; 0) ; EQUIV("Budget" ; B1:E1 ; 0))<br>→ Croise une ligne ET une colonne dynamiquement.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">★</div><div class="step-title">XLOOKUP (Excel 365)</div><div class="step-text">=XLOOKUP(valeur ; plage_recherche ; plage_retour ; "Non trouvé" ; 0)<br>→ Remplace RECHERCHEV + INDEX/EQUIV, plus simple, bidirectionnel, avec valeur par défaut.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">★</div><div class="step-title">SIERREUR + RECHERCHEV</div><div class="step-text">=SIERREUR(RECHERCHEV(...) ; "Non trouvé")<br>→ Remplace l'erreur #N/A par un texte lisible.</div></div>
  </div>
</div>''', 4, _T4, _s4),

    slide("SOMMEPROD", "SOMMEPROD & Formules Conditionnelles Avancées",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">SOMMEPROD — la formule universelle</p>
    <div class="highlight-box"><p style="font-family:monospace;font-size:10px">=SOMMEPROD((Condition1)*(Condition2)*Valeurs)<br><br>Exemple : =SOMMEPROD((B2:B100="Kinshasa")*(C2:C100="2024")*D2:D100)<br>→ Somme de D où B="Kinshasa" ET C="2024"<br>Équivalent à SOMME.SI.ENS mais plus flexible</p></div>
    <table class="data-table" style="margin-top:3mm;font-size:9px">
      <tr><th>Formule</th><th>Usage</th></tr>
      <tr><td>NB.SI(plage ; critère)</td><td>Compter si une condition</td></tr>
      <tr><td>NB.SI.ENS(p1;c1;p2;c2)</td><td>Compter si plusieurs conditions</td></tr>
      <tr><td>SOMME.SI(plage;crit;som)</td><td>Sommer si une condition</td></tr>
      <tr><td>SOMME.SI.ENS(...)</td><td>Sommer si plusieurs conditions</td></tr>
      <tr><td>MOYENNE.SI.ENS(...)</td><td>Moyenne conditionnelle multiple</td></tr>
      <tr><td>SOMMEPROD</td><td>Combinaisons complexes, tableaux</td></tr>
    </table>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">SI imbriqués (Nested IF)</p>
    <div class="highlight-box"><p style="font-family:monospace;font-size:10px">=SI(A2>90;"A";SI(A2>75;"B";SI(A2>60;"C";"D")))<br><br>⚠️ Max recommandé : 3 niveaux d'imbrication<br>Au-delà : utiliser IFS() ou CHOISIR()</p></div>
    <div class="step-card" style="margin-top:3mm"><div class="step-num">★</div><div class="step-title">IFS — Alternative moderne aux SI imbriqués</div><div class="step-text">=IFS(A2>90;"A" ; A2>75;"B" ; A2>60;"C" ; VRAI;"D")<br>→ Plus lisible, disponible dans Excel 2019+</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">★</div><div class="step-title">CHOISIR — Remplacer un tableau de correspondance</div><div class="step-text">=CHOISIR(mois ; "Jan" ; "Fév" ; "Mar" ; ...)<br>→ Retourne l'élément à la position donnée</div></div>
  </div>
</div>''', 5, _T4, _s4),

    slide("Validation", "Validation des Données — Contrôler la Saisie",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Données → Validation des données</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Type de validation</th><th>Usage dans les projets</th></tr>
      <tr><td>Nombre entier / Décimal</td><td>Budgets entre 0 et 1 000 000 $</td></tr>
      <tr><td>Liste</td><td>Statut : En cours / Terminé / Annulé</td></tr>
      <tr><td>Date</td><td>Date dans la période du projet</td></tr>
      <tr><td>Longueur du texte</td><td>Code bénéficiaire = exactement 8 caractères</td></tr>
      <tr><td>Formule personnalisée</td><td>=ET(A2>=DATE(2024;1;1);A2<=DATE(2024;12;31))</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p>💡 <strong>Liste déroulante dynamique :</strong> Référencez une plage nommée comme source de liste. Quand vous ajoutez des valeurs à la plage, la liste se met à jour automatiquement sans modifier la validation.</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Plages nommées — Navigation et formules lisibles</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Créer une plage nommée</div><div class="step-text">Sélectionnez la plage → boîte Nom (en haut à gauche) → tapez le nom (ex. "ListePays"). Ou : Formules → Gestionnaire de noms → Nouveau.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Utiliser dans une formule</div><div class="step-text">=SOMME(BudgetQ1) au lieu de =SOMME(D2:D47). La formule reste lisible et résistante aux insertions de lignes.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Plage dynamique avec DECALER</div><div class="step-text">=DECALER($A$1;0;0;NB.VAL($A:$A);1) → plage qui s'étend automatiquement avec les nouvelles données.</div></div>
  </div>
</div>''', 6, _T4, _s4),

    slide("TCD", "Tableau Croisé Dynamique — Workflow Complet",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Préparer les données source</p>
    <ul class="bullet-list">
      <li>Une ligne = une observation (principe de base)</li>
      <li>Pas de lignes fusionnées, pas de totaux dans les données</li>
      <li>En-têtes obligatoires en ligne 1, sans doublon</li>
      <li>Convertir en Tableau (Ctrl+T) → le TCD se met à jour avec les nouvelles lignes</li>
    </ul>
    <p style="font-size:11px;font-weight:700;color:var(--blue);margin-top:3mm;margin-bottom:2mm;">Créer le TCD</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Insertion → Tableau croisé dynamique</div><div class="step-text">Sélectionnez la source → Choisissez "Nouvelle feuille de calcul" (toujours séparer les données du TCD).</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Configurez les 4 zones</div><div class="step-text"><strong>Lignes :</strong> critère de regroupement vertical (ex. Wilaya). <strong>Colonnes :</strong> critère horizontal (ex. Trimestre). <strong>Valeurs :</strong> ce qu'on calcule (ex. Montant). <strong>Filtres :</strong> segment global (ex. Année).</div></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Options avancées du TCD</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Fonctionnalité</th><th>Comment</th><th>Usage</th></tr>
      <tr><td>% du total général</td><td>Clic droit Valeur → Afficher comme % du total</td><td>Répartition budgétaire</td></tr>
      <tr><td>Différence vs période précédente</td><td>Afficher comme → Différence par rapport</td><td>Évolution mensuelle</td></tr>
      <tr><td>Champ calculé</td><td>Analyse → Champs, éléments calculés</td><td>Taux de réalisation = Réalisé/Prévu</td></tr>
      <tr><td>Grouper les dates</td><td>Clic droit sur date → Grouper → Mois/Trimestre</td><td>Rapport trimestriel auto</td></tr>
      <tr><td>Tri personnalisé</td><td>Clic droit → Trier → Plus d'options de tri</td><td>Trier par valeur de colonne</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p>🔄 <strong>Actualiser le TCD :</strong> Clic droit → Actualiser (ou Alt+F5). Si vous ajoutez des lignes hors du Tableau source, ajustez la plage source : Analyse → Modifier la source de données.</p></div>
  </div>
</div>''', 7, _T4, _s4),

    slide("Segments TCD", "Segments et Chronologie — Interactivité du TCD",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Segments (Slicers)</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Insertion → Segment (ou Analyse → Insérer un segment)</div><div class="step-text">Choisissez les champs à filtrer (ex. Région, Statut, Type de projet). Un bouton par valeur apparaît.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Connecter à plusieurs TCD</div><div class="step-text">Clic droit sur le segment → Connexions aux rapports → cochez tous les TCD du tableau de bord. Un clic filtre tout simultanément.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Style du segment</div><div class="step-text">Onglet Segment → Styles → Choisissez un style correspondant à la charte. 2-4 colonnes de boutons pour gagner de la place.</div></div>
    <div class="highlight-box" style="margin-top:3mm"><p>🗓️ <strong>Chronologie (Timeline) :</strong> Insertion → Chronologie → Fonctionne uniquement sur les champs de type date. Permet de glisser pour sélectionner une plage de dates. Idéal pour les rapports de projets avec fenêtre temporelle.</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Graphique Croisé Dynamique (GCD)</p>
    <ul class="bullet-list">
      <li>Analyse → Graphique croisé dynamique → crée un graphique lié au TCD</li>
      <li>Filtres du TCD = filtres du graphique : ils sont synchronisés</li>
      <li>Changer le type : clic droit → Modifier le type de graphique</li>
      <li>Mettre en forme sans perdre le lien : Mise en forme → Zone de tracé</li>
    </ul>
    <table class="data-table" style="margin-top:3mm;font-size:9px">
      <tr><th>GCD recommandé</th><th>Pour</th></tr>
      <tr><td>Histogramme groupé</td><td>Comparaison par région/période</td></tr>
      <tr><td>Courbe</td><td>Évolution temporelle des dépenses</td></tr>
      <tr><td>Anneau</td><td>Répartition budgétaire par axe</td></tr>
      <tr><td>Carte (Excel 365)</td><td>Distribution géographique des bénéficiaires</td></tr>
    </table>
  </div>
</div>''', 8, _T4, _s4),

    slide("MFC", "Mise en Forme Conditionnelle — Données qui S'expliquent d'Elles-mêmes",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Accueil → Mise en forme conditionnelle</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Type MFC</th><th>Usage humanitaire</th></tr>
      <tr><td>Supérieur à / Inférieur à</td><td>Budget dépassé (rouge) vs. disponible (vert)</td></tr>
      <tr><td>Barres de données</td><td>Mini-graphique dans la cellule de réalisation</td></tr>
      <tr><td>Jeux d'icônes (3 flèches)</td><td>Tendance indicateurs : ↑ vert / → orange / ↓ rouge</td></tr>
      <tr><td>Nuances de couleurs (gradient)</td><td>Carte de chaleur des dépenses par zone géographique</td></tr>
      <tr><td>Formule personnalisée</td><td>=A2<DATE(ANNEE(MAINTENANT());MOIS(MAINTENANT());JOUR(MAINTENANT())) → surligner les dates dépassées</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p>⚠️ <strong>Ordre des règles :</strong> La première règle qui correspond s'applique. Gérez l'ordre via Mise en forme conditionnelle → Gérer les règles → flèches haut/bas.</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Tableau de bord compact avec MFC</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Jeux d'icônes sur le taux de réalisation</div><div class="step-text">Sélectionnez la colonne % réalisation → MFC → Jeux d'icônes → 3 symboles (cercles). Configurez : ✅ ≥ 80% / ⚠️ ≥ 50% / ❌ &lt; 50%</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Barres de données sur les montants</div><div class="step-text">Sélectionnez la colonne Budget → MFC → Barres de données → Remplissage uni bleu. Les cellules deviennent de mini-graphiques à barres.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Lignes alternées par formule</div><div class="step-text">=MOD(LIGNE();2)=0 → fond gris clair sur les lignes paires → améliore la lisibilité de longs tableaux.</div></div>
  </div>
</div>''', 9, _T4, _s4),

    slide("VBA Macros", "Macros VBA — Automatiser les Tâches Répétitives",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">L'enregistreur de macros</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Affichage → Macros → Enregistrer une macro</div><div class="step-text">Donnez un nom (ex. "FormatRapport"), un raccourci (ex. Ctrl+Maj+F), et une description. Cliquez OK — Excel enregistre chaque action.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Effectuez les actions à automatiser</div><div class="step-text">Ex : mettre la ligne 1 en gras, bleu, 11pt → figer la première ligne → trier par colonne A → ajuster toutes les colonnes. Puis : Arrêter l'enregistrement.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Modifier dans l'éditeur VBA (Alt+F11)</div><div class="step-text">Le code enregistré est en VBA. Vous pouvez l'adapter : changer les plages, ajouter des conditions, boucles For Each, MsgBox.</div></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Exemple de macro de rapport mensuel</p>
    <div class="highlight-box"><p style="font-family:monospace;font-size:9px">Sub FormaterRapport()<br>
  ' Mettre la ligne 1 en gras bleu<br>
  Rows("1:1").Font.Bold = True<br>
  Rows("1:1").Font.Color = RGB(0, 47, 108)<br>
  ' Trier par date (colonne A)<br>
  Range("A:Z").Sort Key1:=Range("A1"), Order1:=xlAscending<br>
  ' Figer la ligne d'en-tête<br>
  ActiveWindow.FreezePanes = False<br>
  Range("A2").Select<br>
  ActiveWindow.FreezePanes = True<br>
  MsgBox "Rapport formaté ✅", vbInformation<br>
End Sub</p></div>
    <div class="highlight-box" style="margin-top:3mm"><p>💾 <strong>Enregistrer avec macros :</strong> Fichier → Enregistrer sous → Excel avec macros (.xlsm). Le format .xlsx ne conserve pas les macros.</p></div>
  </div>
</div>''', 10, _T4, _s4),

    slide("Scénarios", "Gestionnaire de Scénarios et Valeur Cible — Analyse What-If",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Gestionnaire de scénarios</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Données → Analyse de scénarios → Gestionnaire de scénarios</div><div class="step-text">Ajoutez 3 scénarios : Pessimiste / Réaliste / Optimiste. Chaque scénario modifie des cellules d'hypothèse (taux de change, nombre de bénéficiaires, coût par unité).</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Générer le rapport de synthèse</div><div class="step-text">Dans le Gestionnaire → Synthèse → Choisissez les cellules résultat (ex. Total Budget, Nombre bénéficiaires). Excel crée une feuille de synthèse automatique.</div></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Valeur Cible (Goal Seek)</p>
    <ul class="bullet-list">
      <li>Données → Analyse de scénarios → Valeur Cible</li>
      <li>Répondre à : "Quel coût par bénéficiaire pour rester sous $500K ?"</li>
      <li>"Cellule à définir" = résultat (Budget total), "Valeur" = cible (500000), "Cellule variable" = coût/bénéficiaire</li>
      <li>Excel itère pour trouver la valeur de la cellule variable qui atteint la cible</li>
    </ul>
    <div class="highlight-box" style="margin-top:3mm"><p>📊 <strong>Table de données (Data Table) :</strong><br>Données → Table de données → Variez 1 ou 2 paramètres pour voir tous les résultats possibles simultanément. Idéal pour : sensibilité du budget aux taux de change.</p></div>
    <div class="kpi-card" style="margin-top:3mm"><div class="kpi-value">3</div><div class="kpi-label">outils What-If natifs dans Excel : Scénarios + Valeur Cible + Table de données</div></div>
  </div>
</div>''', 11, _T4, _s4),

    slide("Erreurs Excel", "Gestion des Erreurs et Audit de Formules",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Les erreurs et leurs causes</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Erreur</th><th>Cause</th><th>Solution</th></tr>
      <tr><td>#N/A</td><td>Valeur introuvable (RECHERCHEV, INDEX)</td><td>SIERREUR(formule ; "Non trouvé")</td></tr>
      <tr><td>#DIV/0!</td><td>Division par zéro</td><td>=SI(B2=0;0;A2/B2)</td></tr>
      <tr><td>#VALEUR!</td><td>Mauvais type de données (texte au lieu de nombre)</td><td>CNUM(), SUPPRESPACE()</td></tr>
      <tr><td>#REF!</td><td>Référence à une cellule supprimée</td><td>Vérifier les plages après suppression</td></tr>
      <tr><td>#NOM?</td><td>Nom de fonction mal orthographié</td><td>Vérifier la syntaxe (ex. SOMME vs SOME)</td></tr>
      <tr><td>#NUM!</td><td>Valeur numérique impossible (racine négative)</td><td>Vérifier les données source</td></tr>
    </table>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Audit de formules (Formules → Audit)</p>
    <div class="step-card"><div class="step-num">▶</div><div class="step-title">Repérer les antécédents</div><div class="step-text">Flèches bleues montrant quelles cellules ALIMENTENT la formule sélectionnée.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">▶</div><div class="step-title">Repérer les dépendants</div><div class="step-text">Flèches bleues montrant quelles cellules UTILISENT la cellule sélectionnée. Identifier l'impact d'une modification.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">▶</div><div class="step-title">Évaluer une formule (F9)</div><div class="step-text">Dans la barre de formule, sélectionnez une partie de la formule → F9 → Excel affiche le résultat partiel. Échap pour annuler.</div></div>
  </div>
</div>''', 12, _T4, _s4),

    slide("Quiz Excel", "Quiz d'Évaluation — Session 4",
      '''<div class="content-cols single">
  <div style="background:var(--bg);border-radius:4px;padding:6mm">
    <p style="font-size:13px;font-weight:700;color:var(--blue);margin-bottom:5mm;">❓ Vous avez une base de données de 5 000 bénéficiaires. La colonne A contient les IDs et la colonne F contient les noms de projets. Vous voulez retourner le nom du projet depuis la colonne F en cherchant l'ID dans la colonne A. Quelle formule est correcte ?</p>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:3mm">
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">A. =RECHERCHEV(A2 ; A:F ; 6 ; VRAI)</div>
      <div style="padding:4mm;border-radius:3px;background:var(--accent);color:white;font-weight:600;font-size:11px">B. =INDEX(F:F ; EQUIV(A2 ; A:A ; 0)) ✓</div>
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">C. =RECHERCHEV(F2 ; A:A ; 1 ; FAUX)</div>
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">D. =EQUIV(A2 ; F:F ; 0)</div>
    </div>
    <div class="info-box" style="margin-top:4mm"><p>✅ Le quiz complet de la Session 4 (10 questions sur RECHERCHEV, INDEX/EQUIV, TCD, macros et scénarios) est dans l'onglet <strong>Évaluation</strong> de la plateforme MADINI.</p></div>
  </div>
</div>''', 13, _T4, _s4),

    closing_slide("Prochaine session : Tableaux de Bord &amp; Visualisation des Données — Power Query, segments interactifs et automatisation du reporting.",
      cta1="Quiz Session 4", cta2="Exercices en ligne"),
  )
}

# ──────────────────────────────────────────────────────────────────────────────
# SESSION 5 — Tableaux de Bord & Visualisation des Données  (20 slides)
# Power Query, TCD interactifs, segments, automation du reporting
# ──────────────────────────────────────────────────────────────────────────────
_s5 = "Tableaux de Bord & Visualisation"
_T5 = 20
def _f5(n): return footer(_s5, n, _T5)

PRESENTATIONS["session5"] = {
  "session_id": sid("dashboard"),
  "title": "Session 5 — Tableaux de Bord & Visualisation des Données",
  "filename": "MADINI_Session5_Tableaux_de_Bord.html",
  "html": wrap(_s5, _T5,
    cover_slide(5, "SESSION 5", "Tableaux de Bord<br>&amp; Visualisation des Données",
      "Concevoir des dashboards professionnels avec Power Query, TCD interactifs, segments et automatisation du reporting. Transformer des données brutes en décisions."),
    agenda_slide(_s5, [
      "Principes de design de dashboard — 5 règles fondamentales",
      "Power Query — Import, transformation et consolidation de données",
      "Modèle de données vs tableau plat — architecture efficace",
      "Graphiques dynamiques liés aux données Power Query",
      "Segments et Chronologie — interactivité sans VBA",
      "Cartes KPI et Sparklines — visualisation compacte",
      "Export et partage — PDF, PowerPoint, OneDrive",
      "Automatisation du rafraîchissement et alertes",
    ], 2, _T5),

    slide("Design Dashboard", "5 Règles Fondamentales du Design de Dashboard",
      '''<div class="content-cols">
  <div>
    <table class="data-table" style="font-size:9px">
      <tr><th>#</th><th>Règle</th><th>Application concrète</th></tr>
      <tr><td>1</td><td>Max 5 KPIs par écran</td><td>Au-delà = surcharge cognitive, utilisateurs ignorent les données critiques</td></tr>
      <tr><td>2</td><td>1 KPI = 1 message</td><td>Chaque indicateur doit répondre à une question décisionnelle précise</td></tr>
      <tr><td>3</td><td>Pattern Z pour l'œil</td><td>KPI prioritaire haut-gauche → graphique principal haut-droite → détails en bas</td></tr>
      <tr><td>4</td><td>Couleur sémantique</td><td>🔴 Critique / 🟡 Alerte / 🟢 OK — universellement compris sans légende</td></tr>
      <tr><td>5</td><td>Cadence de rafraîchissement adaptée</td><td>Dashboard opérationnel = 4h. Dashboard exécutif = quotidien</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p>🎯 <strong>La question test :</strong> "Quel est le 1 chiffre que mon directeur regarde en premier ?" — ce KPI est en haut à gauche, grand, avec sa variation vs hier/mois dernier.</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Anatomie d'un dashboard ONG</p>
    <div class="step-card"><div class="step-num">▲</div><div class="step-title">Zone Exécutive (25% de la surface)</div><div class="step-text">4-5 cartes KPI : Budget consommé YTD, Taux de réalisation, Bénéficiaires atteints, Prochaine échéance.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">●</div><div class="step-title">Zone Analytique (50% de la surface)</div><div class="step-text">1-2 graphiques principaux : tendance mensuelle + comparaison par site/activité.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">▼</div><div class="step-title">Zone Détail (25% de la surface)</div><div class="step-text">TCD interactif avec segments pour explorer les données sous-jacentes.</div></div>
  </div>
</div>''', 3, _T5, _s5),

    slide("Power Query", "Power Query — Importer et Transformer des Données en 1 Clic",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Données → Obtenir et transformer → Nouvelle requête</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Connecter la source</div><div class="step-text">CSV / Excel / Base de données SQL / SharePoint / Web / Google Sheets (via connecteur). Power Query crée un lien actif vers la source.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Transformer dans l'éditeur</div><div class="step-text">Supprimer colonnes inutiles, renommer, changer les types (texte → nombre → date), filtrer les lignes vides, diviser les colonnes.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Charger dans Excel</div><div class="step-text">Fermer et charger → crée une feuille "Données_Nettoyées". Chaque Actualisation reimporte + retransforme automatiquement.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#2d7d2d"><div class="step-num">4</div><div class="step-title">Fusionner plusieurs sources</div><div class="step-text">Données → Combiner → Fusionner les requêtes sur une clé commune (JOIN). Ex : Budgets + Dépenses sur ID Ligne Budgétaire.</div></div>
  </div>
  <div>
    <div class="kpi-card"><div class="kpi-value">1 clic</div><div class="kpi-label">suffit pour réimporter + nettoyer + charger les données après chaque mise à jour de la source</div></div>
    <div class="highlight-box" style="margin-top:4mm"><p>📌 <strong>Avantage principal :</strong> Power Query enregistre toutes vos étapes de transformation. Chaque semaine, les nouvelles données passent par exactement les mêmes transformations automatiquement — sans aucune manipulation manuelle.</p></div>
    <table class="data-table" style="margin-top:4mm;font-size:9px">
      <tr><th>Transformation courante</th><th>Comment</th></tr>
      <tr><td>Supprimer les lignes vides</td><td>Accueil → Supprimer les lignes → Vides</td></tr>
      <tr><td>Changer le type date</td><td>Clic droit colonne → Modifier le type → Date</td></tr>
      <tr><td>Capitaliser les noms</td><td>Transformer → Mise en majuscules → Chaque mot</td></tr>
      <tr><td>Diviser par délimiteur</td><td>Transformer → Fractionner la colonne</td></tr>
    </table>
  </div>
</div>''', 4, _T5, _s5),

    slide("Modèle de données", "Modèle Relationnel vs Tableau Plat — Architecture Efficace",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Le problème du tableau plat</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Colonne A</th><th>B</th><th>C</th><th>D</th><th>E</th></tr>
      <tr><td>Rubaya</td><td>Coltan</td><td>Jan 2026</td><td>120T</td><td>Province Nord-Kivu, chef-lieu Rubaya, elevation 1800m...</td></tr>
      <tr><td>Rubaya</td><td>Or</td><td>Jan 2026</td><td>5T</td><td>Province Nord-Kivu, chef-lieu Rubaya, elevation 1800m...</td></tr>
      <tr><td>Rubaya</td><td>Coltan</td><td>Fév 2026</td><td>135T</td><td>Province Nord-Kivu, chef-lieu Rubaya, elevation 1800m...</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p>🔴 Problème : "Province Nord-Kivu, chef-lieu Rubaya, elevation 1800m..." est répété 1000 fois. Modifier la description = 1000 cellules à changer.</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">La solution : modèle relationnel (3 tables)</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Table Sites</th><th></th></tr>
      <tr><td>ID_Site</td><td>Description, Province, Coordonnées</td></tr>
      <tr><td>RUB</td><td>Rubaya, Nord-Kivu, 1°32'N 29°00'E</td></tr>
    </table>
    <table class="data-table" style="margin-top:2mm;font-size:9px">
      <tr><th>Table Transactions</th><th></th><th></th></tr>
      <tr><td>ID_Site (FK)</td><td>Mois</td><td>Quantité</td></tr>
      <tr><td>RUB</td><td>Jan-26</td><td>120T</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p>✅ Avantage : changer la description de Rubaya = 1 ligne dans Table Sites → toutes les transactions se mettent à jour. Power Pivot crée la relation automatiquement.</p></div>
  </div>
</div>''', 5, _T5, _s5),

    slide("Graphiques dynamiques", "Graphiques Dynamiques — Synchronisés avec Power Query",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Workflow : Source → PQ → TCD → Graphique</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Power Query importe et nettoie la source</div><div class="step-text">CSV hebdomadaire → transformation → feuille "Données_Clean"</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">TCD basé sur Tableau structuré (Ctrl+T)</div><div class="step-text">Le TCD est créé sur le Tableau (pas la plage brute) → les nouvelles lignes sont automatiquement incluses.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Graphique Croisé Dynamique sur le TCD</div><div class="step-text">Analyse → Graphique croisé dynamique → il est lié au TCD et aux segments.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#2d7d2d"><div class="step-num">4</div><div class="step-title">Actualiser (Alt+F5 ou Données → Actualiser tout)</div><div class="step-text">PQ réimporte → TCD recalcule → Graphiques se mettent à jour. Zéro action manuelle.</div></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Types de graphiques dynamiques recommandés</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Graphique</th><th>Message</th><th>Application ONG</th></tr>
      <tr><td>Courbe</td><td>Tendance temporelle</td><td>Dépenses mensuelles vs budget</td></tr>
      <tr><td>Barres horizontales</td><td>Comparaison catégories</td><td>Réalisation par site/activité</td></tr>
      <tr><td>Combo (barres + courbe)</td><td>Volume + % en même vue</td><td>Dépenses absolues + taux d'utilisation</td></tr>
      <tr><td>Anneau (Donut)</td><td>Répartition</td><td>Budget par axe thématique</td></tr>
      <tr><td>Sparklines (en cellule)</td><td>Trend compact</td><td>12 mois dans 1 ligne TCD</td></tr>
    </table>
  </div>
</div>''', 6, _T5, _s5),

    slide("Segments & Timeline", "Segments et Chronologie — Rendre le Dashboard Interactif",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Segments — boutons de filtre visuels</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">TCD → Analyse → Insérer un segment</div><div class="step-text">Choisissez les champs à filtrer : Site, Minerai, Statut. 1 bouton par valeur. Clic = filtre instantané.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Connecter à plusieurs TCD</div><div class="step-text">Clic droit sur segment → Connexions aux rapports → cochez tous les TCD du dashboard. 1 clic filtre tout en même temps.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Personnaliser le style</div><div class="step-text">Onglet Segment → Styles. 2-4 colonnes de boutons. Synchroniser couleurs avec la charte graphique.</div></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Chronologie (Timeline) — filtre temporel graphique</p>
    <ul class="bullet-list">
      <li>TCD → Analyse → Insérer une chronologie → fonctionne uniquement sur les colonnes de type Date</li>
      <li>Interface : curseur glissant pour sélectionner une plage de dates. Boutons Mois / Trimestre / Année / Jours</li>
      <li>Synchronisé avec segments : filtrer "Bukavu" + "Q2 2026" → tous les graphiques affichent exactement cette vue</li>
      <li>Conseil d'affichage : mettre Chronologie en haut → Segments à gauche → Graphiques à droite</li>
    </ul>
    <div class="kpi-card" style="margin-top:4mm"><div class="kpi-value">3 segments</div><div class="kpi-label">+ 1 chronologie = dashboard 100% interactif pour un non-technicien, sans une seule formule visible</div></div>
  </div>
</div>''', 7, _T5, _s5),

    slide("KPI Cards", "Cartes KPI et Sparklines — Données Critiques en Un Coup d'Œil",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Anatomie d'une carte KPI</p>
    <div style="border:2px solid var(--blue);border-radius:4px;padding:4mm;background:white;text-align:center">
      <div style="font-size:28px;font-weight:900;color:var(--blue)">$487K</div>
      <div style="font-size:10px;color:var(--text);margin-top:1mm">Budget consommé YTD</div>
      <div style="font-size:9px;color:var(--accent);font-weight:700;margin-top:1mm">▲ +12% vs mois précédent</div>
      <div style="font-size:9px;color:#2d7d2d;margin-top:1mm">■ ■ ■ ■ ■ ■ ■ ■ ░ ░ ░ ░  (68% du budget annuel)</div>
    </div>
    <p style="font-size:11px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:2mm;">Construire avec des formules simples</p>
    <div class="highlight-box"><p style="font-family:monospace;font-size:9px">=SOMME.SI(Données!$B:$B;B1;Données!$D:$D)<br>→ La carte KPI pointe sur cette formule.<br>Mise en forme : Grande police, cellule colorée selon seuil via MFC.</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Sparklines — mini-graphiques dans une cellule</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Insertion → Sparklines → Courbe ou Colonne</div><div class="step-text">Sélectionnez la plage de données source (12 valeurs) → cellule de destination. Excel crée un mini-graphique dans 1 cellule.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Afficher les points hauts/bas</div><div class="step-text">Sparkline → cocher Point haut (rouge) et Point bas (vert). Identification visuelle immédiate des extrêmes.</div></div>
    <table class="data-table" style="margin-top:3mm;font-size:9px">
      <tr><th>Type</th><th>Usage</th></tr>
      <tr><td>Courbe</td><td>Tendance mensuelle dépenses</td></tr>
      <tr><td>Colonne</td><td>Production par trimestre</td></tr>
      <tr><td>Positif/Négatif</td><td>Écart budget (rouge = dépassement, vert = économie)</td></tr>
    </table>
  </div>
</div>''', 8, _T5, _s5),

    slide("Mise en forme cond.", "Mise en Forme Conditionnelle — Données qui S'alertent d'Elles-mêmes",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Jeux d'icônes — Alertes Instantanées</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">MFC → Jeux d'icônes → 3 symboles (cercles, flèches)</div><div class="step-text">Configurez : ✅ ≥ 80% réalisation / ⚠️ ≥ 50% / ❌ &lt; 50%. Les icônes s'affichent dans les cellules sans texte supplémentaire.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Afficher uniquement l'icône (sans la valeur)</div><div class="step-text">MFC → Modifier la règle → cocher "Afficher uniquement l'icône". La cellule montre l'icône pure — plus épuré.</div></div>
    <div class="highlight-box" style="margin-top:3mm"><p>📊 <strong>Échelles de couleur :</strong> Gradient rouge → jaune → vert sur une colonne de chiffres. L'œil identifie immédiatement les valeurs extremes sans lire les nombres. Idéal pour les matrices de performance par site.</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Barres de données et règles avancées</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Technique MFC</th><th>Effet</th><th>Quand l'utiliser</th></tr>
      <tr><td>Barres de données</td><td>Mini-barre proportionnelle dans la cellule</td><td>Réalisations absolues par activité</td></tr>
      <tr><td>Jeux d'icônes</td><td>Feux tricolores / flèches directionnelles</td><td>Statut KPI (OK/Alerte/Critique)</td></tr>
      <tr><td>Échelle de couleur</td><td>Gradient rouge-jaune-vert</td><td>Heatmap budgets par zone/période</td></tr>
      <tr><td>Formule personnalisée</td><td>Fond rouge si cellule voisine = "Annulé"</td><td>Logique croisée entre colonnes</td></tr>
      <tr><td>Lignes alternées</td><td>=MOD(LIGNE();2)=0 → fond gris clair</td><td>Lisibilité des longs tableaux</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p>⚠️ <strong>Ordre des règles :</strong> MFC → Gérer les règles → la première règle qui correspond l'emporte. Mettez "CRITIQUE" avant "ALERTE" dans la liste.</p></div>
  </div>
</div>''', 9, _T5, _s5),

    slide("Export & Partage", "Export et Partage — Formats selon l'Audience",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Formats d'export adaptés</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Format</th><th>Avantage</th><th>Audience</th></tr>
      <tr><td>PDF</td><td>Mise en forme gelée, signable, universel</td><td>Rapports officiels, bailleurs</td></tr>
      <tr><td>XLSX (interactif)</td><td>Segments et filtres fonctionnels</td><td>Analystes, managers techniques</td></tr>
      <tr><td>PNG/JPG (graphiques)</td><td>Insertion dans Word/PPT/email</td><td>Rapports narratifs</td></tr>
      <tr><td>Lien OneDrive</td><td>Données en temps réel, accès contrôlé</td><td>Équipe, coordination</td></tr>
      <tr><td>Power BI</td><td>Dashboards web, 100+ utilisateurs</td><td>Direction, parties prenantes</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p>📌 <strong>Conseil :</strong> Toujours garder 2 exports : (1) XLSX avec données actives pour l'équipe interne, (2) PDF daté pour l'archive officielle. Nommage : MADINI_Dashboard_Finance_2026-11-24.pdf</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Partage sécurisé via OneDrive</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Télécharger sur OneDrive</div><div class="step-text">Glisser le fichier dans OneDrive → il est synchronisé et accessible en ligne.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Partager avec permissions</div><div class="step-text">Clic droit → Partager → choisir "Affichage uniquement" (consultants externes) ou "Modification" (équipe interne). Envoi du lien par email.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Co-authoring en temps réel</div><div class="step-text">Plusieurs utilisateurs ouvrent le même fichier simultanément depuis leurs ordinateurs. Les modifications sont visibles en temps réel.</div></div>
  </div>
</div>''', 10, _T5, _s5),

    slide("Automation", "Automatisation du Rafraîchissement — Reporting Sans Effort",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Rafraîchissement automatique à l'ouverture</p>
    <ul class="bullet-list">
      <li>Données → Connexions → Propriétés → cocher "Actualiser les données lors de l'ouverture du fichier"</li>
      <li>À chaque ouverture : Power Query réimporte la source, TCD recalcule, graphiques se mettent à jour</li>
      <li>Rafraîchissement périodique : cocher "Actualiser toutes les X minutes" (15-60 min selon besoin)</li>
    </ul>
    <p style="font-size:11px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:2mm;">Macro de rapport hebdomadaire</p>
    <div class="highlight-box"><p style="font-family:monospace;font-size:9px">Sub RapportHebdo()<br>
  ' Actualiser toutes les requêtes Power Query<br>
  ActiveWorkbook.RefreshAll<br>
  Application.Wait Now + TimeValue("00:00:03") ' attendre la fin<br>
  ' Export PDF daté dans le dossier Archive<br>
  Dim chemin As String<br>
  chemin = "C:\Rapports\Archive\MADINI_" & Format(Now, "YYYY-MM-DD") & ".pdf"<br>
  ActiveSheet.ExportAsFixedFormat Type:=xlTypePDF, Filename:=chemin<br>
  MsgBox "Rapport généré : " & chemin<br>
End Sub</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Alertes automatiques par email</p>
    <div class="step-card"><div class="step-num">★</div><div class="step-title">Power Automate (Microsoft 365)</div><div class="step-text">Créez un flux : Si valeur cellule Excel &gt; seuil → Envoyer email Outlook → "Alerte Budget : dépenses Q3 dépassent 90% du plafond".<br>Accès : flow.microsoft.com</div></div>
    <div class="kpi-card" style="margin-top:4mm"><div class="kpi-value">3h → 15min</div><div class="kpi-label">réduction typique du temps de préparation d'un rapport mensuel après automatisation Power Query + macro</div></div>
    <div class="highlight-box" style="margin-top:4mm"><p>🤖 <strong>IA + dashboards :</strong><br>Prompt : "Voici mon tableau de données Excel (copié-collé). Génère les formules SOMMEPROD pour calculer le taux de réalisation par site et par trimestre, avec mise en forme conditionnelle rouge/jaune/vert."</p></div>
  </div>
</div>''', 11, _T5, _s5),

    slide("Cas pratique MEAL", "Cas Pratique — Dashboard MEAL pour Suivi de Projet Humanitaire",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Sources de données</p>
    <ul class="bullet-list">
      <li><strong>Google Forms</strong> : collecte terrain → réponses indicateurs (KOBO ou formulaire Organisation)</li>
      <li><strong>Excel de suivi</strong> : cibles par site et par indicateur</li>
      <li><strong>Feuille Alertes</strong> : incidents et plaintes signalés</li>
    </ul>
    <p style="font-size:11px;font-weight:700;color:var(--blue);margin-top:3mm;margin-bottom:2mm;">KPIs affichés</p>
    <div class="step-card"><div class="step-num">KPI 1</div><div class="step-title">% Couverture terrain (collecte réelle / théorique)</div><div class="step-text"></div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">KPI 2</div><div class="step-title">Score qualité des données par site (% complet + % erreurs)</div><div class="step-text"></div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">KPI 3</div><div class="step-title">Nombre d'alertes / incidents en attente</div><div class="step-text"></div></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Architecture du dashboard</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Feuille</th><th>Contenu</th></tr>
      <tr><td>Données_Raw</td><td>Import Power Query depuis Google Forms CSV</td></tr>
      <tr><td>Référentiel</td><td>Cibles par site/indicateur (table de référence)</td></tr>
      <tr><td>Données_Clean</td><td>Power Query : fusion + calculs qualité</td></tr>
      <tr><td>TCD_Synthèse</td><td>TCD par site × mois + segments Région/Indicateur</td></tr>
      <tr><td>Dashboard</td><td>3 KPI cards + 2 graphiques + Timeline + Segments</td></tr>
    </table>
    <div class="exercise-box" style="margin-top:3mm"><div class="exercise-title">Exercice 5 (plateforme)</div><div class="exercise-text">Téléchargez le jeu de données MADINI_Exercice5.xlsx. Construisez le dashboard MEAL complet avec TCD, segments Région et Timeline. Soumettez votre fichier.</div></div>
  </div>
</div>''', 12, _T5, _s5),

    slide("Quiz Dashboard", "Quiz d'Évaluation — Session 5",
      '''<div class="content-cols single">
  <div style="background:var(--bg);border-radius:4px;padding:6mm">
    <p style="font-size:13px;font-weight:700;color:var(--blue);margin-bottom:5mm;">❓ Vous avez 3 Tableaux Croisés Dynamiques sur votre feuille Dashboard. Vous souhaitez qu'un seul clic sur un bouton "Rubaya" filtre simultanément les 3 TCD. Quelle fonctionnalité utilisez-vous ?</p>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:3mm">
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">A. Données → Filtrer → Synchroniser tous les TCD</div>
      <div style="padding:4mm;border-radius:3px;background:var(--accent);color:white;font-weight:600;font-size:11px">B. Segment → clic droit → Connexions aux rapports → cocher les 3 TCD ✓</div>
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">C. Révision → Partager → Synchroniser les filtres</div>
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">D. Affichage → Arranger tout → Synchroniser les vues</div>
    </div>
    <div class="info-box" style="margin-top:4mm"><p>✅ Le quiz complet de la Session 5 (10 questions sur Power Query, TCD, segments, MFC et automatisation) est dans l'onglet <strong>Évaluation</strong> de la plateforme MADINI.</p></div>
  </div>
</div>''', 13, _T5, _s5),

    closing_slide("Prochaine session : Agents IA Métiers &amp; Projet Intégrateur Final — Concevez votre agent IA spécialisé et assemblez le livrable final Word + Excel + PowerPoint.",
      cta1="Quiz Session 5", cta2="Exercices en ligne"),
  )
}

# ──────────────────────────────────────────────────────────────────────────────
# SESSION 6 — Agents IA Métiers & Projet Intégrateur Final  (15 slides)
# Spécialisation agents IA, projet Word+Excel+PPT, soutenance, certification
# ──────────────────────────────────────────────────────────────────────────────
_s6 = "Agents IA & Projet Intégrateur"
_T6 = 15
def _f6(n): return footer(_s6, n, _T6)

PRESENTATIONS["session6"] = {
  "session_id": sid("Pratique"),
  "title": "Session 6 — Agents IA Métiers & Projet Intégrateur Final",
  "filename": "MADINI_Session6_Agents_IA_Projet_Final.html",
  "html": wrap(_s6, _T6,
    cover_slide(6, "SESSION 6", "Agents IA Métiers<br>&amp; Projet Intégrateur Final",
      "Concevoir un agent IA spécialisé pour votre métier, assembler le livrable final (Word + Excel + PowerPoint + IA), soutenir devant le groupe et obtenir la Certification MADINI."),
    agenda_slide(_s6, [
      "Qu'est-ce qu'un agent IA métier ? Architecture et cas d'usage",
      "Les 7 agents MADINI — spécifications par groupe",
      "Workflow intégré : Word + Excel + PowerPoint + IA",
      "Projet intégrateur — brief, livrables et critères d'évaluation",
      "Rubric de notation et grille d'évaluation par pairs",
      "Format des soutenances — 5 minutes pour convaincre",
      "Certifications MADINI — critères et reconnaissance",
      "Prochaines étapes — 90 jours d'impact post-formation",
    ], 2, _T6),

    slide("Agent IA Métier", "Qu'est-ce qu'un Agent IA Métier ? — Définition et Architecture",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Définition</p>
    <div class="highlight-box"><p>Un <strong>agent IA métier</strong> est un système IA configuré spécifiquement pour un domaine professionnel. Il reçoit des documents bruts de son domaine (budgets, rapports terrain, devis) et produit des analyses structurées selon les standards de ce domaine (bailleurs, MEAL, procurement).</p></div>
    <p style="font-size:11px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:2mm;">Les 3 composantes d'un agent MADINI</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Instructions (System Prompt)</div><div class="step-text">Définit le rôle, l'expertise, le ton et le format de sortie. Ex : "Tu es un analyste budgétaire senior ONG, expert USAID, tu produis des rapports en français en 10 pages maximum."</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Connaissances (Documents)</div><div class="step-text">Guides bailleurs, standards MEAL, réglementations ITIE, templates organisationnels — l'agent les consulte pour ancrer ses réponses.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Supervision humaine obligatoire</div><div class="step-text">Chaque sortie est relue avant signature. Vérification des chiffres, audit trail, zéro hallucination non détectée.</div></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Différence IA généraliste vs Agent IA métier</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Critère</th><th>ChatGPT généraliste</th><th>Agent MADINI Finance</th></tr>
      <tr><td>Contexte</td><td>Aucun</td><td>Vos budgets, vos standards</td></tr>
      <tr><td>Format sortie</td><td>Variable</td><td>Template bailleur fixe</td></tr>
      <tr><td>Vérification chiffres</td><td>Aucune</td><td>Sources citées ligne par ligne</td></tr>
      <tr><td>Courbe d'apprentissage</td><td>À recommencer à chaque session</td><td>Configuré une fois, stable</td></tr>
      <tr><td>Conformité</td><td>Non garantie</td><td>Adapté aux exigences USAID/UE</td></tr>
    </table>
    <div class="kpi-card" style="margin-top:4mm"><div class="kpi-value">80/20</div><div class="kpi-label">l'agent produit 80% du rapport — le professionnel humain valide et affine les 20% restants</div></div>
  </div>
</div>''', 3, _T6, _s6),

    slide("7 Agents MADINI", "Les 7 Agents Spécialisés MADINI — Un par Groupe Métier",
      '''<div class="content-cols">
  <div>
    <table class="data-table" style="font-size:9px">
      <tr><th>Agent</th><th>Groupe</th><th>Entrée</th><th>Sortie</th></tr>
      <tr><td><strong>MADINI FINANCE AI</strong></td><td>Finance &amp; Compliance</td><td>Excel budgets + dépenses réelles</td><td>Rapport écarts bailleur + recommandations</td></tr>
      <tr><td><strong>MADINI MEAL AI</strong></td><td>Suivi-Évaluation</td><td>Formulaires terrain + cibles indicateurs</td><td>Rapport qualité données + alertes</td></tr>
      <tr><td><strong>MADINI PROCUREMENT AI</strong></td><td>Achats &amp; Logistique</td><td>Tableau comparatif devis (Excel)</td><td>Rapport recommandation fournisseur conforme</td></tr>
      <tr><td><strong>MADINI COMMUNITY AI</strong></td><td>Feedback Communautaire</td><td>Registre plaintes &amp; retours</td><td>Catégorisation + analyse sentiments + plan réponse</td></tr>
      <tr><td><strong>MADINI GOVERNANCE AI</strong></td><td>Gouvernance &amp; Compliance</td><td>PV réunions + décisions</td><td>Résumé structuré + plan de suivi</td></tr>
      <tr><td><strong>MADINI PM AI</strong></td><td>Gestion de Projets</td><td>Statut activités + ressources</td><td>Rapport avancement projet + risques</td></tr>
      <tr><td><strong>MADINI EXEC AI</strong></td><td>Direction</td><td>Synthèses des 6 autres agents</td><td>Dashboard exécutif + recommandations stratégiques</td></tr>
    </table>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Exemple : MADINI FINANCE AI en action</p>
    <div class="step-card"><div class="step-num">1</div><div class="step-title">Entrée : Budget Excel + Dépenses réelles</div><div class="step-text">Le responsable finance colle le fichier Excel dans l'interface de l'agent.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2</div><div class="step-title">Traitement automatique</div><div class="step-text">L'agent identifie les écarts &gt;5%, calcule le burn rate projeté, vérifie la conformité aux covenants du bailleur.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">3</div><div class="step-title">Sortie : Rapport Word formaté</div><div class="step-text">Résumé exécutif (1 page) + Analyse détaillée (5 pages) + Recommandations (2 pages) + Dashboard Excel joint. Prêt pour revue du directeur.</div></div>
  </div>
</div>''', 4, _T6, _s6),

    slide("Workflow intégré", "Workflow Intégré — Word + Excel + PowerPoint + IA en Synergie",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">La chaîne de valeur MADINI</p>
    <div style="display:flex;flex-direction:column;gap:2mm">
      <div style="background:var(--blue);color:white;border-radius:3px;padding:3mm;font-size:10px;text-align:center"><strong>DONNÉES BRUTES</strong><br>Terrain / Comptabilité / RH</div>
      <div style="text-align:center;color:var(--blue);font-size:14px">▼</div>
      <div style="background:#e8f4ff;border:1px solid var(--blue);border-radius:3px;padding:3mm;font-size:10px"><strong>EXCEL :</strong> Nettoyage Power Query → TCD → Dashboard avec segments</div>
      <div style="text-align:center;color:var(--blue);font-size:14px">▼</div>
      <div style="background:#e8f4ff;border:1px solid var(--gold);border-radius:3px;padding:3mm;font-size:10px"><strong>AGENT IA :</strong> Analyse des données → Rédaction du rapport (80%)</div>
      <div style="text-align:center;color:var(--blue);font-size:14px">▼</div>
      <div style="background:#e8f4ff;border:1px solid #8B44AC;border-radius:3px;padding:3mm;font-size:10px"><strong>WORD :</strong> Mise en forme au standard bailleur (styles, TDM, publipostage)</div>
      <div style="text-align:center;color:var(--blue);font-size:14px">▼</div>
      <div style="background:#e8f4ff;border:1px solid var(--accent);border-radius:3px;padding:3mm;font-size:10px"><strong>POWERPOINT :</strong> Synthèse décisionnelle (Masque + 3 actes + graphiques liés)</div>
      <div style="text-align:center;color:var(--blue);font-size:14px">▼</div>
      <div style="background:var(--accent);color:white;border-radius:3px;padding:3mm;font-size:10px;text-align:center"><strong>DÉCISION</strong><br>Direction / Bailleurs / Terrain</div>
    </div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Points de connexion entre les outils</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>De</th><th>Vers</th><th>Comment</th></tr>
      <tr><td>Excel (graphique)</td><td>PowerPoint</td><td>Collage spécial → Lier les données (OLE)</td></tr>
      <tr><td>Excel (tableau)</td><td>Word</td><td>Insertion → Objet → Feuille Excel → Lier</td></tr>
      <tr><td>Agent IA (texte)</td><td>Word</td><td>Copier-Coller → Appliquer styles Word</td></tr>
      <tr><td>Word (export)</td><td>PowerPoint</td><td>Contenu repris en points clés (résumé)</td></tr>
      <tr><td>PowerPoint (graphique)</td><td>Word (rapport)</td><td>Exporter PNG → insérer dans section résultats</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p>🔄 <strong>Principe du "Single Source of Truth" :</strong> Les données vivent dans Excel. Tous les autres outils (Word, PowerPoint, IA) les lisent depuis Excel. Changer un chiffre dans Excel → tout se met à jour.</p></div>
  </div>
</div>''', 5, _T6, _s6),

    slide("Projet intégrateur", "Brief du Projet Intégrateur — Votre Livrable Final",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Consigne générale</p>
    <div class="highlight-box"><p>Chaque groupe conçoit <strong>1 solution complète adressant un besoin réel de leur organisation</strong>. La solution utilise obligatoirement les 4 composantes : Excel (données/dashboard) + Word (rapport) + PowerPoint (synthèse) + Agent IA (assistance rédactionnelle).</p></div>
    <p style="font-size:11px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:2mm;">Exemples par groupe</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Groupe</th><th>Problème résolu</th></tr>
      <tr><td>Finance</td><td>"Réduire de 3h à 15min la production du rapport mensuel bailleur"</td></tr>
      <tr><td>MEAL</td><td>"Alerter automatiquement quand la qualité des données terrain descend sous 70%"</td></tr>
      <tr><td>Procurement</td><td>"Automatiser l'analyse comparative des devis en 10 min au lieu de 2 jours"</td></tr>
      <tr><td>Community</td><td>"Catégoriser et prioriser les retours communautaires hebdomadaires"</td></tr>
    </table>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Les 4 livrables obligatoires</p>
    <div class="step-card"><div class="step-num">📊</div><div class="step-title">Dashboard Excel (avec données réelles ou exemple)</div><div class="step-text">TCD + segments interactifs + MFC + KPI cards + Sparklines. Données actualisables par clic.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">📄</div><div class="step-title">Rapport Word (5-10 pages)</div><div class="step-text">Styles institutionnels + TDM automatique + graphiques Excel liés + standard bailleur respecté.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">📐</div><div class="step-title">Présentation PowerPoint (8-10 slides)</div><div class="step-text">Masque graphique + 3 actes narratifs + graphiques liés depuis Excel + 1 message/slide.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#2d7d2d"><div class="step-num">🤖</div><div class="step-title">Agent IA configuré (prompt + exemple)</div><div class="step-text">System prompt de l'agent + exemple d'entrée/sortie démontrant l'assistance rédactionnelle.</div></div>
  </div>
</div>''', 6, _T6, _s6),

    slide("Rubric Évaluation", "Grille d'Évaluation — Scoring du Projet Final",
      '''<div class="content-cols">
  <div>
    <table class="data-table" style="font-size:9px">
      <tr><th>Critère</th><th>Points</th><th>Indicateurs</th></tr>
      <tr><td><strong>Dashboard Excel</strong></td><td>25</td><td>TCD + segments (5) | Formules vérifiées (5) | MFC + KPI cards (5) | Actualisation data (5) | Lisibilité (5)</td></tr>
      <tr><td><strong>Rapport Word</strong></td><td>20</td><td>Styles + TDM (5) | Standard bailleur (5) | Données Excel liées (5) | Qualité rédactionnelle (5)</td></tr>
      <tr><td><strong>Présentation PPT</strong></td><td>20</td><td>Masque graphique (5) | Narrative 3 actes (5) | Graphiques Excel (5) | 1 message/slide (5)</td></tr>
      <tr><td><strong>Agent IA</strong></td><td>20</td><td>Prompt précis (5) | Sortie pertinente (5) | Zéro hallucination (5) | Supervision documentée (5)</td></tr>
      <tr><td><strong>Documentation</strong></td><td>15</td><td>Guide utilisateur (5) | Données sourcées (5) | Maintenabilité (5)</td></tr>
    </table>
    <div class="kpi-card" style="margin-top:4mm"><div class="kpi-value">/100</div><div class="kpi-label">Score total — seuil de validation : 60/100 pour l'Attestation, 75/100 pour le Diplôme MADINI</div></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Évaluation par les pairs</p>
    <ul class="bullet-list">
      <li>Chaque participant évalue 2 autres groupes (formulaire de 10 questions, 1-5 par critère)</li>
      <li>Score pair = moyenne de 2 évaluations externes + évaluation formateur</li>
      <li>Principe : l'évaluateur apprend autant que l'évalué — il identifie ce qu'il ferait différemment</li>
    </ul>
    <p style="font-size:11px;font-weight:700;color:var(--blue);margin-top:3mm;margin-bottom:2mm;">Questions d'évaluation par les pairs</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Question</th><th>Échelle</th></tr>
      <tr><td>Le dashboard est-il interactif sans connaissance technique ?</td><td>1-5</td></tr>
      <tr><td>Le rapport respecte-t-il le standard du bailleur ciblé ?</td><td>1-5</td></tr>
      <tr><td>La présentation convainc-elle en 5 minutes ?</td><td>1-5</td></tr>
      <tr><td>L'agent IA produit-il sans hallucination visible ?</td><td>1-5</td></tr>
      <tr><td>Un collègue pourrait-il utiliser la solution sans formation ?</td><td>1-5</td></tr>
    </table>
  </div>
</div>''', 7, _T6, _s6),

    slide("Soutenance", "Format des Soutenances — 5 Minutes pour Convaincre",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Structure de la présentation (5 min)</p>
    <div class="step-card"><div class="step-num">1 min</div><div class="step-title">Acte 1 — Le Problème</div><div class="step-text">"Avant notre solution, notre équipe passait [X heures] par semaine à [tâche manuelle]. Voici les conséquences : [erreurs, retards, surcoût]." Chiffrez l'avant.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">2 min</div><div class="step-title">Acte 2 — La Solution (démonstration)</div><div class="step-text">Montrez le dashboard en direct. Filtrez avec un segment. Montrez un KPI qui s'allume en rouge. Ouvrez l'agent IA et soumettez 1 exemple en temps réel.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">1 min</div><div class="step-title">Acte 3 — L'Impact Mesurable</div><div class="step-text">"Avec notre solution : [X heures → Y minutes], [0 erreurs de formatage], [bailleur reçoit rapport conforme en 1 heure]." Chiffrez l'après.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:#2d7d2d"><div class="step-num">1 min</div><div class="step-title">Appel à l'action</div><div class="step-text">"Nous demandons à la direction d'adopter cette solution dès janvier 2027. Voici le plan de déploiement en 3 étapes."</div></div>
  </div>
  <div>
    <div class="highlight-box"><p>🎯 <strong>Règle d'or de la soutenance :</strong> La démonstration vaut plus que les mots. Filtrez le segment devant l'audience — ils voient le graphique changer en temps réel. Cela vaut 10 slides d'explication.</p></div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-top:4mm;margin-bottom:2mm;">Questions typiques du jury</p>
    <ul class="bullet-list">
      <li>"Comment formeriez-vous un collègue à utiliser ce dashboard ?"</li>
      <li>"Que se passe-t-il si les données source changent de format ?"</li>
      <li>"Comment vérifiez-vous que l'IA n'a pas inventé les chiffres ?"</li>
      <li>"Quel KPI ajouteriez-vous en version 2.0 ?"</li>
    </ul>
    <div class="kpi-card" style="margin-top:4mm"><div class="kpi-value">3 min</div><div class="kpi-label">questions du jury après chaque soutenance — soyez brefs, précis, concrets dans vos réponses</div></div>
  </div>
</div>''', 8, _T6, _s6),

    slide("Certification", "Certification MADINI — Critères et Reconnaissance",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Deux niveaux de certification</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Niveau</th><th>Critères</th><th>Document</th></tr>
      <tr><td><strong>Attestation de Participation</strong></td><td>Présent 4+ sessions sur 7<br>Exercices complétés 3+ sessions<br>Projet soumis</td><td>Certificat signé BEST-RDC + Xeltis + International Alert</td></tr>
      <tr><td><strong>Diplôme MADINI</strong></td><td>Présent 5+ sessions<br>Exercices complétés 5+ sessions<br>Score projet ≥ 60/100<br>Quiz final ≥ 60%</td><td>Diplôme nominatif avec mention du groupe métier et du niveau</td></tr>
      <tr><td><strong>Mention Distinction</strong></td><td>Score projet ≥ 85/100<br>Mention jury "Meilleure démonstration"</td><td>Diplôme avec mention + recommandation LinkedIn</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p>🏆 <strong>Valeur professionnelle :</strong> Le Diplôme MADINI est mentionnable sur LinkedIn et CV. Il certifie une expertise rare en RDC : bureautique avancée Office 365 + IA dans le secteur extractif et humanitaire.</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Reconnaissances et avantages</p>
    <ul class="bullet-list">
      <li>Accès à vie à la communauté MADINI (Teams) — ressources, templates, micro-formations trimestrielles</li>
      <li>Priorité sur les futures cohortes MADINI comme mentor pair</li>
      <li>Référence pour candidature aux certifications Microsoft officielles (MOS Excel, MOS Word)</li>
      <li>Template portfolio (avec votre projet intégrateur anonymisé) partagé sur la plateforme MADINI comme exemple</li>
    </ul>
    <div class="exercise-box" style="margin-top:4mm"><div class="exercise-title">Certification Microsoft MOS (facultatif)</div><div class="exercise-text">Microsoft Office Specialist — Examen officiel (~100 USD), reconnaissance internationale. Formation MADINI couvre 90% du programme MOS Excel Associate et MOS Word Associate.</div></div>
  </div>
</div>''', 9, _T6, _s6),

    slide("Plan 90 jours", "Plan 90 Jours Post-Formation — De la Formation à l'Impact",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Les 3 phases</p>
    <div class="step-card"><div class="step-num">J1-30</div><div class="step-title">Déploiement (Semaines 1-4)</div><div class="step-text">Implémenter la solution du projet final dans le workflow réel de l'équipe. Former 1-2 collègues directs en 30 min. Documenter les premières mesures d'impact (temps économisé, erreurs évitées).</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--gold)"><div class="step-num">J31-60</div><div class="step-title">Itération (Semaines 5-8)</div><div class="step-text">Collecter les retours des utilisateurs de la solution. Développer la version 2.0 (nouveaux KPIs, améliorer le prompt de l'agent). Former 2 collègues supplémentaires.</div></div>
    <div class="step-card" style="margin-top:2mm;border-top-color:var(--accent)"><div class="step-num">J61-90</div><div class="step-title">Transfert (Semaines 9-12)</div><div class="step-text">La solution est utilisée de manière autonome par l'équipe, indépendamment du formateur. Rédiger le "cas pratique avant/après" à partager dans la communauté MADINI.</div></div>
  </div>
  <div>
    <div class="kpi-card"><div class="kpi-value">3h → 15min</div><div class="kpi-label">réduction typique du temps de préparation d'un rapport mensuel après déploiement de la solution MADINI</div></div>
    <div class="highlight-box" style="margin-top:4mm"><p>📊 <strong>Comment mesurer l'impact :</strong><br>Mesurez <strong>avant</strong> (semaine de la formation) : combien de minutes pour préparer votre rapport hebdomadaire habituel ?<br>Mesurez <strong>après</strong> (mois 2) : combien de minutes maintenant ?<br>→ La différence = votre ROI formation MADINI.</p></div>
    <table class="data-table" style="margin-top:4mm;font-size:9px">
      <tr><th>Indicateur de succès</th><th>Cible J90</th></tr>
      <tr><td>Temps rapport mensuel</td><td>Réduit de 60%</td></tr>
      <tr><td>Collègues formés</td><td>Au moins 2</td></tr>
      <tr><td>Solution utilisée sans aide</td><td>100% de l'équipe</td></tr>
      <tr><td>Version 2.0 déployée</td><td>Au moins 1 amélioration</td></tr>
    </table>
  </div>
</div>''', 10, _T6, _s6),

    slide("Ressources", "Ressources Post-Formation — Continuer à Progresser",
      '''<div class="content-cols">
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">Ressources gratuites</p>
    <table class="data-table" style="font-size:9px">
      <tr><th>Ressource</th><th>Contenu</th><th>Niveau</th></tr>
      <tr><td>Microsoft Learn</td><td>Parcours officiels Excel, Word, PPT, Copilot</td><td>Débutant → Avancé</td></tr>
      <tr><td>YouTube ExcelIsFun</td><td>500+ vidéos Excel (en anglais)</td><td>Avancé</td></tr>
      <tr><td>YouTube Chandoo.org</td><td>Dashboards, Power Query, DAX</td><td>Intermédiaire</td></tr>
      <tr><td>ChatGPT / Claude</td><td>Aide en ligne pour formules, macros, design</td><td>Tous niveaux</td></tr>
      <tr><td>Communauté MADINI (Teams)</td><td>Forum pairs, templates, Q&amp;A formateur</td><td>Post-formation</td></tr>
    </table>
    <div class="highlight-box" style="margin-top:3mm"><p>🎓 <strong>Certifications Microsoft payantes (optionnel) :</strong><br>MOS Excel Associate (~100 USD) · MOS Word (~100 USD) · MOS PowerPoint (~100 USD) · Microsoft Data Analyst PL-300 (~165 USD) · La formation MADINI vous prépare à ~90% de ces examens.</p></div>
  </div>
  <div>
    <p style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:3mm;">La communauté MADINI</p>
    <ul class="bullet-list">
      <li>Canal Teams "MADINI Alumni" — accessible à vie après certification</li>
      <li>Micro-formations trimestrielles sur les nouvelles fonctionnalités (Copilot Studio, Power BI, etc.)</li>
      <li>Bibliothèque de templates partagés par les alumni (dashboards, rapports, agents IA)</li>
      <li>Opportunités de mentorat : certifiés peuvent encadrer la cohorte suivante</li>
    </ul>
    <div class="exercise-box" style="margin-top:4mm"><div class="exercise-title">Action post-formation immédiate</div><div class="exercise-text">1. Mettez "Certifié MADINI — Bureautique Avancée & IA | Office 365" sur votre LinkedIn. 2. Partagez 1 template de votre projet intégrateur dans le canal Teams MADINI. 3. Identifiez 1 collègue à former avec ce que vous avez appris.</div></div>
  </div>
</div>''', 11, _T6, _s6),

    slide("Synthèse finale", "Les 5 Transformations que MADINI Vous Apporte",
      '''<div class="content-cols">
  <div>
    <table class="data-table" style="font-size:10px">
      <tr><th>#</th><th>Avant MADINI</th><th>Après MADINI</th></tr>
      <tr><td>1</td><td>Rapports manuels : 3h à formater, formatage inconsistant</td><td><strong>Word + Styles :</strong> 15 min, standard bailleur automatique</td></tr>
      <tr><td>2</td><td>Analyses Excel : RECHERCHEV cassés, tableaux non filtrables</td><td><strong>TCD + Segments :</strong> Dashboard interactif, données exploitables</td></tr>
      <tr><td>3</td><td>Présentations : texte dense, slides illisibles, sans impact</td><td><strong>Storytelling PPT :</strong> 10 slides percutantes, 1 message chacune</td></tr>
      <tr><td>4</td><td>IA : ChatGPT utilisé "au hasard", résultats incohérents</td><td><strong>Agent IA métier :</strong> ROCDFC maîtrisé, production 80% automatisée</td></tr>
      <tr><td>5</td><td>Outils séparés, temps perdu à copier-coller entre fichiers</td><td><strong>Workflow intégré :</strong> Excel → Word → PPT → IA en 1 chaîne fluide</td></tr>
    </table>
  </div>
  <div>
    <div class="kpi-card"><div class="kpi-value">-60%</div><div class="kpi-label">réduction du temps de reportage mensuel pour les participants MADINI (mesurée sur les cohortes précédentes)</div></div>
    <div class="highlight-box" style="margin-top:4mm"><p>🌍 <strong>L'impact au-delà de vous :</strong><br>Chaque professionnel certifié MADINI qui forme 2 collègues multiplie l'impact. 38 certifiés × 2 collègues = 76 nouveaux utilisateurs compétents dans le secteur extractif et humanitaire en RDC.</p></div>
    <div class="info-box" style="margin-top:4mm"><p>🤝 Merci à l'équipe MADINI, aux partenaires BEST-RDC, International Alert et Xeltis pour ce programme. Votre réussite est notre mission accomplie.</p></div>
  </div>
</div>''', 12, _T6, _s6),

    slide("Quiz Final", "Quiz Final MADINI — Évaluation des 6 Sessions",
      '''<div class="content-cols single">
  <div style="background:var(--bg);border-radius:4px;padding:6mm">
    <p style="font-size:13px;font-weight:700;color:var(--blue);margin-bottom:5mm;">❓ Vous souhaitez créer un agent IA qui reçoit un fichier Excel de dépenses et produit automatiquement un rapport de conformité au format USAID. Quel est l'élément le plus important à définir dans le prompt de l'agent ?</p>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:3mm">
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">A. La longueur du rapport (nombre de mots)</div>
      <div style="padding:4mm;border-radius:3px;background:var(--accent);color:white;font-weight:600;font-size:11px">B. Le rôle (expert USAID), le format de sortie (template), et l'instruction de citation des sources ✓</div>
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">C. La langue (français uniquement)</div>
      <div style="padding:4mm;border-radius:3px;background:white;border:1px solid var(--border);font-size:11px">D. Le modèle d'IA utilisé (GPT-4 vs Claude)</div>
    </div>
    <div class="info-box" style="margin-top:4mm"><p>✅ Le quiz final MADINI (20 questions couvrant les 6 sessions) est disponible dans l'onglet <strong>Évaluation</strong> de la plateforme. Score minimum : 60% pour l'Attestation / 75% pour le Diplôme MADINI.</p></div>
  </div>
</div>''', 13, _T6, _s6),

    closing_slide("Félicitations ! Vous avez complété le programme MADINI. Téléchargez votre certificat sur la plateforme, rejoignez le canal Teams MADINI Alumni et commencez votre plan 90 jours.",
      cta1="Quiz Final MADINI", cta2="Télécharger votre certificat"),
  )
}

# ══════════════════════════════════════════════════════════════════════════════
#  UPLOAD — run after all PRESENTATIONS are defined
# ══════════════════════════════════════════════════════════════════════════════
print("\n── Generating & uploading all 7 presentations ──")
for key, pdata in PRESENTATIONS.items():
    print(f"\n  → {pdata['filename']}")
    upload_presentation(key, pdata)

print("\n✅ All 7 presentations generated and uploaded.")
