#!/usr/bin/env python3
"""
Send two emails to Rodrigue Mubalama:
1. Today's Excel session invite
2. Platform welcome / account confirmation
"""
import requests, os
from dotenv import load_dotenv
load_dotenv()
load_dotenv('xeltis-web/.env')
load_dotenv('xeltis-web/.env.local')

RESEND_KEY = os.getenv('RESEND_API_KEY', '')
FROM       = 'MADINI 2026 — Xeltis Learning <sapiens@xeltis.org>'
TO         = 'rmubalama@international-alert.org'
ZOOM_URL   = 'https://us06web.zoom.us/j/83671211363?pwd=3sIUbQxsOu6yzOoJ9KFVOZN3MsvkR4.1'
PLATFORM   = 'https://app.xeltis.org'
TRAINING   = 'https://app.xeltis.org/training'

# ─────────────────────────────────────────────────────────────
# EMAIL 1 — TODAY'S SESSION
# ─────────────────────────────────────────────────────────────
SESSION_HTML = """\
<!DOCTYPE html>
<html lang="fr">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#06060e;font-family:'Segoe UI',Arial,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#06060e;padding:36px 16px;">
<tr><td align="center">
<table width="620" cellpadding="0" cellspacing="0" style="max-width:620px;width:100%;">

  <!-- BADGE -->
  <tr><td style="padding:0 0 20px;text-align:center;">
    <div style="display:inline-block;background:rgba(255,215,0,0.1);border:1px solid rgba(255,215,0,0.35);border-radius:50px;padding:7px 22px;">
      <span style="color:#FFD700;font-size:11px;font-weight:800;letter-spacing:0.14em;text-transform:uppercase;">MADINI 2026 &nbsp;·&nbsp; Aujourd'hui</span>
    </div>
  </td></tr>

  <!-- HEADER -->
  <tr><td style="background:linear-gradient(160deg,#0d1021,#111827,#0a0e1a);border-radius:18px 18px 0 0;padding:44px 44px 36px;text-align:center;border:1px solid rgba(255,255,255,0.07);border-bottom:none;">

    <div style="color:#4ade80;font-size:12px;font-weight:800;letter-spacing:0.08em;background:rgba(21,128,61,0.12);border:1px solid rgba(21,128,61,0.35);display:inline-block;padding:6px 18px;border-radius:8px;margin-bottom:22px;">
      Jeudi 27 novembre 2026 &nbsp;|&nbsp; 13h30 CAT
    </div>

    <h1 style="color:#fff;font-size:26px;font-weight:900;margin:0 0 10px;line-height:1.3;letter-spacing:-0.02em;">
      Bonjour Rodrigue,<br>
      <span style="color:#FFD700;">votre session Excel commence aujourd'hui</span>
    </h1>
    <p style="color:rgba(255,255,255,0.45);font-size:14px;margin:0;line-height:1.6;">
      Microsoft Excel Avancé &amp; Automatisation — Partie 1<br>
      Session 5 sur 7 · Animée par Dr. Sapiens Ndatabaye Kanyunyi
    </p>
  </td></tr>

  <!-- TOPICS -->
  <tr><td style="background:#0f1420;padding:32px 44px 24px;border-left:1px solid rgba(255,255,255,0.07);border-right:1px solid rgba(255,255,255,0.07);">
    <div style="color:#FFD700;font-size:10px;font-weight:800;letter-spacing:0.14em;text-transform:uppercase;margin-bottom:16px;">Ce que vous allez apprendre</div>

    <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:10px;">
      <tr>
        <td style="width:40px;vertical-align:top;">
          <div style="width:34px;height:34px;background:rgba(0,158,219,0.12);border:1px solid rgba(0,158,219,0.3);border-radius:9px;text-align:center;line-height:34px;font-size:16px;">⚡</div>
        </td>
        <td style="padding-left:12px;vertical-align:middle;">
          <div style="color:#fff;font-size:13px;font-weight:700;">Power Query &amp; formules avancées</div>
          <div style="color:rgba(255,255,255,0.4);font-size:12px;">RECHERCHEV, INDEX/EQUIV, SOMMEPROD, NB.SI.ENS</div>
        </td>
      </tr>
    </table>

    <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:10px;">
      <tr>
        <td style="width:40px;vertical-align:top;">
          <div style="width:34px;height:34px;background:rgba(255,215,0,0.1);border:1px solid rgba(255,215,0,0.25);border-radius:9px;text-align:center;line-height:34px;font-size:16px;">📊</div>
        </td>
        <td style="padding-left:12px;vertical-align:middle;">
          <div style="color:#fff;font-size:13px;font-weight:700;">Tableaux Croisés Dynamiques pour le MEAL</div>
          <div style="color:rgba(255,255,255,0.4);font-size:12px;">Segments, champs calculés, graphiques dynamiques</div>
        </td>
      </tr>
    </table>

    <table width="100%" cellpadding="0" cellspacing="0">
      <tr>
        <td style="width:40px;vertical-align:top;">
          <div style="width:34px;height:34px;background:rgba(74,222,128,0.1);border:1px solid rgba(74,222,128,0.25);border-radius:9px;text-align:center;line-height:34px;font-size:16px;">🤖</div>
        </td>
        <td style="padding-left:12px;vertical-align:middle;">
          <div style="color:#fff;font-size:13px;font-weight:700;">Introduction aux macros VBA</div>
          <div style="color:rgba(255,255,255,0.4);font-size:12px;">Enregistrer &amp; automatiser des tâches répétitives</div>
        </td>
      </tr>
    </table>
  </td></tr>

  <!-- GROUP -->
  <tr><td style="background:#0f1420;padding:0 44px 24px;border-left:1px solid rgba(255,255,255,0.07);border-right:1px solid rgba(255,255,255,0.07);">
    <div style="background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.08);border-radius:12px;padding:16px 20px;">
      <div style="color:rgba(255,255,255,0.3);font-size:10px;font-weight:700;letter-spacing:0.1em;text-transform:uppercase;margin-bottom:6px;">Votre groupe de travail</div>
      <div style="color:#fff;font-size:14px;font-weight:800;">Groupe 2 &mdash; Suivi-Évaluation, MEAL &amp; Analyse Terrain</div>
      <div style="color:rgba(255,255,255,0.35);font-size:12px;margin-top:4px;">Rodrigue Mubalama · Renide BAGUMA · Francisco CIRHUZA · Stephanie Ruvunangiza · Justin SIVINWA · Masma Silulegha · Pascal LWANZO</div>
    </div>
  </td></tr>

  <!-- ZOOM CTA -->
  <tr><td style="background:#0f1420;padding:28px 44px 36px;text-align:center;border-left:1px solid rgba(255,255,255,0.07);border-right:1px solid rgba(255,255,255,0.07);">
    <div style="background:rgba(255,215,0,0.05);border:1px solid rgba(255,215,0,0.2);border-radius:16px;padding:28px 24px;">
      <div style="color:rgba(255,255,255,0.4);font-size:11px;font-weight:700;letter-spacing:0.1em;text-transform:uppercase;margin-bottom:12px;">La session commence dans quelques heures</div>
      <div style="color:#FFD700;font-size:42px;font-weight:900;line-height:1;margin-bottom:4px;">13h30</div>
      <div style="color:rgba(255,255,255,0.3);font-size:13px;margin-bottom:28px;">Kinshasa (CAT) &nbsp;·&nbsp; 12h30 UTC</div>
      <a href="ZOOM_URL_PLACEHOLDER"
         style="display:inline-block;background:linear-gradient(135deg,#FFD700,#F0A500);color:#0a0800;font-weight:900;font-size:16px;text-decoration:none;padding:16px 44px;border-radius:50px;letter-spacing:0.03em;box-shadow:0 6px 32px rgba(255,215,0,0.4);">
        Rejoindre la session Zoom &rarr;
      </a>
      <div style="margin-top:14px;color:rgba(255,215,0,0.4);font-size:11px;">Cliquez le bouton ou copiez le lien dans votre navigateur</div>
    </div>
  </td></tr>

  <!-- FOOTER -->
  <tr><td style="background:#080810;border-radius:0 0 18px 18px;padding:24px 44px;text-align:center;border:1px solid rgba(255,255,255,0.07);border-top:none;">
    <p style="color:rgba(255,255,255,0.2);font-size:12px;margin:0 0 6px;line-height:1.7;">
      <strong style="color:rgba(255,215,0,0.5);">MADINI 2026</strong> &nbsp;·&nbsp; International Alert RDC &amp; BEST RDC<br>
      Animé par <strong style="color:rgba(255,255,255,0.3);">Dr. Sapiens Ndatabaye Kanyunyi</strong> · Xeltis Intelligence
    </p>
    <p style="color:rgba(255,255,255,0.1);font-size:11px;margin:10px 0 0;">
      Questions ? <a href="mailto:sapiens@xeltis.org" style="color:rgba(255,215,0,0.4);text-decoration:none;">sapiens@xeltis.org</a>
    </p>
  </td></tr>

</table></td></tr></table>
</body></html>
""".replace('ZOOM_URL_PLACEHOLDER', ZOOM_URL)


# ─────────────────────────────────────────────────────────────
# EMAIL 2 — PLATFORM WELCOME & ACCOUNT
# ─────────────────────────────────────────────────────────────
WELCOME_HTML = f"""\
<!DOCTYPE html>
<html lang="fr">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#06060e;font-family:'Segoe UI',Arial,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#06060e;padding:36px 16px;">
<tr><td align="center">
<table width="620" cellpadding="0" cellspacing="0" style="max-width:620px;width:100%;">

  <!-- HEADER -->
  <tr><td style="background:linear-gradient(160deg,#0a0e1a,#111827,#0a0e1a);border-radius:18px 18px 0 0;padding:48px 44px 40px;text-align:center;border:1px solid rgba(255,255,255,0.07);border-bottom:none;">
    <div style="width:64px;height:64px;background:linear-gradient(135deg,#FFD700,#F0A500);border-radius:18px;display:inline-flex;align-items:center;justify-content:center;margin-bottom:22px;box-shadow:0 8px 32px rgba(255,215,0,0.35);">
      <span style="font-size:28px;line-height:1;">✦</span>
    </div>
    <div style="color:#FFD700;font-size:11px;font-weight:800;letter-spacing:0.14em;text-transform:uppercase;margin-bottom:14px;">Votre compte est actif</div>
    <h1 style="color:#fff;font-size:26px;font-weight:900;margin:0 0 12px;line-height:1.3;letter-spacing:-0.02em;">
      Bienvenue sur la plateforme,<br><span style="color:#FFD700;">Rodrigue !</span>
    </h1>
    <p style="color:rgba(255,255,255,0.4);font-size:14px;margin:0;line-height:1.65;">
      Votre espace personnel MADINI 2026 est prêt.<br>
      Accédez à tous les supports, exercices et enregistrements.
    </p>
  </td></tr>

  <!-- WHAT'S INSIDE -->
  <tr><td style="background:#0f1420;padding:36px 44px 28px;border-left:1px solid rgba(255,255,255,0.07);border-right:1px solid rgba(255,255,255,0.07);">
    <div style="color:#FFD700;font-size:10px;font-weight:800;letter-spacing:0.14em;text-transform:uppercase;margin-bottom:18px;">Ce que vous trouvez sur la plateforme</div>

    <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:12px;">
      <tr>
        <td style="width:40px;vertical-align:top;">
          <div style="width:36px;height:36px;background:rgba(0,158,219,0.12);border:1px solid rgba(0,158,219,0.3);border-radius:10px;text-align:center;line-height:36px;font-size:17px;">🎓</div>
        </td>
        <td style="padding-left:14px;vertical-align:middle;">
          <div style="color:#fff;font-size:13px;font-weight:700;">Toutes les sessions MADINI</div>
          <div style="color:rgba(255,255,255,0.4);font-size:12px;">Enregistrements, présentations, exercices &amp; quiz interactifs</div>
        </td>
      </tr>
    </table>

    <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:12px;">
      <tr>
        <td style="width:40px;vertical-align:top;">
          <div style="width:36px;height:36px;background:rgba(255,215,0,0.1);border:1px solid rgba(255,215,0,0.25);border-radius:10px;text-align:center;line-height:36px;font-size:17px;">🤖</div>
        </td>
        <td style="padding-left:14px;vertical-align:middle;">
          <div style="color:#fff;font-size:13px;font-weight:700;">Xeltis AI — Assistant IA intégré</div>
          <div style="color:rgba(255,255,255,0.4);font-size:12px;">Posez des questions, analysez des documents, générez des rapports</div>
        </td>
      </tr>
    </table>

    <table width="100%" cellpadding="0" cellspacing="0">
      <tr>
        <td style="width:40px;vertical-align:top;">
          <div style="width:36px;height:36px;background:rgba(74,222,128,0.1);border:1px solid rgba(74,222,128,0.25);border-radius:10px;text-align:center;line-height:36px;font-size:17px;">📜</div>
        </td>
        <td style="padding-left:14px;vertical-align:middle;">
          <div style="color:#fff;font-size:13px;font-weight:700;">Certificats &amp; badges de progression</div>
          <div style="color:rgba(255,255,255,0.4);font-size:12px;">Obtenez votre certificat MADINI 2026 en fin de programme</div>
        </td>
      </tr>
    </table>
  </td></tr>

  <!-- DIVIDER -->
  <tr><td style="background:#0f1420;padding:4px 44px;border-left:1px solid rgba(255,255,255,0.07);border-right:1px solid rgba(255,255,255,0.07);">
    <div style="height:1px;background:linear-gradient(to right,transparent,rgba(255,215,0,0.15),transparent);"></div>
  </td></tr>

  <!-- CREDENTIALS -->
  <tr><td style="background:#0f1420;padding:28px 44px;border-left:1px solid rgba(255,255,255,0.07);border-right:1px solid rgba(255,255,255,0.07);">
    <div style="color:rgba(255,255,255,0.3);font-size:10px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;margin-bottom:14px;">Vos identifiants</div>
    <div style="background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.08);border-radius:12px;padding:18px 20px;">
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr>
          <td style="color:rgba(255,255,255,0.4);font-size:12px;padding:4px 0;width:120px;">Email</td>
          <td style="color:#fff;font-size:13px;font-weight:600;padding:4px 0;">rmubalama@international-alert.org</td>
        </tr>
        <tr>
          <td style="color:rgba(255,255,255,0.4);font-size:12px;padding:4px 0;">Plateforme</td>
          <td style="color:#FFD700;font-size:13px;font-weight:600;padding:4px 0;">app.xeltis.org</td>
        </tr>
        <tr>
          <td style="color:rgba(255,255,255,0.4);font-size:12px;padding:4px 0;">Mot de passe</td>
          <td style="color:rgba(255,255,255,0.5);font-size:13px;padding:4px 0;">Celui que vous avez choisi à l'inscription</td>
        </tr>
      </table>
    </div>
    <p style="color:rgba(255,255,255,0.25);font-size:12px;margin:12px 0 0;line-height:1.6;">
      Mot de passe oublié ? Utilisez <a href="{PLATFORM}/forgot-password" style="color:rgba(255,215,0,0.5);text-decoration:none;">app.xeltis.org/forgot-password</a> pour le réinitialiser.
    </p>
  </td></tr>

  <!-- CTA -->
  <tr><td style="background:#0f1420;padding:8px 44px 36px;text-align:center;border-left:1px solid rgba(255,255,255,0.07);border-right:1px solid rgba(255,255,255,0.07);">
    <a href="{TRAINING}"
       style="display:inline-block;background:linear-gradient(135deg,#FFD700,#F0A500);color:#0a0800;font-weight:900;font-size:15px;text-decoration:none;padding:15px 40px;border-radius:50px;letter-spacing:0.03em;box-shadow:0 6px 28px rgba(255,215,0,0.35);">
      Accéder à mon espace MADINI &rarr;
    </a>
    <div style="margin-top:12px;">
      <a href="{PLATFORM}/login" style="color:rgba(255,215,0,0.4);font-size:12px;text-decoration:none;">Se connecter directement → app.xeltis.org/login</a>
    </div>
  </td></tr>

  <!-- FOOTER -->
  <tr><td style="background:#080810;border-radius:0 0 18px 18px;padding:24px 44px;text-align:center;border:1px solid rgba(255,255,255,0.07);border-top:none;">
    <p style="color:rgba(255,255,255,0.2);font-size:12px;margin:0 0 6px;line-height:1.7;">
      <strong style="color:rgba(255,215,0,0.5);">MADINI 2026</strong> &nbsp;·&nbsp; Formation IA &amp; Outils Numériques<br>
      International Alert RDC &amp; BEST RDC &nbsp;·&nbsp; Xeltis Intelligence
    </p>
    <p style="color:rgba(255,255,255,0.1);font-size:11px;margin:10px 0 0;">
      Questions ? <a href="mailto:sapiens@xeltis.org" style="color:rgba(255,215,0,0.4);text-decoration:none;">sapiens@xeltis.org</a>
      &nbsp;·&nbsp; <a href="tel:+243992113725" style="color:rgba(255,215,0,0.4);text-decoration:none;">+243 992 113 725</a>
    </p>
  </td></tr>

</table></td></tr></table>
</body></html>
"""


def send(subject, html):
    r = requests.post(
        'https://api.resend.com/emails',
        headers={'Authorization': f'Bearer {RESEND_KEY}', 'Content-Type': 'application/json'},
        json={'from': FROM, 'to': [TO], 'subject': subject, 'html': html},
    )
    return r.status_code, r.json()


if __name__ == '__main__':
    print(f"Sending to: {TO}\n")

    s1, r1 = send(
        "MADINI — Session Excel aujourd'hui 13h30 CAT | Votre lien Zoom",
        SESSION_HTML
    )
    print(f"{'✅' if s1 in (200,201) else '❌'}  Session invite  → {s1}  {r1.get('id','')}")

    s2, r2 = send(
        "Bienvenue sur app.xeltis.org — Votre espace MADINI 2026 est prêt",
        WELCOME_HTML
    )
    print(f"{'✅' if s2 in (200,201) else '❌'}  Platform welcome → {s2}  {r2.get('id','')}")
