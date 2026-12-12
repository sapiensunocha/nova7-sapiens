#!/usr/bin/env python3
"""
Send today's MADINI session invite to all registered participants.
Session: Microsoft Excel Avancé & Automatisation (Partie 1)
Date:    27 novembre 2026 — 13h30 CAT (12h30 UTC)
"""
import requests, os
from dotenv import load_dotenv
load_dotenv()
load_dotenv('xeltis-web/.env')
load_dotenv('xeltis-web/.env.local')

RESEND_KEY = os.getenv('RESEND_API_KEY', '')
FROM       = 'MADINI 2026 — Xeltis Learning <sapiens@xeltis.org>'
ZOOM_URL   = 'https://us06web.zoom.us/j/83671211363?pwd=3sIUbQxsOu6yzOoJ9KFVOZN3MsvkR4.1'
SESSION_URL = 'https://app.xeltis.org/training'

# All MADINI participants who have registered on the platform
RECIPIENTS = [
    'shamavumaria2@gmail.com',
    'ekatagata@international-alert.org',
    'ekitumaini@international-alert.org',
    'ekitimaini@international-alert.org',
    'abaguma@international-alert.org',
    'rmubalama@international-alert.org',
    'ytshikudju@international-alert.org',
    'nadinefuraha26@gmail.com',
    'nfuraha@international-alert.org',
    'christinemwamini2001@gmail.com',
    'rkongbo@international-alert.org',
    'omzunguluka@international-alert.org',
    'plwanzo@international-alert.org',
    'abienvenumakuru@international-alert.org',
    'bwangu@international-alert.org',
    'jkabugoyi@international-alert.org',
    'msilulegha@international-alert.org',
    'jkazembe@international-alert.org',
    'gmangelani@international-alert.org',
    'dmusafiri@international-alert.org',
    'philippe.ruvunangiza@bestrdc.org',
    'p.bagula@bestrdc.org',
    'nzihindula@international-alert.org',
    'dianemalikewa2@gmail.com',
    'patient.birindwa@ipisresearch.be',
    'c.francisco@bestrdc.org',
    'patient.cimanuka@bestrdc.org',
    'jsivihwa@international-alert.org',
]

HTML = """\
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MADINI 2026 — Session Excel Aujourd'hui</title>
</head>
<body style="margin:0;padding:0;background:#06060e;font-family:'Segoe UI',Arial,sans-serif;">

<table width="100%" cellpadding="0" cellspacing="0" style="background:#06060e;padding:36px 16px;">
<tr><td align="center">
<table width="620" cellpadding="0" cellspacing="0" style="max-width:620px;width:100%;">

  <!-- TOP BADGE -->
  <tr>
    <td style="padding:0 0 20px;text-align:center;">
      <div style="display:inline-block;background:rgba(255,215,0,0.1);border:1px solid rgba(255,215,0,0.35);border-radius:50px;padding:7px 22px;">
        <span style="color:#FFD700;font-size:11px;font-weight:800;letter-spacing:0.14em;text-transform:uppercase;">MADINI 2026 &nbsp;·&nbsp; Session d'aujourd'hui</span>
      </div>
    </td>
  </tr>

  <!-- HEADER -->
  <tr>
    <td style="background:linear-gradient(160deg,#0d1021 0%,#111827 60%,#0a0e1a 100%);border-radius:18px 18px 0 0;padding:44px 44px 36px;text-align:center;border:1px solid rgba(255,255,255,0.07);border-bottom:none;">

      <!-- Logo row -->
      <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:28px;">
        <tr>
          <td style="text-align:center;">
            <div style="display:inline-flex;align-items:center;gap:14px;">
              <div style="width:48px;height:48px;background:linear-gradient(135deg,#FFD700,#F0A500);border-radius:14px;display:inline-flex;align-items:center;justify-content:center;vertical-align:middle;">
                <span style="font-size:22px;line-height:1;">📗</span>
              </div>
              <div style="text-align:left;vertical-align:middle;display:inline-block;">
                <div style="color:#FFD700;font-size:17px;font-weight:900;letter-spacing:0.06em;">MADINI 2026</div>
                <div style="color:rgba(255,255,255,0.4);font-size:11px;font-weight:500;letter-spacing:0.04em;">Formation IA &amp; Numérique · International Alert RDC</div>
              </div>
            </div>
          </td>
        </tr>
      </table>

      <!-- Date pill -->
      <div style="display:inline-block;background:rgba(21,128,61,0.15);border:1px solid rgba(21,128,61,0.4);border-radius:8px;padding:6px 18px;margin-bottom:24px;">
        <span style="color:#4ade80;font-size:12px;font-weight:700;letter-spacing:0.06em;">AUJOURD'HUI &mdash; Jeudi 27 novembre 2026 &nbsp;|&nbsp; 13h30 CAT</span>
      </div>

      <h1 style="color:#ffffff;font-size:28px;font-weight:900;margin:0 0 14px;line-height:1.25;letter-spacing:-0.02em;">
        Microsoft Excel Avancé<br><span style="color:#FFD700;">&amp; Automatisation</span>
        <span style="display:block;font-size:16px;font-weight:600;color:rgba(255,255,255,0.45);margin-top:6px;letter-spacing:0em;">Partie 1 — Session 5 sur 7</span>
      </h1>

      <p style="color:rgba(255,255,255,0.5);font-size:14px;margin:0;line-height:1.6;">
        Animée par <strong style="color:rgba(255,255,255,0.8);">Dr. Sapiens Ndatabaye Kanyunyi</strong>
      </p>
    </td>
  </tr>

  <!-- WHAT WE COVER -->
  <tr>
    <td style="background:#0f1420;padding:36px 44px 28px;border-left:1px solid rgba(255,255,255,0.07);border-right:1px solid rgba(255,255,255,0.07);">
      <div style="color:#FFD700;font-size:10px;font-weight:800;letter-spacing:0.14em;text-transform:uppercase;margin-bottom:18px;">Au programme aujourd'hui</div>

      <!-- Topic 1 -->
      <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:12px;">
        <tr>
          <td style="vertical-align:top;width:46px;">
            <div style="width:38px;height:38px;background:rgba(0,158,219,0.12);border:1px solid rgba(0,158,219,0.3);border-radius:10px;text-align:center;line-height:38px;font-size:18px;">⚡</div>
          </td>
          <td style="vertical-align:top;padding-left:14px;">
            <div style="color:#ffffff;font-size:14px;font-weight:700;margin-bottom:4px;">Power Query — Nettoyage automatique des données</div>
            <div style="color:rgba(255,255,255,0.4);font-size:13px;line-height:1.6;">Transformation et nettoyage automatique de vos données de terrain sans formule. Importation, fusion et actualisation en un clic.</div>
          </td>
        </tr>
      </table>

      <!-- Topic 2 -->
      <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:12px;">
        <tr>
          <td style="vertical-align:top;width:46px;">
            <div style="width:38px;height:38px;background:rgba(255,215,0,0.1);border:1px solid rgba(255,215,0,0.25);border-radius:10px;text-align:center;line-height:38px;font-size:18px;">🔍</div>
          </td>
          <td style="vertical-align:top;padding-left:14px;">
            <div style="color:#ffffff;font-size:14px;font-weight:700;margin-bottom:4px;">Fonctions avancées — RECHERCHEX, INDEX/EQUIV</div>
            <div style="color:rgba(255,255,255,0.4);font-size:13px;line-height:1.6;">Maîtrise des fonctions de recherche complexes et de la logique conditionnelle pour vos rapports de terrain et tableaux de suivi.</div>
          </td>
        </tr>
      </table>

      <!-- Topic 3 -->
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr>
          <td style="vertical-align:top;width:46px;">
            <div style="width:38px;height:38px;background:rgba(74,222,128,0.1);border:1px solid rgba(74,222,128,0.25);border-radius:10px;text-align:center;line-height:38px;font-size:18px;">📊</div>
          </td>
          <td style="vertical-align:top;padding-left:14px;">
            <div style="color:#ffffff;font-size:14px;font-weight:700;margin-bottom:4px;">Tableaux Croisés Dynamiques (TCD) pour le MEAL</div>
            <div style="color:rgba(255,255,255,0.4);font-size:13px;line-height:1.6;">Conception de rapports dynamiques de suivi-évaluation (MEAL) directement depuis vos bases de données terrain.</div>
          </td>
        </tr>
      </table>
    </td>
  </tr>

  <!-- DIVIDER -->
  <tr>
    <td style="background:#0f1420;padding:4px 44px;border-left:1px solid rgba(255,255,255,0.07);border-right:1px solid rgba(255,255,255,0.07);">
      <div style="height:1px;background:linear-gradient(to right,transparent,rgba(255,215,0,0.2),transparent);"></div>
    </td>
  </tr>

  <!-- JOIN ZOOM -->
  <tr>
    <td style="background:#0f1420;padding:36px 44px;text-align:center;border-left:1px solid rgba(255,255,255,0.07);border-right:1px solid rgba(255,255,255,0.07);">

      <div style="background:rgba(255,215,0,0.05);border:1px solid rgba(255,215,0,0.2);border-radius:16px;padding:28px 24px;">

        <div style="color:rgba(255,255,255,0.4);font-size:11px;font-weight:700;letter-spacing:0.1em;text-transform:uppercase;margin-bottom:16px;">La session commence à</div>
        <div style="color:#FFD700;font-size:38px;font-weight:900;line-height:1;margin-bottom:4px;">13h30</div>
        <div style="color:rgba(255,255,255,0.35);font-size:13px;margin-bottom:28px;">Heure de Kinshasa (CAT) &nbsp;·&nbsp; 12h30 UTC</div>

        <a href="{zoom_url}"
           style="display:inline-block;background:linear-gradient(135deg,#FFD700,#F0A500);color:#0a0800;font-weight:900;font-size:16px;text-decoration:none;padding:16px 44px;border-radius:50px;letter-spacing:0.03em;box-shadow:0 6px 32px rgba(255,215,0,0.4);">
          Rejoindre la session Zoom &rarr;
        </a>

        <div style="margin-top:18px;">
          <a href="{zoom_url}" style="color:rgba(255,215,0,0.5);font-size:11px;text-decoration:none;word-break:break-all;">{zoom_url}</a>
        </div>
      </div>
    </td>
  </tr>

  <!-- PREPARATION TIP -->
  <tr>
    <td style="background:#0f1420;padding:0 44px 32px;border-left:1px solid rgba(255,255,255,0.07);border-right:1px solid rgba(255,255,255,0.07);">
      <div style="background:rgba(0,158,219,0.06);border:1px solid rgba(0,158,219,0.2);border-radius:12px;padding:16px 20px;">
        <table width="100%" cellpadding="0" cellspacing="0">
          <tr>
            <td style="vertical-align:top;width:28px;color:#009EDB;font-size:16px;padding-top:1px;">💡</td>
            <td style="vertical-align:top;padding-left:10px;">
              <div style="color:#009EDB;font-size:11px;font-weight:800;letter-spacing:0.08em;text-transform:uppercase;margin-bottom:5px;">Préparation recommandée</div>
              <div style="color:rgba(255,255,255,0.55);font-size:13px;line-height:1.65;">Ouvrez votre fichier Excel de suivi habituel — nous travaillerons sur des données réelles. Assurez-vous d'avoir Excel 2016 ou plus récent (ou Microsoft 365).</div>
            </td>
          </tr>
        </table>
      </div>
    </td>
  </tr>

  <!-- DIVIDER -->
  <tr>
    <td style="background:#0f1420;padding:4px 44px 0;border-left:1px solid rgba(255,255,255,0.07);border-right:1px solid rgba(255,255,255,0.07);">
      <div style="height:1px;background:linear-gradient(to right,transparent,rgba(255,255,255,0.08),transparent);"></div>
    </td>
  </tr>

  <!-- PROGRESS -->
  <tr>
    <td style="background:#0f1420;padding:28px 44px;border-left:1px solid rgba(255,255,255,0.07);border-right:1px solid rgba(255,255,255,0.07);">
      <div style="color:rgba(255,255,255,0.3);font-size:10px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;margin-bottom:14px;">Progression du programme</div>
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr>
          <td style="padding:4px 0;">
            <table width="100%" cellpadding="0" cellspacing="0">
              <tr>
                <td style="width:22px;height:22px;border-radius:50%;background:#22c55e;text-align:center;vertical-align:middle;">
                  <span style="color:#fff;font-size:10px;font-weight:800;">&#10003;</span>
                </td>
                <td style="padding-left:10px;color:rgba(255,255,255,0.3);font-size:12px;text-decoration:line-through;">Session 0 — Cadrage &amp; Diagnostic</td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:4px 0;">
            <table width="100%" cellpadding="0" cellspacing="0">
              <tr>
                <td style="width:22px;height:22px;border-radius:50%;background:#22c55e;text-align:center;vertical-align:middle;">
                  <span style="color:#fff;font-size:10px;font-weight:800;">&#10003;</span>
                </td>
                <td style="padding-left:10px;color:rgba(255,255,255,0.3);font-size:12px;text-decoration:line-through;">Session 1 — IA Générative &amp; Productivité Numérique</td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:4px 0;">
            <table width="100%" cellpadding="0" cellspacing="0">
              <tr>
                <td style="width:22px;height:22px;border-radius:50%;background:#22c55e;text-align:center;vertical-align:middle;">
                  <span style="color:#fff;font-size:10px;font-weight:800;">&#10003;</span>
                </td>
                <td style="padding-left:10px;color:rgba(255,255,255,0.3);font-size:12px;text-decoration:line-through;">Session 2 — Microsoft Word Avancé (Partie 1)</td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:4px 0;">
            <table width="100%" cellpadding="0" cellspacing="0">
              <tr>
                <td style="width:22px;height:22px;border-radius:50%;background:#22c55e;text-align:center;vertical-align:middle;">
                  <span style="color:#fff;font-size:10px;font-weight:800;">&#10003;</span>
                </td>
                <td style="padding-left:10px;color:rgba(255,255,255,0.3);font-size:12px;text-decoration:line-through;">Session 3 — Microsoft PowerPoint &amp; Storytelling Visuel</td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:4px 0;">
            <table width="100%" cellpadding="0" cellspacing="0">
              <tr>
                <td style="width:22px;height:22px;border-radius:50%;background:#FFD700;text-align:center;vertical-align:middle;">
                  <span style="color:#0a0800;font-size:10px;font-weight:900;">5</span>
                </td>
                <td style="padding-left:10px;">
                  <span style="color:#FFD700;font-size:13px;font-weight:800;">AUJOURD'HUI — Excel Avancé &amp; Automatisation (Partie 1)</span>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:4px 0;">
            <table width="100%" cellpadding="0" cellspacing="0">
              <tr>
                <td style="width:22px;height:22px;border-radius:50%;background:rgba(255,255,255,0.08);border:1px solid rgba(255,255,255,0.1);text-align:center;vertical-align:middle;">
                  <span style="color:rgba(255,255,255,0.3);font-size:10px;font-weight:700;">6</span>
                </td>
                <td style="padding-left:10px;color:rgba(255,255,255,0.25);font-size:12px;">3 déc. — Dashboards Excel &amp; Interconnexion Excel–Word</td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:4px 0;">
            <table width="100%" cellpadding="0" cellspacing="0">
              <tr>
                <td style="width:22px;height:22px;border-radius:50%;background:rgba(255,255,255,0.08);border:1px solid rgba(255,255,255,0.1);text-align:center;vertical-align:middle;">
                  <span style="color:rgba(255,255,255,0.3);font-size:10px;font-weight:700;">7</span>
                </td>
                <td style="padding-left:10px;color:rgba(255,255,255,0.25);font-size:12px;">4 déc. — Cas Pratique, Évaluation &amp; Clôture Officielle</td>
              </tr>
            </table>
          </td>
        </tr>
      </table>
    </td>
  </tr>

  <!-- PLATFORM LINK -->
  <tr>
    <td style="background:#0f1420;padding:0 44px 36px;border-left:1px solid rgba(255,255,255,0.07);border-right:1px solid rgba(255,255,255,0.07);text-align:center;">
      <p style="color:rgba(255,255,255,0.3);font-size:13px;margin:0 0 14px;">Accédez aux supports de cours, exercices et enregistrements précédents sur la plateforme :</p>
      <a href="{session_url}"
         style="display:inline-block;background:rgba(255,255,255,0.05);border:1px solid rgba(255,255,255,0.12);color:rgba(255,255,255,0.7);font-size:13px;font-weight:600;text-decoration:none;padding:11px 28px;border-radius:50px;letter-spacing:0.02em;">
        Ouvrir app.xeltis.org/training
      </a>
    </td>
  </tr>

  <!-- FOOTER -->
  <tr>
    <td style="background:#080810;border-radius:0 0 18px 18px;padding:28px 44px;text-align:center;border:1px solid rgba(255,255,255,0.07);border-top:1px solid rgba(255,255,255,0.05);">
      <p style="color:rgba(255,255,255,0.2);font-size:12px;margin:0 0 6px;line-height:1.7;">
        <strong style="color:rgba(255,215,0,0.5);">MADINI 2026</strong> &nbsp;·&nbsp; Formation IA &amp; Outils Numériques<br>
        International Alert RDC &amp; BEST RDC &nbsp;·&nbsp; Animé par Xeltis Intelligence
      </p>
      <p style="color:rgba(255,255,255,0.1);font-size:11px;margin:10px 0 0;">
        Questions ? Répondez directement à cet email ou écrivez à
        <a href="mailto:sapiens@xeltis.org" style="color:rgba(255,215,0,0.4);text-decoration:none;">sapiens@xeltis.org</a>
      </p>
    </td>
  </tr>

</table>
</td></tr>
</table>
</body>
</html>
""".replace('{zoom_url}', 'https://us06web.zoom.us/j/83671211363?pwd=3sIUbQxsOu6yzOoJ9KFVOZN3MsvkR4.1').replace('{session_url}', 'https://app.xeltis.org/training')


def send(to):
    r = requests.post(
        'https://api.resend.com/emails',
        headers={'Authorization': f'Bearer {RESEND_KEY}', 'Content-Type': 'application/json'},
        json={
            'from': FROM,
            'to': [to],
            'subject': 'MADINI — Session Excel aujourd\'hui à 13h30 CAT | Rejoignez-nous maintenant',
            'html': HTML,
        }
    )
    return r.status_code, r.json()


if __name__ == '__main__':
    print(f"Sending to {len(RECIPIENTS)} recipients...\n")
    ok, fail = [], []
    for email in RECIPIENTS:
        status, resp = send(email)
        if status in (200, 201):
            ok.append(email)
            print(f"  ✅  {email}")
        else:
            fail.append(email)
            print(f"  ❌  {email}  →  {resp}")

    print(f"\n{'─'*52}")
    print(f"  Sent:   {len(ok)}/{len(RECIPIENTS)}")
    if fail:
        print(f"  Failed: {len(fail)}")
        for f in fail:
            print(f"    - {f}")
    print(f"{'─'*52}")
