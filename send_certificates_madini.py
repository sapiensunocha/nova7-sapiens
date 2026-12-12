#!/usr/bin/env python3
"""
Envoyer l'invitation certificat MADINI 2026 à tous les participants.
L'email contient : aperçu du certificat + questions du formulaire d'évaluation + bouton CTA.
"""
import requests, os
from dotenv import load_dotenv
load_dotenv()
load_dotenv('xeltis-web/.env')
load_dotenv('xeltis-web/.env.local')

RESEND_KEY  = os.getenv('RESEND_API_KEY', '')
FROM        = 'Xeltis Learning <learning@xeltis.org>'
SURVEY_URL  = 'https://app.xeltis.org/survey'

# (email, first_name) — fill in first names as needed
RECIPIENTS = [
    ('shamavumaria2@gmail.com',              'Shama'),
    ('ekatagata@international-alert.org',    ''),
    ('ekitumaini@international-alert.org',   ''),
    ('ekitimaini@international-alert.org',   ''),
    ('abaguma@international-alert.org',      ''),
    ('rmubalama@international-alert.org',    ''),
    ('ytshikudju@international-alert.org',   ''),
    ('nadinefuraha26@gmail.com',             'Nadine'),
    ('nfuraha@international-alert.org',      ''),
    ('christinemwamini2001@gmail.com',       'Christine'),
    ('rkongbo@international-alert.org',      ''),
    ('omzunguluka@international-alert.org',  ''),
    ('plwanzo@international-alert.org',      ''),
    ('abienvenumakuru@international-alert.org', ''),
    ('bwangu@international-alert.org',       ''),
    ('jkabugoyi@international-alert.org',    ''),
    ('msilulegha@international-alert.org',   ''),
    ('jkazembe@international-alert.org',     ''),
    ('gmangelani@international-alert.org',   ''),
    ('dmusafiri@international-alert.org',    ''),
    ('philippe.ruvunangiza@bestrdc.org',     'Philippe'),
    ('p.bagula@bestrdc.org',                 ''),
    ('nzihindula@international-alert.org',   ''),
    ('dianemalikewa2@gmail.com',             'Diane'),
    ('patient.birindwa@ipisresearch.be',     'Patient'),
    ('c.francisco@bestrdc.org',              ''),
    ('patient.cimanuka@bestrdc.org',         'Patient'),
    ('jsivihwa@international-alert.org',     ''),
]

HTML = """\
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Votre certificat de participation est prêt</title>
</head>
<body style="margin:0;padding:0;background:#f0f2f5;font-family:'Segoe UI',Arial,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f0f2f5;padding:40px 16px;">
<tr><td align="center">
<table width="560" cellpadding="0" cellspacing="0" style="max-width:560px;width:100%;background:#ffffff;border-radius:10px;overflow:hidden;box-shadow:0 2px 16px rgba(0,0,0,0.08);">

  <!-- top accent -->
  <tr><td style="background:#0D1F2D;height:5px;"></td></tr>

  <!-- body -->
  <tr>
    <td style="padding:44px 52px 40px;">

      <p style="font-size:15px;color:#1a1a1a;line-height:1.9;margin:0 0 20px;">
        Bonjour {firstname},
      </p>

      <p style="font-size:15px;color:#1a1a1a;line-height:1.9;margin:0 0 20px;">
        Nous tenons à vous remercier chaleureusement pour votre participation à la formation
        <strong>Intelligence Artificielle &amp; Outils Numériques Avancés</strong>.
        Votre engagement et votre assiduité tout au long des sessions ont été très appréciés.
      </p>

      <p style="font-size:15px;color:#1a1a1a;line-height:1.9;margin:0 0 32px;">
        Afin de finaliser votre parcours et de recevoir votre <strong>certificat de participation officiel</strong>,
        nous vous invitons à remplir l'évaluation finale. Elle ne prend qu'une minute.
      </p>

      <!-- CTA button -->
      <div style="text-align:center;margin:0 0 32px;">
        <a href="https://app.xeltis.org/survey"
           style="display:inline-block;background:#0D1F2D;color:#E8B800;font-weight:700;font-size:15px;text-decoration:none;padding:16px 52px;border-radius:8px;letter-spacing:0.03em;">
          Obtenir mon certificat
        </a>
      </div>

      <p style="font-size:14px;color:#666;line-height:1.8;margin:0;border-top:1px solid #eee;padding-top:24px;">
        Une fois le formulaire soumis, votre certificat sera généré à votre nom et vous pourrez le
        télécharger immédiatement en PDF.
      </p>

    </td>
  </tr>

  <!-- signature -->
  <tr>
    <td style="padding:0 52px 40px;">
      <p style="font-size:14px;color:#1a1a1a;line-height:1.8;margin:0;">
        Cordialement,<br>
        <strong>L'équipe Xeltis</strong>
      </p>
    </td>
  </tr>

  <!-- footer -->
  <tr>
    <td style="background:#f8f9fa;border-top:1px solid #eee;padding:16px 52px;text-align:center;">
      <p style="color:#aaa;font-size:11px;margin:0;line-height:1.7;">
        Xeltis Learning &nbsp;·&nbsp; International Alert RDC<br>
        <a href="mailto:sapiens@xeltis.org" style="color:#aaa;text-decoration:none;">sapiens@xeltis.org</a>
      </p>
    </td>
  </tr>

</table>
</td></tr>
</table>
</body>
</html>
"""


def send(to, firstname):
    greeting = firstname if firstname else ''
    html = HTML.replace('{firstname}', f' {greeting}' if greeting else '')
    r = requests.post(
        'https://api.resend.com/emails',
        headers={'Authorization': f'Bearer {RESEND_KEY}', 'Content-Type': 'application/json'},
        json={
            'from': FROM,
            'to': [to],
            'subject': 'Votre certificat est prêt',
            'html': html,
        }
    )
    return r.status_code, r.json()


if __name__ == '__main__':
    import sys
    test_mode = '--test' in sys.argv
    recipients = [('sapiens@xeltis.org', 'Sapiens')] if test_mode else RECIPIENTS

    print(f"{'[TEST] ' if test_mode else ''}Envoi à {len(recipients)} destinataire(s)...\n")
    ok, fail = [], []
    for email, firstname in recipients:
        status, resp = send(email, firstname)
        if status in (200, 201):
            ok.append(email)
            print(f"  ✅  {email}")
        else:
            fail.append(email)
            print(f"  ❌  {email}  →  {resp}")

    print(f"\n{'─'*52}")
    print(f"  Envoyé :  {len(ok)}/{len(recipients)}")
    if fail:
        print(f"  Échec :   {len(fail)}")
        for f in fail:
            print(f"    - {f}")
    print(f"{'─'*52}")
