#!/usr/bin/env python3
"""
send_update_email.py
Sends the Xeltis platform update email to all registered users.
Usage:
  python3 send_update_email.py --sender your@gmail.com --password "your-app-password"
"""
import smtplib
import argparse
import sys
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from datetime import date

RECIPIENTS = [
    "amato.ntabala@xeltis.org",
    "murhiorhakube@gmail.com",
    "bmbienfait37@gmail.com",
    "ntiratajames@gmail.com",
    "alexkabona16@gmail.com",
    "amatoilcpfe@gmail.com",
    "murhiserginos@gmail.com",
    "murhabazimurhi@gmail.com",
    "rondavis.de@outlook.com",
    "antoniborys131@gmail.com",
    "mj@stelfox.design",
    "oscar.ntabala@hotmail.com",
    "olivierbaharanyi@gmail.com",
    "sapiens@xeltis.org",
]

TODAY = date.today().strftime("%B %d, %Y")

HTML = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Xeltis Intelligence — Platform Update</title>
</head>
<body style="margin:0;padding:0;background:#0a0a0f;font-family:'Segoe UI',Arial,sans-serif;">

<!-- Wrapper -->
<table width="100%" cellpadding="0" cellspacing="0" style="background:#0a0a0f;padding:40px 20px;">
<tr><td align="center">
<table width="620" cellpadding="0" cellspacing="0" style="max-width:620px;width:100%;">

  <!-- Header -->
  <tr>
    <td style="background:linear-gradient(135deg,#1a0a00 0%,#0f172a 50%,#1a0a00 100%);border-radius:16px 16px 0 0;padding:40px 40px 30px;text-align:center;border-bottom:1px solid rgba(234,88,12,0.3);">
      <div style="display:inline-block;background:rgba(234,88,12,0.15);border:1px solid rgba(234,88,12,0.4);border-radius:50px;padding:6px 20px;margin-bottom:20px;">
        <span style="color:#f97316;font-size:11px;font-weight:700;letter-spacing:0.15em;text-transform:uppercase;">Platform Update · """ + TODAY + """</span>
      </div>
      <div style="margin-bottom:16px;">
        <span style="font-size:32px;font-weight:900;color:#ffffff;letter-spacing:-0.02em;">XELTIS</span>
        <span style="font-size:32px;font-weight:300;color:#f97316;letter-spacing:-0.02em;"> INTELLIGENCE</span>
      </div>
      <p style="color:#94a3b8;font-size:14px;margin:0;line-height:1.6;">
        AI-Powered Mineral Exploration Platform · West &amp; Central Africa
      </p>
    </td>
  </tr>

  <!-- Hero -->
  <tr>
    <td style="background:#0f172a;padding:40px 40px 20px;text-align:center;">
      <h1 style="color:#ffffff;font-size:26px;font-weight:900;margin:0 0 16px;line-height:1.3;">
        The Platform Just Got<br><span style="color:#f97316;">Significantly More Powerful</span>
      </h1>
      <p style="color:#94a3b8;font-size:15px;line-height:1.7;margin:0 0 28px;">
        We've shipped two major upgrades that transform how you identify and plan mineral exploration targets.
        Log in now and run a scan to see the difference.
      </p>
      <a href="https://xeltis-frontend-382117221028.us-central1.run.app"
         style="display:inline-block;background:linear-gradient(135deg,#ea580c,#f97316);color:#ffffff;font-weight:800;font-size:15px;text-decoration:none;padding:14px 36px;border-radius:50px;letter-spacing:0.03em;box-shadow:0 4px 24px rgba(234,88,12,0.4);">
        → Open Xeltis Platform
      </a>
    </td>
  </tr>

  <!-- Divider -->
  <tr>
    <td style="background:#0f172a;padding:10px 40px;">
      <div style="height:1px;background:linear-gradient(to right,transparent,rgba(234,88,12,0.3),transparent);"></div>
    </td>
  </tr>

  <!-- Feature 1: Sampling Engine -->
  <tr>
    <td style="background:#0f172a;padding:32px 40px;">
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr>
          <td style="vertical-align:top;width:52px;">
            <div style="width:44px;height:44px;background:rgba(234,88,12,0.15);border:1px solid rgba(234,88,12,0.4);border-radius:12px;text-align:center;line-height:44px;font-size:22px;">🔬</div>
          </td>
          <td style="vertical-align:top;padding-left:16px;">
            <div style="color:#f97316;font-size:10px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;margin-bottom:6px;">New Feature</div>
            <h2 style="color:#ffffff;font-size:19px;font-weight:800;margin:0 0 10px;">Scientific Field Sampling Engine</h2>
            <p style="color:#94a3b8;font-size:14px;line-height:1.7;margin:0 0 16px;">
              Every scan now generates <strong style="color:#e2e8f0;">7 scientifically-positioned sampling points</strong> directly on the map — derived from real satellite data, not guesswork.
            </p>
          </td>
        </tr>
      </table>

      <!-- Sampling points grid -->
      <table width="100%" cellpadding="0" cellspacing="0" style="margin-top:8px;">
        <tr>
          <td style="padding:4px;">
            <table width="100%" cellpadding="10" cellspacing="0" style="background:#1e293b;border-radius:10px;">
              <tr>
                <td style="width:28px;text-align:center;vertical-align:top;">
                  <div style="width:22px;height:22px;background:#ef4444;border-radius:50%;color:#fff;font-size:11px;font-weight:900;text-align:center;line-height:22px;">1</div>
                </td>
                <td style="padding-left:10px;vertical-align:top;">
                  <div style="color:#f1f5f9;font-size:13px;font-weight:700;">RC-01 — Peak Anomaly Centroid</div>
                  <div style="color:#64748b;font-size:12px;">Primary rock chip at the highest MCDA-confidence zone</div>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:4px;">
            <table width="100%" cellpadding="10" cellspacing="0" style="background:#1e293b;border-radius:10px;">
              <tr>
                <td style="width:28px;text-align:center;vertical-align:top;">
                  <div style="width:22px;height:22px;background:#f97316;border-radius:50%;color:#fff;font-size:11px;font-weight:900;text-align:center;line-height:22px;">2</div>
                </td>
                <td style="padding-left:10px;vertical-align:top;">
                  <div style="color:#f1f5f9;font-size:13px;font-weight:700;">RC-02 &amp; RC-03 — Along-Strike Extensions</div>
                  <div style="color:#64748b;font-size:12px;">Positioned using Sentinel-1 SAR structural azimuth — tests the lateral continuity of the mineralised corridor</div>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:4px;">
            <table width="100%" cellpadding="10" cellspacing="0" style="background:#1e293b;border-radius:10px;">
              <tr>
                <td style="width:28px;text-align:center;vertical-align:top;">
                  <div style="width:22px;height:22px;background:#22c55e;border-radius:50%;color:#fff;font-size:11px;font-weight:900;text-align:center;line-height:22px;">4</div>
                </td>
                <td style="padding-left:10px;vertical-align:top;">
                  <div style="color:#f1f5f9;font-size:13px;font-weight:700;">SS-01 &amp; SS-02 — Cross-Strike Soil Profile</div>
                  <div style="color:#64748b;font-size:12px;">Perpendicular to structure — constrains zone width and provides footwall background control</div>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:4px;">
            <table width="100%" cellpadding="10" cellspacing="0" style="background:#1e293b;border-radius:10px;">
              <tr>
                <td style="width:28px;text-align:center;vertical-align:top;">
                  <div style="width:22px;height:22px;background:#3b82f6;border-radius:50%;color:#fff;font-size:11px;font-weight:900;text-align:center;line-height:22px;">5</div>
                </td>
                <td style="padding-left:10px;vertical-align:top;">
                  <div style="color:#f1f5f9;font-size:13px;font-weight:700;">SD-01 — Stream Sediment (DEM-Derived)</div>
                  <div style="color:#64748b;font-size:12px;">Downstream direction calculated from SRTM elevation model — captures transported geochemical signal from the full catchment</div>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:4px;">
            <table width="100%" cellpadding="10" cellspacing="0" style="background:#1e293b;border-radius:10px;">
              <tr>
                <td style="width:28px;text-align:center;vertical-align:top;">
                  <div style="width:22px;height:22px;background:#ec4899;border-radius:50%;color:#fff;font-size:11px;font-weight:900;text-align:center;line-height:22px;">7</div>
                </td>
                <td style="padding-left:10px;vertical-align:top;">
                  <div style="color:#f1f5f9;font-size:13px;font-weight:700;">SP-07 — Sentinel-2 Spectral Peak Intercept</div>
                  <div style="color:#64748b;font-size:12px;">Direction of maximum Iron + Silica index gradient — highest probability of finding intact alteration outcrop</div>
                </td>
              </tr>
            </table>
          </td>
        </tr>
      </table>

      <div style="background:rgba(234,88,12,0.08);border:1px solid rgba(234,88,12,0.25);border-radius:10px;padding:14px 16px;margin-top:12px;">
        <p style="color:#fed7aa;font-size:13px;line-height:1.6;margin:0;">
          <strong style="color:#f97316;">Click any pin</strong> to see the full field dossier: AI-written scientific rationale, field observation guide, assay element suite (Au, As, Sb, Bi, Te...), lab method, sample depth &amp; mass, QA/QC protocol, and the specific sampling risk for that point.
        </p>
      </div>
    </td>
  </tr>

  <!-- Divider -->
  <tr>
    <td style="background:#0f172a;padding:0 40px;">
      <div style="height:1px;background:linear-gradient(to right,transparent,rgba(59,130,246,0.3),transparent);"></div>
    </td>
  </tr>

  <!-- Feature 2: NI 43-101 -->
  <tr>
    <td style="background:#0f172a;padding:32px 40px;">
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr>
          <td style="vertical-align:top;width:52px;">
            <div style="width:44px;height:44px;background:rgba(59,130,246,0.15);border:1px solid rgba(59,130,246,0.4);border-radius:12px;text-align:center;line-height:44px;font-size:22px;">📋</div>
          </td>
          <td style="vertical-align:top;padding-left:16px;">
            <div style="color:#3b82f6;font-size:10px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;margin-bottom:6px;">Improved</div>
            <h2 style="color:#ffffff;font-size:19px;font-weight:800;margin:0 0 10px;">Pre-Drill Technical Assessment Report</h2>
            <p style="color:#94a3b8;font-size:14px;line-height:1.7;margin:0;">
              The NI 43-101 aligned report engine has been fully rebuilt. The <strong style="color:#e2e8f0;">Evidence Convergence Index (ECI)</strong> now correctly reflects your actual scan data — Iron oxide index, silica proxy, and structural complexity all feed directly into the score.
            </p>
          </td>
        </tr>
      </table>

      <table width="100%" cellpadding="0" cellspacing="0" style="margin-top:20px;">
        <tr>
          <td width="49%" style="vertical-align:top;padding-right:8px;">
            <div style="background:#1e293b;border-radius:10px;padding:14px;">
              <div style="color:#ef4444;font-size:10px;font-weight:700;text-transform:uppercase;margin-bottom:6px;">Before</div>
              <div style="color:#94a3b8;font-size:13px;line-height:1.6;">ECI = 2.4 / 5.0<br>Iron = 0.0000<br>Silica = 0.0000<br>"LOW PRIORITY"<br><em>...yet recommended drilling</em></div>
            </div>
          </td>
          <td width="2%" style="text-align:center;vertical-align:middle;">
            <span style="color:#475569;font-size:18px;">→</span>
          </td>
          <td width="49%" style="vertical-align:top;padding-left:8px;">
            <div style="background:#1e293b;border:1px solid rgba(34,197,94,0.3);border-radius:10px;padding:14px;">
              <div style="color:#22c55e;font-size:10px;font-weight:700;text-transform:uppercase;margin-bottom:6px;">After</div>
              <div style="color:#e2e8f0;font-size:13px;line-height:1.6;font-weight:600;">ECI = 4.2 / 5.0<br>Iron = 1.2345<br>Silica = 0.8765<br><span style="color:#22c55e;">"HIGH PRIORITY — DRILL"</span><br><em>Consistent with 94% confidence</em></div>
            </div>
          </td>
        </tr>
      </table>

      <table width="100%" cellpadding="0" cellspacing="0" style="margin-top:12px;">
        <tr>
          <td width="50%" style="padding-right:6px;">
            <div style="background:#1e293b;border-radius:8px;padding:12px 14px;">
              <div style="color:#22c55e;font-size:18px;margin-bottom:4px;">✓</div>
              <div style="color:#e2e8f0;font-size:13px;font-weight:600;">Pre-computed drill hole coordinates</div>
              <div style="color:#64748b;font-size:11px;">No more "6.3699+0.0012" — real decimal GPS values</div>
            </div>
          </td>
          <td width="50%" style="padding-left:6px;">
            <div style="background:#1e293b;border-radius:8px;padding:12px 14px;">
              <div style="color:#22c55e;font-size:18px;margin-bottom:4px;">✓</div>
              <div style="color:#e2e8f0;font-size:13px;font-weight:600;">Correct report branding</div>
              <div style="color:#64748b;font-size:11px;">"Pre-Drill Technical Assessment (Xeltis Standard)" — not falsely claiming NI 43-101 compliance</div>
            </div>
          </td>
        </tr>
      </table>
    </td>
  </tr>

  <!-- CTA -->
  <tr>
    <td style="background:linear-gradient(135deg,#1a0a00,#0f172a);padding:40px;text-align:center;border-top:1px solid rgba(234,88,12,0.3);">
      <h3 style="color:#ffffff;font-size:20px;font-weight:800;margin:0 0 10px;">Ready to explore your next target?</h3>
      <p style="color:#94a3b8;font-size:14px;margin:0 0 24px;line-height:1.6;">Enter your coordinates, select your mineral, run the scan.<br>Your 7-point field sampling plan will be on the map in under 60 seconds.</p>
      <a href="https://xeltis-frontend-382117221028.us-central1.run.app"
         style="display:inline-block;background:linear-gradient(135deg,#ea580c,#f97316);color:#ffffff;font-weight:800;font-size:16px;text-decoration:none;padding:16px 44px;border-radius:50px;letter-spacing:0.03em;box-shadow:0 4px 32px rgba(234,88,12,0.5);">
        Launch Xeltis →
      </a>
      <p style="color:#475569;font-size:12px;margin:24px 0 0;">
        Questions or field observations to share?<br>
        Reply to this email or reach us at <a href="mailto:sapiens@xeltis.org" style="color:#f97316;text-decoration:none;">sapiens@xeltis.org</a>
      </p>
    </td>
  </tr>

  <!-- Footer -->
  <tr>
    <td style="background:#060609;border-radius:0 0 16px 16px;padding:24px 40px;text-align:center;border-top:1px solid #1e293b;">
      <p style="color:#334155;font-size:11px;margin:0 0 6px;letter-spacing:0.05em;">
        XELTIS INTELLIGENCE S.A.S. · AI Mineral Exploration Platform
      </p>
      <p style="color:#1e293b;font-size:11px;margin:0;">
        You received this because you have an active Xeltis account.<br>
        <a href="mailto:sapiens@xeltis.org?subject=Unsubscribe" style="color:#334155;text-decoration:underline;">Unsubscribe</a>
      </p>
    </td>
  </tr>

</table>
</td></tr>
</table>
</body>
</html>
"""

PLAIN = """XELTIS INTELLIGENCE — Platform Update

We've shipped two major upgrades.

1. SCIENTIFIC FIELD SAMPLING ENGINE
Every scan now generates 7 scientifically-positioned sampling points on the map:
• RC-01: Peak anomaly centroid (rock chip)
• RC-02/03: Along-strike extensions (Sentinel-1 SAR azimuth)
• SS-01/02: Cross-strike soil profile (constrains zone width)
• SD-01: Stream sediment (DEM drainage direction)
• SP-07: Sentinel-2 spectral peak intercept

Click each pin for: AI rationale, field notes, assay element suite, lab method, QA/QC protocol.

2. PRE-DRILL TECHNICAL ASSESSMENT REPORT REBUILT
• ECI now correctly reads Iron/Silica/Structure from scan data
• Drill hole coordinates are pre-computed real GPS values
• Report branding corrected to "Xeltis Standard" (not falsely NI 43-101 compliant)

Launch the platform: https://xeltis-frontend-382117221028.us-central1.run.app

Questions: sapiens@xeltis.org

— Sapiens Ndatabaye, Xeltis Intelligence
"""

def send_emails(sender_email, sender_password, smtp_host="smtp.gmail.com", smtp_port=587):
    print(f"\nConnecting to {smtp_host}:{smtp_port}...")
    try:
        server = smtplib.SMTP(smtp_host, smtp_port)
        server.ehlo()
        server.starttls()
        server.login(sender_email, sender_password)
        print(f"✅ Logged in as {sender_email}\n")
    except Exception as e:
        print(f"❌ SMTP connection failed: {e}")
        sys.exit(1)

    success, failed = [], []
    for recipient in RECIPIENTS:
        try:
            msg = MIMEMultipart('alternative')
            msg['Subject'] = "🔬 Xeltis Update — Scientific Sampling Engine + Improved Reports"
            msg['From']    = f"Sapiens Ndatabaye — Xeltis Intelligence <{sender_email}>"
            msg['To']      = recipient
            msg.attach(MIMEText(PLAIN, 'plain'))
            msg.attach(MIMEText(HTML,  'html'))
            server.sendmail(sender_email, recipient, msg.as_string())
            success.append(recipient)
            print(f"  ✅ Sent → {recipient}")
        except Exception as e:
            failed.append(recipient)
            print(f"  ❌ Failed → {recipient}: {e}")

    server.quit()
    print(f"\n{'─'*50}")
    print(f"  Sent:   {len(success)}/{len(RECIPIENTS)}")
    if failed:
        print(f"  Failed: {', '.join(failed)}")
    print(f"{'─'*50}\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sender",   required=True, help="Your Gmail address")
    parser.add_argument("--password", required=True, help="Gmail App Password (16 chars, no spaces)")
    parser.add_argument("--host",     default="smtp.gmail.com")
    parser.add_argument("--port",     default=587, type=int)
    args = parser.parse_args()
    send_emails(args.sender, args.password, args.host, args.port)
