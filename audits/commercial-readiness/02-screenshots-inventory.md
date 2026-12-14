# XELTIS — Screenshots Inventory
**Audit Date:** 2026-12-14 | **Source:** xeltis-web/tests/e2e/screenshots/

---

## Existing Screenshots (Playwright E2E captures)

| File | Interface | Viewport |
|---|---|---|
| 01-home.png | Home page (login redirect) | Desktop |
| 02-login.png | Login page | Desktop |
| 03-register.png | Registration page | Desktop |
| 04-pricing.png | Pricing page | Desktop |
| 05-marketplace.png | Marketplace browse | Desktop |
| 06-survey.png | Public survey form | Desktop |
| 10-map.png | SmartGridMap (authenticated) | Desktop |
| 11-dashboard.png | Dashboard analytics | Desktop |
| 12-jorc.png | JORC report generator | Desktop |
| 13-field.png | Field Intelligence | Desktop |
| 14-twin.png | Digital Twin 3D | Desktop |
| 15-chain.png | Evidence Chain | Desktop |
| 16-devices.png | Device Dashboard | Desktop |
| 17-projects.png | Mining Projects | Desktop |
| 18-carbon.png | Carbon Report | Desktop |
| 19-defense.png | Defense engine | Desktop |
| 20-stockpile.png | Stockpile Monitoring | Desktop |
| 21-agriculture.png | Agriculture intelligence | Desktop |
| 22-training.png | Training / LMS | Desktop |
| 50-mobile-home.png | Home (login redirect) | Mobile |
| 51-mobile-map.png | SmartGridMap | Mobile |
| 52-mobile-pricing.png | Pricing page | Mobile |

**Total captured:** 22 screenshots (19 desktop + 3 mobile)

---

## Coverage Gaps

### Missing Desktop Screenshots
| Interface | Route | Priority |
|---|---|---|
| XeltisAI chat | (unrouted) | P1 |
| GeoAI map+chat | (unrouted) | P1 |
| NI 43-101 report | /map → modal | P0 |
| XELTIS STANDARD report | /xeltis-standard | P0 |
| Scan result with ML score | /map (post-scan) | P0 |
| Community forum | /community | P2 |
| Settings | /settings | P2 |
| Investment portal | /investment | P1 (shows simulated data) |
| Deals RFQ form | /deals | P1 |
| Operations | /operations | P2 |
| Disaster | /disaster | P2 |
| CUAS | /cuas | P2 |
| Earth Intel | /earth-intel | P2 |
| Real Estate | /real-estate | P2 |
| Land Intel | /land-intel | P2 |
| Rock Scanner | /rock-scanner | P2 |
| Marketplace listing detail | /marketplace/:id | P1 |
| Order tracking | /marketplace/order/:id | P2 |
| Pitch Deck | /pitch-deck | P2 |
| Profile | /profile | P2 |

### Missing Mobile/Tablet Screenshots
| Interface | Priority |
|---|---|
| SmartGridMap analysis (active scan result) | P0 |
| JORC report on mobile | P0 |
| NI 43-101 on mobile | P0 |
| Registration form on mobile (4 sections) | P1 |
| Field Intelligence on mobile | P1 |
| Dashboard on mobile | P1 |
| Deals on mobile | P2 |
| Evidence Chain on mobile | P2 |
| Pricing on tablet (768px) | P2 |

### Missing Tablet Screenshots (768px viewport)
All interfaces — no tablet screenshots captured.

---

## Screenshot Quality Notes

Screenshots are static Playwright captures — they confirm page loading but not interactive functionality. For a complete commercial readiness audit, the following additional evidence is needed:

1. **Scan completion screenshot** — SmartGridMap showing actual spectral results with numeric values
2. **JORC PDF preview** — Rendered report output showing AI-generated sections
3. **ML prospectivity score** — Post-scan result showing ML_Prospectivity_Score field
4. **Evidence chain hash block** — EvidenceChain.jsx showing real hash entries
5. **Digital Twin with real data** — DigitalTwin3D loaded with actual ore block model (not demo)
6. **Mobile scan result** — Complete scan workflow on mobile viewport

---

## Notes on Screenshot Gaps for Audit

Screenshots 14-twin.png and 16-devices.png show page loads but cannot confirm whether:
- Digital Twin shows real project data or demo scene
- Device Dashboard shows connected hardware or placeholder adapter cards

Screenshots 19-defense.png confirms the defense page loads but cannot confirm the quality of AI-generated defense reports.

The `/map` screenshot (10-map.png) was captured before a scan was performed — it shows the empty map interface. A post-scan screenshot showing actual spectral indices would be more informative.
