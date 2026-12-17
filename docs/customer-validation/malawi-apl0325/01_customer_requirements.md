# Customer Requirements — Yami Gemstone Lab & Export Incorporation

**Document:** 01_customer_requirements.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Customer:** Yami Gemstone Lab & Export Incorporation  
**Date:** 2026-12-17  
**Status:** ACTIVE

---

## 1. Customer Profile

| Field | Value |
|---|---|
| Company | Yami Gemstone Lab & Export Incorporation |
| Project | Makanjira–Mirango, Mangochi District, Malawi |
| Application Reference | APL0325 |
| Reported Area | 258.73 km² |
| Commercial Stage | Investor engagement / exploration initiation |
| Platform Registration | Confirmed (account exists on app.xeltis.org) |

---

## 2. Commodities of Interest

| Commodity | Customer-Reported Basis | NOVA7 Capability Tier |
|---|---|---|
| Gold | Historical indications | TIER 1 — Validated model |
| Diamonds | Reported kimberlites | TIER 3 — Geological suitability |
| Heavy Mineral Sands | Nearby Mawei occurrence | TIER 3 — Geological suitability |
| Ruby | Customer-reported | TIER 4 — Contextual intelligence |
| Sapphire | Customer-reported | TIER 4 — Contextual intelligence |
| Aquamarine | Customer-reported | TIER 4 — Contextual intelligence |
| Tourmaline | Customer-reported | TIER 4 — Contextual intelligence |
| Petroleum | Customer-reported potential | TIER 5 — UNSUPPORTED |

---

## 3. Additional Geological Information (Customer-Reported)

All items below are CUSTOMER_REPORTED_INFORMATION and have not been independently verified by NOVA7.

- Reported kimberlite occurrences within or near the concession.
- Nearby Mawei heavy mineral sands project (documented in public literature — see §6).
- Historical gold indications in the area.
- Potential for petroleum resources (noted as interest, not evidence).
- Interest in full geological assessment of the 258.73 km² concession.

---

## 4. Customer Questions and NOVA7 Responses

### Q1: How can they use XELTIS for their exploration project?

**Answer:** The customer can use the NOVA7 SmartGrid scan to screen their concession for spectral and terrain anomalies associated with gold, diamonds, and heavy mineral sands. The workflow:
1. Register and activate the 14-day free trial (3 scans included).
2. Enter the concession center coordinates or upload the polygon boundary (GeoJSON/KML).
3. Select commodities from the supported list.
4. Run the scan and receive a geological intelligence report within 60 seconds (single point) or longer for the full 258 km² (see Q2).
5. Download reports, maps, and GIS files.

### Q2: Can XELTIS analyze a concession exceeding 250 km²?

**Answer:** Yes, with the new Concession Processor (`concession_processor.py`). The concession is divided into ~10 km² tiles and analyzed at appropriate GEE resolution. For 258.73 km²:
- Regional screening: ~26 tiles, ~100 m resolution, estimated 6–13 minutes.
- Exploration intelligence: ~26 tiles, ~30 m resolution, estimated 20–40 minutes.
- **Important:** This requires a paid subscription (polygon_large scan type). The free trial 3 scans are for single-point screening only.

### Q3: Can the platform process the entire 258.73 km² project area?

**Answer:** Yes, with tiling. The concession processor handles polygons up to 1,000+ km² by dividing them into tiles. The APL0325 boundary (once verified from official Malawi cadastre) can be uploaded as GeoJSON or KML.

### Q4: How can they activate and use the 14-day free trial?

**Answer:** Trial activates automatically on first scan. The customer's account is registered. Trial provides:
- 14 calendar days from first scan
- 3 total scans (single-point, any commodity)
- Full report generation included
- GIS export included
The 258 km² full-concession analysis is NOT included in the free trial — it requires a polygon scan credit.

### Q5: What geological and mineral intelligence can XELTIS provide for their commodities?

**Answer:** See the commodity capability matrix (document 05). In summary:
- **Gold:** Full spectral + ML + terrain prospectivity analysis. Applicable to Malawi metamorphic/greenstone setting.
- **Diamonds:** Geological suitability based on kimberlite proxy indicators (mafic TIR, circular TPI anomalies, structural lineaments). Cannot directly detect diamonds or confirm kimberlite. Field geophysics essential.
- **Heavy Mineral Sands:** Sedimentary environment suitability via terrain and drainage analysis. Mawei context retrieved from public data.
- **Ruby/Sapphire/Aquamarine/Tourmaline:** Geological context only — metamorphic host rock mapping, pegmatite proximity. No direct gemstone detection from satellite.
- **Petroleum:** NOT SUPPORTED. NOVA7 cannot assess subsurface petroleum. Historical basin context (Lake Malawi Rift) is available from BGS/USGS references only.

### Q6: Can the results support investor discussions?

**Answer:** Yes, with appropriate labelling. NOVA7 results are classified E0 (satellite remote sensing only) and can be used as:
- Pre-investment screening documentation
- Evidence of systematic exploration approach
- Regional geological context maps
- Comparable project benchmarking

NOVA7 outputs must NOT be presented as:
- Mineral resources or reserves (require Qualified Person and field data under JORC/NI 43-101)
- Confirmed kimberlite occurrence
- Diamond or gemstone deposit confirmation

The investor presentation template (document 25) distinguishes geological prospectivity from investment projections.

### Q7: What additional data and exploration collaboration can XELTIS provide?

**Answer:** Available:
- Full 258 km² concession analysis after polygon submission
- Multi-commodity integrated prospectivity map
- Exploration target register (ranked priority zones)
- Recommended field verification program (staged)
- Comparison with Malawi documented mineral occurrences (BGS, USGS MRDS)
- Infrastructure and environmental assessment
- XELTIS STANDARD 90-chapter assessment template

Not currently available:
- IP/EM survey interpretation (would require customer data upload)
- Typhoon-type dataset access (proprietary — requires direct licensing)
- Drilling or laboratory services

---

## 5. Customer Acceptance Criteria

| Test | Requirement | Current Status |
|---|---|---|
| A04 | Ordinary customer can create and access the project | ✅ Account registered |
| A05 | Trial workflow verified | ⚠️ user_trials table needs migration |
| A06 | Commodity capabilities classified | ✅ Registry built |
| A07 | Unsupported commodities identified | ✅ Petroleum = TIER 5 |
| A02 | Full concession processed | ⚠️ Concession processor built; APL0325 polygon pending |
| A01 | Official geometry verified | ❌ BLOCKER: APL0325 official polygon not publicly accessible |

---

## 6. Information Required from Customer

| Item | Why Needed |
|---|---|
| Official APL0325 polygon (GeoJSON or KML) | Cannot perform full concession analysis without verified boundary |
| Coordinate reference system of their polygon data | For accurate area calculation |
| Any available historical survey reports for the area | Would improve context intelligence |
| Contact with Malawi Mines Department for cadastre verification | To confirm application status and official area |
