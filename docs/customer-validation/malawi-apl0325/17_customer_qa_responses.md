# Customer Q&A Response Record

**Document:** 17_customer_qa_responses.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Customer:** Yami Gemstone Lab & Export Incorporation  
**Date:** 2026-12-17

---

## Q1: How can they use XELTIS for their exploration project?

**Answer:**

The customer activates the platform at app.xeltis.org. Their account is already registered. Workflow:

1. Log in and open **SmartGridMap**
2. Click "New Scan" and enter coordinates for a known inland point within the concession (e.g., -14.26, 35.27 for the central area)
3. Select commodities: Gold, Diamonds, Heavy Mineral Sands
4. Click "Analyze" — results return within 60 seconds
5. Download the report (PDF) or export GIS data

For the full 258 km² concession:
1. Upload the official APL0325 polygon (GeoJSON or KML format)
2. Select "Concession Analysis" and analysis level (Regional or Exploration)
3. Processing takes 20–40 minutes
4. Download the full concession report with exploration target map

---

## Q2: Can XELTIS analyze a concession exceeding 250 km²?

**Answer:**

Yes. The XELTIS Concession Processor divides large areas into ~10 km² tiles. For 258.73 km²:

| Level | Resolution | Tiles | Duration |
|---|---|---|---|
| Regional Screening | 100 m | ~26 | 6–13 minutes |
| Exploration Intelligence | 30 m | ~26 | 20–40 minutes |

**Important:** Full concession analysis requires:
1. Upload of the official APL0325 polygon boundary
2. A paid polygon scan credit (not included in the 14-day free trial)

The free trial covers 3 single-point scans. We recommend using 2–3 of these on representative inland points first to understand the spectral character of the area before purchasing the full concession analysis.

---

## Q3: Can the platform process the entire 258.73 km² project area?

**Answer:** Yes, confirmed. See Q2.

**Additional detail:** The concession processor can handle polygons up to 1,000+ km². The APL0325 boundary should be uploaded as GeoJSON. The polygon should be in WGS84 (EPSG:4326) coordinate reference system — this is the default for GeoJSON from most GIS tools (QGIS, ArcGIS, Google Earth Pro).

---

## Q4: How can they activate and use the 14-day free trial?

**Answer:**

The 14-day trial activates automatically on your first scan. No action required other than:
1. Log in at app.xeltis.org (account already registered)
2. Navigate to SmartGridMap
3. Run your first scan

The trial includes:
- 14 calendar days from first scan
- 3 single-point scans total
- Full report generation and PDF download for each scan
- GIS data export

**Note:** The trial status bar in SmartGridMap shows remaining days and scans. When the trial expires or scans are used, an upgrade prompt will appear.

---

## Q5: What geological and mineral intelligence can XELTIS provide?

**Answer:** See `05_commodity_capability_matrix.md` for the complete matrix.

Summary for APL0325:

**Gold (Tier 1):** Full spectral + ML + terrain prospectivity analysis. The model was trained on global gold deposits including African greenstone belt settings analogous to Malawi's basement complex.

**Diamonds (Tier 3):** Geological suitability based on kimberlite proxy indicators — circular topographic anomalies (TPI), mafic SAR backscatter, structural lineament intersections. We cannot directly detect diamonds or confirm kimberlite. Field geophysics (magnetic survey, gravity) is essential to follow up any positive indication.

**Heavy Mineral Sands (Tier 3):** Sedimentary environment suitability via terrain and drainage analysis. The Mawei HMS project (documented in public literature) is retrieved as a contextual reference.

**Ruby, Sapphire, Aquamarine, Tourmaline (Tier 4):** Geological context only. We can map metamorphic host rock types and pegmatite proximity from satellite, but cannot detect gemstones directly. No satellite sensor has the spectral resolution to detect individual gemstone minerals.

**Petroleum (Tier 5 — NOT SUPPORTED):** NOVA7 cannot assess subsurface petroleum resources. The Lake Malawi Rift basin has documented petroleum potential (BGS, Total historical surveys) but this requires seismic data interpretation, which is outside our platform scope.

---

## Q6: Can the results support investor discussions?

**Answer:**

Yes, with correct framing. NOVA7 outputs are classified E0 (satellite remote sensing). They support:
- Pre-investment screening documentation
- Evidence of systematic, technology-assisted exploration approach
- Regional geological context maps
- Comparable project benchmarking

They must NOT be presented as:
- Confirmed mineral resources or reserves (require QP + field data under JORC/NI 43-101)
- Confirmed kimberlite occurrence
- Diamond or gemstone deposit confirmation

**Recommended approach for investor presentations:**
1. Present NOVA7 results as "Phase 0 Remote Sensing Intelligence"
2. Label all maps with "E0 — Satellite Remote Sensing Only"
3. Present a phased exploration plan (Phase 0 → Phase 1 geochemistry → Phase 2 geophysics)
4. Use the XELTIS STANDARD investor template (document 25) which includes pre-drafted disclaimers

---

## Q7: What additional data and exploration collaboration can XELTIS provide?

**Available immediately after polygon submission:**
- Full 258 km² concession analysis
- Multi-commodity integrated prospectivity map
- Exploration target register (ranked priority zones P1–P5)
- Recommended field verification program (staged phases)
- Comparison with Malawi documented mineral occurrences (BGS, USGS MRDS)
- Infrastructure and environmental assessment
- XELTIS STANDARD 90-chapter assessment template

**Not currently available:**
- IP/EM/magnetic survey interpretation (requires customer data upload)
- Seismic data interpretation (petroleum — outside scope)
- Drilling or laboratory services
- Qualified Person (QP) certified reports

---

## Action Items for Customer

| Action | Owner | Priority |
|---|---|---|
| Provide official APL0325 polygon (GeoJSON or KML) | Yami Gemstone Lab | URGENT |
| Confirm coordinate reference system of polygon file | Yami | High |
| Share any available historical survey reports | Yami | Medium |
| Contact Malawi Mines Department for cadastral verification | Yami | Medium |
| Activate trial and run first scan | Yami | High |
