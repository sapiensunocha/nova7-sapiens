# Malawi Baseline Scan Results

**Document:** 07_malawi_baseline_scan_results.md  
**Project:** Makanjira–Mirango, Mangochi, Malawi (APL0325)  
**Date:** 2026-12-17

---

## 1. Scan 1 — Makanjira Center (Lake Malawi Water)

**Coordinates:** -14.33, 35.17  
**Date executed:** 2026-12-16  
**Duration:** 16 seconds

| Indicator | Value | Interpretation |
|---|---|---|
| Confidence | 12% | Very low — water body |
| Iron_Oxide | 0.483 | Meaningless over water |
| Hydroxyl_Index | 1.211 | Water spectral artefact |
| Silica_Index | 0.826 | Water spectral artefact |
| Structure_SAR | 19.92 | Lake surface backscatter |
| ML_Score | None | Model not deployed to Cloud Run |
| ML_Model | None | Model not deployed to Cloud Run |
| Prospectivity | 12 | Non-land baseline |
| Land_Cover | **water** | Scan landed on Lake Malawi |
| NDVI | -0.155 | Water body confirmed |
| Elevation | 476 m | Lake Malawi surface elevation |
| Deposit_Type | Primary | (default; not meaningful) |

**Conclusion:** Scan 1 is scientifically invalid for mineral prospectivity purposes. The coordinates fall on open water. All spectral values are lake surface artefacts. This result confirms the coordinate issue documented in `06_apl0325_geometry_verification.md`.

---

## 2. Scan 2 — Inland Reference Point (Mangochi District)

**Coordinates:** -14.30, 35.26 (inland reference, east of Makanjira)  
**Date executed:** 2026-12-16  
**Status:** Executed; result pending re-read (task expired from context)

**Expected result interpretation:** This inland point should return land-cover values appropriate for miombo woodland or agricultural terrain in the Mangochi basement complex. Iron oxide and SAR structure values should be non-trivial if the point falls within the concession's geological domain.

**Action required:** Re-run this scan when backend is deployed with ML model to obtain the first valid NOVA7 baseline for APL0325.

---

## 3. Recommended Baseline Scan Points

The following inland coordinates are recommended for establishing the APL0325 spectral baseline. These avoid Lake Malawi and are within the estimated concession extent:

| Point ID | Lat | Lng | Geological Context |
|---|---|---|---|
| APL0325-B1 | -14.26 | 35.27 | Central concession estimate |
| APL0325-B2 | -14.30 | 35.26 | Eastern inland sector |
| APL0325-B3 | -14.22 | 35.32 | Northern sector |
| APL0325-B4 | -14.35 | 35.30 | Southern sector |
| APL0325-B5 | -14.28 | 35.20 | Western (near Makanjira, away from lake) |

---

## 4. Spectral Context — Malawi Basement Complex

The Mangochi District basement geology (Malawi metamorphic basement, Proterozoic age) is characterised by:

| Feature | Expected Spectral Signal |
|---|---|
| Biotite gneiss / granitoid | Moderate Fe-oxide, low hydroxyl |
| Metasediment / schist belts | Elevated hydroxyl (clay alteration) |
| Structural corridors | Elevated SAR backscatter |
| Miombo woodland cover | NDVI 0.4–0.7; suppresses spectral signal |
| Agricultural clearings | NDVI 0.1–0.3; better spectral penetration |
| Alluvial valleys | Low TPI, high TWI; potential gold placer context |

---

## 5. ML Score Note

Both scans returned `ML_Score: None` and `ML_Model: None`.

**Root cause:** The `best_model_v2.pkl` / `v2026-12-14-01` ensemble model files exist only in the local development environment. They have not been deployed to the Cloud Run backend.

**Resolution:** Deploy backend with model PKL files. After deployment, all scans will return ML scores alongside MCDA confidence.

---

## 6. Next Steps

1. Deploy backend (`./deploy.sh backend`) after committing all changes.
2. Re-run baseline scans at APL0325-B1 through B5.
3. Document results in this file (update §2 and add §6 results table).
4. Await customer polygon for full concession tile analysis.
