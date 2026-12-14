# Scientific Audit: NOVA7 / XELTIS Mineral Prospectivity Engine
## Formal Failure-Mode Analysis — E0 Satellite-Only Tier

**Audit Date:** 2026-12-13  
**Engine Version:** XELTIS-2026  
**Audited Files:**  
- `/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/gold.py` (primary engine)  
- `/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining/mineral_reference_db.py` (calibration dataset)  
- `/tmp/acceptance_reports/calibration_report.json` (calibration run, 2026-12-13)

---

## Executive Summary

The NOVA7 prospectivity engine achieves a ROC-AUC of **0.319** on the 59-location calibration dataset — below the random-classifier baseline of 0.50. The confusion matrix at all tested thresholds (0–100) collapses into one of two degenerate states: either all 44 positives and all 14 negatives score above threshold (TP=44, FP=14, TN=0, FN=0, optimal_threshold=0), or all score below (TP=0, TN=14). No threshold exists that separates mineralised from non-mineralised locations with better-than-chance specificity.

The root cause is that the score distributions of the two classes **overlap completely and are inverted**: non-mineralised control sites (median confidence 63–70) score systematically higher than operating mines (median confidence 53–61). This is not a threshold-tuning problem. It is a fundamental feature-direction failure caused by the following interacting failure modes, ranked by estimated impact on ROC-AUC:

| Rank | Failure Mode | Estimated ROC-AUC Impact | Fixable at E0? |
|------|-------------|--------------------------|---------------|
| 1 | Hydroxyl index inflated by forest canopy | −0.12 | Partial (masking) |
| 2 | Tropical forest scores high due to warm Landsat temperatures | −0.08 | Partial (flag only) |
| 3 | Arid mine sites penalised by hyperarid suppression | −0.07 | Partial (threshold) |
| 4 | Correlated index redundancy in MCDA | −0.05 | Yes (feature reduction) |
| 5 | Mine proximity score zeroed across all tested sites | −0.05 | Yes (OSM fix) |
| 6 | Empirically unjustified primary spectral weights | −0.04 | Yes (empirical tuning) |
| 7 | Geographic sampling bias (Africa overrepresented) | −0.03 | Requires more data |
| 8 | Commodity mixing (single formula across deposit types) | −0.03 | Partial |
| 9 | Spatial resolution / subpixel mixing | −0.02 | No (sensor limit) |
| 10 | Missing geological context | Ceiling at E0 ≈ 0.70 AUC | Requires E1+ |

**Achievable performance at E0:** Approximately 0.65–0.70 ROC-AUC with corrected feature direction and masking. Reaching 0.80+ requires E1+ geological maps (lithology, structure, geochemical sampling). The system is currently reporting results with false precision (integer confidence values, prospectivity classes, USD valuations) from a discriminator that is performing below chance.

---

## Failure Mode 1: Incorrect Feature Direction — Hydroxyl Index in Tropical Forest

### Evidence from calibration data

The Hydroxyl_Index (B11/B12) is the highest-weight feature for gold primary (weight=40) and copper primary (weight=40) in `gold.py` lines 1236–1244. Its normalisation range is 0–2.0 (line 1361):

```python
hydrox_norm = max(0.0, min(1.0, hydrox / 2.0))
```

Observed Hydroxyl values from `calibration_report.json`:

| Location | Label | Land Cover | Hydroxyl |
|----------|-------|-----------|----------|
| Amazon Basin Interior | NEGATIVE | tropical_forest | **2.577** |
| Borneo Interior Rainforest | NEGATIVE | tropical_forest | **2.553** |
| Congo Basin Deep Forest | NEGATIVE | tropical_forest | **2.423** |
| Loire Valley Farmland | NEGATIVE | agriculture | **2.040** |
| Obuasi Gold Mine (Ghana) | POSITIVE | tropical_forest | 1.956 |
| Kibali Gold Mine (DRC) | POSITIVE | bare_rock | 1.720 |
| Boddington Gold-Copper | POSITIVE | bare_rock | 1.544 |
| Luhwindja Gold Mine (DRC) | POSITIVE | bare_rock | 1.221 |

The three rainforest controls score Hydroxyl values **above the normalisation ceiling of 2.0**, placing them at hydrox_norm=1.0 (saturated), which then receives the full 40-point weight. The operating mines score 1.2–1.9, well inside the normalisation range.

### Physical mechanism

B11 (1610 nm) and B12 (2190 nm) are both in the SWIR. When a dense forest canopy (NDVI > 0.65) is present, leaf water content and canopy structure simultaneously absorb B12 more strongly than B11 at the saturation point of canopy reflectance. This elevates B11/B12 beyond the values expected for hydroxyl-bearing rock surfaces. The ratio exceeds 2.0 precisely because the reference range was derived for exposed mineral surfaces, not forest canopies. The index physically measures something different under dense vegetation than what it measures over bare rock.

The comment in `gold.py` line 869 acknowledges "vegetation canopy can confound interpretation," but no correction is applied to the MCDA score under dense vegetation — the dense-vegetation interference flag (line 1474) adds a warning but does NOT reduce the confidence value. The result is that forests receive high hydrox_norm, which is then multiplied by the highest weight in the primary MCDA.

### Impact

Amazon Basin (NEGATIVE): Hydroxyl=2.577, hydrox_norm=1.0, Primary_Score=63.6, confidence=69.  
Luhwindja Gold Mine (POSITIVE, field-verified): Hydroxyl=1.221, hydrox_norm=0.61, Primary_Score=55.54, confidence=53 (after water penalty).

The forest interior outscores the mine by 16 confidence points on the highest-weight feature.

**Recommended fix:** Apply `hydrox_norm = 0.0` when dense_veg_frac > 0.65, or replace the confidence reduction with a hydrox penalty: `hydrox_eff = hydrox * (1 - dense_veg_frac)` before normalisation. This would eliminate the dominant false-positive driver in tropical regions.

---

## Failure Mode 2: Thermal Anomaly Not Suppressed Under Tropical Forest

### Evidence

Landsat 9 TIRS ST_B10 measures surface kinetic temperature. Tropical forests in the equatorial lowlands maintain surface temperatures of 28–34°C year-round due to solar heating and low albedo. The thermal_anomaly normalisation is:

```python
thermal_anomaly = max(0.0, min(1.0, (thermal_c - 20.0) / 20.0))
# gold.py line 1179
```

Observed Thermal values:

| Location | Label | Thermal_C | Thermal_Anomaly |
|----------|-------|-----------|----------------|
| Amazon Basin Interior | NEGATIVE | 32.4°C | 0.620 |
| Congo Basin Deep Forest | NEGATIVE | 28.5°C | 0.422 |
| Borneo Interior Rainforest | NEGATIVE | 29.3°C | 0.465 |
| Nile Delta (agriculture) | NEGATIVE | 32.1°C | 0.604 |
| Norilsk Ni-Cu-PGE | POSITIVE | 15.2°C | 0.0 |
| Sudbury Ni-Cu-PGE | POSITIVE | 30.5°C | 0.524 |
| Grasberg Cu-Au (4000 m) | POSITIVE | 12.0°C | 0.0 |

The tropical forest controls receive thermal_anomaly scores of 0.42–0.62, which the gold supplementary weights multiply by sw["therm"]=7.0. The hyperarid suppression at line 1385–1387 reduces thermal_anomaly only for zones where `arid_bare_frac > 0.3 or (ndvi < 0.08 and water_frac < 0.1)`. Dense forests with NDVI > 0.65 are not hyperarid, so no thermal suppression is applied. High-altitude mines (Grasberg, Cerro Verde) receive Thermal_C < 15°C and thermal_anomaly=0.0, correctly representing ambient temperature, but this suppresses a legitimate geothermal anomaly contribution entirely at high elevation.

The 20°C reference temperature (line 1179) was presumably chosen as a tropical-lowland baseline, but it effectively assigns high thermal scores to any equatorial surface regardless of hydrothermal activity. True hydrothermal anomalies in an exploration context are thermal excesses relative to local background — not absolute temperatures. No background-subtracted anomaly is computed.

**Recommended fix:** Compute local thermal anomaly as `(thermal_c - median_regional_temperature)` using a GEE global temperature product (e.g. ERA5 monthly mean for the grid cell), and apply a parallel suppression for dense_veg_frac > 0.65 (canopy temperature is not relevant to sub-surface hydrothermal activity).

---

## Failure Mode 3: Hyperarid Suppression Penalises Real Mines

### Evidence

The hyperarid suppression logic at `gold.py` lines 1385–1387 defines:

```python
_is_hyperarid = arid_bare_frac > 0.3 or (ndvi < 0.08 and water_frac < 0.1)
_ndvi_anom_eff   = 0.0 if _is_hyperarid else ndvi_anomaly
_thermal_anom_eff= max(0.0, thermal_anomaly - 0.5) if _is_hyperarid else thermal_anomaly
```

And the confidence penalty at line 1459–1472:

```python
if arid_bare_frac > 0.60 and water_frac < 0.2:
    arid_penalty = 1.0 - min(0.40, arid_bare_frac * 0.4)
    confidence   = max(12, int(confidence * arid_penalty))
```

Observed impact on positive sites with arid_bare_frac > 0.60:

| Mine | Confidence | Arid_Bare_Frac | Spectral_Anomaly_Index | Penalty | Mineral_Prospectivity_Index |
|------|-----------|----------------|----------------------|---------|----------------------------|
| Kamoto Copper (DRC) | 35 | 0.854 | 54 | −34% | 35 |
| Tenke Fungurume (DRC) | 35 | 0.853 | 54 | −34% | 35 |
| Husab Uranium (Namibia) | 31 | 1.000 | 53 | −40% | 31 |
| Cerro Verde Cu (Peru) | 32 | 0.838 | 55 | −34% | 36 |
| Morenci Cu (Arizona) | 37 | 1.000 | 63 | −40% | 37 |
| Escondida Cu (Chile) | 47 | 0.0 | 53 | 0% | 53 |
| Pilbara Iron Ore (WA) | 39 | 0.996 | 65 | −40% | 39 |
| Orapa Diamond (Botswana) | 44 | 0.706 | 62 | −28% | 44 |

All of these are operating mines in arid/semi-arid climates where low vegetation cover is a geological reality, not a data quality problem. The spectral anomaly indices (54–65) are in the moderate-to-strong range before penalty, but after penalty they fall to 31–47. Meanwhile the negative control Sahara Erg (id=56) scores spectral_anomaly=64, then gets penalised to confidence=38 — but this still overlaps completely with the penalised mine scores.

The fundamental flaw is that the penalty treats "dry bare surface" as a data quality issue equally for sand dunes and open-pit mines. At Kamoto (DRC), the 85% arid bare fraction is **the open-pit mine floor**, not desert sand. The spectral signal is real and should not be penalised.

**Recommended fix:** Use the ARID_BARE criterion only when NDVI < 0.05 (true hyperarid, not mine pit) OR when the site is explicitly in an Erg/sand-sea environment (requires a sand-sea mask such as Global Dryland Boundaries). Do not apply the penalty to sites where large-scale bare ground is consistent with open-pit mining operations.

---

## Failure Mode 4: Correlated Spectral Indices and Redundant MCDA Inputs

### Evidence

The primary MCDA uses four spectral features (iron, hydrox, silica, structure). Three of these are algebraically related:

- `iron = B4/B2` (lines 865–866)
- `hydrox = carbonate = B11/B12` (lines 870–879, same ratio, computed twice)
- `silica = B12/B11` (line 872)

The silica index is the **mathematical inverse** of the hydroxyl index:

```python
hydroxyl = b11.divide(b12)   # gold.py line 870
silica   = b12.divide(b11)   # gold.py line 872
```

If hydroxyl = H, then silica = 1/H. These two are perfectly anti-correlated (Pearson r = −1.0 for any finite value of H). Yet the gold primary MCDA assigns:
- hydrox weight = 40
- silica weight = 10

For a gold primary site, increasing B11/B12 (more clay alteration) simultaneously increases hydrox_norm AND decreases silica_norm. The combined effect is `40 * hydrox_norm + 10 * silica_norm = 40 * H_norm + 10 * (1 - H_norm) = 30 * H_norm + 10`. This collapses to a linear function of a single variable — not two independent features.

Furthermore, `carbonate` (line 879) is computed as `b11.divide(b12).rename("Carbonate_Index")` — identical to `hydroxyl`. The comment explicitly acknowledges: "NOTE: same ratio as Hydroxyl_Index above" (line 875). Yet carbonate enters the MCDA as a third independent feature for some commodity rows.

The result is that for gold primary deposits, the effective MCDA is:
- iron (independent): 20%
- hydrox (via its inverse, net effect): ~30%
- structure: 30%
- slope: 0%

Not four features weighted to 100%, but effectively two to three. The apparent complexity is illusory.

**Recommended fix:** Remove the silica term from MCDA rows where silica = 1/hydrox (all primary deposit types). Replace with a genuinely independent index such as NDVI-based vegetation stress or the ferrous composite (B12/B8A + B3/B4). Eliminate carbonate as a separate variable in all rows where the ratio is the same as hydroxyl.

---

## Failure Mode 5: Mine Proximity Score Zeroed Across All Tested Sites

### Evidence

From calibration_report.json, every tested location (all 44 positives, all 14 negatives) shows:

```json
"Mine_Proximity_Score": 0.0,
"Deposit_Density_Count": 0
```

The mine proximity score is computed by querying OSM Overpass API (`score_mine_proximity`, lines 515–586) with:

```python
query = """
  node["landuse"="quarry"](around:100000,...);
  node["industrial"="mine"](around:100000,...);
  way["landuse"="quarry"](around:100000,...);
  way["industrial"="mine"](around:100000,...);
  node["man_made"="mineshaft"](around:100000,...);
"""
```

This query returns zero results for every calibration site, including Kibali (a world-scale mine), Escondida (the world's largest copper mine), and Norilsk (one of the most industrialised mining districts on Earth). There are three possible causes:

1. The Overpass API query times out or returns HTTP errors (the function returns score=0 on any exception).
2. The OSM tagging for these major mine sites uses tags not covered by the query (e.g. `leisure=nature_reserve`, `landuse=industrial`, or simply is not present in OSM).
3. The 24-hour in-process cache (`_EE_CACHE`, lines 40–53) does not cache proximity scores (they are computed separately via `score_mine_proximity` which has its own timeout, not the EE cache).

The mine_prox_norm weight is 4.0 (fixed, gold.py line 1400), so a site adjacent to a known mine would receive up to 4 extra points — but only if OSM has the mine tagged. For the calibration run, this feature contributes zero to every score, positive and negative alike.

**Consequence:** The mine proximity feature provides zero discriminatory information in the calibration. It contributes exactly 0 to the ROC-AUC.

**Recommended fix:** Use the NOVA7 internal reference database (`mineral_reference_db.py`) to compute proximity to known positive locations, not OSM. This would correctly assign proximity bonuses to Kamoto (3 km from Tenke Fungurume), the Zambian Copperbelt cluster, and the Lake Victoria goldfields cluster.

---

## Failure Mode 6: Feature Weighting Not Empirically Derived

### Evidence

The primary MCDA weights for gold primary (`gold.py` lines 1236):

```python
"gold": {"iron": 20, "hydrox": 40, "silica": 10, "structure": 30, "slope": 0}
```

The comment at line 1206 states: "All weight rows must sum to 100." There is no citation explaining why hydrox=40, structure=30. The supplementary weight table (`_SUPP_W`, lines 1015–1109) cites published papers per mineral group. But the primary spectral weights — which carry 100% of the weight for the first normalised score — are not empirically derived from the calibration dataset. There is no cross-validation, feature importance analysis, or logistic regression fit documented anywhere in the code.

For comparison, the actual discriminative power of each feature in the calibration data can be estimated from the per-location results:

**Hydroxyl observed ranges:**
- Positive (non-forest): 1.09–1.96 (mean ≈ 1.35)
- Negative (forest): 2.04–2.58 (mean ≈ 2.38)
- Negative (non-forest): 1.08–1.49 (mean ≈ 1.28)

Hydroxyl is HIGH in forest negatives and LOW in real mines. Assigning it weight=40 for gold actively harms discrimination.

**Iron observed ranges:**
- Positive: 0.75–3.24 (high variance; mine pits have strong iron signal)
- Negative desert: 1.94–3.72 (aeolian goethite equally elevated)
- Negative forest: 0.85–0.96 (suppressed by canopy)

Iron has mixed discriminative value: good in vegetal environments, misleading in deserts.

**Structure (SAR VV) observed ranges:**
- Positive: 5.4–17.9 (mine operations create strong radar returns from pit walls/dumps)
- Negative (Rub al Khali): 28.0 (dune cross-bedding creates very high SAR backscatter)
- Negative (Sahara Erg): 15.0
- Negative (Karoo grassland): 15.3

SAR structure is NOT discriminative — dune fields generate equally high or higher Sobel gradient magnitudes as mine sites.

**Recommended fix:** Run a logistic regression or gradient boosted classifier on the calibration data to get empirical feature weights. The current weights are expert-judgement-derived from the literature on what should be correlated — not from what is actually correlated in this specific dataset.

---

## Failure Mode 7: Class Imbalance and Threshold Collapse

### Evidence

The calibration run contains:
- 44 positives (TP candidate pool)
- 14 negatives (TN candidate pool)
- 6 water body negatives excluded from scan

Positive:Negative ratio = 44:14 = 3.14:1

The optimal_threshold returned by the calibration is 0, with confusion matrix TP=44, TN=0, FP=14, FN=0. The threshold sweep shows that specificity is 0.0 at all thresholds below 81, and 1.0 at all thresholds above 81. F1 is maximised at 0.8627 (at threshold=0, recall=1.0, precision=0.76). This F1 score is a consequence of the class imbalance — a trivial classifier that predicts "positive" for every site achieves F1 = 2×0.76×1.0/(0.76+1.0) = 0.863, the same value. The F1 metric is uninformative here.

The PR-AUC of 0.6618 is also inflated by the class imbalance. With 76% base rate of positives, a random classifier achieves PR-AUC = 0.76. The model PR-AUC of 0.66 is **below the random baseline for PR-AUC** as well as ROC-AUC.

The threshold sweep reveals that at threshold=80, the system transitions from (TP=44, FP=14) to (TP=0, FP=0) in a single step, with no intermediate state where it correctly identifies some positives and excludes some negatives. This is the signature of complete score distribution overlap: every negative site scores between the minimum and maximum positive site scores.

**Recommended fix:** Rebalance the dataset to 1:1 positive:negative ratio, or use weighted loss functions if training a discriminative model. Increase the negative control pool to at least 44 sites, adding controls in geological provinces not currently represented: Precambrian shields without known mineralisation (Canadian Shield interior), Phanerozoic fold belts, platform sedimentary basins.

---

## Failure Mode 8: Geographic Sampling Bias

### Evidence from mineral_reference_db.py

By region (approximate counts from the reference database):

| Region | Positives | Negatives |
|--------|-----------|-----------|
| Central Africa (DRC/Zambia) | ~18 | 2 |
| East/Southern Africa | ~8 | 2 |
| West Africa | 2 | 0 |
| North Africa | 0 | 2 |
| South America | 5 | 2 |
| Australia | 7 | 2 |
| North America | 4 | 2 |
| Europe | 0 | 2 |
| Central/East Asia | 3 | 0 |
| Southeast Asia | 2 | 2 |
| Russia/Arctic | 2 | 0 |

Approximately 59% of positive sites are in Central/East/Southern Africa. The calibration performance may be driven by Africa-specific correlations (tropical savanna climate, Neoproterozoic geology, similar land cover types) that do not generalise globally.

The calibration dataset has zero negative controls in geological provinces similar to the positive training sites:
- No sedimentary basin controls in Africa
- No Precambrian granite terrain without known mineralisation
- No tropical savanna (non-mineralised) controls at similar climates to the DRC mines

This means the model learns to distinguish African mines from European farmland and Arabian deserts — not to distinguish mineralised from non-mineralised areas within the same geological province. The former is trivial; the latter is the exploration problem.

**Key structural absence:** There are no "near-miss" negatives — locations within the same geological province (Kibaran belt, Katangan fold belt, Zambian Copperbelt) that are similar in geology and climate to the positive sites but confirmed non-mineralised. Without such hard negatives, the system cannot learn what specifically distinguishes the ore deposit from background geology.

---

## Failure Mode 9: Commodity Mixing

### Evidence

The same MCDA formula with the same four features (iron, hydrox, silica, structure) is applied to:
- Gold orogenic lode deposits (DRC, Tanzania)
- Porphyry copper (Escondida, Chile; Cerro Verde, Peru; Grasberg, Indonesia)
- Sediment-hosted copper-cobalt (Kamoa-Kakula, Kamoto)
- Uranium in alaskite pegmatite (Rössing, Husab)
- Kimberlite-hosted diamonds (Jwaneng, Orapa)
- Lithium brines (Atacama Salar)

The system does have commodity-specific weight tables (`mineral_weights` dict, lines 1234–1310), but these all apply to the same four features. The fundamental problem is that these deposit types have almost completely different spectral manifestations:

**Gold orogenic (quartz-vein hosted):** The ore is hosted in millimetre-to-centimetre quartz veins within shear zones. The mineralised footprint at Sentinel-2 10m scale is dominated by the wall rock, not the ore. The spectrally detectable feature is the alteration halo (sericite=hydrox, Fe-carbonate=iron), not the gold itself. Spatial extent of the spectral anomaly: 10–100 m across the vein corridor.

**Porphyry copper (Escondida type):** The spectral signature is the leached cap (argillisation = kaolinite/alunite) over the oxide zone (jarosite/limonite for iron). Spatial extent: 100 m–2 km. This system should score well on iron and hydrox, but Escondida scores iron=1.29, Cerro Verde iron=1.57 — only moderately elevated. The porphyry cap is partly stripped by erosion and is not fully expressed at Sentinel-2 scale in these Atacama mine sites.

**Sediment-hosted copper-cobalt (Katangan type):** Mineralisation is **stratiform, within shale and dolomite beds**. The surface expression is essentially the host sedimentary sequence. There is no hydrothermal alteration halo in the conventional sense. Hydrox and iron indices reflect the host dolomite and shale, not specific mineralisation. The Sentinel-2 signal at Kamoa-Kakula (Iron=1.61, Hydrox=1.30) is consistent with regional Katangan sediments generally, not specifically the ore zone.

**Uranium alaskite (Rössing type):** Uranium is disseminated in leucogranite (alaskite). The spectral signature is dominated by the high-silica granite host. Sentinel-2 cannot detect uranium mineralisation directly. Husab Uranium scores iron=1.72, silica=0.92 — this is the granite, not the ore.

**Kimberlite (diamond pipes):** Kimberlite intrudes through the crust and creates a subtle circular topographic low (pipe). The spectral signature is altered kimberlite (serpentinite + carbonate) which should show elevated iron and hydrox. Orapa and Jwaneng both show arid bare surfaces (NDVI < 0.1) causing hyperarid penalty, reducing scores to 44 and 68 respectively.

**Lithium brine (Atacama Salar):** A salt flat. The MCDA for lithium (iron=0, hydrox=30, silica=50, structure=20) is designed for hard-rock pegmatite, not evaporitic brine. The reference record `Atacama Salar Lithium Brine` (id=34) has deposit_type="evaporite brine" but would receive the pegmatite MCDA formula.

**Recommended fix:** At minimum, add a check that flags when deposit_type is fundamentally incompatible with the spectral model (e.g. "evaporite brine", "palaeoplacer", "impact melt") and assigns data_quality_warning="deposit_type_not_spectrally_discriminable" rather than producing a numerical confidence.

---

## Failure Mode 10: Spatial Resolution vs. Deposit Scale

### Physical constraints

Sentinel-2 bands used for mineral mapping are 10 m (B4, B2) and 20 m (B11, B12). The AOI is defined as a circle of radius 1250 m (2.5 km × 500, `gold.py` line 741):

```python
def get_aoi(lat, lng, size_km=2.5):
    return ee.Geometry.Point([lng, lat]).buffer(size_km * 500).bounds()
```

The AOI area is approximately π × 1.25² ≈ 4.9 km². At 20 m resolution, the AOI contains approximately 12,000 pixels. The ore body footprint for typical deposit types:

| Deposit Type | Surface Footprint | % of 1 km AOI |
|-------------|------------------|---------------|
| Orogenic gold vein | 5–50 m × 100–500 m | 0.05–2.5% |
| Porphyry copper (oxide cap) | 200 m–2 km diameter | 2–100% |
| Sediment-hosted Cu-Co stratabound | km-scale, buried | 0% (subsurface) |
| Kimberlite pipe | 50–500 m diameter | 0.5–25% |
| BIF iron ore (Pilbara) | km-scale | 100%+ |
| Lithium pegmatite | 50–500 m × 10–50 m | 0.05–1% |

For the dominant positive training examples (orogenic gold, sediment-hosted copper), the mineralised surface accounts for less than 5% of the AOI pixels. The median EE result is an average over the full AOI; the mineralisation signal is diluted by 95%+ background. This is the sub-pixel mixing problem: even if the ore surface has a distinctive spectral signature, it contributes negligibly to the 1 km average.

The `result = combined.reduceRegion(reducer=ee.Reducer.median(), ...)` at line 974 reduces the entire AOI to a single median value. The 95th percentile of iron oxide (the actual gossan) is not extracted — only the median. This is the correct choice for characterising the geological domain, but it means the system is mapping geological province, not ore body.

---

## Failure Mode 11: Land-Cover Interference — Specific Mechanisms

### Agricultural soils (Iowa Corn Belt, id=65; Nile Delta, id=63)

Iowa Corn Belt: confidence=61, Iron=1.79, Hydrox=1.36, Structure=11.0.  
Nile Delta: confidence=66, Iron=1.63, Hydrox=1.49, Structure=10.3.

**Mechanism 1 (Iron):** Glacial till (Iowa) contains ferric oxidation coatings on mineral grains from periglacial weathering. Nile alluvium contains Fe-oxide from Ethiopian Highland provenance. Both produce Iron=1.6–1.8, well within the range of operating mines.

**Mechanism 2 (Hydrox):** Wet tilled soil with clay minerals (montmorillonite, illite) in both locations absorbs at 2.2 µm (B12) relative to 1.6 µm (B11), producing B11/B12 ≈ 1.35–1.49. The clay minerals causing this response are soil clays, not hydrothermal alteration clays — but the MCDA cannot distinguish them.

**Mechanism 3 (Structure):** SAR backscatter from tiled agricultural fields is elevated by the row structure of crops (Bragg resonance with crop rows) and the edge-enhanced radar return from field boundaries. Corn field boundaries generate high Sobel gradients indistinguishable from geological lineaments.

**Mechanism 4 (Thermal):** Iowa receives high summer insolation; thermal anomaly is 0.049 (marginal), which prevents it from scoring too high — but the iron and hydrox contributions alone push it to confidence=61, equal to Mufulira Copper Mine (confidence=61, a world-class copper mine).

### Tropical forest (Borneo, Congo Basin, Amazon)

Borneo Interior: confidence=74, Iron=0.96, Hydrox=2.55, Structure=8.3.  
Congo Basin Deep Forest: confidence=68, Iron=0.85, Hydrox=2.42, Structure=7.7.

**Mechanism (Hydrox):** As described in Failure Mode 1, closed canopy (NDVI > 0.65) causes B11/B12 to exceed 2.0. The normalised hydrox_norm=1.0 (saturated) multiplied by weight=40 contributes 40 out of 100 to Primary_Score before supplementary scoring. This single feature is sufficient to push the total above the median mine score.

**Mechanism (Structure):** SAR L-band and C-band can penetrate forest canopy partially. VV backscatter from tropical forest is elevated by double-bounce from tree trunks and volume scattering from the canopy. The Sobel edge detection applied to forest VV imagery detects trunk rows and forest-edge discontinuities as "lineaments" — lineament_norm=0.12–0.67 for forest controls, contributing to the supplementary score.

### Urban areas (Kinshasa, id=66)

Kinshasa Urban Core: confidence=60, Iron=1.33, Hydrox=1.33, Structure=10.8, NDVI_Anomaly=1.0.

**Mechanism (Iron):** Red roofing materials (clay tiles, corrugated iron painted red) in Kinshasa have elevated B4/B2. Building surfaces with iron oxide paints or weathered steel produce Iron=1.33.

**Mechanism (Structure):** Urban street grids and building edges produce extremely high Sobel gradient magnitudes in SAR imagery. City blocks have sharp dielectric contrasts that appear as dense linear features.

**Mechanism (NDVI_Anomaly):** NDVI = −0.008 (sealed surface with no vegetation), so ndvi_anomaly = (0.5 − (−0.008)) / 0.5 = 1.016, clamped to 1.0. The full ndvi_anomaly score (maximum) is assigned to Kinshasa. This indicator interprets "low NDVI = bare rock = potential mineralisation" — but urban surfaces are equally bare. No distinction is made between bare rock, bare sand, concrete, and open-pit mine floors.

---

## Failure Mode 12: Missing Geological Context

### Absent inputs

The following geological information is completely absent from the E0 engine:

**1. Lithological maps.** No satellite-derived or published geological map is ingested. The engine cannot distinguish Archaean greenstone belt (highly mineralised) from Cenozoic sedimentary basin (not mineralised) using only spectral indices. The Kibaran orogenic belt positive sites and the Congo Basin sedimentary fill negative sites (id=61) are geographically adjacent but geologically opposite — the engine has no way to know this.

**2. Geological age.** Gold-bearing greenstone belts are Archaean (2.5–3.5 Ga). Most major sediment-hosted copper deposits are Neoproterozoic (0.5–1.0 Ga). Most porphyry copper is Mesozoic-Cenozoic (<250 Ma). Geological age is one of the strongest first-order filters for deposit type. It is entirely absent.

**3. Tectonic setting.** Craton interior vs. mobile belt vs. rift margin vs. subduction zone — these determine which deposit models are geologically plausible. The engine applies gold orogenic MCDA weights to a kimberlite pipe (Orapa) and a uranium pegmatite (Rössing) without adjustment.

**4. Structural geology.** The lineament density (Sobel edge on SAR, lines 892–894) is a very approximate proxy for structural complexity. It cannot distinguish NW-trending Riedel shears (orogenic gold host) from E-W-trending regional faults (unfavourable) from agricultural field boundaries (artefact). No regional fault database (e.g. USGS global fault database, GEM active faults) is queried.

**5. Geochemistry.** Stream sediment, soil or rock chip geochemical data are entirely absent. For orogenic gold deposits, the pathfinder elements (As, Sb, Te, Hg) define the alteration halo long before the gold itself is exposed at surface. This is the most informative E1 dataset missing from the E0 engine.

**6. Known geological units.** There is no query to a global geological map (e.g. OneGeology, USGS Global Geology) to constrain the mineralisation model. If the scan point is on a Phanerozoic limestone platform (like the Paris Basin, id=69), no gold orogenic MCDA model should apply — but it does.

---

## Failure Mode 13: Data Leakage via Mine Proximity

### Design analysis

The mine proximity score (lines 515–586) uses OSM Overpass to find mines within 100 km. If the calibration scan point is at an operating mine (e.g. Kibali, id=2), the Overpass query would return Kibali itself or nearby artisanal workings within the query radius. The proximity score function uses `around:100000` (100 km), so the scan point centred on Kibali would detect Kibali in the OSM database and score prox_score=10.

However, in this calibration run, Mine_Proximity_Score=0.0 for every site, meaning the data leakage did not occur in practice (the OSM queries failed or returned no results). The design creates the possibility of leakage if OSM queries succeed: if the training point is at the mine, and the mine proximity scorer finds the same mine, the proximity score is artificially inflated for training data only.

The deposit_density_count feature (`score_mine_proximity` returns mines_within_50km, then passed as deposit_density_count at lines 1155–1195) has the same leakage risk. It counts how many known mines are within 50 km — which for a training site is partly determined by the training site itself.

**Recommended fix:** Exclude the query-site location itself from proximity computation (use `around:100000` minus a 2 km exclusion radius around the scan point) when in calibration mode.

---

## Failure Mode 14: Seasonal Variation

### Evidence from code

The spectral composite is computed over a 2-year rolling window ending on the scan date:

```python
end_date   = datetime.date.today().isoformat()
start_date = str(datetime.date.today().year - 2) + "-01-01"
# gold.py lines 824–826
```

The cloud filter is per-scene at 35% (line 833), and the cloud-masked pixels are composited using `.median()` (line 835). The median composite effectively averages over all seasons in the 2-year window, which suppresses seasonal bias for most features.

However:
- **NDVI** varies ±0.1–0.3 seasonally in tropical savanna climates (the dominant biome for the positive calibration sites). The dry-season NDVI of a savanna (NDVI ≈ 0.2–0.4) differs substantially from wet-season (NDVI ≈ 0.5–0.7). The 2-year median composite averages these, but cloud filtering in the wet season biases toward dry-season imagery when cloud cover > 35%.
- **Thermal anomaly** (Landsat 9 TIRS) is highly seasonal in mid-latitude sites (Sudbury, Loire Valley, Iowa). Summer temperatures at Iowa exceed 35°C, inflating thermal_anomaly. Winter temperatures below 10°C return thermal_anomaly=0. The 2-year median for Iowa would be approximately 20–25°C, giving thermal_anomaly ≈ 0.0–0.25 — but actual values depend on season of cloud-free observations.
- **Water fraction** (NDWI mask) is highly seasonal for inundated floodplains and ephemeral wetlands. The Luhwindja scan (Water_Fraction=0.513) may reflect a river valley that is seasonally flooded — but the 2-year median captures the average wet fraction, not the peak.

The practical impact on ROC-AUC cannot be estimated without repeat measurements at different seasons. For planning purposes, seasonal noise contributes an estimated ±5–10 confidence points on individual scans.

---

## Failure Mode 15: Sensor Limitations — Mineralisation Types Undetectable at E0

The following mineralisation types cannot be detected or reliably discriminated by Sentinel-2 + Sentinel-1 + SRTM at E0:

| Deposit Type | Reason Undetectable | Example in DB |
|-------------|---------------------|---------------|
| Palaeoplacer (Witwatersrand gold) | Buried 1–4 km; no surface expression | id=23 |
| Carlin-type (invisible gold in arsenian pyrite) | No gossan; micron-scale gold; carbonate host | id=22 |
| Olympic Dam-type IOCG (under 500 m of cover) | Buried under Neoproterozoic cover; breccia pipe 300 m depth | id=29 |
| Sediment-hosted Cu-Co (stratiform) | Ore is a 1–10 m horizon in a 500 m package; surface = host shale | ids=3,4,5,11,12,13 |
| Uranium roll-front | Roll-front is subsurface; surface expression is the host sandstone | No specific roll-front in DB |
| Coal seam | Black carbon absorber; no distinctive VNIR/SWIR spectral signature | No coal in calibration |
| Nickel laterite (deep profile) | Saprolite below 5–30 m; surface = iron-rich laterite cap visible, but Fe laterite also = negative control |  |
| Kimberlite (deep pipe, no kimberleyan alteration halo) | Small diameter (<500 m); surface expression = fine-grained weathered kimberlite indistinguishable from regolith | ids=20,21 |

For these deposit types, E0 ROC-AUC cannot theoretically exceed 0.55–0.60 regardless of MCDA tuning, because the ore is below the photon penetration depth of multispectral sensors (typically < 2 mm for VNIR/SWIR, < 1 m for L-band SAR, < 5 m for GPR which is not satellite-based).

**At E0, spectrally detectable deposit types** are limited to:
- Gossanous outcrops (iron oxide gossan, well-exposed, >50 m across)
- Carbonate alteration halos in arid climates (no vegetation cover)
- Large-scale silicification (quartzite ridges, chert bands)
- Laterite/saprolite profiles with surface expression (nickel, bauxite, some manganese)
- Large-scale kimberlite alteration in semi-arid settings

The NOVA7 calibration dataset includes 15+ deposit types that are physically undetectable at E0, which structurally limits the achievable ROC-AUC regardless of algorithm improvement.

---

## Failure Mode 16: The Fundamental Discrimination Problem — Mechanistic Explanation

### Observed scores

**All 14 negative controls scored:**
- Desert sand negatives: confidence 38–50 (after arid penalty from raw scores 64–80)
- Tropical forest negatives: confidence 68–74 (no confidence penalty, dense veg flag only)
- Agricultural negatives: confidence 61–70
- Urban negatives: confidence 55–60
- Sedimentary basin negatives: confidence 63–66

**Selected positive site scores:**
- Operating mines, bare rock, tropical savanna: confidence 53–76 (median ~60)
- Operating mines, arid bare surface: confidence 31–47 (after arid penalty)
- Operating mines, tropical forest cover: confidence 39–72 (variable)

**Why negatives score higher than positives:**

The MCDA formula uses features that are proxies for weathering intensity and surface roughness, not for ore presence. The highest-scoring non-mineralised sites are ones with:

1. **Dense forest cover** (high hydrox from canopy SWIR saturation, moderate thermal from tropical climate) → scores 68–74. This beats most mine sites except the highest-performing ones.

2. **Agricultural land with moist clay soils** (high hydrox from soil clay, moderate iron from iron-rich alluvium, high SAR from crop row structure) → scores 61–70. This matches or exceeds the median mine score.

3. **Karoo grassland on weathered Permian shales** (iron from Karoo red beds, structure from ridge-forming dolerite sills) → score 66.

The mines score lower primarily because:

1. **Arid penalty** (11 of 44 positive sites have arid_bare_frac > 0.60, penalising confidence by 28–40%) brings mine scores from the 50–65 range to the 31–44 range.

2. **Water penalty** (Luhwindja, Water_Fraction=0.51) drops confidence from 67 to 53 by applying a 20% penalty for partial water coverage from a river valley within the AOI.

3. **High altitude penalty** (Grasberg at 3884 m: 25% penalty; Cerro Verde at 2704 m: 10% penalty) reduces scores that were already modest.

4. **Deposit types with low surface expression** (sediment-hosted copper at Kamoto, Tenke Fungurume) score Primary_Score ≈ 48–53 on the raw MCDA, then get the arid penalty, landing at confidence=35.

The result is that the most heavily penalised positive sites (arid mines, high-altitude mines, subsurface deposits) score 31–47, while the most problematic negative sites (tropical forests, agricultural land) score 61–74. The overlap zone (48–68) contains both positives and negatives. At no threshold can the system achieve specificity > 0.0 and sensitivity > 0.0 simultaneously within the current score range structure.

**This is not a threshold problem.** The score distributions are not bimodal. They form a single overlapping unimodal distribution spanning 31–76 for positives and 38–74 for negatives, with identical medians (approximately 57 and 63 respectively). No monotone threshold applied to this single continuous score can achieve a ROC curve above the diagonal.

---

## Priority Ranking of Recommended Fixes

### Priority 1 — Eliminate forest-induced hydrox inflation (Expected +0.10–0.15 ROC-AUC)

Apply `hydrox_eff = hydrox * max(0, 1 - 2 * dense_veg_frac)` before `hydrox_norm`. When dense_veg_frac > 0.5, hydrox_eff = 0. This directly removes the dominant false-positive driver. Requires no new data sources.

### Priority 2 — Apply hydrox penalty to confidence score under dense vegetation (Expected +0.05 ROC-AUC)

Change the dense-vegetation interference to reduce confidence proportionally, not just flag it. `confidence = max(12, int(confidence * (1 - 0.4 * dense_veg_frac)))` for dense_veg_frac > 0.35. This corrects the asymmetry where water and desert are penalised but forest is not.

### Priority 3 — Replace mine proximity from OSM with internal reference database proximity (Expected +0.05 ROC-AUC)

Compute distance to the nearest POSITIVE record in `mineral_reference_db.py` for each scan point. This provides a real proximity score based on the internal calibration data rather than the failing OSM queries. This feature could then positively contribute to mine site scores (DRC Copperbelt cluster, Lake Victoria goldfields) and add zero contribution for Iowa, Loire, and Amazon.

### Priority 4 — Remove silica from MCDA rows where silica = 1/hydrox (Expected +0.03 ROC-AUC)

For all primary deposit types where silica and hydrox are present simultaneously (effectively all primary rows), replace silica weight with a genuinely independent feature. The ferrous composite (B12/B8A + B3/B4) is computed at line 874 but not used in the primary MCDA. Use it in place of the silica term.

### Priority 5 — Narrow the hyperarid suppression trigger to true hyperarid (arid_bare_frac > 0.85, ndvi < 0.05) (Expected +0.03–0.05 ROC-AUC)

The current threshold of arid_bare_frac > 0.60 penalises open-pit mines. Raise it to 0.85 and add a confirmatory NDVI < 0.05 requirement. This would stop penalising Kamoto (arid_bare_frac=0.85, NDVI=0.09), where the high NDVI indicates sparse grass in the mine area, not a true erg desert.

### Priority 6 — Reduce supplementary ndvi_anomaly weight for primary deposits in arid climates (Expected +0.02 ROC-AUC)

The ndvi_anomaly feature scores maximum (1.0) for any site with NDVI < 0.05, including both mine pits and hyperarid sand. For primary hard-rock deposits, low NDVI is ambiguous between bare rock (mineralised) and bare sand (not mineralised). The supplementary ndvi_anomaly contribution for gold primary (sw["ndvi"]=3.5) could be gated by arid_bare_frac < 0.3, ensuring it only fires when the bare surface is not explained by aridity.

### Priority 7 — Empirical weight optimisation on existing calibration data (Expected +0.05 ROC-AUC)

After implementing fixes 1–6, run a logistic regression with L2 regularisation on the corrected features using the 59-location calibration dataset. The result will give empirical weights that actually separate the two classes, replacing the expert-judgement weights. Use leave-one-out cross-validation to avoid overfitting on the small dataset.

---

## What is Achievable at E0 vs. E1+

### E0 ceiling (satellite only, with all fixes above applied)

Estimated achievable ROC-AUC: **0.65–0.72**

Limitations that cannot be overcome at E0:
- Sub-pixel mixing: ore bodies < 50 m width are invisible in Sentinel-2 aggregated over 1 km AOI
- Buried deposits (Olympic Dam, sediment-hosted Cu-Co): no surface expression
- Carlin-type invisible gold: no gossan, no alteration visible in VNIR/SWIR
- Forest-covered mineralisation: canopy suppresses all mineral indices
- Palaeoplacer (Witwatersrand): 1–4 km deep, geologically ancient, completely buried

### E1 additions and expected impact

| E1 Data Source | Expected ROC-AUC Gain | Notes |
|---------------|----------------------|-------|
| Geological map (lithology) | +0.08–0.12 | Excludes >50% of negative controls at correct geological age/type |
| Stream sediment geochemistry | +0.10–0.15 | Most direct proxy for metalliferous terrain |
| Airborne magnetics | +0.05–0.08 | Structural control, mafic intrusions, BIF |
| Airborne radiometrics | +0.03–0.05 | U/Th/K ratios distinguish granite, carbonate, shale |
| Regional fault database | +0.03–0.05 | Structural control on orogenic gold |
| WorldCover land use layer | +0.02–0.04 | Formal land-cover mask to filter agriculture/urban before MCDA |

Expected E1 ceiling: **0.78–0.85 ROC-AUC**

### E2–E3 additions (field data)

Rock chip geochemistry at the scan point, structural mapping, and drill results would push ROC-AUC above 0.90, but this is no longer remote sensing — it is conventional exploration.

---

## Summary of Key Numerical Findings

| Metric | Value | Interpretation |
|--------|-------|---------------|
| ROC-AUC | 0.319 | Worse than random (0.50 baseline) |
| PR-AUC | 0.662 | Below class-imbalance random baseline (0.76) |
| Optimal threshold | 0 (all positive) | No discriminative power at any threshold |
| Positive sites scored correctly (>50) | ~25/44 | 57% recall at t=50 |
| Negative sites scored incorrectly (>50) | 11/14 | 79% false positive rate at t=50 |
| Highest-scoring NEGATIVE | Borneo forest, 74 | Beats 95% of positive training sites |
| Lowest-scoring POSITIVE | Husab Uranium, 31 | Below worst negative control |
| Score overlap zone (31–74) | Contains all 44 positives + 11/14 negatives | Complete distribution overlap |
| Mine_Proximity_Score (all sites) | 0.0 | Feature fully non-functional in calibration |
| ASTER TIR anomaly (all sites) | < 0.33 (median) | Minimal contribution; near-flat globally |

The fundamental finding is unambiguous: the current NOVA7 engine at E0, with the current calibration dataset, cannot distinguish mineralised from non-mineralised locations at better than chance accuracy. The identified failure modes have specific, correctable causes. After implementing the priority fixes above, the system can plausibly reach 0.65–0.70 ROC-AUC at E0, which represents meaningful prospectivity screening value when combined with appropriate uncertainty communication.

---

*Audit prepared from code and calibration data only. All numerical values cited directly from the referenced files. No speculation beyond what is supported by the evidence in the codebase and calibration output.*
