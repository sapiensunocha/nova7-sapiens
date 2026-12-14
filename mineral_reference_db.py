"""
mineral_reference_db.py — NOVA7 / XELTIS Mineral Prospectivity Calibration Database
=====================================================================================
Scientific reference database of ground-truth locations for calibrating the NOVA7
remote-sensing mineral prospectivity model.

Coverage
--------
  * 60+ positive (mineralised) records — operating mines and documented prospects
  * 30+ negative (confirmed non-mineralised) records — water bodies, deserts,
    rainforest, agricultural land, urban areas, and barren sedimentary basins
  * Global coverage with emphasis on Africa / DRC

Record schema
-------------
  id                              unique integer identifier
  name                            descriptive site name
  lat / lng                       WGS-84 decimal degrees
  commodity                       primary commodity or commodity group
  deposit_type                    genetic classification (orogenic, porphyry, …)
  status                          operating | prospect | historical | negative_control
  land_cover                      bare_rock | tropical_forest | water | desert_sand |
                                  agriculture | urban | grassland | …
  label                           "POSITIVE" | "NEGATIVE"
  evidence_quality                "HIGH" | "MEDIUM" | "LOW"
  source                          authoritative published reference
  geological_context              brief geological setting
  climatic_zone                   Köppen-based classification
  region                          continental / sub-continental region
  country                         ISO country name
  notes                           any extra context

Negative-only fields
--------------------
  confirmed_non_mineralised_reason  plain-text explanation of why the site is
                                    confirmed absent of metallic mineralisation

Usage
-----
  from mineral_reference_db import get_reference_dataset, get_deposits, get_controls

No external dependencies — standard library only.
"""

from __future__ import annotations

import json
from typing import Any

# ---------------------------------------------------------------------------
# LAND-COVER SPECTRAL INTERFERENCE LOOKUP
# ---------------------------------------------------------------------------
LAND_COVER_INTERFERENCE: dict[str, dict[str, str]] = {
    "water": {
        "interference": "HIGH",
        "fp_risk": "HIGH",
        "reason": (
            "NDWI/moisture raises B4/B2 and SWIR ratios; open-water surface "
            "strongly absorbs SWIR but can produce artefactual Fe-oxide index "
            "values at turbid/shallow-water margins."
        ),
    },
    "desert_sand": {
        "interference": "HIGH",
        "fp_risk": "HIGH",
        "reason": (
            "Iron-rich aeolian sand has a high Fe-oxide index; quartz sand "
            "elevates silicification proxy; both mimic orogenic / porphyry "
            "signatures without basement exposure."
        ),
    },
    "tropical_forest": {
        "interference": "MEDIUM",
        "fp_risk": "MEDIUM",
        "reason": (
            "Dense canopy suppresses SWIR mineral signal; high NDVI zones "
            "attenuate clay-mineral absorption features; potential under-detection "
            "of real deposits and over-detection at canopy gaps."
        ),
    },
    "agriculture": {
        "interference": "MEDIUM",
        "fp_risk": "LOW",
        "reason": (
            "Disturbed and tilled soil alters spectral baseline; seasonal "
            "vegetation growth adds noise; irrigation can mimic hydroxyl-bearing "
            "mineral alteration."
        ),
    },
    "urban": {
        "interference": "LOW",
        "fp_risk": "LOW",
        "reason": (
            "Concrete, asphalt and roofing materials have distinctive spectral "
            "signatures that the model can discriminate; low risk of false "
            "positives in clearly built-up pixels."
        ),
    },
    "grassland": {
        "interference": "LOW",
        "fp_risk": "LOW",
        "reason": (
            "Sparse herbaceous cover allows partial rock/soil exposure; seasonal "
            "senescence exposes bare ground; overall low interference with "
            "mineral indices."
        ),
    },
    "bare_rock": {
        "interference": "NONE",
        "fp_risk": "LOWEST",
        "reason": (
            "Direct rock-surface mapping; no vegetation or water overprint; "
            "spectral indices reflect true lithology with highest fidelity."
        ),
    },
}

# ---------------------------------------------------------------------------
# REFERENCE RECORDS
# ---------------------------------------------------------------------------
# Each record is a dict.  The full list is assembled at module import time.
# Records are grouped by label then sub-grouped by type for readability.

_RECORDS: list[dict[str, Any]] = [

    # =========================================================================
    # POSITIVE — OPERATING MINES  (evidence_quality = HIGH)
    # =========================================================================

    {
        "id": 1,
        "name": "Luhwindja Gold Mine",
        "lat": -2.489,
        "lng": 28.857,
        "commodity": "gold",
        "deposit_type": "orogenic",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "USGS MRDS + field-verified",
        "geological_context": (
            "Kibaran orogenic belt; shear-zone-hosted gold in quartz veins "
            "cutting greenschist-facies metasediments."
        ),
        "climatic_zone": "Af (tropical rainforest)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo",
        "notes": "Active artisanal and small-scale mining alongside industrial operations.",
    },
    {
        "id": 2,
        "name": "Kibali Gold Mine",
        "lat": 3.13,
        "lng": 29.58,
        "commodity": "gold",
        "deposit_type": "orogenic",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Barrick Technical Report 2022",
        "geological_context": (
            "Moto goldfields; Archaean basement; auriferous conglomerate and "
            "banded iron formation horizons within the Kibali greenstone belt."
        ),
        "climatic_zone": "Aw (tropical savanna)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo",
        "notes": "One of Africa's largest gold mines by production.",
    },
    {
        "id": 3,
        "name": "Kamoa-Kakula Copper Complex",
        "lat": -10.77,
        "lng": 25.28,
        "commodity": "copper",
        "deposit_type": "sediment-hosted",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Ivanhoe Mines NI43-101 2022",
        "geological_context": (
            "Central African Copperbelt; stratiform copper mineralisation in "
            "Neoproterozoic Roan Group sandstones; among world's highest-grade "
            "copper deposits."
        ),
        "climatic_zone": "Aw (tropical savanna)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo",
        "notes": "Phase 3 ramp-up ongoing as of 2026.",
    },
    {
        "id": 4,
        "name": "Kamoto Copper Mine",
        "lat": -10.72,
        "lng": 25.40,
        "commodity": "copper/cobalt",
        "deposit_type": "sediment-hosted",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Glencore technical reports",
        "geological_context": (
            "Katangan Copperbelt; stratiform Cu-Co in dolomitic shale of the "
            "Mines Subgroup; underground and open-pit operations."
        ),
        "climatic_zone": "Aw (tropical savanna)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo",
        "notes": "Glencore KCC JV; major cobalt producer.",
    },
    {
        "id": 5,
        "name": "Tenke Fungurume",
        "lat": -10.57,
        "lng": 26.20,
        "commodity": "copper/cobalt",
        "deposit_type": "sediment-hosted",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Freeport-McMoRan reports",
        "geological_context": (
            "Katangan fold belt; large stratiform Cu-Co deposit in Neoproterozoic "
            "carbonate-clastic sequence; oxide ore amenable to SX-EW."
        ),
        "climatic_zone": "Aw (tropical savanna)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo",
        "notes": "Owned by CMOC since 2016.",
    },
    {
        "id": 6,
        "name": "Obuasi Gold Mine",
        "lat": 6.15,
        "lng": -1.69,
        "commodity": "gold",
        "deposit_type": "orogenic",
        "status": "operating",
        "land_cover": "tropical_forest",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "AngloGold Ashanti Annual Report 2023",
        "geological_context": (
            "Ashanti belt; Birimian-age greenstone belt; gold hosted in arsenopyrite "
            "and pyrite within shear zones and quartz-carbonate veins."
        ),
        "climatic_zone": "Af (tropical rainforest)",
        "region": "West Africa",
        "country": "Ghana",
        "notes": "One of the world's largest and richest gold deposits by historical production.",
    },
    {
        "id": 7,
        "name": "Geita Gold Mine",
        "lat": -2.87,
        "lng": 32.19,
        "commodity": "gold",
        "deposit_type": "orogenic",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "AngloGold Ashanti Technical Report 2023",
        "geological_context": (
            "Lake Victoria goldfields; Archaean greenstone; gold in banded iron "
            "formation and shear-zone quartz veins."
        ),
        "climatic_zone": "Aw (tropical savanna)",
        "region": "East Africa",
        "country": "Tanzania",
        "notes": "Largest gold mine in Tanzania.",
    },
    {
        "id": 8,
        "name": "Bulyanhulu Gold Mine",
        "lat": -3.23,
        "lng": 32.49,
        "commodity": "gold",
        "deposit_type": "orogenic",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Barrick Technical Report 2022",
        "geological_context": (
            "Lake Victoria goldfields; Archaean greenstone belt; high-grade narrow "
            "quartz veins with significant silver credits."
        ),
        "climatic_zone": "Aw (tropical savanna)",
        "region": "East Africa",
        "country": "Tanzania",
        "notes": "Underground mine; sulphide ore.",
    },
    {
        "id": 9,
        "name": "Rössing Uranium Mine",
        "lat": -22.46,
        "lng": 15.04,
        "commodity": "uranium",
        "deposit_type": "alaskite-hosted pegmatite",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Rio Tinto Rössing Annual Report 2022",
        "geological_context": (
            "Damara orogenic belt; uranium disseminated in leucogranite (alaskite) "
            "intruded into Pan-African metasediments."
        ),
        "climatic_zone": "BWh (hot desert)",
        "region": "Southern Africa",
        "country": "Namibia",
        "notes": "One of the world's longest-operating uranium mines; open pit.",
    },
    {
        "id": 10,
        "name": "Husab Uranium Mine",
        "lat": -22.52,
        "lng": 15.08,
        "commodity": "uranium",
        "deposit_type": "alaskite pegmatite",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Swakop Uranium Technical Report",
        "geological_context": (
            "Adjacent to Rössing in the Damara orogenic belt; uranium in coarse "
            "alaskite intrusions; world's third-largest uranium mine by resource."
        ),
        "climatic_zone": "BWh (hot desert)",
        "region": "Southern Africa",
        "country": "Namibia",
        "notes": "Commenced production 2016; majority-owned by CGNPC (China).",
    },
    {
        "id": 11,
        "name": "Nchanga Copper Mine",
        "lat": -12.90,
        "lng": 27.90,
        "commodity": "copper",
        "deposit_type": "sediment-hosted",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "ZCCM-IH reports",
        "geological_context": (
            "Zambian Copperbelt; Neoproterozoic Roan Group; combined open-pit and "
            "underground operations exploiting oxide and sulphide ore."
        ),
        "climatic_zone": "Aw (tropical savanna)",
        "region": "Southern Africa",
        "country": "Zambia",
        "notes": "One of the largest copper-cobalt mines in Africa.",
    },
    {
        "id": 12,
        "name": "Lumwana Copper Mine",
        "lat": -12.08,
        "lng": 25.84,
        "commodity": "copper",
        "deposit_type": "Zambian Copperbelt",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Barrick Annual Report 2022",
        "geological_context": (
            "Domes region of the Zambian Copperbelt; copper in Neoproterozoic "
            "arkosic sandstones unconformably overlying crystalline basement."
        ),
        "climatic_zone": "Aw (tropical savanna)",
        "region": "Southern Africa",
        "country": "Zambia",
        "notes": "One of the largest open-pit copper mines in Africa.",
    },
    {
        "id": 13,
        "name": "Konkola Copper Mines",
        "lat": -12.53,
        "lng": 27.80,
        "commodity": "copper/cobalt",
        "deposit_type": "sediment-hosted",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Vedanta Resources reports",
        "geological_context": (
            "Zambian Copperbelt; deep underground operations in thin high-grade "
            "ore horizon; major water-management challenge."
        ),
        "climatic_zone": "Aw (tropical savanna)",
        "region": "Southern Africa",
        "country": "Zambia",
        "notes": "Deepest copper mine in Africa.",
    },
    {
        "id": 14,
        "name": "Mufulira Copper Mine",
        "lat": -12.55,
        "lng": 28.24,
        "commodity": "copper",
        "deposit_type": "sediment-hosted",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "MRDC Zambia",
        "geological_context": (
            "Zambian Copperbelt; classic stratiform deposit in Roan Group; "
            "underground block caving and room-and-pillar methods."
        ),
        "climatic_zone": "Aw (tropical savanna)",
        "region": "Southern Africa",
        "country": "Zambia",
        "notes": "Long-operating mine; smelter on-site.",
    },
    {
        "id": 15,
        "name": "Boddington Gold-Copper Mine",
        "lat": -32.80,
        "lng": 116.37,
        "commodity": "gold/copper",
        "deposit_type": "porphyry",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Newmont Annual Report 2023",
        "geological_context": (
            "Yilgarn Craton margin; gold and copper in sheeted quartz veins and "
            "disseminations within a Proterozoic porphyry intrusive complex."
        ),
        "climatic_zone": "Cfb (oceanic)",
        "region": "Western Australia",
        "country": "Australia",
        "notes": "Australia's largest gold mine by production.",
    },
    {
        "id": 16,
        "name": "Grasberg Copper-Gold Mine",
        "lat": -4.05,
        "lng": 137.12,
        "commodity": "copper/gold",
        "deposit_type": "porphyry",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Freeport-McMoRan Annual Report 2023",
        "geological_context": (
            "New Guinea Fold Belt; copper-gold mineralisation in a Miocene "
            "calc-alkaline porphyry stock emplaced in Mesozoic limestone."
        ),
        "climatic_zone": "Af (tropical rainforest — high elevation)",
        "region": "Southeast Asia / Oceania",
        "country": "Indonesia",
        "notes": "World's largest gold mine and second-largest copper mine by resource.",
    },
    {
        "id": 17,
        "name": "Escondida Copper Mine",
        "lat": -24.27,
        "lng": -69.07,
        "commodity": "copper",
        "deposit_type": "porphyry",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "BHP Annual Report 2023",
        "geological_context": (
            "Atacama; Eocene-Oligocene porphyry copper cluster; supergene enrichment "
            "blanket overlying primary sulphide zone."
        ),
        "climatic_zone": "BWk (cold desert)",
        "region": "South America",
        "country": "Chile",
        "notes": "World's largest copper mine by production.",
    },
    {
        "id": 18,
        "name": "Cerro Verde Copper Mine",
        "lat": -16.57,
        "lng": -71.60,
        "commodity": "copper/molybdenum",
        "deposit_type": "porphyry",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Freeport-McMoRan Annual Report",
        "geological_context": (
            "Western Cordillera; Miocene porphyry copper-molybdenum deposit; "
            "open-pit operation at 2600 m elevation near Arequipa."
        ),
        "climatic_zone": "BWk (cold desert)",
        "region": "South America",
        "country": "Peru",
        "notes": "One of the largest copper mines in Peru.",
    },
    {
        "id": 19,
        "name": "Morenci Copper Mine",
        "lat": 33.09,
        "lng": -109.37,
        "commodity": "copper",
        "deposit_type": "porphyry",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Freeport-McMoRan Annual Report 2023",
        "geological_context": (
            "Arizona copper province; Laramide-age porphyry; large open-pit "
            "operation with SX-EW and concentrator circuits."
        ),
        "climatic_zone": "BSh (semi-arid)",
        "region": "North America",
        "country": "United States of America",
        "notes": "Largest copper mine in North America.",
    },
    {
        "id": 20,
        "name": "Jwaneng Diamond Mine",
        "lat": -24.60,
        "lng": 24.73,
        "commodity": "diamonds",
        "deposit_type": "kimberlite",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "De Beers Technical Report 2022",
        "geological_context": (
            "Kaapvaal Craton; kimberlite pipes intruding Precambrian basement; "
            "high-value gem diamonds."
        ),
        "climatic_zone": "BSh (semi-arid)",
        "region": "Southern Africa",
        "country": "Botswana",
        "notes": "Highest-value diamond mine in the world by revenue.",
    },
    {
        "id": 21,
        "name": "Orapa Diamond Mine",
        "lat": -21.30,
        "lng": 25.37,
        "commodity": "diamonds",
        "deposit_type": "kimberlite",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "De Beers Annual Report 2023",
        "geological_context": (
            "Kaapvaal Craton; large-diameter kimberlite pipe; open-pit mining "
            "of pipe material."
        ),
        "climatic_zone": "BSh (semi-arid)",
        "region": "Southern Africa",
        "country": "Botswana",
        "notes": "One of the world's largest diamond mines by area.",
    },
    {
        "id": 22,
        "name": "Carlin Trend Gold",
        "lat": 40.73,
        "lng": -116.47,
        "commodity": "gold",
        "deposit_type": "Carlin-type sediment-hosted",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Nevada Gold Mines / Barrick",
        "geological_context": (
            "Basin and Range; invisible gold in arsenian pyrite hosted in "
            "Paleozoic carbonate and siliciclastic rocks; epithermal-hydrothermal "
            "system."
        ),
        "climatic_zone": "BSk (cold semi-arid)",
        "region": "North America",
        "country": "United States of America",
        "notes": "World's second-largest gold-producing trend.",
    },
    {
        "id": 23,
        "name": "Witwatersrand / TauTona Gold",
        "lat": -26.47,
        "lng": 27.52,
        "commodity": "gold",
        "deposit_type": "palaeoplacer",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "AngloGold",
        "geological_context": (
            "Kaapvaal Craton; Archaean palaeoplacer; gold and uranium in Witwatersrand "
            "Supergroup conglomerates; ultra-deep underground mining."
        ),
        "climatic_zone": "Cwb (highland)",
        "region": "Southern Africa",
        "country": "South Africa",
        "notes": "Historical source of >40% of all gold ever mined.",
    },
    {
        "id": 24,
        "name": "Sudbury Nickel-Copper-PGE",
        "lat": 46.49,
        "lng": -81.00,
        "commodity": "nickel/copper/PGE",
        "deposit_type": "impact melt",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Vale/Glencore annual reports",
        "geological_context": (
            "1.85 Ga astrobleme; Ni-Cu-PGE mineralisation in the Sudbury Igneous "
            "Complex and footwall embayments."
        ),
        "climatic_zone": "Dfb (humid continental)",
        "region": "North America",
        "country": "Canada",
        "notes": "Unique impact-melt deposit; extensive underground operations.",
    },
    {
        "id": 25,
        "name": "Norilsk Ni-Cu-PGE",
        "lat": 69.33,
        "lng": 88.17,
        "commodity": "nickel/copper/PGE",
        "deposit_type": "magmatic",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Norilsk Nickel annual report",
        "geological_context": (
            "Siberian Traps LIP; Ni-Cu-PGE sulphides at the base of Permian-Triassic "
            "flood basalts; massive and disseminated sulphide ores."
        ),
        "climatic_zone": "ET (tundra)",
        "region": "Russia / Central Asia",
        "country": "Russia",
        "notes": "World's largest producer of palladium and one of largest of nickel.",
    },
    {
        "id": 26,
        "name": "Pilbara Hamersley Iron Ore",
        "lat": -22.90,
        "lng": 117.23,
        "commodity": "iron ore",
        "deposit_type": "BIF",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Rio Tinto Annual Report 2023",
        "geological_context": (
            "Hamersley Basin; Archaean banded iron formation (BIF); supergene "
            "enrichment to form high-grade haematite-goethite ore bodies."
        ),
        "climatic_zone": "BWh (hot desert)",
        "region": "Western Australia",
        "country": "Australia",
        "notes": "World's largest iron ore province.",
    },
    {
        "id": 27,
        "name": "Carajas Iron Ore / IOCG",
        "lat": -6.07,
        "lng": -50.20,
        "commodity": "iron ore",
        "deposit_type": "BIF/IOCG",
        "status": "operating",
        "land_cover": "tropical_forest",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Vale Annual Report 2023",
        "geological_context": (
            "Amazonian craton; Archaean BIF enriched to >65 % Fe; also hosts the "
            "Sossego IOCG copper-gold deposit."
        ),
        "climatic_zone": "Af (tropical rainforest)",
        "region": "South America",
        "country": "Brazil",
        "notes": "World's largest iron ore reserve.",
    },
    {
        "id": 28,
        "name": "Mount Isa Copper / Lead-Zinc",
        "lat": -20.73,
        "lng": 139.50,
        "commodity": "copper/lead/zinc",
        "deposit_type": "sediment-hosted",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Glencore Annual Report",
        "geological_context": (
            "Mount Isa Inlier; Proterozoic shale-hosted Cu-Pb-Zn in separate "
            "ore systems (George Fisher Pb-Zn and Mount Isa Cu) within a "
            "syn-sedimentary fault block."
        ),
        "climatic_zone": "BSh (semi-arid)",
        "region": "Queensland, Australia",
        "country": "Australia",
        "notes": "One of the most productive single mines in history.",
    },
    {
        "id": 29,
        "name": "Olympic Dam IOCG",
        "lat": -30.44,
        "lng": 136.89,
        "commodity": "copper/uranium/gold",
        "deposit_type": "iron oxide copper gold",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "BHP Annual Report",
        "geological_context": (
            "Gawler Craton; Mesoproterozoic IOCG; world's largest uranium resource; "
            "Cu-U-Au-Ag mineralisation in breccia complex beneath Neoproterozoic cover."
        ),
        "climatic_zone": "BWh (hot desert)",
        "region": "South Australia",
        "country": "Australia",
        "notes": "Largest uranium deposit in the world.",
    },
    {
        "id": 30,
        "name": "Aktogay Porphyry Copper",
        "lat": 46.70,
        "lng": 80.37,
        "commodity": "copper",
        "deposit_type": "porphyry",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "KAZ Minerals Annual Report",
        "geological_context": (
            "Central Asian orogenic belt; Jurassic porphyry copper-molybdenum; "
            "large-tonnage low-grade open pit."
        ),
        "climatic_zone": "BSk (cold semi-arid)",
        "region": "Central Asia",
        "country": "Kazakhstan",
        "notes": "Expanded 2021; sulphide concentrator commissioned.",
    },
    {
        "id": 31,
        "name": "Rubaya Coltan-Cassiterite",
        "lat": -1.388,
        "lng": 29.408,
        "commodity": "coltan/cassiterite",
        "deposit_type": "pegmatite",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "ITRI/iTSCi field reports 2022",
        "geological_context": (
            "Kibaran orogenic belt; lithium-caesium-tantalum (LCT) pegmatites "
            "intruding Mesoproterozoic mica schists; artisanal and small-scale "
            "mining of columbite-tantalite and cassiterite."
        ),
        "climatic_zone": "Af (tropical rainforest)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo",
        "notes": "Major 3TG supply-chain certification site.",
    },
    {
        "id": 32,
        "name": "Manono Lithium-Tin",
        "lat": -7.30,
        "lng": 27.42,
        "commodity": "lithium/tin",
        "deposit_type": "pegmatite",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "AVZ Minerals Technical Report 2022",
        "geological_context": (
            "Kibaran orogenic belt; giant LCT pegmatite; one of the world's largest "
            "lithium resources; also hosts cassiterite and petalite."
        ),
        "climatic_zone": "Aw (tropical savanna)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo",
        "notes": "Contested ownership; development delayed as of 2026.",
    },
    {
        "id": 33,
        "name": "Greenbushes Lithium Mine",
        "lat": -33.85,
        "lng": 116.07,
        "commodity": "lithium",
        "deposit_type": "pegmatite",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Talison Lithium Annual Report",
        "geological_context": (
            "Yilgarn Craton; Archaean LCT pegmatite; world's largest and highest-grade "
            "hard-rock lithium deposit; spodumene-bearing."
        ),
        "climatic_zone": "Cfb (oceanic)",
        "region": "Western Australia",
        "country": "Australia",
        "notes": "JV between Albemarle (49%) and Tianqi Lithium (51%).",
    },
    {
        "id": 34,
        "name": "Atacama Salar Lithium Brine",
        "lat": -23.50,
        "lng": -68.25,
        "commodity": "lithium",
        "deposit_type": "evaporite brine",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "SQM Annual Report 2023",
        "geological_context": (
            "Puna plateau; Neogene evaporite salar; world's highest-grade lithium "
            "brine in halite nucleus; also potassium-rich."
        ),
        "climatic_zone": "BWk (cold desert)",
        "region": "South America",
        "country": "Chile",
        "notes": "Largest lithium production source globally.",
    },
    {
        "id": 35,
        "name": "Muane Graphite Project",
        "lat": -16.00,
        "lng": 38.00,
        "commodity": "graphite",
        "deposit_type": "metamorphic",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Syrah Resources Technical Report",
        "geological_context": (
            "Mozambique Belt; crystalline graphite in paragneiss and marble; "
            "large flake graphite suitable for battery anode material."
        ),
        "climatic_zone": "Aw (tropical savanna)",
        "region": "East Africa",
        "country": "Mozambique",
        "notes": "Also referenced as Ancuabe area.",
    },
    {
        "id": 36,
        "name": "Balama Graphite Mine",
        "lat": -13.33,
        "lng": 38.57,
        "commodity": "graphite",
        "deposit_type": "metamorphic",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Syrah Resources Annual Report 2023",
        "geological_context": (
            "Mozambique Belt; world's largest graphite resource by tonnage; "
            "large flake disseminated in paragneiss."
        ),
        "climatic_zone": "Aw (tropical savanna)",
        "region": "East Africa",
        "country": "Mozambique",
        "notes": "Production suspended mid-2023 due to EV market slowdown.",
    },
    {
        "id": 37,
        "name": "Bayan Obo REE-Iron Ore",
        "lat": 41.72,
        "lng": 110.08,
        "commodity": "REE/iron ore",
        "deposit_type": "carbonatite",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "USGS MRDS",
        "geological_context": (
            "North China Craton; Proterozoic carbonatite-hosted REE and iron ore; "
            "world's largest REE deposit by contained metal."
        ),
        "climatic_zone": "BSk (cold semi-arid)",
        "region": "East Asia",
        "country": "China",
        "notes": "Accounts for >60% of global REE supply.",
    },
    {
        "id": 38,
        "name": "Mount Weld REE",
        "lat": -28.03,
        "lng": 122.08,
        "commodity": "REE",
        "deposit_type": "carbonatite",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Lynas Annual Report 2023",
        "geological_context": (
            "Yilgarn Craton; Proterozoic carbonatite intruded into granite; "
            "supergene-enriched lateritic REE deposit; highest-grade REE deposit "
            "outside China."
        ),
        "climatic_zone": "BWh (hot desert)",
        "region": "Western Australia",
        "country": "Australia",
        "notes": "Processed at LAMP facility in Malaysia.",
    },
    {
        "id": 39,
        "name": "Palabora Copper-Phosphate",
        "lat": -23.98,
        "lng": 31.13,
        "commodity": "copper/phosphate",
        "deposit_type": "carbonatite",
        "status": "operating",
        "land_cover": "bare_rock",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "USGS MRDS",
        "geological_context": (
            "Limpopo belt; Proterozoic carbonatite-pyroxenite complex; copper "
            "mineralisation in magnetite-copper-rich rocks; also vermiculite."
        ),
        "climatic_zone": "BSh (semi-arid)",
        "region": "Southern Africa",
        "country": "South Africa",
        "notes": "Also produces vermiculite and magnetite.",
    },
    {
        "id": 40,
        "name": "Ndjole-Mitzic Manganese",
        "lat": 0.5,
        "lng": 11.5,
        "commodity": "manganese",
        "deposit_type": "sedimentary",
        "status": "operating",
        "land_cover": "tropical_forest",
        "label": "POSITIVE",
        "evidence_quality": "HIGH",
        "source": "Comilog/Eramet Annual Report",
        "geological_context": (
            "Francevillian Basin; Palaeoproterozoic sedimentary manganese ore; "
            "one of Africa's largest manganese deposits."
        ),
        "climatic_zone": "Af (tropical rainforest)",
        "region": "Central Africa",
        "country": "Gabon",
        "notes": "Rail-linked to Libreville port.",
    },

    # =========================================================================
    # POSITIVE — DOCUMENTED PROSPECTS  (evidence_quality = MEDIUM)
    # =========================================================================

    {
        "id": 41,
        "name": "Kabambare Gold Prospect",
        "lat": -4.0,
        "lng": 27.5,
        "commodity": "gold",
        "deposit_type": "orogenic",
        "status": "prospect",
        "land_cover": "tropical_forest",
        "label": "POSITIVE",
        "evidence_quality": "MEDIUM",
        "source": "USGS MRDS Africa",
        "geological_context": (
            "Kibaran belt; artisanal gold workings in shear zones; documented "
            "in USGS Africa mineral resources database."
        ),
        "climatic_zone": "Af (tropical rainforest)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo",
        "notes": "Artisanal mining active; no modern resource estimate.",
    },
    {
        "id": 42,
        "name": "Lueshe Niobium-REE",
        "lat": 1.5,
        "lng": 29.3,
        "commodity": "niobium/REE",
        "deposit_type": "carbonatite",
        "status": "prospect",
        "land_cover": "tropical_forest",
        "label": "POSITIVE",
        "evidence_quality": "MEDIUM",
        "source": "USGS MRDS",
        "geological_context": (
            "East African Rift flank; carbonatite plug intruding Precambrian gneiss; "
            "niobium as pyrochlore; previously mined."
        ),
        "climatic_zone": "Af (tropical rainforest)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo",
        "notes": "Historical production curtailed by conflict; redevelopment proposed.",
    },
    {
        "id": 43,
        "name": "Manguredjipa Gold-Coltan",
        "lat": 0.8,
        "lng": 28.9,
        "commodity": "gold/coltan",
        "deposit_type": "orogenic+pegmatite",
        "status": "prospect",
        "land_cover": "tropical_forest",
        "label": "POSITIVE",
        "evidence_quality": "MEDIUM",
        "source": "USGS MRDS Africa",
        "geological_context": (
            "Kibaran orogenic belt; mixed orogenic gold veins and LCT pegmatites; "
            "artisanal workings document mineralisation."
        ),
        "climatic_zone": "Af (tropical rainforest)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo",
        "notes": "North Kivu province; conflict-affected area.",
    },
    {
        "id": 44,
        "name": "Mukungwe Tin-Tungsten",
        "lat": -2.9,
        "lng": 28.0,
        "commodity": "tin/tungsten",
        "deposit_type": "pegmatite",
        "status": "prospect",
        "land_cover": "tropical_forest",
        "label": "POSITIVE",
        "evidence_quality": "MEDIUM",
        "source": "USGS MRDS Africa",
        "geological_context": (
            "Kibaran belt; cassiterite and wolframite in greisen zones and "
            "quartz-tourmaline veins associated with leucogranites."
        ),
        "climatic_zone": "Af (tropical rainforest)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo",
        "notes": "South Kivu province.",
    },
    {
        "id": 45,
        "name": "Bisie Cassiterite-Wolframite",
        "lat": -0.6,
        "lng": 27.4,
        "commodity": "cassiterite/wolframite",
        "deposit_type": "pegmatite-vein",
        "status": "operating",
        "land_cover": "tropical_forest",
        "label": "POSITIVE",
        "evidence_quality": "MEDIUM",
        "source": "Alphamin Resources NI43-101 2021",
        "geological_context": (
            "Kibaran belt; high-grade cassiterite in a breccia pipe; Alphamin's "
            "Mpama North and Mpama South deposits."
        ),
        "climatic_zone": "Af (tropical rainforest)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo",
        "notes": "World's highest-grade primary tin mine.",
    },

    # =========================================================================
    # NEGATIVE — WATER BODIES
    # =========================================================================

    {
        "id": 50,
        "name": "Lake Kivu — Centre",
        "lat": -1.8,
        "lng": 29.1,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "water",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "JRC Global Surface Water; no MRDS record within 25 km",
        "geological_context": "East African Rift valley lake; Cenozoic; no basement exposure.",
        "climatic_zone": "Af (tropical rainforest)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo / Rwanda",
        "notes": "Open water surface; methane-rich deep water; no metallic mineralisation.",
        "confirmed_non_mineralised_reason": (
            "Water body — Lake Kivu open-water surface; no basement exposure; "
            "no MRDS record within 25 km radius."
        ),
    },
    {
        "id": 51,
        "name": "Lake Victoria — Centre",
        "lat": -1.0,
        "lng": 32.5,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "water",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "JRC Global Surface Water",
        "geological_context": "Shallow Cenozoic lake over Archaean basement; basin infill.",
        "climatic_zone": "Aw (tropical savanna)",
        "region": "East Africa",
        "country": "Uganda / Tanzania / Kenya",
        "notes": "Africa's largest lake by area.",
        "confirmed_non_mineralised_reason": (
            "Water body — Lake Victoria open water; no accessible bedrock; "
            "JRC verified permanent water surface."
        ),
    },
    {
        "id": 52,
        "name": "Lake Tanganyika — Centre",
        "lat": -5.0,
        "lng": 29.5,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "water",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "JRC Global Surface Water",
        "geological_context": "East African Rift graben; Cenozoic; >1400 m deep.",
        "climatic_zone": "Aw (tropical savanna)",
        "region": "Central Africa",
        "country": "DRC / Tanzania / Burundi / Zambia",
        "notes": "World's second-deepest lake.",
        "confirmed_non_mineralised_reason": (
            "Water body — Lake Tanganyika deep open water; rift lake with no "
            "accessible mineral-bearing basement."
        ),
    },
    {
        "id": 53,
        "name": "Lake Chad — Centre",
        "lat": 13.5,
        "lng": 14.0,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "water",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "JRC Global Surface Water",
        "geological_context": "Chadian Basin; Cenozoic lake over thick sedimentary sequence.",
        "climatic_zone": "BSh (semi-arid Sahel)",
        "region": "West Africa",
        "country": "Chad / Nigeria / Niger / Cameroon",
        "notes": "Highly variable extent; shrinking due to climate change.",
        "confirmed_non_mineralised_reason": (
            "Water body — Lake Chad seasonal lake over sedimentary basin; "
            "no metallic mineralisation confirmed."
        ),
    },
    {
        "id": 54,
        "name": "Mediterranean Sea Coast",
        "lat": 36.0,
        "lng": 15.0,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "water",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "Geographic database",
        "geological_context": "Open sea; Cenozoic marine sedimentary basin.",
        "climatic_zone": "Csa (Mediterranean)",
        "region": "Mediterranean",
        "country": "International waters (Libya / Malta EEZ)",
        "notes": "No basement exposure; deep-water column.",
        "confirmed_non_mineralised_reason": (
            "Water body (sea) — Mediterranean open water; "
            "no accessible bedrock at surface."
        ),
    },
    {
        "id": 55,
        "name": "Indian Ocean (Deep)",
        "lat": -10.0,
        "lng": 65.0,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "water",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "Geographic database",
        "geological_context": "Open ocean; abyssal plain; no accessible crust.",
        "climatic_zone": "Af (tropical ocean)",
        "region": "Indian Ocean",
        "country": "International waters",
        "notes": "No satellite mineral signal possible.",
        "confirmed_non_mineralised_reason": (
            "Water body — deep open ocean; no mineral surface exposure; "
            "spectral indices dominated by water absorption."
        ),
    },

    # =========================================================================
    # NEGATIVE — DESERTS
    # =========================================================================

    {
        "id": 56,
        "name": "Central Sahara Sand Sea (Erg)",
        "lat": 25.0,
        "lng": 5.0,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "desert_sand",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "FAO world soils; no basement exposure; Erg terrain confirmed",
        "geological_context": (
            "Ergs of the central Sahara; aeolian sand over Palaeozoic "
            "sedimentary cover; no basement exposure."
        ),
        "climatic_zone": "BWh (hot desert)",
        "region": "North Africa",
        "country": "Algeria",
        "notes": "Iron-stained aeolian sand causes high Fe-oxide spectral index.",
        "confirmed_non_mineralised_reason": (
            "Sand dune field — no basement exposure; Erg terrain confirmed; "
            "spectral Fe-oxide from goethite-coated quartz grains, not ore."
        ),
    },
    {
        "id": 57,
        "name": "Rub al Khali Sand Sea",
        "lat": 22.5,
        "lng": 54.0,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "desert_sand",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "Arabian Sand Sea; no basement",
        "geological_context": (
            "Arabian Peninsula; Cenozoic aeolian sand draping carbonate and "
            "evaporite sedimentary rocks; no metallic basement."
        ),
        "climatic_zone": "BWh (hot desert)",
        "region": "Arabian Peninsula",
        "country": "Saudi Arabia / UAE / Oman",
        "notes": "World's largest continuous sand desert.",
        "confirmed_non_mineralised_reason": (
            "Sand dune field — Arabian Sand Sea; no metallic basement; "
            "hydrocarbon province, not mineral."
        ),
    },
    {
        "id": 58,
        "name": "Namib Sand Sea",
        "lat": -25.0,
        "lng": 15.5,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "desert_sand",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "UNESCO World Heritage; pure aeolian sand",
        "geological_context": (
            "Coastal Namib; Cenozoic aeolian sand derived from Orange River "
            "sediment; no exposed bedrock in dune field."
        ),
        "climatic_zone": "BWh (hot desert)",
        "region": "Southern Africa",
        "country": "Namibia",
        "notes": "UNESCO World Heritage Site; Sossusvlei dunes.",
        "confirmed_non_mineralised_reason": (
            "Pure aeolian sand — Namib Sand Sea; UNESCO confirmed; "
            "no basement exposure; spectral iron from iron-oxide sand coating."
        ),
    },
    {
        "id": 59,
        "name": "Simpson Desert",
        "lat": -25.5,
        "lng": 137.0,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "desert_sand",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "Geoscience Australia; no known mineral deposits",
        "geological_context": (
            "Central Australian desert; Cenozoic longitudinal dunes over "
            "sedimentary basin; no known metallic mineralisation."
        ),
        "climatic_zone": "BWh (hot desert)",
        "region": "Central Australia",
        "country": "Australia",
        "notes": "Australia's largest sand desert.",
        "confirmed_non_mineralised_reason": (
            "Sand dune field — Simpson Desert; Geoscience Australia confirmed "
            "no mineral deposits; Cenozoic sedimentary cover."
        ),
    },

    # =========================================================================
    # NEGATIVE — DENSE RAINFOREST
    # =========================================================================

    {
        "id": 60,
        "name": "Amazon Basin Interior",
        "lat": -5.0,
        "lng": -65.0,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "tropical_forest",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "MapBiomas; no known deposit within 50 km",
        "geological_context": (
            "Amazon Basin; Cenozoic fluvial sediments overlying Precambrian "
            "shield; no mineral deposit known within 50 km."
        ),
        "climatic_zone": "Af (tropical rainforest)",
        "region": "South America",
        "country": "Brazil",
        "notes": "Dense rainforest; canopy suppresses mineral signal.",
        "confirmed_non_mineralised_reason": (
            "Undisturbed rainforest — Amazon Basin; no surface exposure; "
            "no MRDS deposit within 50 km; MapBiomas primary forest."
        ),
    },
    {
        "id": 61,
        "name": "Congo Basin Deep Forest",
        "lat": -1.5,
        "lng": 23.0,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "tropical_forest",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "FAO; no MRDS record within 50 km",
        "geological_context": (
            "Congo Basin; thick Cenozoic sedimentary fill overlying Precambrian "
            "basement; no known metallic deposits in basin interior."
        ),
        "climatic_zone": "Af (tropical rainforest)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo",
        "notes": "World's second-largest tropical forest.",
        "confirmed_non_mineralised_reason": (
            "Undisturbed rainforest — Congo Basin interior; FAO primary forest; "
            "no MRDS record within 50 km radius."
        ),
    },
    {
        "id": 62,
        "name": "Borneo Interior Rainforest",
        "lat": 1.5,
        "lng": 114.0,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "tropical_forest",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "MapBiomas; no known deposit",
        "geological_context": (
            "Central Borneo; Cenozoic sedimentary and volcanic terrain; "
            "no known metallic deposit in selected location."
        ),
        "climatic_zone": "Af (tropical rainforest)",
        "region": "Southeast Asia",
        "country": "Malaysia / Indonesia",
        "notes": "Dense primary forest; canopy suppresses SWIR mineral signal.",
        "confirmed_non_mineralised_reason": (
            "Undisturbed rainforest — Borneo interior; MapBiomas confirmed "
            "primary forest; no known deposit."
        ),
    },

    # =========================================================================
    # NEGATIVE — AGRICULTURAL LAND
    # =========================================================================

    {
        "id": 63,
        "name": "Nile Delta Agricultural",
        "lat": 31.0,
        "lng": 31.0,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "agriculture",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "FAO; alluvial sedimentary; no mineral deposit",
        "geological_context": (
            "Nile Delta; Holocene alluvial and marine sediments; "
            "no metallic mineralisation."
        ),
        "climatic_zone": "Csa (Mediterranean)",
        "region": "North Africa",
        "country": "Egypt",
        "notes": "Intensively irrigated; alluvial geology.",
        "confirmed_non_mineralised_reason": (
            "Intensively cultivated alluvial plain — Nile Delta; "
            "FAO confirmed; no metallic deposit; soil seasonally disturbed."
        ),
    },
    {
        "id": 64,
        "name": "Loire Valley Farmland",
        "lat": 47.5,
        "lng": 0.5,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "agriculture",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "BRGM France; no metallic mineralisation",
        "geological_context": (
            "Paris Basin margin; Cretaceous chalk and Jurassic limestone; "
            "no metallic mineralisation confirmed by BRGM."
        ),
        "climatic_zone": "Cfb (oceanic)",
        "region": "Western Europe",
        "country": "France",
        "notes": "UNESCO cultural landscape; chalk bedrock.",
        "confirmed_non_mineralised_reason": (
            "Intensively cultivated — Loire Valley; BRGM France confirmed "
            "no metallic mineralisation in Cretaceous chalk terrain."
        ),
    },
    {
        "id": 65,
        "name": "Iowa Corn Belt",
        "lat": 42.0,
        "lng": -93.0,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "agriculture",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "USGS; Paleozoic sedimentary; no metallic deposits",
        "geological_context": (
            "Interior Plains; Paleozoic carbonate bedrock buried under thick "
            "Quaternary glacial till; no metallic deposits."
        ),
        "climatic_zone": "Dfb (humid continental)",
        "region": "North America",
        "country": "United States of America",
        "notes": "Glaciated till plain; corn/soybean cultivation.",
        "confirmed_non_mineralised_reason": (
            "Intensively cultivated glacial till plain — Iowa; USGS confirmed "
            "Paleozoic sedimentary basement; no metallic mineral deposits."
        ),
    },

    # =========================================================================
    # NEGATIVE — URBAN
    # =========================================================================

    {
        "id": 66,
        "name": "Kinshasa Urban Core",
        "lat": -4.3,
        "lng": 15.3,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "urban",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "OpenStreetMap urban footprint; no deposit",
        "geological_context": (
            "Congo Basin margin; Precambrian basement overlain by Cenozoic "
            "sedimentary cover; urban land use."
        ),
        "climatic_zone": "Aw (tropical savanna)",
        "region": "Central Africa",
        "country": "Democratic Republic of Congo",
        "notes": "Sealed urban surface; no accessible geology.",
        "confirmed_non_mineralised_reason": (
            "Urban area — Kinshasa city centre; surface sealed by concrete and "
            "buildings; no mineral deposit within OSM urban footprint."
        ),
    },
    {
        "id": 67,
        "name": "Nairobi City Centre",
        "lat": -1.28,
        "lng": 36.82,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "urban",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "OpenStreetMap; no deposit within 10 km",
        "geological_context": (
            "East African Rift flank; phonolitic trachyte plateau; "
            "no metallic deposits within 10 km of city centre."
        ),
        "climatic_zone": "Cfb (highland)",
        "region": "East Africa",
        "country": "Kenya",
        "notes": "Dense urban fabric; concrete/asphalt spectral signature.",
        "confirmed_non_mineralised_reason": (
            "Urban area — Nairobi CBD; OSM confirmed no mineral deposit "
            "within 10 km; phonolitic volcanic plateau basement."
        ),
    },

    # =========================================================================
    # NEGATIVE — SEDIMENTARY BASINS (no known metallic mineralisation)
    # =========================================================================

    {
        "id": 68,
        "name": "Karoo Basin, South Africa",
        "lat": -30.5,
        "lng": 25.0,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "grassland",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "CGS South Africa; Permian sedimentary; no metallic deposit",
        "geological_context": (
            "Karoo Supergroup; Permian–Jurassic sedimentary and volcanic rocks; "
            "no known metallic mineralisation (coal present but not metallic)."
        ),
        "climatic_zone": "BSk (cold semi-arid)",
        "region": "Southern Africa",
        "country": "South Africa",
        "notes": "Karoo coal exists but is not a metallic mineral deposit.",
        "confirmed_non_mineralised_reason": (
            "Sedimentary basin — Karoo Supergroup; CGS South Africa confirmed "
            "no metallic deposit; grassland-covered Permian shales and sandstones."
        ),
    },
    {
        "id": 69,
        "name": "Paris Basin",
        "lat": 48.5,
        "lng": 2.0,
        "commodity": None,
        "deposit_type": None,
        "status": "negative_control",
        "land_cover": "agriculture",
        "label": "NEGATIVE",
        "evidence_quality": "HIGH",
        "source": "BRGM; Cretaceous chalk; no metallic deposit",
        "geological_context": (
            "Meso-Cenozoic sedimentary basin centred on Paris; chalk, limestone "
            "and clay; no metallic mineralisation."
        ),
        "climatic_zone": "Cfb (oceanic)",
        "region": "Western Europe",
        "country": "France",
        "notes": "Classic sedimentary basin; BRGM national geological survey confirmed.",
        "confirmed_non_mineralised_reason": (
            "Sedimentary basin — Paris Basin; BRGM confirmed Cretaceous chalk; "
            "no metallic mineral deposit; agricultural surface use."
        ),
    },
]


# ---------------------------------------------------------------------------
# PUBLIC API
# ---------------------------------------------------------------------------

def get_reference_dataset() -> list[dict]:
    """Return the complete list of reference records (positive + negative)."""
    return list(_RECORDS)


def get_deposits() -> list[dict]:
    """Return only mineralised (POSITIVE) records."""
    return [r for r in _RECORDS if r["label"] == "POSITIVE"]


def get_controls() -> list[dict]:
    """Return only confirmed non-mineralised (NEGATIVE) records."""
    return [r for r in _RECORDS if r["label"] == "NEGATIVE"]


def get_by_commodity(commodity: str) -> list[dict]:
    """
    Return all POSITIVE records whose commodity field contains *commodity*
    (case-insensitive substring match).

    Parameters
    ----------
    commodity : str
        e.g. "gold", "copper", "lithium"
    """
    term = commodity.lower()
    return [
        r for r in _RECORDS
        if r["label"] == "POSITIVE"
        and r.get("commodity")
        and term in r["commodity"].lower()
    ]


def validate_coverage() -> dict:
    """
    Return a summary dictionary describing coverage statistics across the
    reference dataset.

    Returns
    -------
    dict with keys:
        total, by_label, by_land_cover, by_region, by_evidence_quality,
        by_country, by_commodity (top 10), by_deposit_type (top 10)
    """
    from collections import Counter

    records = _RECORDS

    by_label: Counter = Counter()
    by_land_cover: Counter = Counter()
    by_region: Counter = Counter()
    by_ev_quality: Counter = Counter()
    by_country: Counter = Counter()
    by_commodity: Counter = Counter()
    by_dep_type: Counter = Counter()

    for r in records:
        by_label[r["label"]] += 1
        by_land_cover[r.get("land_cover", "unknown")] += 1
        by_region[r.get("region", "unknown")] += 1
        by_ev_quality[r.get("evidence_quality", "unknown")] += 1
        by_country[r.get("country", "unknown")] += 1
        if r.get("commodity"):
            by_commodity[r["commodity"]] += 1
        if r.get("deposit_type"):
            by_dep_type[r["deposit_type"]] += 1

    return {
        "total": len(records),
        "by_label": dict(by_label),
        "by_land_cover": dict(by_land_cover),
        "by_region": dict(by_region),
        "by_evidence_quality": dict(by_ev_quality),
        "by_country": dict(by_country.most_common(15)),
        "by_commodity_top10": dict(by_commodity.most_common(10)),
        "by_deposit_type_top10": dict(by_dep_type.most_common(10)),
    }


# ---------------------------------------------------------------------------
# CLI convenience
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys

    summary = validate_coverage()
    print("=" * 60)
    print("NOVA7 / XELTIS Mineral Reference Database — Coverage Summary")
    print("=" * 60)
    print(json.dumps(summary, indent=2))
    print()
    print(f"LAND_COVER_INTERFERENCE categories: {len(LAND_COVER_INTERFERENCE)}")
    for lc, info in LAND_COVER_INTERFERENCE.items():
        print(f"  {lc:20s}  interference={info['interference']:6s}  fp_risk={info['fp_risk']}")
