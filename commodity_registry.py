"""
NOVA7 Commodity Capability Registry — Global Edition
Full 41-commodity registry reconciled from gold.py MCDA_WEIGHTS configuration.
Tier classification, geological environments, field follow-up, global applicability.
"""
from flask import Blueprint, jsonify, request

commodity_app = Blueprint("commodity_registry", __name__)

# ---------------------------------------------------------------------------
# Tier definitions
# ---------------------------------------------------------------------------
TIER_DEFINITIONS = {
    "TIER_1": "Validated ML Model — trained on ≥50 known occurrences; LOCBO CV ROC-AUC ≥ 0.75; spectral indices validated in peer literature",
    "TIER_2": "Pilot / MCDA — MCDA scoring available; ML model in development or limited training data (<50 occurrences)",
    "TIER_3": "Geological Suitability — no mine-based ML training; suitability inferred from host rock, structure, and terrain proxies via MCDA",
    "TIER_4": "Contextual Intelligence — cannot detect mineral from satellite; geological host-rock context only",
    "TIER_5": "Unsupported — no applicable remote sensing methodology; outside platform scope",
}

# ---------------------------------------------------------------------------
# Geological environment types (18 canonical + unknown)
# ---------------------------------------------------------------------------
GEO_ENVIRONMENTS = {
    "archean_greenstone":        "Archean greenstone belt — epigenetic gold, nickel, BIF iron, VMS",
    "sedimentary_basin":         "Sedimentary basin — coal, potash, phosphate, sediment-hosted Cu",
    "pegmatite_province":        "Pegmatite system — lithium, tantalum, tin, rare earths, gemstones",
    "laterite_terrain":          "Laterite/saprolite — nickel, cobalt, bauxite, scandium, gallium",
    "porphyry_belt":             "Porphyry system — copper, molybdenum, gold",
    "kimberlite_province":       "Kimberlite province — diamonds",
    "metamorphic_terrain":       "Metamorphic terrain — graphite, gemstones, orogenic gold",
    "vms_belt":                  "VMS (volcanogenic massive sulphide) — zinc, lead, copper, silver",
    "placer_alluvial":           "Placer/alluvial — gold, tin, diamonds, zircon, ilmenite, rutile",
    "coastal_sedimentary":       "Coastal sedimentary — heavy mineral sands, zircon, ilmenite, rutile",
    "lacustrine_sedimentary":    "Lacustrine sedimentary — heavy mineral sands, evaporites",
    "carbonatite_complex":       "Carbonatite complex — REE, niobium, phosphate, thorium",
    "iron_ore_formation":        "Iron ore formation (BIF/CID) — iron ore, vanadium, manganese",
    "epithermal_belt":           "Epithermal belt — gold, silver, tellurium",
    "orogenic_gold":             "Orogenic gold system — structurally controlled gold",
    "sediment_hosted_copper":    "Sediment-hosted copper (Central African Copperbelt type) — Cu, Co",
    "magmatic_ni_cu":            "Magmatic nickel-copper — Ni, Cu, PGE, cobalt",
    "skarn_province":            "Skarn — tungsten, tin, iron, copper, gold",
    "unknown":                   "Geological environment not determined from available data",
}

# ---------------------------------------------------------------------------
# Full commodity registry — 41 commodities reconciled from gold.py MCDA_WEIGHTS
# ---------------------------------------------------------------------------
COMMODITY_REGISTRY = {

    # ── PRECIOUS METALS ────────────────────────────────────────────────────

    "gold": {
        "display_name": "Gold",
        "tier": "TIER_1",
        "ml_model": "v2026-12-14-01",
        "ml_cv_roc_auc": 0.8259,
        "ml_training_n": 598,
        "mcda_configured": True,
        "spectral_indices": ["Iron_Oxide", "Silica_Index", "Hydroxyl_Index", "SAR_Structure"],
        "primary_geological_environments": ["archean_greenstone", "orogenic_gold", "epithermal_belt"],
        "secondary_environments": ["vms_belt", "sediment_hosted_copper", "skarn_province"],
        "deposit_types": ["Orogenic gold", "Epithermal low-sulphidation", "Epithermal high-sulphidation", "Intrusion-related"],
        "satellite_detectability": "Alteration halo (iron oxide + silicification + clay) detectable. Gold itself not visible from satellite.",
        "key_references": ["Testa et al. 2018 (Ore Geol Rev)", "Yousefi & Carranza 2015"],
        "limitations": "Dense vegetation attenuates signal by 15–40%. Alluvial overburden masks bedrock alteration.",
        "field_follow_up": "Soil geochemistry (Au pathfinders: As, Sb, Bi, Te), structural mapping, IP survey",
    },

    "silver": {
        "display_name": "Silver",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Iron_Oxide", "Silica_Index", "Hydroxyl_Index"],
        "primary_geological_environments": ["epithermal_belt", "vms_belt"],
        "secondary_environments": ["orogenic_gold"],
        "deposit_types": ["Epithermal Ag-Au", "VMS Ag-Pb-Zn"],
        "satellite_detectability": "Same argillic alteration halo as gold epithermal. No direct detection.",
        "key_references": ["Testa et al. 2018"],
        "limitations": "Cannot distinguish gold-dominant from silver-dominant epithermal from satellite.",
        "field_follow_up": "Ag pathfinders (Pb, Zn, Mn, Ba), induced polarisation",
    },

    "tellurium": {
        "display_name": "Tellurium",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Iron_Oxide", "Silica_Index"],
        "primary_geological_environments": ["epithermal_belt"],
        "deposit_types": ["Gold-telluride epithermal"],
        "satellite_detectability": "Same as gold epithermal. No independent telluride spectral signature.",
        "limitations": "Cannot distinguish Te from Au from satellite.",
        "field_follow_up": "Au-Te assay from rock chips in epithermal targets",
    },

    "platinum": {
        "display_name": "Platinum (PGE)",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["ASTER_Mafic_TIR", "SAR_Structure"],
        "primary_geological_environments": ["magmatic_ni_cu"],
        "deposit_types": ["Stratiform (Bushveld-type)", "Chromitite-hosted"],
        "satellite_detectability": "Mafic host rock detectable via ASTER TIR. No PGE spectral signature.",
        "key_references": ["González-Álvarez 2016", "Nykänen 2008"],
        "limitations": "Requires layered mafic intrusion context. Very specific geological setting.",
        "field_follow_up": "Magnetic survey, gravity, Cr/Ni pathfinder geochemistry",
    },

    "palladium": {
        "display_name": "Palladium (PGE)",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["ASTER_Mafic_TIR", "SAR_Structure"],
        "primary_geological_environments": ["magmatic_ni_cu"],
        "deposit_types": ["Stratiform (Bushveld-type)", "Contact-type"],
        "satellite_detectability": "Same as platinum. No independent Pd spectral signature.",
        "limitations": "Co-located with platinum — cannot distinguish Pd:Pt ratio from satellite.",
        "field_follow_up": "Same as platinum",
    },

    "rhodium": {
        "display_name": "Rhodium (PGE)",
        "tier": "TIER_3",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["ASTER_Mafic_TIR"],
        "primary_geological_environments": ["magmatic_ni_cu"],
        "deposit_types": ["UG2 chromitite reef (Bushveld-type)"],
        "satellite_detectability": "Geological suitability only. No Rh spectral signature.",
        "limitations": "Rh exclusively in Bushveld-type complexes. Highly specific geography.",
        "field_follow_up": "Requires confirmed Bushveld-type geology before targeting Rh specifically",
    },

    # ── BASE METALS ─────────────────────────────────────────────────────────

    "copper": {
        "display_name": "Copper (Porphyry/VMS/Sediment-hosted)",
        "tier": "TIER_1",
        "ml_model": "v2026-12-14-01",
        "ml_cv_roc_auc": 0.8259,
        "ml_training_n": 598,
        "mcda_configured": True,
        "spectral_indices": ["Iron_Oxide", "Hydroxyl_Index", "ASTER_Mafic_TIR", "SAR_Structure"],
        "primary_geological_environments": ["porphyry_belt", "vms_belt", "sediment_hosted_copper"],
        "deposit_types": ["Porphyry Cu-Mo", "IOCG", "Sediment-hosted (Copperbelt)", "VMS"],
        "satellite_detectability": "Propylitic/argillic alteration halo detectable. Gossans (malachite/azurite) may show distinctive hydroxyl signature.",
        "key_references": ["Carranza & Hale 2002", "Eldosouky et al. 2020"],
        "limitations": "Many deposit types — porphyry and sediment-hosted require different spectral signatures.",
        "field_follow_up": "IP survey (sulphide dissemination), Cu ± Mo ± Au geochemistry",
    },

    "cathode": {
        "display_name": "Copper Oxide (Cathode/Leachable)",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Hydroxyl_Index", "NDVI", "Carbonate_Index"],
        "primary_geological_environments": ["porphyry_belt", "sediment_hosted_copper"],
        "deposit_types": ["Supergene oxide zone", "Malachite/azurite gossan"],
        "satellite_detectability": "Malachite and azurite have characteristic VNIR-SWIR signatures. Strongest direct mineral signature in copper system.",
        "limitations": "Requires exposed supergene zone. Covered deposits cannot be detected.",
        "field_follow_up": "Acid leach assay, auger sampling of gossan",
    },

    "iron": {
        "display_name": "Iron Ore (BIF/CID)",
        "tier": "TIER_1",
        "ml_model": "v2026-12-14-01",
        "ml_cv_roc_auc": 0.8259,
        "ml_training_n": 598,
        "mcda_configured": True,
        "spectral_indices": ["Iron_Oxide", "Silica_Index", "SAR_Structure"],
        "primary_geological_environments": ["archean_greenstone", "iron_ore_formation"],
        "deposit_types": ["BIF-hosted (Itabirite/Marra Mamba)", "Channel Iron Deposit", "Oolitic"],
        "satellite_detectability": "Iron-rich lithologies have strong Fe-oxide spectral signature. BIF bands resolvable in multispectral.",
        "key_references": ["Hossain et al. 2022", "Madani 2020"],
        "limitations": "Gossanous outcrops can mimic iron ore. Depth, grade and continuity require drilling.",
        "field_follow_up": "Magnetic survey, XRF on outcrops, drill core for depth extent",
    },

    "zinc": {
        "display_name": "Zinc (MVT/VMS)",
        "tier": "TIER_1",
        "ml_model": "v2026-12-14-01",
        "ml_cv_roc_auc": 0.8259,
        "ml_training_n": 598,
        "mcda_configured": True,
        "spectral_indices": ["Hydroxyl_Index", "Carbonate_Index", "ASTER_Carbonate_TIR", "SAR_Structure"],
        "primary_geological_environments": ["sedimentary_basin", "vms_belt"],
        "deposit_types": ["MVT (Mississippi Valley-type)", "VMS", "SEDEX"],
        "satellite_detectability": "Carbonate host rock detectable via ASTER TIR. No direct sphalerite detection.",
        "key_references": ["Nefis et al. 2022"],
        "limitations": "MVT deposits are sub-surface; surface expression limited to dissolution breccias.",
        "field_follow_up": "EM survey, Zn+Pb+Cd geochemistry",
    },

    "lead": {
        "display_name": "Lead (MVT/VMS)",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Hydroxyl_Index", "Carbonate_Index", "SAR_Structure"],
        "primary_geological_environments": ["sedimentary_basin", "vms_belt"],
        "deposit_types": ["MVT", "VMS", "SEDEX"],
        "satellite_detectability": "Same carbonate host as zinc. Lead not independently detectable.",
        "limitations": "Cannot distinguish Pb:Zn ratio from satellite.",
        "field_follow_up": "Co-exploration with zinc",
    },

    "nickel": {
        "display_name": "Nickel (Laterite/Magmatic)",
        "tier": "TIER_1",
        "ml_model": "v2026-12-14-01",
        "ml_cv_roc_auc": 0.8259,
        "ml_training_n": 598,
        "mcda_configured": True,
        "spectral_indices": ["ASTER_Mafic_TIR", "NDVI", "TPI", "TWI"],
        "primary_geological_environments": ["laterite_terrain", "magmatic_ni_cu"],
        "deposit_types": ["Laterite (saprolite + limonite)", "Magmatic sulphide (Ni-Cu)"],
        "satellite_detectability": "Laterite terrain identifiable via terrain texture, NDVI pattern, mafic host. Saprolite-mafic interface detectable.",
        "key_references": ["Hewson et al. 2005", "Golightly 2010"],
        "limitations": "Laterite grade varies enormously. No grade estimation from satellite.",
        "field_follow_up": "Auger drilling on laterite profile; EM/IP for sulphide type",
    },

    "manganese": {
        "display_name": "Manganese",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Iron_Oxide", "Silica_Index", "Carbonate_Index"],
        "primary_geological_environments": ["sedimentary_basin", "archean_greenstone"],
        "deposit_types": ["Sedimentary Mn (Kalahari-type)", "Supergene enrichment"],
        "satellite_detectability": "Manganese oxides have Fe-oxide-like spectral signature. Not independently distinguishable from Fe.",
        "limitations": "Cannot distinguish Mn ore from Fe ore from satellite.",
        "field_follow_up": "XRF on outcrops, test pits",
    },

    "chromium": {
        "display_name": "Chromium",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["ASTER_Mafic_TIR", "SAR_Structure"],
        "primary_geological_environments": ["magmatic_ni_cu", "archean_greenstone"],
        "deposit_types": ["Stratiform chromitite (Bushveld-type)", "Podiform (ophiolite)"],
        "satellite_detectability": "Mafic/ultramafic host identifiable. Chromitite bands typically below optical resolution.",
        "key_references": ["Nykänen 2008"],
        "limitations": "Chromitite bands typically 10 cm–2 m — below satellite resolution. Geological suitability only.",
        "field_follow_up": "Magnetic survey, ground mapping in known ultramafic belt",
    },

    "germanium": {
        "display_name": "Germanium",
        "tier": "TIER_3",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Hydroxyl_Index", "Carbonate_Index"],
        "primary_geological_environments": ["sedimentary_basin", "vms_belt"],
        "deposit_types": ["Sphalerite-hosted (Ge byproduct of Zn)"],
        "satellite_detectability": "Ge is a sphalerite trace element. No independent Ge spectral signature.",
        "limitations": "Only detectable as a byproduct of zinc exploration. Cannot independently assess Ge from satellite.",
        "field_follow_up": "Zinc exploration programme; Ge assay from sphalerite concentrate",
    },

    "indium": {
        "display_name": "Indium",
        "tier": "TIER_3",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Hydroxyl_Index", "Carbonate_Index"],
        "primary_geological_environments": ["vms_belt"],
        "deposit_types": ["Sphalerite-hosted (In byproduct of Zn)"],
        "satellite_detectability": "Same as germanium. No independent In spectral signature.",
        "limitations": "Only assessable as zinc exploration byproduct.",
        "field_follow_up": "Zinc VMS programme; In assay from sphalerite",
    },

    # ── BATTERY / TECH METALS ────────────────────────────────────────────────

    "lithium": {
        "display_name": "Lithium",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Silica_Index", "Hydroxyl_Index", "SAR_Structure"],
        "primary_geological_environments": ["pegmatite_province"],
        "secondary_environments": ["lacustrine_sedimentary"],
        "deposit_types": ["Spodumene pegmatite", "Hectorite clay (evaporite)", "Brine (salars)"],
        "satellite_detectability": "Pegmatite bodies detectable as silica/feldspar anomalies in SWIR. Salars identifiable from NDVI/TPI/WorldCover.",
        "key_references": ["Cardoso-Fernandes et al. 2021 (Remote Sensing)"],
        "limitations": "Spodumene pegmatites may be <50 m wide — at or below Sentinel-2 resolution. Brine detection requires hyperspectral.",
        "field_follow_up": "Structural mapping, trenching, Li assay",
    },

    "cobalt": {
        "display_name": "Cobalt",
        "tier": "TIER_1",
        "ml_model": "v2026-12-14-01",
        "ml_cv_roc_auc": 0.8259,
        "ml_training_n": 598,
        "mcda_configured": True,
        "spectral_indices": ["NDVI", "SAR_Structure", "Iron_Oxide"],
        "primary_geological_environments": ["sediment_hosted_copper", "laterite_terrain"],
        "deposit_types": ["Sediment-hosted Cu-Co (Copperbelt)", "Laterite cobalt"],
        "satellite_detectability": "Geobotanical anomaly (NDVI) over Cu-Co sulphide known from DRC. No direct Co spectral signature.",
        "limitations": "Geobotanical anomaly requires specific endemic flora response. Not globally transferable.",
        "field_follow_up": "Cu-Co assay, soil geochemistry, IP survey",
    },

    "vanadium": {
        "display_name": "Vanadium",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["ASTER_Mafic_TIR", "SAR_Structure", "Silica_Index"],
        "primary_geological_environments": ["iron_ore_formation", "magmatic_ni_cu"],
        "deposit_types": ["V-Ti magnetite in layered intrusions", "BIF-hosted"],
        "satellite_detectability": "Magnetite-rich lithologies identifiable via iron oxide + mafic TIR.",
        "limitations": "Cannot estimate V content from satellite. Geological suitability only.",
        "field_follow_up": "Magnetic survey, XRF for V₂O₅",
    },

    "graphite": {
        "display_name": "Graphite (Flake / Vein)",
        "tier": "TIER_1",
        "ml_model": "v2026-12-14-01",
        "ml_cv_roc_auc": 0.8259,
        "ml_training_n": 598,
        "mcda_configured": True,
        "spectral_indices": ["TPI", "TRI", "SAR_Structure"],
        "primary_geological_environments": ["metamorphic_terrain"],
        "deposit_types": ["Metamorphic flake graphite", "Vein graphite"],
        "satellite_detectability": "Structural foliation in metamorphic terrain detectable via SAR. Dark graphite outcrops may show low reflectance. No direct mineral signature.",
        "limitations": "Graphite signature easily confused with dark minerals (magnetite, hornblende). Grade and flake size unknown.",
        "field_follow_up": "Geological mapping, LOI/TOC assay",
    },

    "gallium": {
        "display_name": "Gallium (Bauxite byproduct)",
        "tier": "TIER_3",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["TPI", "TRI", "NDVI"],
        "primary_geological_environments": ["laterite_terrain"],
        "deposit_types": ["Bauxite-hosted Ga byproduct"],
        "satellite_detectability": "Laterite/bauxite terrain identifiable. Ga is a trace byproduct — no independent detection.",
        "limitations": "Only assessable via bauxite exploration. Ga content requires laboratory analysis.",
        "field_follow_up": "Bauxite exploration; Ga assay from diaspore/gibbsite",
    },

    "scandium": {
        "display_name": "Scandium",
        "tier": "TIER_3",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["ASTER_Mafic_TIR", "TPI", "TRI"],
        "primary_geological_environments": ["laterite_terrain", "carbonatite_complex"],
        "deposit_types": ["Laterite over ophiolite/dunite", "Carbonatite-hosted"],
        "satellite_detectability": "Mafic/ultramafic host detectable. No Sc spectral signature.",
        "limitations": "Very few documented Sc deposits. Geological suitability only.",
        "field_follow_up": "ICP-MS assay from laterite profile; carbonatite mapping",
    },

    # ── CRITICAL MINERALS ────────────────────────────────────────────────────

    "niobium": {
        "display_name": "Niobium / Columbium",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["ASTER_Carbonate_TIR", "ASTER_Mafic_TIR", "SAR_Structure"],
        "primary_geological_environments": ["carbonatite_complex"],
        "deposit_types": ["Carbonatite-hosted pyrochlore", "Laterite over carbonatite"],
        "satellite_detectability": "Carbonatite complexes identifiable via circular TPI anomaly + carbonate TIR + mafic TIR.",
        "key_references": ["Zimmermann et al. 2016", "Aranha et al. 2022"],
        "limitations": "Nb grade requires drilling. Carbonatite complexity needs TIR data for discrimination.",
        "field_follow_up": "Gravity survey, Nb assay, circular TPI anomaly ground verification",
    },

    "tantalum": {
        "display_name": "Tantalum",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Silica_Index", "SAR_Structure", "Hydroxyl_Index"],
        "primary_geological_environments": ["pegmatite_province"],
        "deposit_types": ["LCT pegmatite (tantalite-columbite)", "Placer tantalum"],
        "satellite_detectability": "Pegmatite bodies detectable as silica anomalies. No direct Ta spectral signature.",
        "key_references": ["Cardoso-Fernandes et al. 2021"],
        "limitations": "Same as lithium pegmatite — resolution limited for narrow pegmatite bodies.",
        "field_follow_up": "Structural mapping, trenching, Ta+Nb+Li assay",
    },

    "coltan": {
        "display_name": "Coltan (Columbite-Tantalite)",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Silica_Index", "SAR_Structure"],
        "primary_geological_environments": ["pegmatite_province"],
        "deposit_types": ["LCT pegmatite", "Alluvial/placer coltan"],
        "satellite_detectability": "Same as tantalum. Coltan is a composite mineral — not independently spectrally distinguishable.",
        "limitations": "Alluvial coltan not detectable. Pegmatite context only.",
        "field_follow_up": "Alluvial sampling in pegmatite-bearing drainages",
    },

    "tungsten": {
        "display_name": "Tungsten (Skarn/Greisen)",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Silica_Index", "TPI", "TRI", "ASTER_Carbonate_TIR"],
        "primary_geological_environments": ["skarn_province"],
        "deposit_types": ["Skarn scheelite", "Greisen/vein wolframite"],
        "satellite_detectability": "Skarn carbonate contact detectable via ASTER TIR + silica. Ridge topography consistent with competent W-bearing rocks.",
        "key_references": ["Steiner et al. 2022"],
        "limitations": "Requires granite intrusion contact context. Grade requires drilling.",
        "field_follow_up": "W stream sediment, structural mapping at granite contact",
    },

    "molybdenum": {
        "display_name": "Molybdenum (Porphyry Mo)",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Silica_Index", "SAR_Structure", "Hydroxyl_Index"],
        "primary_geological_environments": ["porphyry_belt"],
        "deposit_types": ["Porphyry Mo", "Cu-Mo porphyry"],
        "satellite_detectability": "K-silicate/phyllic alteration halo detectable. No direct Mo spectral signature.",
        "limitations": "Molybdenite has no VNIR-SWIR spectral feature. Only porphyry context assessable.",
        "field_follow_up": "Mo + Cu geochemistry, IP survey",
    },

    "rare_earths": {
        "display_name": "Rare Earth Elements (REE)",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["ASTER_Carbonate_TIR", "ASTER_Mafic_TIR", "SAR_Structure"],
        "primary_geological_environments": ["carbonatite_complex", "laterite_terrain"],
        "deposit_types": ["Carbonatite-hosted LREE", "Laterite HREE", "Ion-adsorption clay (IAC)"],
        "satellite_detectability": "Carbonatite complexes detectable via ASTER TIR. IAC deposits on granitic terrains may show clay-rich terrain signature.",
        "key_references": ["Mars & Rowan 2011", "Zimmermann 2016", "Aranha 2022"],
        "limitations": "REE content requires ICP-MS assay. LREE vs HREE not distinguishable from satellite.",
        "field_follow_up": "Gravity survey for carbonatite, soil sampling for REE, ICP-MS",
    },

    "tin": {
        "display_name": "Tin (Cassiterite)",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Silica_Index", "SAR_Structure", "Hydroxyl_Index"],
        "primary_geological_environments": ["pegmatite_province", "skarn_province"],
        "deposit_types": ["Greisen/granite-hosted", "Skarn cassiterite", "Alluvial tin"],
        "satellite_detectability": "Silica-rich granite/greisen detectable. No cassiterite spectral signature.",
        "limitations": "Alluvial tin placers not detectable. Grade requires drilling.",
        "field_follow_up": "Stream sediment Sn, cassiterite panning",
    },

    "cassiterite": {
        "display_name": "Cassiterite (Tin Oxide)",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Silica_Index", "SAR_Structure"],
        "primary_geological_environments": ["pegmatite_province"],
        "deposit_types": ["Cassiterite-wolframite vein", "Greisen"],
        "satellite_detectability": "Same as tin — geological context only.",
        "limitations": "Same as tin.",
        "field_follow_up": "Stream sediment Sn, cassiterite panning",
    },

    # ── FERTILIZER MINERALS ──────────────────────────────────────────────────

    "potash": {
        "display_name": "Potash (Evaporite)",
        "tier": "TIER_3",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["Hydroxyl_Index"],
        "primary_geological_environments": ["sedimentary_basin", "lacustrine_sedimentary"],
        "deposit_types": ["Evaporite (sylvite/carnallite)", "Langbeinite"],
        "satellite_detectability": "Evaporite sequences may show low reflectance pattern. ASTER hydroxyl for potassium minerals. Very low spectral contrast.",
        "key_references": ["Mwaniki et al. 2015"],
        "limitations": "Potash deposits are subsurface. Surface expression minimal. Seismic/drilling essential.",
        "field_follow_up": "Seismic reflection, deep drilling",
    },

    "phosphate": {
        "display_name": "Phosphate",
        "tier": "TIER_3",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["ASTER_Carbonate_TIR", "ASTER_Mafic_TIR", "SAR_Structure"],
        "primary_geological_environments": ["carbonatite_complex", "sedimentary_basin"],
        "deposit_types": ["Carbonatite apatite", "Sedimentary phosphorite", "Guano-related"],
        "satellite_detectability": "Carbonatite context detectable. Sedimentary phosphorite may show distinctive reflectance in arid exposures.",
        "limitations": "Grade and depth require drilling.",
        "field_follow_up": "P₂O₅ assay, XRF mapping",
    },

    # ── INDUSTRIAL MINERALS ──────────────────────────────────────────────────

    "bauxite": {
        "display_name": "Bauxite (Aluminium Ore)",
        "tier": "TIER_1",
        "ml_model": "v2026-12-14-01",
        "ml_cv_roc_auc": 0.8259,
        "ml_training_n": 598,
        "mcda_configured": True,
        "spectral_indices": ["TPI", "TRI", "NDVI", "Iron_Oxide"],
        "primary_geological_environments": ["laterite_terrain"],
        "deposit_types": ["Lateritic bauxite (plateau/mesa)", "Alluvial/pisolitic"],
        "satellite_detectability": "Bauxite plateaux have distinctive TPI/TRI signature. Iron oxide + aluminium hydroxyl distinguishable in SWIR.",
        "key_references": ["Hewson et al. 2005"],
        "limitations": "Grade (Al₂O₃, reactive silica) requires drilling. Tropical forest cover reduces spectral signal.",
        "field_follow_up": "Auger drilling on laterite plateau, XRF for Al₂O₃/SiO₂",
    },

    "fluorite": {
        "display_name": "Fluorite (Fluorspar)",
        "tier": "TIER_3",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["ASTER_Carbonate_TIR", "SAR_Structure", "Silica_Index"],
        "primary_geological_environments": ["sedimentary_basin", "epithermal_belt"],
        "deposit_types": ["Carbonate-hosted vein", "Stratiform"],
        "satellite_detectability": "Carbonate host identifiable. Fluorite has weak near-IR signature but not distinguishable at Sentinel-2 resolution.",
        "limitations": "Cannot distinguish fluorite veins from other carbonate-hosted veins.",
        "field_follow_up": "Stream sediment F assay, UV fluorescence prospecting",
    },

    "baryte": {
        "display_name": "Baryte (Barium Sulphate)",
        "tier": "TIER_3",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["ASTER_Carbonate_TIR", "SAR_Structure"],
        "primary_geological_environments": ["sedimentary_basin", "vms_belt"],
        "deposit_types": ["Carbonate-hosted vein", "SEDEX bedded baryte"],
        "satellite_detectability": "Carbonate/structural host context only. Baryte has no unique spectral signature at operational resolution.",
        "limitations": "Cannot directly identify baryte from satellite.",
        "field_follow_up": "Ba geochemistry, field outcrop mapping",
    },

    # ── ENERGY MINERALS ──────────────────────────────────────────────────────

    "uranium": {
        "display_name": "Uranium",
        "tier": "TIER_2",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["SAR_Structure", "NDVI", "TPI"],
        "primary_geological_environments": ["sedimentary_basin", "metamorphic_terrain"],
        "deposit_types": ["Roll-front", "Unconformity-type (Athabasca)", "IOCG-U", "Surficial"],
        "satellite_detectability": "Structural context (unconformity surface) partially detectable. NDVI anomalies from uranium-tolerant flora reported.",
        "key_references": ["Mukherjee et al. 2019"],
        "limitations": "Uranium itself not spectrally active. Alteration halos are non-specific. Radiometric survey required.",
        "field_follow_up": "Airborne radiometric survey (U channel), EM survey for redox front",
    },

    "thorium": {
        "display_name": "Thorium",
        "tier": "TIER_3",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["ASTER_Carbonate_TIR", "ASTER_Mafic_TIR", "SAR_Structure"],
        "primary_geological_environments": ["carbonatite_complex"],
        "deposit_types": ["Carbonatite-hosted", "Placer monazite"],
        "satellite_detectability": "Carbonatite context detectable. Monazite-rich placer not identifiable from satellite.",
        "limitations": "Th content requires radiometric survey. No direct satellite detection.",
        "field_follow_up": "Airborne radiometric survey (Th channel), monazite assay",
    },

    "coal": {
        "display_name": "Coal",
        "tier": "TIER_5",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": [],
        "primary_geological_environments": ["sedimentary_basin"],
        "deposit_types": ["Bituminous / sub-bituminous / lignite seam"],
        "satellite_detectability": "Subsurface sedimentary seams. No remote sensing methodology applicable for resource assessment.",
        "limitations": "TIER 5 — UNSUPPORTED for resource assessment.",
        "field_follow_up": "Seismic, drilling, core logging",
    },

    # ── GEMSTONES ────────────────────────────────────────────────────────────

    "diamonds": {
        "display_name": "Diamonds",
        "tier": "TIER_3",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["ASTER_Mafic_TIR", "TPI", "SAR_Structure"],
        "primary_geological_environments": ["kimberlite_province"],
        "secondary_environments": ["placer_alluvial"],
        "deposit_types": ["Primary kimberlite pipe", "Alluvial/placer diamond"],
        "satellite_detectability": "Kimberlite pipe proxy indicators only: circular TPI anomaly (~100–1000 m diameter), mafic TIR, structural lineament intersections. Cannot directly detect diamonds.",
        "key_references": ["Ore Geol Rev 2021 (Lesotho)", "Nandhagopal 2015"],
        "limitations": "CANNOT confirm kimberlite. Cannot detect diamonds. Field geophysics essential.",
        "field_follow_up": "Airborne magnetic survey, micro-diamond sample from circular TPI anomaly",
    },

    "gemstones": {
        "display_name": "Gemstones (General Corundum/Beryl)",
        "tier": "TIER_4",
        "ml_model": None,
        "mcda_configured": True,
        "spectral_indices": ["SAR_Structure", "TPI", "Drainage_Density"],
        "primary_geological_environments": ["metamorphic_terrain", "pegmatite_province"],
        "deposit_types": ["Ruby/corundum in marble/amphibolite", "Sapphire in basalt/syenite", "Emerald in schist/pegmatite"],
        "satellite_detectability": "Cannot detect gemstones from satellite. Metamorphic host rock type and pegmatite proximity mappable from geological context.",
        "key_references": ["Belel WSM 2023"],
        "limitations": "TIER 4 — contextual intelligence only. No satellite sensor can detect gemstone minerals at operational resolution.",
        "field_follow_up": "Field prospecting, test pitting, gravel sampling",
    },

    "ruby": {
        "display_name": "Ruby (Corundum)",
        "tier": "TIER_4",
        "ml_model": None,
        "mcda_configured": False,
        "spectral_indices": [],
        "primary_geological_environments": ["metamorphic_terrain"],
        "deposit_types": ["Marble-hosted", "Amphibolite-hosted", "Alluvial/eluvial"],
        "satellite_detectability": "Cannot detect ruby from satellite. Marble/amphibolite host rock context mappable.",
        "limitations": "TIER 4 — contextual only. Ruby detection requires field sampling.",
        "field_follow_up": "Field prospecting in marble/metamorphic terrain, corundum indicator mineral",
    },

    "sapphire": {
        "display_name": "Sapphire (Corundum)",
        "tier": "TIER_4",
        "ml_model": None,
        "mcda_configured": False,
        "spectral_indices": [],
        "primary_geological_environments": ["metamorphic_terrain", "sedimentary_basin"],
        "deposit_types": ["Alkali basalt/syenite-hosted", "Alluvial/eluvial", "Marble-hosted"],
        "satellite_detectability": "Cannot detect sapphire from satellite. Basaltic/alkaline magmatic context detectable.",
        "limitations": "TIER 4 — contextual only.",
        "field_follow_up": "Alluvial sampling in volcanic/metamorphic terrains",
    },

    "aquamarine": {
        "display_name": "Aquamarine (Beryl)",
        "tier": "TIER_4",
        "ml_model": None,
        "mcda_configured": False,
        "spectral_indices": [],
        "primary_geological_environments": ["pegmatite_province"],
        "deposit_types": ["Granitic pegmatite"],
        "satellite_detectability": "Cannot detect aquamarine from satellite. Granitic pegmatite context detectable from silica signature.",
        "limitations": "TIER 4 — contextual only.",
        "field_follow_up": "Pegmatite field mapping, trenching",
    },

    "tourmaline": {
        "display_name": "Tourmaline",
        "tier": "TIER_4",
        "ml_model": None,
        "mcda_configured": False,
        "spectral_indices": [],
        "primary_geological_environments": ["pegmatite_province", "metamorphic_terrain"],
        "deposit_types": ["Boron-bearing pegmatite", "Hydrothermal vein"],
        "satellite_detectability": "Cannot detect tourmaline from satellite. Boron-bearing pegmatite context only.",
        "limitations": "TIER 4 — contextual only.",
        "field_follow_up": "Pegmatite field mapping, B/Li assay",
    },

    # ── PLACER / HMS ─────────────────────────────────────────────────────────

    "heavy_mineral_sands": {
        "display_name": "Heavy Mineral Sands (HMS)",
        "tier": "TIER_3",
        "ml_model": None,
        "mcda_configured": False,
        "spectral_indices": ["TPI", "TWI", "NDVI"],
        "primary_geological_environments": ["coastal_sedimentary", "lacustrine_sedimentary", "placer_alluvial"],
        "deposit_types": ["Strandline HMS (ilmenite/rutile/zircon/leucoxene)", "Dune sands", "Alluvial"],
        "satellite_detectability": "Coastal/dune sedimentary environment identifiable from WorldCover, TPI, drainage. No direct mineral detection.",
        "limitations": "Cannot determine mineral assemblage or grade from satellite. Surface sampling essential.",
        "field_follow_up": "Pan concentrate, density separation, XRF/XRD on concentrate",
    },

    # ── ENERGY (UNSUPPORTED) ──────────────────────────────────────────────────

    "petroleum": {
        "display_name": "Petroleum / Natural Gas",
        "tier": "TIER_5",
        "ml_model": None,
        "mcda_configured": False,
        "spectral_indices": [],
        "primary_geological_environments": ["sedimentary_basin"],
        "deposit_types": ["Conventional oil/gas", "Shale oil/gas"],
        "satellite_detectability": "UNSUPPORTED. Subsurface hydrocarbon assessment requires seismic data, well logs, and basin modelling. Outside NOVA7 platform scope.",
        "limitations": "TIER 5 — UNSUPPORTED. Refer to basin-specific petroleum geological surveys.",
        "field_follow_up": "Seismic survey, exploration well, basin modelling",
    },
}

# ---------------------------------------------------------------------------
# Commodity count by tier
# ---------------------------------------------------------------------------
def _tier_counts():
    counts = {t: 0 for t in TIER_DEFINITIONS}
    for c in COMMODITY_REGISTRY.values():
        tier = c.get("tier")
        if tier in counts:
            counts[tier] += 1
    return counts


def get_commodity_tier(commodity_key: str) -> str:
    """Returns the tier string for a commodity key, or TIER_5 if not found."""
    entry = COMMODITY_REGISTRY.get(commodity_key.lower())
    if not entry:
        return "TIER_5"
    return entry.get("tier", "TIER_5")


def get_commodities_for_environment(env_id: str) -> list:
    """Returns list of commodity keys applicable to a geological environment."""
    return [
        k for k, v in COMMODITY_REGISTRY.items()
        if env_id in v.get("primary_geological_environments", [])
        or env_id in v.get("secondary_environments", [])
    ]

# ---------------------------------------------------------------------------
# API endpoints
# ---------------------------------------------------------------------------

@commodity_app.route("/api/commodity/registry", methods=["GET"])
def api_registry():
    out = {}
    for key, entry in COMMODITY_REGISTRY.items():
        out[key] = {
            "display_name":    entry["display_name"],
            "tier":            entry["tier"],
            "tier_description": TIER_DEFINITIONS.get(entry["tier"], ""),
            "ml_model":        entry.get("ml_model"),
            "mcda_configured": entry.get("mcda_configured", False),
            "spectral_indices": entry.get("spectral_indices", []),
            "primary_geological_environments": entry.get("primary_geological_environments", []),
            "deposit_types":   entry.get("deposit_types", []),
            "satellite_detectability": entry.get("satellite_detectability", ""),
            "limitations":     entry.get("limitations", ""),
        }
    return jsonify({
        "total_commodities": len(COMMODITY_REGISTRY),
        "tier_counts":       _tier_counts(),
        "commodities":       out,
    })


@commodity_app.route("/api/commodity/tiers", methods=["GET"])
def api_tiers():
    return jsonify({
        "tier_definitions": TIER_DEFINITIONS,
        "tier_counts": _tier_counts(),
        "geological_environments": GEO_ENVIRONMENTS,
    })


@commodity_app.route("/api/commodity/supported", methods=["GET"])
def api_supported():
    supported = {
        k: {
            "display_name": v["display_name"],
            "tier": v["tier"],
            "mcda_configured": v.get("mcda_configured", False),
        }
        for k, v in COMMODITY_REGISTRY.items()
        if v["tier"] not in ("TIER_5",)
    }
    return jsonify({"count": len(supported), "commodities": supported})


@commodity_app.route("/api/commodity/by-environment/<env_id>", methods=["GET"])
def api_by_environment(env_id):
    matches = {
        k: v["display_name"]
        for k, v in COMMODITY_REGISTRY.items()
        if env_id in v.get("primary_geological_environments", [])
        or env_id in v.get("secondary_environments", [])
    }
    if not matches:
        return jsonify({"error": f"No commodities found for environment '{env_id}'"}), 404
    return jsonify({
        "environment_id":          env_id,
        "environment_description": GEO_ENVIRONMENTS.get(env_id, env_id),
        "commodities":             matches,
    })


@commodity_app.route("/api/commodity/<commodity_id>", methods=["GET"])
def api_single(commodity_id):
    entry = COMMODITY_REGISTRY.get(commodity_id.lower())
    if not entry:
        available = list(COMMODITY_REGISTRY.keys())
        return jsonify({"error": f"Commodity '{commodity_id}' not found", "available": available}), 404
    return jsonify({
        "commodity_id": commodity_id.lower(),
        **entry,
        "tier_description": TIER_DEFINITIONS.get(entry["tier"], ""),
        "geo_environment_descriptions": {
            env: GEO_ENVIRONMENTS.get(env, env)
            for env in entry.get("primary_geological_environments", [])
        },
    })
