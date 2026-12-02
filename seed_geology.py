"""
Xeltis Geological Knowledge Seed Script
Inserts curated, authoritative geological records into geo_document_matrix
for key African mining regions. Run once to bootstrap the system.
"""
import os, json, logging, psycopg2
from dotenv import load_dotenv

load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')

def get_conn():
    return psycopg2.connect(
        host=os.getenv('DB_HOST'), port=os.getenv('DB_PORT', '5432'),
        database=os.getenv('DB_NAME'), user=os.getenv('DB_USER'), password=os.getenv('DB_PASS')
    )

RECORDS = [
    # ── GHANA / ASHANTI GOLD BELT ──────────────────────────────────────────
    {
        "title": "Obuasi Gold Mine - Ashanti Goldfields Geological Report",
        "country": "Ghana", "region_province": "Ashanti Region",
        "district_local_area": "Obuasi", "latitude": 6.2055, "longitude": -1.6720,
        "publication_date": 2022, "reputation_level": "A",
        "institution_name": "AngloGold Ashanti",
        "geological_formation_name": "Birimian Supergroup (Lower Proterozoic)",
        "host_rock_type": "Graphitic phyllite and meta-graywacke",
        "rock_types_lithology": json.dumps(["phyllite", "graywacke", "greenstone", "quartz veins"]),
        "age_of_formation": "Paleoproterozoic (~2100-2070 Ma)",
        "tectonic_setting_type": "Greenstone belt - Birimian volcanic-sedimentary sequence",
        "major_tectonic_province": "West African Craton - Ashanti Belt",
        "craton_presence": True, "mobile_belt_presence": True,
        "orogeny_event_name": "Eburnean Orogeny", "orogenic_age_my": 2100.0,
        "deposit_model_type": "Shear-hosted lode gold / Epithermal-mesothermal",
        "shear_zone_presence": True, "hydrothermal_system_evidence": True,
        "magmatic_intrusion_presence": True, "intrusion_type": "Granitoid batholiths",
        "structural_features": "Major NE-SW trending Ashanti Fault Zone; conjugate shear fractures",
        "major_fault_presence": True, "fault_type": "Strike-slip / Reverse",
        "hydrothermal_alteration_type": "Sericitization, carbonatization, silicification, arsenopyrite",
        "primary_commodity": "Gold", "secondary_commodities": "Silver, Arsenic",
        "mineral_type_detected": "Native gold, arsenopyrite, pyrite, pyrrhotite",
        "average_grade": 6.5, "estimated_ore_tonnage": 36000000.0,
        "confidence_level": "Measured Resource",
        "historical_mining_presence": True, "past_mine_name": "Obuasi Gold Mine",
        "year_mining_started": 1897, "past_production_mineral": "Gold",
        "past_production_volume": 35000000.0,
        "artisanal_mining_activity": True, "asm_mineral_type": "Gold",
        "alluvial_mineral_presence": True, "stream_gold_presence": True,
        "previous_geological_survey_conducted": True,
        "previous_exploration_company": "AngloGold Ashanti / Ashanti Goldfields",
        "previous_drilling_conducted": True, "previous_resource_estimate": True,
        "geological_favorability_score": 97.0, "exploration_priority_rank": "TIER-1 PRODUCER",
        "raw_text_content": "The Obuasi deposit is one of the world's largest gold deposits, located in the Ashanti Region of Ghana on the Ashanti Gold Belt. It sits within the Birimian Supergroup, a Paleoproterozoic (~2100 Ma) volcanic-sedimentary sequence forming part of the West African Craton. Gold mineralization is structurally controlled by the NE-trending Ashanti shear zone, hosted in graphitic phyllite and metasediments. The deposit is classified as a shear-hosted lode gold system with epithermal to mesothermal characteristics. Key pathfinder elements include As, Sb, and W. The Ashanti Belt has produced over 45 million ounces of gold historically and remains one of Africa's premier gold provinces.",
        "metal_association_pattern": "Au-As-Sb-W (classic Birimian lode gold association)",
        "ore_fluid_source": "Metamorphic / magmatic-hydrothermal fluids",
        "mineral_system_type_match": True,
        "geological_tags": json.dumps(["birimian", "gold", "ashanti", "ghana", "lode", "shear-hosted", "paleoproterozoic", "west-african-craton"])
    },
    {
        "title": "Tarkwa Gold Mine - Gold Fields Geological Assessment",
        "country": "Ghana", "region_province": "Western Region",
        "district_local_area": "Tarkwa-Nsuaem", "latitude": 5.3050, "longitude": -1.9950,
        "publication_date": 2021, "reputation_level": "A",
        "institution_name": "Gold Fields Ghana",
        "geological_formation_name": "Tarkwaian System (Palaeoproterozoic Sedimentary)",
        "host_rock_type": "Banket conglomerate and quartzite (reef-type)",
        "rock_types_lithology": json.dumps(["banket conglomerate", "quartzite", "phyllite", "greenschist"]),
        "age_of_formation": "Paleoproterozoic (~2100-2030 Ma, post-Birimian)",
        "tectonic_setting_type": "Intracratonic sedimentary basin overlying Birimian greenstones",
        "major_tectonic_province": "West African Craton - Tarkwaian Basin",
        "craton_presence": True, "deposit_model_type": "Paleoplacer reef gold (Witwatersrand-type analog)",
        "shear_zone_presence": False, "hydrothermal_system_evidence": False,
        "primary_commodity": "Gold", "secondary_commodities": "Silver",
        "mineral_type_detected": "Native gold in banket conglomerate reefs",
        "average_grade": 1.43, "estimated_ore_tonnage": 270000000.0,
        "confidence_level": "Measured & Indicated Resource",
        "historical_mining_presence": True, "past_mine_name": "Tarkwa Gold Mine",
        "year_mining_started": 1968, "past_production_mineral": "Gold",
        "geological_favorability_score": 93.0, "exploration_priority_rank": "TIER-1 PRODUCER",
        "raw_text_content": "The Tarkwa Mine in the Western Region of Ghana is a paleoplacer deposit hosted in the Tarkwaian System, a sequence of conglomerates and quartzites deposited after the Birimian greenstone belt formation. Gold occurs in banket reefs (auriferous conglomerate), analogous to Witwatersrand-type deposits in South Africa. The mine has a large open-pit operation. The Tarkwaian Basin covers a significant area of southwest Ghana and hosts multiple paleoplacer gold deposits including Damang and Iduapriem. This is a fundamentally different deposit model than the lode gold deposits of the Birimian.",
        "metal_association_pattern": "Au (paleoplacer - sediment-hosted)",
        "mineral_system_type_match": True,
        "geological_tags": json.dumps(["tarkwaian", "gold", "paleoplacer", "ghana", "western-region", "conglomerate", "reef"])
    },
    {
        "title": "Ahafo Gold Belt - Newmont Mining Geological Summary",
        "country": "Ghana", "region_province": "Ahafo Region",
        "district_local_area": "Kenyasi / Brong-Ahafo", "latitude": 7.0500, "longitude": -2.3333,
        "publication_date": 2020, "reputation_level": "A",
        "institution_name": "Newmont Corporation",
        "geological_formation_name": "Birimian Supergroup - Sefwi Belt",
        "host_rock_type": "Meta-volcanic and meta-sedimentary rocks",
        "rock_types_lithology": json.dumps(["meta-basalt", "meta-tuff", "phyllite", "graywacke", "granodiorite"]),
        "age_of_formation": "Paleoproterozoic (~2150-2080 Ma)",
        "major_tectonic_province": "West African Craton - Sefwi-Ashanti Belt",
        "craton_presence": True, "shear_zone_presence": True,
        "deposit_model_type": "Orogenic shear-hosted lode gold",
        "hydrothermal_system_evidence": True,
        "primary_commodity": "Gold", "secondary_commodities": "Silver",
        "mineral_type_detected": "Native gold, pyrite, pyrrhotite, chalcopyrite",
        "average_grade": 1.85, "estimated_ore_tonnage": 150000000.0,
        "historical_mining_presence": True, "past_mine_name": "Ahafo Mine (Subika, Awonsu)",
        "year_mining_started": 2006, "geological_favorability_score": 91.0,
        "raw_text_content": "The Ahafo gold belt in Ghana's Ahafo Region (formerly Brong-Ahafo) hosts Newmont's Ahafo Mine, one of the largest gold operations in West Africa. The geology consists of Paleoproterozoic Birimian meta-volcanics and meta-sediments of the Sefwi Belt. Gold mineralization is controlled by NE-trending shear zones and associated quartz veins. The area has strong geological favorability for additional discoveries along the Birimian belt trend.",
        "geological_tags": json.dumps(["birimian", "gold", "ahafo", "ghana", "sefwi-belt", "orogenic", "newmont"])
    },
    # ── DRC / KATANGA COPPER-COBALT BELT ──────────────────────────────────
    {
        "title": "Katanga Copper Belt - Gécamines Geological Reference",
        "country": "DRC", "region_province": "Haut-Katanga",
        "district_local_area": "Lubumbashi / Kolwezi", "latitude": -11.6650, "longitude": 27.4794,
        "publication_date": 2023, "reputation_level": "A",
        "institution_name": "Gécamines / Ivanhoe Mines",
        "geological_formation_name": "Katanga Supergroup (Roan, Nguba, Kundelungu Groups)",
        "host_rock_type": "Dolomitic shale, argillite, and carbonate rocks",
        "rock_types_lithology": json.dumps(["dolomite", "shale", "argillite", "carbonate", "quartzite", "evaporite"]),
        "age_of_formation": "Neoproterozoic (880-540 Ma)",
        "tectonic_setting_type": "Sediment-hosted stratiform deposit in intracratonic basin",
        "major_tectonic_province": "Central African Copperbelt / Lufilian Arc",
        "craton_presence": False, "mobile_belt_presence": True,
        "orogeny_event_name": "Lufilian Orogeny", "orogenic_age_my": 560.0,
        "deposit_model_type": "Sediment-hosted stratiform copper-cobalt (SHOS / Central African Copperbelt type)",
        "hydrothermal_system_evidence": True,
        "primary_commodity": "Copper", "secondary_commodities": "Cobalt, Gold, Silver, Uranium",
        "mineral_type_detected": "Chalcopyrite, bornite, chalcocite, carrollite (CuCo2S4), malachite, azurite",
        "average_grade": 3.8, "estimated_ore_tonnage": 1500000000.0,
        "historical_mining_presence": True,
        "past_mine_name": "Tenke Fungurume, Kamoa-Kakula, Mutanda, KCC",
        "year_mining_started": 1911, "geological_favorability_score": 98.0,
        "exploration_priority_rank": "TIER-1 GLOBAL PRODUCER",
        "raw_text_content": "The Katanga Copper Belt in the DRC is one of the world's richest mineral provinces, containing >10% of world copper reserves and >50% of world cobalt reserves. The deposits are hosted in the Neoproterozoic Katanga Supergroup sedimentary rocks, specifically in the Roan Group dolomitic shales. Mineralization is stratiform and stratabound, formed by basin brine circulation. The Lufilian Arc fold-thrust belt controls deposit geometry. Key mines include Kamoa-Kakula (world's highest-grade large copper deposit), Tenke Fungurume, and Mutanda. Cobalt is a critical co-product.",
        "metal_association_pattern": "Cu-Co-Au-Ag-U (stratiform sediment-hosted)",
        "geological_tags": json.dumps(["copper", "cobalt", "katanga", "DRC", "copperbelt", "stratiform", "lufilian", "neoproterozoic"])
    },
    {
        "title": "North Kivu Gold and Coltan Deposits - Geological Survey",
        "country": "DRC", "region_province": "Nord-Kivu",
        "district_local_area": "Walikale / Masisi", "latitude": -1.4167, "longitude": 28.0333,
        "publication_date": 2021, "reputation_level": "B",
        "institution_name": "CAMI / ITRI",
        "geological_formation_name": "Kibaran Belt / Karagwe-Ankolean Series",
        "host_rock_type": "Pegmatite, quartz veins in metamorphic basement",
        "rock_types_lithology": json.dumps(["pegmatite", "granite", "schist", "quartzite", "greenstone"]),
        "age_of_formation": "Mesoproterozoic (1400-950 Ma) - Kibaran",
        "major_tectonic_province": "Kibaran Belt / East African Rift flank",
        "craton_presence": False, "mobile_belt_presence": True,
        "deposit_model_type": "Pegmatite-hosted coltan/cassiterite + Alluvial/eluvial gold",
        "primary_commodity": "Gold", "secondary_commodities": "Coltan (Nb-Ta), Cassiterite (Sn), Wolframite (W)",
        "mineral_type_detected": "Native gold, columbite-tantalite, cassiterite, wolframite",
        "artisanal_mining_activity": True, "asm_intensity": "Very High",
        "stream_gold_presence": True, "alluvial_mineral_presence": True,
        "geological_favorability_score": 80.0,
        "raw_text_content": "North Kivu in eastern DRC hosts significant gold and 3T minerals (tin, tantalum, tungsten). Gold occurs as alluvial/eluvial deposits in stream sediments derived from Kibaran-age pegmatites and greenstone belts. Coltan (columbite-tantalite) and cassiterite are found in Mesoproterozoic pegmatites of the Karagwe-Ankolean series. Artisanal mining is extremely active. The region sits on the western flank of the East African Rift, which creates structural complexity.",
        "geological_tags": json.dumps(["gold", "coltan", "cassiterite", "north-kivu", "DRC", "pegmatite", "kibaran", "alluvial"])
    },
    # ── SOUTH AFRICA ──────────────────────────────────────────────────────
    {
        "title": "Witwatersrand Basin Gold Fields - Comprehensive Geological Report",
        "country": "South Africa", "region_province": "Gauteng",
        "district_local_area": "Johannesburg / Carletonville", "latitude": -26.3000, "longitude": 27.3000,
        "publication_date": 2022, "reputation_level": "A",
        "institution_name": "South African Council for Geoscience",
        "geological_formation_name": "Witwatersrand Supergroup (Archean-Paleoproterozoic)",
        "host_rock_type": "Auriferous conglomerate reefs (banket) in quartzite",
        "rock_types_lithology": json.dumps(["banket conglomerate", "quartzite", "shale", "lava", "breccia"]),
        "age_of_formation": "Archean (3050-2710 Ma)",
        "major_tectonic_province": "Kaapvaal Craton - Witwatersrand Basin",
        "craton_presence": True,
        "deposit_model_type": "Paleoplacer (fossil placer) gold - Modified hydrothermal model",
        "primary_commodity": "Gold", "secondary_commodities": "Uranium, Silver, Pyrite",
        "mineral_type_detected": "Native gold, uraninite, pyrite in conglomerate reefs",
        "average_grade": 5.5, "estimated_ore_tonnage": 6000000000.0,
        "historical_mining_presence": True,
        "past_mine_name": "TauTona, Mponeng, Driefontein, Kloof, AngloGold",
        "year_mining_started": 1886, "past_production_volume": 1500000000.0,
        "geological_favorability_score": 99.0, "exploration_priority_rank": "WORLD'S LARGEST GOLD PROVINCE",
        "raw_text_content": "The Witwatersrand Basin in South Africa has produced >50,000 tonnes of gold (~40% of all gold ever mined). Gold is hosted in Archean paleoplacer conglomerate reefs (banket) in the Witwatersrand Supergroup. Reefs extend to depths >4km. The Kaapvaal Craton provides the stable basement. Associated uranium mineralization makes this a polymetallic province. Deep-level mining is technically challenging but historically world-leading.",
        "geological_tags": json.dumps(["gold", "witwatersrand", "south-africa", "gauteng", "paleoplacer", "archean", "kaapvaal-craton", "uranium"])
    },
    {
        "title": "Bushveld Complex - Platinum Group Elements Geological Reference",
        "country": "South Africa", "region_province": "Limpopo",
        "district_local_area": "Mokopane / Thabazimbi", "latitude": -24.5000, "longitude": 28.0000,
        "publication_date": 2023, "reputation_level": "A",
        "institution_name": "Implats / Anglo American Platinum",
        "geological_formation_name": "Bushveld Igneous Complex (BIC)",
        "host_rock_type": "Layered mafic-ultramafic intrusion (anorthosite, pyroxenite, norite)",
        "rock_types_lithology": json.dumps(["anorthosite", "pyroxenite", "norite", "chromitite", "pegmatoid"]),
        "age_of_formation": "Paleoproterozoic (~2060 Ma)",
        "tectonic_setting_type": "Large Igneous Province - intracratonic layered intrusion",
        "major_tectonic_province": "Kaapvaal Craton - Bushveld LIP",
        "craton_presence": True, "magmatic_intrusion_presence": True,
        "intrusion_type": "Layered mafic-ultramafic intrusion",
        "deposit_model_type": "Magmatic layered intrusion PGE reef",
        "primary_commodity": "Platinum", "secondary_commodities": "Palladium, Rhodium, Gold, Nickel, Copper, Chrome",
        "mineral_type_detected": "Platinum, palladium, rhodium in Merensky Reef and UG2 chromitite",
        "average_grade": 4.2, "estimated_ore_tonnage": 70000000000.0,
        "geological_favorability_score": 99.0, "exploration_priority_rank": "WORLD'S LARGEST PGE PROVINCE",
        "raw_text_content": "The Bushveld Igneous Complex hosts ~80% of world's platinum reserves and ~70% of palladium. PGE mineralization occurs in the Merensky Reef and UG2 chromitite layer within the layered mafic-ultramafic intrusion. The BIC covers >65,000 km². Chrome deposits are co-located. This is a magmatic deposit model fundamentally different from hydrothermal systems.",
        "geological_tags": json.dumps(["platinum", "palladium", "PGE", "bushveld", "south-africa", "limpopo", "layered-intrusion", "chrome"])
    },
    # ── ZAMBIA ────────────────────────────────────────────────────────────
    {
        "title": "Zambia Copperbelt - Geological and Mining Reference",
        "country": "Zambia", "region_province": "Copperbelt Province",
        "district_local_area": "Ndola / Kitwe / Chingola", "latitude": -12.8000, "longitude": 28.2000,
        "publication_date": 2022, "reputation_level": "A",
        "institution_name": "ZCCM / First Quantum Minerals / Vedanta",
        "geological_formation_name": "Katanga Supergroup - Roan Group",
        "host_rock_type": "Feldspathic quartzite and dolomitic shale",
        "rock_types_lithology": json.dumps(["quartzite", "dolomite", "shale", "arkose", "arenite"]),
        "age_of_formation": "Neoproterozoic (880-650 Ma)",
        "major_tectonic_province": "Central African Copperbelt / Lufilian Arc",
        "craton_presence": False, "mobile_belt_presence": True,
        "deposit_model_type": "Sediment-hosted stratiform copper (SHSC)",
        "primary_commodity": "Copper", "secondary_commodities": "Cobalt, Gold, Silver",
        "mineral_type_detected": "Chalcopyrite, bornite, chalcocite, malachite, azurite",
        "average_grade": 2.5, "estimated_ore_tonnage": 2000000000.0,
        "historical_mining_presence": True,
        "past_mine_name": "Konkola, Nchanga, Mufulira, Nkana, Lumwana",
        "year_mining_started": 1928, "geological_favorability_score": 95.0,
        "raw_text_content": "The Zambian Copperbelt is the northern extension of the Central African Copperbelt, sharing the same geological setting as Katanga, DRC. Copper-cobalt mineralization is hosted in Neoproterozoic Roan Group sediments, with stratiform sulfide deposits. Zambia is one of the world's top 10 copper producers. The Lumwana mine is a large porphyry copper deposit, different from the typical stratiform SHSC model.",
        "geological_tags": json.dumps(["copper", "cobalt", "zambia", "copperbelt", "stratiform", "neoproterozoic", "lufilian"])
    },
    # ── TANZANIA ──────────────────────────────────────────────────────────
    {
        "title": "Lake Victoria Goldfields - Tanzania Geological Survey",
        "country": "Tanzania", "region_province": "Mwanza / Geita",
        "district_local_area": "Geita / Mwanza", "latitude": -2.8700, "longitude": 32.1500,
        "publication_date": 2021, "reputation_level": "A",
        "institution_name": "Geita Gold Mine (AngloGold Ashanti)",
        "geological_formation_name": "Nyanzian System / Tanzania Craton Greenstone Belts",
        "host_rock_type": "Archean greenstone belt - BIF, meta-basalt, meta-tuff",
        "rock_types_lithology": json.dumps(["greenstone", "BIF (banded iron formation)", "meta-basalt", "meta-tuff", "granitoid"]),
        "age_of_formation": "Archean (2800-2600 Ma)",
        "major_tectonic_province": "Tanzania Craton - Lake Victoria Goldfields",
        "craton_presence": True,
        "deposit_model_type": "Orogenic lode gold / BIF-hosted gold",
        "shear_zone_presence": True, "hydrothermal_system_evidence": True,
        "primary_commodity": "Gold", "secondary_commodities": "Silver, Copper",
        "mineral_type_detected": "Native gold, pyrite, arsenopyrite, chalcopyrite in BIF and shear zones",
        "average_grade": 2.8, "estimated_ore_tonnage": 85000000.0,
        "historical_mining_presence": True, "past_mine_name": "Geita Gold Mine, Bulyanhulu, Buzwagi",
        "year_mining_started": 1999, "geological_favorability_score": 90.0,
        "raw_text_content": "The Lake Victoria Goldfields in northwestern Tanzania host some of East Africa's largest gold deposits. Gold mineralization is associated with Archean greenstone belts of the Tanzania Craton, particularly in banded iron formations (BIF) and shear zones. The Geita Gold Mine is one of Africa's top gold producers. The gold deposits share characteristics with other Archean cratons globally (Zimbabwe Craton, Yilgarn Craton). Artisanal mining is extensive in the region.",
        "geological_tags": json.dumps(["gold", "tanzania", "lake-victoria", "BIF", "archean", "greenstone", "craton", "geita"])
    },
    # ── WEST AFRICA - BIRIMIAN BELT OVERVIEW ──────────────────────────────
    {
        "title": "Birimian Greenstone Belt - Pan-West Africa Gold Metallogeny",
        "country": "Ghana", "region_province": "West Africa Regional",
        "district_local_area": "Ghana, Burkina Faso, Mali, Senegal, Guinea, Ivory Coast",
        "latitude": 8.0, "longitude": -2.0,
        "publication_date": 2023, "reputation_level": "A",
        "institution_name": "BRGM / AMIRA International",
        "geological_formation_name": "Birimian Supergroup (2200-2050 Ma)",
        "host_rock_type": "Greenschist-facies meta-volcanic and meta-sedimentary sequences",
        "rock_types_lithology": json.dumps(["meta-basalt", "meta-tuff", "phyllite", "graywacke", "carbonaceous schist", "granite-greenstone"]),
        "age_of_formation": "Paleoproterozoic (2200-2050 Ma) - Eburnean",
        "tectonic_setting_type": "Archean-Paleoproterozoic greenstone-granite terrain",
        "major_tectonic_province": "West African Craton - Man/Leo Shield",
        "craton_presence": True, "mobile_belt_presence": True,
        "orogeny_event_name": "Eburnean Orogeny (2100-2050 Ma)",
        "deposit_model_type": "Orogenic shear-hosted lode gold (dominant) + paleoplacer (Tarkwaian)",
        "shear_zone_presence": True, "hydrothermal_system_evidence": True,
        "primary_commodity": "Gold", "secondary_commodities": "Manganese, Bauxite, Diamond",
        "mineral_type_detected": "Native gold in quartz veins and shear zones, arsenopyrite, pyrite",
        "estimated_ore_tonnage": 500000000.0,
        "historical_mining_presence": True,
        "geological_favorability_score": 96.0, "exploration_priority_rank": "PREMIER WEST AFRICAN GOLD BELT",
        "raw_text_content": "The Birimian Supergroup forms the geological backbone of West African gold production. It extends across Ghana, Burkina Faso, Mali, Guinea, Senegal, Ivory Coast, and Sierra Leone, forming a series of NE-trending greenstone belts separated by granitoid batholiths. The Eburnean Orogeny (2100-2050 Ma) caused intense deformation and fluid flow, creating the shear zone-hosted lode gold deposits that define the belt. Ghana alone has produced >130 million ounces of gold from Birimian-hosted deposits. Key belts in Ghana: Ashanti Belt, Sefwi Belt, Bui Belt, Kibi-Winneba Belt. Pathfinder elements: As, Sb, W, Bi, Te. Deposit types range from shear-hosted lode (Obuasi, Bogoso) to paleoplacer (Tarkwa). The Birimian Belt is one of Africa's most prolific gold metallogenic provinces.",
        "metal_association_pattern": "Au-As-Sb-W-Bi (Birimian signature)",
        "ore_fluid_source": "Metamorphic devolatilization + magmatic input",
        "mineral_system_type_match": True,
        "geological_tags": json.dumps(["birimian", "gold", "west-africa", "ghana", "burkina-faso", "mali", "ivory-coast", "greenstone", "orogenic", "eburnean", "paleoproterozoic"])
    },
    # ── MALI / SAHEL ──────────────────────────────────────────────────────
    {
        "title": "Loulo-Gounkoto Gold Complex - Mali Geological Assessment",
        "country": "Mali", "region_province": "Kayes Region",
        "district_local_area": "Kéniéba / Loulo", "latitude": 14.3167, "longitude": -11.4333,
        "publication_date": 2022, "reputation_level": "A",
        "institution_name": "Barrick Gold",
        "geological_formation_name": "Birimian Supergroup - Kédougou-Kéniéba Inlier",
        "host_rock_type": "Carbonaceous phyllite and graphitic shale in shear zone",
        "age_of_formation": "Paleoproterozoic Birimian (~2100 Ma)",
        "major_tectonic_province": "West African Craton - Kédougou-Kéniéba Belt",
        "craton_presence": True, "shear_zone_presence": True,
        "deposit_model_type": "Orogenic shear-hosted lode gold",
        "primary_commodity": "Gold", "secondary_commodities": "Silver",
        "average_grade": 4.0, "estimated_ore_tonnage": 40000000.0,
        "historical_mining_presence": True, "past_mine_name": "Loulo-Gounkoto Complex",
        "year_mining_started": 2005, "geological_favorability_score": 92.0,
        "raw_text_content": "The Loulo-Gounkoto Complex in western Mali is one of Africa's top-5 gold operations. Hosted in the Kédougou-Kéniéba Inlier (the western extension of the Birimian belt), gold mineralization is controlled by N-NE striking shear zones in carbonaceous phyllite. Barrick's operation has consistently produced >600,000 oz Au/year.",
        "geological_tags": json.dumps(["gold", "mali", "birimian", "loulo", "shear-hosted", "west-africa", "barrick"])
    },
    # ── BURKINA FASO ──────────────────────────────────────────────────────
    {
        "title": "Houndé Belt Gold Deposits - Burkina Faso",
        "country": "Burkina Faso", "region_province": "Hauts-Bassins",
        "district_local_area": "Houndé", "latitude": 11.5000, "longitude": -3.5167,
        "publication_date": 2021, "reputation_level": "B",
        "institution_name": "Endeavour Mining",
        "geological_formation_name": "Birimian Supergroup - Houndé Greenstone Belt",
        "age_of_formation": "Paleoproterozoic (~2100 Ma)",
        "major_tectonic_province": "West African Craton",
        "craton_presence": True, "shear_zone_presence": True,
        "deposit_model_type": "Orogenic shear-hosted lode gold",
        "primary_commodity": "Gold",
        "average_grade": 2.1, "estimated_ore_tonnage": 55000000.0,
        "geological_favorability_score": 88.0,
        "raw_text_content": "Burkina Faso has become one of Africa's fastest-growing gold producers, with multiple Birimian-hosted deposits. The Houndé Belt hosts the Houndé Mine and Vindaloo deposits. The geology mirrors Ghana's Ashanti Belt — NE-trending shear zones in greenstone sequences. Burkina Faso gold output exceeds 60 tonnes per year.",
        "geological_tags": json.dumps(["gold", "burkina-faso", "birimian", "houndé", "greenstone", "west-africa"])
    },
]

def seed():
    conn = get_conn()
    conn.autocommit = True
    cur = conn.cursor()
    inserted = 0
    skipped = 0

    for r in RECORDS:
        try:
            # Check if a record for this title+country already exists
            cur.execute("SELECT doc_id FROM geo_document_matrix WHERE title=%s AND country=%s", (r["title"], r["country"]))
            if cur.fetchone():
                logging.info(f"⏭  Skipping (already exists): {r['title'][:60]}")
                skipped += 1
                continue

            cols = ", ".join(r.keys())
            vals = ", ".join(["%s"] * len(r))
            cur.execute(f"INSERT INTO geo_document_matrix ({cols}) VALUES ({vals})", list(r.values()))
            inserted += 1
            logging.info(f"✅ Inserted: {r['title'][:70]}")
        except Exception as e:
            logging.error(f"❌ Failed [{r.get('title','?')[:50]}]: {e}")

    conn.close()
    logging.info(f"\n🎯 Seeding complete: {inserted} inserted, {skipped} skipped.")

if __name__ == "__main__":
    seed()
