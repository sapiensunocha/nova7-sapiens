import os
import psycopg2
from dotenv import load_dotenv
import logging

# Load the environment variables we just set
load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')

DB_HOST = os.getenv('DB_HOST')
DB_PORT = os.getenv('DB_PORT', '5432')
DB_NAME = os.getenv('DB_NAME')
DB_USER = os.getenv('DB_USER')
DB_PASS = os.getenv('DB_PASS')

def create_database_schema():
    logging.info(f"🔌 Connecting to Google Cloud SQL at {DB_HOST}...")
    
    try:
        conn = psycopg2.connect(
            host=DB_HOST,
            port=DB_PORT,
            database=DB_NAME,
            user=DB_USER,
            password=DB_PASS
        )
        conn.autocommit = True
        
        # The Master SQL Schema
        # Maps perfectly to your global_ingestor.py Valid Columns
        create_table_query = """
        CREATE TABLE IF NOT EXISTS geo_document_matrix (
            doc_id SERIAL PRIMARY KEY,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            
            -- Core Document Info
            title TEXT,
            source_url TEXT,
            publication_date INTEGER,
            authors JSONB,
            raw_text_content TEXT,
            reputation_level TEXT,
            institution_name TEXT,
            
            -- Geography
            country TEXT,
            region_province TEXT,
            district_local_area TEXT,
            latitude DOUBLE PRECISION,
            longitude DOUBLE PRECISION,
            elevation DOUBLE PRECISION,
            map_sheet_grid_reference TEXT,
            
            -- Geology Base
            geological_formation_name TEXT,
            rock_types_lithology JSONB,
            host_rock_type TEXT,
            age_of_formation TEXT,
            stratigraphy_description TEXT,
            depth_to_bedrock_est DOUBLE PRECISION,
            
            -- Tectonics & Structure
            tectonic_plate TEXT,
            tectonic_setting_type TEXT,
            distance_to_plate_boundary_km DOUBLE PRECISION,
            major_tectonic_province TEXT,
            craton_presence BOOLEAN,
            mobile_belt_presence BOOLEAN,
            orogeny_event_name TEXT,
            orogenic_age_my DOUBLE PRECISION,
            orogenic_belt_distance_km DOUBLE PRECISION,
            orogenic_mineralization_potential TEXT,
            metamorphic_grade TEXT,
            compression_collision_evidence BOOLEAN,
            rift_zone_presence BOOLEAN,
            rift_type TEXT,
            distance_to_rift_fault_km DOUBLE PRECISION,
            sedimentary_basin_presence BOOLEAN,
            basin_type TEXT,
            basin_age_my DOUBLE PRECISION,
            volcanic_province TEXT,
            volcanic_rock_type TEXT,
            distance_to_volcano_km DOUBLE PRECISION,
            volcanic_age_my DOUBLE PRECISION,
            hydrothermal_system_evidence BOOLEAN,
            magmatic_intrusion_presence BOOLEAN,
            intrusion_type TEXT,
            structural_features TEXT,
            major_fault_presence BOOLEAN,
            faults_present BOOLEAN,
            fault_type TEXT,
            fault_directions TEXT,
            distance_to_major_fault_km DOUBLE PRECISION,
            fracture_density TEXT,
            shear_zone_presence BOOLEAN,
            fold_structure_type TEXT,
            
            -- Surface & Alteration
            river_bed_around TEXT,
            paleo_channel_indicators TEXT,
            outcrop_presence BOOLEAN,
            visible_mineralization BOOLEAN,
            type_of_surface_mineral TEXT,
            mineral_alteration_zones JSONB,
            hydrothermal_alteration_type TEXT,
            hot_springs_presence BOOLEAN,
            geothermal_gradient_c_km DOUBLE PRECISION,
            fluid_inclusion_evidence BOOLEAN,
            deposit_model_type TEXT,
            ore_fluid_source TEXT,
            metal_association_pattern TEXT,
            alteration_halo_size_km DOUBLE PRECISION,
            color_indicators TEXT,
            weathering_characteristics TEXT,
            
            -- Chemistry & Geophysics
            sample_id TEXT,
            sample_type TEXT,
            mineral_type_detected TEXT,
            primary_commodity TEXT,
            secondary_commodities TEXT,
            concentration_ppm DOUBLE PRECISION,
            concentration_percent DOUBLE PRECISION,
            trace_elements_detected JSONB,
            ph_level DOUBLE PRECISION,
            organic_content_percent DOUBLE PRECISION,
            assay_method TEXT,
            lab_name TEXT,
            quality_control_result TEXT,
            geophysical_survey_type TEXT,
            magnetic_anomaly DOUBLE PRECISION,
            gravity_anomaly DOUBLE PRECISION,
            electromagnetic_conductivity DOUBLE PRECISION,
            resistivity_reading DOUBLE PRECISION,
            seismic_indicator TEXT,
            
            -- Drilling & Exploration
            sampling_method TEXT,
            sample_depth DOUBLE PRECISION,
            sample_weight DOUBLE PRECISION,
            date_collected TEXT,
            collected_by TEXT,
            drill_hole_id TEXT,
            drill_method TEXT,
            hole_depth DOUBLE PRECISION,
            mineral_intercept_depth DOUBLE PRECISION,
            intercept_length DOUBLE PRECISION,
            grade_of_ore_intercept DOUBLE PRECISION,
            estimated_ore_volume DOUBLE PRECISION,
            estimated_ore_tonnage DOUBLE PRECISION,
            average_grade DOUBLE PRECISION,
            economic_cutoff_grade DOUBLE PRECISION,
            confidence_level TEXT,
            
            -- History & Artisanal
            historical_mining_presence BOOLEAN,
            past_mine_name TEXT,
            distance_to_past_mine_km DOUBLE PRECISION,
            past_production_mineral TEXT,
            past_production_volume DOUBLE PRECISION,
            year_mining_started INTEGER,
            year_mining_ended INTEGER,
            artisanal_mining_activity BOOLEAN,
            asm_mineral_type TEXT,
            estimated_asm_workers INTEGER,
            active_asm_sites_nearby INTEGER,
            asm_intensity TEXT,
            alluvial_mineral_presence BOOLEAN,
            heavy_mineral_concentrates BOOLEAN,
            stream_gold_presence BOOLEAN,
            local_mineral_trade_activity BOOLEAN,
            reported_mineral_discoveries_nearby TEXT,
            previous_geological_survey_conducted BOOLEAN,
            previous_exploration_company TEXT,
            previous_drilling_conducted BOOLEAN,
            number_of_drill_holes INTEGER,
            previous_resource_estimate BOOLEAN,
            
            -- Economics & Notes
            mineral_system_type_match BOOLEAN,
            geological_favorability_score DOUBLE PRECISION,
            exploration_priority_rank TEXT,
            distance_to_road_km DOUBLE PRECISION,
            distance_to_water_km DOUBLE PRECISION,
            terrain_type TEXT,
            protected_area_status TEXT,
            land_ownership TEXT,
            environmental_sensitivity TEXT,
            social_demographic_details TEXT,
            exploration_license_id TEXT,
            license_holder TEXT,
            license_expiry_date TEXT,
            mining_rights_status TEXT,
            estimated_extraction_cost DOUBLE PRECISION,
            market_price_of_mineral DOUBLE PRECISION,
            infrastructure_availability TEXT,
            estimated_profitability TEXT,
            minerals_present BOOLEAN,
            exploration_status TEXT,
            recommended_next_step TEXT,
            notes_observations TEXT,
            geological_tags JSONB
        );
        """
        
        with conn.cursor() as cur:
            logging.info("🏗️  Building 'geo_document_matrix' table...")
            cur.execute(create_table_query)
            logging.info("✅ Table successfully created in Google Cloud SQL!")
            
    except Exception as e:
        logging.error(f"❌ Setup Failed: {e}")
    finally:
        if 'conn' in locals() and conn:
            conn.close()

if __name__ == "__main__":
    create_database_schema()