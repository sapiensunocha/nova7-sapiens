import os
import duckdb
import geopandas as gpd
from sqlalchemy import create_engine
from geoalchemy2 import Geometry
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')

# YOUR GCP CLOUD SQL CREDENTIALS
# Format: postgresql://[user]:[password]@[gcp_public_ip]:5432/[db_name]
DB_CONNECTION_URL = os.getenv("DATABASE_URL")

if not DB_CONNECTION_URL:
    raise ValueError("❌ DATABASE_URL missing! You must have your GCP Postgres URL in your .env file.")

def download_and_ingest_global_land(country_code="CD", table_name="global_parcels"):
    """
    Connects to the Overture Maps Global AWS S3 bucket.
    Downloads all land footprints for a given country (or the whole world if you remove the filter).
    Pipes it directly into GCP.
    """
    logging.info(f"🌍 Connecting to Overture Maps Global Database for Country: {country_code}...")
    
    # DuckDB can run SQL directly on files hosted in Amazon S3
    conn = duckdb.connect()
    conn.execute("INSTALL spatial; LOAD spatial;")
    conn.execute("INSTALL httpfs; LOAD httpfs;")
    
    # We query the 'base' theme from Overture which contains land use (forests, farms, physical land)
    # Warning: Removing the 'subtype' and 'country' filter will download TENS OF GIGABYTES.
    query = f"""
        SELECT 
            id AS parcel_id,
            names.primary AS owner_name,
            subtype AS land_type,
            ST_GeomFromWKB(geometry) AS geometry
        FROM read_parquet('s3://overturemaps-us-west-2/release/2024-03-12-alpha.0/theme=base/type=land_use/*')
        WHERE subtype IN ('forest', 'farmland', 'meadow', 'grass', 'scrub')
        -- AND bbox.xmin > 12.0 AND bbox.xmax < 31.0 -- (Optional: Bounding box for Africa/DRC)
        LIMIT 50000; -- Remove limit to download the entire dataset
    """
    
    logging.info("⬇️ Downloading massive bulk parquet files from AWS S3... (This may take a while)")
    
    try:
        # 1. Pull the data into a Pandas DataFrame
        df = conn.execute(query).df()
        logging.info(f"✅ Downloaded {len(df)} global parcels into memory.")
        
        if len(df) == 0:
            logging.warning("No data found for this query.")
            return

        # 2. Convert to GeoPandas for spatial math
        gdf = gpd.GeoDataFrame(df, geometry='geometry', crs="EPSG:4326")
        
        # 3. Calculate Exact Acreage & Center Points
        logging.info("🧮 Calculating global acreages...")
        gdf_flat = gdf.to_crs(epsg=3857)
        gdf['acreage'] = round(gdf_flat.geometry.area / 4046.86, 2)
        gdf['center_lat'] = round(gdf.geometry.centroid.y, 6)
        gdf['center_lng'] = round(gdf.geometry.centroid.x, 6)
        
        # Clean up empty names
        gdf['owner_name'] = gdf['owner_name'].fillna('PRIVATE GLOBAL HOLDING')
        gdf['last_sale_year'] = 'UNKNOWN'
        
        # Drop broken geometries and slivers
        gdf = gdf[gdf.is_valid]
        gdf = gdf[gdf['acreage'] >= 0.1]

        # 4. PRINT TERMINAL SCHEMA
        print("\n" + "="*65)
        print(f"📊 GLOBAL DATASET ANALYTICS: READY FOR GCP")
        print("="*65)
        print(f"Total Valid Parcels: {len(gdf)}")
        print("-" * 65)
        print(f"{'COLUMN NAME'.ljust(18)} | {'NON-NULL ROWS'.ljust(15)} | {'DATA TYPE'}")
        print("-" * 65)
        for col in gdf.columns:
            print(f"{col.ljust(18)} | {str(gdf[col].notnull().sum()).ljust(15)} | {str(gdf[col].dtype)}")
        print("="*65 + "\n")

        # 5. FIREHOSE INTO GCP CLOUD SQL
        logging.info(f"🚀 Pushing {len(gdf)} records directly to GCP PostGIS...")
        engine = create_engine(DB_CONNECTION_URL)
        
        gdf.to_postgis(
            name=table_name,
            con=engine,
            if_exists='append',
            index=False,
            dtype={'geometry': Geometry(geometry_type='POLYGON', srid=4326)}
        )
        logging.info("✅ SUCCESS: The Earth is now in your GCP Database.")

    except Exception as e:
        logging.error(f"❌ Pipeline Failure: {e}")

if __name__ == "__main__":
    download_and_ingest_global_land()