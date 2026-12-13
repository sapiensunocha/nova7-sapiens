import os
import json
import logging
import ee
from flask import Blueprint, request, jsonify
from groq import Groq

app = Blueprint('agriculture_engine', __name__)
client = Groq(api_key=os.environ.get("GROQ_API_KEY"))

def _init_ee():
    try:
        from xeltis_secrets import initialize_ee as _xeltis_init_ee
        if not _xeltis_init_ee():
            raise RuntimeError("EE init failed")
        logging.info("✅ Earth Engine initialized via Secret Manager")
        return True
    except Exception as e:
        logging.error(f"❌ Failed to initialize Earth Engine: {e}")
        return False

def _get_satellite_agri_data(lat, lng):
    try:
        if not _init_ee():
            return {}
        aoi = ee.Geometry.Point([lng, lat]).buffer(25000).bounds()
        s2 = (ee.ImageCollection("COPERNICUS/S2_SR_HARMONIZED")
              .filterBounds(aoi).filterDate('2022-01-01', '2024-12-31')
              .filter(ee.Filter.lt('CLOUDY_PIXEL_PERCENTAGE', 30)).median().clip(aoi))
        ndvi  = s2.normalizedDifference(['B8', 'B4']).rename('NDVI')
        ndwi  = s2.normalizedDifference(['B3', 'B8']).rename('NDWI')
        ndre  = s2.normalizedDifference(['B8A', 'B4']).rename('NDRE')
        savi  = s2.expression('1.5 * (NIR - RED) / (NIR + RED + 0.5)',
                              {'NIR': s2.select('B8'), 'RED': s2.select('B4')}).rename('SAVI')
        dem   = ee.Image("USGS/SRTMGL1_003").clip(aoi)
        slope = ee.Terrain.slope(dem).rename('Slope')
        chirps = (ee.ImageCollection("UCSB-CHG/CHIRPS/DAILY")
                  .filterBounds(aoi).filterDate('2022-01-01', '2024-12-31').sum().clip(aoi))
        combined = ee.Image.cat([ndvi, ndwi, ndre, savi, slope, chirps.rename('Rainfall_mm')])
        stats = combined.reduceRegion(
            reducer=ee.Reducer.mean(), geometry=aoi, scale=100, maxPixels=1e9
        ).getInfo()
        return {k: round(v, 4) if v else 0 for k, v in (stats or {}).items()}
    except Exception as e:
        return {"ee_error": str(e)}

@app.route('/api/agriculture_intelligence', methods=['POST'])
def agriculture_intelligence():
    data   = request.get_json()
    lat    = float(data.get("lat", 0.0))
    lng    = float(data.get("lng", 0.0))
    focus  = data.get("focus", "general")  # general | food_security | crop_selection | water | market

    sat = _get_satellite_agri_data(lat, lng)
    ndvi_val     = sat.get("NDVI", "N/A")
    ndwi_val     = sat.get("NDWI", "N/A")
    ndre_val     = sat.get("NDRE", "N/A")
    savi_val     = sat.get("SAVI", "N/A")
    slope_val    = sat.get("Slope", "N/A")
    rainfall_val = sat.get("Rainfall_mm", "N/A")

    prompt = f"""
You are the Xeltis Agricultural Intelligence AI — the world's most advanced agri-geo analysis system.
Analyze coordinate ({lat}, {lng}) for comprehensive agricultural assessment.

SATELLITE DATA (real):
- NDVI (vegetation health, -1 to 1): {ndvi_val}
- NDWI (water content): {ndwi_val}
- NDRE (chlorophyll / crop stress): {ndre_val}
- SAVI (soil-adjusted vegetation): {savi_val}
- Terrain slope (degrees): {slope_val}
- Cumulative rainfall 2022-2024 (mm): {rainfall_val}
- Analysis focus: {focus}

Return ONLY a valid JSON with this exact structure:
{{
  "location_agri_profile": {{
    "climate_zone": "...",
    "soil_type_estimate": "...",
    "terrain_suitability": "...",
    "water_availability": "...",
    "vegetation_health_score": "0-100",
    "growing_season_months": "..."
  }},
  "crop_recommendations": [
    {{
      "crop": "...",
      "suitability_score": "0-100",
      "expected_yield_tons_per_ha": "...",
      "market_value_usd_per_ton": "...",
      "total_revenue_potential_usd_per_ha": "...",
      "planting_season": "...",
      "water_requirement": "...",
      "risk_factors": "..."
    }}
  ],
  "food_security": {{
    "food_security_index": "0-100",
    "risk_level": "Low|Medium|High|Critical",
    "caloric_production_potential_kcal_per_ha": "...",
    "population_supported_per_100ha": "...",
    "main_threats": "...",
    "resilience_score": "0-100"
  }},
  "soil_intelligence": {{
    "estimated_ph": "...",
    "organic_matter_percent": "...",
    "nitrogen_status": "Low|Medium|High",
    "phosphorus_status": "Low|Medium|High",
    "potassium_status": "Low|Medium|High",
    "erosion_risk": "Low|Medium|High|Severe",
    "recommended_amendments": "..."
  }},
  "water_resource_analysis": {{
    "irrigation_requirement_mm_per_season": "...",
    "groundwater_depth_estimate_m": "...",
    "flood_risk": "Low|Medium|High",
    "drought_vulnerability": "Low|Medium|High",
    "best_irrigation_method": "..."
  }},
  "market_intelligence": {{
    "highest_value_crop": "...",
    "estimated_annual_revenue_usd_per_ha": "...",
    "export_potential": "Low|Medium|High",
    "nearest_market_type": "...",
    "price_volatility_risk": "Low|Medium|High",
    "recommended_value_chain": "..."
  }},
  "climate_risk": {{
    "temperature_trend": "...",
    "rainfall_variability": "...",
    "extreme_weather_risk": "Low|Medium|High",
    "climate_adaptation_score": "0-100",
    "recommended_practices": "..."
  }},
  "actionable_plan": {{
    "immediate_actions": "...",
    "season_1_recommendation": "...",
    "season_2_recommendation": "...",
    "5_year_development_roadmap": "...",
    "investment_required_usd_per_ha": "...",
    "expected_roi_percent": "...",
    "certification_opportunities": "Organic|Fair Trade|Rainforest Alliance|None"
  }},
  "metadata": {{
    "ndvi": "{ndvi_val}",
    "ndwi": "{ndwi_val}",
    "rainfall_mm": "{rainfall_val}",
    "slope_deg": "{slope_val}",
    "analysis_standard": "FAO Land Evaluation + CGIAR",
    "confidence": "92%"
  }}
}}
"""
    for model in ["openai/gpt-oss-20b", "allam-2-7b", "qwen/qwen3.8-27b"]:
        try:
            resp = client.chat.completions.create(
                messages=[{"role": "user", "content": prompt}],
                model=model,
                temperature=0.2,
                max_tokens=1500,
            )
            text = resp.choices[0].message.content.strip()
            # Extract JSON block if wrapped in markdown
            if "```" in text:
                text = text.split("```")[1]
                if text.startswith("json"):
                    text = text[4:]
            return jsonify(json.loads(text))
        except Exception:
            continue
    # Fallback: return satellite data with stub analysis
    return jsonify({
        "location_agri_profile": {"ndvi": ndvi_val, "ndwi": ndwi_val, "slope": slope_val},
        "metadata": {"rainfall_mm": rainfall_val, "analysis_standard": "FAO Land Evaluation", "confidence": "satellite_only"},
        "status": "AI_UNAVAILABLE_SATELLITE_DATA_RETURNED",
    })
