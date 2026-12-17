"""
NOVA7 Geo-Intelligence Layer
============================
Self-contained geographical intelligence module for the NOVA7 mineral intelligence
platform. Given (lat, lng) coordinates, returns country context, geological province,
metallogenic belt classification, applicable data sources, and CRS recommendations.

Design constraints:
  - No external HTTP calls during initialization (embedded lookup tables only)
  - HTTP calls permitted during query execution (optional enrichment from USGS MRDS etc.)
  - Must run inside Docker on Cloud Run with no guaranteed internet except Google Earth Engine
  - Country detection uses bounding box + centroid disambiguation (no geocoding API)

Flask blueprint:  geo_app
  GET /api/geo/context?lat=X&lng=Y          → full geographical context dict
  GET /api/geo/sources?lat=X&lng=Y&commodity=gold → ranked applicable data sources
  GET /api/geo/countries                    → full country list with ISO codes
  GET /api/geo/belts                        → metallogenic belt list
"""

from __future__ import annotations

import json
import logging
import math
import os
import threading
import urllib.request
from typing import Any

from flask import Blueprint, jsonify, request

logger = logging.getLogger("GEO_INTELLIGENCE")

# ── Flask blueprint ────────────────────────────────────────────────────────────
geo_app = Blueprint("geo_intelligence", __name__)

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 1: COUNTRY BOUNDING-BOX TABLE
# Fields: iso2, iso3, name, continent, min_lng, min_lat, max_lng, max_lat,
#         centroid_lat, centroid_lng, crs_recommendation, notes
# ═══════════════════════════════════════════════════════════════════════════════

COUNTRIES: list[dict] = [
    # ── Africa ────────────────────────────────────────────────────────────────
    {
        "iso2": "CD", "iso3": "COD", "name": "Democratic Republic of the Congo",
        "continent": "Africa",
        "min_lng": 12.21, "min_lat": -13.46, "max_lng": 31.31, "max_lat": 5.39,
        "centroid_lat": -4.03, "centroid_lng": 21.76,
        "crs_recommendation": "EPSG:32634",
        "notes": "World's largest cobalt producer; active Lufilian Arc (copper-cobalt) and Kibara Belt (tin-tantalum) jurisdiction. Northeastern DRC hosts Archean greenstone gold (Kibali)."
    },
    {
        "iso2": "ZM", "iso3": "ZMB", "name": "Zambia",
        "continent": "Africa",
        "min_lng": 21.97, "min_lat": -18.08, "max_lng": 33.70, "max_lat": -8.22,
        "centroid_lat": -13.13, "centroid_lng": 27.85,
        "crs_recommendation": "EPSG:32735",
        "notes": "Copper Belt jurisdiction; Lufilian Arc dominates western and central provinces."
    },
    {
        "iso2": "ZW", "iso3": "ZWE", "name": "Zimbabwe",
        "continent": "Africa",
        "min_lng": 25.24, "min_lat": -22.42, "max_lng": 33.07, "max_lat": -15.60,
        "centroid_lat": -19.02, "centroid_lng": 29.15,
        "crs_recommendation": "EPSG:32736",
        "notes": "Great Dyke chromite and PGE; Archean Zimbabwe Craton gold greenstone belts."
    },
    {
        "iso2": "ZA", "iso3": "ZAF", "name": "South Africa",
        "continent": "Africa",
        "min_lng": 16.46, "min_lat": -34.84, "max_lng": 32.89, "max_lat": -22.13,
        "centroid_lat": -28.47, "centroid_lng": 24.68,
        "crs_recommendation": "EPSG:32734",
        "notes": "Bushveld Complex (PGE, Cr, V), Witwatersrand Basin (Au, U), Kaapvaal Craton diamonds."
    },
    {
        "iso2": "GH", "iso3": "GHA", "name": "Ghana",
        "continent": "Africa",
        "min_lng": -3.26, "min_lat": 4.74, "max_lng": 1.19, "max_lat": 11.17,
        "centroid_lat": 7.95, "centroid_lng": -1.02,
        "crs_recommendation": "EPSG:32630",
        "notes": "Birimian greenstone belts host major gold endowment; active PMMC and GMS-GH cadastre."
    },
    {
        "iso2": "TZ", "iso3": "TZA", "name": "Tanzania",
        "continent": "Africa",
        "min_lng": 29.34, "min_lat": -11.75, "max_lng": 40.44, "max_lat": -0.99,
        "centroid_lat": -6.37, "centroid_lng": 34.89,
        "crs_recommendation": "EPSG:32736",
        "notes": "Lake Victoria Goldfields (Archean); East African Rift soda ash; Williamson diamond pipe."
    },
    {
        "iso2": "KE", "iso3": "KEN", "name": "Kenya",
        "continent": "Africa",
        "min_lng": 33.91, "min_lat": -4.72, "max_lng": 41.90, "max_lat": 5.02,
        "centroid_lat": 0.02, "centroid_lng": 37.91,
        "crs_recommendation": "EPSG:32637",
        "notes": "East African Rift Valley fluorite, soda ash; gold occurrences in western greenstone belt."
    },
    {
        "iso2": "ET", "iso3": "ETH", "name": "Ethiopia",
        "continent": "Africa",
        "min_lng": 33.00, "min_lat": 3.40, "max_lng": 47.99, "max_lat": 14.89,
        "centroid_lat": 9.14, "centroid_lng": 40.49,
        "crs_recommendation": "EPSG:32637",
        "notes": "Arabian-Nubian Shield gold mineralisation; potash deposits in Danakil Depression."
    },
    {
        "iso2": "MZ", "iso3": "MOZ", "name": "Mozambique",
        "continent": "Africa",
        "min_lng": 30.23, "min_lat": -26.87, "max_lng": 40.84, "max_lat": -10.46,
        "centroid_lat": -18.67, "centroid_lng": 35.53,
        "crs_recommendation": "EPSG:32736",
        "notes": "Tete coal province; heavy mineral sands (ilmenite, zircon) on coastal terraces."
    },
    {
        "iso2": "NA", "iso3": "NAM", "name": "Namibia",
        "continent": "Africa",
        "min_lng": 11.73, "min_lat": -28.97, "max_lng": 25.26, "max_lat": -16.96,
        "centroid_lat": -22.96, "centroid_lng": 18.49,
        "crs_recommendation": "EPSG:32733",
        "notes": "Uranium (Rössing, Husab); Tsumeb polymetallic; alluvial diamond coast."
    },
    {
        "iso2": "BW", "iso3": "BWA", "name": "Botswana",
        "continent": "Africa",
        "min_lng": 19.99, "min_lat": -26.91, "max_lng": 29.37, "max_lat": -17.78,
        "centroid_lat": -22.33, "centroid_lng": 24.68,
        "crs_recommendation": "EPSG:32734",
        "notes": "Orapa and Jwaneng diamond pipes (Kaapvaal Craton kimberlites); copper-nickel at Selebi-Phikwe."
    },
    {
        "iso2": "AO", "iso3": "AGO", "name": "Angola",
        "continent": "Africa",
        "min_lng": 11.68, "min_lat": -18.02, "max_lng": 24.08, "max_lat": -4.39,
        "centroid_lat": -11.20, "centroid_lng": 17.87,
        "crs_recommendation": "EPSG:32733",
        "notes": "Lufilian Arc copper-cobalt extension; Catoca kimberlite province diamonds."
    },
    {
        "iso2": "GN", "iso3": "GIN", "name": "Guinea",
        "continent": "Africa",
        "min_lng": -15.08, "min_lat": 7.20, "max_lng": -7.64, "max_lat": 12.68,
        "centroid_lat": 10.74, "centroid_lng": -11.35,
        "crs_recommendation": "EPSG:32629",
        "notes": "Simandou iron ore (world-class BIF); Sangarédi bauxite; alluvial diamonds."
    },
    {
        "iso2": "SL", "iso3": "SLE", "name": "Sierra Leone",
        "continent": "Africa",
        "min_lng": -13.30, "min_lat": 6.92, "max_lng": -10.28, "max_lat": 9.99,
        "centroid_lat": 8.46, "centroid_lng": -11.78,
        "crs_recommendation": "EPSG:32629",
        "notes": "Alluvial diamond deposits; rutile and ilmenite sands along coastline."
    },
    {
        "iso2": "CI", "iso3": "CIV", "name": "Côte d'Ivoire",
        "continent": "Africa",
        "min_lng": -8.60, "min_lat": 4.35, "max_lng": -2.49, "max_lat": 10.74,
        "centroid_lat": 7.54, "centroid_lng": -5.55,
        "crs_recommendation": "EPSG:32629",
        "notes": "Birimian greenstone gold endowment; Tongon and Ity mine belt."
    },
    {
        "iso2": "ML", "iso3": "MLI", "name": "Mali",
        "continent": "Africa",
        "min_lng": -4.24, "min_lat": 10.14, "max_lng": 4.24, "max_lat": 25.00,
        "centroid_lat": 17.57, "centroid_lng": -3.99,
        "crs_recommendation": "EPSG:32629",
        "notes": "West African Craton Birimian gold; Sadiola and Loulo tier-1 operations."
    },
    {
        "iso2": "BF", "iso3": "BFA", "name": "Burkina Faso",
        "continent": "Africa",
        "min_lng": -5.52, "min_lat": 9.40, "max_lng": 2.40, "max_lat": 15.08,
        "centroid_lat": 12.36, "centroid_lng": -1.56,
        "crs_recommendation": "EPSG:32630",
        "notes": "Birimian gold greenstone belts; Houndé, Essakane, Sanbrado mines active."
    },
    {
        "iso2": "NE", "iso3": "NER", "name": "Niger",
        "continent": "Africa",
        "min_lng": 0.17, "min_lat": 11.70, "max_lng": 15.90, "max_lat": 23.52,
        "centroid_lat": 17.61, "centroid_lng": 8.08,
        "crs_recommendation": "EPSG:32632",
        "notes": "Uranium (Arlit); gold occurrences in West African Craton southern edge."
    },
    {
        "iso2": "NG", "iso3": "NGA", "name": "Nigeria",
        "continent": "Africa",
        "min_lng": 2.69, "min_lat": 4.24, "max_lng": 14.68, "max_lat": 13.89,
        "centroid_lat": 9.08, "centroid_lng": 8.68,
        "crs_recommendation": "EPSG:32632",
        "notes": "Jos Plateau tin-columbite; gold in NW Schist Belt; Nigerian granite province."
    },
    {
        "iso2": "SD", "iso3": "SDN", "name": "Sudan",
        "continent": "Africa",
        "min_lng": 21.83, "min_lat": 8.68, "max_lng": 38.61, "max_lat": 22.00,
        "centroid_lat": 15.56, "centroid_lng": 30.21,
        "crs_recommendation": "EPSG:32637",
        "notes": "Arabian-Nubian Shield gold; artisanal mining widespread; active SRTM geophysics."
    },
    {
        "iso2": "MA", "iso3": "MAR", "name": "Morocco",
        "continent": "Africa",
        "min_lng": -17.00, "min_lat": 20.76, "max_lng": -1.01, "max_lat": 35.93,
        "centroid_lat": 31.79, "centroid_lng": -7.09,
        "crs_recommendation": "EPSG:32629",
        "notes": "Anti-Atlas cobalt-copper; Bouazzer Co district; phosphate rock (OCP world-class)."
    },
    {
        "iso2": "DZ", "iso3": "DZA", "name": "Algeria",
        "continent": "Africa",
        "min_lng": -8.68, "min_lat": 18.97, "max_lng": 11.98, "max_lat": 37.09,
        "centroid_lat": 28.03, "centroid_lng": 1.66,
        "crs_recommendation": "EPSG:32631",
        "notes": "Hoggar massif gold and rare metals; Saharan phosphate basins."
    },
    {
        "iso2": "MG", "iso3": "MDG", "name": "Madagascar",
        "continent": "Africa",
        "min_lng": 43.22, "min_lat": -25.60, "max_lng": 50.48, "max_lat": -11.95,
        "centroid_lat": -18.77, "centroid_lng": 46.87,
        "crs_recommendation": "EPSG:32738",
        "notes": "World-class chromite, ilmenite (QMM), cobalt-nickel (Ambatovy); pegmatite gemstones."
    },
    {
        "iso2": "MW", "iso3": "MWI", "name": "Malawi",
        "continent": "Africa",
        "min_lng": 32.68, "min_lat": -17.13, "max_lng": 35.92, "max_lat": -9.37,
        "centroid_lat": -13.25, "centroid_lng": 34.30,
        "crs_recommendation": "EPSG:32736",
        "notes": "East African Rift Valley niobium (Kanyika), uranium (Kayerekera), phosphate; Precambrian basement."
    },
    {
        "iso2": "RW", "iso3": "RWA", "name": "Rwanda",
        "continent": "Africa",
        "min_lng": 28.86, "min_lat": -2.84, "max_lng": 30.90, "max_lat": -1.05,
        "centroid_lat": -1.94, "centroid_lng": 29.87,
        "crs_recommendation": "EPSG:32735",
        "notes": "Kibara Belt 3Ts (tin, tantalum, tungsten); active RNRA cadastre."
    },
    {
        "iso2": "UG", "iso3": "UGA", "name": "Uganda",
        "continent": "Africa",
        "min_lng": 29.58, "min_lat": -1.48, "max_lng": 35.03, "max_lat": 4.23,
        "centroid_lat": 1.37, "centroid_lng": 32.29,
        "crs_recommendation": "EPSG:32636",
        "notes": "Karamoja gold belt; Kibara extension coltan; Albertine rift oil."
    },
    {
        "iso2": "CM", "iso3": "CMR", "name": "Cameroon",
        "continent": "Africa",
        "min_lng": 8.49, "min_lat": 1.65, "max_lng": 16.19, "max_lat": 12.46,
        "centroid_lat": 5.70, "centroid_lng": 12.35,
        "crs_recommendation": "EPSG:32632",
        "notes": "Nkout iron ore BIF; Cameroon Alkaline Line carbonatite REEs; alluvial gold."
    },
    {
        "iso2": "SN", "iso3": "SEN", "name": "Senegal",
        "continent": "Africa",
        "min_lng": -17.54, "min_lat": 12.31, "max_lng": -11.37, "max_lat": 16.69,
        "centroid_lat": 14.50, "centroid_lng": -14.45,
        "crs_recommendation": "EPSG:32628",
        "notes": "Birimian gold (Massawa, Niakafiri); phosphate Matam; heavy mineral sands coast."
    },
    {
        "iso2": "GA", "iso3": "GAB", "name": "Gabon",
        "continent": "Africa",
        "min_lng": 8.70, "min_lat": -3.98, "max_lng": 14.52, "max_lat": 2.33,
        "centroid_lat": -0.80, "centroid_lng": 11.61,
        "crs_recommendation": "EPSG:32632",
        "notes": "Belinga iron ore; Moanda manganese (world-class); Libreville basin potash."
    },
    # ── Americas ──────────────────────────────────────────────────────────────
    {
        "iso2": "US", "iso3": "USA", "name": "United States",
        "continent": "Americas",
        "min_lng": -179.14, "min_lat": 18.91, "max_lng": -66.95, "max_lat": 71.37,
        "centroid_lat": 39.50, "centroid_lng": -98.35,
        "crs_recommendation": "EPSG:32614",
        "notes": "USGS MRDS global reference database; Nevada Carlin Trend (gold); Midwest copper-zinc VMS."
    },
    {
        "iso2": "CA", "iso3": "CAN", "name": "Canada",
        "continent": "Americas",
        "min_lng": -141.00, "min_lat": 41.68, "max_lng": -52.62, "max_lat": 83.11,
        "centroid_lat": 56.13, "centroid_lng": -106.35,
        "crs_recommendation": "EPSG:32614",
        "notes": "Superior Province greenstone gold; Sudbury Ni-Cu-PGE; NORMIN + GSC databases."
    },
    {
        "iso2": "MX", "iso3": "MEX", "name": "Mexico",
        "continent": "Americas",
        "min_lng": -117.13, "min_lat": 14.53, "max_lng": -86.71, "max_lat": 32.72,
        "centroid_lat": 23.63, "centroid_lng": -102.55,
        "crs_recommendation": "EPSG:32614",
        "notes": "Sierra Madre Occidental epithermal silver-gold; porphyry copper in Sonora."
    },
    {
        "iso2": "PE", "iso3": "PER", "name": "Peru",
        "continent": "Americas",
        "min_lng": -81.33, "min_lat": -18.35, "max_lng": -68.67, "max_lat": -0.04,
        "centroid_lat": -9.19, "centroid_lng": -75.02,
        "crs_recommendation": "EPSG:32718",
        "notes": "Andean porphyry copper-gold (Las Bambas, Antamina); INGEMMET active cadastre."
    },
    {
        "iso2": "CL", "iso3": "CHL", "name": "Chile",
        "continent": "Americas",
        "min_lng": -75.65, "min_lat": -55.92, "max_lng": -66.42, "max_lat": -17.50,
        "centroid_lat": -35.68, "centroid_lng": -71.54,
        "crs_recommendation": "EPSG:32719",
        "notes": "World's largest copper producer; Atacama porphyry and IOCG belt; SERNAGEOMIN cadastre."
    },
    {
        "iso2": "AR", "iso3": "ARG", "name": "Argentina",
        "continent": "Americas",
        "min_lng": -73.57, "min_lat": -55.06, "max_lng": -53.64, "max_lat": -21.78,
        "centroid_lat": -38.42, "centroid_lng": -63.62,
        "crs_recommendation": "EPSG:32720",
        "notes": "Andean porphyry and epithermal gold-silver (Veladero, Pascua-Lama); Patagonian lithium."
    },
    {
        "iso2": "BO", "iso3": "BOL", "name": "Bolivia",
        "continent": "Americas",
        "min_lng": -69.65, "min_lat": -22.90, "max_lng": -57.49, "max_lat": -9.67,
        "centroid_lat": -16.29, "centroid_lng": -63.59,
        "crs_recommendation": "EPSG:32719",
        "notes": "Salar de Uyuni lithium brine; Cerro Rico Ag-Sn; Andean polymetallic belt."
    },
    {
        "iso2": "BR", "iso3": "BRA", "name": "Brazil",
        "continent": "Americas",
        "min_lng": -73.98, "min_lat": -33.74, "max_lng": -34.73, "max_lat": 5.27,
        "centroid_lat": -14.24, "centroid_lng": -51.93,
        "crs_recommendation": "EPSG:32722",
        "notes": "Carajás iron-gold; Quadrilátero Ferrífero iron ore; Amazonian laterite gold; CPRM GEOSGB database."
    },
    {
        "iso2": "CO", "iso3": "COL", "name": "Colombia",
        "continent": "Americas",
        "min_lng": -81.72, "min_lat": -4.23, "max_lng": -66.87, "max_lat": 12.46,
        "centroid_lat": 4.57, "centroid_lng": -74.30,
        "crs_recommendation": "EPSG:32618",
        "notes": "Chocó alluvial gold and platinum; porphyry copper Cerro Matoso nickel laterite."
    },
    {
        "iso2": "EC", "iso3": "ECU", "name": "Ecuador",
        "continent": "Americas",
        "min_lng": -80.98, "min_lat": -4.96, "max_lng": -75.19, "max_lat": 1.46,
        "centroid_lat": -1.83, "centroid_lng": -78.18,
        "crs_recommendation": "EPSG:32717",
        "notes": "Andean porphyry copper (Mirador); epithermal gold (Fruta del Norte); ARCOM cadastre."
    },
    {
        "iso2": "VE", "iso3": "VEN", "name": "Venezuela",
        "continent": "Americas",
        "min_lng": -73.35, "min_lat": 0.65, "max_lng": -59.76, "max_lat": 12.20,
        "centroid_lat": 6.42, "centroid_lng": -66.59,
        "crs_recommendation": "EPSG:32620",
        "notes": "Guiana Shield gold (Las Cristinas); La Paragua diamond placer; bauxite deposits."
    },
    {
        "iso2": "PA", "iso3": "PAN", "name": "Panama",
        "continent": "Americas",
        "min_lng": -83.05, "min_lat": 7.21, "max_lng": -77.17, "max_lat": 9.65,
        "centroid_lat": 8.54, "centroid_lng": -80.78,
        "crs_recommendation": "EPSG:32617",
        "notes": "Cobre Panamá world-class porphyry copper; Central American porphyry belt."
    },
    {
        "iso2": "HN", "iso3": "HND", "name": "Honduras",
        "continent": "Americas",
        "min_lng": -89.35, "min_lat": 12.98, "max_lng": -83.15, "max_lat": 16.00,
        "centroid_lat": 14.79, "centroid_lng": -86.24,
        "crs_recommendation": "EPSG:32616",
        "notes": "Central American epithermal gold-silver belt; San Martín zinc-lead."
    },
    {
        "iso2": "DO", "iso3": "DOM", "name": "Dominican Republic",
        "continent": "Americas",
        "min_lng": -72.00, "min_lat": 17.47, "max_lng": -68.32, "max_lat": 19.93,
        "centroid_lat": 18.74, "centroid_lng": -70.16,
        "crs_recommendation": "EPSG:32619",
        "notes": "Caribbean VMS (Pueblo Viejo epithermal Au-Ag); bauxite deposits."
    },
    {
        "iso2": "GT", "iso3": "GTM", "name": "Guatemala",
        "continent": "Americas",
        "min_lng": -92.23, "min_lat": 13.74, "max_lng": -88.22, "max_lat": 17.82,
        "centroid_lat": 15.78, "centroid_lng": -90.23,
        "crs_recommendation": "EPSG:32615",
        "notes": "Central American porphyry belt margin; Marlin gold-silver (now closed); nickel laterite."
    },
    # ── Europe ────────────────────────────────────────────────────────────────
    {
        "iso2": "RU", "iso3": "RUS", "name": "Russia",
        "continent": "Europe",
        "min_lng": 27.29, "min_lat": 41.19, "max_lng": 190.00, "max_lat": 81.86,
        "centroid_lat": 61.52, "centroid_lng": 105.32,
        "crs_recommendation": "EPSG:32640",
        "notes": "Norilsk Ni-Cu-PGE; Siberian gold; Kola Peninsula REE; extensive BGS and VSEGEI data."
    },
    {
        "iso2": "SE", "iso3": "SWE", "name": "Sweden",
        "continent": "Europe",
        "min_lng": 10.96, "min_lat": 55.34, "max_lng": 24.17, "max_lat": 69.06,
        "centroid_lat": 60.13, "centroid_lng": 18.64,
        "crs_recommendation": "EPSG:32633",
        "notes": "Fennoscandian Shield: Kiruna iron ore, Skellefte VMS district; SGU open data."
    },
    {
        "iso2": "FI", "iso3": "FIN", "name": "Finland",
        "continent": "Europe",
        "min_lng": 19.08, "min_lat": 59.45, "max_lng": 31.59, "max_lat": 70.09,
        "centroid_lat": 61.92, "centroid_lng": 25.75,
        "crs_recommendation": "EPSG:32635",
        "notes": "Fennoscandian Shield Ni-Cu-PGE (Kevitsa, Talvivaara); GTK open geological database."
    },
    {
        "iso2": "NO", "iso3": "NOR", "name": "Norway",
        "continent": "Europe",
        "min_lng": 4.09, "min_lat": 57.98, "max_lng": 31.17, "max_lat": 71.17,
        "centroid_lat": 60.47, "centroid_lng": 8.47,
        "crs_recommendation": "EPSG:32632",
        "notes": "Svalbard coal; NGU titanium (Tellnes); Fennoscandian nickel extension."
    },
    {
        "iso2": "ES", "iso3": "ESP", "name": "Spain",
        "continent": "Europe",
        "min_lng": -9.39, "min_lat": 35.95, "max_lng": 4.33, "max_lat": 43.75,
        "centroid_lat": 40.46, "centroid_lng": -3.75,
        "crs_recommendation": "EPSG:32630",
        "notes": "Iberian Pyrite Belt (Huelva Cu-Zn VMS); Almadén mercury; Las Cruces copper."
    },
    {
        "iso2": "PT", "iso3": "PRT", "name": "Portugal",
        "continent": "Europe",
        "min_lng": -9.50, "min_lat": 36.84, "max_lng": -6.19, "max_lat": 42.15,
        "centroid_lat": 39.40, "centroid_lng": -8.22,
        "crs_recommendation": "EPSG:32629",
        "notes": "Iberian Pyrite Belt (Neves-Corvo Cu-Zn); Panasqueira W-Cu-Ag vein."
    },
    {
        "iso2": "FR", "iso3": "FRA", "name": "France",
        "continent": "Europe",
        "min_lng": -5.14, "min_lat": 42.33, "max_lng": 8.23, "max_lat": 51.09,
        "centroid_lat": 46.23, "centroid_lng": 2.21,
        "crs_recommendation": "EPSG:32631",
        "notes": "French Massif Central fluorite; New Caledonia territory Ni laterite; BRGM InfoTerre portal."
    },
    {
        "iso2": "DE", "iso3": "DEU", "name": "Germany",
        "continent": "Europe",
        "min_lng": 5.87, "min_lat": 47.27, "max_lng": 15.04, "max_lat": 55.06,
        "centroid_lat": 51.17, "centroid_lng": 10.45,
        "crs_recommendation": "EPSG:32632",
        "notes": "Erzgebirge tin-tungsten; BGR federal geoscience institute; European geophysics reference."
    },
    {
        "iso2": "GB", "iso3": "GBR", "name": "United Kingdom",
        "continent": "Europe",
        "min_lng": -7.57, "min_lat": 49.96, "max_lng": 1.68, "max_lat": 58.63,
        "centroid_lat": 55.38, "centroid_lng": -3.44,
        "crs_recommendation": "EPSG:27700",
        "notes": "BGS home jurisdiction; SW England tin-tungsten; Scottish gold occurrences."
    },
    {
        "iso2": "IT", "iso3": "ITA", "name": "Italy",
        "continent": "Europe",
        "min_lng": 6.63, "min_lat": 36.65, "max_lng": 18.52, "max_lat": 47.09,
        "centroid_lat": 41.87, "centroid_lng": 12.57,
        "crs_recommendation": "EPSG:32632",
        "notes": "Sardinia Pb-Zn (Metalliferous Hills); Calabria gold occurrences; ISPRA geological survey."
    },
    {
        "iso2": "GR", "iso3": "GRC", "name": "Greece",
        "continent": "Europe",
        "min_lng": 19.37, "min_lat": 34.80, "max_lng": 28.24, "max_lat": 42.00,
        "centroid_lat": 39.07, "centroid_lng": 21.82,
        "crs_recommendation": "EPSG:32634",
        "notes": "Thrace gold-copper porphyry; Kassandra Pb-Zn-Au; Tethyan Belt fringe."
    },
    {
        "iso2": "BG", "iso3": "BGR", "name": "Bulgaria",
        "continent": "Europe",
        "min_lng": 22.37, "min_lat": 41.23, "max_lng": 28.61, "max_lat": 44.21,
        "centroid_lat": 42.73, "centroid_lng": 25.49,
        "crs_recommendation": "EPSG:32635",
        "notes": "Tethyan porphyry copper (Chelopech); epithermal gold-silver (Ada Tepe)."
    },
    {
        "iso2": "RO", "iso3": "ROU", "name": "Romania",
        "continent": "Europe",
        "min_lng": 20.26, "min_lat": 43.63, "max_lng": 29.72, "max_lat": 48.27,
        "centroid_lat": 45.94, "centroid_lng": 24.97,
        "crs_recommendation": "EPSG:32634",
        "notes": "Apuseni Mountains epithermal gold (Roşia Montană); Tethyan porphyry belt."
    },
    {
        "iso2": "PL", "iso3": "POL", "name": "Poland",
        "continent": "Europe",
        "min_lng": 14.12, "min_lat": 49.00, "max_lng": 24.15, "max_lat": 54.84,
        "centroid_lat": 51.92, "centroid_lng": 19.14,
        "crs_recommendation": "EPSG:32633",
        "notes": "KGHM Lubin copper-silver (sediment-hosted); Silesia coal; PIG-PIB geological survey."
    },
    {
        "iso2": "UA", "iso3": "UKR", "name": "Ukraine",
        "continent": "Europe",
        "min_lng": 22.14, "min_lat": 44.38, "max_lng": 40.17, "max_lat": 52.37,
        "centroid_lat": 48.38, "centroid_lng": 31.17,
        "crs_recommendation": "EPSG:32636",
        "notes": "Ukrainian Shield iron ore (Kryvyi Rih BIF); manganese Nikopol; titanium zirconium."
    },
    {
        "iso2": "KZ", "iso3": "KAZ", "name": "Kazakhstan",
        "continent": "Asia",
        "min_lng": 50.27, "min_lat": 40.56, "max_lng": 87.36, "max_lat": 55.44,
        "centroid_lat": 48.02, "centroid_lng": 66.92,
        "crs_recommendation": "EPSG:32640",
        "notes": "Central Asian orogenic belt; Zhezkazgan Cu; Balkhash porphyry Cu; Aktobe chromite."
    },
    # ── Asia / Oceania ─────────────────────────────────────────────────────────
    {
        "iso2": "CN", "iso3": "CHN", "name": "China",
        "continent": "Asia",
        "min_lng": 73.50, "min_lat": 18.16, "max_lng": 134.77, "max_lat": 53.57,
        "centroid_lat": 35.86, "centroid_lng": 104.19,
        "crs_recommendation": "EPSG:32649",
        "notes": "World's largest REE producer (Bayan Obo); tungsten (Jiangxi); Cu-Mo porphyry belt; NGDC data."
    },
    {
        "iso2": "IN", "iso3": "IND", "name": "India",
        "continent": "Asia",
        "min_lng": 68.18, "min_lat": 8.07, "max_lng": 97.40, "max_lat": 37.09,
        "centroid_lat": 20.59, "centroid_lng": 78.96,
        "crs_recommendation": "EPSG:32644",
        "notes": "Dharwar Craton gold; Eastern Ghats REE; Sukinda chromite; GSI geological survey data."
    },
    {
        "iso2": "JP", "iso3": "JPN", "name": "Japan",
        "continent": "Asia",
        "min_lng": 122.93, "min_lat": 24.05, "max_lng": 153.98, "max_lat": 45.52,
        "centroid_lat": 36.20, "centroid_lng": 138.25,
        "crs_recommendation": "EPSG:32654",
        "notes": "Kuroko VMS district; epithermal gold (Hishikari); GSJ geological database."
    },
    {
        "iso2": "AU", "iso3": "AUS", "name": "Australia",
        "continent": "Oceania",
        "min_lng": 112.92, "min_lat": -43.64, "max_lng": 153.64, "max_lat": -10.07,
        "centroid_lat": -25.27, "centroid_lng": 133.78,
        "crs_recommendation": "EPSG:32754",
        "notes": "Pilbara iron ore; Yilgarn Craton gold; Olympic Dam IOCG; Geoscience Australia and SARIG open data."
    },
    {
        "iso2": "NZ", "iso3": "NZL", "name": "New Zealand",
        "continent": "Oceania",
        "min_lng": 165.86, "min_lat": -47.29, "max_lng": 178.52, "max_lat": -34.42,
        "centroid_lat": -40.90, "centroid_lng": 174.89,
        "crs_recommendation": "EPSG:32760",
        "notes": "Coromandel epithermal gold-silver; Hauraki Goldfield; active GNS Science database."
    },
    {
        "iso2": "ID", "iso3": "IDN", "name": "Indonesia",
        "continent": "Asia",
        "min_lng": 94.97, "min_lat": -11.01, "max_lng": 141.02, "max_lat": 6.08,
        "centroid_lat": -0.79, "centroid_lng": 113.92,
        "crs_recommendation": "EPSG:32750",
        "notes": "Grasberg porphyry Cu-Au (Papua); epithermal gold (Sulawesi); nickel laterite (Sulawesi, Halmahera)."
    },
    {
        "iso2": "PH", "iso3": "PHL", "name": "Philippines",
        "continent": "Asia",
        "min_lng": 116.93, "min_lat": 4.59, "max_lng": 126.60, "max_lat": 21.07,
        "centroid_lat": 12.88, "centroid_lng": 121.77,
        "crs_recommendation": "EPSG:32651",
        "notes": "Philippine porphyry copper-gold arc; nickel laterite (Palawan); epithermal gold."
    },
    {
        "iso2": "MM", "iso3": "MMR", "name": "Myanmar",
        "continent": "Asia",
        "min_lng": 92.19, "min_lat": 9.80, "max_lng": 101.18, "max_lat": 28.55,
        "centroid_lat": 19.17, "centroid_lng": 96.66,
        "crs_recommendation": "EPSG:32647",
        "notes": "Mogok gemstone belt (rubies, sapphires); Bawdwin Pb-Zn-Ag VMS; copper porphyry Monywa."
    },
    {
        "iso2": "MN", "iso3": "MNG", "name": "Mongolia",
        "continent": "Asia",
        "min_lng": 87.76, "min_lat": 41.57, "max_lng": 119.93, "max_lat": 52.15,
        "centroid_lat": 46.86, "centroid_lng": 103.85,
        "crs_recommendation": "EPSG:32648",
        "notes": "Oyu Tolgoi world-class porphyry Cu-Au; Erdenet Cu-Mo; Mongolian porphyry belt."
    },
    {
        "iso2": "PK", "iso3": "PAK", "name": "Pakistan",
        "continent": "Asia",
        "min_lng": 60.87, "min_lat": 23.69, "max_lng": 77.84, "max_lat": 37.09,
        "centroid_lat": 30.38, "centroid_lng": 69.35,
        "crs_recommendation": "EPSG:32642",
        "notes": "Tethyan porphyry belt (Reko Diq Cu-Au); chromite Muslimbagh; Balochistan coal."
    },
    {
        "iso2": "VN", "iso3": "VNM", "name": "Vietnam",
        "continent": "Asia",
        "min_lng": 102.14, "min_lat": 8.56, "max_lng": 109.47, "max_lat": 23.39,
        "centroid_lat": 14.06, "centroid_lng": 108.28,
        "crs_recommendation": "EPSG:32648",
        "notes": "Phu Kham Cu-Au porphyry extension; rare earth (Lai Chau); bauxite (Dak Nong)."
    },
    {
        "iso2": "PG", "iso3": "PNG", "name": "Papua New Guinea",
        "continent": "Oceania",
        "min_lng": 140.84, "min_lat": -11.66, "max_lng": 155.96, "max_lat": -1.31,
        "centroid_lat": -6.31, "centroid_lng": 143.95,
        "crs_recommendation": "EPSG:32754",
        "notes": "Ok Tedi and Porgera Cu-Au; Frieda River porphyry; epithermal gold arcs."
    },
    {
        "iso2": "LA", "iso3": "LAO", "name": "Laos",
        "continent": "Asia",
        "min_lng": 100.09, "min_lat": 13.91, "max_lng": 107.64, "max_lat": 22.50,
        "centroid_lat": 19.86, "centroid_lng": 102.50,
        "crs_recommendation": "EPSG:32648",
        "notes": "Sepon Cu-Au; Phu Kham Cu; potash Thakhek basin."
    },
    {
        "iso2": "KH", "iso3": "KHM", "name": "Cambodia",
        "continent": "Asia",
        "min_lng": 102.33, "min_lat": 10.41, "max_lng": 107.63, "max_lat": 14.68,
        "centroid_lat": 12.57, "centroid_lng": 104.99,
        "crs_recommendation": "EPSG:32648",
        "notes": "Limited geological survey data; gold occurrences in NW; bauxite potential Kampong Thom."
    },
    # ── Middle East ────────────────────────────────────────────────────────────
    {
        "iso2": "TR", "iso3": "TUR", "name": "Turkey",
        "continent": "Asia",
        "min_lng": 25.68, "min_lat": 35.82, "max_lng": 44.83, "max_lat": 42.11,
        "centroid_lat": 38.96, "centroid_lng": 35.24,
        "crs_recommendation": "EPSG:32637",
        "notes": "Tethyan porphyry and VMS belt; Çöpler Au; Efemçukuru epithermal; MTA geological survey."
    },
    {
        "iso2": "SA", "iso3": "SAU", "name": "Saudi Arabia",
        "continent": "Asia",
        "min_lng": 36.47, "min_lat": 16.37, "max_lng": 55.67, "max_lat": 32.16,
        "centroid_lat": 23.89, "centroid_lng": 45.08,
        "crs_recommendation": "EPSG:32637",
        "notes": "Arabian-Nubian Shield gold (Mahd adh Dhahab); phosphate deposits; BRGM historical surveys."
    },
    {
        "iso2": "IR", "iso3": "IRN", "name": "Iran",
        "continent": "Asia",
        "min_lng": 44.03, "min_lat": 25.06, "max_lng": 63.33, "max_lat": 39.78,
        "centroid_lat": 32.43, "centroid_lng": 53.69,
        "crs_recommendation": "EPSG:32639",
        "notes": "Tethyan porphyry belt (Sarcheshmeh Cu-Mo); IOCG potential; GSI geological data."
    },
    {
        "iso2": "IQ", "iso3": "IRQ", "name": "Iraq",
        "continent": "Asia",
        "min_lng": 38.79, "min_lat": 29.10, "max_lng": 48.57, "max_lat": 37.39,
        "centroid_lat": 33.22, "centroid_lng": 43.68,
        "crs_recommendation": "EPSG:32638",
        "notes": "Limited open geological survey data; northern Iraq ophiolite chromite; Mesopotamian phosphate."
    },
    {
        "iso2": "AE", "iso3": "ARE", "name": "United Arab Emirates",
        "continent": "Asia",
        "min_lng": 51.58, "min_lat": 22.50, "max_lng": 56.40, "max_lat": 26.08,
        "centroid_lat": 23.42, "centroid_lng": 53.85,
        "crs_recommendation": "EPSG:32640",
        "notes": "Hajar ophiolite chromite (Oman extension); limited mineral diversification."
    },
    {
        "iso2": "OM", "iso3": "OMN", "name": "Oman",
        "continent": "Asia",
        "min_lng": 51.99, "min_lat": 16.65, "max_lng": 59.84, "max_lat": 26.39,
        "centroid_lat": 21.47, "centroid_lng": 55.98,
        "crs_recommendation": "EPSG:32640",
        "notes": "Semail ophiolite world's largest exposed ophiolite; copper (Oman copper belt, ancient)."
    },
]

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 2: METALLOGENIC BELT TABLE
# bbox: [min_lng, min_lat, max_lng, max_lat]
# ═══════════════════════════════════════════════════════════════════════════════

METALLOGENIC_BELTS: list[dict] = [
    {
        "belt_id": "WEST_AFRICAN_CRATON",
        "name": "West African Craton Gold and Iron Belt",
        "bbox": [-17.0, 4.0, 4.5, 20.0],
        "primary_commodities": ["gold", "iron_ore", "manganese", "bauxite", "diamonds"],
        "geological_environment": "archean_greenstone",
        "age": "Eburnean (Paleoproterozoic 2.1-1.8 Ga)",
        "countries": ["GH", "CI", "ML", "BF", "GN", "SN", "SL", "LR", "NE", "NI"],
        "notes": "Birimian greenstone belts host most West African gold endowment; Simandou BIF in Guinea.",
    },
    {
        "belt_id": "CONGO_CRATON_NE",
        "name": "Northeastern Congo Craton Archean Greenstone Belt",
        "bbox": [27.0, 0.0, 32.0, 5.5],
        "primary_commodities": ["gold", "iron_ore", "copper"],
        "geological_environment": "archean_greenstone",
        "age": "Archean (3.0-2.5 Ga)",
        "countries": ["CD", "UG"],
        "notes": "Kibali gold mine (Barrick/AngloGold); Ituri Archean basement; Congo Craton promontory exposed in NE DRC.",
    },
    {
        "belt_id": "KIBARA_BELT",
        "name": "Kibara Belt (Central African Tin-Tantalum Belt)",
        "bbox": [26.0, -8.0, 32.0, 2.0],
        "primary_commodities": ["tin", "tantalum", "coltan", "tungsten", "gold"],
        "geological_environment": "pegmatite_province",
        "age": "Kibaran (Mesoproterozoic 1.4-1.0 Ga)",
        "countries": ["CD", "RW", "BI", "UG", "TZ"],
        "notes": "World's primary source of coltan (columbite-tantalite); artisanal and small-scale mining dominant.",
    },
    {
        "belt_id": "LUFILIAN_ARC",
        "name": "Lufilian Arc Copper-Cobalt Belt",
        "bbox": [22.0, -16.0, 32.0, -8.0],
        "primary_commodities": ["copper", "cobalt", "silver", "uranium"],
        "geological_environment": "sediment_hosted_copper",
        "age": "Pan-African (Neoproterozoic 0.9-0.5 Ga)",
        "countries": ["CD", "ZM", "AO"],
        "notes": "Central African Copperbelt (DRC + Zambia); world's dominant cobalt source; Roan Supergroup host rocks.",
    },
    {
        "belt_id": "ZIMBABWE_CRATON",
        "name": "Archean Zimbabwe Craton (Gold and Chrome Belt)",
        "bbox": [26.0, -22.0, 33.0, -15.5],
        "primary_commodities": ["gold", "chromite", "platinum", "asbestos", "nickel"],
        "geological_environment": "archean_greenstone",
        "age": "Archean (3.5-2.5 Ga)",
        "countries": ["ZW", "BW"],
        "notes": "Great Dyke chromite and PGE layered intrusion; Bulawayo-Gweru greenstone gold belt.",
    },
    {
        "belt_id": "BUSHVELD_COMPLEX",
        "name": "Bushveld Complex (PGE, Chrome, Vanadium)",
        "bbox": [24.0, -27.5, 32.0, -23.0],
        "primary_commodities": ["platinum", "palladium", "chromite", "vanadium", "nickel"],
        "geological_environment": "magmatic_ni_cu",
        "age": "Paleoproterozoic (2.06 Ga)",
        "countries": ["ZA"],
        "notes": "World's largest layered mafic intrusion; Merensky Reef PGE; Bushveld Cr-V titaniferous magnetite.",
    },
    {
        "belt_id": "KAAPVAAL_CRATON",
        "name": "Kaapvaal Craton Kimberlite Province",
        "bbox": [19.0, -34.0, 32.0, -22.0],
        "primary_commodities": ["diamonds", "gold", "uranium"],
        "geological_environment": "kimberlite_province",
        "age": "Archean craton (3.6-2.5 Ga); kimberlites 95-70 Ma",
        "countries": ["ZA", "BW", "LS", "SZ"],
        "notes": "Witwatersrand Au-U basin; Kimberley and Orapa diamond pipes; highest diamond pipe density globally.",
    },
    {
        "belt_id": "EAST_AFRICAN_RIFT",
        "name": "East African Rift Valley (Industrial Minerals and Lithium)",
        "bbox": [30.0, -16.0, 42.0, 15.0],
        "primary_commodities": ["soda_ash", "fluorite", "lithium", "niobium", "REE", "potash"],
        "geological_environment": "carbonatite_province",
        "age": "Cenozoic (25 Ma-present)",
        "countries": ["KE", "TZ", "ET", "UG", "MW", "MZ"],
        "notes": "Carbonatite provinces (Ngualla, Mrima Hill); soda ash lakes (Natron, Magadi); niobium (Kanyika-Malawi).",
    },
    {
        "belt_id": "ANDEAN_PORPHYRY",
        "name": "Andean Porphyry Copper-Molybdenum-Gold Belt",
        "bbox": [-82.0, -55.0, -64.0, 12.0],
        "primary_commodities": ["copper", "molybdenum", "gold", "silver", "lithium"],
        "geological_environment": "porphyry_belt",
        "age": "Cretaceous-Miocene (100-5 Ma)",
        "countries": ["CL", "PE", "BO", "EC", "AR", "CO"],
        "notes": "World's dominant porphyry Cu province; Atacama IOCG; Escondida, Collahuasi, Antamina.",
    },
    {
        "belt_id": "CARLIN_TREND",
        "name": "Carlin Trend (Sediment-Hosted Disseminated Gold)",
        "bbox": [-117.5, 40.0, -115.5, 42.5],
        "primary_commodities": ["gold", "silver"],
        "geological_environment": "sediment_hosted_copper",
        "age": "Eocene (40-35 Ma)",
        "countries": ["US"],
        "notes": "Nevada gold belt; Carlin-type invisible gold in calcareous sediments; Cortez, Goldstrike, Twin Creeks.",
    },
    {
        "belt_id": "SUPERIOR_PROVINCE",
        "name": "Superior Province Archean Greenstone Belts (Canada)",
        "bbox": [-95.0, 46.0, -74.0, 56.0],
        "primary_commodities": ["gold", "silver", "nickel", "copper", "zinc"],
        "geological_environment": "archean_greenstone",
        "age": "Archean (2.8-2.65 Ga)",
        "countries": ["CA"],
        "notes": "Red Lake and Abitibi gold camps; Sudbury Ni-Cu-PGE; world's most productive Archean terrain.",
    },
    {
        "belt_id": "YILGARN_PILBARA",
        "name": "Pilbara and Yilgarn Craton (Iron Ore, Gold, Lithium)",
        "bbox": [114.0, -35.0, 130.0, -20.0],
        "primary_commodities": ["iron_ore", "gold", "lithium", "nickel", "platinum"],
        "geological_environment": "archean_greenstone",
        "age": "Archean (3.5-2.5 Ga) and Proterozoic",
        "countries": ["AU"],
        "notes": "Pilbara BIF iron ore; Yilgarn Craton gold (Kalgoorlie, Boddington); Greenbushes Li spodumene.",
    },
    {
        "belt_id": "MOUNT_ISA",
        "name": "Mount Isa Block (SEDEX Lead-Zinc-Copper)",
        "bbox": [137.0, -24.0, 148.0, -16.0],
        "primary_commodities": ["copper", "lead", "zinc", "silver", "cobalt"],
        "geological_environment": "sediment_hosted_copper",
        "age": "Proterozoic (1.6-1.5 Ga)",
        "countries": ["AU"],
        "notes": "Mount Isa Cu, Century Zn, George Fisher Pb-Zn-Ag SEDEX deposits.",
    },
    {
        "belt_id": "SICHUAN_YUNNAN_REE",
        "name": "Sichuan-Yunnan-Guangdong REE Province",
        "bbox": [100.0, 20.0, 120.0, 32.0],
        "primary_commodities": ["REE", "lithium", "fluorite", "tungsten"],
        "geological_environment": "carbonatite_province",
        "age": "Jurassic-Cretaceous (200-65 Ma)",
        "countries": ["CN"],
        "notes": "Bayan Obo largest REE deposit; Mianning REE carbonatite; ionic clay REE in Jiangxi.",
    },
    {
        "belt_id": "TETHYAN_BELT",
        "name": "Tethyan Porphyry Copper-Gold Belt (Central Asia)",
        "bbox": [26.0, 24.0, 76.0, 44.0],
        "primary_commodities": ["copper", "gold", "molybdenum", "chromite"],
        "geological_environment": "porphyry_belt",
        "age": "Cretaceous-Eocene (100-45 Ma)",
        "countries": ["TR", "IR", "PK", "AF", "MN", "KZ"],
        "notes": "Sarcheshmeh (Iran) world-class Cu-Mo; Reko Diq (Pakistan); Oyu Tolgoi (Mongolia extension).",
    },
    {
        "belt_id": "FENNOSCANDIAN_SHIELD",
        "name": "Fennoscandian Shield (Nickel, PGE, VMS)",
        "bbox": [4.0, 55.0, 32.0, 72.0],
        "primary_commodities": ["nickel", "copper", "platinum", "zinc", "iron_ore"],
        "geological_environment": "archean_greenstone",
        "age": "Archean-Proterozoic (3.0-1.8 Ga)",
        "countries": ["FI", "SE", "NO", "RU"],
        "notes": "Talvivaara Ni; Kemi chromite; Skellefte VMS; Kiruna magnetite-apatite; GTK and SGU open data.",
    },
    {
        "belt_id": "WITWATERSRAND",
        "name": "Witwatersrand Basin (Gold and Uranium)",
        "bbox": [26.5, -27.5, 29.5, -25.5],
        "primary_commodities": ["gold", "uranium", "silver"],
        "geological_environment": "sedimentary_basin",
        "age": "Neoarchean sedimentary basin (3.07-2.78 Ga)",
        "countries": ["ZA"],
        "notes": "World's largest gold endowment; modified placer-hydrothermal model; Witwatersrand Supergroup.",
    },
    {
        "belt_id": "ARABIAN_NUBIAN_SHIELD",
        "name": "Arabian-Nubian Shield Gold Belt",
        "bbox": [32.0, 8.0, 50.0, 29.0],
        "primary_commodities": ["gold", "silver", "copper", "zinc"],
        "geological_environment": "orogenic_gold",
        "age": "Neoproterozoic (900-600 Ma)",
        "countries": ["ET", "SD", "SA", "ER", "EG"],
        "notes": "Mahd adh Dhahab historical gold mine; Sukari (Egypt); numerous ASM operations.",
    },
    {
        "belt_id": "IBERIAN_PYRITE_BELT",
        "name": "Iberian Pyrite Belt (VMS Copper-Zinc)",
        "bbox": [-9.5, 37.0, -6.0, 38.5],
        "primary_commodities": ["copper", "zinc", "lead", "silver", "gold"],
        "geological_environment": "vms_belt",
        "age": "Devonian-Carboniferous (380-340 Ma)",
        "countries": ["PT", "ES"],
        "notes": "Neves-Corvo (Cu-Zn), Aljustrel (Zn-Cu), Almadén mercury (ES); Europe's major VMS district.",
    },
]

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 3: DATA SOURCE REGISTRY
# All entries must have complete fields — no None for required fields
# ═══════════════════════════════════════════════════════════════════════════════

DATA_SOURCES: dict[str, dict] = {
    "USGS_MRDS": {
        "source_id": "USGS_MRDS",
        "provider": "United States Geological Survey",
        "name": "Mineral Resources Data System",
        "geographic_coverage": ["GLOBAL"],
        "dataset_type": "mineral_occurrences",
        "resolution": "point",
        "licensing": "open",
        "access_mechanism": "api",
        "reliability": "high",
        "update_frequency": "annual",
        "availability_status": "available",
        "url_pattern": "https://mrdata.usgs.gov/services/wfs/mrds?SERVICE=WFS&VERSION=1.0.0&REQUEST=GetFeature&TYPENAME=mrds&BBOX={min_lng},{min_lat},{max_lng},{max_lat}&outputFormat=application/json",
        "notes": "Primary global mineral occurrence database; ~300,000 records; accessible from Cloud Run.",
    },
    "BGS_WMSF": {
        "source_id": "BGS_WMSF",
        "provider": "British Geological Survey",
        "name": "World Mineral Statistics and Mineral Occurrence Database",
        "geographic_coverage": ["GLOBAL"],
        "dataset_type": "mineral_occurrences",
        "resolution": "point",
        "licensing": "open",
        "access_mechanism": "web_portal",
        "reliability": "high",
        "update_frequency": "annual",
        "availability_status": "available",
        "url_pattern": "https://www.bgs.ac.uk/mineralsuk/statistics/worldStatistics.html",
        "notes": "BGS UKSO and World Mineral Statistics; commodity production by country; download required for bulk data.",
    },
    "ONEGEOLOGY": {
        "source_id": "ONEGEOLOGY",
        "provider": "OneGeology International",
        "name": "OneGeology Global Geological Map Service",
        "geographic_coverage": ["GLOBAL"],
        "dataset_type": "geological_map",
        "resolution": "1:1M",
        "licensing": "open",
        "access_mechanism": "api",
        "reliability": "medium",
        "update_frequency": "decadal",
        "availability_status": "available",
        "url_pattern": "http://portal.onegeology.org/OnegeologyGlobal/query?service=WMS&version=1.3.0&request=GetMap&BBOX={min_lng},{min_lat},{max_lng},{max_lat}",
        "notes": "Global geological map WMS/WFS; variable resolution by country (1:50K to 1:5M); consult tile availability.",
    },
    "USGS_GEOROC": {
        "source_id": "USGS_GEOROC",
        "provider": "USGS / Max-Planck Institute for Chemistry",
        "name": "GEOROC Global Geochemical Reference Database",
        "geographic_coverage": ["GLOBAL"],
        "dataset_type": "geochemistry",
        "resolution": "point",
        "licensing": "open",
        "access_mechanism": "bulk_download",
        "reliability": "high",
        "update_frequency": "annual",
        "availability_status": "available",
        "url_pattern": "https://georoc.mpch-mainz.gwdg.de/georoc/",
        "notes": "Global igneous and metamorphic rock geochemistry; primary source for trace element context.",
    },
    "GSA_AU": {
        "source_id": "GSA_AU",
        "provider": "Geoscience Australia",
        "name": "Australian Geological Survey Mineral Occurrences",
        "geographic_coverage": ["AU"],
        "dataset_type": "mineral_occurrences",
        "resolution": "point",
        "licensing": "open",
        "access_mechanism": "api",
        "reliability": "high",
        "update_frequency": "annual",
        "availability_status": "available",
        "url_pattern": "https://pid.geoscience.gov.au/dataset/ga/74786",
        "notes": "OZMIN mineral occurrence database; available via Geoscience Australia ArcGIS REST API.",
    },
    "GSC_CA": {
        "source_id": "GSC_CA",
        "provider": "Geological Survey of Canada",
        "name": "MINFILE Canada Mineral Occurrence Database",
        "geographic_coverage": ["CA"],
        "dataset_type": "mineral_occurrences",
        "resolution": "point",
        "licensing": "open",
        "access_mechanism": "bulk_download",
        "reliability": "high",
        "update_frequency": "annual",
        "availability_status": "available",
        "url_pattern": "https://open.canada.ca/data/en/dataset/d7d61b5b-be0d-45a2-8f69-abe68b18b2f7",
        "notes": "Federal mineral occurrence database; provincial supplements available via NORMIN (Ontario) etc.",
    },
    "BRGM_FR": {
        "source_id": "BRGM_FR",
        "provider": "Bureau de Recherches Géologiques et Minières",
        "name": "BRGM InfoTerre Geological Data Portal",
        "geographic_coverage": ["FR", "MA", "SN", "GN", "CI", "ML", "BF", "NE", "CM", "GA", "CD"],
        "dataset_type": "geological_map",
        "resolution": "1:50K",
        "licensing": "open",
        "access_mechanism": "api",
        "reliability": "high",
        "update_frequency": "annual",
        "availability_status": "available",
        "url_pattern": "https://infoterre.brgm.fr/viewer/",
        "notes": "Best source for Francophone Africa geological basemaps; historical survey coverage since 1950s; WMS available.",
    },
    "SARIG_AU": {
        "source_id": "SARIG_AU",
        "provider": "Government of South Australia",
        "name": "South Australia Resource Information Gateway",
        "geographic_coverage": ["AU"],
        "dataset_type": "mineral_occurrences",
        "resolution": "point",
        "licensing": "open",
        "access_mechanism": "web_portal",
        "reliability": "high",
        "update_frequency": "annual",
        "availability_status": "available",
        "url_pattern": "https://map.sarig.sa.gov.au/",
        "notes": "Best-in-class state geological portal; drill cores, geochemistry, geophysics, mineral tenements.",
    },
    "MNE_ZA": {
        "source_id": "MNE_ZA",
        "provider": "South Africa Department of Mineral Resources",
        "name": "SAMRAD Online Mining Cadastre",
        "geographic_coverage": ["ZA"],
        "dataset_type": "cadastral",
        "resolution": "cadastral_parcel",
        "licensing": "open",
        "access_mechanism": "web_portal",
        "reliability": "high",
        "update_frequency": "realtime",
        "availability_status": "available",
        "url_pattern": "https://www.samrad.gov.za/",
        "notes": "Real-time mining rights status; prospecting and mining permits; download shapefiles.",
    },
    "CGS_ZA": {
        "source_id": "CGS_ZA",
        "provider": "Council for Geoscience South Africa",
        "name": "CGS Geological Mapview Portal",
        "geographic_coverage": ["ZA"],
        "dataset_type": "geological_map",
        "resolution": "1:250K",
        "licensing": "restricted",
        "access_mechanism": "web_portal",
        "reliability": "high",
        "update_frequency": "decadal",
        "availability_status": "available",
        "url_pattern": "https://www.geoscience.org.za/index.php/online-services/mapview",
        "notes": "1:250K geological maps for all of South Africa; specialist data requires purchase.",
    },
    "FROGTECH_AU": {
        "source_id": "FROGTECH_AU",
        "provider": "FrOG Tech / Geoscience Australia",
        "name": "Australian Basement Framework",
        "geographic_coverage": ["AU"],
        "dataset_type": "geological_map",
        "resolution": "1:5M",
        "licensing": "restricted",
        "access_mechanism": "request_only",
        "reliability": "high",
        "update_frequency": "decadal",
        "availability_status": "partial",
        "url_pattern": "https://www.frogtech.com.au/",
        "notes": "Deep basement framework beneath Phanerozoic cover; Proterozoic basement maps for exploration.",
    },
    "SERNAGEOMIN_CL": {
        "source_id": "SERNAGEOMIN_CL",
        "provider": "Servicio Nacional de Geología y Minería (Chile)",
        "name": "SERNAGEOMIN Geological and Mining Cadastre",
        "geographic_coverage": ["CL"],
        "dataset_type": "cadastral",
        "resolution": "cadastral_parcel",
        "licensing": "open",
        "access_mechanism": "api",
        "reliability": "high",
        "update_frequency": "realtime",
        "availability_status": "available",
        "url_pattern": "https://www.sernageomin.cl/mineria-en-linea/",
        "notes": "Real-time Chilean mining concession system; geological maps 1:100K national coverage.",
    },
    "INGEMMET_PE": {
        "source_id": "INGEMMET_PE",
        "provider": "Instituto Geológico, Minero y Metalúrgico (Peru)",
        "name": "GEOCATMIN Geological Catalogue and Mining Cadastre",
        "geographic_coverage": ["PE"],
        "dataset_type": "cadastral",
        "resolution": "cadastral_parcel",
        "licensing": "open",
        "access_mechanism": "api",
        "reliability": "high",
        "update_frequency": "realtime",
        "availability_status": "available",
        "url_pattern": "https://geocatmin.ingemmet.gob.pe/geocatmin/",
        "notes": "Best digital geological service in Latin America; free WMS geological maps and mineral concessions.",
    },
    "CPRM_BR": {
        "source_id": "CPRM_BR",
        "provider": "Companhia de Pesquisa de Recursos Minerais (Brazil)",
        "name": "GEOSGB Brazilian Geological Service Data Portal",
        "geographic_coverage": ["BR"],
        "dataset_type": "geological_map",
        "resolution": "1:1M",
        "licensing": "open",
        "access_mechanism": "api",
        "reliability": "high",
        "update_frequency": "annual",
        "availability_status": "available",
        "url_pattern": "https://geosgb.cprm.gov.br/",
        "notes": "National geological map; geochemical surveys; mineral occurrences database GeoInfo.",
    },
    "USGS_EROS": {
        "source_id": "USGS_EROS",
        "provider": "United States Geological Survey Earth Resources Observation and Science",
        "name": "USGS EROS Landsat and EO Archive",
        "geographic_coverage": ["GLOBAL"],
        "dataset_type": "remote_sensing",
        "resolution": "30m",
        "licensing": "open",
        "access_mechanism": "api",
        "reliability": "high",
        "update_frequency": "realtime",
        "availability_status": "available",
        "url_pattern": "https://earthexplorer.usgs.gov/",
        "notes": "Landsat 8/9 OLI; EarthExplorer bulk download; best accessed via Google Earth Engine.",
    },
    "NASA_ASTER": {
        "source_id": "NASA_ASTER",
        "provider": "NASA / Japan Ministry of Economy, Trade and Industry",
        "name": "ASTER Mineral Mapping Dataset",
        "geographic_coverage": ["GLOBAL"],
        "dataset_type": "remote_sensing",
        "resolution": "15-90m",
        "licensing": "open",
        "access_mechanism": "bulk_download",
        "reliability": "high",
        "update_frequency": "static",
        "availability_status": "available",
        "url_pattern": "https://asterweb.jpl.nasa.gov/",
        "notes": "14-band VNIR-SWIR-TIR; primary instrument for mineral mapping (alunite, kaolinite, calcite etc.).",
    },
    "ESA_CCI": {
        "source_id": "ESA_CCI",
        "provider": "European Space Agency",
        "name": "ESA Climate Change Initiative Land Cover",
        "geographic_coverage": ["GLOBAL"],
        "dataset_type": "environmental",
        "resolution": "300m",
        "licensing": "open",
        "access_mechanism": "bulk_download",
        "reliability": "high",
        "update_frequency": "annual",
        "availability_status": "available",
        "url_pattern": "https://www.esa-landcover-cci.org/?q=node/175",
        "notes": "Annual global land cover 1992-present; used for vegetation masking in spectral analysis.",
    },
    "WDPA_UNEP": {
        "source_id": "WDPA_UNEP",
        "provider": "UNEP-WCMC / IUCN",
        "name": "World Database on Protected Areas",
        "geographic_coverage": ["GLOBAL"],
        "dataset_type": "environmental",
        "resolution": "polygon",
        "licensing": "open",
        "access_mechanism": "api",
        "reliability": "high",
        "update_frequency": "annual",
        "availability_status": "available",
        "url_pattern": "https://api.protectedplanet.net/v3/protected_areas/search?with_geometry=true&token={token}&latitude={lat}&longitude={lng}",
        "notes": "Protected areas overlap is a primary exploration constraint; WDPA updated monthly.",
    },
    "OSML_ROADS": {
        "source_id": "OSML_ROADS",
        "provider": "OpenStreetMap Contributors",
        "name": "OpenStreetMap Road and Transport Network",
        "geographic_coverage": ["GLOBAL"],
        "dataset_type": "infrastructure",
        "resolution": "line",
        "licensing": "open",
        "access_mechanism": "bulk_download",
        "reliability": "medium",
        "update_frequency": "realtime",
        "availability_status": "available",
        "url_pattern": "https://overpass-api.de/api/interpreter?data=[out:json];way[highway]({min_lat},{min_lng},{max_lat},{max_lng});out geom;",
        "notes": "Best open-access road network globally; variable completeness in remote areas.",
    },
    "ACLED": {
        "source_id": "ACLED",
        "provider": "Armed Conflict Location and Event Data Project",
        "name": "ACLED Conflict Event Database",
        "geographic_coverage": ["GLOBAL"],
        "dataset_type": "environmental",
        "resolution": "point",
        "licensing": "restricted",
        "access_mechanism": "api",
        "reliability": "high",
        "update_frequency": "realtime",
        "availability_status": "available",
        "url_pattern": "https://api.acleddata.com/acled/read/?key={key}&country={country}&event_date_where=BETWEEN&event_date={start}|{end}",
        "notes": "Security risk assessment input; free API key required; covers Africa, Middle East, Asia extensively.",
    },
    "FAO_GAUL": {
        "source_id": "FAO_GAUL",
        "provider": "Food and Agriculture Organization of the United Nations",
        "name": "Global Administrative Unit Layers (GAUL)",
        "geographic_coverage": ["GLOBAL"],
        "dataset_type": "environmental",
        "resolution": "polygon",
        "licensing": "open",
        "access_mechanism": "bulk_download",
        "reliability": "high",
        "update_frequency": "decadal",
        "availability_status": "available",
        "url_pattern": "https://www.fao.org/geonetwork/srv/en/resources.get?id=12691",
        "notes": "Administrative boundaries up to ADM3 level; preferred over GADM for UN reporting compliance.",
    },
    "CGMW": {
        "source_id": "CGMW",
        "provider": "Commission for the Geological Map of the World",
        "name": "CGMW International Geological Maps",
        "geographic_coverage": ["GLOBAL"],
        "dataset_type": "geological_map",
        "resolution": "1:5M",
        "licensing": "open",
        "access_mechanism": "bulk_download",
        "reliability": "high",
        "update_frequency": "decadal",
        "availability_status": "available",
        "url_pattern": "https://www.ccgm.org/index.php/en/",
        "notes": "Continental and world geological maps; best global-scale geological overview; IGME5000 for EU/Africa.",
    },
    "IGME5000": {
        "source_id": "IGME5000",
        "provider": "EuroGeoSurveys / CGMW",
        "name": "International Geological Map of Europe and Africa (IGME5000)",
        "geographic_coverage": [
            "GB", "FR", "DE", "ES", "PT", "IT", "GR", "PL", "RO", "BG", "UA",
            "MA", "DZ", "TN", "LY", "EG", "SD", "ET", "NG", "CM", "CD",
        ],
        "dataset_type": "geological_map",
        "resolution": "1:5M",
        "licensing": "open",
        "access_mechanism": "bulk_download",
        "reliability": "high",
        "update_frequency": "decadal",
        "availability_status": "available",
        "url_pattern": "https://www.bgr.bund.de/EN/Themen/Sammlungen-Grundlagen/GG_geol_Info/Karten/Europa/IGME5000/IGME5000_node_en.html",
        "notes": "1:5M vector geology for Europe and Africa; hosted by BGR Germany; downloadable GIS files.",
    },
    "GSNI_IRE": {
        "source_id": "GSNI_IRE",
        "provider": "Geological Survey of Northern Ireland",
        "name": "GSNI Geological Data Portal",
        "geographic_coverage": ["GB"],
        "dataset_type": "geological_map",
        "resolution": "1:50K",
        "licensing": "open",
        "access_mechanism": "web_portal",
        "reliability": "high",
        "update_frequency": "decadal",
        "availability_status": "available",
        "url_pattern": "https://www.gsni.gov.uk/data/",
        "notes": "Northern Ireland only; gold and base metal occurrences in Sperrin Mountains.",
    },
    "AFCONE": {
        "source_id": "AFCONE",
        "provider": "Africa Mineral Development Centre / UNECA",
        "name": "Africa Mineral Occurrence Database (AFCONE)",
        "geographic_coverage": [
            "CD", "ZM", "ZW", "ZA", "GH", "TZ", "KE", "ET", "MZ", "NA", "BW",
            "AO", "GN", "SL", "CI", "ML", "BF", "NE", "NG", "SD", "MA", "MG", "MW",
            "RW", "UG", "CM", "SN", "GA",
        ],
        "dataset_type": "mineral_occurrences",
        "resolution": "point",
        "licensing": "restricted",
        "access_mechanism": "request_only",
        "reliability": "medium",
        "update_frequency": "decadal",
        "availability_status": "partial",
        "url_pattern": "https://www.africaminingvision.org/",
        "notes": "Continent-wide mineral occurrence compilation; variable data quality by member state; request access via UNECA.",
    },
    "BGR_DE": {
        "source_id": "BGR_DE",
        "provider": "Bundesanstalt für Geowissenschaften und Rohstoffe (Germany)",
        "name": "BGR Federal Institute for Geosciences and Natural Resources",
        "geographic_coverage": ["DE", "GLOBAL"],
        "dataset_type": "geological_map",
        "resolution": "variable",
        "licensing": "open",
        "access_mechanism": "web_portal",
        "reliability": "high",
        "update_frequency": "decadal",
        "availability_status": "available",
        "url_pattern": "https://www.bgr.bund.de/EN/Themen/Min_rohstoffe/Projekte/Mineralische-Rohstoffe-abgeschlossen/Afrika/RAG/RAG_node_en.html",
        "notes": "German Federal Geoscience; extensive Africa and Central Asia historical survey data; IGME5000 publisher.",
    },
    "DRC_CAMI": {
        "source_id": "DRC_CAMI",
        "provider": "Centre d'Assistance et de Promotion Minière (DRC)",
        "name": "DRC Mining Cadastre (CAMI)",
        "geographic_coverage": ["CD"],
        "dataset_type": "cadastral",
        "resolution": "cadastral_parcel",
        "licensing": "open",
        "access_mechanism": "web_portal",
        "reliability": "medium",
        "update_frequency": "realtime",
        "availability_status": "available",
        "url_pattern": "https://www.cami.cd/",
        "notes": "Real-time DRC mining permits; availability can be intermittent; supplemented by ReSources portal.",
    },
    "GMS_GH": {
        "source_id": "GMS_GH",
        "provider": "Ghana Minerals Commission",
        "name": "Ghana Minerals Commission Cadastre and Data Portal",
        "geographic_coverage": ["GH"],
        "dataset_type": "cadastral",
        "resolution": "cadastral_parcel",
        "licensing": "restricted",
        "access_mechanism": "web_portal",
        "reliability": "high",
        "update_frequency": "realtime",
        "availability_status": "available",
        "url_pattern": "https://www.mincomgh.org/",
        "notes": "Mining licenses and mineral rights; application requires Minerals Commission registration.",
    },
    "FORESTRY_MALAWI": {
        "source_id": "FORESTRY_MALAWI",
        "provider": "Government of Malawi Department of Forestry",
        "name": "Malawi Forest Reserves and Land Use Mapping",
        "geographic_coverage": ["MW"],
        "dataset_type": "environmental",
        "resolution": "1:50K",
        "licensing": "restricted",
        "access_mechanism": "request_only",
        "reliability": "medium",
        "update_frequency": "decadal",
        "availability_status": "partial",
        "url_pattern": "https://www.forestry.gov.mw/",
        "notes": "Forest reserve boundaries critical for environmental baseline in Malawi; request via DOF Lilongwe.",
    },
    "MINES_MW": {
        "source_id": "MINES_MW",
        "provider": "Government of Malawi Ministry of Mining",
        "name": "Malawi Mines Department Licence and Geological Data Portal",
        "geographic_coverage": ["MW"],
        "dataset_type": "cadastral",
        "resolution": "cadastral_parcel",
        "licensing": "restricted",
        "access_mechanism": "request_only",
        "reliability": "medium",
        "update_frequency": "annual",
        "availability_status": "partial",
        "url_pattern": "https://mining.gov.mw/",
        "notes": "Mining licences, geological maps 1:250K national coverage; physical visit to Lilongwe may be required.",
    },
}


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 4: GEOLOGICAL ENVIRONMENT DEFINITIONS
# Used for display, commodity routing, and report preambles
# ══════════════════════════════════════════════════════════════════════════════

GEO_ENV_LABELS: dict[str, str] = {
    "archean_greenstone": "Archean Greenstone Belt Terrain",
    "sedimentary_basin": "Sedimentary Basin",
    "pegmatite_province": "Pegmatite Province",
    "laterite_terrain": "Laterite / Weathered Regolith Terrain",
    "porphyry_belt": "Andean / Tethyan Porphyry Belt",
    "kimberlite_province": "Kimberlite Province",
    "metamorphic_terrain": "High-Grade Metamorphic Terrain",
    "vms_belt": "Volcanogenic Massive Sulphide (VMS) Belt",
    "placer_alluvial": "Placer / Alluvial Terrain",
    "coastal_sedimentary": "Coastal Sedimentary and Heavy Mineral Sand Terrain",
    "carbonatite_province": "Carbonatite and Alkaline Igneous Province",
    "iron_ore_formation": "Banded Iron Formation (BIF) Province",
    "epithermal_belt": "Epithermal Gold-Silver Belt",
    "orogenic_gold": "Orogenic Gold Belt",
    "sediment_hosted_copper": "Sediment-Hosted Copper (SEDEX/Kupferschiefer)",
    "magmatic_ni_cu": "Magmatic Nickel-Copper-PGE Province",
    "skarn_province": "Skarn / Contact Metasomatic Province",
    "unknown": "Geological Context Undetermined",
}


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 5: INTERNAL HELPERS
# ══════════════════════════════════════════════════════════════════════════════

class DataSourceRegistry:
    """Dict-like wrapper around DATA_SOURCES; filters by country ISO list."""

    def __init__(self, sources: dict[str, dict]) -> None:
        self._data = sources

    def __getitem__(self, key: str) -> dict:
        return self._data[key]

    def __iter__(self):
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def keys(self):
        return self._data.keys()

    def values(self):
        return self._data.values()

    def items(self):
        return self._data.items()

    def for_country(self, iso2: str) -> list[dict]:
        """Return all sources whose geographic_coverage includes iso2 or GLOBAL."""
        result = []
        for src in self._data.values():
            cov = src.get("geographic_coverage", [])
            if "GLOBAL" in cov or iso2 in cov:
                result.append(src)
        return result

    def for_country_ranked(self, iso2: str, commodity: str | None = None) -> list[dict]:
        """
        Return sources for a country, ranked by reliability then availability.
        Optionally pre-filters to dataset types most relevant to a commodity.
        """
        COMMODITY_TYPE_PRIORITY: dict[str, list[str]] = {
            "gold": ["mineral_occurrences", "geological_map", "geochemistry", "geophysics"],
            "copper": ["mineral_occurrences", "geological_map", "geophysics", "geochemistry"],
            "diamonds": ["mineral_occurrences", "geological_map", "geophysics"],
            "lithium": ["mineral_occurrences", "geological_map", "geochemistry"],
            "iron": ["mineral_occurrences", "geological_map", "geophysics"],
            "default": ["mineral_occurrences", "geological_map", "geochemistry",
                        "geophysics", "cadastral", "infrastructure", "environmental"],
        }
        rel_order = {"high": 0, "medium": 1, "low": 2, "unknown": 3}
        avail_order = {"available": 0, "partial": 1, "unavailable": 2}

        sources = self.for_country(iso2)
        type_prio = COMMODITY_TYPE_PRIORITY.get(commodity or "default",
                                                COMMODITY_TYPE_PRIORITY["default"])

        def _rank(src: dict) -> tuple:
            dtype = src.get("dataset_type", "")
            type_rank = type_prio.index(dtype) if dtype in type_prio else len(type_prio)
            return (
                type_rank,
                rel_order.get(src.get("reliability", "unknown"), 3),
                avail_order.get(src.get("availability_status", "unavailable"), 2),
            )

        return sorted(sources, key=_rank)


REGISTRY = DataSourceRegistry(DATA_SOURCES)


def _point_in_bbox(lat: float, lng: float, entry: dict) -> bool:
    """
    Works with two bbox formats:
      - Country/admin style: keys min_lat, max_lat, min_lng, max_lng
      - Belt style: key 'bbox' = [min_lng, min_lat, max_lng, max_lat]
    """
    if "bbox" in entry:
        min_lng, min_lat, max_lng, max_lat = entry["bbox"]
    else:
        min_lat = entry["min_lat"]
        max_lat = entry["max_lat"]
        min_lng = entry["min_lng"]
        max_lng = entry["max_lng"]
    return min_lat <= lat <= max_lat and min_lng <= lng <= max_lng


def _bbox_area(entry: dict) -> float:
    """Return bbox area in square degrees (smaller = more specific match)."""
    if "bbox" in entry:
        min_lng, min_lat, max_lng, max_lat = entry["bbox"]
    else:
        min_lat = entry["min_lat"]
        max_lat = entry["max_lat"]
        min_lng = entry["min_lng"]
        max_lng = entry["max_lng"]
    return (max_lng - min_lng) * (max_lat - min_lat)


def _haversine(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
    """Return approximate distance in km between two points."""
    R = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lng2 - lng1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * R * math.asin(math.sqrt(a))


# ── World boundary polygon cache (downloaded once, used for PIP disambiguation) ──
_WORLD_BOUNDARIES: dict | None = None
_WORLD_CACHE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".geo_cache", "world_110m.json")
_WB_LOCK = threading.Lock()
_WORLD_BOUNDARIES_TRIED = False


def _ensure_world_boundaries() -> dict | None:
    global _WORLD_BOUNDARIES, _WORLD_BOUNDARIES_TRIED
    if _WORLD_BOUNDARIES is not None:
        return _WORLD_BOUNDARIES
    if _WORLD_BOUNDARIES_TRIED:
        return None
    with _WB_LOCK:
        if _WORLD_BOUNDARIES is not None:
            return _WORLD_BOUNDARIES
        _WORLD_BOUNDARIES_TRIED = True
        # Disk cache
        if os.path.exists(_WORLD_CACHE_FILE):
            try:
                with open(_WORLD_CACHE_FILE) as f:
                    _WORLD_BOUNDARIES = json.load(f)
                logger.info("World boundaries loaded from disk cache")
                return _WORLD_BOUNDARIES
            except Exception:
                pass
        # Remote download (Natural Earth 110m admin-0)
        url = ("https://raw.githubusercontent.com/nvkelso/natural-earth-vector"
               "/master/geojson/ne_110m_admin_0_countries.geojson")
        try:
            with urllib.request.urlopen(url, timeout=12) as r:
                data = json.loads(r.read())
            os.makedirs(os.path.dirname(_WORLD_CACHE_FILE), exist_ok=True)
            with open(_WORLD_CACHE_FILE, "w") as f:
                json.dump(data, f)
            _WORLD_BOUNDARIES = data
            logger.info("World boundaries downloaded and cached")
        except Exception as e:
            logger.warning(f"World boundaries download failed — bbox fallback active: {e}")
    return _WORLD_BOUNDARIES


def _ray_cast_pip(lat: float, lng: float, ring: list) -> bool:
    """Point-in-polygon via ray casting. ring: [[lng, lat], ...]"""
    n = len(ring)
    inside = False
    j = n - 1
    for i in range(n):
        xi, yi = ring[i][0], ring[i][1]
        xj, yj = ring[j][0], ring[j][1]
        if ((yi > lat) != (yj > lat)) and \
           (lng < (xj - xi) * (lat - yi) / (yj - yi + 1e-15) + xi):
            inside = not inside
        j = i
    return inside


def _point_in_ne_country(lat: float, lng: float, iso2: str) -> bool:
    """
    Check if (lat, lng) is inside the actual Natural Earth country polygon for iso2.
    Falls back gracefully to False if boundaries unavailable.
    """
    wb = _ensure_world_boundaries()
    if not wb:
        return False
    try:
        for feature in wb.get("features", []):
            props = feature.get("properties", {})
            # Natural Earth uses ISO_A2; some countries have ISO_A2=-99
            feat_iso = props.get("ISO_A2") or props.get("ADM0_A3_IS", "")
            if not feat_iso or feat_iso == "-99":
                # Fallback: match by name
                feat_name = (props.get("ADMIN") or props.get("NAME", "")).lower()
                for c in COUNTRIES:
                    if c["iso2"] == iso2 and c["name"].lower() == feat_name:
                        feat_iso = iso2
                        break
            if feat_iso != iso2:
                continue
            geom = feature.get("geometry", {})
            gtype = geom.get("type", "")
            coords = geom.get("coordinates", [])
            if gtype == "Polygon":
                if _ray_cast_pip(lat, lng, coords[0]):
                    return True
            elif gtype == "MultiPolygon":
                for poly in coords:
                    if _ray_cast_pip(lat, lng, poly[0]):
                        return True
    except Exception as e:
        logger.debug(f"PIP check error for {iso2}: {e}")
    return False


def countries_for_polygon(polygon_coords: list) -> list[str]:
    """
    Return ISO2 codes of all countries that the given polygon overlaps.
    polygon_coords: [[lng, lat], ...] GeoJSON convention.
    Uses centroid of each country to test against polygon, plus ring of polygon points.
    """
    result_iso2 = set()
    # Test polygon vertices against bbox
    for lng, lat in polygon_coords:
        c = _detect_country(lat, lng)
        if c:
            result_iso2.add(c["iso2"])
    return sorted(result_iso2)


def _detect_country(lat: float, lng: float) -> dict | None:
    """
    Return the best-matching country entry for a given lat/lng.

    Strategy (in order):
      1. Collect all countries whose bbox contains the point.
      2. Single match → return it.
      3. Multiple bbox matches → try polygon-based PIP disambiguation.
         The country whose actual polygon contains the point wins.
      4. If PIP unavailable or multiple polygon matches → smallest bbox area wins
         (more geographically specific country).
      5. No bbox match → nearest centroid fallback (handles islands and edge cases).
    """
    candidates = [c for c in COUNTRIES if _point_in_bbox(lat, lng, c)]

    if not candidates:
        # Fallback: nearest centroid
        candidates = sorted(
            COUNTRIES,
            key=lambda c: _haversine(lat, lng, c["centroid_lat"], c["centroid_lng"])
        )
        return candidates[0] if candidates else None

    if len(candidates) == 1:
        return candidates[0]

    # Multiple bbox matches: polygon PIP disambiguation
    pip_hits = [c for c in candidates if _point_in_ne_country(lat, lng, c["iso2"])]
    if len(pip_hits) == 1:
        return pip_hits[0]
    if pip_hits:
        # Genuine border area or river boundary — use smallest bbox (most specific)
        pip_hits.sort(key=lambda c: _bbox_area(c))
        return pip_hits[0]

    # PIP data unavailable: use smallest bbox (beats centroid for border mining regions)
    candidates.sort(key=lambda c: _bbox_area(c))
    return candidates[0]


def _detect_belts(lat: float, lng: float) -> list[dict]:
    """Return all metallogenic belts whose bbox contains the query point."""
    return [b for b in METALLOGENIC_BELTS if _point_in_bbox(lat, lng, b)]


def _infer_geological_environment(
    belts: list[dict],
    country: dict | None,
) -> str:
    """
    Determine the dominant geological environment.
    Priority: belt-level annotation > country notes keyword heuristics > unknown.
    """
    if belts:
        # Return the environment of the best-matching belt (first match, smallest bbox wins)
        sorted_belts = sorted(belts, key=lambda b: _bbox_area(b))
        env = sorted_belts[0].get("geological_environment", "unknown")
        if env in GEO_ENV_LABELS:
            return env

    if country is None:
        return "unknown"

    notes = (country.get("notes", "") + " " + country.get("name", "")).lower()

    # Keyword-based heuristics on country notes
    heuristic_map: list[tuple[str, list[str]]] = [
        ("kimberlite_province", ["kimberlite", "diamond pipe"]),
        ("magmatic_ni_cu", ["pgm", "pge", "platinum", "ni-cu", "layered intrusion"]),
        ("porphyry_belt", ["porphyry", "andean", "tethyan"]),
        ("carbonatite_province", ["carbonatite", "alkaline", "rift valley", "niobium"]),
        ("iron_ore_formation", ["bif", "iron ore", "iron formation"]),
        ("vms_belt", ["vms", "volcanogenic", "kuroko", "iberian pyrite"]),
        ("archean_greenstone", ["craton", "greenstone", "archean", "birimian"]),
        ("sediment_hosted_copper", ["copperbelt", "sediment-hosted", "kupferschiefer", "roan"]),
        ("epithermal_belt", ["epithermal"]),
        ("orogenic_gold", ["orogenic", "lode gold"]),
        ("pegmatite_province", ["pegmatite", "coltan", "tantalite"]),
        ("laterite_terrain", ["laterite", "saprolite", "bauxite"]),
        ("coastal_sedimentary", ["heavy mineral sand", "placer coast", "ilmenite sand"]),
        ("placer_alluvial", ["alluvial", "placer"]),
        ("sedimentary_basin", ["basin", "sedimentary"]),
    ]

    for env_key, keywords in heuristic_map:
        if any(kw in notes for kw in keywords):
            return env_key

    return "unknown"


def _crs_for_location(lat: float, lng: float, country: dict | None) -> str:
    """
    Return a recommended EPSG CRS for local projection.
    Priority: country recommendation > UTM zone fallback.
    """
    if country and country.get("crs_recommendation"):
        return country["crs_recommendation"]

    # UTM zone fallback
    zone_number = int((lng + 180) / 6) + 1
    hemisphere = "north" if lat >= 0 else "south"
    if hemisphere == "north":
        epsg = 32600 + zone_number
    else:
        epsg = 32700 + zone_number
    return f"EPSG:{epsg}"


def _administrative_region(lat: float, lng: float, country: dict | None) -> str:
    """
    Return a best-effort administrative region (province/state) name.
    This implementation uses a small embedded lookup for well-known mining
    provinces. Extend with sub-national bbox tables as needed.
    """
    if country is None:
        return "Unknown"

    iso2 = country["iso2"]
    # Key sub-national mining regions with simplified bboxes
    # Format: [iso2, name, min_lng, min_lat, max_lng, max_lat]
    ADMIN_REGIONS: list[tuple] = [
        ("ZM", "Copperbelt Province", 27.0, -13.5, 29.0, -11.5),
        ("ZM", "Northwestern Province", 21.9, -14.0, 27.0, -10.5),
        ("CD", "Katanga / Haut-Katanga Province", 25.0, -12.5, 29.0, -8.0),
        ("CD", "Maniema Province", 25.0, -6.0, 28.5, -1.0),
        ("ZA", "Limpopo Province", 27.0, -24.9, 32.0, -22.1),
        ("ZA", "North West Province", 24.0, -27.5, 27.5, -24.5),
        ("GH", "Ashanti Region", -2.5, 5.9, -0.5, 7.9),
        ("AU", "Western Australia", 112.9, -35.2, 129.0, -13.7),
        ("AU", "Queensland", 137.9, -29.2, 153.6, -10.1),
        ("AU", "South Australia", 129.0, -38.1, 141.0, -26.0),
        ("CL", "Atacama Region", -70.5, -28.0, -66.5, -24.0),
        ("CL", "Antofagasta Region", -70.0, -26.5, -66.4, -22.5),
        ("PE", "Cajamarca", -79.5, -7.5, -77.5, -5.5),
        ("PE", "Puno", -71.5, -17.0, -69.0, -13.5),
        ("CA", "Ontario", -95.0, 41.5, -74.5, 56.9),
        ("CA", "British Columbia", -139.1, 48.3, -114.0, 60.0),
        ("US", "Nevada", -120.0, 35.0, -114.0, 42.0),
        ("RW", "Eastern Province", 29.9, -2.9, 30.9, -1.0),
        ("CN", "Sichuan Province", 97.4, 26.1, 108.5, 34.4),
        ("CN", "Xinjiang", 73.5, 34.5, 96.4, 49.2),
        ("BR", "Pará State", -58.5, -10.0, -46.0, 2.6),
        ("BR", "Minas Gerais State", -51.0, -22.9, -39.9, -14.3),
        ("TR", "Artvin / East Pontic", 40.5, 39.5, 43.0, 41.5),
        ("FI", "Lapland", 20.5, 65.0, 31.5, 70.1),
        ("SE", "Norrbotten", 14.0, 65.5, 24.2, 69.1),
        ("MW", "Central Region", 32.7, -15.0, 35.3, -11.5),
        ("MW", "Northern Region", 32.7, -12.0, 34.1, -9.4),
        ("MW", "Southern Region", 34.5, -17.1, 35.9, -14.5),
        ("KE", "Nyanza Province", 33.9, -1.3, 35.5, 1.2),
        ("TZ", "Mwanza Region", 31.5, -4.0, 35.0, -1.0),
    ]

    for rec in ADMIN_REGIONS:
        r_iso2, r_name, r_min_lng, r_min_lat, r_max_lng, r_max_lat = rec
        if r_iso2 == iso2 and r_min_lng <= lng <= r_max_lng and r_min_lat <= lat <= r_max_lat:
            return r_name

    return f"{country['name']} (national level)"


def _geological_province(country: dict | None, belts: list[dict]) -> str:
    """Return a descriptive geological province string."""
    if belts:
        return belts[0]["name"]
    if country:
        return f"{country['name']} Basement / Undifferentiated Precambrian"
    return "Unknown geological province"


def _build_notes(country: dict | None, belts: list[dict], geo_env: str) -> str:
    """Compile informational notes from multiple sources."""
    parts = []
    if country and country.get("notes"):
        parts.append(country["notes"])
    for belt in belts:
        if belt.get("notes"):
            parts.append(f"Belt context: {belt['notes']}")
    env_label = GEO_ENV_LABELS.get(geo_env, geo_env)
    parts.append(f"Geological environment classification: {env_label}.")
    return " | ".join(parts) if parts else "No additional notes."


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6: PRIMARY PUBLIC FUNCTION
# ══════════════════════════════════════════════════════════════════════════════

def get_geographical_context(lat: float, lng: float) -> dict[str, Any]:
    """
    Return a comprehensive geographical and geological context for a coordinate pair.

    Parameters
    ----------
    lat : float
        Latitude in decimal degrees (WGS84), range [-90, 90].
    lng : float
        Longitude in decimal degrees (WGS84), range [-180, 180].

    Returns
    -------
    dict with keys:
        country_name, country_iso2, country_iso3,
        continent, administrative_region,
        geological_province, metallogenic_belt (list[dict]),
        geological_environment, applicable_data_sources (list[dict]),
        coordinate_reference_system, notes,
        query_lat, query_lng
    """
    if not (-90 <= lat <= 90):
        raise ValueError(f"Latitude {lat} out of range [-90, 90]")
    if not (-180 <= lng <= 180):
        raise ValueError(f"Longitude {lng} out of range [-180, 180]")

    country = _detect_country(lat, lng)
    belts = _detect_belts(lat, lng)
    geo_env = _infer_geological_environment(belts, country)
    crs = _crs_for_location(lat, lng, country)
    admin = _administrative_region(lat, lng, country)
    province = _geological_province(country, belts)
    notes = _build_notes(country, belts, geo_env)

    iso2 = country["iso2"] if country else "XX"
    applicable_sources = REGISTRY.for_country_ranked(iso2)

    return {
        "query_lat": lat,
        "query_lng": lng,
        "country_name": country["name"] if country else "Unknown",
        "country_iso2": iso2,
        "country_iso3": country["iso3"] if country else "XXX",
        "continent": country["continent"] if country else "Unknown",
        "administrative_region": admin,
        "geological_province": province,
        "metallogenic_belt": [
            {
                "belt_id": b["belt_id"],
                "name": b["name"],
                "primary_commodities": b["primary_commodities"],
                "geological_environment": b["geological_environment"],
                "age": b["age"],
            }
            for b in belts
        ],
        "geological_environment": geo_env,
        "geological_environment_label": GEO_ENV_LABELS.get(geo_env, geo_env),
        "applicable_data_sources": [s["source_id"] for s in applicable_sources],
        "coordinate_reference_system": crs,
        "notes": notes,
    }


def get_ranked_sources(
    lat: float, lng: float, commodity: str | None = None
) -> list[dict]:
    """
    Return applicable data sources ranked by relevance for a commodity at the given location.

    Parameters
    ----------
    lat, lng : float
        WGS84 coordinate pair.
    commodity : str or None
        Commodity hint (e.g. "gold", "copper") for relevance ranking.

    Returns
    -------
    List of full data source dicts, ordered by relevance.
    """
    country = _detect_country(lat, lng)
    iso2 = country["iso2"] if country else "XX"
    return REGISTRY.for_country_ranked(iso2, commodity)


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 7: FLASK BLUEPRINT ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

@geo_app.route("/api/geo/context", methods=["GET"])
def api_geo_context():
    """
    GET /api/geo/context?lat=X&lng=Y
    Returns full geographical context dict for the given coordinate.
    """
    try:
        lat = float(request.args.get("lat", ""))
        lng = float(request.args.get("lng", ""))
    except (TypeError, ValueError):
        return jsonify({"error": "lat and lng must be numeric query parameters"}), 400

    try:
        ctx = get_geographical_context(lat, lng)
        return jsonify({"status": "ok", "data": ctx})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        logger.exception("geo_context error at (%s, %s)", lat, lng)
        return jsonify({"error": "Internal error", "detail": str(exc)}), 500


@geo_app.route("/api/geo/sources", methods=["GET"])
def api_geo_sources():
    """
    GET /api/geo/sources?lat=X&lng=Y&commodity=gold
    Returns ranked applicable data sources for the location and optional commodity.
    """
    try:
        lat = float(request.args.get("lat", ""))
        lng = float(request.args.get("lng", ""))
    except (TypeError, ValueError):
        return jsonify({"error": "lat and lng must be numeric query parameters"}), 400

    commodity = request.args.get("commodity", None)

    try:
        sources = get_ranked_sources(lat, lng, commodity)
        return jsonify({
            "status": "ok",
            "query_lat": lat,
            "query_lng": lng,
            "commodity": commodity,
            "count": len(sources),
            "sources": sources,
        })
    except Exception as exc:
        logger.exception("geo_sources error at (%s, %s)", lat, lng)
        return jsonify({"error": "Internal error", "detail": str(exc)}), 500


@geo_app.route("/api/geo/countries", methods=["GET"])
def api_geo_countries():
    """
    GET /api/geo/countries
    Returns the full embedded country list with ISO codes and CRS recommendations.
    """
    return jsonify({
        "status": "ok",
        "count": len(COUNTRIES),
        "countries": [
            {
                "iso2": c["iso2"],
                "iso3": c["iso3"],
                "name": c["name"],
                "continent": c["continent"],
                "crs_recommendation": c["crs_recommendation"],
            }
            for c in sorted(COUNTRIES, key=lambda x: x["name"])
        ],
    })


@geo_app.route("/api/geo/belts", methods=["GET"])
def api_geo_belts():
    """
    GET /api/geo/belts
    Returns the full metallogenic belt list.
    """
    return jsonify({
        "status": "ok",
        "count": len(METALLOGENIC_BELTS),
        "belts": [
            {
                "belt_id": b["belt_id"],
                "name": b["name"],
                "primary_commodities": b["primary_commodities"],
                "geological_environment": b["geological_environment"],
                "age": b["age"],
                "countries": b["countries"],
                "notes": b.get("notes", ""),
            }
            for b in METALLOGENIC_BELTS
        ],
    })


@geo_app.route("/api/geo/polygon-context", methods=["POST", "OPTIONS"])
def api_geo_polygon_context():
    """
    POST /api/geo/polygon-context
    Body: { "geometry": GeoJSON Polygon or MultiPolygon }
    Returns geo context for the centroid plus list of intersected countries.
    Supports cross-border concessions.
    """
    if request.method == "OPTIONS":
        return jsonify({}), 200
    body = request.get_json(silent=True) or {}
    geometry = body.get("geometry")
    if not geometry:
        return jsonify({"error": "geometry required"}), 400
    try:
        coords = geometry.get("coordinates", [])
        ring = coords[0] if coords else []
        if len(ring) < 3:
            return jsonify({"error": "polygon must have at least 3 vertices"}), 400
        lats = [p[1] for p in ring]
        lngs = [p[0] for p in ring]
        centroid_lat = sum(lats) / len(lats)
        centroid_lng = sum(lngs) / len(lngs)
        ctx = get_geographical_context(centroid_lat, centroid_lng)
        # Cross-border check: test each vertex
        iso2_set = set()
        for lng_v, lat_v in ring:
            c = _detect_country(lat_v, lng_v)
            if c:
                iso2_set.add(c["iso2"])
        cross_border = len(iso2_set) > 1
        ctx["centroid"] = {"lat": centroid_lat, "lng": centroid_lng}
        ctx["intersected_countries"] = sorted(iso2_set)
        ctx["cross_border"] = cross_border
        return jsonify({"status": "ok", "data": ctx})
    except Exception as exc:
        logger.exception("polygon context error")
        return jsonify({"error": str(exc)}), 500


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 8: MODULE SELF-TEST  (python geo_intelligence.py)
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import json

    TEST_POINTS = [
        ("Kolwezi (DRC Copperbelt)", -10.72, 25.47),
        ("Johannesburg (Witwatersrand)", -26.20, 28.04),
        ("Kalgoorlie (Yilgarn Gold)", -30.75, 121.47),
        ("Nevada Carlin Trend", 41.0, -116.0),
        ("Cajamarca Peru (Yanacocha)", -7.16, -78.51),
        ("Kibali DRC (Greenstone gold)", 3.03, 29.47),
        ("Kitwe Zambia (Copperbelt)", -12.82, 28.21),
        ("Accra area Ghana", 5.60, -0.19),
        ("Malawi Lake Shore", -13.95, 34.42),
        ("Reko Diq Pakistan (Tethyan)", 28.90, 61.45),
    ]

    for label, lat, lng in TEST_POINTS:
        ctx = get_geographical_context(lat, lng)
        belt_names = [b["name"] for b in ctx["metallogenic_belt"]]
        print(
            f"{label}\n"
            f"  Country : {ctx['country_name']} ({ctx['country_iso2']})\n"
            f"  Region  : {ctx['administrative_region']}\n"
            f"  GeoEnv  : {ctx['geological_environment_label']}\n"
            f"  Belt(s) : {belt_names or 'None detected'}\n"
            f"  CRS     : {ctx['coordinate_reference_system']}\n"
            f"  Sources : {ctx['applicable_data_sources'][:4]} ...\n"
        )
