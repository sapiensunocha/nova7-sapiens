/**
 * NOVA7 Developer API Reference — /developer
 *
 * This documentation is generated from the actual Flask route inventory in app.py
 * and its merged engine modules. Only endpoints verified in the backend are listed.
 *
 * Last verified: 2026-12-17
 */
import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import EnterpriseNav from '../components/enterprise/EnterpriseNav';
import SEO from '../components/SEO';
import {
  Code2, Zap, Globe, Shield, Copy, Check, ChevronDown, ChevronRight,
  Terminal, BookOpen, Key, ArrowRight, AlertCircle, Database, Layers,
  Info,
} from 'lucide-react';

const BASE = 'https://nova7-backend-382117221028.us-central1.run.app';

/*
 * SCIENTIFIC DISCLAIMER
 * All numerical outputs from /api/analyze (Confidence, Depth_m, Estimated_Tonnes,
 * Indicators) are model-derived estimates computed from satellite spectral indices
 * and terrain models. They represent geological suitability and relative prospectivity —
 * not measured physical observations, confirmed mineralisation, or mineral resources.
 * Formal exploration results require physical investigation, laboratory analysis,
 * and professional technical assessment by a qualified Competent Person or
 * Qualified Person.
 */

const ENDPOINTS = [
  // ── Core Analysis ──────────────────────────────────────────────
  {
    group: 'Core Analysis',
    color: '#F59E0B',
    icon: '⛏️',
    items: [
      {
        method: 'POST',
        path: '/api/analyze',
        summary: 'Full mineral prospectivity scan (single point)',
        description: 'Submits a point for satellite mineral analysis. Runs spectral indices (Sentinel-2, SAR, ASTER), terrain models (SRTM/MERIT), land cover (WorldCover), mine proximity, and infrastructure scoring. Subject to trial quota. Returns model-derived prospectivity scores — not measured geological data.',
        auth: 'email quota check (no JWT required)',
        body: {
          lat:           'number — latitude (required)',
          lng:           'number — longitude (required)',
          mineral:       'string — target commodity, default "gold"',
          deposit_type:  'string — "primary" | "placer" | "secondary", default "primary"',
          email:         'string — user email for quota tracking',
          lang:          'string — response language, default "en"',
          calibration:   'object | null — local calibration baseline',
          advanced_data: 'string | null — user-uploaded field report text',
        },
        response: {
          'location.lat / lng / name':          'coordinates + reverse-geocoded region name',
          'analysis.Confidence':                'number 0–100 — geological prospectivity score (model estimate)',
          'analysis.Investment_Confidence':     'number — risk-adjusted score (not a resource estimate)',
          'analysis.Investment_Prospectivity_Class': 'string — "Priority Target" | "Strong Anomaly" | "Moderate Anomaly" | "Weak Anomaly" | "Not Prospective"',
          'analysis.Indicators.Iron':           'number — Fe-oxide spectral index (dimensionless ratio)',
          'analysis.Indicators.Silica':         'number — silicification spectral index',
          'analysis.Indicators.Structure':      'number — SAR structural complexity index',
          'analysis.Depth_Estimate.Depth_m':    'number — model-estimated depth (NOT a drilled intercept)',
          'analysis.Depth_Estimate.Estimated_Tonnes': 'number — model-derived hypothetical tonnage (NOT a resource)',
          'analysis.Indicators.Deposit_Type':  'string — classified deposit model',
          'resource_estimate':                  'object — LLM-generated volumetric hypothesis (illustrative only)',
          'sampling_points':                    'array — suggested field sampling locations',
          'country_risk':                       'object — country-level investment risk factors',
          'protected_area':                     'object — WDPA protected area status',
          'magnetic_character':                 'object — NOAA IGRF-14 regional magnetic field',
          'quota':                              'object — remaining trial scan allocation',
        },
        note: 'IMPORTANT: Confidence, Depth_m, and Estimated_Tonnes are model estimates derived from satellite spectral indices. They are exploration hypotheses, not measured or confirmed geological values. Physical field investigation is required before any resource classification.',
        example: `curl -X POST ${BASE}/api/analyze \\
  -H "Content-Type: application/json" \\
  -d '{
    "lat": 9.0,
    "lng": -11.0,
    "mineral": "gold",
    "deposit_type": "primary",
    "email": "analyst@example.com"
  }'`,
      },
      {
        method: 'POST',
        path: '/api/multi_synthesize',
        summary: 'District-scale synthesis across multiple scan sites',
        description: 'Synthesises spectral and geological results across multiple scan points into a district-level geological model. Input must be pre-computed scan results for each site.',
        auth: 'none',
        body: {
          mineral: 'string — target commodity',
          sites:   'array — [{lat, lng, confidence, iron, silica, structure, depth_m, tonnage_best, grade_best, grade_unit, eci, deposit_type}]',
        },
        response: { synthesis: 'object — district model', targets: 'array — ranked targets' },
        example: `curl -X POST ${BASE}/api/multi_synthesize \\
  -H "Content-Type: application/json" \\
  -d '{"mineral": "gold", "sites": [{"lat": 9.0, "lng": -11.0, "confidence": 61, "iron": 0.55, "silica": 0.48, "structure": 0.62, "depth_m": 180}]}'`,
      },
      {
        method: 'POST',
        path: '/api/scan_rock',
        summary: 'Rock sample image classification',
        description: 'AI-powered mineral identification from a rock sample image. Returns probable mineral name, confidence, and economic significance. This is a qualitative identification tool — not a laboratory assay.',
        auth: 'none',
        body: {
          image: 'string — base64-encoded image (jpeg/png) or public URL',
          context: 'string | null — optional field context (location, formation, etc.)',
        },
        response: {
          mineral: 'string — probable mineral identification',
          confidence: 'number — model confidence 0–100',
          economic_value: 'string — qualitative significance',
          description: 'string — geological context',
        },
        note: 'Visual identification only. Laboratory XRF, spectrometry, or petrographic analysis required for verified mineralogy.',
        example: `curl -X POST ${BASE}/api/scan_rock \\
  -H "Content-Type: application/json" \\
  -d '{"image": "data:image/jpeg;base64,...", "context": "quartz vein, metamorphic terrain"}'`,
      },
      {
        method: 'GET',
        path: '/api/gee_tiles/<layer_mode>/<z>/<x>/<y>',
        summary: 'Slippy map tiles from Google Earth Engine',
        description: 'Returns PNG map tile from EE for the specified layer mode and tile coordinates. Used by SmartGridMap and GeoAI to display spectral overlays. Returns 404 if EE unavailable.',
        auth: 'none',
        body: null,
        response: { 'image/png': 'binary PNG tile' },
        example: `curl "${BASE}/api/gee_tiles/iron_oxide/10/590/490" -o tile.png`,
      },
    ],
  },

  // ── Map Generation ─────────────────────────────────────────────
  {
    group: 'Map Generation',
    color: '#06B6D4',
    icon: '🗺️',
    items: [
      {
        method: 'POST',
        path: '/api/maps/generate',
        summary: 'Generate professional map thumbnails (M01–M15)',
        description: 'Generates EE-based map thumbnail URLs for a bounding box or polygon. 15 map types currently supported. Maps are satellite-derived only — geophysics, drilling, and geochemical maps require physical survey data not available from this endpoint.',
        auth: 'none',
        body: {
          lat:        'number — centroid latitude (alternative to geometry)',
          lng:        'number — centroid longitude',
          geometry:   'GeoJSON Feature geometry | null — polygon preferred',
          centroid:   '{lat, lng} | null',
          size_km:    'number — extent for centroid-based bbox, default 15',
          map_types:  'array | null — specific map type IDs to generate (omit for all)',
          confidence: 'number | null — prospectivity score for M07 heatmap',
        },
        response: {
          'maps.M01_satellite':     '{"url": "...", "label": "Satellite Basemap (Sentinel-2 RGB)", "status": "ok"|"failed"|"ee_unavailable"}',
          'maps.M02_terrain':       'Terrain & Elevation (SRTM)',
          'maps.M03 iron_oxide':    'Iron Oxide Anomaly',
          'maps.M04 hydroxyl':      'Hydroxyl / Hydrothermal Alteration',
          'maps.M05 sar':           'Structural Geology (SAR)',
          'maps.M06 land_cover':    'Land Cover (ESA WorldCover v2)',
          'maps.M07 prospectivity': 'Prospectivity Heatmap',
          'maps.M08 geology':       'Pseudo-Lithology Composite',
          'maps.M09 silicification':'Silicification Index',
          'maps.M10 ndvi':          'Vegetation Density (NDVI)',
          'maps.M11 bare_ground':   'Bare Ground / Rock Exposure',
          'maps.M12 slope':         'Terrain Slope',
          'maps.M13 aspect':        'Terrain Aspect',
          'maps.M14 water':         'Water Bodies & Drainage',
          'maps.M15 elev':          'Elevation Model (SRTM)',
          'bbox':                   'bounding box used for generation',
        },
        example: `curl -X POST ${BASE}/api/maps/generate \\
  -H "Content-Type: application/json" \\
  -d '{"lat": 9.0, "lng": -11.0, "size_km": 20}'`,
      },
      {
        method: 'GET',
        path: '/api/maps/project/<project_id>',
        summary: 'Get maps for a saved project',
        description: 'Loads project geometry and triggers map generation for all 15 supported map types.',
        auth: 'Supabase JWT (project ownership enforced)',
        body: null,
        response: { project_id: 'string', maps: 'object (same schema as /api/maps/generate)', bbox: 'object' },
        example: `curl "${BASE}/api/maps/project/proj_abc123" \\
  -H "Authorization: Bearer $TOKEN"`,
      },
      {
        method: 'GET',
        path: '/api/maps/layers',
        summary: 'List available map types',
        description: 'Returns the list of supported map type IDs and labels for the current backend version.',
        auth: 'none',
        body: null,
        response: { layers: 'array — [{id: string, label: string}]' },
        example: `curl "${BASE}/api/maps/layers"`,
      },
    ],
  },

  // ── Report Generation ──────────────────────────────────────────
  {
    group: 'Report Generation',
    color: '#10B981',
    icon: '📄',
    items: [
      {
        method: 'POST',
        path: '/api/generate_jorc_report',
        summary: 'Generate JORC-structured exploration results report',
        description: 'Generates an Exploration Results report structured to JORC Code 2012 Table 1 requirements. The report documents satellite-derived spectral indicators, geological context, and exploration targets. NOTE: This report contains satellite-derived desktop study data only. It does not constitute a formal JORC Mineral Resource or Mineral Reserve estimate. Formal JORC compliance requires a qualified Competent Person, physical sampling, and laboratory analysis.',
        auth: 'none',
        body: {
          lat:          'number',
          lng:          'number',
          polygon:      'GeoJSON Feature | null',
          project_name: 'string',
          company_name: 'string',
          mineral:      'string — target commodity',
          format:       'string — "pdf" | "docx"',
        },
        response: { report_url: 'string — temporary download URL', report_id: 'string' },
        note: 'Satellite-only desktop study. Not a JORC-compliant Mineral Resource or Reserve. Formal compliance requires Competent Person assessment and physical verification.',
        example: `curl -X POST ${BASE}/api/generate_jorc_report \\
  -H "Content-Type: application/json" \\
  -d '{"lat": 9.0, "lng": -11.0, "project_name": "Demo Project Alpha", "company_name": "Demo Mining Ltd", "mineral": "gold", "format": "pdf"}'`,
      },
      {
        method: 'POST',
        path: '/api/generate_ni43101_report',
        summary: 'Generate NI 43-101 structured technical report',
        description: 'Generates a technical report structured to National Instrument 43-101 section requirements. NOTE: Automatic generation from satellite data does not satisfy NI 43-101 requirements for a Technical Report as defined by the Canadian Securities Administrators. A qualified Qualified Person must review, certify, and take responsibility for a formally compliant NI 43-101 Technical Report.',
        auth: 'none',
        body: {
          lat:               'number',
          lng:               'number',
          polygon:           'GeoJSON Feature | null',
          project_name:      'string',
          company_name:      'string',
          qualified_person:  'string — name for report header',
          mineral:           'string',
          format:            'string — "pdf" | "docx"',
        },
        response: { report_url: 'string', report_id: 'string', eci: 'number — Exploration Confidence Index' },
        note: 'Satellite-only desktop study. Not a formally compliant NI 43-101 Technical Report. QP review and certification required for regulatory submissions.',
        example: `curl -X POST ${BASE}/api/generate_ni43101_report \\
  -H "Content-Type: application/json" \\
  -d '{"lat": 9.0, "lng": -11.0, "project_name": "Demo Project Alpha", "company_name": "Demo Mining Ltd", "mineral": "gold", "format": "pdf"}'`,
      },
      {
        method: 'POST',
        path: '/api/generate_dual_report',
        summary: 'Generate JORC + NI 43-101 combined report',
        description: 'Generates both JORC and NI 43-101 structured sections in a single document. Same caveats apply as the individual report endpoints.',
        auth: 'none',
        body: {
          lat: 'number', lng: 'number', polygon: 'GeoJSON Feature | null',
          project_name: 'string', company_name: 'string', mineral: 'string', format: 'string',
        },
        response: { report_url: 'string', report_id: 'string' },
        example: `curl -X POST ${BASE}/api/generate_dual_report \\
  -H "Content-Type: application/json" \\
  -d '{"lat": 9.0, "lng": -11.0, "project_name": "Demo Project Alpha", "mineral": "gold", "format": "pdf"}'`,
      },
      {
        method: 'GET',
        path: '/api/report/export-pdf/<report_id>',
        summary: 'Export saved report as PDF',
        description: 'Downloads a previously generated report as PDF.',
        auth: 'Supabase JWT',
        body: null,
        response: { 'application/pdf': 'binary' },
        example: `curl "${BASE}/api/report/export-pdf/rpt_abc123" \\
  -H "Authorization: Bearer $TOKEN" -o report.pdf`,
      },
      {
        method: 'GET',
        path: '/api/report/export-docx/<report_id>',
        summary: 'Export saved report as DOCX',
        auth: 'Supabase JWT',
        body: null,
        response: { 'application/vnd.openxmlformats-officedocument.wordprocessingml.document': 'binary' },
        example: `curl "${BASE}/api/report/export-docx/rpt_abc123" \\
  -H "Authorization: Bearer $TOKEN" -o report.docx`,
      },
    ],
  },

  // ── XELTIS STANDARD ────────────────────────────────────────────
  {
    group: 'XELTIS STANDARD',
    color: '#8B5CF6',
    icon: '📐',
    items: [
      {
        method: 'GET',
        path: '/api/standard/pillars',
        summary: 'List XELTIS STANDARD evidence pillars',
        description: 'Returns the top-level evidence pillars (E0–E5) of the XELTIS STANDARD assessment framework.',
        auth: 'none',
        body: null,
        response: { pillars: 'array — [{id, name, description, evidence_class}]' },
        example: `curl "${BASE}/api/standard/pillars"`,
      },
      {
        method: 'POST',
        path: '/api/standard/assess',
        summary: 'Run XELTIS STANDARD assessment',
        description: 'Scores a project against the full XELTIS STANDARD evidence framework. Evidence class (E0–E5) and asset maturity (AM0–AM5) are assigned based on submitted evidence.',
        auth: 'Supabase JWT',
        body: {
          project_id:    'string',
          evidence:      'object — evidence items keyed by pillar ID',
          commodity:     'string',
          geometry:      'GeoJSON | null',
        },
        response: {
          assessment_id:  'string',
          evidence_class: 'string — E0 | E1 | E2 | E3 | E4 | E5',
          asset_maturity: 'string — AM0 | AM1 | AM2 | AM3 | AM4 | AM5',
          score:          'number — 0–100',
          pillar_scores:  'object',
        },
        example: `curl -X POST ${BASE}/api/standard/assess \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"project_id": "proj_abc123", "commodity": "gold"}'`,
      },
    ],
  },

  // ── Project Engine ─────────────────────────────────────────────
  {
    group: 'Project Management',
    color: '#3B82F6',
    icon: '📁',
    items: [
      {
        method: 'POST',
        path: '/api/project',
        summary: 'Create a new exploration project',
        auth: 'Supabase JWT',
        body: { name: 'string', commodities: 'array', description: 'string | null', geometry: 'GeoJSON | null' },
        response: { project_id: 'string', project: 'object' },
        example: `curl -X POST ${BASE}/api/project \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"name": "Demo Project Alpha", "commodities": ["gold"]}'`,
      },
      {
        method: 'GET', path: '/api/projects', summary: 'List user projects',
        auth: 'Supabase JWT', body: null, response: { projects: 'array' },
        example: `curl "${BASE}/api/projects" -H "Authorization: Bearer $TOKEN"`,
      },
      {
        method: 'POST',
        path: '/api/project/<project_id>/analyze',
        summary: 'Run full-concession analysis on a project',
        description: 'Triggers satellite analysis across the project geometry. For large concessions, tiles the area and processes in parallel. Results are stored against the project.',
        auth: 'Supabase JWT',
        body: { commodity: 'string', deposit_type: 'string | null' },
        response: { status: 'string', scan_results: 'array', summary: 'object' },
        example: `curl -X POST ${BASE}/api/project/proj_abc123/analyze \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"commodity": "gold"}'`,
      },
      {
        method: 'POST',
        path: '/api/project/<project_id>/targets',
        summary: 'Store exploration targets for a project',
        auth: 'Supabase JWT',
        body: { targets: 'array — [{lat, lng, priority, type, description}]' },
        response: { saved: 'number' },
        example: `curl -X POST ${BASE}/api/project/proj_abc123/targets \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"targets": [{"lat": 9.0, "lng": -11.0, "priority": 1, "type": "spectral_anomaly"}]}'`,
      },
      {
        method: 'POST',
        path: '/api/project/<project_id>/programme',
        summary: 'Generate phased exploration programme',
        description: 'Returns a 4-phase recommended exploration programme (desktop → geophysics → ground surveys → drilling) based on MCDA/ML results and evidence class. Includes objectives, deliverables, budget ranges, and go/no-go gates. Output is indicative only — requires review by a qualified geologist.',
        auth: 'Supabase JWT',
        body: { analysis: 'object (from /api/analyze)', evidence_class: '"E0"|"E1"|"E2"' },
        response: { phases: 'array[4]', current_phase: 'number', prospectivity_tier: 'string', disclaimer: 'string' },
        example: `curl -X POST ${BASE}/api/project/proj_abc123/programme \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"evidence_class": "E0", "analysis": {"Confidence": 67, "ML_Prospectivity_Score": 94}}'`,
      },
      {
        method: 'POST',
        path: '/api/project/<project_id>/equipment',
        summary: 'Get equipment recommendations for an exploration phase',
        description: 'Returns equipment list and logistics notes for the specified phase and deposit type. Includes deposit-specific additions for porphyry copper, kimberlite/diamond, and HMS. Output is indicative — final selection requires a qualified geophysicist.',
        auth: 'Supabase JWT',
        body: { phase: '1|2|3|4', deposit_type: 'string', area_km2: 'number', terrain: 'string (optional)' },
        response: { equipment: 'array[{item, purpose}]', logistics: 'array[string]', disclaimer: 'string' },
        example: `curl -X POST ${BASE}/api/project/proj_abc123/equipment \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"phase": 2, "deposit_type": "Hard Rock / Lode Gold", "area_km2": 258.73}'`,
      },
    ],
  },

  // ── Concession Processing ──────────────────────────────────────
  {
    group: 'Concession Processing',
    color: '#F97316',
    icon: '📏',
    items: [
      {
        method: 'POST',
        path: '/api/concession/estimate',
        summary: 'Estimate processing cost for a concession',
        description: 'Returns estimated tile count, processing duration, and computational cost before committing to full analysis.',
        auth: 'none',
        body: { geometry: 'GeoJSON Feature', commodity: 'string | null' },
        response: { area_km2: 'number', tile_count: 'number', estimated_seconds: 'number', estimated_cost_usd: 'number' },
        example: `curl -X POST ${BASE}/api/concession/estimate \\
  -H "Content-Type: application/json" \\
  -d '{"geometry": {"type": "Feature", "geometry": {"type": "Polygon", "coordinates": [[[...]]]}}, "commodity": "gold"}'`,
      },
      {
        method: 'GET',
        path: '/api/concession/benchmark',
        summary: 'Get actual processing benchmarks by area',
        description: 'Returns measured performance data for concession sizes from 1 km² to 1,000 km².',
        auth: 'none',
        body: null,
        response: { benchmarks: 'array — [{area_km2, actual_seconds, tiles_processed, coverage_pct}]' },
        example: `curl "${BASE}/api/concession/benchmark"`,
      },
    ],
  },

  // ── Historical Intelligence ────────────────────────────────────
  {
    group: 'Historical Intelligence',
    color: '#84CC16',
    icon: '🗄️',
    items: [
      {
        method: 'POST',
        path: '/api/historical/records',
        summary: 'Retrieve historical exploration records',
        description: 'Searches registered geological and historical databases for records within or near the specified geometry. Returns actual database matches — not generated content.',
        auth: 'none',
        body: { geometry: 'GeoJSON Feature', commodity: 'string | null', radius_km: 'number | null — default 50' },
        response: { records: 'array — matched historical records', sources: 'array — data source references', count: 'number' },
        example: `curl -X POST ${BASE}/api/historical/records \\
  -H "Content-Type: application/json" \\
  -d '{"geometry": {"type": "Feature", "geometry": {"type": "Point", "coordinates": [-11.0, 9.0]}}, "commodity": "gold"}'`,
      },
      {
        method: 'GET',
        path: '/api/historical/sources',
        summary: 'List registered historical data sources',
        auth: 'none', body: null,
        response: { sources: 'array — [{name, region, type, record_count}]' },
        example: `curl "${BASE}/api/historical/sources"`,
      },
    ],
  },

  // ── Field Intelligence ─────────────────────────────────────────
  {
    group: 'Field Intelligence',
    color: '#14B8A6',
    icon: '🧭',
    items: [
      {
        method: 'POST',
        path: '/api/field/waypoints/generate',
        summary: 'Generate field sampling waypoints',
        auth: 'Supabase JWT',
        body: { project_id: 'string', scan_results: 'object', count: 'number | null' },
        response: { waypoints: 'array — [{lat, lng, priority, type, instructions}]' },
        example: `curl -X POST ${BASE}/api/field/waypoints/generate \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"project_id": "proj_abc123", "scan_results": {...}}'`,
      },
      {
        method: 'POST',
        path: '/api/field/observe',
        summary: 'Submit a field observation',
        auth: 'Supabase JWT',
        body: {
          project_id:       'string',
          observation_type: 'string — see /api/field/observation-types',
          lat:              'number', lng: 'number',
          data:             'object — observation-type-specific fields',
          images:           'array | null — base64 images',
        },
        response: { observation_id: 'string', evidence_class_update: 'string | null' },
        example: `curl -X POST ${BASE}/api/field/observe \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"project_id": "proj_abc123", "observation_type": "rock_sample", "lat": 9.0, "lng": -11.0, "data": {"rock_type": "quartz vein"}}'`,
      },
      {
        method: 'GET',
        path: '/api/field/observation-types',
        summary: 'List supported field observation types',
        auth: 'none', body: null,
        response: { types: 'array — [{id, name, schema}]' },
        example: `curl "${BASE}/api/field/observation-types"`,
      },
    ],
  },

  // ── Drillhole ──────────────────────────────────────────────────
  {
    group: 'Drillhole',
    color: '#EF4444',
    icon: '🔩',
    items: [
      {
        method: 'POST',
        path: '/api/drillhole/collar',
        summary: 'Register a drillhole collar',
        auth: 'Supabase JWT',
        body: { project_id: 'string', hole_id: 'string', lat: 'number', lng: 'number', elevation_m: 'number', azimuth: 'number', dip: 'number', planned_depth_m: 'number' },
        response: { collar_id: 'string' },
        example: `curl -X POST ${BASE}/api/drillhole/collar \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"project_id": "proj_abc123", "hole_id": "DH001", "lat": 9.0, "lng": -11.0, "elevation_m": 450, "azimuth": 180, "dip": -60, "planned_depth_m": 200}'`,
      },
      {
        method: 'POST',
        path: '/api/drillhole/assay',
        summary: 'Submit assay results for a drillhole',
        auth: 'Supabase JWT',
        body: { hole_id: 'string', from_m: 'number', to_m: 'number', analyte: 'string', value: 'number', unit: 'string', lab_reference: 'string | null' },
        response: { assay_id: 'string' },
        example: `curl -X POST ${BASE}/api/drillhole/assay \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"hole_id": "DH001", "from_m": 42.0, "to_m": 44.0, "analyte": "Au", "value": 1.84, "unit": "g/t", "lab_reference": "LAB-2026-1234"}'`,
      },
    ],
  },

  // ── CONNECT BOX (Instrument Integration) ──────────────────────
  {
    group: 'CONNECT BOX — Instrument Integration',
    color: '#EC4899',
    icon: '📡',
    items: [
      {
        method: 'GET',
        path: '/api/connect/devices',
        summary: 'List supported instrument types',
        description: 'Returns all instrument types that CONNECT BOX can ingest: magnetometers, IP/EM systems, XRF, spectrometers, GNSS, etc.',
        auth: 'none', body: null,
        response: { devices: 'array — [{id, name, category, manufacturer_examples, data_format}]' },
        example: `curl "${BASE}/api/connect/devices"`,
      },
      {
        method: 'POST',
        path: '/api/connect/submit',
        summary: 'Submit instrument reading',
        description: 'Ingests a physical measurement from a field instrument. Triggers evidence chain update and geological interpretation update.',
        auth: 'Supabase JWT',
        body: {
          project_id:   'string',
          device_type:  'string — from /api/connect/devices',
          lat:          'number', lng: 'number',
          timestamp:    'string — ISO 8601',
          readings:     'object — instrument-specific key/value pairs',
          raw_file:     'string | null — base64 encoded raw data file',
        },
        response: { reading_id: 'string', interpretation_update: 'object | null' },
        example: `curl -X POST ${BASE}/api/connect/submit \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"project_id": "proj_abc123", "device_type": "portable_xrf", "lat": 9.0, "lng": -11.0, "timestamp": "2026-12-17T10:30:00Z", "readings": {"Au_ppm": 0.42, "Fe_pct": 8.1}}'`,
      },
    ],
  },

  // ── Evidence Chain ─────────────────────────────────────────────
  {
    group: 'Evidence Chain',
    color: '#6366F1',
    icon: '🔗',
    items: [
      {
        method: 'POST',
        path: '/api/evidence/submit',
        summary: 'Submit an evidence item',
        auth: 'Supabase JWT',
        body: { project_id: 'string', evidence_type: 'string', data: 'object', source: 'string', confidence: 'number 0–100' },
        response: { evidence_id: 'string', evidence_class: 'string — E0–E5' },
        example: `curl -X POST ${BASE}/api/evidence/submit \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"project_id": "proj_abc123", "evidence_type": "satellite_spectral", "data": {...}, "source": "Sentinel-2", "confidence": 65}'`,
      },
      {
        method: 'GET',
        path: '/api/evidence/project/<project_id>',
        summary: 'Get all evidence for a project',
        auth: 'Supabase JWT', body: null,
        response: { evidence: 'array', evidence_class: 'string — current project E-class' },
        example: `curl "${BASE}/api/evidence/project/proj_abc123" -H "Authorization: Bearer $TOKEN"`,
      },
    ],
  },

  // ── Exploration Target Generation ──────────────────────────────
  {
    group: 'Target Generation',
    color: '#F59E0B',
    icon: '🎯',
    items: [
      {
        method: 'POST',
        path: '/api/targets/generate',
        summary: 'Auto-generate ranked exploration targets',
        description: 'Synthesises satellite analysis, historical records, and any submitted field data to generate a ranked target register with recommended next steps.',
        auth: 'Supabase JWT',
        body: { project_id: 'string', commodity: 'string', include_historical: 'boolean', include_field_data: 'boolean' },
        response: { targets: 'array — [{id, lat, lng, priority, evidence_class, recommended_next_step}]' },
        example: `curl -X POST ${BASE}/api/targets/generate \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"project_id": "proj_abc123", "commodity": "gold", "include_historical": true}'`,
      },
    ],
  },

  // ── AI Assistant ───────────────────────────────────────────────
  {
    group: 'AI Assistant',
    color: '#A78BFA',
    icon: '🤖',
    items: [
      {
        method: 'POST',
        path: '/api/ai/chat',
        summary: 'Chat with the NOVA7 AI assistant',
        description: 'Returns a JSON response from the AI assistant (Claude Sonnet). Supports custom system prompts for white-label deployments.',
        auth: 'none',
        body: {
          messages:             'array — [{role: "user"|"assistant", content: string}]',
          custom_system_prompt: 'string | null',
        },
        response: { content: 'string', usage: 'object' },
        example: `curl -X POST ${BASE}/api/ai/chat \\
  -H "Content-Type: application/json" \\
  -d '{"messages": [{"role": "user", "content": "What spectral indices does NOVA7 compute for gold?"}]}'`,
      },
      {
        method: 'POST',
        path: '/api/geoai/project-chat',
        summary: 'Project-aware geological AI chat',
        description: 'Chat with the AI assistant with full project context — scan results, evidence, targets, and historical data are automatically included.',
        auth: 'Supabase JWT',
        body: { project_id: 'string', message: 'string', history: 'array | null' },
        response: { content: 'string', sources_used: 'array' },
        example: `curl -X POST ${BASE}/api/geoai/project-chat \\
  -H "Authorization: Bearer $TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"project_id": "proj_abc123", "message": "What are the main exploration targets in this project?"}'`,
      },
      {
        method: 'POST',
        path: '/api/ai/extract-file',
        summary: 'Extract structured data from uploaded file',
        auth: 'none',
        body: { file: 'multipart/form-data', summarize: 'boolean | null' },
        response: { text: 'string', summary: 'string | null', pages: 'number' },
        example: `curl -X POST ${BASE}/api/ai/extract-file -F "file=@report.pdf"`,
      },
      {
        method: 'POST',
        path: '/api/ai/generate-docx',
        summary: 'Generate a DOCX document from a prompt',
        auth: 'none',
        body: { prompt: 'string', title: 'string', sections: 'array | null' },
        response: { docx_url: 'string — temporary download URL' },
        example: `curl -X POST ${BASE}/api/ai/generate-docx \\
  -H "Content-Type: application/json" \\
  -d '{"prompt": "Write an executive summary for a gold exploration desktop study", "title": "Executive Summary"}'`,
      },
    ],
  },

  // ── Trial & Payments ───────────────────────────────────────────
  {
    group: 'Trial & Access',
    color: '#EC4899',
    icon: '🔑',
    items: [
      {
        method: 'GET',
        path: '/api/trial-status',
        summary: 'Get free trial status for a user',
        description: 'Returns trial state for a registered user. SECURITY NOTE: This endpoint currently accepts an email query parameter. Authentication-based lookup is recommended for production — do not use to query another user\'s trial status.',
        auth: 'email query parameter (authenticated lookup planned)',
        body: null,
        response: {
          plan:           'string — "trial" | "admin" | plan name',
          trial_active:   'boolean',
          days_remaining: 'number — days left in 14-day trial',
          scans_used:     'number',
          scans_limit:    'number — 3 scans for free trial',
        },
        note: 'The email query parameter bypasses authentication. Use only for the authenticated user\'s own email. Full JWT-based protection is a known improvement item.',
        example: `curl "${BASE}/api/trial-status?email=your@email.com"`,
      },
      {
        method: 'GET',
        path: '/api/payments/subscription-status',
        summary: 'Get subscription status for authenticated user',
        auth: 'Supabase JWT',
        body: null,
        response: { plan: 'string', status: 'string', current_period_end: 'string' },
        example: `curl "${BASE}/api/payments/subscription-status" -H "Authorization: Bearer $TOKEN"`,
      },
    ],
  },
];

const METHOD_COLOR = { GET: '#10B981', POST: '#3B82F6', DELETE: '#EF4444', PUT: '#F59E0B' };

function EndpointCard({ item }) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);

  function copy() {
    navigator.clipboard.writeText(item.example);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <div className="border border-white/10 rounded-xl overflow-hidden hover:border-white/20 transition-colors">
      <button
        onClick={() => setOpen(o => !o)}
        className="w-full flex items-center gap-3 px-5 py-3.5 text-left bg-white/2 hover:bg-white/4 transition-colors"
      >
        <span
          className="text-xs font-bold px-2 py-0.5 rounded font-mono flex-shrink-0"
          style={{ background: `${METHOD_COLOR[item.method]}22`, color: METHOD_COLOR[item.method], border: `1px solid ${METHOD_COLOR[item.method]}44` }}
        >
          {item.method}
        </span>
        <code className="text-sm text-white/80 font-mono flex-1 text-left">{item.path}</code>
        <span className="text-white/35 text-xs hidden sm:block flex-1 text-right pr-4 truncate">{item.summary}</span>
        {item.auth && item.auth !== 'none' && (
          <span className="text-xs text-amber-400/70 border border-amber-400/20 rounded px-1.5 py-0.5 flex-shrink-0">Auth</span>
        )}
        {open ? <ChevronDown size={15} className="text-white/40 flex-shrink-0" /> : <ChevronRight size={15} className="text-white/40 flex-shrink-0" />}
      </button>

      {open && (
        <div className="border-t border-white/8 px-5 pb-5 space-y-4 bg-black/20">
          <p className="text-white/60 text-sm mt-4">{item.description || item.summary}</p>

          {item.note && (
            <div className="flex gap-2 bg-amber-500/8 border border-amber-500/20 rounded-lg p-3">
              <AlertCircle size={14} className="text-amber-400 flex-shrink-0 mt-0.5" />
              <p className="text-xs text-amber-300/80">{item.note}</p>
            </div>
          )}

          <div className="grid sm:grid-cols-2 gap-4">
            {item.auth && (
              <div>
                <div className="text-xs font-semibold text-white/40 uppercase tracking-widest mb-1.5">Authentication</div>
                <div className="text-xs text-white/60 bg-black/30 rounded p-2 font-mono">{item.auth}</div>
              </div>
            )}
          </div>

          {item.body && (
            <div>
              <div className="text-xs font-semibold text-white/40 uppercase tracking-widest mb-2">Request Body</div>
              <div className="bg-black/40 rounded-lg p-3 space-y-1.5">
                {Object.entries(item.body).map(([k, v]) => (
                  <div key={k} className="flex gap-3 text-xs font-mono">
                    <span className="text-blue-400 flex-shrink-0 min-w-32">{k}</span>
                    <span className="text-white/40">{v}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {item.response && (
            <div>
              <div className="text-xs font-semibold text-white/40 uppercase tracking-widest mb-2">Response Fields</div>
              <div className="bg-black/40 rounded-lg p-3 space-y-1.5">
                {Object.entries(item.response).map(([k, v]) => (
                  <div key={k} className="flex gap-3 text-xs font-mono">
                    <span className="text-green-400 flex-shrink-0 min-w-32">{k}</span>
                    <span className="text-white/40">{v}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {item.example && (
            <div>
              <div className="text-xs font-semibold text-white/40 uppercase tracking-widest mb-2">Example</div>
              <div className="relative bg-black/60 rounded-lg p-4 font-mono text-xs text-green-300 overflow-x-auto">
                <pre className="whitespace-pre-wrap break-all">{item.example}</pre>
                <button
                  onClick={copy}
                  className="absolute top-3 right-3 p-1.5 rounded bg-white/5 hover:bg-white/10 text-white/40 hover:text-white transition-colors"
                >
                  {copied ? <Check size={13} /> : <Copy size={13} />}
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function XeltisAPI() {
  const [activeGroup, setActiveGroup] = useState(null);
  const groups = activeGroup ? ENDPOINTS.filter(g => g.group === activeGroup) : ENDPOINTS;

  return (
    <div className="min-h-screen bg-[#080f1a] text-white font-sans">
      <SEO
        title="NOVA7 Developer API — Xeltis"
        description="REST API reference for the NOVA7 mineral intelligence platform. Verified endpoint inventory from app.py. Mineral analysis, map generation, JORC/NI43-101 reports, field intelligence, drillhole, and more."
        canonical="/developer"
      />
      <div className="fixed top-0 left-0 right-0 z-50">
        <EnterpriseNav />
      </div>

      <section className="pt-32 pb-16 px-4 max-w-6xl mx-auto">
        <div className="inline-flex items-center gap-2 bg-violet-500/10 border border-violet-500/30 text-violet-400 text-xs font-semibold uppercase tracking-widest px-4 py-1.5 rounded-full mb-6">
          <Code2 size={13} /> Developer API — Verified Route Inventory
        </div>
        <h1 className="text-4xl sm:text-5xl font-bold mb-4 leading-tight">NOVA7 API Reference</h1>
        <p className="text-white/60 text-lg max-w-2xl mb-6">
          REST API generated from the actual Flask route inventory. Only verified endpoints are documented.
          Last verified: 2026-12-17.
        </p>

        {/* Scientific disclaimer */}
        <div className="bg-blue-500/8 border border-blue-500/20 rounded-xl p-4 flex gap-3 mb-8">
          <Info size={18} className="text-blue-400 flex-shrink-0 mt-0.5" />
          <div className="text-sm text-white/70">
            <span className="text-blue-400 font-semibold">Scientific outputs: </span>
            All numerical outputs from <code className="text-blue-300 bg-black/30 px-1 rounded">/api/analyze</code> (Confidence, Depth, Tonnage, Indicators) are
            model-derived estimates from satellite spectral analysis. They represent <strong>geological suitability and relative prospectivity</strong> —
            not measured physical observations, confirmed mineralisation, or formal mineral resource estimates.
            Physical investigation, laboratory analysis, and Competent Person / Qualified Person assessment are required for resource classification.
          </div>
        </div>

        {/* SDK status */}
        <div className="bg-amber-500/8 border border-amber-500/20 rounded-xl p-4 flex gap-3 mb-8">
          <AlertCircle size={18} className="text-amber-400 flex-shrink-0 mt-0.5" />
          <div className="text-sm text-white/70">
            <span className="text-amber-400 font-semibold">SDK status: </span>
            <code className="text-amber-300 bg-black/30 px-1 rounded">@xeltis/nova7-client</code>,{' '}
            <code className="text-amber-300 bg-black/30 px-1 rounded">xeltis-nova7</code> (Python), and the Postman collection
            are <strong>planned</strong> and not yet published. Use direct HTTP calls to the base URL below.
          </div>
        </div>

        {/* Meta */}
        <div className="flex flex-wrap gap-4 mb-10">
          {[
            { icon: <Globe size={16} className="text-blue-400" />, label: 'Base URL', value: BASE },
            { icon: <Shield size={16} className="text-green-400" />, label: 'Auth', value: 'Supabase JWT (Bearer token)' },
            { icon: <Zap size={16} className="text-amber-400" />, label: 'Response', value: 'P95 <60s cold · <33s warm' },
            { icon: <Database size={16} className="text-purple-400" />, label: 'Data', value: 'Google Earth Engine · 7 datasets' },
          ].map(m => (
            <div key={m.label} className="flex items-center gap-2 bg-white/5 border border-white/10 rounded-xl px-4 py-3">
              {m.icon}
              <div>
                <div className="text-xs text-white/40">{m.label}</div>
                <code className="text-xs text-white font-mono">{m.value}</code>
              </div>
            </div>
          ))}
        </div>

        {/* Quick start */}
        <div className="bg-white/3 border border-white/10 rounded-2xl p-6 mb-10">
          <div className="flex items-center gap-2 mb-4">
            <Terminal size={16} className="text-green-400" />
            <span className="text-sm font-semibold">Quick Start — Run a prospectivity scan</span>
          </div>
          <pre className="text-xs font-mono text-green-300 overflow-x-auto whitespace-pre-wrap">{`# Run a gold prospectivity scan at a synthetic demonstration location
curl -X POST ${BASE}/api/analyze \\
  -H "Content-Type: application/json" \\
  -d '{
    "lat": 9.0,
    "lng": -11.0,
    "mineral": "gold",
    "deposit_type": "primary",
    "email": "your@email.com"
  }'

# Response: model-derived prospectivity estimate (NOT a measured resource)
# {
#   "analysis": {
#     "Confidence": <0-100, geological prospectivity estimate>,
#     "Indicators": {
#       "Iron": <Fe-oxide spectral index, dimensionless>,
#       "Silica": <silicification index, dimensionless>,
#       "Structure": <SAR complexity index, dimensionless>
#     },
#     "Depth_Estimate": {
#       "Depth_m": <model estimate — not a drilled intercept>,
#       "Estimated_Tonnes": <model hypothesis — not a resource estimate>
#     },
#     "Indicators": {"Deposit_Type": <classified model, not confirmed geology>}
#   }
# }`}</pre>
        </div>

        {/* Filter tabs */}
        <div className="flex flex-wrap gap-2 mb-6">
          <button
            onClick={() => setActiveGroup(null)}
            className={`px-4 py-1.5 rounded-full text-xs font-semibold border transition-colors ${!activeGroup ? 'bg-white/10 border-white/30 text-white' : 'border-white/10 text-white/40 hover:text-white'}`}
          >
            All ({ENDPOINTS.reduce((n, g) => n + g.items.length, 0)} endpoints)
          </button>
          {ENDPOINTS.map(g => (
            <button
              key={g.group}
              onClick={() => setActiveGroup(activeGroup === g.group ? null : g.group)}
              className="px-3 py-1.5 rounded-full text-xs font-semibold border transition-colors border-white/10 text-white/40 hover:text-white"
              style={activeGroup === g.group ? { background: `${g.color}22`, borderColor: `${g.color}44`, color: g.color } : {}}
            >
              {g.icon} {g.group} ({g.items.length})
            </button>
          ))}
        </div>

        {/* Endpoint groups */}
        <div className="space-y-10">
          {groups.map(group => (
            <div key={group.group}>
              <div className="flex items-center gap-3 mb-4">
                <span className="text-xl">{group.icon}</span>
                <h2 className="text-base font-bold" style={{ color: group.color }}>{group.group}</h2>
                <div className="flex-1 h-px" style={{ background: `linear-gradient(to right, ${group.color}40, transparent)` }} />
              </div>
              <div className="space-y-2">
                {group.items.map(item => <EndpointCard key={item.path + item.method} item={item} />)}
              </div>
            </div>
          ))}
        </div>

        <div className="mt-12 text-center">
          <p className="text-white/40 text-sm mb-4">Need a custom integration, higher rate limits, or SDK access?</p>
          <Link to="/contact" className="inline-flex items-center gap-2 bg-blue-600 hover:bg-blue-500 text-white font-semibold px-6 py-3 rounded-xl transition-colors">
            Contact Engineering <ArrowRight size={16} />
          </Link>
        </div>
      </section>
    </div>
  );
}
