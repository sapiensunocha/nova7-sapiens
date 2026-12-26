# Concession Reporting Tools

Reusable analytical pipeline for generating XELTIS AI exploration deliverables from scan data.
Developed during APL0325 (Makanjira–Mirango, Malawi) — all customer-specific data is NOT included.

## Scripts

| Script | Purpose |
|--------|---------|
| `scientific_verification.py` | Polygon area check, spatial coverage stats, N_mid anomaly analysis |
| `run_dense_scans.py` | Dense grid scan runner via `/api/analyze` admin bypass |
| `generate_maps.py` | 10 matplotlib maps: prospectivity, Fe-oxide, SAR, targets, field plans |
| `generate_updated_maps.py` | 2 revised maps incorporating full 24-point dataset |
| `generate_gis_package.py` | GeoPackage (GPKG), KML, GeoJSON, CSV target register via geopandas |
| `generate_pdf_report.py` | XELTIS STANDARD PDF via reportlab (12 sections) |
| `generate_executive_summary.py` | 5-page Executive Summary PDF |
| `generate_pptx.py` | 18-slide Investor Presentation via python-pptx |

## Usage

Scripts read from local scan data JSON files. Replace file paths with the target concession's data.
Run from venv312:

```bash
source ../../venv312/bin/activate
python scientific_verification.py   # verify polygon + coverage first
python run_dense_scans.py           # generate dense scan grid
python generate_maps.py             # M01–M10
python generate_updated_maps.py     # M11–M12 (revised)
python generate_gis_package.py      # GIS package
python generate_pdf_report.py       # XELTIS STANDARD PDF
python generate_executive_summary.py
python generate_pptx.py             # Investor deck
```

## Dependencies

```
geopandas>=1.2.1
fiona>=1.10.1
matplotlib>=3.11.2
scipy>=1.12
reportlab>=5.1.3
python-pptx>=1.0.2
shapely>=2.2.0
pyproj>=3.8.0
requests
```

## Evidence Class

All outputs produced by this pipeline are Evidence Class E0 (satellite-derived only).
No field data is incorporated. No tonnage, grade, or depth estimates should be included.
