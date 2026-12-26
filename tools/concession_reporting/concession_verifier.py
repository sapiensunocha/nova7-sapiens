"""
Concession polygon verifier.
Checks: geodesic area vs. reported, bounding box, spatial coverage, and
documents any coordinate transformation notes.

Usage:
    python concession_verifier.py boundary.geojson --reported-area 258.73
"""
import json, math, argparse, sys


def geodesic_area_km2(coords_wgs84):
    """Shoelace + spherical approximation for small polygons."""
    lats = [p[1] for p in coords_wgs84]
    lngs = [p[0] for p in coords_wgs84]
    lat_c = sum(lats) / len(lats)
    km_per_deg_lat = 111.32
    km_per_deg_lng = 111.32 * math.cos(math.radians(lat_c))
    n = len(coords_wgs84)
    area = 0
    for i in range(n):
        j = (i + 1) % n
        x1 = coords_wgs84[i][0] * km_per_deg_lng
        y1 = coords_wgs84[i][1] * km_per_deg_lat
        x2 = coords_wgs84[j][0] * km_per_deg_lng
        y2 = coords_wgs84[j][1] * km_per_deg_lat
        area += x1 * y2 - x2 * y1
    return abs(area) / 2


def verify(geojson_path, reported_area, scan_points=None):
    with open(geojson_path) as f:
        feat = json.load(f)

    if feat.get('type') == 'FeatureCollection':
        coords_wgs84 = feat['features'][0]['geometry']['coordinates'][0]
    elif feat.get('type') == 'Feature':
        coords_wgs84 = feat['geometry']['coordinates'][0]
    else:
        coords_wgs84 = feat['geometry']['coordinates'][0]

    n_verts = len(coords_wgs84)
    computed_area = geodesic_area_km2(coords_wgs84)
    discrepancy_pct = abs(computed_area - reported_area) / reported_area * 100

    print("=== POLYGON VERIFICATION ===")
    print(f"Vertices: {n_verts}")
    print(f"Computed area:  {computed_area:.4f} km²")
    print(f"Reported area:  {reported_area:.2f} km²")
    print(f"Discrepancy:    {discrepancy_pct:.3f}%")
    status = "WITHIN TOLERANCE (±0.5%)" if discrepancy_pct < 0.5 else "EXCEEDS TOLERANCE — INVESTIGATE"
    print(f"Assessment:     {status}")

    lngs_all = [p[0] for p in coords_wgs84]
    lats_all = [p[1] for p in coords_wgs84]
    lat_c = sum(lats_all) / len(lats_all)
    lng_span_km = (max(lngs_all) - min(lngs_all)) * 111.32 * math.cos(math.radians(lat_c))
    lat_span_km = (max(lats_all) - min(lats_all)) * 111.32

    print("\n=== BOUNDING BOX ===")
    print(f"Longitude: {min(lngs_all):.6f} → {max(lngs_all):.6f}  ({lng_span_km:.1f} km E-W)")
    print(f"Latitude:  {min(lats_all):.6f} → {max(lats_all):.6f}  ({lat_span_km:.1f} km N-S)")

    if scan_points:
        area_per_point = computed_area / len(scan_points)
        spacing_km = math.sqrt(area_per_point)
        print("\n=== SPATIAL COVERAGE ===")
        print(f"Scan points:       {len(scan_points)}")
        print(f"Area per point:    {area_per_point:.1f} km² (Voronoi estimate)")
        print(f"Equivalent spacing: ~{spacing_km:.1f} km")
        print(f"Coverage type: SPARSE GRID — representative samples, not full raster")
        print(f"Correct statement: '{len(scan_points)} scan points at ~{spacing_km:.0f} km spacing'")
        print(f"Incorrect claim:   'Full concession analysis' (only possible with 8-tile raster)")

    return computed_area, discrepancy_pct


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("geojson", help="Path to WGS84 boundary GeoJSON")
    parser.add_argument("--reported-area", type=float, required=True,
                        help="Reported concession area in km²")
    parser.add_argument("--scan-points", type=int, default=None,
                        help="Number of scan points for coverage estimate")
    args = parser.parse_args()

    sp = [{}] * args.scan_points if args.scan_points else None
    verify(args.geojson, args.reported_area, scan_points=sp)
