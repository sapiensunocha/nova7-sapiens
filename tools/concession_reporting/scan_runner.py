"""
Grid scan runner — reusable tool for dense-grid gold scans via /api/analyze.
Reads a list of {lat, lng} points, calls the backend, writes results JSON.

Usage:
    python scan_runner.py --points grid_points.json --out results.json
    or configure SCAN_POINTS directly in this file.
"""
import subprocess, json, time, sys, argparse

BACKEND = "https://nova7-backend-382117221028.us-central1.run.app"
EMAIL = "sapiens@xeltis.org"  # admin bypass email

# Example grid points — replace with actual concession grid
EXAMPLE_POINTS = [
    # {"lat": -13.621878, "lng": 34.935544, "name": "centroid"},
    # Add your scan points here, or pass via --points
]


def run_scans(points, out_path, delay=1.5, timeout=90):
    results = {}
    for i, pt in enumerate(points):
        lat, lng = pt['lat'], pt['lng']
        name = pt.get('name', f'grid_{i:02d}')
        payload = {"lat": lat, "lng": lng, "target_mineral": "gold", "email": EMAIL}
        cmd = ["curl", "-s", "-X", "POST", f"{BACKEND}/api/analyze",
               "-H", "Content-Type: application/json",
               "-d", json.dumps(payload), "--max-time", str(timeout)]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 10)
            if r.stdout.strip():
                d = json.loads(r.stdout)
                a = d.get("analysis", {})
                ind = a.get("Indicators", {})
                conf = a.get("Confidence", "?")
                ml = a.get("ML_Prospectivity_Score", "?")
                iron = ind.get("Iron", "?")
                results[f"{lat},{lng}"] = {"name": name, "lat": lat, "lng": lng,
                                           "data": d, "ok": "analysis" in d}
                iron_s = f"{iron:.3f}" if isinstance(iron, float) else str(iron)
                print(f"[{i:02d}] {name:15s} lat={lat} lng={lng} conf={conf}% ml={ml} iron={iron_s}")
            else:
                print(f"[{i:02d}] {name:15s} EMPTY RESPONSE")
                results[f"{lat},{lng}"] = {"name": name, "lat": lat, "lng": lng, "ok": False}
        except Exception as e:
            print(f"[{i:02d}] {name:15s} ERROR: {e}")
            results[f"{lat},{lng}"] = {"name": name, "lat": lat, "lng": lng, "ok": False, "error": str(e)}
        time.sleep(delay)

    with open(out_path, 'w') as f:
        json.dump(results, f, indent=2)
    ok = sum(1 for v in results.values() if v.get('ok'))
    print(f"\nComplete: {len(results)} scans | Successful: {ok} | Failed: {len(results)-ok}")
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Xeltis grid scan runner")
    parser.add_argument("--points", help="JSON file with [{lat, lng, name}, ...] list")
    parser.add_argument("--out", default="/tmp/scan_results.json", help="Output JSON path")
    parser.add_argument("--delay", type=float, default=1.5, help="Seconds between scans")
    args = parser.parse_args()

    if args.points:
        with open(args.points) as f:
            points = json.load(f)
    else:
        if not EXAMPLE_POINTS:
            print("ERROR: Provide --points file or populate EXAMPLE_POINTS in this script")
            sys.exit(1)
        points = EXAMPLE_POINTS

    run_scans(points, args.out, delay=args.delay)
