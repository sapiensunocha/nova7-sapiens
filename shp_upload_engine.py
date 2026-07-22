import struct
import zipfile
import tempfile
import os
import math
from flask import Flask, request, jsonify

app = Flask(__name__)


def _compute_centroid(ring):
    n = len(ring)
    if n == 0:
        return 0.0, 0.0
    return sum(p[0] for p in ring) / n, sum(p[1] for p in ring) / n


def _compute_area_sqkm(ring):
    """Shoelace formula → approximate km² (accurate for small polygons)."""
    n = len(ring)
    if n < 3:
        return 0.0
    area = 0.0
    for i in range(n):
        j = (i + 1) % n
        area += ring[i][0] * ring[j][1]
        area -= ring[j][0] * ring[i][1]
    area = abs(area) / 2.0
    avg_lat = sum(p[1] for p in ring) / n
    km_per_lat = 111.2
    km_per_lng = 111.2 * math.cos(math.radians(avg_lat))
    return round(area * km_per_lat * km_per_lng, 2)


def _read_dbf(path):
    records = []
    try:
        with open(path, 'rb') as f:
            f.read(4)
            num_records = struct.unpack('<I', f.read(4))[0]
            header_size = struct.unpack('<H', f.read(2))[0]
            record_size = struct.unpack('<H', f.read(2))[0]
            f.read(20)
            fields = []
            while True:
                raw = f.read(32)
                if not raw or raw[0] == 0x0D:
                    break
                name = raw[:11].replace(b'\x00', b'').decode('utf-8', errors='ignore').strip()
                ftype = chr(raw[11])
                length = raw[16]
                fields.append((name, ftype, length))
            f.seek(header_size)
            for _ in range(num_records):
                rec_raw = f.read(record_size)
                if not rec_raw:
                    break
                rec = {}
                offset = 1
                for fname, ftype, flen in fields:
                    val = rec_raw[offset:offset + flen].decode('utf-8', errors='ignore').strip()
                    if val:
                        rec[fname] = val
                    offset += flen
                records.append(rec)
    except Exception:
        pass
    return records


def _parse_shp(shp_path, dbf_path=None):
    features = []
    dbf_data = _read_dbf(dbf_path) if dbf_path and os.path.exists(dbf_path) else []

    with open(shp_path, 'rb') as f:
        # File header (100 bytes)
        f.read(24)
        file_length = struct.unpack('>I', f.read(4))[0] * 2
        f.read(4)
        f.read(4)   # shape type (header level)
        f.read(64)  # bounding box + z + m ranges

        record_idx = 0
        while f.tell() < file_length:
            try:
                struct.unpack('>I', f.read(4))[0]  # record number
                content_len = struct.unpack('>I', f.read(4))[0] * 2
            except struct.error:
                break

            content_start = f.tell()

            try:
                rec_shape_type = struct.unpack('<I', f.read(4))[0]
            except struct.error:
                break

            if rec_shape_type == 5:  # Polygon
                xmin, ymin, xmax, ymax = struct.unpack('<4d', f.read(32))
                num_parts = struct.unpack('<I', f.read(4))[0]
                num_points = struct.unpack('<I', f.read(4))[0]

                parts = [struct.unpack('<I', f.read(4))[0] for _ in range(num_parts)]

                points = []
                for _ in range(num_points):
                    x, y = struct.unpack('<2d', f.read(16))
                    points.append([x, y])  # [lng, lat]

                rings = []
                for i, start in enumerate(parts):
                    end = parts[i + 1] if i + 1 < len(parts) else num_points
                    rings.append(points[start:end])

                outer = rings[0] if rings else []
                if outer:
                    clng, clat = _compute_centroid(outer)
                    area_sqkm = _compute_area_sqkm(outer)

                    # Leaflet wants [[lat, lng], ...]
                    latlngs = [[p[1], p[0]] for p in outer]
                    all_rings = [[[p[1], p[0]] for p in ring] for ring in rings]

                    attrs = dbf_data[record_idx] if record_idx < len(dbf_data) else {}
                    raw_name = (
                        attrs.get('Name') or attrs.get('NAME') or attrs.get('name') or
                        attrs.get('SITE_NAME') or attrs.get('Id') or ''
                    ).strip().lstrip('0').strip()
                    feat_name = raw_name or f'Area {record_idx + 1}'

                    features.append({
                        'feature_id': record_idx,
                        'name': feat_name,
                        'centroid_lat': round(clat, 6),
                        'centroid_lng': round(clng, 6),
                        'area_sqkm': area_sqkm,
                        'bbox': [round(xmin, 6), round(ymin, 6), round(xmax, 6), round(ymax, 6)],
                        'latlngs': latlngs,
                        'all_rings': all_rings,
                        'attributes': attrs,
                    })

            f.seek(content_start + content_len)
            record_idx += 1

    return features


@app.route('/api/upload_shapefile', methods=['POST', 'OPTIONS'])
def upload_shapefile():
    if request.method == 'OPTIONS':
        return '', 200

    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400

    uploaded = request.files['file']
    mineral = request.form.get('mineral', 'gold')

    if not uploaded.filename.lower().endswith('.zip'):
        return jsonify({'error': 'Upload a .zip file containing the shapefile components'}), 400

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            zip_path = os.path.join(tmpdir, 'upload.zip')
            uploaded.save(zip_path)

            with zipfile.ZipFile(zip_path, 'r') as zf:
                zf.extractall(tmpdir)

            # Find the first .shp that isn't a macOS metadata file
            shp_file = None
            for root, _dirs, files in os.walk(tmpdir):
                for fname in sorted(files):
                    if fname.endswith('.shp') and not fname.startswith('._'):
                        shp_file = os.path.join(root, fname)
                        break
                if shp_file:
                    break

            if not shp_file:
                return jsonify({'error': 'No .shp file found inside the ZIP'}), 400

            dbf_file = shp_file.replace('.shp', '.dbf')
            prj_file = shp_file.replace('.shp', '.prj')

            crs = 'WGS84 / EPSG:4326'
            if os.path.exists(prj_file):
                with open(prj_file, 'r', errors='ignore') as pf:
                    raw_prj = pf.read()
                if 'UTM' in raw_prj and 'WGS_1984' not in raw_prj:
                    crs = 'UTM (conversion needed)'

            features = _parse_shp(shp_file, dbf_file)

            if not features:
                return jsonify({'error': 'No polygon features found in shapefile'}), 400

            # Derive concession name from filename
            base = os.path.basename(shp_file).replace('.shp', '').replace('_', ' ')

            # Overall bbox
            all_lats = [ll[0] for f in features for ll in f['latlngs']]
            all_lngs = [ll[1] for f in features for ll in f['latlngs']]
            overall_bbox = [
                round(min(all_lngs), 6), round(min(all_lats), 6),
                round(max(all_lngs), 6), round(max(all_lats), 6),
            ]
            total_area = round(sum(f['area_sqkm'] for f in features), 2)

            return jsonify({
                'name': base,
                'crs': crs,
                'mineral': mineral,
                'total_features': len(features),
                'total_area_sqkm': total_area,
                'overall_bbox': overall_bbox,
                'features': features,
            })

    except zipfile.BadZipFile:
        return jsonify({'error': 'Invalid or corrupted ZIP file'}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500
