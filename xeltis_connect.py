import uuid
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify

connect_app = Blueprint('connect', __name__)

DEVICE_CATALOGUE = {
    "portable_xrf": {
        "device_type_id":    "portable_xrf",
        "category":          "XRF",
        "manufacturer_examples": ["Olympus Vanta", "Bruker S1 TITAN", "Thermo Fisher Niton XL3"],
        "parameters": {
            "fe_pct":   {"unit": "%",   "range": [0, 100],   "description": "Iron (Fe) concentration"},
            "cu_ppm":   {"unit": "ppm", "range": [0, 50000], "description": "Copper (Cu) concentration"},
            "zn_ppm":   {"unit": "ppm", "range": [0, 50000], "description": "Zinc (Zn) concentration"},
            "pb_ppm":   {"unit": "ppm", "range": [0, 50000], "description": "Lead (Pb) concentration"},
            "au_ppb":   {"unit": "ppb", "range": [0, 10000], "description": "Gold (Au) concentration"},
            "as_ppm":   {"unit": "ppm", "range": [0, 5000],  "description": "Arsenic (As)"},
            "live_time_s": {"unit": "s", "range": [1, 300],  "description": "Measurement live time"},
        },
        "data_format": {"type": "object", "required": ["fe_pct", "live_time_s"]},
        "preprocessing_steps": [
            "Remove surface oxidation before measurement",
            "Calibrate with certified reference material",
            "Record GPS coordinates at each point",
        ],
        "integration_notes": "Readings in fundamental parameters mode; export CSV via USB or Bluetooth.",
    },
    "vnir_spectrometer": {
        "device_type_id":    "vnir_spectrometer",
        "category":          "Spectrometer",
        "manufacturer_examples": ["ASD FieldSpec 4", "Malvern Panalytical Spectroradiometer"],
        "parameters": {
            "wavelength_start_nm": {"unit": "nm",  "range": [350, 1000],  "description": "Start wavelength"},
            "wavelength_end_nm":   {"unit": "nm",  "range": [350, 1000],  "description": "End wavelength"},
            "reflectance_pct":     {"unit": "%",   "range": [0, 100],     "description": "Mean reflectance"},
            "scan_count":          {"unit": "count","range": [1, 100],    "description": "Number of averaged scans"},
        },
        "data_format": {"type": "object", "required": ["wavelength_start_nm", "wavelength_end_nm", "reflectance_pct"]},
        "preprocessing_steps": ["White reference panel calibration", "Dark current correction"],
        "integration_notes": "Output as ASCII spectra files; resample to 1 nm intervals before ingest.",
    },
    "swir_spectrometer": {
        "device_type_id":    "swir_spectrometer",
        "category":          "Spectrometer",
        "manufacturer_examples": ["ASD FieldSpec 4 Hi-Res", "Specim IQ"],
        "parameters": {
            "wavelength_start_nm": {"unit": "nm", "range": [1000, 2500], "description": "Start wavelength"},
            "wavelength_end_nm":   {"unit": "nm", "range": [1000, 2500], "description": "End wavelength"},
            "reflectance_pct":     {"unit": "%",  "range": [0, 100],     "description": "Mean reflectance"},
            "clay_index":          {"unit": "ratio","range": [0, 1],     "description": "Clay absorption index"},
            "carbonate_index":     {"unit": "ratio","range": [0, 1],     "description": "Carbonate absorption index"},
        },
        "data_format": {"type": "object", "required": ["wavelength_start_nm", "wavelength_end_nm", "reflectance_pct"]},
        "preprocessing_steps": ["White reference panel calibration", "Atmospheric water vapour correction"],
        "integration_notes": "Critical for alteration mineralogy mapping; pairs with VNIR for full 350-2500 nm range.",
    },
    "fluxgate_magnetometer": {
        "device_type_id":    "fluxgate_magnetometer",
        "category":          "Magnetometer",
        "manufacturer_examples": ["Geometrics G-882", "Gem Systems GSMP-35", "Bartington Mag-03"],
        "parameters": {
            "total_field_nT":   {"unit": "nT",    "range": [20000, 80000], "description": "Total magnetic field intensity"},
            "gradient_nT_m":    {"unit": "nT/m",  "range": [-5000, 5000],  "description": "Vertical gradient"},
            "sample_rate_hz":   {"unit": "Hz",    "range": [1, 1000],      "description": "Sampling rate"},
            "diurnal_nT":       {"unit": "nT",    "range": [-200, 200],    "description": "Diurnal correction applied"},
        },
        "data_format": {"type": "object", "required": ["total_field_nT", "sample_rate_hz"]},
        "preprocessing_steps": [
            "IGRF subtraction",
            "Diurnal drift correction via base station",
            "Tie-line levelling",
        ],
        "integration_notes": "Traverse spacing ≤25 m for target resolution; store as XYZ + field value.",
    },
    "gravity_meter": {
        "device_type_id":    "gravity_meter",
        "category":          "Magnetometer",
        "manufacturer_examples": ["Scintrex CG-6", "LaCoste & Romberg G", "Graviton-EG"],
        "parameters": {
            "gravity_mgal":     {"unit": "mGal",  "range": [976000, 983000], "description": "Absolute gravity"},
            "bouguer_mgal":     {"unit": "mGal",  "range": [-200, 200],     "description": "Bouguer anomaly"},
            "free_air_mgal":    {"unit": "mGal",  "range": [-100, 100],     "description": "Free-air anomaly"},
            "elevation_m":      {"unit": "m",     "range": [-500, 6000],    "description": "Station elevation (orthometric)"},
        },
        "data_format": {"type": "object", "required": ["gravity_mgal", "elevation_m"]},
        "preprocessing_steps": ["Latitude correction", "Free-air correction", "Bouguer plate correction", "Terrain correction"],
        "integration_notes": "Tie to absolute gravity network; loop closures ≤0.05 mGal.",
    },
    "ip_resistivity": {
        "device_type_id":    "ip_resistivity",
        "category":          "IoT",
        "manufacturer_examples": ["IRIS Instruments Syscal Pro", "AGI SuperSting R8", "Zonge GDP-32II"],
        "parameters": {
            "resistivity_ohm_m":  {"unit": "Ohm·m", "range": [0.1, 100000], "description": "Apparent resistivity"},
            "chargeability_ms_v": {"unit": "mV/V",  "range": [0, 1000],     "description": "IP chargeability"},
            "frequency_hz":       {"unit": "Hz",    "range": [0.01, 10],    "description": "Current frequency"},
            "electrode_spacing_m":{"unit": "m",     "range": [1, 500],      "description": "Dipole spacing"},
        },
        "data_format": {"type": "object", "required": ["resistivity_ohm_m", "chargeability_ms_v", "electrode_spacing_m"]},
        "preprocessing_steps": ["Remove EM coupling effects", "Quality filter by stack deviation"],
        "integration_notes": "Output in Res2DInv format; pair with EM data for porphyry targeting.",
    },
    "ground_penetrating_radar": {
        "device_type_id":    "ground_penetrating_radar",
        "category":          "IoT",
        "manufacturer_examples": ["GSSI SIR 4000", "Mala CX", "IDS GeoRadar"],
        "parameters": {
            "frequency_mhz":     {"unit": "MHz",  "range": [25, 2600],  "description": "Antenna frequency"},
            "depth_m":           {"unit": "m",    "range": [0, 50],     "description": "Estimated penetration depth"},
            "velocity_m_ns":     {"unit": "m/ns", "range": [0.05, 0.3], "description": "EM wave velocity"},
            "scan_rate_scans_m": {"unit": "scans/m","range": [1, 100],  "description": "Trace density"},
        },
        "data_format": {"type": "object", "required": ["frequency_mhz", "depth_m"]},
        "preprocessing_steps": ["Time-zero correction", "DC dewow filter", "Gain application", "Migration"],
        "integration_notes": "Effective to ~10 m in dry sand; severely attenuated in clay-rich soils.",
    },
    "gnss_rtk": {
        "device_type_id":    "gnss_rtk",
        "category":          "GNSS",
        "manufacturer_examples": ["Trimble R12i", "Leica GS18 T", "Emlid Reach RS3"],
        "parameters": {
            "latitude_deg":    {"unit": "°",  "range": [-90, 90],    "description": "WGS84 latitude"},
            "longitude_deg":   {"unit": "°",  "range": [-180, 180],  "description": "WGS84 longitude"},
            "elevation_m":     {"unit": "m",  "range": [-500, 9000], "description": "Ellipsoidal height"},
            "hdop":            {"unit": "—",  "range": [0.5, 10],    "description": "Horizontal dilution of precision"},
            "fix_type":        {"unit": "—",  "range": [0, 4],       "description": "0=None,1=GPS,2=DGPS,4=RTK fixed"},
        },
        "data_format": {"type": "object", "required": ["latitude_deg", "longitude_deg", "elevation_m", "fix_type"]},
        "preprocessing_steps": ["Apply geoid model (EGM2008)", "Validate against control points"],
        "integration_notes": "RTK fixed gives ≤2 cm accuracy; float solution ≤0.5 m — flag accordingly.",
    },
    "drone_multispectral": {
        "device_type_id":    "drone_multispectral",
        "category":          "Drone",
        "manufacturer_examples": ["DJI Phantom 4 Multispectral", "MicaSense RedEdge-MX", "Parrot Sequoia+"],
        "parameters": {
            "gsd_cm":        {"unit": "cm/px", "range": [1, 50],  "description": "Ground sampling distance"},
            "altitude_m":    {"unit": "m",     "range": [20, 500],"description": "Flight altitude AGL"},
            "ndvi":          {"unit": "ratio", "range": [-1, 1],  "description": "NDVI band index"},
            "ndre":          {"unit": "ratio", "range": [-1, 1],  "description": "NDRE red-edge index"},
            "overlap_pct":   {"unit": "%",     "range": [60, 95], "description": "Front and side overlap"},
            "irradiance_wm2":{"unit": "W/m²",  "range": [0, 1500],"description": "Downwelling irradiance"},
        },
        "data_format": {"type": "object", "required": ["gsd_cm", "altitude_m", "ndvi"]},
        "preprocessing_steps": [
            "Radiometric calibration with panel",
            "Irradiance correction using onboard sensor",
            "Orthomosaic generation and atmospheric correction",
        ],
        "integration_notes": "Fly at consistent altitude; capture calibration panel before and after each flight.",
    },
    "drone_lidar": {
        "device_type_id":    "drone_lidar",
        "category":          "Drone",
        "manufacturer_examples": ["DJI Zenmuse L2", "Velodyne VLP-16", "Riegl miniVUX-1DL"],
        "parameters": {
            "point_density_m2":  {"unit": "pts/m²","range": [1, 1000],  "description": "Point cloud density"},
            "altitude_m":        {"unit": "m",     "range": [20, 300],  "description": "Flight altitude AGL"},
            "accuracy_cm":       {"unit": "cm",    "range": [1, 30],    "description": "Absolute accuracy"},
            "scan_angle_deg":    {"unit": "°",     "range": [15, 75],   "description": "Half scan angle"},
            "pulse_rate_khz":    {"unit": "kHz",   "range": [10, 2000], "description": "Pulse repetition frequency"},
        },
        "data_format": {"type": "object", "required": ["point_density_m2", "altitude_m", "accuracy_cm"]},
        "preprocessing_steps": [
            "IMU/GNSS trajectory processing",
            "Ground classification (CSF algorithm)",
            "DSM/DEM generation",
        ],
        "integration_notes": "Coordinate system must match project CRS; deliver LAZ 1.4 format.",
    },
    "water_sampler": {
        "device_type_id":    "water_sampler",
        "category":          "IoT",
        "manufacturer_examples": ["ISCO 6712 Portable", "Teledyne ISCO", "Peristaltic field sampler"],
        "parameters": {
            "ph":           {"unit": "pH",   "range": [0, 14],     "description": "Water pH"},
            "ec_us_cm":     {"unit": "µS/cm","range": [0, 100000], "description": "Electrical conductivity"},
            "temp_c":       {"unit": "°C",   "range": [-5, 60],    "description": "Water temperature"},
            "do_mg_l":      {"unit": "mg/L", "range": [0, 20],     "description": "Dissolved oxygen"},
            "turbidity_ntu":{"unit": "NTU",  "range": [0, 4000],   "description": "Turbidity"},
            "sample_vol_ml":{"unit": "mL",   "range": [50, 5000],  "description": "Volume collected"},
        },
        "data_format": {"type": "object", "required": ["ph", "ec_us_cm", "temp_c"]},
        "preprocessing_steps": ["Rinse container 3× with sample water", "Filter through 0.45 µm for dissolved metals"],
        "integration_notes": "Preserve acidified aliquot for ICP-MS; keep cool chain ≤4°C to lab.",
    },
    "soil_gas_sensor": {
        "device_type_id":    "soil_gas_sensor",
        "category":          "IoT",
        "manufacturer_examples": ["Sensirion SCD30", "Vaisala GM70", "GeoTech GA5000"],
        "parameters": {
            "co2_ppm":    {"unit": "ppm",  "range": [300, 50000], "description": "Carbon dioxide concentration"},
            "ch4_ppm":    {"unit": "ppm",  "range": [0, 100000],  "description": "Methane concentration"},
            "h2s_ppm":    {"unit": "ppm",  "range": [0, 500],     "description": "Hydrogen sulphide"},
            "rn_bq_m3":   {"unit": "Bq/m³","range": [0, 100000], "description": "Radon activity"},
            "depth_cm":   {"unit": "cm",   "range": [5, 200],     "description": "Probe insertion depth"},
        },
        "data_format": {"type": "object", "required": ["co2_ppm", "depth_cm"]},
        "preprocessing_steps": ["Purge probe 3× before reading", "Record ambient atmospheric baseline"],
        "integration_notes": "Radon surveys effective over uranium deposits; conduct at dawn for reproducibility.",
    },
    "borehole_logger": {
        "device_type_id":    "borehole_logger",
        "category":          "IoT",
        "manufacturer_examples": ["Mount Sopris Matrix", "Schlumberger WellStar", "ALT Gamma-Gamma"],
        "parameters": {
            "depth_m":          {"unit": "m",        "range": [0, 3000],   "description": "Logging depth"},
            "natural_gamma_api":{"unit": "API",      "range": [0, 500],    "description": "Natural gamma ray"},
            "density_g_cc":     {"unit": "g/cc",     "range": [1.5, 3.5],  "description": "Formation bulk density"},
            "resistivity_ohm_m":{"unit": "Ohm·m",   "range": [0.1, 10000],"description": "Formation resistivity"},
            "diameter_mm":      {"unit": "mm",       "range": [40, 350],   "description": "Borehole diameter"},
        },
        "data_format": {"type": "object", "required": ["depth_m", "natural_gamma_api"]},
        "preprocessing_steps": ["Caliper run before all logs", "Fluid level measurement", "Speed control ≤5 m/min"],
        "integration_notes": "Log in LAS 2.0 format; correlate with drill core lithology for calibration.",
    },
    "drill_core_scanner": {
        "device_type_id":    "drill_core_scanner",
        "category":          "Lab",
        "manufacturer_examples": ["Minalyzer CS", "Olympus TERRA", "Tescan CoreTOM"],
        "parameters": {
            "scan_resolution_mm": {"unit": "mm",   "range": [0.1, 5],   "description": "Spatial resolution"},
            "core_length_m":      {"unit": "m",    "range": [0.1, 3],   "description": "Core tray length scanned"},
            "rqd_pct":            {"unit": "%",    "range": [0, 100],   "description": "Rock quality designation"},
            "mineralogy_confidence":{"unit": "%",  "range": [0, 100],   "description": "AI mineralogy confidence"},
        },
        "data_format": {"type": "object", "required": ["scan_resolution_mm", "core_length_m"]},
        "preprocessing_steps": ["Flatten and orient core pieces", "Remove wet mud", "White balance calibration"],
        "integration_notes": "Hyperspectral output stored alongside RGB image in HDF5; flag disturbed intervals.",
    },
    "petrography_microscope": {
        "device_type_id":    "petrography_microscope",
        "category":          "Lab",
        "manufacturer_examples": ["Olympus BX53P", "Leica DM4P", "Zeiss Axio Imager"],
        "parameters": {
            "magnification":        {"unit": "×",  "range": [4, 1000],  "description": "Objective magnification"},
            "transmitted_pct":      {"unit": "%",  "range": [0, 100],   "description": "Transmitted light"},
            "reflected_pct":        {"unit": "%",  "range": [0, 100],   "description": "Reflected light"},
            "modal_abundance_pct":  {"unit": "%",  "range": [0, 100],   "description": "Modal mineralogy of target phase"},
        },
        "data_format": {"type": "object", "required": ["magnification", "modal_abundance_pct"]},
        "preprocessing_steps": ["Polish thin section to 30 µm", "Carbon coat for reflected light"],
        "integration_notes": "Point counting 300+ points per thin section for modal analysis reproducibility.",
    },
    "lab_icp_ms": {
        "device_type_id":    "lab_icp_ms",
        "category":          "Lab",
        "manufacturer_examples": ["Agilent 7900", "PerkinElmer NexION 2000", "Thermo iCAP TQ"],
        "parameters": {
            "detection_limit_ppb": {"unit": "ppb", "range": [0.001, 1],   "description": "Method detection limit"},
            "au_ppb":              {"unit": "ppb", "range": [0, 100000],  "description": "Gold concentration"},
            "pt_ppb":              {"unit": "ppb", "range": [0, 50000],   "description": "Platinum concentration"},
            "pd_ppb":              {"unit": "ppb", "range": [0, 50000],   "description": "Palladium concentration"},
            "re_ppb":              {"unit": "ppb", "range": [0, 10000],   "description": "Rhenium concentration"},
            "recovery_pct":        {"unit": "%",   "range": [80, 120],    "description": "Internal standard recovery"},
        },
        "data_format": {"type": "object", "required": ["au_ppb", "recovery_pct"]},
        "preprocessing_steps": ["Acid digestion (aqua regia or four-acid)", "Dilution to instrument range", "Blank subtraction"],
        "integration_notes": "Include OREAS CRMs every 20 samples; flag batches with recovery outside 85-115%.",
    },
    "lab_xrd": {
        "device_type_id":    "lab_xrd",
        "category":          "Lab",
        "manufacturer_examples": ["Bruker D8 Advance", "Malvern Panalytical Aeris", "Rigaku MiniFlex 600"],
        "parameters": {
            "two_theta_start_deg": {"unit": "°",  "range": [2, 10],    "description": "Start 2θ angle"},
            "two_theta_end_deg":   {"unit": "°",  "range": [60, 90],   "description": "End 2θ angle"},
            "step_size_deg":       {"unit": "°",  "range": [0.01, 0.1],"description": "Step increment"},
            "quartz_pct":          {"unit": "%",  "range": [0, 100],   "description": "Quartz modal %"},
            "feldspar_pct":        {"unit": "%",  "range": [0, 100],   "description": "Feldspar modal %"},
            "clay_pct":            {"unit": "%",  "range": [0, 100],   "description": "Total clay %"},
        },
        "data_format": {"type": "object", "required": ["two_theta_start_deg", "two_theta_end_deg"]},
        "preprocessing_steps": ["Grind to <10 µm by micronising mill", "Back-load sample holder", "Co or Cu Kα radiation selection"],
        "integration_notes": "Rietveld refinement for quantitative mineralogy; output .raw + .csv.",
    },
    "weather_station": {
        "device_type_id":    "weather_station",
        "category":          "IoT",
        "manufacturer_examples": ["Davis Vantage Pro 2", "Campbell Scientific CR300", "Vaisala WXT536"],
        "parameters": {
            "temp_c":          {"unit": "°C",   "range": [-50, 60],  "description": "Air temperature"},
            "humidity_pct":    {"unit": "%",    "range": [0, 100],   "description": "Relative humidity"},
            "pressure_hpa":    {"unit": "hPa",  "range": [800, 1100],"description": "Barometric pressure"},
            "wind_speed_m_s":  {"unit": "m/s",  "range": [0, 60],    "description": "Wind speed"},
            "wind_dir_deg":    {"unit": "°",    "range": [0, 360],   "description": "Wind direction"},
            "rainfall_mm":     {"unit": "mm",   "range": [0, 500],   "description": "Precipitation"},
        },
        "data_format": {"type": "object", "required": ["temp_c", "humidity_pct", "pressure_hpa"]},
        "preprocessing_steps": ["Aspirated radiation shield for temp", "Tipping bucket calibration"],
        "integration_notes": "Log at 5-min intervals minimum; needed for dust/radon dispersion modelling.",
    },
    "seismometer": {
        "device_type_id":    "seismometer",
        "category":          "IoT",
        "manufacturer_examples": ["Nanometrics Trillium Compact", "Sercel DSU1-508", "Geobit SL07"],
        "parameters": {
            "frequency_band_hz_lo": {"unit": "Hz",   "range": [0.001, 10],  "description": "Low corner frequency"},
            "frequency_band_hz_hi": {"unit": "Hz",   "range": [1, 500],     "description": "High corner frequency"},
            "peak_ground_vel_mm_s": {"unit": "mm/s", "range": [0, 500],     "description": "Peak ground velocity"},
            "magnitude":            {"unit": "Mw",   "range": [-2, 9],      "description": "Local magnitude estimate"},
        },
        "data_format": {"type": "object", "required": ["peak_ground_vel_mm_s", "magnitude"]},
        "preprocessing_steps": ["Remove instrument response", "Bandpass filter", "P- and S-wave picking"],
        "integration_notes": "Data in miniSEED format; timestamp accuracy requires GPS-disciplined clock.",
    },
    "gamma_ray_spectrometer": {
        "device_type_id":    "gamma_ray_spectrometer",
        "category":          "Spectrometer",
        "manufacturer_examples": ["Radiation Solutions RS-500", "Exploranium GR-320", "Georadis RSX-5"],
        "parameters": {
            "potassium_pct":  {"unit": "%",    "range": [0, 10],    "description": "Potassium (K) abundance"},
            "uranium_ppm":    {"unit": "ppm",  "range": [0, 100],   "description": "Uranium equivalent (eU)"},
            "thorium_ppm":    {"unit": "ppm",  "range": [0, 200],   "description": "Thorium equivalent (eTh)"},
            "total_count_cps":{"unit": "cps",  "range": [0, 10000], "description": "Total count rate"},
            "sample_time_s":  {"unit": "s",    "range": [1, 300],   "description": "Integration time"},
        },
        "data_format": {"type": "object", "required": ["uranium_ppm", "thorium_ppm", "potassium_pct", "sample_time_s"]},
        "preprocessing_steps": ["Background stripping (Compton scatter)", "Calibration pad measurements"],
        "integration_notes": "Height correction for airborne surveys; conduct on dry ground conditions.",
    },
    "em31": {
        "device_type_id":    "em31",
        "category":          "IoT",
        "manufacturer_examples": ["Geonics EM31-MK2", "DUALEM-21S"],
        "parameters": {
            "in_phase_ppt":        {"unit": "ppt",  "range": [-100, 100],   "description": "In-phase component"},
            "quadrature_ms_m":     {"unit": "mS/m", "range": [0, 1000],     "description": "Quadrature (conductivity)"},
            "depth_of_exploration_m":{"unit": "m",  "range": [3, 10],       "description": "Effective depth (EM31)"},
            "mode":                {"unit": "—",    "range": [0, 1],        "description": "0=vertical,1=horizontal dipole"},
        },
        "data_format": {"type": "object", "required": ["quadrature_ms_m", "mode"]},
        "preprocessing_steps": ["Zero instrument away from metal objects", "Lag correction for GPS offset"],
        "integration_notes": "Walk at constant pace; store raw + GPS in Polycorder or similar logger.",
    },
    "em38": {
        "device_type_id":    "em38",
        "category":          "IoT",
        "manufacturer_examples": ["Geonics EM38-MK2"],
        "parameters": {
            "conductivity_ms_m": {"unit": "mS/m", "range": [0, 2000], "description": "Apparent soil conductivity"},
            "in_phase_ppt":      {"unit": "ppt",  "range": [-100, 100],"description": "In-phase component"},
            "mode":              {"unit": "—",    "range": [0, 1],     "description": "0=vertical,1=horizontal"},
        },
        "data_format": {"type": "object", "required": ["conductivity_ms_m", "mode"]},
        "preprocessing_steps": ["Instrument drift check every 30 min", "Height above ground 0.15 m"],
        "integration_notes": "Shallow exploration to ~1.5 m; ideal for soil salinity and clay mapping.",
    },
    "tem_system": {
        "device_type_id":    "tem_system",
        "category":          "IoT",
        "manufacturer_examples": ["Geonics PROTEM", "Zonge NanoTEM", "SMARTem24"],
        "parameters": {
            "loop_size_m":        {"unit": "m",   "range": [10, 500],   "description": "Transmitter loop side length"},
            "current_a":          {"unit": "A",   "range": [1, 100],    "description": "Transmitter current"},
            "time_window_ms":     {"unit": "ms",  "range": [0.01, 100], "description": "Earliest TEM gate"},
            "apparent_res_ohm_m": {"unit": "Ohm·m","range": [0.1, 10000],"description": "Late-time apparent resistivity"},
        },
        "data_format": {"type": "object", "required": ["loop_size_m", "current_a", "apparent_res_ohm_m"]},
        "preprocessing_steps": ["Remove primary field contribution", "Noise stacking", "IP deconvolution if needed"],
        "integration_notes": "Effective for deep conductive targets >50 m; site must be away from cultural noise.",
    },
    "scanner_3d": {
        "device_type_id":    "scanner_3d",
        "category":          "IoT",
        "manufacturer_examples": ["Leica BLK360 G2", "Faro Focus Premium", "Trimble X7"],
        "parameters": {
            "range_m":          {"unit": "m",   "range": [0.5, 350],  "description": "Maximum range"},
            "accuracy_mm":      {"unit": "mm",  "range": [1, 10],     "description": "Single-point accuracy"},
            "scan_rate_kpts_s": {"unit": "kpts/s","range": [100, 2000],"description": "Scan rate"},
            "fov_h_deg":        {"unit": "°",   "range": [180, 360],  "description": "Horizontal field of view"},
        },
        "data_format": {"type": "object", "required": ["range_m", "accuracy_mm", "scan_rate_kpts_s"]},
        "preprocessing_steps": ["Set up retro-reflective targets", "Register scans with control points", "Noise filter and mesh"],
        "integration_notes": "Deliver .e57 and .las; compute volumetrics against previous survey for change detection.",
    },
    "ph_ec_meter": {
        "device_type_id":    "ph_ec_meter",
        "category":          "IoT",
        "manufacturer_examples": ["Hanna HI9813-6", "YSI Pro30", "Mettler Toledo Seven2Go"],
        "parameters": {
            "ph":        {"unit": "pH",   "range": [0, 14],     "description": "Solution pH"},
            "ec_us_cm":  {"unit": "µS/cm","range": [0, 100000], "description": "Electrical conductivity"},
            "tds_mg_l":  {"unit": "mg/L", "range": [0, 50000],  "description": "Total dissolved solids"},
            "temp_c":    {"unit": "°C",   "range": [0, 100],    "description": "Solution temperature"},
        },
        "data_format": {"type": "object", "required": ["ph", "ec_us_cm", "temp_c"]},
        "preprocessing_steps": ["Two-point pH calibration with pH 4 and 7 buffers", "EC calibration with KCl standard"],
        "integration_notes": "Temperature compensation automatic; re-calibrate every 8 h in field.",
    },
    "spectroradiometer": {
        "device_type_id":    "spectroradiometer",
        "category":          "Spectrometer",
        "manufacturer_examples": ["Kipp & Zonen CMP 10", "LI-COR LI-1800", "Apogee SS-110"],
        "parameters": {
            "wavelength_nm":      {"unit": "nm",    "range": [280, 4000], "description": "Measurement wavelength"},
            "irradiance_w_m2_nm": {"unit": "W/m²/nm","range": [0, 2.5],  "description": "Spectral irradiance"},
            "integration_time_ms":{"unit": "ms",    "range": [1, 60000], "description": "Detector integration time"},
        },
        "data_format": {"type": "object", "required": ["wavelength_nm", "irradiance_w_m2_nm"]},
        "preprocessing_steps": ["Cosine receptor levelling", "Dark current subtraction", "Stray light correction"],
        "integration_notes": "Used for solar irradiance ground truth; calibrate annually at NIST-traceable lab.",
    },
    "typhoon_ip_em": {
        "device_type_id":    "typhoon_ip_em",
        "category":          "Geophysics",
        "manufacturer_examples": ["IRIS Instruments Typhoon", "Syscal Pro (Iris)", "ABEM Terrameter LS 2"],
        "parameters": {
            "chargeability_ms":   {"unit": "ms",   "range": [0, 2000],    "description": "IP chargeability (Wenner/Schlumberger)"},
            "resistivity_ohm_m":  {"unit": "Ω·m",  "range": [0.01, 1e6],  "description": "Apparent resistivity"},
            "sp_mv":              {"unit": "mV",   "range": [-5000, 5000], "description": "Self-potential"},
            "freq_hz":            {"unit": "Hz",   "range": [0.0625, 32],  "description": "Transmit frequency"},
            "tx_current_a":       {"unit": "A",    "range": [0, 5],        "description": "Transmitter current"},
            "electrode_spacing_m":{"unit": "m",    "range": [1, 500],      "description": "Current electrode spacing (AB)"},
            "station_x_m":        {"unit": "m",    "range": [-100000, 100000], "description": "Station easting"},
            "station_y_m":        {"unit": "m",    "range": [-100000, 100000], "description": "Station northing"},
            "station_elev_m":     {"unit": "m",    "range": [-500, 9000],  "description": "Station elevation (m a.s.l.)"},
        },
        "data_format": {
            "type": "object",
            "required": ["chargeability_ms", "resistivity_ohm_m", "station_x_m", "station_y_m"],
        },
        "preprocessing_steps": [
            "Contact resistance check < 2 kΩ before each measurement",
            "Stack minimum 4 cycles; reject if standard deviation > 3%",
            "IP time-window: 10ms to 960ms (8 windows); avoid first 10ms",
            "Terrain correction required for slopes > 10°",
        ],
        "integration_notes": (
            "Typhoon IP/EM data submitted here is ingested into the evidence chain at E1 class. "
            "Combined with satellite anomalies (E0) it upgrades composite ECI by 0.5–1.5 points. "
            "Data format: JSON object per station per depth. "
            "Line geometry must be provided in project CRS (default WGS84)."
        ),
    },
    "ground_em_vtem": {
        "device_type_id":    "ground_em_vtem",
        "category":          "Geophysics",
        "manufacturer_examples": ["Geotech VTEM", "CGG HeliTEM", "Aeroquest AeroTEM"],
        "parameters": {
            "z_component_pv":  {"unit": "pV/(A·m⁴)", "range": [-1e8, 1e8], "description": "dB/dt Z component"},
            "x_component_pv":  {"unit": "pV/(A·m⁴)", "range": [-1e8, 1e8], "description": "dB/dt X component"},
            "time_channel_ms": {"unit": "ms",          "range": [0.1, 60],  "description": "Time channel centre"},
            "line_id":         {"unit": "str",          "range": [0, 1e9],   "description": "Flight/ground line identifier"},
            "station_x_m":     {"unit": "m",    "range": [-100000, 100000], "description": "Station easting"},
            "station_y_m":     {"unit": "m",    "range": [-100000, 100000], "description": "Station northing"},
        },
        "data_format": {"type": "object", "required": ["z_component_pv", "time_channel_ms", "station_x_m", "station_y_m"]},
        "preprocessing_steps": [
            "Bird height correction applied",
            "Lag correction for GPS/sensor offset",
            "Noise floor: reject channels with signal < 3× noise",
        ],
        "integration_notes": "VTEM/TEM data provides direct conductor detection for sulphide and graphite targets. Upload as JSON array of station records.",
    },
}

_readings = {}  # device_id -> list of reading records


def _in_range(value, range_pair):
    lo, hi = range_pair
    try:
        v = float(value)
        return lo <= v <= hi
    except (TypeError, ValueError):
        return False


def _quality_score(device_spec, readings_dict):
    params = device_spec.get('parameters', {})
    if not params:
        return 100, []

    expected_count = len(params)
    present_count = sum(1 for k in params if k in readings_dict)
    completeness = (present_count / expected_count) * 60 if expected_count else 60

    range_pass = 0
    range_total = 0
    validation_errors = []

    for param_name, meta in params.items():
        if param_name not in readings_dict:
            continue
        range_total += 1
        val = readings_dict[param_name]
        if _in_range(val, meta['range']):
            range_pass += 1
        else:
            lo, hi = meta['range']
            validation_errors.append(
                f"{param_name}={val} outside declared range [{lo}, {hi}] {meta['unit']}"
            )

    range_score = (range_pass / range_total) * 40 if range_total else 40
    score = round(completeness + range_score)
    return min(100, max(0, score)), validation_errors


@connect_app.route('/api/connect/devices', methods=['GET'])
def list_devices():
    category_filter = request.args.get('category', '').strip()
    result = []
    for entry in DEVICE_CATALOGUE.values():
        if category_filter and entry['category'].lower() != category_filter.lower():
            continue
        result.append(entry)
    return jsonify({"count": len(result), "devices": result})


@connect_app.route('/api/connect/devices/<device_type_id>', methods=['GET'])
def get_device(device_type_id):
    spec = DEVICE_CATALOGUE.get(device_type_id)
    if not spec:
        return jsonify({"error": f"Device type '{device_type_id}' not found"}), 404
    return jsonify(spec)


@connect_app.route('/api/connect/submit', methods=['POST'])
def submit_reading():
    body = request.get_json(silent=True) or {}
    device_type_id = (body.get('device_type_id') or '').strip()
    device_id      = (body.get('device_id')      or '').strip()
    project_id     = (body.get('project_id')     or '').strip()
    location       = body.get('location') or {}
    timestamp      = body.get('timestamp') or datetime.now(timezone.utc).isoformat()
    readings_dict  = body.get('readings') or {}

    if not device_type_id:
        return jsonify({"error": "device_type_id is required"}), 400
    if not device_id:
        return jsonify({"error": "device_id is required"}), 400
    if not project_id:
        return jsonify({"error": "project_id is required"}), 400

    spec = DEVICE_CATALOGUE.get(device_type_id)
    if not spec:
        return jsonify({"error": f"Unknown device_type_id: {device_type_id}"}), 400

    score, errors = _quality_score(spec, readings_dict)

    reading_id = str(uuid.uuid4())
    record = {
        "reading_id":        reading_id,
        "device_type_id":    device_type_id,
        "device_id":         device_id,
        "project_id":        project_id,
        "location":          location,
        "timestamp":         timestamp,
        "readings":          readings_dict,
        "data_quality_score": score,
        "validation_errors": errors,
        "submitted_at":      datetime.now(timezone.utc).isoformat(),
    }

    _readings.setdefault(device_id, []).append(record)

    return jsonify({
        "reading_id":         reading_id,
        "data_quality_score": score,
        "validation_errors":  errors,
    }), 201


@connect_app.route('/api/connect/readings/<project_id>', methods=['GET'])
def get_readings(project_id):
    result = []
    for device_readings in _readings.values():
        for r in device_readings:
            if r.get('project_id') == project_id:
                result.append(r)
    result.sort(key=lambda x: x.get('submitted_at', ''))
    return jsonify({"project_id": project_id, "count": len(result), "readings": result})


@connect_app.route('/api/connect/stats/<project_id>', methods=['GET'])
def get_stats(project_id):
    from collections import defaultdict
    agg = defaultdict(lambda: {"count": 0, "total_quality": 0})

    for device_readings in _readings.values():
        for r in device_readings:
            if r.get('project_id') != project_id:
                continue
            dt = r.get('device_type_id', 'unknown')
            agg[dt]["count"] += 1
            agg[dt]["total_quality"] += r.get('data_quality_score', 0)

    stats = {}
    for dt, data in agg.items():
        c = data["count"]
        stats[dt] = {
            "reading_count":      c,
            "avg_quality_score":  round(data["total_quality"] / c, 1) if c else 0,
        }

    return jsonify({"project_id": project_id, "stats": stats})
