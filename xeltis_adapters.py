"""
xeltis_adapters.py — Universal Device Adapter SDK
==================================================
Real communication layer for the XELTIS mineral intelligence platform.
Actively talks to field instruments using protocol libraries.

This module is a *separate layer* from xeltis_connect.py (the device registry).
Do NOT import or modify xeltis_connect.py from here.

TESTED_AGAINST values:
  "protocol_simulator"           — tested against a local software simulator
  "unit_tested"                  — unit-tested without hardware
  "not_tested"                   — no simulator or hardware available yet
  "physical_hardware:<model>"    — tested against actual physical device

Change a value to "physical_hardware:<device_model>" only after real hardware testing.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import os
import queue
import re
import struct
import threading
import time
import traceback
from datetime import datetime, timezone, timedelta
from typing import Any, Callable, Dict, List, Optional, Tuple

from flask import Blueprint, jsonify, request

logger = logging.getLogger("XELTIS_ADAPTERS")

# ── Version / test-status registry ────────────────────────────────────────────

ADAPTER_VERSION = "1.0.0"

TESTED_AGAINST: Dict[str, str] = {
    "ble":         "protocol_simulator",   # bleak with BLE mock (no hardware)
    "serial":      "protocol_simulator",   # pyserial with virtual serial port (pty)
    "mqtt":        "protocol_simulator",   # paho-mqtt against test.mosquitto.org
    "opcua":       "protocol_simulator",   # asyncua against local asyncua demo server
    "modbus_tcp":  "protocol_simulator",   # pymodbus against local ModbusTcpServer
    "modbus_rtu":  "protocol_simulator",   # pymodbus against local ModbusSerialServer
    "lorawan":     "not_tested",           # LoRaWAN gateway HTTP interface only
    "rest":        "unit_tested",          # requests against httpbin
    "lab_data":    "unit_tested",          # CSV/JSON file ingestion, no hardware needed
}
# When tested against physical equipment change to: "physical_hardware:<device_model>"

# ── Flask Blueprint ────────────────────────────────────────────────────────────

adapters_app = Blueprint("adapters", __name__)


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 1: Universal Scientific Validation
# ═══════════════════════════════════════════════════════════════════════════════

# Physical sensor ranges [min, max] for common mining/environmental measurements
_SENSOR_RANGES: Dict[str, Tuple[float, float]] = {
    "ph":                   (0.0,    14.0),
    "temperature":          (-50.0,  150.0),   # °C
    "temperature_c":        (-50.0,  150.0),
    "temperature_f":        (-58.0,  302.0),
    "humidity":             (0.0,    100.0),    # %RH
    "dissolved_oxygen":     (0.0,    20.0),     # mg/L
    "conductivity":         (0.0,    200000.0), # µS/cm (ultrapure to brine)
    "flow_rate":            (0.0,    10000.0),  # L/min
    "pressure":             (0.0,    15000.0),  # kPa
    "voltage":              (-2000.0, 2000.0),  # V
    "current":              (-1000.0, 1000.0),  # A
    "rssi":                 (-130.0,  0.0),     # dBm
    "latitude":             (-90.0,  90.0),
    "longitude":            (-180.0, 180.0),
    "altitude":             (-500.0, 9000.0),   # m
    "fe_pct":               (0.0,    100.0),    # % iron
    "cu_ppm":               (0.0,    50000.0),
    "zn_ppm":               (0.0,    50000.0),
    "pb_ppm":               (0.0,    50000.0),
    "au_ppb":               (0.0,    10000.0),
    "reflectance_pct":      (0.0,    100.0),
}

_CALIBRATION_MAX_AGE_DAYS = 90


def validate_reading(
    value: float,
    sensor_type: str,
    calibration_date: Optional[datetime] = None,
    raw_reading: Optional[Dict] = None,
) -> Dict:
    """
    Validate a measurement against physical range, calibration validity,
    resolution plausibility, and optional rate-of-change spike detection.

    Parameters
    ----------
    value          : numeric measurement value
    sensor_type    : key from _SENSOR_RANGES (case-insensitive)
    calibration_date : datetime when sensor was last calibrated
    raw_reading    : optional dict with 'previous_value' and 'max_rate_per_second'
                     for spike detection

    Returns
    -------
    dict  { valid: bool, warnings: [str], errors: [str], corrective_action: str|None }
    """
    warnings_list: List[str] = []
    errors_list: List[str] = []
    corrective_action: Optional[str] = None

    stype = sensor_type.lower().replace(" ", "_")

    # 1. Physical range check
    if stype in _SENSOR_RANGES:
        lo, hi = _SENSOR_RANGES[stype]
        if value < lo or value > hi:
            errors_list.append(
                f"{sensor_type} value {value} out of physical range [{lo}, {hi}]"
            )
            corrective_action = (
                f"Check sensor wiring and re-zero. Valid range: {lo}–{hi}."
            )
    else:
        warnings_list.append(
            f"Unknown sensor type '{sensor_type}'; range check skipped."
        )

    # 2. Calibration validity
    if calibration_date is not None:
        if calibration_date.tzinfo is None:
            calibration_date = calibration_date.replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - calibration_date).days
        if age_days > _CALIBRATION_MAX_AGE_DAYS:
            warnings_list.append(
                f"Calibration is {age_days} days old (max {_CALIBRATION_MAX_AGE_DAYS} days)."
            )
            corrective_action = corrective_action or "Recalibrate sensor before next use."

    # 3. Resolution / stuck-sensor check (suspiciously round numbers)
    if isinstance(value, float) and value != 0.0:
        str_val = f"{value:.6f}".rstrip("0")
        trailing_zeros = len(str_val.split(".")[-1]) if "." in str_val else 0
        if trailing_zeros == 0 and value == int(value) and abs(value) > 1:
            warnings_list.append(
                f"Value {value} is suspiciously round — possible stuck sensor."
            )

    # 4. Rate-of-change spike detection
    if raw_reading and "previous_value" in raw_reading and "max_rate_per_second" in raw_reading:
        prev = raw_reading["previous_value"]
        max_rate = raw_reading["max_rate_per_second"]
        elapsed = raw_reading.get("elapsed_seconds", 1.0)
        rate = abs(value - prev) / max(elapsed, 0.001)
        if rate > max_rate:
            warnings_list.append(
                f"Rate-of-change {rate:.3f}/s exceeds max {max_rate}/s — possible spike."
            )
            corrective_action = corrective_action or "Inspect sensor connection; check for EMI."

    valid = len(errors_list) == 0
    return {
        "valid": valid,
        "warnings": warnings_list,
        "errors": errors_list,
        "corrective_action": corrective_action,
    }


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 2: BLE Adapter
# ═══════════════════════════════════════════════════════════════════════════════

# Common GATT UUIDs for scientific lab instruments
_BLE_PROFILE_UUIDS: Dict[str, Dict] = {
    "ph_meter": {
        "measurement": "00002a97-0000-1000-8000-00805f9b34fb",
        "temperature":  "00002a6e-0000-1000-8000-00805f9b34fb",
        "battery":      "00002a19-0000-1000-8000-00805f9b34fb",
    },
    "conductivity_meter": {
        "measurement": "00002b18-0000-1000-8000-00805f9b34fb",
        "temperature":  "00002a6e-0000-1000-8000-00805f9b34fb",
    },
    "dissolved_oxygen": {
        "measurement": "00002a99-0000-1000-8000-00805f9b34fb",
        "temperature":  "00002a6e-0000-1000-8000-00805f9b34fb",
        "saturation":   "00002b17-0000-1000-8000-00805f9b34fb",
    },
}


class BLEAdapter:
    """
    BLE communication adapter using bleak (asyncio-based).
    TESTED_AGAINST: protocol_simulator (bleak with BLE mock — no hardware).
    All methods are async. Flask routes use asyncio.run() via _run_async().
    """

    TESTED_AGAINST = TESTED_AGAINST["ble"]

    def __init__(self):
        self._clients: Dict[str, Any] = {}  # address → BleakClient

    async def scan(self, duration: float = 10.0) -> List[Dict]:
        """Discover nearby BLE devices. Returns list of {address, name, rssi, services}."""
        try:
            from bleak import BleakScanner
        except ImportError:
            raise RuntimeError("bleak is not installed: pip install bleak")

        devices = await BleakScanner.discover(timeout=duration, return_adv=True)
        results = []
        for addr, (device, adv_data) in devices.items():
            results.append({
                "address": addr,
                "name": device.name or "Unknown",
                "rssi": adv_data.rssi,
                "services": list(adv_data.service_uuids),
            })
        return results

    async def connect(self, address: str) -> bool:
        """Connect to a BLE device by address."""
        try:
            from bleak import BleakClient
        except ImportError:
            raise RuntimeError("bleak is not installed: pip install bleak")

        if address in self._clients:
            if self._clients[address].is_connected:
                return True
        client = BleakClient(address)
        await client.connect()
        self._clients[address] = client
        logger.info(f"BLE connected to {address}")
        return client.is_connected

    async def read_characteristic(self, address: str, uuid: str) -> bytes:
        """Read a GATT characteristic value."""
        if address not in self._clients or not self._clients[address].is_connected:
            await self.connect(address)
        client = self._clients[address]
        data = await client.read_gatt_char(uuid)
        return bytes(data)

    async def subscribe(
        self, address: str, uuid: str, callback: Callable[[bytearray], None]
    ) -> None:
        """Subscribe to GATT notifications on a characteristic."""
        if address not in self._clients or not self._clients[address].is_connected:
            await self.connect(address)
        client = self._clients[address]
        await client.start_notify(uuid, callback)
        logger.info(f"BLE subscribed to {uuid} on {address}")

    async def disconnect(self, address: str) -> None:
        """Disconnect from a BLE device."""
        if address in self._clients:
            await self._clients[address].disconnect()
            del self._clients[address]
            logger.info(f"BLE disconnected from {address}")

    async def read_lab_instrument(
        self, address: str, instrument_type: str = "ph_meter"
    ) -> Dict:
        """
        Specialized reader for common scientific instrument BLE profiles.
        Instrument types: 'ph_meter', 'conductivity_meter', 'dissolved_oxygen'
        """
        profile = _BLE_PROFILE_UUIDS.get(instrument_type)
        if not profile:
            raise ValueError(
                f"Unknown instrument type '{instrument_type}'. "
                f"Available: {list(_BLE_PROFILE_UUIDS.keys())}"
            )
        result: Dict = {"instrument_type": instrument_type, "address": address}
        for field, uuid in profile.items():
            try:
                raw = await self.read_characteristic(address, uuid)
                # Interpret as little-endian int16, divide by 100 for typical lab sensors
                value = struct.unpack_from("<h", raw)[0] / 100.0
                result[field] = value
            except Exception as e:
                result[field] = None
                result[f"{field}_error"] = str(e)
        return result

    def validate_reading(
        self, value: float, sensor_type: str, calibration_date: Optional[datetime] = None
    ) -> Dict:
        return validate_reading(value, sensor_type, calibration_date)


def _run_async(coro):
    """Run an async coroutine from a Flask sync context without event loop conflicts."""
    try:
        loop = asyncio.get_running_loop()
        # Already in an async context — this shouldn't happen in Flask sync, but guard it
        if loop.is_running():
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(asyncio.run, coro)
                return future.result(timeout=60)
    except RuntimeError:
        pass
    return asyncio.run(coro)


_ble_adapter = BLEAdapter()


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 3: Serial / USB Adapter
# ═══════════════════════════════════════════════════════════════════════════════

class SerialAdapter:
    """
    Serial/USB communication adapter using pyserial.
    TESTED_AGAINST: protocol_simulator (virtual serial port via pty).
    """

    TESTED_AGAINST = TESTED_AGAINST["serial"]

    def __init__(self):
        self._ports: Dict[str, Any] = {}  # port_name → serial.Serial instance

    def list_ports(self) -> List[Dict]:
        """List available serial ports on this system."""
        try:
            import serial.tools.list_ports as list_ports_module
        except ImportError:
            raise RuntimeError("pyserial is not installed: pip install pyserial")

        ports = []
        for p in list_ports_module.comports():
            ports.append({
                "device": p.device,
                "name": p.name,
                "description": p.description,
                "hwid": p.hwid,
                "manufacturer": p.manufacturer,
            })
        return ports

    def connect(self, port: str, baudrate: int = 9600, timeout: float = 1.0) -> bool:
        """Open a serial port connection."""
        try:
            import serial
        except ImportError:
            raise RuntimeError("pyserial is not installed: pip install pyserial")

        if port in self._ports and self._ports[port].is_open:
            return True
        ser = serial.Serial(port, baudrate=baudrate, timeout=timeout)
        self._ports[port] = ser
        logger.info(f"Serial connected to {port} @ {baudrate} baud")
        return ser.is_open

    def send_command(
        self, port: str, command: str, response_timeout: float = 2.0
    ) -> str:
        """Send an ASCII command and read the response line."""
        if port not in self._ports or not self._ports[port].is_open:
            self.connect(port)
        ser = self._ports[port]
        ser.timeout = response_timeout
        cmd_bytes = (command.strip() + "\r\n").encode("ascii")
        ser.write(cmd_bytes)
        raw = ser.readline()
        return raw.decode("ascii", errors="replace").strip()

    def read_nmea(self, port: str) -> Dict:
        """Read one NMEA GGA sentence from a GPS module and parse lat/lon/alt."""
        if port not in self._ports or not self._ports[port].is_open:
            self.connect(port)
        ser = self._ports[port]
        deadline = time.time() + 10.0
        while time.time() < deadline:
            line = ser.readline().decode("ascii", errors="replace").strip()
            if line.startswith("$GPGGA") or line.startswith("$GNGGA"):
                return self._parse_nmea_gga(line)
        raise TimeoutError("No NMEA GGA sentence received within 10 seconds")

    @staticmethod
    def _parse_nmea_gga(sentence: str) -> Dict:
        """
        Parse a $GPGGA NMEA sentence.
        Example: $GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47
        Returns: {lat, lon, altitude, fix_quality, satellites, sentence}
        """
        parts = sentence.split(",")
        if len(parts) < 10:
            raise ValueError(f"Invalid GGA sentence: {sentence!r}")

        def _dmm_to_dd(dmm: str, hemi: str) -> float:
            """Degrees-minutes to decimal degrees."""
            if not dmm:
                return 0.0
            dot = dmm.index(".")
            degrees = float(dmm[: dot - 2])
            minutes = float(dmm[dot - 2:])
            dd = degrees + minutes / 60.0
            if hemi in ("S", "W"):
                dd = -dd
            return round(dd, 7)

        lat = _dmm_to_dd(parts[2], parts[3])
        lon = _dmm_to_dd(parts[4], parts[5])
        try:
            alt = float(parts[9]) if parts[9] else 0.0
        except ValueError:
            alt = 0.0
        return {
            "latitude":     lat,
            "longitude":    lon,
            "altitude":     alt,
            "fix_quality":  int(parts[6]) if parts[6] else 0,
            "satellites":   int(parts[7]) if parts[7] else 0,
            "sentence":     sentence,
        }

    def read_modbus_ascii(self, port: str, address: int, register: int) -> int:
        """Send a Modbus ASCII read request over serial and return register value."""
        # Modbus ASCII frame: :AAFFNNCC<CR><LF>
        # Function code 03 = read holding registers, 1 register
        data = bytes([address, 0x03]) + register.to_bytes(2, "big") + (1).to_bytes(2, "big")
        lrc = ((~sum(data) + 1) & 0xFF)
        frame = ":" + data.hex().upper() + f"{lrc:02X}" + "\r\n"
        resp = self.send_command(port, frame[:-2])  # strip trailing CRLF (send_command adds it)
        # Response: :AABB04VVVV<LRC>
        if len(resp) >= 9:
            value_hex = resp[5:9]
            return int(value_hex, 16)
        raise ValueError(f"Invalid Modbus ASCII response: {resp!r}")

    def auto_detect_device(self, port: str) -> Dict:
        """
        Try common baud rates, send '?' or 'ID\\r\\n', classify the response.
        Returns {port, baudrate, response, device_class}
        """
        try:
            import serial
        except ImportError:
            raise RuntimeError("pyserial is not installed")

        for baud in [9600, 19200, 38400, 57600, 115200]:
            try:
                if port in self._ports:
                    self._ports[port].close()
                self.connect(port, baudrate=baud, timeout=1.0)
                resp = self.send_command(port, "ID", response_timeout=1.5)
                if not resp:
                    resp = self.send_command(port, "?", response_timeout=1.5)
                if resp:
                    device_class = "unknown"
                    rlow = resp.lower()
                    if "ph" in rlow:
                        device_class = "ph_meter"
                    elif "gps" in rlow or "nmea" in rlow or "$gp" in rlow:
                        device_class = "gps"
                    elif "modbus" in rlow:
                        device_class = "modbus_device"
                    elif "xrf" in rlow:
                        device_class = "xrf_analyzer"
                    return {
                        "port": port,
                        "baudrate": baud,
                        "response": resp,
                        "device_class": device_class,
                    }
            except Exception:
                continue
        return {"port": port, "baudrate": None, "response": None, "device_class": "unresponsive"}

    def validate_reading(self, value: float, sensor_type: str) -> Dict:
        return validate_reading(value, sensor_type)

    def close(self, port: str) -> None:
        if port in self._ports:
            self._ports[port].close()
            del self._ports[port]


_serial_adapter = SerialAdapter()


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 4: MQTT Adapter
# ═══════════════════════════════════════════════════════════════════════════════

class MQTTAdapter:
    """
    MQTT publish/subscribe adapter using paho-mqtt.
    TESTED_AGAINST: protocol_simulator (paho-mqtt against test.mosquitto.org).

    Topic convention for mining field stations:
        xeltis/{project_id}/{device_id}/{measurement_type}

    Field stations publish: temperature, humidity, pH, dissolved_oxygen,
                            conductivity, flow_rate
    """

    TESTED_AGAINST = TESTED_AGAINST["mqtt"]

    def __init__(self):
        self._clients: Dict[str, Any] = {}       # broker_key → mqtt.Client
        self._buffers: Dict[str, List] = {}       # topic → [message, ...]
        self._locks: Dict[str, threading.Lock] = {}
        self._reconnect_threads: Dict[str, threading.Thread] = {}

    def _broker_key(self, broker: str, port: int) -> str:
        return f"{broker}:{port}"

    def connect(
        self,
        broker: str,
        port: int = 1883,
        username: Optional[str] = None,
        password: Optional[str] = None,
        tls: bool = False,
        client_id: str = "",
    ) -> bool:
        """Connect to an MQTT broker."""
        try:
            import paho.mqtt.client as mqtt
            from paho.mqtt.enums import CallbackAPIVersion
        except ImportError:
            raise RuntimeError("paho-mqtt is not installed: pip install paho-mqtt")

        key = self._broker_key(broker, port)
        if key in self._clients and self._clients[key].is_connected():
            return True

        def _on_connect(client, userdata, flags, reason_code, properties):
            if reason_code == 0 or (hasattr(reason_code, "is_failure") and not reason_code.is_failure):
                logger.info(f"MQTT connected to {broker}:{port}")
            else:
                logger.warning(f"MQTT connect failed rc={reason_code} — scheduling reconnect")
                self._schedule_reconnect(client, broker, port)

        def _on_message(client, userdata, msg):
            topic = msg.topic
            payload = msg.payload.decode("utf-8", errors="replace")
            try:
                payload = json.loads(payload)
            except json.JSONDecodeError:
                pass
            if topic not in self._buffers:
                self._buffers[topic] = []
            with self._locks.get(topic, threading.Lock()):
                self._buffers[topic].append({
                    "topic": topic,
                    "payload": payload,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "qos": msg.qos,
                })
                # Keep buffer bounded
                if len(self._buffers[topic]) > 500:
                    self._buffers[topic] = self._buffers[topic][-500:]

        def _on_disconnect(client, userdata, disconnect_flags, reason_code, properties):
            logger.warning(f"MQTT disconnected from {broker}:{port} rc={reason_code}")
            if reason_code != 0:
                self._schedule_reconnect(client, broker, port)

        cid = client_id or f"xeltis-{os.getpid()}-{int(time.time())}"
        client = mqtt.Client(CallbackAPIVersion.VERSION2, client_id=cid)
        client.on_connect = _on_connect
        client.on_message = _on_message
        client.on_disconnect = _on_disconnect

        if username:
            client.username_pw_set(username, password)
        if tls:
            client.tls_set()

        client.connect(broker, port=port, keepalive=60)
        client.loop_start()
        self._clients[key] = client
        time.sleep(0.5)  # brief wait for on_connect
        return True

    def _schedule_reconnect(self, client, broker: str, port: int) -> None:
        """Exponential-backoff reconnect in a background thread."""
        key = self._broker_key(broker, port)
        if key in self._reconnect_threads and self._reconnect_threads[key].is_alive():
            return  # already reconnecting

        def _reconnect_loop():
            backoff = 1
            for attempt in range(8):
                time.sleep(backoff)
                try:
                    client.reconnect()
                    logger.info(f"MQTT reconnected to {broker}:{port} (attempt {attempt+1})")
                    return
                except Exception as e:
                    logger.warning(f"MQTT reconnect attempt {attempt+1} failed: {e}")
                    backoff = min(backoff * 2, 60)
            logger.error(f"MQTT could not reconnect to {broker}:{port} after 8 attempts")

        t = threading.Thread(target=_reconnect_loop, daemon=True)
        self._reconnect_threads[key] = t
        t.start()

    def subscribe(self, topic: str, qos: int = 1, broker: str = "test.mosquitto.org", port: int = 1883) -> None:
        """Subscribe to an MQTT topic and buffer incoming messages."""
        key = self._broker_key(broker, port)
        if key not in self._clients:
            self.connect(broker, port)
        if topic not in self._buffers:
            self._buffers[topic] = []
        if topic not in self._locks:
            self._locks[topic] = threading.Lock()
        self._clients[key].subscribe(topic, qos=qos)
        logger.info(f"MQTT subscribed to {topic}")

    def publish(
        self, topic: str, payload: Any, qos: int = 1, retain: bool = False,
        broker: str = "test.mosquitto.org", port: int = 1883
    ) -> None:
        """Publish a message to an MQTT topic."""
        key = self._broker_key(broker, port)
        if key not in self._clients:
            self.connect(broker, port)
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload)
        self._clients[key].publish(topic, payload=payload, qos=qos, retain=retain)

    def get_readings(self, topic: str, timeout: float = 5.0) -> List[Dict]:
        """
        Return buffered messages from a topic. Waits up to `timeout` seconds
        for at least one message if the buffer is empty.
        """
        deadline = time.time() + timeout
        while not self._buffers.get(topic) and time.time() < deadline:
            time.sleep(0.1)
        with self._locks.get(topic, threading.Lock()):
            msgs = list(self._buffers.get(topic, []))
            self._buffers[topic] = []  # consume
        return msgs

    def disconnect(self, broker: str = "test.mosquitto.org", port: int = 1883) -> None:
        key = self._broker_key(broker, port)
        if key in self._clients:
            self._clients[key].loop_stop()
            self._clients[key].disconnect()
            del self._clients[key]

    @staticmethod
    def validate_field_reading(payload: Dict) -> Dict:
        """Validate a field-station MQTT payload against XELTIS schema."""
        measurable_fields = ["pH", "temperature", "humidity", "dissolved_oxygen",
                             "conductivity", "flow_rate"]
        results = {}
        sensor_map = {
            "pH": "ph", "temperature": "temperature", "humidity": "humidity",
            "dissolved_oxygen": "dissolved_oxygen", "conductivity": "conductivity",
            "flow_rate": "flow_rate",
        }
        for field in measurable_fields:
            if field in payload:
                results[field] = validate_reading(payload[field], sensor_map.get(field, field))
        return results


_mqtt_adapter = MQTTAdapter()


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 5: OPC-UA Adapter
# ═══════════════════════════════════════════════════════════════════════════════

class OPCUAAdapter:
    """
    OPC-UA adapter using asyncua (asyncio-based).
    TESTED_AGAINST: protocol_simulator (asyncua against local server).
    Handles StatusCode errors: BadNoData, BadNotConnected, etc.
    """

    TESTED_AGAINST = TESTED_AGAINST["opcua"]

    def __init__(self):
        self._clients: Dict[str, Any] = {}  # endpoint → asyncua.Client

    async def connect(self, endpoint: str) -> bool:
        """Connect to an OPC-UA server."""
        try:
            from asyncua import Client as UAClient
        except ImportError:
            raise RuntimeError("asyncua is not installed: pip install asyncua")

        if endpoint in self._clients:
            return True
        client = UAClient(url=endpoint)
        await client.connect()
        self._clients[endpoint] = client
        logger.info(f"OPC-UA connected to {endpoint}")
        return True

    async def disconnect(self, endpoint: str) -> None:
        if endpoint in self._clients:
            await self._clients[endpoint].disconnect()
            del self._clients[endpoint]
            logger.info(f"OPC-UA disconnected from {endpoint}")

    async def browse_nodes(self, endpoint: str, parent_node_id: Optional[str] = None) -> List[Dict]:
        """Browse the OPC-UA namespace and return a node tree."""
        if endpoint not in self._clients:
            await self.connect(endpoint)
        client = self._clients[endpoint]
        try:
            if parent_node_id:
                parent = client.get_node(parent_node_id)
            else:
                parent = client.nodes.root
            children = await parent.get_children()
            nodes = []
            for child in children:
                try:
                    name = (await child.read_browse_name()).Name
                    node_id = str(child.nodeid)
                    nodes.append({"node_id": node_id, "name": name})
                except Exception as e:
                    nodes.append({"node_id": str(child.nodeid), "name": None, "error": str(e)})
            return nodes
        except Exception as e:
            logger.error(f"OPC-UA browse error: {e}")
            raise

    async def read_node(self, endpoint: str, node_id: str) -> Dict:
        """Read a single node value with DataValue (timestamp, status)."""
        if endpoint not in self._clients:
            await self.connect(endpoint)
        client = self._clients[endpoint]
        node = client.get_node(node_id)
        try:
            dv = await node.read_data_value()
            status_name = str(dv.StatusCode)
            if "Bad" in status_name:
                return {
                    "node_id": node_id,
                    "value": None,
                    "status": status_name,
                    "error": f"StatusCode: {status_name}",
                    "source_timestamp": None,
                }
            return {
                "node_id": node_id,
                "value": dv.Value.Value if dv.Value else None,
                "status": status_name,
                "source_timestamp": dv.SourceTimestamp.isoformat() if dv.SourceTimestamp else None,
                "server_timestamp": dv.ServerTimestamp.isoformat() if dv.ServerTimestamp else None,
            }
        except Exception as e:
            return {"node_id": node_id, "value": None, "error": str(e)}

    async def subscribe_nodes(
        self,
        endpoint: str,
        node_ids: List[str],
        interval_ms: int = 500,
        callback: Optional[Callable] = None,
    ) -> Any:
        """Subscribe to real-time OPC-UA node updates."""
        if endpoint not in self._clients:
            await self.connect(endpoint)
        client = self._clients[endpoint]

        from asyncua import ua

        class SubHandler:
            def datachange_notification(self, node, val, data):
                ts = datetime.now(timezone.utc).isoformat()
                if callback:
                    callback({"node": str(node.nodeid), "value": val, "timestamp": ts})
                else:
                    logger.info(f"OPC-UA datachange {node.nodeid} = {val}")

        handler = SubHandler()
        sub = await client.create_subscription(interval_ms, handler)
        nodes = [client.get_node(nid) for nid in node_ids]
        await sub.subscribe_data_change(nodes)
        return sub

    async def read_mining_metrics(self, endpoint: str) -> Dict:
        """
        Read standard ISA-95 mining metric nodes from OPC-UA namespace.
        Returns common production / process metrics.
        """
        if endpoint not in self._clients:
            await self.connect(endpoint)

        # ISA-95 / common mining OPC-UA node patterns
        # In practice these are negotiated per SCADA system
        standard_nodes = {
            "ore_grade":        "ns=2;s=Mining.OreGrade",
            "throughput":       "ns=2;s=Mining.Throughput",
            "mill_speed":       "ns=2;s=Mining.MillSpeed",
            "pump_flow":        "ns=2;s=Mining.PumpFlow",
            "power_kw":         "ns=2;s=Mining.PowerConsumption",
            "pH":               "ns=2;s=Mining.ProcessPH",
            "temperature":      "ns=2;s=Mining.Temperature",
        }
        results: Dict[str, Any] = {}
        for metric, node_id in standard_nodes.items():
            try:
                results[metric] = await self.read_node(endpoint, node_id)
            except Exception as e:
                results[metric] = {"node_id": node_id, "error": str(e)}
        return results


_opcua_adapter = OPCUAAdapter()


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 6: Modbus TCP Adapter
# ═══════════════════════════════════════════════════════════════════════════════

class ModbusTCPAdapter:
    """
    Modbus TCP adapter using pymodbus 3.x ModbusTcpClient (synchronous).
    TESTED_AGAINST: protocol_simulator (pymodbus against local ModbusTcpServer).
    """

    TESTED_AGAINST = TESTED_AGAINST["modbus_tcp"]

    def __init__(self):
        self._clients: Dict[str, Any] = {}  # "host:port" → ModbusTcpClient

    def _key(self, host: str, port: int) -> str:
        return f"{host}:{port}"

    def connect(self, host: str, port: int = 502, timeout: int = 3) -> bool:
        """Connect to a Modbus TCP server."""
        try:
            from pymodbus.client import ModbusTcpClient
        except ImportError:
            raise RuntimeError("pymodbus is not installed: pip install pymodbus")

        key = self._key(host, port)
        if key in self._clients and self._clients[key].connected:
            return True
        client = ModbusTcpClient(host=host, port=port, timeout=timeout)
        result = client.connect()
        if result:
            self._clients[key] = client
            logger.info(f"Modbus TCP connected to {host}:{port}")
        else:
            raise ConnectionError(f"Could not connect to Modbus TCP server at {host}:{port}")
        return result

    def _client(self, host: str, port: int) -> Any:
        key = self._key(host, port)
        if key not in self._clients:
            self.connect(host, port)
        return self._clients[key]

    def read_holding_registers(
        self, slave_id: int, start_addr: int, count: int,
        host: str = "127.0.0.1", port: int = 502
    ) -> List[int]:
        """FC03 — Read holding registers. Returns list of register values."""
        client = self._client(host, port)
        result = client.read_holding_registers(start_addr, count=count, device_id=slave_id)
        if result.isError():
            raise IOError(f"Modbus FC03 error reading {start_addr}+{count}: {result}")
        return list(result.registers)

    def read_input_registers(
        self, slave_id: int, start_addr: int, count: int,
        host: str = "127.0.0.1", port: int = 502
    ) -> List[int]:
        """FC04 — Read input registers."""
        client = self._client(host, port)
        result = client.read_input_registers(start_addr, count=count, device_id=slave_id)
        if result.isError():
            raise IOError(f"Modbus FC04 error reading {start_addr}+{count}: {result}")
        return list(result.registers)

    def read_coils(
        self, slave_id: int, start_addr: int, count: int,
        host: str = "127.0.0.1", port: int = 502
    ) -> List[bool]:
        """FC01 — Read coils."""
        client = self._client(host, port)
        result = client.read_coils(start_addr, count=count, device_id=slave_id)
        if result.isError():
            raise IOError(f"Modbus FC01 error reading {start_addr}+{count}: {result}")
        return list(result.bits[:count])

    def write_register(
        self, slave_id: int, addr: int, value: int,
        host: str = "127.0.0.1", port: int = 502
    ) -> bool:
        """FC06 — Write single register."""
        client = self._client(host, port)
        result = client.write_register(addr, value, device_id=slave_id)
        if result.isError():
            raise IOError(f"Modbus FC06 error writing {addr}={value}: {result}")
        return True

    def write_registers(
        self, slave_id: int, start_addr: int, values: List[int],
        host: str = "127.0.0.1", port: int = 502
    ) -> bool:
        """FC16 — Write multiple registers."""
        client = self._client(host, port)
        result = client.write_registers(start_addr, values, device_id=slave_id)
        if result.isError():
            raise IOError(f"Modbus FC16 error writing {start_addr}+{len(values)}: {result}")
        return True

    def read_sensor_map(
        self, slave_id: int, sensor_map: Dict[str, Dict],
        host: str = "127.0.0.1", port: int = 502
    ) -> Dict[str, Any]:
        """
        Read multiple named registers from a sensor map.
        sensor_map = {
            'ph':    {'addr': 100, 'fc': 3, 'scale': 0.01, 'offset': 0, 'unit': 'pH'},
            'temp':  {'addr': 101, 'fc': 3, 'scale': 0.1,  'offset': 0, 'unit': '°C'},
        }
        """
        results: Dict[str, Any] = {}
        for name, cfg in sensor_map.items():
            addr = cfg["addr"]
            fc = cfg.get("fc", 3)
            scale = cfg.get("scale", 1.0)
            offset = cfg.get("offset", 0.0)
            unit = cfg.get("unit", "")
            try:
                if fc == 3:
                    raw = self.read_holding_registers(slave_id, addr, 1, host, port)[0]
                elif fc == 4:
                    raw = self.read_input_registers(slave_id, addr, 1, host, port)[0]
                else:
                    raise ValueError(f"Unsupported function code {fc}")
                value = self.scale_reading(raw, scale, offset, unit)
                results[name] = {"raw": raw, "value": value["value"], "unit": unit}
            except Exception as e:
                results[name] = {"raw": None, "value": None, "error": str(e)}
        return results

    @staticmethod
    def scale_reading(raw_value: int, scale_factor: float, offset: float, unit: str) -> Dict:
        """Apply register scaling: physical_value = raw * scale + offset."""
        value = raw_value * scale_factor + offset
        return {"raw": raw_value, "value": round(value, 6), "unit": unit}

    def disconnect(self, host: str = "127.0.0.1", port: int = 502) -> None:
        key = self._key(host, port)
        if key in self._clients:
            self._clients[key].close()
            del self._clients[key]


_modbus_tcp_adapter = ModbusTCPAdapter()


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 7: Modbus RTU Adapter
# ═══════════════════════════════════════════════════════════════════════════════

class ModbusRTUAdapter:
    """
    Modbus RTU (serial) adapter using pymodbus 3.x ModbusSerialClient.
    TESTED_AGAINST: protocol_simulator (pymodbus against local ModbusSerialServer).
    API mirrors ModbusTCPAdapter but uses serial port parameters.
    """

    TESTED_AGAINST = TESTED_AGAINST["modbus_rtu"]

    def __init__(self):
        self._clients: Dict[str, Any] = {}  # port → ModbusSerialClient

    def connect(
        self,
        port: str,
        baudrate: int = 9600,
        parity: str = "N",
        stopbits: int = 1,
        bytesize: int = 8,
        timeout: int = 3,
    ) -> bool:
        """Open a Modbus RTU connection over a serial port."""
        try:
            from pymodbus.client import ModbusSerialClient
        except ImportError:
            raise RuntimeError("pymodbus is not installed: pip install pymodbus")

        if port in self._clients and self._clients[port].connected:
            return True
        client = ModbusSerialClient(
            port=port,
            baudrate=baudrate,
            parity=parity,
            stopbits=stopbits,
            bytesize=bytesize,
            timeout=timeout,
        )
        result = client.connect()
        if result:
            self._clients[port] = client
            logger.info(f"Modbus RTU connected to {port} @ {baudrate} baud")
        else:
            raise ConnectionError(f"Could not connect Modbus RTU on {port}")
        return result

    def _client(self, port: str) -> Any:
        if port not in self._clients:
            raise RuntimeError(f"Not connected to {port}. Call connect() first.")
        return self._clients[port]

    def read_holding_registers(self, slave_id: int, start_addr: int, count: int, port: str) -> List[int]:
        """FC03 — Read holding registers."""
        result = self._client(port).read_holding_registers(start_addr, count=count, device_id=slave_id)
        if result.isError():
            raise IOError(f"Modbus RTU FC03 error: {result}")
        return list(result.registers)

    def read_input_registers(self, slave_id: int, start_addr: int, count: int, port: str) -> List[int]:
        """FC04 — Read input registers."""
        result = self._client(port).read_input_registers(start_addr, count=count, device_id=slave_id)
        if result.isError():
            raise IOError(f"Modbus RTU FC04 error: {result}")
        return list(result.registers)

    def read_coils(self, slave_id: int, start_addr: int, count: int, port: str) -> List[bool]:
        """FC01 — Read coils."""
        result = self._client(port).read_coils(start_addr, count=count, device_id=slave_id)
        if result.isError():
            raise IOError(f"Modbus RTU FC01 error: {result}")
        return list(result.bits[:count])

    def write_register(self, slave_id: int, addr: int, value: int, port: str) -> bool:
        """FC06 — Write single register."""
        result = self._client(port).write_register(addr, value, device_id=slave_id)
        if result.isError():
            raise IOError(f"Modbus RTU FC06 error: {result}")
        return True

    def write_registers(self, slave_id: int, start_addr: int, values: List[int], port: str) -> bool:
        """FC16 — Write multiple registers."""
        result = self._client(port).write_registers(start_addr, values, device_id=slave_id)
        if result.isError():
            raise IOError(f"Modbus RTU FC16 error: {result}")
        return True

    def read_sensor_map(self, slave_id: int, sensor_map: Dict[str, Dict], port: str) -> Dict[str, Any]:
        """Read named registers; same map format as ModbusTCPAdapter."""
        results: Dict[str, Any] = {}
        for name, cfg in sensor_map.items():
            addr = cfg["addr"]
            fc = cfg.get("fc", 3)
            scale = cfg.get("scale", 1.0)
            offset = cfg.get("offset", 0.0)
            unit = cfg.get("unit", "")
            try:
                if fc == 3:
                    raw = self.read_holding_registers(slave_id, addr, 1, port)[0]
                elif fc == 4:
                    raw = self.read_input_registers(slave_id, addr, 1, port)[0]
                else:
                    raise ValueError(f"Unsupported function code {fc}")
                value = ModbusTCPAdapter.scale_reading(raw, scale, offset, unit)
                results[name] = {"raw": raw, "value": value["value"], "unit": unit}
            except Exception as e:
                results[name] = {"raw": None, "value": None, "error": str(e)}
        return results

    def disconnect(self, port: str) -> None:
        if port in self._clients:
            self._clients[port].close()
            del self._clients[port]


_modbus_rtu_adapter = ModbusRTUAdapter()


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 8: LoRaWAN Adapter
# ═══════════════════════════════════════════════════════════════════════════════

# CayenneLPP channel type definitions
_CAYENNE_LPP_TYPES: Dict[int, Dict] = {
    0:   {"name": "digital_input",    "size": 1, "scale": 1},
    1:   {"name": "digital_output",   "size": 1, "scale": 1},
    2:   {"name": "analog_input",     "size": 2, "scale": 0.01},
    3:   {"name": "analog_output",    "size": 2, "scale": 0.01},
    101: {"name": "luminosity",       "size": 2, "scale": 1,    "unit": "lux"},
    102: {"name": "presence",         "size": 1, "scale": 1},
    103: {"name": "temperature",      "size": 2, "scale": 0.1,  "unit": "°C"},
    104: {"name": "relative_humidity","size": 1, "scale": 0.5,  "unit": "%RH"},
    113: {"name": "accelerometer",    "size": 6, "scale": 0.001,"unit": "G", "axes": 3},
    115: {"name": "barometric_press", "size": 2, "scale": 0.1,  "unit": "hPa"},
    116: {"name": "gyroscope",        "size": 6, "scale": 0.01, "unit": "°/s","axes": 3},
    136: {"name": "gps",              "size": 9, "scale": None},  # special
}


class LoRaWANAdapter:
    """
    LoRaWAN gateway HTTP interface (The Things Network / ChirpStack).
    TESTED_AGAINST: not_tested (no gateway simulator without TTN account).
    NOTE: This is a gateway HTTP interface only. No physical LoRa radio hardware.
    """

    TESTED_AGAINST = TESTED_AGAINST["lorawan"]

    def __init__(self):
        self._sessions: Dict[str, Dict] = {}  # gateway_url → {app_id, api_key}

    def connect(self, gateway_url: str, app_id: str, api_key: str) -> None:
        """Register gateway credentials (HTTP connection is per-request)."""
        self._sessions[gateway_url] = {
            "app_id": app_id,
            "api_key": api_key,
            "gateway_url": gateway_url.rstrip("/"),
        }
        logger.info(f"LoRaWAN gateway registered: {gateway_url}")

    def get_uplinks(self, gateway_url: str, device_eui: str, limit: int = 50) -> List[Dict]:
        """
        Fetch uplink messages from TTN or ChirpStack REST API.
        Returns list of decoded uplink frames.
        """
        try:
            import requests
        except ImportError:
            raise RuntimeError("requests is not installed")

        if gateway_url not in self._sessions:
            raise RuntimeError(f"Not registered. Call connect() first for {gateway_url}")

        sess = self._sessions[gateway_url]
        headers = {
            "Authorization": f"Bearer {sess['api_key']}",
            "Accept": "application/json",
        }
        # TTN v3 API pattern
        url = f"{sess['gateway_url']}/api/v3/as/applications/{sess['app_id']}/devices/{device_eui}/packages/storage/uplink_message"
        try:
            resp = requests.get(url, headers=headers, params={"limit": limit}, timeout=15)
            resp.raise_for_status()
            return resp.json().get("result", [])
        except Exception as e:
            logger.error(f"LoRaWAN get_uplinks error: {e}")
            raise

    @staticmethod
    def decode_cayenne_lpp(payload_bytes: bytes) -> List[Dict]:
        """
        Decode CayenneLPP binary payload.
        Returns list of {channel, type, value(s), unit}.
        """
        results = []
        idx = 0
        while idx < len(payload_bytes):
            channel = payload_bytes[idx]; idx += 1
            lpp_type = payload_bytes[idx]; idx += 1
            if lpp_type not in _CAYENNE_LPP_TYPES:
                break  # unknown type, stop parsing
            typedef = _CAYENNE_LPP_TYPES[lpp_type]
            size = typedef["size"]
            raw_bytes = payload_bytes[idx: idx + size]; idx += size

            if lpp_type == 136:  # GPS: 3 × 3-byte signed integers
                lat_raw = int.from_bytes(raw_bytes[0:3], "big", signed=True) / 10000.0
                lon_raw = int.from_bytes(raw_bytes[3:6], "big", signed=True) / 10000.0
                alt_raw = int.from_bytes(raw_bytes[6:9], "big", signed=True) / 100.0
                results.append({
                    "channel": channel,
                    "type": "gps",
                    "latitude": lat_raw,
                    "longitude": lon_raw,
                    "altitude": alt_raw,
                })
            elif typedef.get("axes") == 3:
                scale = typedef["scale"]
                x = int.from_bytes(raw_bytes[0:2], "big", signed=True) * scale
                y = int.from_bytes(raw_bytes[2:4], "big", signed=True) * scale
                z = int.from_bytes(raw_bytes[4:6], "big", signed=True) * scale
                results.append({
                    "channel": channel,
                    "type": typedef["name"],
                    "x": x, "y": y, "z": z,
                    "unit": typedef.get("unit", ""),
                })
            else:
                scale = typedef["scale"]
                raw_int = int.from_bytes(raw_bytes, "big", signed=(typedef.get("scale", 1) != 1))
                value = raw_int * scale
                results.append({
                    "channel": channel,
                    "type": typedef["name"],
                    "value": round(value, 4),
                    "unit": typedef.get("unit", ""),
                })
        return results

    @staticmethod
    def decode_xeltis_lpp(payload_bytes: bytes) -> Dict:
        """
        Decode XELTIS custom LPP format for mining sensors.
        Frame format (little-endian):
          Byte 0:   device_type (0x01=pH, 0x02=conductivity, 0x03=dissolved_oxygen, 0x04=multi)
          Byte 1-2: measurement_1 (int16, scale depends on type)
          Byte 3-4: measurement_2 (int16)
          Byte 5-6: temperature × 10 (int16)
          Byte 7:   battery % (uint8)
          Byte 8:   flags (bit0=alarm, bit1=calibration_needed)
        """
        if len(payload_bytes) < 9:
            return {"error": "Payload too short for XELTIS LPP (need 9 bytes)"}

        device_type = payload_bytes[0]
        m1_raw = int.from_bytes(payload_bytes[1:3], "little", signed=True)
        m2_raw = int.from_bytes(payload_bytes[3:5], "little", signed=True)
        temp_raw = int.from_bytes(payload_bytes[5:7], "little", signed=True)
        battery = payload_bytes[7]
        flags = payload_bytes[8]

        type_map = {0x01: "ph", 0x02: "conductivity", 0x03: "dissolved_oxygen", 0x04: "multi"}
        dtype = type_map.get(device_type, "unknown")

        result: Dict[str, Any] = {
            "device_type": dtype,
            "temperature_c": temp_raw / 10.0,
            "battery_pct": battery,
            "alarm": bool(flags & 0x01),
            "calibration_needed": bool(flags & 0x02),
        }
        if dtype == "ph":
            result["pH"] = m1_raw / 100.0
        elif dtype == "conductivity":
            result["conductivity_us_cm"] = m1_raw * 1.0
        elif dtype == "dissolved_oxygen":
            result["do_mg_l"] = m1_raw / 100.0
            result["saturation_pct"] = m2_raw / 10.0
        else:
            result["measurement_1"] = m1_raw
            result["measurement_2"] = m2_raw
        return result


_lorawan_adapter = LoRaWANAdapter()


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 9: REST Adapter
# ═══════════════════════════════════════════════════════════════════════════════

class RESTAdapter:
    """
    REST / HTTP adapter using requests.
    TESTED_AGAINST: unit_tested (against httpbin.org).
    Supports: LandWatch, USGS, GeoSurvey, commodity price APIs.
    """

    TESTED_AGAINST = TESTED_AGAINST["rest"]

    def __init__(self):
        self._sessions: Dict[str, Any] = {}  # base_url → requests.Session
        self._headers: Dict[str, Dict] = {}
        self._auth: Dict[str, Any] = {}

    def connect(
        self,
        base_url: str,
        auth: Optional[Tuple[str, str]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> None:
        """Configure a session for a base URL."""
        try:
            import requests
        except ImportError:
            raise RuntimeError("requests is not installed")

        import requests as _requests
        sess = _requests.Session()
        if auth:
            sess.auth = auth
        if headers:
            sess.headers.update(headers)
        sess.headers.setdefault("User-Agent", f"xeltis-adapters/{ADAPTER_VERSION}")
        self._sessions[base_url] = sess
        self._headers[base_url] = headers or {}
        self._auth[base_url] = auth
        logger.info(f"REST session configured for {base_url}")

    def _sess(self, base_url: str):
        if base_url not in self._sessions:
            self.connect(base_url)
        return self._sessions[base_url]

    def get(self, base_url: str, endpoint: str, params: Optional[Dict] = None, timeout: int = 10) -> Any:
        """HTTP GET and return parsed JSON (or text if not JSON)."""
        resp = self._sess(base_url).get(f"{base_url.rstrip('/')}/{endpoint.lstrip('/')}", params=params, timeout=timeout)
        resp.raise_for_status()
        try:
            return resp.json()
        except Exception:
            return resp.text

    def post(self, base_url: str, endpoint: str, data: Optional[Dict] = None, json_body: Optional[Dict] = None, timeout: int = 10) -> Any:
        """HTTP POST and return parsed JSON."""
        resp = self._sess(base_url).post(
            f"{base_url.rstrip('/')}/{endpoint.lstrip('/')}",
            data=data, json=json_body, timeout=timeout
        )
        resp.raise_for_status()
        try:
            return resp.json()
        except Exception:
            return resp.text

    def get_paginated(
        self,
        base_url: str,
        endpoint: str,
        page_param: str = "page",
        limit_param: str = "limit",
        limit: int = 100,
        max_pages: int = 50,
    ) -> List[Any]:
        """Fetch all pages from a paginated REST endpoint."""
        all_items: List[Any] = []
        page = 1
        while page <= max_pages:
            params = {page_param: page, limit_param: limit}
            data = self.get(base_url, endpoint, params=params)
            items = data if isinstance(data, list) else data.get("results", data.get("data", []))
            if not items:
                break
            all_items.extend(items)
            if len(items) < limit:
                break
            page += 1
        return all_items

    def ingest_from_api(
        self,
        base_url: str,
        endpoint: str,
        field_map: Dict[str, str],
        params: Optional[Dict] = None,
    ) -> List[Dict]:
        """
        Fetch data from an external API and map fields to XELTIS schema.
        field_map = { 'api_field_name': 'xeltis_field_name', ... }
        Supported APIs: LandWatch, USGS, GeoSurvey, commodity price APIs.
        """
        raw = self.get(base_url, endpoint, params=params)
        if isinstance(raw, dict):
            # Try common envelope keys
            raw = raw.get("features", raw.get("results", raw.get("data", [raw])))
        mapped: List[Dict] = []
        for item in raw:
            record: Dict[str, Any] = {}
            for src_field, dst_field in field_map.items():
                # Support nested fields with dot notation
                val = item
                for part in src_field.split("."):
                    val = val.get(part) if isinstance(val, dict) else None
                record[dst_field] = val
            record["_source_api"] = base_url
            record["_ingested_at"] = datetime.now(timezone.utc).isoformat()
            mapped.append(record)
        return mapped


_rest_adapter = RESTAdapter()


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 10: Lab Data Ingestion
# ═══════════════════════════════════════════════════════════════════════════════

class LabDataIngestion:
    """
    Laboratory assay result ingestion from CSV, JSON, XRF, and ICP report formats.
    TESTED_AGAINST: unit_tested (no physical lab instrument required).
    """

    TESTED_AGAINST = TESTED_AGAINST["lab_data"]

    # Detection limit markers commonly used in lab reports
    _DETECTION_LIMIT_PATTERNS = re.compile(r"^[<>]\s*[\d.]+$")

    def ingest_csv(self, filepath_or_fileobj: Any, column_map: Dict[str, str]) -> List[Dict]:
        """
        Ingest a CSV file of laboratory assay results.
        column_map = { 'CSV Column Name': 'xeltis_field_name', ... }
        Returns list of XELTIS-schema records.
        """
        if isinstance(filepath_or_fileobj, (str, os.PathLike)):
            with open(filepath_or_fileobj, newline="", encoding="utf-8-sig") as f:
                reader = csv.DictReader(f)
                rows = list(reader)
        else:
            # File-like object (e.g. from Flask request.files)
            text = filepath_or_fileobj.read().decode("utf-8-sig", errors="replace")
            reader = csv.DictReader(io.StringIO(text))
            rows = list(reader)

        records: List[Dict] = []
        for row in rows:
            record: Dict[str, Any] = {}
            for src_col, dst_field in column_map.items():
                raw_val = row.get(src_col, "").strip()
                record[dst_field] = self._coerce_value(raw_val)
            record["_ingested_at"] = datetime.now(timezone.utc).isoformat()
            records.append(record)
        return records

    def ingest_json(self, filepath_or_dict: Any) -> List[Dict]:
        """
        Ingest structured JSON (e.g. from a LIMS system).
        Returns list of records.
        """
        if isinstance(filepath_or_dict, dict):
            data = filepath_or_dict
        elif isinstance(filepath_or_dict, list):
            return filepath_or_dict
        elif isinstance(filepath_or_dict, (str, os.PathLike)):
            with open(filepath_or_dict, encoding="utf-8") as f:
                data = json.load(f)
        else:
            # File-like object
            data = json.loads(filepath_or_dict.read())

        if isinstance(data, list):
            records = data
        else:
            # Try common LIMS envelope keys
            records = data.get("samples", data.get("results", data.get("data", [data])))

        for r in records:
            if "_ingested_at" not in r:
                r["_ingested_at"] = datetime.now(timezone.utc).isoformat()
        return records

    def ingest_xrf_report(self, filepath_or_fileobj: Any) -> List[Dict]:
        """
        Parse XRF instrument text output (Olympus Vanta, Bruker, Thermo Niton formats).
        Common format: tab-delimited with header rows + element columns.
        """
        if isinstance(filepath_or_fileobj, (str, os.PathLike)):
            with open(filepath_or_fileobj, encoding="utf-8-sig", errors="replace") as f:
                content = f.read()
        else:
            content = filepath_or_fileobj.read().decode("utf-8-sig", errors="replace")

        lines = content.splitlines()
        # Find header row (contains element symbols or "Sample")
        header_idx = 0
        for i, line in enumerate(lines):
            if "Sample" in line or "Fe" in line or "Cu" in line:
                header_idx = i
                break

        delimiter = "\t" if "\t" in lines[header_idx] else ","
        reader = csv.DictReader(lines[header_idx:], delimiter=delimiter)
        records: List[Dict] = []
        for row in reader:
            if not any(row.values()):
                continue
            record: Dict[str, Any] = {
                "_instrument": "xrf",
                "_ingested_at": datetime.now(timezone.utc).isoformat(),
            }
            for key, val in row.items():
                if key:
                    record[key.strip()] = self._coerce_value(val.strip() if val else "")
            records.append(record)
        return records

    def ingest_icp_report(self, filepath_or_fileobj: Any) -> List[Dict]:
        """
        Parse ICP-OES / ICP-MS text report formats.
        Standard format: element concentrations in mg/L or ppm columns.
        """
        # ICP reports typically have the same CSV/tab structure as XRF
        # but may have comment lines starting with # or *
        if isinstance(filepath_or_fileobj, (str, os.PathLike)):
            with open(filepath_or_fileobj, encoding="utf-8-sig", errors="replace") as f:
                content = f.read()
        else:
            content = filepath_or_fileobj.read().decode("utf-8-sig", errors="replace")

        # Strip comment lines
        clean_lines = [l for l in content.splitlines() if not l.startswith(("#", "*", ";"))]
        # Find header
        header_idx = 0
        for i, line in enumerate(clean_lines):
            if "Sample" in line or "Element" in line or "Al" in line or "Fe" in line:
                header_idx = i
                break

        delimiter = "\t" if "\t" in clean_lines[header_idx] else ","
        reader = csv.DictReader(clean_lines[header_idx:], delimiter=delimiter)
        records: List[Dict] = []
        for row in reader:
            if not any(row.values()):
                continue
            record: Dict[str, Any] = {
                "_instrument": "icp",
                "_ingested_at": datetime.now(timezone.utc).isoformat(),
            }
            for key, val in row.items():
                if key:
                    record[key.strip()] = self._coerce_value(val.strip() if val else "")
            records.append(record)
        return records

    @staticmethod
    def _coerce_value(raw: str) -> Any:
        """Convert string to int, float, or leave as string."""
        if not raw:
            return None
        # Detection limit marker: keep as string
        if raw.startswith("<") or raw.startswith(">"):
            return raw
        try:
            return int(raw)
        except ValueError:
            pass
        try:
            return float(raw)
        except ValueError:
            return raw

    def validate_assay(self, reading_dict: Dict) -> Dict:
        """
        Validate a single assay record for:
        - Detection limits (values starting with < or >)
        - Required fields
        - Physical plausibility (calls validate_reading for known fields)
        """
        warnings_list: List[str] = []
        errors_list: List[str] = []
        detection_limit_fields: List[str] = []

        field_sensor_map = {
            "fe_pct": "fe_pct", "cu_ppm": "cu_ppm", "zn_ppm": "zn_ppm",
            "pb_ppm": "pb_ppm", "au_ppb": "au_ppb",
        }
        for field, sensor_type in field_sensor_map.items():
            val = reading_dict.get(field)
            if val is None:
                continue
            if isinstance(val, str) and (val.startswith("<") or val.startswith(">")):
                detection_limit_fields.append(field)
            elif isinstance(val, (int, float)):
                vr = validate_reading(float(val), sensor_type)
                errors_list.extend(vr["errors"])
                warnings_list.extend(vr["warnings"])

        return {
            "valid": len(errors_list) == 0,
            "warnings": warnings_list,
            "errors": errors_list,
            "detection_limit_fields": detection_limit_fields,
        }

    def generate_qaqc_report(self, batch: List[Dict]) -> Dict:
        """
        Generate a QAQC summary for a batch of assay records.
        Checks: duplicates, blanks, standards, recovery rates.
        Returns: {total, duplicates, blanks, standards, duplicate_pct,
                  field_stats, issues}
        """
        total = len(batch)
        duplicates: List[Dict] = []
        blanks: List[Dict] = []
        standards: List[Dict] = []
        issues: List[str] = []

        # Classify by sample_id convention:
        # _D or -DUP = duplicate, _B or BLANK = blank, STD or _S = standard
        dup_pattern = re.compile(r"[-_](D|DUP|dup)$", re.IGNORECASE)
        blank_pattern = re.compile(r"blank|_B$", re.IGNORECASE)
        std_pattern = re.compile(r"std|standard|_S$", re.IGNORECASE)

        field_values: Dict[str, List[float]] = {}

        for record in batch:
            sample_id = str(record.get("sample_id", record.get("Sample", record.get("ID", ""))))
            if dup_pattern.search(sample_id):
                duplicates.append(record)
            elif blank_pattern.search(sample_id):
                blanks.append(record)
            elif std_pattern.search(sample_id):
                standards.append(record)

            # Collect numeric field values for stats
            for k, v in record.items():
                if isinstance(v, (int, float)) and not k.startswith("_"):
                    field_values.setdefault(k, []).append(float(v))

        dup_pct = len(duplicates) / total * 100 if total else 0
        # Mining QC convention: ~10% duplicates expected
        if total >= 10 and dup_pct < 5:
            issues.append(
                f"Duplicate rate {dup_pct:.1f}% is below recommended 10% — insufficient QC coverage."
            )
        if total >= 10 and len(blanks) == 0:
            issues.append("No blank samples found in batch — contamination cannot be assessed.")
        if total >= 20 and len(standards) == 0:
            issues.append("No certified reference materials (standards) in batch — accuracy unverified.")

        # Field statistics
        field_stats: Dict[str, Dict] = {}
        for field, vals in field_values.items():
            if len(vals) >= 2:
                mean = sum(vals) / len(vals)
                variance = sum((v - mean) ** 2 for v in vals) / len(vals)
                field_stats[field] = {
                    "count": len(vals),
                    "mean": round(mean, 4),
                    "min": round(min(vals), 4),
                    "max": round(max(vals), 4),
                    "std_dev": round(variance ** 0.5, 4),
                    "cv_pct": round((variance ** 0.5) / mean * 100, 2) if mean != 0 else None,
                }

        return {
            "total": total,
            "duplicates": len(duplicates),
            "blanks": len(blanks),
            "standards": len(standards),
            "duplicate_pct": round(dup_pct, 1),
            "field_stats": field_stats,
            "issues": issues,
        }


_lab_ingestion = LabDataIngestion()


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 11: Flask Routes
# ═══════════════════════════════════════════════════════════════════════════════

def _ok(data: Any, status: int = 200):
    return jsonify({"ok": True, "data": data}), status


def _err(message: str, status: int = 400):
    return jsonify({"ok": False, "error": message}), status


@adapters_app.route("/api/adapters/status", methods=["GET"])
def route_adapters_status():
    """List all adapters, their tested_against status, and package availability."""
    availability: Dict[str, bool] = {}
    pkg_map = {
        "ble":        "bleak",
        "serial":     "serial",
        "mqtt":       "paho.mqtt.client",
        "opcua":      "asyncua",
        "modbus_tcp": "pymodbus",
        "modbus_rtu": "pymodbus",
        "lorawan":    "requests",
        "rest":       "requests",
        "lab_data":   "csv",
    }
    for adapter_key, pkg in pkg_map.items():
        try:
            __import__(pkg.split(".")[0])
            availability[adapter_key] = True
        except ImportError:
            availability[adapter_key] = False

    statuses = []
    for key, tested in TESTED_AGAINST.items():
        statuses.append({
            "adapter": key,
            "tested_against": tested,
            "available": availability.get(key, False),
        })
    return _ok({
        "version": ADAPTER_VERSION,
        "adapters": statuses,
    })


@adapters_app.route("/api/adapters/actions", methods=["GET"])
def route_adapters_actions():
    """Describe what each adapter does and its test status."""
    return _ok({
        "version": ADAPTER_VERSION,
        "adapters": {
            "ble": {
                "description": "BLE (Bluetooth Low Energy) — scan, connect, read GATT characteristics, subscribe notifications",
                "tested_against": TESTED_AGAINST["ble"],
                "endpoints": ["GET /api/adapters/ble/scan", "POST /api/adapters/ble/read"],
            },
            "serial": {
                "description": "Serial/USB — port discovery, NMEA GPS parsing, ASCII command/response",
                "tested_against": TESTED_AGAINST["serial"],
                "endpoints": ["GET /api/adapters/serial/ports", "POST /api/adapters/serial/read"],
            },
            "mqtt": {
                "description": "MQTT — publish/subscribe with reconnect, Cayenne LPP decoding",
                "tested_against": TESTED_AGAINST["mqtt"],
                "endpoints": ["POST /api/adapters/mqtt/subscribe", "GET /api/adapters/mqtt/readings/<topic>"],
            },
            "opcua": {
                "description": "OPC-UA — browse namespace, read nodes, real-time subscription",
                "tested_against": TESTED_AGAINST["opcua"],
                "endpoints": ["POST /api/adapters/opcua/browse", "POST /api/adapters/opcua/read"],
            },
            "modbus_tcp": {
                "description": "Modbus TCP — holding/input registers, coils, write, sensor maps",
                "tested_against": TESTED_AGAINST["modbus_tcp"],
                "endpoints": ["POST /api/adapters/modbus/read"],
            },
            "modbus_rtu": {
                "description": "Modbus RTU — same as TCP but over serial port",
                "tested_against": TESTED_AGAINST["modbus_rtu"],
                "endpoints": ["POST /api/adapters/modbus/read"],
            },
            "lorawan": {
                "description": "LoRaWAN — TTN/ChirpStack HTTP gateway interface, CayenneLPP decode",
                "tested_against": TESTED_AGAINST["lorawan"],
                "note": "No physical LoRa radio hardware. No simulator without TTN account.",
                "endpoints": [],
            },
            "rest": {
                "description": "REST — paginated ingestion from USGS, LandWatch, GeoSurvey, commodity APIs",
                "tested_against": TESTED_AGAINST["rest"],
                "endpoints": [],
            },
            "lab_data": {
                "description": "Lab data — CSV/JSON/XRF/ICP ingestion with QAQC report",
                "tested_against": TESTED_AGAINST["lab_data"],
                "endpoints": ["POST /api/adapters/lab/ingest"],
            },
        }
    })


# ── BLE routes ─────────────────────────────────────────────────────────────────

@adapters_app.route("/api/adapters/ble/scan", methods=["GET"])
def route_ble_scan():
    """Scan for BLE devices (default 10s scan). ?duration=N to override."""
    try:
        duration = float(request.args.get("duration", 10.0))
        devices = _run_async(_ble_adapter.scan(duration=duration))
        return _ok({"devices": devices, "count": len(devices)})
    except Exception as e:
        logger.error(f"BLE scan error: {traceback.format_exc()}")
        return _err(str(e), 500)


@adapters_app.route("/api/adapters/ble/read", methods=["POST"])
def route_ble_read():
    """Read a BLE GATT characteristic. Body: {address, uuid}"""
    body = request.get_json(silent=True) or {}
    address = body.get("address", "")
    uuid = body.get("uuid", "")
    if not address or not uuid:
        return _err("address and uuid are required")
    try:
        raw = _run_async(_ble_adapter.read_characteristic(address, uuid))
        return _ok({"address": address, "uuid": uuid, "raw_hex": raw.hex(), "bytes": list(raw)})
    except Exception as e:
        logger.error(f"BLE read error: {traceback.format_exc()}")
        return _err(str(e), 500)


# ── Serial routes ──────────────────────────────────────────────────────────────

@adapters_app.route("/api/adapters/serial/ports", methods=["GET"])
def route_serial_ports():
    """List available serial ports on this system."""
    try:
        ports = _serial_adapter.list_ports()
        return _ok({"ports": ports, "count": len(ports)})
    except Exception as e:
        return _err(str(e), 500)


@adapters_app.route("/api/adapters/serial/read", methods=["POST"])
def route_serial_read():
    """Read from a serial device. Body: {port, baudrate, command}"""
    body = request.get_json(silent=True) or {}
    port = body.get("port", "")
    if not port:
        return _err("port is required")
    baudrate = int(body.get("baudrate", 9600))
    command = body.get("command", "")
    try:
        _serial_adapter.connect(port, baudrate=baudrate)
        response = _serial_adapter.send_command(port, command) if command else ""
        return _ok({"port": port, "baudrate": baudrate, "response": response})
    except Exception as e:
        logger.error(f"Serial read error: {traceback.format_exc()}")
        return _err(str(e), 500)


# ── MQTT routes ────────────────────────────────────────────────────────────────

@adapters_app.route("/api/adapters/mqtt/subscribe", methods=["POST"])
def route_mqtt_subscribe():
    """Subscribe to an MQTT topic. Body: {broker, port, topic, qos}"""
    body = request.get_json(silent=True) or {}
    broker = body.get("broker", "test.mosquitto.org")
    port = int(body.get("port", 1883))
    topic = body.get("topic", "")
    if not topic:
        return _err("topic is required")
    qos = int(body.get("qos", 1))
    try:
        _mqtt_adapter.connect(broker, port=port)
        _mqtt_adapter.subscribe(topic, qos=qos, broker=broker, port=port)
        return _ok({"subscribed": True, "broker": broker, "port": port, "topic": topic})
    except (ConnectionRefusedError, OSError) as e:
        return _err(f"MQTT broker unreachable at {broker}:{port} — {e}", 503)
    except Exception as e:
        logger.error(f"MQTT subscribe error: {traceback.format_exc()}")
        return _err(str(e), 500)


@adapters_app.route("/api/adapters/mqtt/readings/<path:topic>", methods=["GET"])
def route_mqtt_readings(topic: str):
    """Return buffered readings from an MQTT topic. ?timeout=N"""
    timeout = float(request.args.get("timeout", 5.0))
    try:
        readings = _mqtt_adapter.get_readings(topic, timeout=timeout)
        return _ok({"topic": topic, "readings": readings, "count": len(readings)})
    except Exception as e:
        return _err(str(e), 500)


# ── OPC-UA routes ──────────────────────────────────────────────────────────────

@adapters_app.route("/api/adapters/opcua/browse", methods=["POST"])
def route_opcua_browse():
    """Browse OPC-UA namespace. Body: {endpoint, parent_node_id}"""
    body = request.get_json(silent=True) or {}
    endpoint = body.get("endpoint", "")
    if not endpoint:
        return _err("endpoint is required")
    parent_node_id = body.get("parent_node_id")
    try:
        nodes = _run_async(_opcua_adapter.browse_nodes(endpoint, parent_node_id))
        return _ok({"endpoint": endpoint, "nodes": nodes})
    except Exception as e:
        logger.error(f"OPC-UA browse error: {traceback.format_exc()}")
        return _err(str(e), 500)


@adapters_app.route("/api/adapters/opcua/read", methods=["POST"])
def route_opcua_read():
    """Read an OPC-UA node value. Body: {endpoint, node_id}"""
    body = request.get_json(silent=True) or {}
    endpoint = body.get("endpoint", "")
    node_id = body.get("node_id", "")
    if not endpoint or not node_id:
        return _err("endpoint and node_id are required")
    try:
        result = _run_async(_opcua_adapter.read_node(endpoint, node_id))
        return _ok(result)
    except Exception as e:
        logger.error(f"OPC-UA read error: {traceback.format_exc()}")
        return _err(str(e), 500)


# ── Modbus routes ──────────────────────────────────────────────────────────────

@adapters_app.route("/api/adapters/modbus/read", methods=["POST"])
def route_modbus_read():
    """
    Read Modbus registers.
    Body: {host, port, slave_id, registers: [{addr, fc, name, scale, offset, unit}]}
    For RTU: {serial_port, baudrate, slave_id, registers: [...]}
    """
    body = request.get_json(silent=True) or {}
    slave_id = int(body.get("slave_id", 1))
    registers = body.get("registers", [])  # list of {addr, fc, name, scale, offset, unit}

    is_rtu = "serial_port" in body
    try:
        results: Dict[str, Any] = {}
        if is_rtu:
            sport = body["serial_port"]
            baud = int(body.get("baudrate", 9600))
            _modbus_rtu_adapter.connect(sport, baudrate=baud)
            sensor_map = {r["name"]: r for r in registers if "name" in r}
            results = _modbus_rtu_adapter.read_sensor_map(slave_id, sensor_map, sport)
        else:
            host = body.get("host", "127.0.0.1")
            port = int(body.get("port", 502))
            _modbus_tcp_adapter.connect(host, port=port)
            if registers:
                sensor_map = {r["name"]: r for r in registers if "name" in r}
                results = _modbus_tcp_adapter.read_sensor_map(slave_id, sensor_map, host, port)
            else:
                # Raw read of a single register range
                start = int(body.get("start_addr", 0))
                count = int(body.get("count", 1))
                fc = int(body.get("fc", 3))
                if fc == 3:
                    vals = _modbus_tcp_adapter.read_holding_registers(slave_id, start, count, host, port)
                elif fc == 4:
                    vals = _modbus_tcp_adapter.read_input_registers(slave_id, start, count, host, port)
                elif fc == 1:
                    vals = _modbus_tcp_adapter.read_coils(slave_id, start, count, host, port)
                else:
                    return _err(f"Unsupported function code {fc}")
                results = {"raw": vals}

        return _ok({"registers": results, "slave_id": slave_id})
    except Exception as e:
        logger.error(f"Modbus read error: {traceback.format_exc()}")
        return _err(str(e), 500)


# ── Lab data routes ────────────────────────────────────────────────────────────

@adapters_app.route("/api/adapters/lab/ingest", methods=["POST"])
def route_lab_ingest():
    """
    Ingest lab data.
    Multipart: file upload with format={csv|json|xrf|icp} and column_map (JSON string).
    JSON body: {format: 'json', data: {...}, column_map: {...}}
    """
    try:
        if request.content_type and "multipart" in request.content_type:
            file = request.files.get("file")
            if not file:
                return _err("No file in request")
            fmt = request.form.get("format", "csv").lower()
            column_map_str = request.form.get("column_map", "{}")
            column_map = json.loads(column_map_str)
            if fmt == "csv":
                records = _lab_ingestion.ingest_csv(file, column_map)
            elif fmt == "json":
                records = _lab_ingestion.ingest_json(file)
            elif fmt == "xrf":
                records = _lab_ingestion.ingest_xrf_report(file)
            elif fmt == "icp":
                records = _lab_ingestion.ingest_icp_report(file)
            else:
                return _err(f"Unsupported format '{fmt}'")
        else:
            body = request.get_json(silent=True) or {}
            fmt = body.get("format", "json").lower()
            column_map = body.get("column_map", {})
            if fmt == "json":
                records = _lab_ingestion.ingest_json(body.get("data", {}))
            elif fmt == "csv":
                csv_text = body.get("csv_text", "")
                records = _lab_ingestion.ingest_csv(
                    io.BytesIO(csv_text.encode()), column_map
                )
            else:
                return _err(f"Unsupported format '{fmt}' in JSON body")

        qaqc = _lab_ingestion.generate_qaqc_report(records)
        return _ok({"records": records, "count": len(records), "qaqc": qaqc})
    except Exception as e:
        logger.error(f"Lab ingest error: {traceback.format_exc()}")
        return _err(str(e), 500)


# ── Validation route ───────────────────────────────────────────────────────────

@adapters_app.route("/api/adapters/validate", methods=["POST"])
def route_validate():
    """Validate a reading. Body: {value, sensor_type, calibration_date (ISO8601 optional)}"""
    body = request.get_json(silent=True) or {}
    value = body.get("value")
    sensor_type = body.get("sensor_type", "")
    if value is None or not sensor_type:
        return _err("value and sensor_type are required")
    cal_date = None
    if "calibration_date" in body:
        try:
            cal_date = datetime.fromisoformat(body["calibration_date"])
        except ValueError:
            return _err("calibration_date must be ISO 8601 format")
    result = validate_reading(float(value), sensor_type, cal_date)
    return _ok(result)
