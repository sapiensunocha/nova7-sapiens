"""
tests/simulators/mqtt_sim.py — XELTIS MQTT Publisher Simulator
===============================================================
Publishes synthetic field-station readings to test.mosquitto.org
on a unique topic scoped to this test run (avoids cross-test collisions).

TESTED_AGAINST: protocol_simulator (paho-mqtt against test.mosquitto.org public broker)

Published payload format (JSON):
    {
        "device": "XELTIS-TEST-001",
        "pH": 6.85,
        "temp": 25.3,
        "humidity": 62.1,
        "dissolved_oxygen": 8.4,
        "conductivity": 412.0,
        "unit": "pH",
        "timestamp": "2026-12-12T10:00:00+00:00"
    }

Topic pattern: xeltis/test/{run_id}/sensor
Where run_id is a unique UUID per simulator instance.

Usage:
    sim = MQTTSimulator()
    topic = sim.start()        # starts publishing in background
    # ... subscribe and read ...
    sim.stop()

Or as context manager:
    with MQTTSimulator() as topic:
        # topic is the full topic string
        ...
"""

from __future__ import annotations

import json
import threading
import time
import uuid
import logging
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger("XELTIS_MQTT_SIM")

BROKER = "test.mosquitto.org"
BROKER_PORT = 1883

# Synthetic cycling readings (simulates a real sensor varying over time)
_READINGS_CYCLE = [
    {"pH": 6.85, "temp": 25.3, "humidity": 62.1, "dissolved_oxygen": 8.4, "conductivity": 412.0},
    {"pH": 6.90, "temp": 25.5, "humidity": 61.8, "dissolved_oxygen": 8.3, "conductivity": 415.0},
    {"pH": 6.80, "temp": 25.1, "humidity": 62.5, "dissolved_oxygen": 8.5, "conductivity": 410.0},
    {"pH": 7.00, "temp": 25.8, "humidity": 63.0, "dissolved_oxygen": 8.2, "conductivity": 418.0},
    {"pH": 6.95, "temp": 25.4, "humidity": 61.5, "dissolved_oxygen": 8.6, "conductivity": 413.0},
]


class MQTTSimulator:
    """
    Publishes synthetic sensor readings to test.mosquitto.org at 1 Hz.
    """

    def __init__(
        self,
        broker: str = BROKER,
        port: int = BROKER_PORT,
        interval_s: float = 1.0,
        device_id: str = "XELTIS-TEST-001",
    ):
        self.broker = broker
        self.port = port
        self.interval = interval_s
        self.device_id = device_id
        self.run_id = str(uuid.uuid4())[:8]
        self.topic = f"xeltis/test/{self.run_id}/sensor"
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._client: Optional[object] = None
        self._ready = threading.Event()
        self.published_count = 0

    def start(self) -> str:
        """Start publishing. Returns the topic string."""
        self._thread = threading.Thread(target=self._run, daemon=True, name="MQTTSim")
        self._thread.start()
        if not self._ready.wait(timeout=15):
            raise TimeoutError("MQTT simulator did not connect within 15 seconds")
        logger.info(f"MQTT simulator publishing to {self.broker}:{self.port} topic={self.topic}")
        return self.topic

    def stop(self) -> None:
        """Stop the publisher."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        if self._client:
            try:
                self._client.loop_stop()
                self._client.disconnect()
            except Exception:
                pass
        logger.info(f"MQTT simulator stopped after {self.published_count} messages")

    def _run(self) -> None:
        try:
            import paho.mqtt.client as mqtt
            from paho.mqtt.enums import CallbackAPIVersion

            client = mqtt.Client(
                CallbackAPIVersion.VERSION2,
                client_id=f"xeltis-sim-{self.run_id}",
            )
            self._client = client
            connected = threading.Event()

            def _on_connect(c, userdata, flags, reason_code, properties):
                if not reason_code:
                    connected.set()
                    self._ready.set()
                else:
                    logger.error(f"MQTT sim connect failed: {reason_code}")
                    self._ready.set()

            client.on_connect = _on_connect
            client.connect(self.broker, port=self.port, keepalive=60)
            client.loop_start()

            if not connected.wait(timeout=10):
                self._ready.set()
                return

            idx = 0
            while not self._stop.is_set():
                reading = _READINGS_CYCLE[idx % len(_READINGS_CYCLE)]
                payload = {
                    "device": self.device_id,
                    **reading,
                    "unit": "pH",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
                client.publish(self.topic, json.dumps(payload), qos=1)
                self.published_count += 1
                idx += 1
                self._stop.wait(self.interval)

            client.loop_stop()
            client.disconnect()
        except Exception as e:
            logger.error(f"MQTT simulator run error: {e}")
            self._ready.set()

    def __enter__(self):
        return self.start()

    def __exit__(self, *args):
        self.stop()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    sim = MQTTSimulator(interval_s=2.0)
    topic = sim.start()
    print(f"Publishing to topic: {topic}")
    print(f"Broker: {BROKER}:{BROKER_PORT}")
    print("Press Ctrl+C to stop")
    try:
        while True:
            time.sleep(1)
            if sim.published_count % 5 == 0 and sim.published_count > 0:
                print(f"  Published {sim.published_count} messages")
    except KeyboardInterrupt:
        sim.stop()
