"""
tests/simulators/opcua_sim.py — XELTIS OPC-UA Server Simulator
===============================================================
Runs a local asyncua server with mining metric nodes for testing OPCUAAdapter.

TESTED_AGAINST: protocol_simulator (asyncua local server on 127.0.0.1:random_port)

Node tree:
  Root
  └─ Objects
     └─ Mining (ns=2)
        ├─ OreGrade         (Double, ppm)
        ├─ Throughput       (Double, t/h)
        ├─ MillSpeed        (Double, RPM)
        ├─ PumpFlow         (Double, L/min)
        ├─ PowerConsumption (Double, kW)
        ├─ ProcessPH        (Double)
        └─ Temperature      (Double, °C)

Usage:
    sim = OPCUASimulator()
    endpoint = await sim.start()   # returns "opc.tcp://127.0.0.1:<port>/xeltis/"
    # ... run your test ...
    await sim.stop()

Or wrapped in _run_sim(coro) for sync contexts:
    endpoint = run_opcua_sim_sync(lambda ep: test_code(ep))
"""

from __future__ import annotations

import asyncio
import logging
import socket
import threading
from typing import Optional

logger = logging.getLogger("XELTIS_OPCUA_SIM")

# Default simulated metric values
_MINING_METRICS = {
    "OreGrade":         1.85,    # g/t Au
    "Throughput":       245.0,   # t/h
    "MillSpeed":        12.3,    # RPM
    "PumpFlow":         380.0,   # L/min
    "PowerConsumption": 4200.0,  # kW
    "ProcessPH":        9.2,     # pH
    "Temperature":      38.5,    # °C
}


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class OPCUASimulator:
    """
    Async OPC-UA server simulator wrapping asyncua.Server.
    Run inside an asyncio event loop.
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self.port = port if port != 0 else _get_free_port()
        self._server = None
        self._nodes: dict = {}
        self.endpoint = f"opc.tcp://{self.host}:{self.port}/xeltis/"

    async def start(self) -> str:
        """Start the OPC-UA server and populate mining metric nodes."""
        try:
            from asyncua import Server as UAServer
        except ImportError:
            raise RuntimeError("asyncua is not installed: pip install asyncua")

        server = UAServer()
        await server.init()
        server.set_endpoint(self.endpoint)
        server.set_server_name("XELTIS Mining OPC-UA Simulator")

        # Register namespace
        uri = "http://xeltis.org/mining"
        idx = await server.register_namespace(uri)

        # Create Mining node
        objects = server.get_objects_node()
        mining_node = await objects.add_object(idx, "Mining")

        # Add metric variables
        for metric, value in _MINING_METRICS.items():
            var = await mining_node.add_variable(idx, metric, value)
            await var.set_writable(True)
            self._nodes[metric] = var

        await server.start()
        self._server = server
        logger.info(f"OPC-UA simulator started at {self.endpoint}")
        logger.info(f"  Namespace index: {idx}")
        for metric, value in _MINING_METRICS.items():
            logger.info(f"  ns={idx};s=Mining.{metric} = {value}")
        return self.endpoint

    async def stop(self) -> None:
        if self._server:
            await self._server.stop()
            logger.info("OPC-UA simulator stopped")

    async def set_value(self, metric: str, value: float) -> None:
        """Update a metric value at runtime (for testing dynamic reads)."""
        if metric in self._nodes:
            await self._nodes[metric].write_value(value)

    async def get_node_id(self, metric: str) -> str:
        """Return the node ID string for a metric (for use in tests)."""
        if metric in self._nodes:
            return str(self._nodes[metric].nodeid)
        raise KeyError(f"Unknown metric: {metric}")


class OPCUASimulatorThread:
    """
    Wraps OPCUASimulator to run in a background thread with its own event loop.
    Provides a sync API for use in pytest (which may not be async-native).
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self.port = port if port != 0 else _get_free_port()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._sim: Optional[OPCUASimulator] = None
        self._ready = threading.Event()
        self.endpoint: str = f"opc.tcp://{host}:{self.port}/xeltis/"
        self._start_error: Optional[Exception] = None

    def start(self) -> str:
        """Start server in background thread. Returns endpoint URL."""
        self._thread = threading.Thread(target=self._run, daemon=True, name="OPCUASim")
        self._thread.start()
        if not self._ready.wait(timeout=15):
            raise TimeoutError("OPC-UA simulator did not start within 15 seconds")
        if self._start_error:
            raise self._start_error
        logger.info(f"OPC-UA simulator thread ready at {self.endpoint}")
        return self.endpoint

    def stop(self) -> None:
        if self._loop and self._sim:
            asyncio.run_coroutine_threadsafe(self._sim.stop(), self._loop).result(timeout=5)
        if self._loop:
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread:
            self._thread.join(timeout=5)
        logger.info("OPC-UA simulator thread stopped")

    def _run(self) -> None:
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        self._sim = OPCUASimulator(host=self.host, port=self.port)
        try:
            self._loop.run_until_complete(self._sim.start())
            self._ready.set()
            self._loop.run_forever()
        except Exception as e:
            self._start_error = e
            self._ready.set()
        finally:
            self._loop.close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *args):
        self.stop()


if __name__ == "__main__":
    import time
    logging.basicConfig(level=logging.INFO)
    sim = OPCUASimulatorThread(port=4840)
    endpoint = sim.start()
    print(f"OPC-UA simulator running at {endpoint}")
    print(f"Mining metric nodes: {list(_MINING_METRICS.keys())}")
    print("Connect with: opc.tcp://127.0.0.1:4840/xeltis/")
    print("Press Ctrl+C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sim.stop()
