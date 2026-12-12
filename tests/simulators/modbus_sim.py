"""
tests/simulators/modbus_sim.py — XELTIS Modbus TCP Simulator
=============================================================
Runs a local pymodbus 3.x ModbusTcpServer on a random port with known register values
simulating a pH/temperature/calibration probe.

TESTED_AGAINST: protocol_simulator (pymodbus ModbusTcpServer on localhost)

Register map (slave 1, function code 3 — holding registers):
  100  pH × 100            (685  → 6.85 pH)
  101  Temperature × 10    (253  → 25.3 °C)
  102  Calibration status  (1    → valid, 0 = expired)
  103  Probe condition     (0    → good, 1 = warning, 2 = error)

Usage:
    sim = ModbusSimulator()
    host, port = sim.start()
    # ... run your test ...
    sim.stop()

Or as context manager:
    with ModbusSimulator() as (host, port):
        client = ModbusTcpClient(host, port=port)
        ...
"""

from __future__ import annotations

import threading
import time
import logging
import socket

logger = logging.getLogger("XELTIS_MODBUS_SIM")

# Simulated register values.
# ModbusSequentialDataBlock(start=1, values) uses 0-based indexing on values:
# client register N → values[N]  (the start=1 only shifts the valid address range)
_REGISTER_COUNT = 200
_INITIAL_REGISTERS = [0] * _REGISTER_COUNT
_INITIAL_REGISTERS[100] = 685   # register 100: pH × 100 = 6.85
_INITIAL_REGISTERS[101] = 253   # register 101: Temp × 10 = 25.3 °C
_INITIAL_REGISTERS[102] = 1     # register 102: calibration valid
_INITIAL_REGISTERS[103] = 0     # register 103: probe condition: good

# Input registers (FC04)
_INPUT_REGISTERS = [0] * _REGISTER_COUNT
_INPUT_REGISTERS[100] = 714     # register 100: pH 7.14
_INPUT_REGISTERS[101] = 198     # register 101: 19.8 °C


def _get_free_port() -> int:
    """Find a free TCP port on localhost."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ModbusSimulator:
    """
    Wraps pymodbus 3.x StartTcpServer in a background thread.
    Uses SimDevice/SimData API (new pymodbus 3.x approach).
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self.port = port if port != 0 else _get_free_port()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._ready = threading.Event()

    def start(self) -> tuple[str, int]:
        """Start the simulator server in a background thread. Returns (host, port)."""
        self._thread = threading.Thread(target=self._run, daemon=True, name="ModbusSim")
        self._thread.start()
        # Wait for server to be ready
        if not self._ready.wait(timeout=10):
            raise TimeoutError("Modbus simulator did not start within 10 seconds")
        logger.info(f"Modbus simulator started on {self.host}:{self.port}")
        return self.host, self.port

    def stop(self) -> None:
        """Stop the simulator."""
        self._stop_event.set()
        try:
            from pymodbus.server import ServerStop
            ServerStop()
        except Exception:
            pass
        if self._thread:
            self._thread.join(timeout=5)
        logger.info("Modbus simulator stopped")

    def _run(self) -> None:
        """Run the pymodbus server."""
        try:
            from pymodbus.simulator.simdata import DataType, SimData
            from pymodbus.simulator.simdevice import SimDevice
            from pymodbus.server import StartTcpServer

            # Build SimDevice with known register values using new pymodbus 3.x API
            # Shared register block: address 0, 200 registers, default value 0
            hr_data = [
                SimData(address=0, count=_REGISTER_COUNT, values=0, datatype=DataType.REGISTERS),
                # Override pH, temp, calibration, probe registers
                SimData(address=100, values=685, datatype=DataType.REGISTERS),
                SimData(address=101, values=253, datatype=DataType.REGISTERS),
                SimData(address=102, values=1,   datatype=DataType.REGISTERS),
                SimData(address=103, values=0,   datatype=DataType.REGISTERS),
            ]
            device = SimDevice(id=0, simdata=hr_data)
            self._ready.set()
            StartTcpServer(
                [device],
                address=(self.host, self.port),
            )
        except Exception as e:
            logger.error(f"Modbus simulator error: {e}")
            self._ready.set()  # unblock start() even on failure

    def __enter__(self):
        return self.start()

    def __exit__(self, *args):
        self.stop()


class ModbusSimulatorLegacy:
    """
    Alternative simulator using the deprecated-but-still-functional
    ModbusServerContext API (pymodbus 3.x with deprecation warnings).
    Use this if SimDevice API has issues.
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self.port = port if port != 0 else _get_free_port()
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()

    def start(self) -> tuple[str, int]:
        self._thread = threading.Thread(target=self._run, daemon=True, name="ModbusSimLegacy")
        self._thread.start()
        if not self._ready.wait(timeout=10):
            raise TimeoutError("Modbus simulator (legacy) did not start within 10 seconds")
        logger.info(f"Modbus simulator (legacy) started on {self.host}:{self.port}")
        return self.host, self.port

    def stop(self) -> None:
        try:
            from pymodbus.server import ServerStop
            ServerStop()
        except Exception:
            pass
        if self._thread:
            self._thread.join(timeout=5)

    def _run(self) -> None:
        try:
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                from pymodbus.datastore import (
                    ModbusDeviceContext,
                    ModbusSequentialDataBlock,
                    ModbusServerContext,
                )
                from pymodbus.server import StartTcpServer

                # pymodbus 3.x: address must be >= 1
                hr = ModbusSequentialDataBlock(1, _INITIAL_REGISTERS)
                ir = ModbusSequentialDataBlock(1, _INPUT_REGISTERS)
                co = ModbusSequentialDataBlock(1, [False] * 50)
                di = ModbusSequentialDataBlock(1, [False] * 50)
                store = ModbusDeviceContext(hr=hr, ir=ir, co=co, di=di)
                context = ModbusServerContext(devices=store, single=True)

            self._ready.set()
            StartTcpServer(context, address=(self.host, self.port))
        except Exception as e:
            logger.error(f"Modbus simulator (legacy) error: {e}")
            self._ready.set()

    def __enter__(self):
        return self.start()

    def __exit__(self, *args):
        self.stop()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    sim = ModbusSimulator(port=5020)
    host, port = sim.start()
    print(f"Modbus simulator running on {host}:{port}")
    print("Registers:")
    print(f"  100 (pH x100):       {_INITIAL_REGISTERS[100]}  → pH {_INITIAL_REGISTERS[100]/100:.2f}")
    print(f"  101 (Temp x10):      {_INITIAL_REGISTERS[101]}  → {_INITIAL_REGISTERS[101]/10:.1f} °C")
    print(f"  102 (Cal status):    {_INITIAL_REGISTERS[102]}  (1=valid)")
    print(f"  103 (Probe cond):    {_INITIAL_REGISTERS[103]}  (0=good)")
    print("Press Ctrl+C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sim.stop()
