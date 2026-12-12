"""
tests/simulators/serial_sim.py — XELTIS Virtual Serial Port Simulator
=======================================================================
Creates a Unix pseudoterminal (pty) pair and runs a background thread that
responds to ASCII commands — simulating a lab instrument or GPS module.

TESTED_AGAINST: protocol_simulator (pty virtual serial port — Unix/macOS only)

Supported commands (ASCII, terminated with CR or LF):
    ID       → "XELTIS-pH-PROBE v1.0\\r\\n"
    ?        → "XELTIS-pH-PROBE v1.0\\r\\n"
    READ     → "pH=6.85,TEMP=25.3,CAL=VALID\\r\\n"
    STATUS   → "STATUS=OK,CAL_DAYS=14,PROBE=GOOD\\r\\n"
    NMEA     → emits one $GPGGA sentence
    <other>  → "ERR=UNKNOWN_COMMAND\\r\\n"

Usage:
    sim = SerialSimulator()
    master_port, slave_port = sim.start()
    # slave_port is the /dev/pts/N path to open in SerialAdapter
    ser = serial.Serial(slave_port, 9600, timeout=2)
    sim.stop()

Or as context manager:
    with SerialSimulator() as (master_fd, slave_port):
        ...

NOTE: pty is Unix/macOS only. On Windows, use a virtual COM port tool.
"""

from __future__ import annotations

import os
import sys
import threading
import time
import logging
from typing import Optional, Tuple

logger = logging.getLogger("XELTIS_SERIAL_SIM")

# Simulated instrument responses
_RESPONSES = {
    "ID":     b"XELTIS-pH-PROBE v1.0\r\n",
    "?":      b"XELTIS-pH-PROBE v1.0\r\n",
    "READ":   b"pH=6.85,TEMP=25.3,CAL=VALID\r\n",
    "STATUS": b"STATUS=OK,CAL_DAYS=14,PROBE=GOOD\r\n",
    "NMEA":   b"$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47\r\n",
}

_NMEA_SENTENCE = (
    b"$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47\r\n"
)


class SerialSimulator:
    """
    Virtual serial port simulator using Unix pty.
    The 'master' side is owned by this simulator.
    The 'slave' side (/dev/pts/N or /dev/ttys...) is opened by the test client.
    """

    def __init__(self):
        if sys.platform == "win32":
            raise OSError("SerialSimulator requires Unix/macOS (pty not available on Windows)")
        self._master_fd: Optional[int] = None
        self._slave_port: Optional[str] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._ready = threading.Event()

    def start(self) -> Tuple[int, str]:
        """
        Create pty pair and start responding to commands.
        Returns: (master_fd, slave_port_path)
        """
        import pty
        import tty

        master_fd, slave_fd = pty.openpty()
        self._master_fd = master_fd
        self._slave_port = os.ttyname(slave_fd)
        # Set raw mode on master so we receive raw bytes
        try:
            tty.setraw(master_fd)
        except Exception:
            pass

        self._thread = threading.Thread(
            target=self._run, args=(master_fd,), daemon=True, name="SerialSim"
        )
        self._thread.start()
        self._ready.wait(timeout=5)
        logger.info(f"Serial simulator started. Slave port: {self._slave_port}")
        return master_fd, self._slave_port

    def stop(self) -> None:
        """Stop the simulator and close the pty."""
        self._stop.set()
        if self._master_fd is not None:
            try:
                os.close(self._master_fd)
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=3)
        logger.info("Serial simulator stopped")

    @property
    def slave_port(self) -> Optional[str]:
        return self._slave_port

    def _run(self, master_fd: int) -> None:
        """Read commands from master pty and write responses."""
        self._ready.set()
        buf = b""
        while not self._stop.is_set():
            try:
                import select
                r, _, _ = select.select([master_fd], [], [], 0.1)
                if not r:
                    continue
                chunk = os.read(master_fd, 256)
                if not chunk:
                    break
                buf += chunk
                # Process complete lines
                while b"\r" in buf or b"\n" in buf:
                    for delim in (b"\r\n", b"\r", b"\n"):
                        idx = buf.find(delim)
                        if idx >= 0:
                            line = buf[:idx].decode("ascii", errors="replace").strip().upper()
                            buf = buf[idx + len(delim):]
                            response = _RESPONSES.get(line, f"ERR=UNKNOWN_COMMAND({line})\r\n".encode())
                            try:
                                os.write(master_fd, response)
                            except OSError:
                                return
                            break
                    else:
                        break
            except OSError:
                break
            except Exception as e:
                logger.debug(f"Serial sim read error: {e}")
                break

    def __enter__(self):
        return self.start()

    def __exit__(self, *args):
        self.stop()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    if sys.platform == "win32":
        print("pty simulator not available on Windows")
        sys.exit(1)

    import serial

    sim = SerialSimulator()
    _, slave_port = sim.start()
    print(f"Virtual serial port: {slave_port}")
    print("Opening client connection...")

    ser = serial.Serial(slave_port, 9600, timeout=2)
    for cmd in ["ID", "READ", "STATUS", "NMEA", "UNKNOWN"]:
        ser.write((cmd + "\r\n").encode())
        resp = ser.readline().decode("ascii", errors="replace").strip()
        print(f"  {cmd!r:12s} → {resp!r}")

    ser.close()
    sim.stop()
    print("Done.")
