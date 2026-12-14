#!/usr/bin/env python3
"""Timestamped serial logger for display LDR/calibration lines.

Holds /dev/ttyUSB0, so kill this process before the next pio upload:
  kill $(cat /home/hp/home/projects/fidokey/ldr_cal_log.pid)
"""
import os
import sys
import time
from datetime import datetime
from pathlib import Path

import serial

PORT = "/dev/ttyUSB0"
LOG = Path("/home/hp/home/projects/fidokey/ldr_cal_log.txt")
PID = Path("/home/hp/home/projects/fidokey/ldr_cal_log.pid")


def main():
    PID.write_text(str(os.getpid()) + "\n")
    # Opening a CH340 may pulse DTR once; after that, leave the port alone.
    ser = serial.Serial(PORT, 115200, timeout=1)
    with LOG.open("a", encoding="utf-8") as f:
        start = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        f.write(f"===== logger start {start} Asia/Calcutta pid={os.getpid()} =====\n")
        f.flush()
        buf = ""
        while True:
            data = ser.read(1024)
            if data:
                buf += data.decode("utf-8", errors="replace")
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    f.write(f"{ts} {line.rstrip()}\n")
                    f.flush()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.stderr.write(f"logger error: {exc}\n")
        raise
