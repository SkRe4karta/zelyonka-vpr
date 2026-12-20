"""Apply a generated config to the locally running AmneziaWG UAPI."""
import pathlib
import re
import socket
import sys
import time

unit = sys.argv[1]
if not re.fullmatch(r"zv[0-9a-f]{13}", unit):
    raise SystemExit(2)
config = pathlib.Path("/etc/zelyonka-vpr", unit, "config").read_bytes()
for _ in range(100):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(4)
        try:
            channel.connect(f"/var/run/amneziawg/{unit}.sock")
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(0.1)
            continue
        channel.sendall(b"set=1\n" + config.rstrip(b"\n") + b"\n\n")
        with channel.makefile("rb") as result:
            if result.readline(128) != b"errno=0\n":
                raise SystemExit(1)
        break
else:
    raise SystemExit(1)
