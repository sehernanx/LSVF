#!/bin/sh

set -eu

exec /usr/bin/python3 - <<'PY'
import subprocess
import ipaddress

result = subprocess.run(
    ["ss", "-H", "-lntu"],
    capture_output=True,
    text=True,
    check=True
)

unexpected = []

for line in result.stdout.splitlines():
    fields = line.split()

    protocol = fields[0]
    endpoint = fields[4]

    address, port = endpoint.rsplit(":", 1)
    port = int(port)

    address = address.strip("[]")
    address, _, interface = address.partition("%")

    try:
        loopback = ipaddress.ip_address(
            address
        ).is_loopback
    except ValueError:
        loopback = False

    allowed = (
        (protocol == "tcp" and port == 22)
        or
        (protocol in ("tcp", "udp")
         and port == 53 and loopback)
        or
        (protocol == "udp" and port == 68
         and interface == "enp0s3")
        or
        (protocol == "udp" and port == 323
         and loopback)
    )

    if not allowed:
        unexpected.append(f"{protocol} {endpoint}")

if unexpected:
    print("UNEXPECTED: " + ", ".join(unexpected))
else:
    print("COMPLIANT")
PY
