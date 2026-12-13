#!/bin/sh

set -eu

export LC_ALL=C

exec /usr/bin/python3 - <<'PY'
import apt
import apt_pkg
from pathlib import Path

metadata = Path("/var/lib/apt/lists")

security_indexes = list(
    metadata.glob("*-security_*Packages*")
)

if not security_indexes:
    raise SystemExit(
        "Security repository metadata unavailable"
    )

cache = apt.Cache()
pending = []

for package in cache:
    if not package.is_installed:
        continue

    installed = package.installed.version

    for version in package.versions:
        if apt_pkg.version_compare(
            version.version, installed
        ) <= 0:
            continue

        is_security = any(
            origin.archive.endswith("-security")
            and origin.origin == "Ubuntu"
            for origin in version.origins
        )

        if is_security:
            pending.append(package.name)
            break

print(len(set(pending)))
PY
