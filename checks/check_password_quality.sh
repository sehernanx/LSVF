#!/bin/sh

set -eu

PAM_FILE=/etc/pam.d/common-password

if [ ! -r "$PAM_FILE" ]; then
    echo "Cannot read PAM configuration" >&2
    exit 2
fi

exec /usr/bin/python3 - <<'PY'
from pathlib import Path
import re

pam = Path("/etc/pam.d/common-password")
lines = [
    line.split("#", 1)[0].strip()
    for line in pam.read_text().splitlines()
]

modules = [
    line.split()
    for line in lines
    if re.match(
        r"^password\s+(required|requisite)\s+"
        r"pam_pwquality\.so(?:\s|$)",
        line
    )
]

if not modules:
    print("NOT_CONFIGURED")
    raise SystemExit(0)

settings = {
    "minlen": "8",
    "dcredit": "0",
    "ucredit": "0",
    "lcredit": "0",
    "ocredit": "0",
    "enforcing": "1"
}

directory = Path("/etc/security/pwquality.conf.d")
files = sorted(directory.glob("*.conf"))
files.append(Path("/etc/security/pwquality.conf"))

for path in files:
    if not path.exists():
        continue

    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()

        if "=" in line:
            key, value = line.split("=", 1)
            settings[key.strip()] = value.strip()

for argument in modules[0][3:]:
    if "=" in argument:
        key, value = argument.split("=", 1)
        settings[key] = value

    elif argument == "enforce_for_root":
        settings[argument] = "1"

compliant = (
    int(settings["minlen"]) >= 14
    and int(settings["enforcing"]) == 1
    and all(
        int(settings[key]) <= 0
        for key in (
            "dcredit", "ucredit",
            "lcredit", "ocredit"
        )
    )
)

print("COMPLIANT" if compliant else "NON_COMPLIANT")
PY
