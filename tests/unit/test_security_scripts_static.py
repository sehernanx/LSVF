from pathlib import Path
import subprocess

import pytest


SCRIPTS = sorted(Path("checks").glob("*.sh"))


def test_script_catalog_size():
    assert len(SCRIPTS) == 10


@pytest.mark.parametrize("script", SCRIPTS)
def test_shell_syntax(script):
    result = subprocess.run(
        ["/bin/sh", "-n", str(script)],
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("script", SCRIPTS)
def test_script_header(script):
    source = script.read_text(encoding="utf-8")

    assert source.startswith("#!/bin/sh\n")
    assert "set -eu" in source.splitlines()


@pytest.mark.parametrize(
    "filename",
    [
        "check_listening_ports.sh",
        "check_password_quality.sh",
        "check_security_updates.sh",
    ],
)
def test_embedded_python_syntax(filename):
    script = Path("checks") / filename

    source = script.read_text(encoding="utf-8")

    python_source = source.split(
        "<<'PY'\n", 1
    )[1].rsplit("\nPY", 1)[0]

    compile(
        python_source,
        str(script),
        "exec",
    )
