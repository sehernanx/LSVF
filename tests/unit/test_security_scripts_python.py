from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import subprocess
import sys

import pytest


CHECKS = Path("checks")


def embedded_python(filename):
    source = (CHECKS / filename).read_text(
        encoding="utf-8"
    )

    return source.split(
        "<<'PY'\n", 1
    )[1].rsplit("\nPY", 1)[0]


def execute_python(filename, source=None):
    if source is None:
        source = embedded_python(filename)

    exec(
        compile(source, filename, "exec"),
        {"__name__": "__main__"},
    )


@pytest.mark.parametrize(
    "protocol,endpoint,expected",
    [
        ("tcp", "0.0.0.0:22", "COMPLIANT"),
        ("tcp", "[::]:22", "COMPLIANT"),
        ("tcp", "127.0.0.53:53", "COMPLIANT"),
        ("udp", "127.0.0.53:53", "COMPLIANT"),
        ("udp", "[::1]:53", "COMPLIANT"),
        ("udp", "10.0.2.15%enp0s3:68", "COMPLIANT"),
        ("udp", "127.0.0.1:323", "COMPLIANT"),
        ("tcp", "0.0.0.0:23", "UNEXPECTED"),
        ("tcp", "0.0.0.0:80", "UNEXPECTED"),
        ("tcp", "[::]:443", "UNEXPECTED"),
        ("udp", "0.0.0.0:53", "UNEXPECTED"),
        ("udp", "10.0.2.15%enp0s8:68", "UNEXPECTED"),
        ("udp", "0.0.0.0:323", "UNEXPECTED"),
        ("udp", "*:9999", "UNEXPECTED"),
    ],
)
def test_listening_ports(
    monkeypatch,
    capsys,
    protocol,
    endpoint,
    expected,
):
    output = (
        f"{protocol} LISTEN 0 128 "
        f"{endpoint} 0.0.0.0:*\n"
    )

    runner = Mock(
        return_value=SimpleNamespace(stdout=output)
    )

    monkeypatch.setattr(
        subprocess,
        "run",
        runner,
    )

    execute_python("check_listening_ports.sh")

    assert capsys.readouterr().out.strip().startswith(
        expected
    )

    runner.assert_called_once_with(
        ["ss", "-H", "-lntu"],
        capture_output=True,
        text=True,
        check=True,
    )


def test_no_listening_ports(monkeypatch, capsys):
    monkeypatch.setattr(
        subprocess,
        "run",
        Mock(
            return_value=SimpleNamespace(stdout="")
        ),
    )

    execute_python("check_listening_ports.sh")

    assert capsys.readouterr().out.strip() == "COMPLIANT"


def test_listening_ports_command_failure(monkeypatch):
    monkeypatch.setattr(
        subprocess,
        "run",
        Mock(
            side_effect=subprocess.CalledProcessError(
                1,
                ["ss"],
            )
        ),
    )

    with pytest.raises(subprocess.CalledProcessError):
        execute_python("check_listening_ports.sh")


@pytest.mark.parametrize(
    "pam,configuration,expected",
    [
        (
            "password requisite pam_pwquality.so",
            "minlen = 14",
            "COMPLIANT",
        ),
        (
            "password required pam_pwquality.so",
            "minlen = 16",
            "COMPLIANT",
        ),
        (
            "password requisite pam_pwquality.so",
            "minlen = 13",
            "NON_COMPLIANT",
        ),
        (
            "password requisite pam_pwquality.so",
            "minlen = 14\nenforcing = 0",
            "NON_COMPLIANT",
        ),
        (
            "password requisite pam_pwquality.so",
            "minlen = 14\ndcredit = 1",
            "NON_COMPLIANT",
        ),
        (
            "password requisite pam_pwquality.so",
            "minlen = 14\ndcredit = -1",
            "COMPLIANT",
        ),
        (
            "password requisite pam_pwquality.so minlen=8",
            "minlen = 14",
            "NON_COMPLIANT",
        ),
        (
            "password requisite pam_pwquality.so minlen=16",
            "minlen = 8",
            "COMPLIANT",
        ),
        (
            "# password requisite pam_pwquality.so",
            "minlen = 14",
            "NOT_CONFIGURED",
        ),
        (
            "password sufficient pam_pwquality.so",
            "minlen = 14",
            "NOT_CONFIGURED",
        ),
        (
            "password required pam_unix.so",
            "minlen = 14",
            "NOT_CONFIGURED",
        ),
    ],
)
def test_password_quality(
    tmp_path,
    capsys,
    pam,
    configuration,
    expected,
):
    pam_file = tmp_path / "common-password"
    pam_file.write_text(pam + "\n")

    config_file = tmp_path / "pwquality.conf"
    config_file.write_text(configuration + "\n")

    config_dir = tmp_path / "pwquality.conf.d"
    config_dir.mkdir()

    source = embedded_python(
        "check_password_quality.sh"
    )

    replacements = {
        "/etc/pam.d/common-password": pam_file,
        "/etc/security/pwquality.conf.d": config_dir,
        "/etc/security/pwquality.conf": config_file,
    }

    for original, replacement in replacements.items():
        source = source.replace(
            original,
            str(replacement),
        )

    try:
        execute_python(
            "check_password_quality.sh",
            source,
        )
    except SystemExit as error:
        assert error.code == 0
        assert expected == "NOT_CONFIGURED"

    assert capsys.readouterr().out.strip() == expected


def fake_package(
    name,
    installed=True,
    installed_version="1",
    available_version="2",
    archive="ubuntu-security",
    origin="Ubuntu",
):
    return SimpleNamespace(
        name=name,
        is_installed=installed,
        installed=SimpleNamespace(
            version=installed_version,
        ),
        versions=[
            SimpleNamespace(
                version=available_version,
                origins=[
                    SimpleNamespace(
                        archive=archive,
                        origin=origin,
                    )
                ],
            )
        ],
    )


@pytest.mark.parametrize(
    "packages,expected",
    [
        ([], "0"),
        ([fake_package("test")], "1"),
        (
            [
                fake_package("test1"),
                fake_package("test2"),
            ],
            "2",
        ),
        (
            [fake_package("test", installed=False)],
            "0",
        ),
        (
            [fake_package("test", available_version="1")],
            "0",
        ),
        (
            [fake_package("test", available_version="0")],
            "0",
        ),
        (
            [fake_package("test", archive="ubuntu-updates")],
            "0",
        ),
        (
            [fake_package("test", origin="ThirdParty")],
            "0",
        ),
        (
            [
                fake_package("test"),
                fake_package("test"),
            ],
            "1",
        ),
    ],
)
def test_security_updates(
    tmp_path,
    monkeypatch,
    capsys,
    packages,
    expected,
):
    metadata = tmp_path / "lists"
    metadata.mkdir()

    (
        metadata / "ubuntu-security_main_Packages"
    ).touch()

    monkeypatch.setitem(
        sys.modules,
        "apt",
        SimpleNamespace(
            Cache=lambda: packages,
        ),
    )

    monkeypatch.setitem(
        sys.modules,
        "apt_pkg",
        SimpleNamespace(
            version_compare=lambda a, b: int(a) - int(b),
        ),
    )

    source = embedded_python(
        "check_security_updates.sh"
    ).replace(
        "/var/lib/apt/lists",
        str(metadata),
    )

    execute_python(
        "check_security_updates.sh",
        source,
    )

    assert capsys.readouterr().out.strip() == expected


def test_security_metadata_unavailable(
    tmp_path,
    monkeypatch,
):
    cache = Mock()

    monkeypatch.setitem(
        sys.modules,
        "apt",
        SimpleNamespace(Cache=cache),
    )

    monkeypatch.setitem(
        sys.modules,
        "apt_pkg",
        SimpleNamespace(),
    )

    source = embedded_python(
        "check_security_updates.sh"
    ).replace(
        "/var/lib/apt/lists",
        str(tmp_path),
    )

    with pytest.raises(
        SystemExit,
        match="Security repository metadata unavailable",
    ):
        execute_python(
            "check_security_updates.sh",
            source,
        )

    cache.assert_not_called()
