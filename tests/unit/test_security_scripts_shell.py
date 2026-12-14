import os
from pathlib import Path
import subprocess

import pytest


CHECKS = Path("checks").resolve()


@pytest.fixture
def mock_bin(tmp_path, monkeypatch):
    directory = tmp_path / "bin"
    directory.mkdir()

    monkeypatch.setenv(
        "PATH",
        f"{directory}:{os.environ['PATH']}",
    )

    return directory


def mock_command(directory, name, source):
    path = directory / name

    path.write_text(
        "#!/bin/sh\n" + source + "\n",
        encoding="utf-8",
    )

    path.chmod(0o755)

    return path


def run_script(filename, *args):
    return subprocess.run(
        ["/bin/sh", str(CHECKS / filename), *args],
        capture_output=True,
        text=True,
        timeout=10,
    )


@pytest.mark.parametrize(
    "active,enabled,expected",
    [
        (0, 0, "COMPLIANT"),
        (1, 0, "NON_COMPLIANT"),
        (0, 1, "NON_COMPLIANT"),
        (1, 1, "NON_COMPLIANT"),
    ],
)
def test_auditd(
    mock_bin,
    active,
    enabled,
    expected,
):
    mock_command(
        mock_bin,
        "systemctl",
        f'''
case "$1" in
    is-active) exit {active} ;;
    is-enabled) exit {enabled} ;;
    *) exit 2 ;;
esac
''',
    )

    result = run_script("check_auditd.sh")

    assert result.returncode == 0
    assert result.stdout.strip() == expected


@pytest.mark.parametrize(
    "status,expected,exit_code",
    [
        ("yes", "SYNCHRONIZED", 0),
        ("no", "NOT_SYNCHRONIZED", 0),
        ("unknown", "", 2),
        ("", "", 2),
    ],
)
def test_time_sync(
    mock_bin,
    status,
    expected,
    exit_code,
):
    mock_command(
        mock_bin,
        "timedatectl",
        f"printf '%s\\n' '{status}'",
    )

    result = run_script("check_time_sync.sh")

    assert result.returncode == exit_code
    assert result.stdout.strip() == expected


def test_time_sync_command_failure(mock_bin):
    mock_command(
        mock_bin,
        "timedatectl",
        "exit 1",
    )

    result = run_script("check_time_sync.sh")

    assert result.returncode != 0
    assert "SYNCHRONIZED" not in result.stdout


@pytest.mark.parametrize(
    "active,enabled,listening,expected",
    [
        (False, False, False, "COMPLIANT"),
        (True, False, False, "NON_COMPLIANT"),
        (False, True, False, "NON_COMPLIANT"),
        (False, False, True, "NON_COMPLIANT"),
    ],
)
def test_telnet(
    mock_bin,
    active,
    enabled,
    listening,
    expected,
):
    mock_command(
        mock_bin,
        "systemctl",
        f'''
case "$1" in
    is-active) exit {int(not active)} ;;
    is-enabled) exit {int(not enabled)} ;;
    *) exit 2 ;;
esac
''',
    )

    mock_command(
        mock_bin,
        "ss",
        "echo 'LISTEN 0 128 0.0.0.0:23'"
        if listening else "exit 0",
    )

    result = run_script("check_telnet.sh")

    assert result.returncode == 0
    assert result.stdout.strip() == expected


@pytest.mark.parametrize(
    "shadow,expected",
    [
        ("root:!:0:0:99999:7:::\n", "0"),
        ("user::0:0:99999:7:::\n", "1"),
        (
            "user1::0:0:99999:7:::\n"
            "user2::0:0:99999:7:::\n",
            "2",
        ),
        (
            "root:!:0:0:99999:7:::\n"
            "user:*:0:0:99999:7:::\n"
            "test:synthetic_hash:0:0:99999:7:::\n",
            "0",
        ),
    ],
)
def test_empty_passwords(
    tmp_path,
    shadow,
    expected,
):
    shadow_file = tmp_path / "shadow"

    shadow_file.write_text(
        shadow,
        encoding="utf-8",
    )

    source = (
        CHECKS / "check_empty_passwords.sh"
    ).read_text(encoding="utf-8")

    assert source.count("/etc/shadow") == 1

    source = source.replace(
        "/etc/shadow",
        str(shadow_file),
    )

    script = tmp_path / "check.sh"

    script.write_text(source, encoding="utf-8")

    result = subprocess.run(
        ["/bin/sh", str(script)],
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == 0
    assert result.stdout.strip() == expected


def test_empty_passwords_rejects_arguments():
    result = run_script(
        "check_empty_passwords.sh",
        "unexpected",
    )

    assert result.returncode == 2
    assert not result.stdout


def run_isolated_script(
    tmp_path,
    filename,
    replacements,
):
    source = (CHECKS / filename).read_text(
        encoding="utf-8"
    )

    for original, replacement in replacements.items():
        assert original in source

        source = source.replace(
            original,
            str(replacement),
        )

    script = tmp_path / "isolated_check.sh"

    script.write_text(
        source,
        encoding="utf-8",
    )

    return subprocess.run(
        ["/bin/sh", str(script)],
        capture_output=True,
        text=True,
        timeout=10,
    )


@pytest.mark.parametrize(
    "status,expected,exit_code",
    [
        ("Status: active", "ACTIVE", 0),
        ("Status: inactive", "INACTIVE", 0),
        ("unexpected", "", 2),
        (None, "NOT_INSTALLED", 0),
    ],
)
def test_firewall(
    tmp_path,
    mock_bin,
    status,
    expected,
    exit_code,
):
    ufw = mock_bin / "ufw"

    if status is not None:
        mock_command(
            mock_bin,
            "ufw",
            f"printf '%s\\n' '{status}'",
        )

    result = run_isolated_script(
        tmp_path,
        "check_firewall.sh",
        {"/usr/sbin/ufw": ufw},
    )

    assert result.returncode == exit_code
    assert result.stdout.strip() == expected


@pytest.mark.parametrize(
    "kernel,active,enabled,expected",
    [
        ("Y", 0, 0, "COMPLIANT"),
        ("N", 0, 0, "NON_COMPLIANT"),
        ("Y", 1, 0, "NON_COMPLIANT"),
        ("Y", 0, 1, "NON_COMPLIANT"),
        (None, 0, 0, "NOT_AVAILABLE"),
    ],
)
def test_apparmor(
    tmp_path,
    mock_bin,
    kernel,
    active,
    enabled,
    expected,
):
    parameter = tmp_path / "enabled"

    if kernel is not None:
        parameter.write_text(kernel)

    mock_command(
        mock_bin,
        "systemctl",
        f'''
case "$1" in
    is-active) exit {active} ;;
    is-enabled) exit {enabled} ;;
    *) exit 2 ;;
esac
''',
    )

    result = run_isolated_script(
        tmp_path,
        "check_apparmor.sh",
        {
            "/sys/module/apparmor/parameters/enabled":
                parameter,
        },
    )

    assert result.returncode == 0
    assert result.stdout.strip() == expected


@pytest.mark.parametrize(
    "active,directory_exists,boots,expected",
    [
        (
            True,
            True,
            "0 0123456789abcdef0123456789abcdef date",
            "COMPLIANT",
        ),
        (False, True, "", "NON_COMPLIANT"),
        (True, False, "", "NON_COMPLIANT"),
        (True, True, "", "NON_COMPLIANT"),
        (True, True, "IDX BOOT ID", "NON_COMPLIANT"),
    ],
)
def test_journal_persistence(
    tmp_path,
    mock_bin,
    active,
    directory_exists,
    boots,
    expected,
):
    journal = tmp_path / "journal"

    if directory_exists:
        journal.mkdir()

    mock_command(
        mock_bin,
        "systemctl",
        f"exit {int(not active)}",
    )

    mock_command(
        mock_bin,
        "journalctl",
        f"printf '%s\\n' '{boots}'",
    )

    result = run_isolated_script(
        tmp_path,
        "check_journal_persistence.sh",
        {"/var/log/journal": journal},
    )

    assert result.returncode == 0
    assert result.stdout.strip() == expected
