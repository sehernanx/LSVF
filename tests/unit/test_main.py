import sys
from unittest.mock import Mock
from types import SimpleNamespace

import pytest

import main


def assessment_result(status="PASS"):
    return SimpleNamespace(
        control_id="LSVF-005",
        name="Password expiration policy",
        category="authentication",
        severity="medium",
        expected="365",
        actual="365" if status == "PASS" else "99999",
        status=status,
        duration=0.1,
        error="Simulated error" if status == "ERROR" else "",
    )


@pytest.mark.parametrize(
    "status,expected_exit",
    [
        ("PASS", 0),
        ("FAIL", 1),
        ("ERROR", 2),
    ],
)
def test_assessment_exit_codes(
    monkeypatch,
    capsys,
    status,
    expected_exit,
):
    orchestrator = Mock()

    orchestrator.assess.return_value = [
        assessment_result(status),
    ]

    monkeypatch.setattr(
        main,
        "Orchestrator",
        lambda: orchestrator,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", "assess", "--target", "target"],
    )

    assert main.main() == expected_exit

    orchestrator.assess.assert_called_once_with(
        "target",
        "controls/",
    )

    output = capsys.readouterr().out

    assert "Total controls: 1" in output
    assert status in output


def test_assessment_exception(monkeypatch, capsys):
    orchestrator = Mock()

    orchestrator.assess.side_effect = (
        RuntimeError("Simulated connection failure")
    )

    monkeypatch.setattr(
        main,
        "Orchestrator",
        lambda: orchestrator,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", "assess", "--target", "target"],
    )

    assert main.main() == 2

    assert "Simulated connection failure" in (
        capsys.readouterr().out
    )


@pytest.mark.parametrize(
    "arguments",
    [
        [],
        ["unknown"],
        ["assess"],
        ["remediate"],
        ["remediate", "--target", "target"],
        [
            "remediate",
            "--target",
            "target",
            "--check",
            "--apply",
        ],
    ],
)
def test_invalid_arguments(monkeypatch, arguments):
    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", *arguments],
    )

    with pytest.raises(SystemExit) as error:
        main.main()

    assert error.value.code == 2


@pytest.mark.parametrize(
    "flag",
    ["--check", "--apply"],
)
def test_remediation_dispatch(monkeypatch, flag):
    import core.remediation_cli as cli

    runner = Mock(return_value=0)

    monkeypatch.setattr(
        cli,
        "run_remediation",
        runner,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "main.py",
            "remediate",
            "--target",
            "target",
            flag,
            "--control",
            "LSVF-005",
            "--control",
            "LSVF-017",
        ],
    )

    assert main.main() == 0

    runner.assert_called_once()

    args = runner.call_args.args[0]

    assert args.target == "target"
    assert args.control == ["LSVF-005", "LSVF-017"]
    assert args.check == (flag == "--check")
    assert args.apply == (flag == "--apply")


def test_help(monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", "--help"],
    )

    with pytest.raises(SystemExit) as error:
        main.main()

    assert error.value.code == 0

    output = capsys.readouterr().out

    assert "assess" in output
    assert "remediate" in output


def test_empty_assessment_returns_error(
    monkeypatch,
    capsys,
):
    orchestrator = Mock()

    orchestrator.assess.return_value = []

    monkeypatch.setattr(
        main,
        "Orchestrator",
        lambda: orchestrator,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", "assess", "--target", "target"],
    )

    assert main.main() == 2
