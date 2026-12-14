from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import core.remediation_cli as cli

from core.remediation import (
    RemediationOutcome,
    RemediationExecutionResult,
)

from core.remediation_orchestrator import (
    RemediationSummary,
)


def assessment_result(status="PASS"):
    return SimpleNamespace(
        control_id="LSVF-005",
        status=status,
        actual="365" if status == "PASS" else "99999",
        error="Simulated error" if status == "ERROR" else "",
    )


def arguments(apply=False, controls=None):
    return SimpleNamespace(
        target="target",
        apply=apply,
        check=not apply,
        control=controls,
    )


def make_summary(
    before="PASS",
    after="PASS",
    mode="CHECK",
    aborted=False,
):
    return RemediationSummary(
        target="target",
        mode=mode,
        before=[assessment_result(before)],
        after=[assessment_result(after)],
        aborted=aborted,
        error="Simulated abort" if aborted else "",
    )


@pytest.fixture
def orchestrator(monkeypatch):
    instance = Mock()

    monkeypatch.setattr(
        cli,
        "RemediationOrchestrator",
        lambda: instance,
    )

    return instance


@pytest.mark.parametrize(
    "value,expected",
    [
        (None, "N/A"),
        (0, "0.00%"),
        (65, "65.00%"),
        (100, "100.00%"),
    ],
)
def test_percentage_format(value, expected):
    assert cli.format_percentage(value) == expected


@pytest.mark.parametrize(
    "apply,expected_mode",
    [
        (False, "check"),
        (True, "apply"),
    ],
)
def test_execution_mode(
    orchestrator,
    apply,
    expected_mode,
):
    orchestrator.run.return_value = make_summary(
        mode=expected_mode.upper(),
    )

    args = arguments(
        apply=apply,
        controls=["LSVF-005"],
    )

    assert cli.run_remediation(args) == 0

    orchestrator.run.assert_called_once_with(
        target="target",
        mode=expected_mode,
        control_ids=["LSVF-005"],
    )


@pytest.mark.parametrize(
    "before,after,aborted,expected",
    [
        ("PASS", "PASS", False, 0),
        ("FAIL", "PASS", False, 0),
        ("FAIL", "FAIL", False, 1),
        ("ERROR", "PASS", False, 2),
        ("PASS", "ERROR", False, 2),
        ("FAIL", "FAIL", True, 2),
    ],
)
def test_remediation_exit_codes(
    orchestrator,
    before,
    after,
    aborted,
    expected,
):
    orchestrator.run.return_value = make_summary(
        before=before,
        after=after,
        mode="APPLY",
        aborted=aborted,
    )

    assert cli.run_remediation(
        arguments(apply=True)
    ) == expected


@pytest.mark.parametrize(
    "missing",
    ["before", "after"],
)
def test_incomplete_assessment(
    orchestrator,
    missing,
):
    summary = make_summary()

    setattr(summary, missing, [])

    orchestrator.run.return_value = summary

    assert cli.run_remediation(arguments()) == 2


def test_remediation_exception(
    orchestrator,
    capsys,
):
    orchestrator.run.side_effect = (
        RuntimeError("Simulated execution failure")
    )

    assert cli.run_remediation(arguments()) == 2

    assert "Simulated execution failure" in (
        capsys.readouterr().out
    )


def test_keyboard_interrupt(orchestrator):
    orchestrator.run.side_effect = KeyboardInterrupt()

    assert cli.run_remediation(arguments()) == 130


def test_summary_without_remediations(capsys):
    summary = make_summary()

    cli.show_summary(summary)

    output = capsys.readouterr().out

    assert "target" in output
    assert "100.00%" in output
    assert "N/A" in output


@pytest.mark.parametrize(
    "status,exit_code",
    [
        ("REMEDIATED", 0),
        ("CHECK_PASSED", 0),
        ("REMEDIATION_FAILED", 2),
        ("CHECK_FAILED", 2),
        ("ERROR", -1),
    ],
)
def test_summary_with_outcomes(
    capsys,
    status,
    exit_code,
):
    summary = make_summary(
        before="FAIL",
        after="PASS",
        mode="APPLY",
    )

    summary.outcomes.append(
        RemediationOutcome(
            control_id="LSVF-005",
            risk="low",
            before_status="FAIL",
            after_status="PASS",
            before_actual="99999",
            after_actual="365",
            status=status,
            execution=RemediationExecutionResult(
                control_id="LSVF-005",
                target="target",
                mode="APPLY",
                playbook="test.yaml",
                status=status,
                exit_code=exit_code,
                duration=0.5,
            ),
            error="Simulated error" if exit_code else "",
        )
    )

    cli.show_summary(summary)

    output = capsys.readouterr().out

    assert "LSVF-005" in output
    assert "FAIL" in output
    assert "PASS" in output
