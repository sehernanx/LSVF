import sys
from argparse import Namespace
from pathlib import Path
from unittest.mock import Mock

import pytest

import main as main_cli

from core import reporting_cli
from core import remediation_cli
from core.assessment import AssessmentResult
from core.remediation_orchestrator import RemediationSummary


def make_result(status="PASS"):
    return AssessmentResult(
        control_id="LSVF-001",
        name="SSH root login",
        category="SSH",
        severity="high",
        status=status,
        expected="no",
        actual="no" if status == "PASS" else "yes",
        command="sshd -T",
        duration=0.1,
        error="Synthetic error" if status == "ERROR" else "",
    )


@pytest.mark.parametrize(
    "report_format",
    ["json", "html", "all"],
)
@pytest.mark.parametrize(
    "status,expected_exit",
    [
        ("PASS", 0),
        ("FAIL", 1),
        ("ERROR", 2),
    ],
)
def test_main_assessment_reporting(
    monkeypatch,
    report_format,
    status,
    expected_exit,
):
    results = [make_result(status)]

    orchestrator = Mock()
    orchestrator.assess.return_value = results

    monkeypatch.setattr(
        main_cli,
        "Orchestrator",
        lambda: orchestrator,
    )

    generator = Mock(
        return_value=[Path("/tmp/report.json")]
    )

    display = Mock()

    monkeypatch.setattr(
        reporting_cli,
        "generate_assessment_reports",
        generator,
    )

    monkeypatch.setattr(
        reporting_cli,
        "show_report_paths",
        display,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "main.py",
            "assess",
            "--target",
            "target",
            "--report",
            report_format,
        ],
    )

    assert main_cli.main() == expected_exit

    generator.assert_called_once_with(
        "target",
        results,
        report_format,
    )

    display.assert_called_once()


def test_empty_assessment_skips_reporting(
    monkeypatch,
):
    orchestrator = Mock()
    orchestrator.assess.return_value = []

    monkeypatch.setattr(
        main_cli,
        "Orchestrator",
        lambda: orchestrator,
    )

    generator = Mock()

    monkeypatch.setattr(
        reporting_cli,
        "generate_assessment_reports",
        generator,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "main.py",
            "assess",
            "--target",
            "target",
            "--report",
            "all",
        ],
    )

    assert main_cli.main() == 2

    generator.assert_not_called()


def test_assessment_reporting_failure(
    monkeypatch,
):
    orchestrator = Mock()

    orchestrator.assess.return_value = [
        make_result()
    ]

    monkeypatch.setattr(
        main_cli,
        "Orchestrator",
        lambda: orchestrator,
    )

    generator = Mock(
        side_effect=OSError("Synthetic disk failure")
    )

    monkeypatch.setattr(
        reporting_cli,
        "generate_assessment_reports",
        generator,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "main.py",
            "assess",
            "--target",
            "target",
            "--report",
            "all",
        ],
    )

    assert main_cli.main() == 2

    generator.assert_called_once()


@pytest.mark.parametrize(
    "report_format",
    ["json", "html", "all"],
)
@pytest.mark.parametrize(
    "apply",
    [False, True],
)
def test_remediation_reporting(
    monkeypatch,
    report_format,
    apply,
):
    summary = RemediationSummary(
        target="target",
        mode="APPLY" if apply else "CHECK",
        before=[make_result()],
        after=[make_result()],
    )

    orchestrator = Mock()
    orchestrator.run.return_value = summary

    monkeypatch.setattr(
        remediation_cli,
        "RemediationOrchestrator",
        lambda: orchestrator,
    )

    generator = Mock(
        return_value=[Path("/tmp/remediation.json")]
    )

    display = Mock()

    monkeypatch.setattr(
        reporting_cli,
        "generate_remediation_reports",
        generator,
    )

    monkeypatch.setattr(
        reporting_cli,
        "show_report_paths",
        display,
    )

    args = Namespace(
        target="target",
        apply=apply,
        check=not apply,
        control=None,
        report=report_format,
    )

    assert remediation_cli.run_remediation(args) == 0

    generator.assert_called_once_with(
        summary,
        report_format,
    )

    display.assert_called_once()


def test_aborted_remediation_generates_report(
    monkeypatch,
):
    summary = RemediationSummary(
        target="target",
        mode="APPLY",
        before=[make_result("ERROR")],
        after=[make_result("ERROR")],
        aborted=True,
        error="Synthetic assessment failure",
    )

    orchestrator = Mock()
    orchestrator.run.return_value = summary

    monkeypatch.setattr(
        remediation_cli,
        "RemediationOrchestrator",
        lambda: orchestrator,
    )

    generator = Mock(return_value=[])

    monkeypatch.setattr(
        reporting_cli,
        "generate_remediation_reports",
        generator,
    )

    args = Namespace(
        target="target",
        apply=True,
        check=False,
        control=None,
        report="all",
    )

    assert remediation_cli.run_remediation(args) == 2

    generator.assert_called_once_with(
        summary,
        "all",
    )


def test_remediation_reporting_failure(
    monkeypatch,
):
    summary = RemediationSummary(
        target="target",
        mode="CHECK",
        before=[make_result()],
        after=[make_result()],
    )

    orchestrator = Mock()
    orchestrator.run.return_value = summary

    monkeypatch.setattr(
        remediation_cli,
        "RemediationOrchestrator",
        lambda: orchestrator,
    )

    generator = Mock(
        side_effect=OSError("Synthetic disk failure")
    )

    monkeypatch.setattr(
        reporting_cli,
        "generate_remediation_reports",
        generator,
    )

    args = Namespace(
        target="target",
        apply=False,
        check=True,
        control=None,
        report="all",
    )

    assert remediation_cli.run_remediation(args) == 2

    generator.assert_called_once()
