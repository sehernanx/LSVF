import argparse
import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from rich.console import Console

from core.assessment import AssessmentResult
from core.reporting import ReportingEngine
from core.remediation_orchestrator import RemediationSummary

from core import reporting_cli


@pytest.fixture
def engine(tmp_path, monkeypatch):
    instance = ReportingEngine(
        output_dir=tmp_path / "reports"
    )

    monkeypatch.setattr(
        reporting_cli,
        "ReportingEngine",
        lambda: instance,
    )

    return instance


@pytest.fixture
def results():
    return [
        AssessmentResult(
            control_id="LSVF-001",
            name="SSH root login",
            category="SSH",
            severity="high",
            status="PASS",
            expected="no",
            actual="no",
            command="sshd -T",
            duration=0.1,
            error="",
        )
    ]


@pytest.fixture
def summary(results):
    return RemediationSummary(
        target="target",
        mode="CHECK",
        before=results,
        after=results,
    )


def test_default_report_argument():
    parser = argparse.ArgumentParser()

    reporting_cli.add_report_arguments(parser)

    args = parser.parse_args([])

    assert args.report == "none"


@pytest.mark.parametrize(
    "report_format",
    ["none", "json", "html", "all"],
)
def test_valid_report_arguments(report_format):
    parser = argparse.ArgumentParser()

    reporting_cli.add_report_arguments(parser)

    args = parser.parse_args(
        ["--report", report_format]
    )

    assert args.report == report_format


def test_invalid_report_argument():
    parser = argparse.ArgumentParser()

    reporting_cli.add_report_arguments(parser)

    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["--report", "pdf"])

    assert exc.value.code == 2


@pytest.mark.parametrize(
    "report_format,expected_suffixes",
    [
        ("none", []),
        ("json", [".json"]),
        ("html", [".html"]),
        ("all", [".json", ".html"]),
    ],
)
def test_export_report(
    engine,
    results,
    report_format,
    expected_suffixes,
):
    report = engine.build_assessment_report(
        "target",
        results,
    )

    paths = reporting_cli.export_report(
        engine,
        report,
        report_format,
    )

    assert sorted(
        path.suffix for path in paths
    ) == sorted(expected_suffixes)

    for path in paths:
        assert path.is_file()
        assert engine.verify_checksum(path)


def test_export_invalid_format(engine, results):
    report = engine.build_assessment_report(
        "target",
        results,
    )

    with pytest.raises(ValueError):
        reporting_cli.export_report(
            engine,
            report,
            "pdf",
        )


def test_export_integrity_failure(
    engine,
    results,
    monkeypatch,
):
    report = engine.build_assessment_report(
        "target",
        results,
    )

    monkeypatch.setattr(
        engine,
        "verify_checksum",
        lambda path: False,
    )

    with pytest.raises(RuntimeError):
        reporting_cli.export_report(
            engine,
            report,
            "json",
        )


@pytest.mark.parametrize(
    "report_format,expected_count",
    [
        ("none", 0),
        ("json", 1),
        ("html", 1),
        ("all", 2),
    ],
)
def test_generate_assessment_reports(
    engine,
    results,
    report_format,
    expected_count,
):
    paths = reporting_cli.generate_assessment_reports(
        "target",
        results,
        report_format,
    )

    assert len(paths) == expected_count

    for path in paths:
        assert path.is_file()
        assert engine.verify_checksum(path)


@pytest.mark.parametrize(
    "report_format,expected_count",
    [
        ("none", 0),
        ("json", 1),
        ("html", 1),
        ("all", 2),
    ],
)
def test_generate_remediation_reports(
    engine,
    summary,
    report_format,
    expected_count,
):
    paths = reporting_cli.generate_remediation_reports(
        summary,
        report_format,
    )

    assert len(paths) == expected_count

    for path in paths:
        assert path.is_file()
        assert engine.verify_checksum(path)


def test_assessment_formats_share_identity(
    engine,
    results,
):
    paths = reporting_cli.generate_assessment_reports(
        "target",
        results,
        "all",
    )

    json_path = next(
        p for p in paths if p.suffix == ".json"
    )

    html_path = next(
        p for p in paths if p.suffix == ".html"
    )

    report = json.loads(
        json_path.read_text(encoding="utf-8")
    )

    html = html_path.read_text(encoding="utf-8")

    assert report["report_id"] in html
    assert report["generated_at"] in html


def test_remediation_formats_share_identity(
    engine,
    summary,
):
    paths = reporting_cli.generate_remediation_reports(
        summary,
        "all",
    )

    json_path = next(
        p for p in paths if p.suffix == ".json"
    )

    html_path = next(
        p for p in paths if p.suffix == ".html"
    )

    report = json.loads(
        json_path.read_text(encoding="utf-8")
    )

    html = html_path.read_text(encoding="utf-8")

    assert report["report_id"] in html
    assert report["generated_at"] in html


def test_show_empty_report_paths(capsys):
    console = Console()

    reporting_cli.show_report_paths(console, [])

    assert capsys.readouterr().out == ""


def test_show_report_paths(capsys):
    console = Console(width=200)

    path = Path("/tmp/assessment.json")

    reporting_cli.show_report_paths(
        console,
        [path],
    )

    output = capsys.readouterr().out

    assert "Generated reports" in output
    assert str(path) in output
    assert f"{path}.sha256" in output
    assert "Report integrity: PASS" in output


def test_disabled_reporting_never_creates_engine(
    results,
    summary,
    monkeypatch,
):
    factory = Mock(
        side_effect=AssertionError(
            "Reporting engine should not be initialized"
        )
    )

    monkeypatch.setattr(
        reporting_cli,
        "ReportingEngine",
        factory,
    )

    assert reporting_cli.generate_assessment_reports(
        "target",
        results,
        "none",
    ) == []

    assert reporting_cli.generate_remediation_reports(
        summary,
        "none",
    ) == []

    factory.assert_not_called()
