from datetime import datetime
from uuid import UUID

import pytest

from core.assessment import AssessmentResult
from core.reporting import (
    ReportingEngine,
    FRAMEWORK_NAME,
    FRAMEWORK_VERSION,
    SCHEMA_VERSION,
)


def make_result(
    status="PASS",
    control_id="LSVF-001",
    category="ssh",
    severity="high",
    actual="no",
):
    return AssessmentResult(
        control_id=control_id,
        name="Synthetic security control",
        category=category,
        severity=severity,
        status=status,
        expected="no",
        actual=actual,
        command="echo no",
        duration=0.01,
        error="Execution error" if status == "ERROR" else "",
    )


@pytest.fixture
def engine(tmp_path):
    return ReportingEngine(
        output_dir=tmp_path / "reports",
    )


@pytest.mark.parametrize(
    "statuses,compliance,coverage",
    [
        (["PASS"], 100.0, 100.0),
        (["FAIL"], 0.0, 100.0),
        (["ERROR"], None, 0.0),
        ([], None, None),
        (["PASS", "FAIL"], 50.0, 100.0),
        (["PASS", "ERROR"], 100.0, 50.0),
        (["FAIL", "ERROR"], 0.0, 50.0),
        (["PASS", "FAIL", "ERROR"], 50.0, 66.67),
        (["PASS", "PASS", "FAIL"], 66.67, 100.0),
        (["PASS", "PASS", "PASS"], 100.0, 100.0),
        (["FAIL", "FAIL"], 0.0, 100.0),
        (["ERROR", "ERROR"], None, 0.0),
    ],
)
def test_calculate_metrics(
    statuses,
    compliance,
    coverage,
):
    results = [
        make_result(
            status=status,
            control_id=f"LSVF-{index:03d}",
        )
        for index, status in enumerate(statuses, 1)
    ]

    metrics = ReportingEngine.calculate_metrics(results)

    assert metrics["total_controls"] == len(statuses)
    assert metrics["passed"] == statuses.count("PASS")
    assert metrics["failed"] == statuses.count("FAIL")
    assert metrics["errors"] == statuses.count("ERROR")

    assert metrics["evaluated"] == (
        statuses.count("PASS") + statuses.count("FAIL")
    )

    assert metrics["compliance"] == compliance
    assert metrics["assessment_coverage"] == coverage


@pytest.mark.parametrize(
    "status",
    ["UNKNOWN", "SKIPPED", "pass", ""],
)
def test_invalid_assessment_status(status):
    with pytest.raises(ValueError):
        ReportingEngine.calculate_metrics(
            [make_result(status=status)]
        )


def test_metrics_accept_iterator():
    results = (
        make_result(status=status)
        for status in ["PASS", "FAIL"]
    )

    metrics = ReportingEngine.calculate_metrics(results)

    assert metrics["total_controls"] == 2
    assert metrics["compliance"] == 50.0


def test_group_metrics_by_category():
    results = [
        make_result("PASS", "LSVF-001", "ssh"),
        make_result("FAIL", "LSVF-002", "ssh"),
        make_result("PASS", "LSVF-003", "system"),
    ]

    groups = ReportingEngine.group_metrics(
        results,
        "category",
    )

    assert list(groups) == ["ssh", "system"]
    assert groups["ssh"]["compliance"] == 50.0
    assert groups["system"]["compliance"] == 100.0


def test_group_metrics_by_severity():
    results = [
        make_result("PASS", severity="high"),
        make_result("FAIL", severity="medium"),
        make_result("ERROR", severity="medium"),
    ]

    groups = ReportingEngine.group_metrics(
        results,
        "severity",
    )

    assert groups["high"]["passed"] == 1
    assert groups["medium"]["failed"] == 1
    assert groups["medium"]["errors"] == 1
    assert groups["medium"]["assessment_coverage"] == 50.0


def test_empty_group_metrics():
    assert ReportingEngine.group_metrics(
        [],
        "category",
    ) == {}


def test_default_paths():
    engine = ReportingEngine()

    assert engine.output_dir.name == "reports"
    assert engine.inventory_path.name == "inventory.yaml"


def test_custom_paths(tmp_path):
    output = tmp_path / "output"
    inventory = tmp_path / "inventory.yaml"

    engine = ReportingEngine(
        output_dir=output,
        inventory_path=inventory,
    )

    assert engine.output_dir == output
    assert engine.inventory_path == inventory


def test_target_metadata(engine):
    metadata = engine.get_target_metadata("target")

    assert metadata["name"] == "target"
    assert metadata["hostname"] == "192.168.56.20"
    assert metadata["port"] == 22
    assert "description" in metadata
    assert "password" not in metadata
    assert "username" not in metadata


def test_unknown_target(engine):
    with pytest.raises(ValueError):
        engine.get_target_metadata("unknown")


def test_metadata_default_values(tmp_path):
    inventory = tmp_path / "inventory.yaml"

    inventory.write_text(
        "targets:\n"
        "  test:\n"
        "    hostname: 127.0.0.1\n",
        encoding="utf-8",
    )

    engine = ReportingEngine(
        inventory_path=inventory,
    )

    metadata = engine.get_target_metadata("test")

    assert metadata["port"] == 22
    assert metadata["description"] == ""


@pytest.mark.parametrize(
    "report_type",
    ["assessment", "remediation"],
)
def test_report_metadata(engine, report_type):
    metadata = engine.build_metadata(
        report_type,
        "target",
    )

    assert metadata["framework"] == FRAMEWORK_NAME
    assert metadata["framework_version"] == FRAMEWORK_VERSION
    assert metadata["schema_version"] == SCHEMA_VERSION
    assert metadata["report_type"] == report_type

    UUID(metadata["report_id"])

    timestamp = datetime.fromisoformat(
        metadata["generated_at"]
    )

    assert timestamp.utcoffset().total_seconds() == 0


def test_unique_report_ids(engine):
    first = engine.build_metadata(
        "assessment",
        "target",
    )

    second = engine.build_metadata(
        "assessment",
        "target",
    )

    assert first["report_id"] != second["report_id"]


def test_assessment_data(engine):
    results = [
        make_result("PASS", "LSVF-001"),
        make_result("FAIL", "LSVF-002"),
    ]

    data = engine.build_assessment_data(results)

    assert data["summary"]["total_controls"] == 2
    assert data["summary"]["compliance"] == 50.0
    assert len(data["controls"]) == 2
    assert data["controls"][0]["control_id"] == "LSVF-001"
    assert data["controls"][1]["status"] == "FAIL"
    assert "ssh" in data["categories"]
    assert "high" in data["severity"]


def test_empty_assessment_data(engine):
    data = engine.build_assessment_data([])

    assert data["summary"]["total_controls"] == 0
    assert data["summary"]["compliance"] is None
    assert data["controls"] == []
    assert data["categories"] == {}
    assert data["severity"] == {}


def test_assessment_report(engine):
    report = engine.build_assessment_report(
        "target",
        [make_result()],
    )

    assert report["report_type"] == "assessment"
    assert report["target"]["name"] == "target"
    assert report["summary"]["compliance"] == 100.0
    assert len(report["controls"]) == 1


@pytest.mark.parametrize(
    "value,expected",
    [
        (None, "N/A"),
        (0, "0.00%"),
        (50, "50.00%"),
        (66.67, "66.67%"),
        (100, "100.00%"),
    ],
)
def test_format_percentage(value, expected):
    assert ReportingEngine.format_percentage(
        value
    ) == expected
