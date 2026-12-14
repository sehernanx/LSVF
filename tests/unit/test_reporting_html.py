from dataclasses import replace
from pathlib import Path

import pytest

from core.assessment import AssessmentResult
from core.reporting import ReportingEngine
from core.remediation import (
    RemediationExecutionResult,
    RemediationOutcome,
)
from core.remediation_orchestrator import RemediationSummary


@pytest.fixture
def engine(tmp_path):
    return ReportingEngine(
        output_dir=tmp_path / "reports"
    )


def make_control(
    control_id="LSVF-001",
    status="PASS",
    actual="no",
    **kwargs,
):
    values = {
        "control_id": control_id,
        "name": "SSH root login",
        "category": "SSH",
        "severity": "high",
        "status": status,
        "expected": "no",
        "actual": actual,
        "command": "sshd -T",
        "duration": 0.15,
        "error": "",
    }

    values.update(kwargs)

    return AssessmentResult(**values)


@pytest.fixture
def assessment_results():
    return [
        make_control(),
        make_control(
            control_id="LSVF-002",
            status="FAIL",
            actual="yes",
        ),
        make_control(
            control_id="LSVF-003",
            status="ERROR",
            actual="",
            error="Connection timeout",
        ),
    ]


def test_template_environment(engine):
    environment = engine.create_template_environment()

    assert environment.autoescape("report.html")
    assert environment.autoescape("report.xml")
    assert "percentage" in environment.filters


def test_assessment_html_rendering(
    engine,
    assessment_results,
):
    report = engine.build_assessment_report(
        "target",
        assessment_results,
    )

    html = engine.render_html(report)

    assert "<html" in html.lower()
    assert "</html>" in html.lower()
    assert report["report_id"] in html
    assert "LSVF-001" in html
    assert "LSVF-002" in html
    assert "LSVF-003" in html
    assert "50.00%" in html
    assert "66.67%" in html
    assert "Connection timeout" in html


def test_html_content_security_policy(engine):
    report = engine.build_assessment_report(
        "target",
        [make_control()],
    )

    html = engine.render_html(report)

    assert "Content-Security-Policy" in html
    assert "default-src" in html
    assert "form-action" in html
    assert "base-uri" in html


def test_empty_assessment_html(engine):
    report = engine.build_assessment_report(
        "target",
        [],
    )

    html = engine.render_html(report)

    assert "N/A" in html
    assert report["report_id"] in html


def test_error_only_assessment_html(engine):
    report = engine.build_assessment_report(
        "target",
        [
            make_control(
                status="ERROR",
                error="Synthetic execution error",
            )
        ],
    )

    html = engine.render_html(report)

    assert "N/A" in html
    assert "0.00%" in html
    assert "Synthetic execution error" in html


@pytest.mark.parametrize(
    "field",
    [
        "name",
        "actual",
        "expected",
        "command",
        "error",
    ],
)
def test_html_escapes_untrusted_content(
    engine,
    field,
):
    payload = "<script>alert(1)</script>"

    control = make_control(
        status="ERROR",
        **{field: payload},
    )

    report = engine.build_assessment_report(
        "target",
        [control],
    )

    html = engine.render_html(report)

    assert payload not in html
    assert "&lt;script&gt;" in html
    assert "&lt;/script&gt;" in html


def test_invalid_html_report_type(engine):
    with pytest.raises(ValueError):
        engine.render_html(
            {"report_type": "invalid"}
        )


def test_generate_assessment_html(engine):
    path = engine.generate_assessment_html(
        "target",
        [make_control()],
    )

    assert path.is_file()
    assert path.suffix == ".html"
    assert engine.verify_checksum(path)
    assert "LSVF-001" in path.read_text(
        encoding="utf-8"
    )


def test_unique_html_paths(engine):
    first = engine.generate_assessment_html(
        "target",
        [make_control()],
    )

    second = engine.generate_assessment_html(
        "target",
        [make_control()],
    )

    assert first != second
    assert engine.verify_checksum(first)
    assert engine.verify_checksum(second)


def test_html_integrity_tampering(engine):
    path = engine.generate_assessment_html(
        "target",
        [make_control()],
    )

    assert engine.verify_checksum(path)

    with path.open("a", encoding="utf-8") as file:
        file.write("Modified evidence")

    assert not engine.verify_checksum(path)


def test_html_render_failure_no_artifacts(
    engine,
    monkeypatch,
):
    def simulated_failure(*args, **kwargs):
        raise RuntimeError("Template failure")

    monkeypatch.setattr(
        engine,
        "render_html",
        simulated_failure,
    )

    report = engine.build_assessment_report(
        "target",
        [make_control()],
    )

    with pytest.raises(RuntimeError):
        engine.write_html(report)

    assert not list(
        engine.output_dir.rglob("*.html")
    )


@pytest.mark.parametrize(
    "before_status,after_status,classification",
    [
        ("PASS", "PASS", "STABLE_COMPLIANT"),
        ("FAIL", "FAIL", "STABLE_NON_COMPLIANT"),
        ("FAIL", "PASS", "IMPROVED"),
        ("PASS", "FAIL", "REGRESSION"),
        ("PASS", "ERROR", "EVALUATION_ERROR"),
        ("ERROR", "PASS", "EVALUATION_ERROR"),
        ("FAIL", "ERROR", "EVALUATION_ERROR"),
        ("ERROR", "ERROR", "EVALUATION_ERROR"),
        (None, "PASS", "INCOMPLETE"),
        ("PASS", None, "INCOMPLETE"),
    ],
)
def test_control_transitions(
    engine,
    before_status,
    after_status,
    classification,
):
    from dataclasses import asdict

    before = (
        [asdict(make_control(status=before_status))]
        if before_status is not None
        else []
    )

    after = (
        [asdict(make_control(status=after_status))]
        if after_status is not None
        else []
    )

    transitions = engine.build_control_transitions(
        before,
        after,
    )

    assert len(transitions) == 1

    transition = transitions[0]

    assert transition["control_id"] == "LSVF-001"
    assert transition["classification"] == classification

    assert transition["before_status"] == (
        before_status or "NOT_EVALUATED"
    )

    assert transition["after_status"] == (
        after_status or "NOT_EVALUATED"
    )


def test_empty_control_transitions(engine):
    assert engine.build_control_transitions(
        [],
        [],
    ) == []


@pytest.mark.parametrize(
    "side",
    ["before", "after"],
)
def test_duplicate_transition_ids(engine, side):
    from dataclasses import asdict

    control = asdict(make_control())

    before = [control, control] if side == "before" else []
    after = [control, control] if side == "after" else []

    with pytest.raises(ValueError):
        engine.build_control_transitions(
            before,
            after,
        )


def test_transition_order(engine):
    from dataclasses import asdict

    controls = [
        asdict(make_control(control_id="LSVF-003")),
        asdict(make_control(control_id="LSVF-001")),
        asdict(make_control(control_id="LSVF-002")),
    ]

    transitions = engine.build_control_transitions(
        controls,
        controls,
    )

    assert [
        item["control_id"]
        for item in transitions
    ] == [
        "LSVF-001",
        "LSVF-002",
        "LSVF-003",
    ]


@pytest.fixture
def successful_remediation():
    before = make_control(
        status="FAIL",
        actual="yes",
    )

    after = replace(
        before,
        status="PASS",
        actual="no",
    )

    execution = RemediationExecutionResult(
        control_id="LSVF-001",
        target="target",
        mode="apply",
        playbook="playbooks/ssh/lsvf_001.yaml",
        status="APPLY_SUCCEEDED",
        exit_code=0,
        duration=2.5,
    )

    outcome = RemediationOutcome(
        control_id="LSVF-001",
        risk="high",
        before_status="FAIL",
        after_status="PASS",
        before_actual="yes",
        after_actual="no",
        status="REMEDIATED",
        execution=execution,
    )

    return RemediationSummary(
        target="target",
        mode="APPLY",
        before=[before],
        after=[after],
        outcomes=[outcome],
    )


def test_remediation_report_metrics(
    engine,
    successful_remediation,
):
    report = engine.build_remediation_report(
        successful_remediation
    )

    assert report["before"]["summary"]["compliance"] == 0
    assert report["after"]["summary"]["compliance"] == 100

    assert report["attempted"] == 1
    assert report["remediated"] == 1
    assert report["effectiveness"] == 100
    assert report["compliance_delta"] == 100
    assert report["aborted"] is False

    assert (
        report["transitions"][0]["classification"]
        == "IMPROVED"
    )


def test_remediation_html_rendering(
    engine,
    successful_remediation,
):
    report = engine.build_remediation_report(
        successful_remediation
    )

    html = engine.render_html(report)

    assert report["report_id"] in html
    assert "LSVF-001" in html
    assert "REMEDIATED" in html
    assert "IMPROVED" in html
    assert "100.00%" in html
    assert "lsvf_001.yaml" in html


def test_generate_remediation_html(
    engine,
    successful_remediation,
):
    path = engine.generate_remediation_html(
        successful_remediation
    )

    assert path.is_file()
    assert path.suffix == ".html"
    assert engine.verify_checksum(path)


def test_generate_remediation_json(
    engine,
    successful_remediation,
):
    import json

    path = engine.generate_remediation_json(
        successful_remediation
    )

    report = json.loads(
        path.read_text(encoding="utf-8")
    )

    assert report["report_type"] == "remediation"
    assert report["effectiveness"] == 100
    assert engine.verify_checksum(path)


def test_check_mode_without_execution(engine):
    control = make_control()

    summary = RemediationSummary(
        target="target",
        mode="CHECK",
        before=[control],
        after=[control],
    )

    report = engine.build_remediation_report(summary)
    html = engine.render_html(report)

    assert report["attempted"] == 0
    assert report["remediated"] == 0
    assert report["effectiveness"] is None
    assert report["compliance_delta"] == 0

    assert "CHECK" in html
    assert "N/A" in html


def test_aborted_remediation_html(engine):
    control = make_control(
        status="ERROR",
        error="Synthetic assessment failure",
    )

    summary = RemediationSummary(
        target="target",
        mode="APPLY",
        before=[control],
        after=[control],
        aborted=True,
        error="Remediation blocked",
    )

    report = engine.build_remediation_report(summary)
    html = engine.render_html(report)

    assert report["aborted"] is True
    assert report["compliance_delta"] is None
    assert report["effectiveness"] is None

    assert "Remediation blocked" in html
    assert "Synthetic assessment failure" in html


def test_empty_remediation_html(engine):
    summary = RemediationSummary(
        target="target",
        mode="CHECK",
        aborted=True,
        error="Empty assessment",
    )

    report = engine.build_remediation_report(summary)
    html = engine.render_html(report)

    assert report["compliance_delta"] is None
    assert report["transitions"] == []
    assert "N/A" in html
    assert "Empty assessment" in html


def test_negative_compliance_delta(engine):
    before = make_control()

    after = replace(
        before,
        status="FAIL",
        actual="yes",
    )

    summary = RemediationSummary(
        target="target",
        mode="APPLY",
        before=[before],
        after=[after],
    )

    report = engine.build_remediation_report(summary)
    html = engine.render_html(report)

    assert report["compliance_delta"] == -100

    assert (
        report["transitions"][0]["classification"]
        == "REGRESSION"
    )

    assert "REGRESSION" in html


def test_remediation_html_escapes_error(engine):
    payload = "<script>alert(1)</script>"

    summary = RemediationSummary(
        target="target",
        mode="APPLY",
        aborted=True,
        error=payload,
    )

    report = engine.build_remediation_report(summary)
    html = engine.render_html(report)

    assert payload not in html
    assert "&lt;script&gt;" in html


def test_report_formats_share_identity(engine):
    import json

    report = engine.build_assessment_report(
        "target",
        [make_control()],
    )

    json_path = engine.write_json(report)
    html_path = engine.write_html(report)

    stored = json.loads(
        json_path.read_text(encoding="utf-8")
    )

    html = html_path.read_text(encoding="utf-8")

    assert stored["report_id"] == report["report_id"]
    assert stored["report_id"] in html
    assert stored["generated_at"] in html

    assert engine.verify_checksum(json_path)
    assert engine.verify_checksum(html_path)
