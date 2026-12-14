from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from core.remediation import (
    RemediationEngine,
    RemediationExecutionResult,
    RemediationOutcome,
)

from core.remediation_orchestrator import (
    RemediationOrchestrator,
    RemediationSummary,
)


def assessment_result(
    control_id="LSVF-005",
    status="FAIL",
    actual="99999",
    error="",
):
    return SimpleNamespace(
        control_id=control_id,
        status=status,
        actual=actual,
        error=error,
    )


def execution_result(
    control_id="LSVF-005",
    mode="apply",
    exit_code=0,
):
    statuses = {
        ("check", True): "CHECK_PASSED",
        ("check", False): "CHECK_FAILED",
        ("apply", True): "APPLY_SUCCEEDED",
        ("apply", False): "REMEDIATION_FAILED",
    }

    return RemediationExecutionResult(
        control_id=control_id,
        target="target",
        mode=mode.upper(),
        playbook="test.yaml",
        status=statuses[(mode, exit_code == 0)],
        exit_code=exit_code,
        duration=0.1,
        error="" if exit_code == 0 else "Simulated failure",
    )


@pytest.fixture
def orchestrator():
    instance = RemediationOrchestrator()

    instance.assessment = Mock()
    instance.executor = Mock()
    instance.engine = RemediationEngine()

    instance.executor.validate_target.return_value = True

    return instance


# ORC-001
def test_invalid_mode(orchestrator):
    with pytest.raises(ValueError, match="Invalid mode"):
        orchestrator.run("target", mode="invalid")

    orchestrator.executor.execute.assert_not_called()


# ORC-002
def test_unauthorized_target(orchestrator):
    orchestrator.executor.validate_target.side_effect = (
        ValueError("Unauthorized target")
    )

    with pytest.raises(ValueError, match="Unauthorized target"):
        orchestrator.run("controller", mode="apply")

    orchestrator.assessment.assess.assert_not_called()
    orchestrator.executor.execute.assert_not_called()


# ORC-003
def test_unavailable_remediation(orchestrator):
    with pytest.raises(
        ValueError,
        match="Unavailable remediations",
    ):
        orchestrator.run(
            "target",
            mode="apply",
            control_ids=["LSVF-020"],
        )

    orchestrator.executor.execute.assert_not_called()


# ORC-004 / ORC-005
@pytest.mark.parametrize("initial", [
    [],
    [assessment_result(status="ERROR")],
])
def test_incomplete_initial_assessment(
    orchestrator,
    initial,
):
    orchestrator.assessment.assess.return_value = initial

    summary = orchestrator.run("target", mode="apply")

    assert summary.aborted
    assert "Remediation blocked" in summary.error
    assert summary.attempted == 0

    orchestrator.executor.execute.assert_not_called()


# ORC-006
def test_all_controls_compliant(orchestrator):
    orchestrator.assessment.assess.return_value = [
        assessment_result(
            status="PASS",
            actual="365",
        ),
    ]

    summary = orchestrator.run("target", mode="apply")

    assert not summary.aborted
    assert summary.attempted == 0
    assert summary.before_compliance == 100
    assert summary.after_compliance == 100
    assert summary.effectiveness is None

    orchestrator.executor.execute.assert_not_called()


# ORC-007
def test_specific_control_selection(orchestrator):
    orchestrator.assessment.assess.return_value = [
        assessment_result("LSVF-001"),
        assessment_result("LSVF-005"),
        assessment_result("LSVF-011"),
    ]

    orchestrator.executor.execute.return_value = (
        execution_result(mode="check")
    )

    summary = orchestrator.run(
        "target",
        mode="check",
        control_ids=["LSVF-005"],
    )

    assert len(summary.outcomes) == 1
    assert summary.outcomes[0].control_id == "LSVF-005"

    orchestrator.executor.execute.assert_called_once()


# ORC-008
def test_remediation_risk_order(orchestrator):
    orchestrator.assessment.assess.return_value = [
        assessment_result("LSVF-011"),
        assessment_result("LSVF-014"),
        assessment_result("LSVF-005"),
    ]

    orchestrator.executor.execute.side_effect = (
        lambda definition, target, mode:
        execution_result(
            control_id=definition.control_id,
            mode=mode,
        )
    )

    summary = orchestrator.run("target", mode="check")

    assert [
        item.control_id for item in summary.outcomes
    ] == [
        "LSVF-005",
        "LSVF-014",
        "LSVF-011",
    ]

    assert [
        item.risk for item in summary.outcomes
    ] == ["low", "medium", "high"]


# ORC-009
def test_successful_check_mode(orchestrator):
    orchestrator.assessment.assess.return_value = [
        assessment_result(),
    ]

    orchestrator.executor.execute.return_value = (
        execution_result(mode="check")
    )

    summary = orchestrator.run("target", mode="check")

    assert not summary.aborted
    assert summary.attempted == 1
    assert summary.remediated == 0
    assert summary.effectiveness is None

    assert summary.outcomes[0].status == "CHECK_PASSED"


# ORC-010
def test_failed_check_stops_execution(orchestrator):
    orchestrator.assessment.assess.return_value = [
        assessment_result("LSVF-005"),
        assessment_result("LSVF-011"),
    ]

    orchestrator.executor.execute.return_value = (
        execution_result(mode="check", exit_code=2)
    )

    summary = orchestrator.run("target", mode="check")

    assert summary.aborted
    assert summary.attempted == 1
    assert summary.outcomes[0].status == "CHECK_FAILED"

    orchestrator.executor.execute.assert_called_once()


# ORC-011
def test_successful_remediation(orchestrator):
    before = [assessment_result()]

    after = [
        assessment_result(
            status="PASS",
            actual="365",
        ),
    ]

    orchestrator.assessment.assess.side_effect = [
        before,
        after,
        after,
    ]

    orchestrator.executor.execute.return_value = (
        execution_result()
    )

    summary = orchestrator.run("target", mode="apply")

    assert not summary.aborted
    assert summary.attempted == 1
    assert summary.remediated == 1
    assert summary.effectiveness == 100
    assert summary.before_compliance == 0
    assert summary.after_compliance == 100

    outcome = summary.outcomes[0]

    assert outcome.status == "REMEDIATED"
    assert outcome.before_status == "FAIL"
    assert outcome.after_status == "PASS"
    assert outcome.before_actual == "99999"
    assert outcome.after_actual == "365"


# ORC-012 / ORC-013 / ORC-014
@pytest.mark.parametrize(
    "exit_code,after_status,expected",
    [
        (0, "FAIL", "REMEDIATION_FAILED"),
        (2, "FAIL", "REMEDIATION_FAILED"),
        (2, "PASS", "REMEDIATION_FAILED"),
        (0, "ERROR", "ERROR"),
    ],
)
def test_unsuccessful_remediation(
    orchestrator,
    exit_code,
    after_status,
    expected,
):
    before = [assessment_result()]

    after = [
        assessment_result(
            status=after_status,
            error="Simulated verification error",
        ),
    ]

    orchestrator.assessment.assess.side_effect = [
        before,
        after,
        after,
    ]

    orchestrator.executor.execute.return_value = (
        execution_result(exit_code=exit_code)
    )

    summary = orchestrator.run("target", mode="apply")

    assert summary.aborted
    assert summary.attempted == 1
    assert summary.remediated == 0
    assert summary.effectiveness == 0
    assert summary.outcomes[0].status == expected

    assert orchestrator.assessment.assess.call_count == 3


# ORC-015
def test_executor_exception(orchestrator):
    orchestrator.assessment.assess.return_value = [
        assessment_result(),
    ]

    orchestrator.executor.execute.side_effect = (
        RuntimeError("Simulated execution exception")
    )

    summary = orchestrator.run("target", mode="apply")

    assert summary.aborted
    assert summary.outcomes[0].status == "ERROR"

    assert "Simulated execution exception" in (
        summary.outcomes[0].error
    )


# ORC-016
def test_final_assessment_exception(orchestrator):
    orchestrator.assessment.assess.side_effect = [
        [assessment_result(status="PASS")],
        RuntimeError("Simulated connection loss"),
    ]

    summary = orchestrator.run("target", mode="apply")

    assert summary.aborted
    assert summary.after == []
    assert "Final assessment failed" in summary.error

    orchestrator.executor.execute.assert_not_called()


# ORC-017
@pytest.mark.parametrize(
    "statuses,expected",
    [
        ([], None),
        (["ERROR"], None),
        (["PASS"], 100.0),
        (["FAIL"], 0.0),
        (["PASS", "FAIL"], 50.0),
        (["PASS", "PASS", "FAIL", "ERROR"], 66.67),
    ],
)
def test_compliance_calculation(statuses, expected):
    results = [
        assessment_result(status=status)
        for status in statuses
    ]

    assert RemediationSummary.compliance(results) == expected


# ORC-018
@pytest.mark.parametrize(
    "mode,statuses,expected",
    [
        ("CHECK", ["CHECK_PASSED"], None),
        ("APPLY", [], None),
        ("APPLY", ["REMEDIATED"], 100.0),
        ("APPLY", ["REMEDIATION_FAILED"], 0.0),
        (
            "APPLY",
            ["REMEDIATED", "REMEDIATION_FAILED"],
            50.0,
        ),
    ],
)
def test_effectiveness_calculation(
    mode,
    statuses,
    expected,
):
    summary = RemediationSummary(
        target="target",
        mode=mode,
    )

    for status in statuses:
        summary.outcomes.append(
            RemediationOutcome(
                control_id="LSVF-005",
                risk="low",
                before_status="FAIL",
                after_status="PASS",
                before_actual="99999",
                after_actual="365",
                status=status,
                execution=execution_result(
                    mode=mode.lower(),
                ),
            )
        )

    assert summary.effectiveness == expected
