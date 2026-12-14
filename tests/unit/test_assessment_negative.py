from copy import deepcopy
from unittest.mock import Mock

import pytest
import yaml

from core.assessment import AssessmentEngine
from core.executor import CommandResult


@pytest.fixture
def control():
    return {
        "id": "TEST-001",
        "name": "Test control",
        "category": "testing",
        "severity": "low",
        "description": "Negative assessment test",
        "assessment": {
            "command": "printf '2'",
            "operator": "equals",
            "expected": "2",
        },
    }


@pytest.mark.parametrize(
    "data",
    [
        None,
        [],
        "invalid",
        123,
    ],
)
def test_invalid_yaml_structure(tmp_path, data):
    path = tmp_path / "invalid.yaml"

    path.write_text(
        yaml.safe_dump(data),
        encoding="utf-8",
    )

    with pytest.raises(ValueError):
        AssessmentEngine.load_controls(path)


@pytest.mark.parametrize(
    "field,value",
    [
        ("id", 123),
        ("name", ""),
        ("category", None),
        ("severity", "unknown"),
        ("description", "   "),
        ("assessment", "invalid"),
    ],
)
def test_invalid_control_fields(
    tmp_path,
    control,
    field,
    value,
):
    control[field] = value

    path = tmp_path / "invalid.yaml"

    path.write_text(
        yaml.safe_dump({"controls": [control]}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError):
        AssessmentEngine.load_controls(path)


@pytest.mark.parametrize(
    "field,value",
    [
        ("command", ""),
        ("command", "   "),
        ("command", 123),
        ("operator", "invalid"),
        ("operator", None),
        ("expected", 123),
    ],
)
def test_invalid_assessment_fields(
    tmp_path,
    control,
    field,
    value,
):
    control["assessment"][field] = value

    path = tmp_path / "invalid.yaml"

    path.write_text(
        yaml.safe_dump({"controls": [control]}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError):
        AssessmentEngine.load_controls(path)


@pytest.mark.parametrize(
    "field",
    ["command", "operator", "expected"],
)
def test_missing_assessment_fields(
    tmp_path,
    control,
    field,
):
    del control["assessment"][field]

    path = tmp_path / "invalid.yaml"

    path.write_text(
        yaml.safe_dump({"controls": [control]}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError):
        AssessmentEngine.load_controls(path)


@pytest.mark.parametrize(
    "actual,expected,operator",
    [
        ("invalid", "4", "less_equal"),
        ("invalid", "4", "greater_equal"),
        ("2", "invalid", "less_equal"),
        ("2", "[", "regex"),
    ],
)
def test_comparison_error(
    control,
    actual,
    expected,
    operator,
):
    control["assessment"]["expected"] = expected
    control["assessment"]["operator"] = operator

    executor = Mock()

    executor.execute.return_value = CommandResult(
        command="test",
        stdout=actual,
        stderr="",
        exit_code=0,
        duration=0.01,
    )

    engine = AssessmentEngine(executor)

    result = engine.evaluate(control)

    assert result.status == "ERROR"
    assert result.error


def test_evaluate_all(control):
    second = deepcopy(control)
    second["id"] = "TEST-002"

    third = deepcopy(control)
    third["id"] = "TEST-003"

    executor = Mock()

    executor.execute.side_effect = [
        CommandResult(
            command="test",
            stdout="2",
            stderr="",
            exit_code=0,
            duration=0.01,
        ),
        CommandResult(
            command="test",
            stdout="0",
            stderr="",
            exit_code=0,
            duration=0.01,
        ),
        TimeoutError("Simulated timeout"),
    ]

    engine = AssessmentEngine(executor)

    results = engine.evaluate_all(
        [control, second, third]
    )

    assert len(results) == 3

    assert [r.control_id for r in results] == [
        "TEST-001",
        "TEST-002",
        "TEST-003",
    ]

    assert [r.status for r in results] == [
        "PASS",
        "FAIL",
        "ERROR",
    ]

    assert executor.execute.call_count == 3


def test_evaluate_empty_list():
    executor = Mock()

    engine = AssessmentEngine(executor)

    assert engine.evaluate_all([]) == []

    executor.execute.assert_not_called()


def test_invalid_control_element(tmp_path):
    path = tmp_path / "invalid.yaml"

    path.write_text(
        yaml.safe_dump(
            {"controls": ["invalid"]}
        ),
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError,
        match="Invalid control at index 0",
    ):
        AssessmentEngine.load_controls(path)
