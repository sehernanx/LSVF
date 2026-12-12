
from unittest.mock import Mock

import pytest
import yaml

from core.assessment import AssessmentEngine
from core.executor import CommandResult


@pytest.mark.parametrize(
    "actual, expected, operator, compliant",
    [
        ("2", "2", "equals", True),
        ("0", "2", "equals", False),

        ("0", "2", "not_equals", True),
        ("2", "2", "not_equals", False),

        ("active", "act", "contains", True),
        ("inactive", "enabled", "contains", False),

        ("secure", "error", "not_contains", True),
        ("error", "error", "not_contains", False),

        ("644 root root", r"^644 root root$", "regex", True),
        ("777 root root", r"^644 root root$", "regex", False),

        ("12", "8", "greater_equal", True),
        ("6", "8", "greater_equal", False),

        ("3", "5", "less_equal", True),
        ("8", "5", "less_equal", False),
    ]
)
def test_comparison_operators(
    actual, expected, operator, compliant
):
    assert AssessmentEngine.compare(
        actual,
        expected,
        operator
    ) == compliant


def test_unsupported_operator():

    with pytest.raises(ValueError):
        AssessmentEngine.compare(
            "2", "2", "invalid_operator"
        )


@pytest.fixture
def control():

    return {
        "id": "TEST-001",
        "name": "Test control",
        "category": "testing",
        "severity": "low",
        "description": "Assessment engine test",
        "assessment": {
            "command": "printf '2'",
            "operator": "equals",
            "expected": "2"
        }
    }


@pytest.fixture
def executor():

    return Mock()


@pytest.mark.parametrize(
    "stdout, stderr, exit_code, expected_status",
    [
        ("2", "", 0, "PASS"),
        ("0", "", 0, "FAIL"),
        ("", "Execution error", 1, "ERROR"),
    ]
)
def test_assessment_status(
    control,
    executor,
    stdout,
    stderr,
    exit_code,
    expected_status
):

    executor.execute.return_value = CommandResult(
        command=control["assessment"]["command"],
        stdout=stdout,
        stderr=stderr,
        exit_code=exit_code,
        duration=0.05
    )

    engine = AssessmentEngine(executor)

    result = engine.evaluate(control)

    assert result.status == expected_status
    assert result.actual == stdout
    assert result.duration == 0.05

    if expected_status == "ERROR":
        assert result.error


def test_assessment_timeout(control, executor):

    executor.execute.side_effect = TimeoutError(
        "Command timed out"
    )

    engine = AssessmentEngine(executor)

    result = engine.evaluate(control)

    assert result.status == "ERROR"
    assert "timed out" in result.error


def test_load_valid_catalog():

    controls = AssessmentEngine.load_controls(
        "tests/fixtures/assessment_test.yaml"
    )

    assert len(controls) == 3


def test_empty_catalog(tmp_path):

    filepath = tmp_path / "empty.yaml"

    filepath.write_text(
        "controls: []",
        encoding="utf-8"
    )

    with pytest.raises(ValueError):
        AssessmentEngine.load_controls(filepath)


def test_missing_fields(tmp_path):

    filepath = tmp_path / "invalid.yaml"

    filepath.write_text(
        "controls:\n  - id: TEST-001",
        encoding="utf-8"
    )

    with pytest.raises(ValueError):
        AssessmentEngine.load_controls(filepath)


def test_duplicate_control_ids(tmp_path, control):

    filepath = tmp_path / "duplicate.yaml"

    filepath.write_text(
        yaml.safe_dump({
            "controls": [control, control]
        }),
        encoding="utf-8"
    )

    with pytest.raises(ValueError):
        AssessmentEngine.load_controls(filepath)


def test_load_catalog_file():

    controls = AssessmentEngine.load_catalog(
        "tests/fixtures/assessment_test.yaml"
    )

    assert len(controls) == 3


def test_load_catalog_directory(tmp_path, control):

    first = {
        **control,
        "id": "TEST-001"
    }

    second = {
        **control,
        "id": "TEST-002"
    }

    (tmp_path / "a.yaml").write_text(
        yaml.safe_dump({"controls": [first]}),
        encoding="utf-8"
    )

    (tmp_path / "b.yaml").write_text(
        yaml.safe_dump({"controls": [second]}),
        encoding="utf-8"
    )

    controls = AssessmentEngine.load_catalog(
        tmp_path
    )

    assert len(controls) == 2

    assert [c["id"] for c in controls] == [
        "TEST-001",
        "TEST-002"
    ]


def test_duplicate_ids_across_catalogs(
    tmp_path, control
):

    for filename in ("a.yaml", "b.yaml"):

        (tmp_path / filename).write_text(
            yaml.safe_dump({
                "controls": [control]
            }),
            encoding="utf-8"
        )

    with pytest.raises(ValueError):
        AssessmentEngine.load_catalog(tmp_path)


def test_empty_catalog_directory(tmp_path):

    with pytest.raises(ValueError):
        AssessmentEngine.load_catalog(tmp_path)


def test_catalog_not_found(tmp_path):

    with pytest.raises(FileNotFoundError):
        AssessmentEngine.load_catalog(
            tmp_path / "missing"
        )
