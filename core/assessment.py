
from dataclasses import dataclass
from pathlib import Path
import re
import yaml

from core.executor import RemoteExecutor


@dataclass
class AssessmentResult:
    control_id: str
    name: str
    category: str
    severity: str
    status: str
    expected: str
    actual: str
    command: str
    duration: float = 0.0
    error: str = ""


class AssessmentEngine:
    """Evaluate cybersecurity controls."""

    def __init__(self, executor: RemoteExecutor):
        self.executor = executor

    @staticmethod
    def load_controls(filepath):

        with Path(filepath).open(
            encoding="utf-8"
        ) as file:
            data = yaml.safe_load(file)

        controls = data["controls"]

        if not isinstance(controls, list):
            raise ValueError(
                "Invalid control catalog"
            )

        return controls

    @staticmethod
    def compare(actual, expected, operator):

        actual = str(actual).strip()
        expected = str(expected).strip()

        if operator == "equals":
            return actual == expected

        if operator == "not_equals":
            return actual != expected

        if operator == "contains":
            return expected in actual

        if operator == "not_contains":
            return expected not in actual

        if operator == "regex":
            return re.search(
                expected, actual
            ) is not None

        if operator == "greater_equal":
            return float(actual) >= float(expected)

        if operator == "less_equal":
            return float(actual) <= float(expected)

        raise ValueError(
            f"Unsupported operator: {operator}"
        )

    def evaluate(self, control):

        assessment = control["assessment"]

        command = assessment["command"]
        expected = str(assessment["expected"])
        operator = assessment["operator"]

        result = AssessmentResult(
            control_id=control["id"],
            name=control["name"],
            category=control["category"],
            severity=control["severity"],
            status="ERROR",
            expected=expected,
            actual="",
            command=command
        )

        try:
            execution = self.executor.execute(command)

            result.actual = execution.stdout
            result.duration = execution.duration

            if not execution.success:
                result.error = (
                    f"Exit code: {execution.exit_code}. "
                    f"{execution.stderr}"
                )
                return result

            compliant = self.compare(
                execution.stdout,
                expected,
                operator
            )

            result.status = (
                "PASS" if compliant else "FAIL"
            )

        except Exception as error:
            result.status = "ERROR"
            result.error = str(error)

        return result

    def evaluate_all(self, controls):

        return [
            self.evaluate(control)
            for control in controls
        ]

