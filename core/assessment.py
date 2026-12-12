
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

        if not isinstance(data, dict):
            raise ValueError("Invalid YAML structure")

        controls = data.get("controls")

        if not isinstance(controls, list) or not controls:
            raise ValueError(
                "Control catalog must be a non-empty list"
            )

        required_fields = {
            "id",
            "name",
            "category",
            "severity",
            "description",
            "assessment"
        }

        supported_operators = {
            "equals",
            "not_equals",
            "contains",
            "not_contains",
            "regex",
            "greater_equal",
            "less_equal"
        }

        supported_severities = {
            "low",
            "medium",
            "high",
            "critical"
        }

        control_ids = set()

        for index, control in enumerate(controls):

            if not isinstance(control, dict):
                raise ValueError(
                    f"Invalid control at index {index}"
                )

            missing = required_fields - control.keys()

            if missing:
                raise ValueError(
                    f"Missing fields: {sorted(missing)}"
                )

            for field in required_fields - {"assessment"}:
                value = control[field]

                if not isinstance(value, str) or not value.strip():
                    raise ValueError(
                        f"Invalid field: {field}"
                    )

            control_id = control["id"]

            if control_id in control_ids:
                raise ValueError(
                    f"Duplicate control ID: {control_id}"
                )

            control_ids.add(control_id)

            if control["severity"] not in supported_severities:
                raise ValueError(
                    f"Invalid severity: {control_id}"
                )

            assessment = control["assessment"]

            if not isinstance(assessment, dict):
                raise ValueError(
                    f"Invalid assessment: {control_id}"
                )

            for field in ("command", "operator", "expected"):

                if field not in assessment:
                    raise ValueError(
                        f"{control_id}: Missing {field}"
                    )

                if not isinstance(assessment[field], str):
                    raise ValueError(
                        f"{control_id}: Invalid {field}"
                    )

            if not assessment["command"].strip():
                raise ValueError(
                    f"{control_id}: Empty command"
                )

            if assessment["operator"] not in supported_operators:
                raise ValueError(
                    f"{control_id}: Unsupported operator"
                )

        return controls


    @staticmethod
    def load_catalog(path):

        catalog_path = Path(path)

        if catalog_path.is_file():
            return AssessmentEngine.load_controls(
                catalog_path
            )

        if not catalog_path.is_dir():
            raise FileNotFoundError(
                f"Catalog not found: {path}"
            )

        files = sorted(
            list(catalog_path.glob("*.yaml"))
            + list(catalog_path.glob("*.yml"))
        )

        if not files:
            raise ValueError(
                f"No YAML catalogs found: {path}"
            )

        controls = []
        control_ids = set()

        for filepath in files:

            catalog = AssessmentEngine.load_controls(
                filepath
            )

            for control in catalog:

                control_id = control["id"]

                if control_id in control_ids:
                    raise ValueError(
                        f"Duplicate control ID: {control_id}"
                    )

                control_ids.add(control_id)
                controls.append(control)

        return sorted(
            controls,
            key=lambda control: control["id"]
        )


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
