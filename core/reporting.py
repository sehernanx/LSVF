import hashlib
import json

from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import yaml

from jinja2 import (
    Environment,
    FileSystemLoader,
    StrictUndefined,
    select_autoescape,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]

FRAMEWORK_NAME = "LSVF"
FRAMEWORK_VERSION = "0.6.0"
SCHEMA_VERSION = "1.0"

VALID_STATUSES = {"PASS", "FAIL", "ERROR"}


class ReportingEngine:

    def __init__(
        self,
        output_dir=None,
        inventory_path=None,
    ):
        self.output_dir = (
            Path(output_dir)
            if output_dir is not None
            else PROJECT_ROOT / "reports"
        )

        self.inventory_path = (
            Path(inventory_path)
            if inventory_path is not None
            else PROJECT_ROOT / "config/inventory.yaml"
        )

    @staticmethod
    def calculate_metrics(results):
        results = list(results)

        invalid = [
            result.status
            for result in results
            if result.status not in VALID_STATUSES
        ]

        if invalid:
            raise ValueError(
                f"Invalid assessment statuses: {invalid}"
            )

        total = len(results)

        passed = sum(
            r.status == "PASS" for r in results
        )

        failed = sum(
            r.status == "FAIL" for r in results
        )

        errors = sum(
            r.status == "ERROR" for r in results
        )

        evaluated = passed + failed

        compliance = (
            round(passed / evaluated * 100, 2)
            if evaluated else None
        )

        coverage = (
            round(evaluated / total * 100, 2)
            if total else None
        )

        return {
            "total_controls": total,
            "evaluated": evaluated,
            "passed": passed,
            "failed": failed,
            "errors": errors,
            "compliance": compliance,
            "assessment_coverage": coverage,
        }

    @classmethod
    def group_metrics(cls, results, attribute):
        groups = {}

        for result in results:
            key = getattr(result, attribute)

            groups.setdefault(key, []).append(result)

        return {
            key: cls.calculate_metrics(groups[key])
            for key in sorted(groups)
        }

    def get_target_metadata(self, target):
        with self.inventory_path.open(
            encoding="utf-8"
        ) as file:
            inventory = yaml.safe_load(file)

        targets = inventory["targets"]

        if target not in targets:
            raise ValueError(
                f"Unknown reporting target: {target}"
            )

        configuration = targets[target]

        return {
            "name": target,
            "hostname": configuration["hostname"],
            "port": configuration.get("port", 22),
            "description": configuration.get(
                "description", ""
            ),
        }

    def build_metadata(self, report_type, target):
        return {
            "schema_version": SCHEMA_VERSION,
            "framework": FRAMEWORK_NAME,
            "framework_version": FRAMEWORK_VERSION,
            "report_type": report_type,
            "report_id": str(uuid4()),
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "target": self.get_target_metadata(target),
        }

    def build_assessment_data(self, results):
        results = list(results)

        return {
            "summary": self.calculate_metrics(results),

            "categories": self.group_metrics(
                results, "category"
            ),

            "severity": self.group_metrics(
                results, "severity"
            ),

            "controls": [
                asdict(result)
                for result in results
            ],
        }

    def build_assessment_report(
        self,
        target,
        results,
    ):
        report = self.build_metadata(
            "assessment",
            target,
        )

        report.update(
            self.build_assessment_data(results)
        )

        return report

    def build_remediation_report(self, summary):
        report = self.build_metadata(
            "remediation",
            summary.target,
        )

        before = self.build_assessment_data(
            summary.before
        )

        after = self.build_assessment_data(
            summary.after
        )

        before_compliance = before[
            "summary"
        ]["compliance"]

        after_compliance = after[
            "summary"
        ]["compliance"]

        delta = (
            round(
                after_compliance - before_compliance,
                2,
            )
            if before_compliance is not None
            and after_compliance is not None
            else None
        )

        report.update({
            "mode": summary.mode,
            "before": before,
            "after": after,
            "attempted": summary.attempted,
            "remediated": summary.remediated,
            "effectiveness": summary.effectiveness,
            "compliance_delta": delta,
            "aborted": summary.aborted,
            "error": summary.error,

            "outcomes": [
                asdict(outcome)
                for outcome in summary.outcomes
            ],

            "transitions": self.build_control_transitions(
                before["controls"],
                after["controls"],
            ),
        })

        return report

    @staticmethod
    def calculate_sha256(path):
        digest = hashlib.sha256()

        with Path(path).open("rb") as file:
            for chunk in iter(
                lambda: file.read(65536),
                b"",
            ):
                digest.update(chunk)

        return digest.hexdigest()


    @staticmethod
    def _ensure_private_directory(directory):
        import os
        import stat

        directory = Path(directory)

        if not directory.exists():
            directory.mkdir(
                mode=0o700,
                exist_ok=True,
            )

        metadata = directory.lstat()

        if not stat.S_ISDIR(metadata.st_mode):
            raise ValueError(
                f"Invalid report directory: {directory}"
            )

        if metadata.st_uid != os.getuid():
            raise PermissionError(
                f"Unexpected directory owner: {directory}"
            )

        directory.chmod(0o700)

        return directory

    def _report_directory(self, report_type, report_format):
        if report_type not in {
            "assessment",
            "remediation",
        }:
            raise ValueError(
                f"Unsupported report type: {report_type}"
            )

        if report_format not in {"json", "html"}:
            raise ValueError(
                f"Unsupported report format: {report_format}"
            )

        root = self._ensure_private_directory(
            self.output_dir
        )

        category = self._ensure_private_directory(
            root / report_type
        )

        return self._ensure_private_directory(
            category / report_format
        )

    @staticmethod
    def _atomic_write(path, content):
        import os
        import tempfile

        path = Path(path)
        temporary_path = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=path.parent,
                prefix=".lsvf-",
                suffix=".tmp",
                delete=False,
            ) as file:
                temporary_path = Path(file.name)

                os.fchmod(file.fileno(), 0o600)

                file.write(content)
                file.flush()
                os.fsync(file.fileno())

            os.link(temporary_path, path)

        finally:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)

        return path

    def _publish_report(self, path, content):
        path = self._atomic_write(path, content)

        try:
            self.write_checksum(path)
        except Exception:
            path.unlink(missing_ok=True)
            raise

        return path

    def write_checksum(self, path):
        path = Path(path)

        digest = self.calculate_sha256(path)

        checksum_path = path.with_name(
            path.name + ".sha256"
        )

        self._atomic_write(
            checksum_path,
            f"{digest}  {path.name}\n",
        )

        return checksum_path

    def verify_checksum(self, path):
        path = Path(path)

        checksum_path = path.with_name(
            path.name + ".sha256"
        )

        if not path.is_file():
            return False

        if not checksum_path.is_file():
            return False

        content = checksum_path.read_text(
            encoding="utf-8"
        ).split()

        if len(content) != 2:
            return False

        expected, filename = content

        return (
            filename == path.name
            and expected == self.calculate_sha256(path)
        )

    def write_json(self, report):
        report_type = report["report_type"]

        if report_type not in {
            "assessment",
            "remediation",
        }:
            raise ValueError(
                f"Unsupported report type: {report_type}"
            )

        directory = self._report_directory(
            report_type,
            "json",
        )

        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%dT%H%M%S%fZ")

        filename = (
            f"{report_type}_{timestamp}_"
            f"{uuid4().hex}.json"
        )

        path = directory / filename

        content = json.dumps(
            report,
            indent=4,
            ensure_ascii=False,
            allow_nan=False,
        )

        return self._publish_report(
            path,
            content + "\n",
        )

    def generate_assessment_json(
        self,
        target,
        results,
    ):
        report = self.build_assessment_report(
            target,
            results,
        )

        return self.write_json(report)

    def generate_remediation_json(self, summary):
        report = self.build_remediation_report(
            summary
        )

        return self.write_json(report)

    @staticmethod
    def format_percentage(value):
        if value is None:
            return "N/A"

        return f"{value:.2f}%"

    def create_template_environment(self):
        environment = Environment(
            loader=FileSystemLoader(
                PROJECT_ROOT / "templates"
            ),
            autoescape=select_autoescape(
                enabled_extensions=("html", "xml"),
                default_for_string=True,
                default=True,
            ),
            undefined=StrictUndefined,
        )

        environment.filters["percentage"] = (
            self.format_percentage
        )

        return environment

    def render_html(self, report):
        templates = {
            "assessment": "assessment_report.html",
            "remediation": "remediation_report.html",
        }

        report_type = report["report_type"]

        if report_type not in templates:
            raise ValueError(
                f"Unsupported report type: {report_type}"
            )

        environment = self.create_template_environment()

        template = environment.get_template(
            templates[report_type]
        )

        return template.render(report=report)

    def write_html(self, report):
        content = self.render_html(report)

        report_type = report["report_type"]

        directory = self._report_directory(
            report_type,
            "html",
        )

        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%dT%H%M%S%fZ")

        filename = (
            f"{report_type}_{timestamp}_"
            f"{uuid4().hex}.html"
        )

        path = directory / filename

        return self._publish_report(
            path,
            content + "\n",
        )

    def generate_assessment_html(
        self,
        target,
        results,
    ):
        report = self.build_assessment_report(
            target,
            results,
        )

        return self.write_html(report)

    def generate_remediation_html(self, summary):
        report = self.build_remediation_report(
            summary
        )

        return self.write_html(report)

    @staticmethod
    def build_control_transitions(before, after):
        before_map = {
            control["control_id"]: control
            for control in before
        }

        after_map = {
            control["control_id"]: control
            for control in after
        }

        if len(before_map) != len(before):
            raise ValueError(
                "Duplicate control IDs in initial assessment"
            )

        if len(after_map) != len(after):
            raise ValueError(
                "Duplicate control IDs in final assessment"
            )

        control_ids = sorted(
            before_map.keys() | after_map.keys()
        )

        transitions = []

        for control_id in control_ids:
            initial = before_map.get(control_id)
            final = after_map.get(control_id)

            reference = final or initial

            before_status = (
                initial["status"]
                if initial else "NOT_EVALUATED"
            )

            after_status = (
                final["status"]
                if final else "NOT_EVALUATED"
            )

            if initial is None or final is None:
                classification = "INCOMPLETE"

            elif "ERROR" in {
                before_status,
                after_status,
            }:
                classification = "EVALUATION_ERROR"

            elif before_status == "FAIL" and after_status == "PASS":
                classification = "IMPROVED"

            elif before_status == "PASS" and after_status == "FAIL":
                classification = "REGRESSION"

            elif before_status == "PASS" and after_status == "PASS":
                classification = "STABLE_COMPLIANT"

            else:
                classification = "STABLE_NON_COMPLIANT"

            transitions.append({
                "control_id": control_id,
                "name": reference["name"],
                "category": reference["category"],
                "severity": reference["severity"],
                "before_status": before_status,
                "after_status": after_status,
                "before_actual": (
                    initial["actual"]
                    if initial else "N/A"
                ),
                "after_actual": (
                    final["actual"]
                    if final else "N/A"
                ),
                "classification": classification,
            })

        return transitions
