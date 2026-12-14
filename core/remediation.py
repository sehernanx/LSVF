from dataclasses import dataclass
from pathlib import Path

import subprocess
import sys
import time
import yaml


PROJECT_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class RemediationDefinition:
    control_id: str
    playbook: Path
    risk: str
    description: str


class RemediationEngine:

    VALID_RISKS = {"low", "medium", "high"}

    def __init__(
        self,
        catalog_path="config/remediation_catalog.yaml",
    ):
        self.project_root = PROJECT_ROOT

        self.catalog = self.load_catalog(
            self.project_root / catalog_path
        )

    def load_catalog(self, catalog_path):
        with Path(catalog_path).open(
            encoding="utf-8"
        ) as file:
            data = yaml.safe_load(file)

        if not isinstance(data, dict):
            raise ValueError("Invalid remediation catalog")

        entries = data.get("remediations")

        if not isinstance(entries, dict) or not entries:
            raise ValueError("Empty remediation catalog")

        catalog = {}

        allowed_directory = (
            self.project_root / "playbooks"
        ).resolve()

        for control_id, entry in entries.items():

            if not isinstance(control_id, str):
                raise ValueError("Invalid control ID")

            if not isinstance(entry, dict):
                raise ValueError(
                    f"Invalid remediation: {control_id}"
                )

            required = {
                "playbook",
                "risk",
                "description",
            }

            if required - entry.keys():
                raise ValueError(
                    f"Missing remediation fields: {control_id}"
                )

            for field in required:
                if (
                    not isinstance(entry[field], str)
                    or not entry[field].strip()
                ):
                    raise ValueError(
                        f"Invalid {field}: {control_id}"
                    )

            if entry["risk"] not in self.VALID_RISKS:
                raise ValueError(
                    f"Invalid risk: {control_id}"
                )

            playbook = (
                self.project_root / entry["playbook"]
            ).resolve()

            if not playbook.is_relative_to(
                allowed_directory
            ):
                raise ValueError(
                    f"Unauthorized playbook path: {playbook}"
                )

            if not playbook.is_file():
                raise FileNotFoundError(playbook)

            if playbook.suffix not in {".yaml", ".yml"}:
                raise ValueError(
                    f"Invalid playbook extension: {playbook}"
                )

            catalog[control_id] = RemediationDefinition(
                control_id=control_id,
                playbook=playbook,
                risk=entry["risk"],
                description=entry["description"],
            )

        return catalog

    def is_available(self, control_id):
        return control_id in self.catalog

    def get_remediation(self, control_id):
        if not self.is_available(control_id):
            raise KeyError(
                f"No remediation available: {control_id}"
            )

        return self.catalog[control_id]

    def list_remediations(self):
        return [
            self.catalog[control_id]
            for control_id in sorted(self.catalog)
        ]

    def select_failed_controls(self, assessment_results):
        return [
            self.catalog[result.control_id]
            for result in assessment_results
            if result.status == "FAIL"
            and self.is_available(result.control_id)
        ]


@dataclass
class RemediationExecutionResult:
    control_id: str
    target: str
    mode: str
    playbook: str
    status: str
    exit_code: int
    duration: float
    error: str = ""

    @property
    def success(self):
        return self.exit_code == 0


class AnsibleExecutor:

    def __init__(self):
        self.project_root = PROJECT_ROOT

        self.inventory_path = (
            self.project_root
            / "config/ansible_inventory.yaml"
        )

        self.assessment_inventory_path = (
            self.project_root
            / "config/inventory.yaml"
        )

        self.executable = (
            Path(sys.executable).parent
            / "ansible-playbook"
        )

        if not self.executable.is_file():
            raise FileNotFoundError(self.executable)

    def validate_target(self, target):

        # Restrict execution to the validated laboratory.
        if target != "target":
            raise ValueError(
                f"Unauthorized target: {target}"
            )

        with self.inventory_path.open(
            encoding="utf-8"
        ) as file:
            ansible_inventory = yaml.safe_load(file)

        with self.assessment_inventory_path.open(
            encoding="utf-8"
        ) as file:
            assessment_inventory = yaml.safe_load(file)

        ansible_host = (
            ansible_inventory["all"]["hosts"][target]
        )

        assessment_host = (
            assessment_inventory["targets"][target]
        )

        expected = (
            assessment_host["hostname"],
            assessment_host["username"],
            int(assessment_host.get("port", 22)),
        )

        actual = (
            ansible_host["ansible_host"],
            ansible_host["ansible_user"],
            int(ansible_host.get("ansible_port", 22)),
        )

        if expected != actual:
            raise ValueError(
                "Assessment and Ansible inventory mismatch"
            )

        return True

    def build_command(
        self,
        remediation,
        target,
        mode="check",
    ):
        if mode not in {"check", "apply"}:
            raise ValueError(f"Invalid mode: {mode}")

        self.validate_target(target)

        allowed_directory = (
            self.project_root / "playbooks"
        ).resolve()

        playbook = remediation.playbook.resolve()

        if not playbook.is_relative_to(
            allowed_directory
        ):
            raise ValueError(
                "Unauthorized playbook path"
            )

        if not playbook.is_file():
            raise FileNotFoundError(playbook)

        catalog = RemediationEngine()

        if not catalog.is_available(remediation.control_id):
            raise ValueError("Unregistered remediation")

        registered = catalog.get_remediation(
            remediation.control_id
        )

        if remediation != registered:
            raise ValueError("Remediation catalog mismatch")

        command = [
            str(self.executable),
            str(playbook),
            "--inventory",
            str(self.inventory_path),
            "--limit",
            target,
            "--ask-become-pass",
        ]

        if mode == "check":
            command.append("--check")

        return command

    def execute(
        self,
        remediation,
        target,
        mode="check",
    ):
        command = self.build_command(
            remediation,
            target,
            mode,
        )

        start = time.monotonic()

        try:
            process = subprocess.run(
                command,
                cwd=self.project_root,
                shell=False,
                check=False,
            )

            exit_code = process.returncode

            if mode == "check":
                status = (
                    "CHECK_PASSED"
                    if exit_code == 0
                    else "CHECK_FAILED"
                )
            else:
                status = (
                    "APPLY_SUCCEEDED"
                    if exit_code == 0
                    else "REMEDIATION_FAILED"
                )

            error = (
                ""
                if exit_code == 0
                else f"Ansible exit code: {exit_code}"
            )

        except OSError as exc:
            exit_code = -1
            status = "ERROR"
            error = str(exc)

        duration = round(
            time.monotonic() - start,
            4,
        )

        return RemediationExecutionResult(
            control_id=remediation.control_id,
            target=target,
            mode=mode.upper(),
            playbook=str(remediation.playbook),
            status=status,
            exit_code=exit_code,
            duration=duration,
            error=error,
        )


@dataclass
class RemediationOutcome:
    control_id: str
    risk: str
    before_status: str
    after_status: str
    before_actual: str
    after_actual: str
    status: str
    execution: RemediationExecutionResult | None = None
    error: str = ""
