from dataclasses import dataclass, field

from core.orchestrator import Orchestrator

from core.remediation import (
    RemediationEngine,
    AnsibleExecutor,
    RemediationOutcome,
)


@dataclass
class RemediationSummary:
    target: str
    mode: str
    before: list = field(default_factory=list)
    after: list = field(default_factory=list)
    outcomes: list = field(default_factory=list)
    aborted: bool = False
    error: str = ""

    @staticmethod
    def compliance(results):
        evaluated = [
            result for result in results
            if result.status in {"PASS", "FAIL"}
        ]

        if not evaluated:
            return None

        passed = sum(
            result.status == "PASS"
            for result in evaluated
        )

        return round(
            passed / len(evaluated) * 100,
            2,
        )

    @property
    def before_compliance(self):
        return self.compliance(self.before)

    @property
    def after_compliance(self):
        return self.compliance(self.after)

    @property
    def attempted(self):
        return sum(
            outcome.execution is not None
            for outcome in self.outcomes
        )

    @property
    def remediated(self):
        return sum(
            outcome.status == "REMEDIATED"
            for outcome in self.outcomes
        )

    @property
    def effectiveness(self):
        if self.mode != "APPLY" or not self.attempted:
            return None

        return round(
            self.remediated / self.attempted * 100,
            2,
        )


class RemediationOrchestrator:

    def __init__(self):
        self.assessment = Orchestrator()
        self.engine = RemediationEngine()
        self.executor = AnsibleExecutor()

    def run(
        self,
        target,
        mode="check",
        control_ids=None,
    ):
        if mode not in {"check", "apply"}:
            raise ValueError(f"Invalid mode: {mode}")

        self.executor.validate_target(target)

        requested = (
            set(control_ids)
            if control_ids is not None
            else None
        )

        if requested is not None:
            unknown = requested - self.engine.catalog.keys()

            if unknown:
                raise ValueError(
                    f"Unavailable remediations: {sorted(unknown)}"
                )

        summary = RemediationSummary(
            target=target,
            mode=mode.upper(),
        )

        summary.before = self.assessment.assess(
            target,
            "controls/",
        )

        if not summary.before or any(
            result.status == "ERROR"
            for result in summary.before
        ):
            summary.aborted = True
            summary.error = (
                "Initial assessment incomplete. "
                "Remediation blocked."
            )
            summary.after = list(summary.before)
            return summary

        before_map = {
            result.control_id: result
            for result in summary.before
        }

        selected = self.engine.select_failed_controls(
            summary.before
        )

        if requested is not None:
            selected = [
                remediation for remediation in selected
                if remediation.control_id in requested
            ]

        # Apply lower-risk remediations first.
        risk_order = {
            "low": 0,
            "medium": 1,
            "high": 2,
        }

        selected.sort(
            key=lambda item: (
                risk_order[item.risk],
                item.control_id,
            )
        )

        for remediation in selected:
            control_id = remediation.control_id
            before = before_map[control_id]

            outcome = RemediationOutcome(
                control_id=control_id,
                risk=remediation.risk,
                before_status=before.status,
                after_status="NOT_EVALUATED",
                before_actual=before.actual,
                after_actual="",
                status="ERROR",
            )

            try:
                execution = self.executor.execute(
                    remediation,
                    target,
                    mode,
                )

                outcome.execution = execution

                if mode == "check":
                    outcome.status = execution.status
                    outcome.error = execution.error

                else:
                    # Reassess even if Ansible reports failure.
                    results = self.assessment.assess(
                        target,
                        "controls/",
                    )

                    after_map = {
                        result.control_id: result
                        for result in results
                    }

                    after = after_map[control_id]

                    outcome.after_status = after.status
                    outcome.after_actual = after.actual

                    if not execution.success:
                        outcome.status = "REMEDIATION_FAILED"
                        outcome.error = execution.error

                    elif after.status == "PASS":
                        outcome.status = "REMEDIATED"

                    elif after.status == "ERROR":
                        outcome.status = "ERROR"
                        outcome.error = after.error

                    else:
                        outcome.status = "REMEDIATION_FAILED"
                        outcome.error = (
                            "Control remains non-compliant"
                        )

            except Exception as exc:
                outcome.status = "ERROR"
                outcome.error = str(exc)

            summary.outcomes.append(outcome)

            # Stop on any execution or verification failure.
            if outcome.status in {
                "ERROR",
                "CHECK_FAILED",
                "REMEDIATION_FAILED",
            }:
                summary.aborted = True
                summary.error = (
                    f"Execution stopped at {control_id}"
                )
                break

        try:
            summary.after = self.assessment.assess(
                target,
                "controls/",
            )

        except Exception as exc:
            summary.aborted = True
            summary.error = (
                f"Final assessment failed: {exc}"
            )

        return summary
