from rich.console import Console
from rich.table import Table
from rich.text import Text

from core.remediation_orchestrator import (
    RemediationOrchestrator,
)


console = Console()


def format_percentage(value):
    if value is None:
        return "N/A"

    return f"{value:.2f}%"


def show_summary(summary):
    table = Table(title="LSVF Security Remediation")

    table.add_column("Control ID")
    table.add_column("Risk")
    table.add_column("Before")
    table.add_column("After")
    table.add_column("Duration")
    table.add_column("Status")

    colors = {
        "REMEDIATED": "green",
        "CHECK_PASSED": "cyan",
        "ALREADY_COMPLIANT": "green",
        "REMEDIATION_FAILED": "red",
        "CHECK_FAILED": "red",
        "ERROR": "yellow",
        "SKIPPED": "dim",
    }

    for outcome in summary.outcomes:
        duration = (
            f"{outcome.execution.duration:.4f} s"
            if outcome.execution is not None
            else "N/A"
        )

        table.add_row(
            outcome.control_id,
            outcome.risk,
            outcome.before_status,
            outcome.after_status,
            duration,
            Text(
                outcome.status,
                style=colors.get(
                    outcome.status,
                    "white",
                ),
            ),
        )

    console.print(table)

    console.print(f"Target: {summary.target}")
    console.print(f"Mode: {summary.mode}")

    for label, results in (
        ("Initial", summary.before),
        ("Final", summary.after),
    ):
        passed = sum(
            r.status == "PASS" for r in results
        )
        failed = sum(
            r.status == "FAIL" for r in results
        )
        errors = sum(
            r.status == "ERROR" for r in results
        )

        coverage = (
            (passed + failed) / len(results) * 100
            if results else None
        )

        console.print(f"\n{label} assessment:")
        console.print(f"  Total: {len(results)}")
        console.print(f"  Passed: {passed}")
        console.print(f"  Failed: {failed}")
        console.print(f"  Errors: {errors}")
        console.print(
            f"  Coverage: {format_percentage(coverage)}"
        )

    console.print(
        "\nInitial compliance: "
        f"{format_percentage(summary.before_compliance)}"
    )

    console.print(
        "Final compliance: "
        f"{format_percentage(summary.after_compliance)}"
    )

    console.print(
        f"Attempted remediations: {summary.attempted}"
    )

    console.print(
        f"Remediated controls: {summary.remediated}"
    )

    console.print(
        "Remediation effectiveness: "
        f"{format_percentage(summary.effectiveness)}"
    )

    console.print(f"Aborted: {summary.aborted}")

    if not summary.outcomes and not summary.aborted:
        console.print(
            "No eligible failed controls selected."
        )

    for outcome in summary.outcomes:
        if outcome.error:
            console.print(
                f"{outcome.control_id}: {outcome.error}",
                markup=False,
            )

    if summary.error:
        console.print(summary.error, markup=False)


def run_remediation(args):
    mode = "apply" if args.apply else "check"

    try:
        orchestrator = RemediationOrchestrator()

        summary = orchestrator.run(
            target=args.target,
            mode=mode,
            control_ids=args.control,
        )

        show_summary(summary)

        report_format = getattr(args, "report", "none")

        if report_format != "none":
            from core.reporting_cli import (
                generate_remediation_reports,
                show_report_paths,
            )

            paths = generate_remediation_reports(
                summary,
                report_format,
            )

            show_report_paths(console, paths)

    except KeyboardInterrupt:
        console.print("\nOperation interrupted.")
        return 130

    except Exception as error:
        console.print(
            f"Remediation error: {error}",
            markup=False,
        )
        return 2

    if summary.aborted:
        return 2

    if not summary.before or not summary.after:
        return 2

    if any(
        r.status == "ERROR"
        for r in summary.before + summary.after
    ):
        return 2

    if any(r.status == "FAIL" for r in summary.after):
        return 1

    return 0
