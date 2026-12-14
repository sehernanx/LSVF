import argparse

from rich.console import Console
from rich.table import Table

from core.orchestrator import Orchestrator
from core.reporting_cli import add_report_arguments



console = Console()


def show_results(results):

    table = Table(
        title="LSVF Security Assessment"
    )

    table.add_column("Control ID")
    table.add_column("Control")
    table.add_column("Severity")
    table.add_column("Expected")
    table.add_column("Actual")
    table.add_column("Status")

    colors = {
        "PASS": "green",
        "FAIL": "red",
        "ERROR": "yellow"
    }

    for result in results:

        table.add_row(
            result.control_id,
            result.name,
            result.severity,
            result.expected,
            result.actual,
            f"[{colors[result.status]}]"
            f"{result.status}[/]"
        )

    console.print(table)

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
        passed / evaluated * 100
        if evaluated else None
    )

    coverage = (
        evaluated / total * 100
        if total else 0.0
    )

    console.print(f"Total controls: {total}")
    console.print(f"[green]Passed: {passed}[/]")
    console.print(f"[red]Failed: {failed}[/]")
    console.print(f"[yellow]Errors: {errors}[/]")

    if compliance is None:
        console.print("Compliance: N/A")
    else:
        console.print(
            f"Compliance: {compliance:.2f}%"
        )

    console.print(
    f"Assessment coverage: {coverage:.2f}%"
    )

    for result in results:
        if result.status == "ERROR":
            console.print(
                f"{result.control_id}: {result.error}",
                markup=False
            )


def main():

    parser = argparse.ArgumentParser(
        description="Linux Security Validation Framework"
    )

    subparsers = parser.add_subparsers(
        dest="action",
        required=True
    )

    assess = subparsers.add_parser(
        "assess",
        help="Evaluate security controls"
    )

    assess.add_argument(
        "--target",
        required=True
    )

    assess.add_argument(
        "--controls",
        default="controls/",
        help="YAML catalog file or directory"
    )

    remediate = subparsers.add_parser(
        "remediate",
        help="Remediate security controls",
    )

    remediate.add_argument(
        "--target",
        required=True,
        help="Authorized target",
    )

    remediate.add_argument(
        "--control",
        action="append",
        help="Select a specific control (repeatable)",
    )

    mode = remediate.add_mutually_exclusive_group(
        required=True,
    )

    mode.add_argument(
        "--check",
        action="store_true",
        help="Simulate remediation",
    )

    mode.add_argument(
        "--apply",
        action="store_true",
        help="Authorize remediation changes",
    )

    add_report_arguments(assess)
    add_report_arguments(remediate)

    args = parser.parse_args()

    if args.action == "remediate":
        from core.remediation_cli import run_remediation

        return run_remediation(args)

    if args.action == "assess":

        try:
            orchestrator = Orchestrator()

            results = orchestrator.assess(
                args.target,
                args.controls
            )

            show_results(results)

            if results and args.report != "none":
                from core.reporting_cli import (
                    generate_assessment_reports,
                    show_report_paths,
                )

                paths = generate_assessment_reports(
                    args.target,
                    results,
                    args.report,
                )

                show_report_paths(console, paths)

        except Exception as error:
            console.print(
                f"Assessment error: {error}",
                markup=False
            )
            return 2

        if not results:
            console.print(
                "Assessment error: No controls evaluated",
                markup=False,
            )
            return 2

        if any(r.status == "ERROR" for r in results):
            return 2

        if any(r.status == "FAIL" for r in results):
            return 1

        return 0


if __name__ == "__main__":
    raise SystemExit(main())

