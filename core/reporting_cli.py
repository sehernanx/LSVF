from core.reporting import ReportingEngine


REPORT_FORMATS = (
    "none",
    "json",
    "html",
    "all",
)


def add_report_arguments(parser):
    parser.add_argument(
        "--report",
        choices=REPORT_FORMATS,
        default="none",
        help="Generate security assessment or remediation reports",
    )


def export_report(engine, report, report_format):
    if report_format not in REPORT_FORMATS:
        raise ValueError(
            f"Unsupported report format: {report_format}"
        )

    paths = []

    if report_format in {"json", "all"}:
        paths.append(engine.write_json(report))

    if report_format in {"html", "all"}:
        paths.append(engine.write_html(report))

    for path in paths:
        if not engine.verify_checksum(path):
            raise RuntimeError(
                f"Report integrity verification failed: {path}"
            )

    return paths


def generate_remediation_reports(summary, report_format):
    if report_format == "none":
        return []

    engine = ReportingEngine()

    report = engine.build_remediation_report(summary)

    return export_report(
        engine,
        report,
        report_format,
    )


def show_report_paths(console, paths):
    if not paths:
        return

    console.print("\n[bold]Generated reports[/]")

    for path in paths:
        console.print(
            f"Report: {path}",
            markup=False,
        )

        console.print(
            f"Checksum: {path}.sha256",
            markup=False,
        )

    console.print("[green]Report integrity: PASS[/]")


def generate_assessment_reports(target, results, report_format):
    if report_format == "none":
        return []

    engine = ReportingEngine()

    report = engine.build_assessment_report(
        target,
        results,
    )

    return export_report(
        engine,
        report,
        report_format,
    )
