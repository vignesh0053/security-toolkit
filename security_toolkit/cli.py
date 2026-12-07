"""Platform-aware command-line interface for local assessments and history."""

import argparse
from contextlib import nullcontext
import json
from pathlib import Path
import re
import sqlite3
import sys

from . import __version__
from .advisories import load_catalog
from .assessment import MODULES, checks, scan
from .config import load_configuration
from .core.engine import AssessmentEngine
from .core.results import ReportValidationError, decode_report, validate_report
from .reporting import publication, render_json, render_markdown
from .storage import (
    StorageInputError, compare_runs, database, database_size, get_catalog, get_run, import_catalog, list_runs,
    previous_run, save_run, track, write_private,
)

FORMATS = ("json", "markdown", "pdf")


class CommandError(ValueError):
    """A fixed, user-facing diagnostic."""


def _output(parser, *, required):
    parser.add_argument("--format", choices=FORMATS, default="json")
    parser.add_argument("--output", type=Path, required=required)


def _parser():
    parser = argparse.ArgumentParser(description="Read-only local endpoint assessment and reporting.")
    parser.add_argument("--version", action="version", version=f"security-toolkit {__version__}")
    parser.add_argument("--format", choices=FORMATS[:2], default="json",
                        help="output format for the original Defender service check")
    commands = parser.add_subparsers(dest="command")
    assess = commands.add_parser("scan", help="run a complete or selected Windows assessment")
    assess.add_argument("--device-id", required=True, help="operator-assigned pseudonym for this device")
    assess.add_argument("--collection-scope", help="pseudonym for the Windows account and privilege context")
    assess.add_argument("--modules", nargs="+", choices=MODULES, default=MODULES)
    assess.add_argument("--config", type=Path)
    assess.add_argument("--db", type=Path)
    assess.add_argument("--advisories", type=Path, help="use a reviewed JSON advisory catalog for this scan")
    assess.add_argument("--baseline", help="compare against a prior scan ID from --db")
    _output(assess, required=False)
    commands.add_parser("checks", help="list modules and scanner IDs")

    for name, help_text in (
        ("history", "list or view stored assessments"), ("compare", "compare two stored scans"),
        ("remediate-track", "record a remediation workflow status locally"),
        ("advisory-import", "replace the offline catalog using a reviewed local file"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--db", required=True, type=Path)
        if name == "history":
            command.add_argument("scan_id", nargs="?")
        elif name == "compare":
            command.add_argument("before")
            command.add_argument("after")
        elif name == "advisory-import":
            command.add_argument("source", type=Path)
        else:
            command.add_argument("scan_id")
            command.add_argument("finding_key")
            command.add_argument("status", choices=("open", "in_progress", "addressed", "accepted"))

    report = commands.add_parser("report", help="generate a report from one or more assessments")
    report.add_argument("--db", type=Path)
    report.add_argument("--scan-id", action="append", default=[])
    report.add_argument("--input", action="append", type=Path, default=[])
    report.add_argument("--baseline", help="prior scan ID for one reported device")
    report.add_argument("--config", type=Path)
    _output(report, required=True)
    return parser


def _legacy(format_name):
    from .scanners.windows.defender import LIMITATIONS, DefenderScanner

    engine = AssessmentEngine()
    engine.register("windows", DefenderScanner())
    result = engine.run("windows", limitations=LIMITATIONS)
    render = render_json if format_name == "json" else render_markdown
    try:
        print(render(result))
    except Exception:
        raise CommandError("Could not render the standalone report. Check the output stream and encoding.") from None
    return 1 if result.scanner_failures else 0


def _check_output(path):
    if path.is_symlink() or path.exists():
        raise FileExistsError
    if not path.parent.is_dir():
        raise CommandError("Output directory does not exist. Create it or choose an existing directory.")


def _render_publication(reports, format_name, branding):
    try:
        return publication(reports, format_name, branding)
    except ImportError as error:
        if format_name == "pdf" and (error.name or "").split(".")[0] == "reportlab":
            raise CommandError("PDF reporting requires ReportLab. Install requirements-pdf.txt.") from None
        raise CommandError("Report rendering failed. Check the report format and dependencies.") from None
    except Exception:
        raise CommandError("Report rendering failed. Check the report configuration or try JSON.") from None


def _configuration(path):
    try:
        return load_configuration(path)
    except OSError:
        raise CommandError("Could not read --config. Check the file path and permissions.") from None
    except (ValueError, TypeError):
        raise CommandError("Invalid --config. Check the policy and report settings in the README.") from None


def _run_scan(args, parser):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", args.device_id):
        parser.error("--device-id must be 1–64 letters, digits, underscores, hyphens or periods")
    if args.collection_scope is not None and not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", args.collection_scope
    ):
        parser.error("--collection-scope must be 1–64 letters, digits, underscores, hyphens or periods")
    if args.baseline and not args.db:
        parser.error("--baseline requires --db")
    if args.output is None and (args.db is None or args.format != "json"):
        parser.error("scan requires --output or --db; Markdown and PDF require --output")
    configuration = _configuration(args.config)
    catalog = load_catalog(args.advisories) if args.advisories else None
    if args.output:
        _check_output(args.output)
        if args.db and args.output.resolve() == args.db.resolve():
            parser.error("--output and --db require distinct files")
    read_history = args.db and (args.baseline or database_size(args.db))
    with database(args.db, read_only=True) if read_history else nullcontext() as connection:
        baseline = get_run(connection, args.baseline) if args.baseline else None
        if baseline and (baseline.get("device") or {}).get("identifier") != args.device_id:
            raise CommandError("Choose a baseline for the same device identifier.")
        if catalog is None and connection is not None:
            catalog = get_catalog(connection)
        report = scan(args.device_id, configuration.policy, tuple(dict.fromkeys(args.modules)), catalog,
                      collection_scope=args.collection_scope)
        if baseline is None and connection is not None:
            baseline = previous_run(connection, report)
        if baseline and (args.baseline or baseline.get("schema_version") == report["schema_version"]):
            report["history"] = compare_runs(baseline, report)
            report["remediation_tracking"] = report["history"]["remediation_tracking"]
    validate_report(report)
    payload = _render_publication([report], args.format, configuration.report) if args.output else None
    if args.db:
        with database(args.db) as connection:
            save_run(connection, report)
    if args.output is not None:
        try:
            write_private(args.output, payload)
        except FileExistsError:
            if not args.db:
                raise
            parser.error(f"assessment {report['scan_id']} saved, but report output did not complete. "
                         "The output path is occupied. Use report --db and --scan-id with a new output path.")
        except OSError:
            if not args.db:
                raise CommandError("Could not publish the report. Check destination permissions and hard-link support.") from None
            parser.error(f"assessment {report['scan_id']} saved, but report output did not complete. "
                         "Use report --db and --scan-id with a new output path.")
    print(report["scan_id"])
    return int(any(item["status"] not in ("complete", "not_applicable") for item in report["coverage"]))


def _read_report(path):
    try:
        payload = path.read_text(encoding="utf-8")
    except OSError:
        raise CommandError("Could not read --input. Check the file path and permissions.") from None
    except UnicodeError:
        raise ReportValidationError("Expected valid UTF-8 assessment JSON.") from None
    return decode_report(payload)


def _run_report(args, parser):
    if not (args.scan_id or args.input):
        parser.error("supply at least one --scan-id or --input")
    if (args.scan_id or args.baseline) and not args.db:
        parser.error("--scan-id and --baseline require --db")
    configuration = _configuration(args.config)
    reports = [_read_report(path) for path in args.input]
    if args.db:
        with database(args.db, read_only=True) as connection:
            reports.extend(get_run(connection, scan_id) for scan_id in args.scan_id)
            if args.baseline:
                if len(reports) != 1:
                    parser.error("--baseline requires one assessment")
                reports[0]["history"] = compare_runs(get_run(connection, args.baseline), reports[0])
                tracking = {item["finding_key"]: item for item in reports[0]["history"]["remediation_tracking"]}
                tracking.update((item["finding_key"], item) for item in reports[0].get("remediation_tracking", []))
                reports[0]["remediation_tracking"] = [tracking[key] for key in sorted(tracking)]
                validate_report(reports[0])
    _check_output(args.output)
    payload = _render_publication(reports, args.format, configuration.report)
    try:
        write_private(args.output, payload)
    except FileExistsError:
        raise
    except OSError:
        raise CommandError("Could not publish the report. Check destination permissions and hard-link support.") from None
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command in (None, "scan") and sys.platform != "win32":
        parser.error("local assessments currently require Windows")
    try:
        if args.command is None:
            return _legacy(args.format)
        if args.command == "scan":
            return _run_scan(args, parser)
        if args.command == "checks":
            for module, scanners in checks(load_configuration(None).policy).items():
                print(f"{module}:")
                for scanner in scanners:
                    print(f"  {scanner.scanner_id}")
            return 0
        if args.command == "report":
            return _run_report(args, parser)
        if args.command == "advisory-import":
            advisories = load_catalog(args.source)
            with database(args.db) as connection:
                import_catalog(connection, advisories)
            return 0
        with database(args.db, read_only=args.command in ("history", "compare"), create=False) as connection:
            if args.command == "history":
                data = get_run(connection, args.scan_id) if args.scan_id else list_runs(connection)
                print(json.dumps(data, indent=2))
            elif args.command == "compare":
                data = compare_runs(get_run(connection, args.before), get_run(connection, args.after))
                print(json.dumps(data, indent=2))
            elif args.command == "remediate-track":
                track(connection, args.scan_id, args.finding_key, args.status)
        return 0
    except (CommandError, ReportValidationError, StorageInputError) as error:
        parser.error(str(error))
    except FileExistsError:
        parser.error("output file already exists. Choose an unused output path.")
    except sqlite3.Error:
        parser.error("could not access assessment history. Check the database file, permissions and availability.")
    except OSError:
        parser.error("could not complete file access. Check the selected paths and permissions.")
    except Exception:
        parser.error("could not complete command. Check the command inputs and see --help.")
