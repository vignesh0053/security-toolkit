"""Platform-aware command-line interface for local assessments."""

import argparse
import sys

from .core.engine import AssessmentEngine
from .reporting import render_json, render_markdown


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a read-only local security assessment.")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    args = parser.parse_args(argv)
    if sys.platform != "win32":
        parser.error("local assessments currently require Windows")

    from .scanners.windows.defender import LIMITATIONS, DefenderScanner

    engine = AssessmentEngine()
    engine.register("windows", DefenderScanner())
    result = engine.run("windows", limitations=LIMITATIONS)
    render = render_json if args.format == "json" else render_markdown
    print(render(result))
    return 1 if result.scanner_failures else 0
