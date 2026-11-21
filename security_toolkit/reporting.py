"""Render an assessment as JSON or Markdown."""

from dataclasses import asdict
import json

from .core.models import FindingKind, FindingStatus
from .core.results import AssessmentResult


def render_json(result: AssessmentResult) -> str:
    return json.dumps(asdict(result), indent=2)


def render_markdown(result: AssessmentResult) -> str:
    lines = [
        "# Endpoint security assessment",
        "",
        f"- Platform: {result.platform}",
        f"- Started: {result.started_at}",
        f"- Finished: {result.finished_at}",
    ]
    groups = (
        ("Verified control issues", FindingStatus.FAIL, FindingKind.CONTROL_CHECK),
        ("Policy violations", FindingStatus.FAIL, FindingKind.POLICY_VIOLATION),
        ("Suspicious observations", None, FindingKind.SUSPICIOUS_OBSERVATION),
        ("Unknown states", FindingStatus.UNKNOWN, None),
        ("Passing checks", FindingStatus.PASS, None),
    )
    for heading, status, kind in groups:
        lines.extend(("", f"## {heading}", ""))
        findings = [
            finding for finding in result.findings
            if (status is None or finding.status == status)
            and (kind is None or finding.kind == kind)
            and (kind is not None or finding.kind != FindingKind.SUSPICIOUS_OBSERVATION)
        ]
        if not findings:
            lines.append("None recorded.")
        for finding in findings:
            observation = finding.observation
            lines.extend((
                f"- **{finding.check_id}** ({finding.status}) — {finding.summary}",
                f"  - Source: {observation.source}",
                f"  - Collected: {observation.collected_at}",
                f"  - Observed state: `{observation.observed_state}`",
                f"  - Evidence: `{json.dumps(observation.evidence, sort_keys=True)}`",
            ))

    lines.extend(("", "## Scanner failures", ""))
    if not result.scanner_failures:
        lines.append("None recorded.")
    for failure in result.scanner_failures:
        detail = failure.error_type
        if failure.winerror is not None:
            detail += f" (Windows error {failure.winerror})"
        lines.append(f"- **{failure.scanner_id}** — {detail} at {failure.occurred_at}")

    lines.extend(("", "## Limitations", ""))
    lines.extend(f"- {limitation}" for limitation in result.limitations)
    return "\n".join(lines)
