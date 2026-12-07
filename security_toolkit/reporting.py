"""Render local assessment reports as JSON, Markdown or PDF."""

from dataclasses import asdict
import json
from typing import Protocol

from .core.models import FindingKind, FindingStatus, collection_error_code
from .core.results import AssessmentResult


def render_json(result: AssessmentResult) -> str:
    payload = asdict(result)
    if result.schema_version == 1:
        for key in ("scan_id", "device", "policy_version", "coverage", "observations"):
            payload.pop(key)
        for item in payload["findings"]:
            for key in ("severity", "confidence", "remediation", "reference", "limitation"):
                item.pop(key)
    return json.dumps(payload, indent=2)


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


class LocalReportAssistant(Protocol):
    """Optional interface for a future local summary provider."""

    def summarize(self, report: dict) -> str: ...


def _report_sections(reports, branding):
    from collections import Counter

    yield branding.title, [
        value for value in (branding.client, branding.organization) if value
    ]
    summary = Counter(
        str(finding.get("status")) for report in reports for finding in report.get("findings", [])
    )
    coverage_counts = Counter(
        item["status"] for report in reports for item in report.get("coverage", [])
    )
    unknown_coverage = sum(not report.get("coverage") for report in reports)
    legacy_failures = sum(
        len(report.get("scanner_failures", [])) for report in reports if not report.get("coverage")
    )
    yield "Executive summary", [
        f"Assessments supplied: {len(reports)}",
        "Finding counts by status: " + (", ".join(f"{k} {v}" for k, v in sorted(summary.items())) or "none"),
        f"Advisory candidates: {sum(len(r.get('vulnerabilities', [])) for r in reports)}",
        f"Local Defender detection records: {sum(len(r.get('edr_alerts', [])) for r in reports)}",
        "Recorded execution coverage: " + (
            ", ".join(f"{key} {count}" for key, count in sorted(coverage_counts.items()))
            or "unavailable"
        ),
        f"Assessments without execution coverage: {unknown_coverage}; recorded failures in those assessments: {legacy_failures}.",
        "Conclusions apply only to evaluated checks and observed evidence. Incomplete collection leaves "
        "security status unknown for the affected scope.",
    ]
    for report in reports:
        scope = report.get("collection_scope")
        yield "Device and scope", [
            f"Device: {(report.get('device') or {}).get('identifier', 'unspecified')}",
            f"Scan: {report.get('scan_id', '')}",
            f"Platform: {report.get('platform', '')}",
            f"Collected: {report.get('started_at', '')} to {report.get('finished_at', '')}",
            f"Policy: {report.get('policy_version', '')}",
            "Modules: " + (", ".join(report.get("modules", [])) or "unspecified"),
        ] + ([f"Collection scope: {scope}"] if scope else [])
        yield "Scan coverage", [
            f"{c['scanner_id']} ({c['version']}): {c['status']} {c.get('limitation', '')}".rstrip()
            for c in report.get("coverage", [])
        ] + (["Execution coverage was not recorded for this assessment."]
             if not report.get("coverage") else []) + [
            f"{item['scanner_id']}: {item['error_type']}"
            + (f" (Windows error {item['winerror']})" if item.get("winerror") is not None else "")
            for item in report.get("scanner_failures", [])
        ]
        unavailable = Counter()
        for row in report.get("observations", []):
            obs = row["observation"]
            if obs["observed_state"] not in ("partial", "unavailable"):
                continue
            fields = ""
            if branding.include_evidence:
                fields = (collection_error_code(obs["evidence"].get("CollectionError"))
                          or obs["evidence"].get("UnavailableFields")
                          or ("Inventory identity unavailable" if obs["evidence"].get("IdentityStatus") else ""))
            unavailable[(row["reference"]["scanner_id"], str(fields))] += 1
        yield "Unavailable evidence", [
            f"{scanner}: {fields + ' ' if fields else ''}({count} records)"
            for (scanner, fields), count in sorted(unavailable.items())
        ]
        for title, statuses in (
            ("Key findings", {"fail"}),
            ("Findings requiring investigation", {"unknown", "error", "needs_review"}),
            ("Passing and non-applicable checks", {"pass", "not_applicable"}),
        ):
            lines = []
            for item in report.get("findings", []):
                if item["status"] not in statuses:
                    continue
                lines.append(
                    f"{item['check_id']} [{item['status']}, severity {item.get('severity', 'unrated')}, "
                    f"confidence {item.get('confidence', 'unknown')}] {item['summary']}"
                )
                if item.get("limitation"):
                    lines.append("Limitation: " + item["limitation"])
                if item.get("remediation"):
                    lines.append("Recommended remediation: " + item["remediation"])
                if branding.include_evidence:
                    reference = item.get("reference") or {}
                    obs = item["observation"]
                    lines.append(
                        f"Evidence {reference.get('record_id', '')} — {obs['source']} "
                        f"({obs['collected_at']}, state {obs['observed_state']}): "
                        f"{json.dumps(obs['evidence'], ensure_ascii=False)}"
                    )
            yield title, lines
        advisory_assessment = report.get("advisory_assessment")
        catalog_summary = [] if advisory_assessment is None else [
            f"Evaluation: {advisory_assessment['status']}. "
            f"Reviewed entries: {advisory_assessment['catalog_entries']}. "
            f"Inventory records: {advisory_assessment['inventory_records']}."
        ]
        if advisory_assessment:
            inventory_coverage = advisory_assessment.get("inventory_coverage", {})
            catalog_summary.append("Advisory inventory coverage: " + (
                ", ".join(f"{scanner} {status}" for scanner, status in sorted(inventory_coverage.items()))
                or "unavailable"
            ))
            catalog_summary.append(advisory_assessment.get("limitation") or
                                   "Catalog completeness and currency are unverified.")
            if "unevaluable_candidates" in advisory_assessment:
                count = advisory_assessment["unevaluable_candidates"]
                gaps = advisory_assessment.get("evaluation_gap_counts", {})
                reasons = ", ".join(f"{key.replace('_', ' ')} ({value})" for key, value in sorted(gaps.items()))
                catalog_summary.append(f"Candidates with missing or unusable evidence: {count}."
                                       + (f" Evidence gaps: {reasons}." if reasons else ""))
        yield "Vulnerability assessment", catalog_summary + [
            f"{item['advisory']['advisory_id']} — {item['advisory']['product']} "
            f"{item.get('installed_version') or 'version unavailable'} — "
            f"{item['applicability']} ({item['confidence']} confidence). "
            f"{', '.join(item['advisory'].get('cves', []))} "
            f"{' '.join(item['advisory']['references'])}. "
            f"Remediation: {item['advisory']['remediation']}"
            + (f" Provenance: {item['advisory']['provenance']}." if item["advisory"].get("provenance") else "")
            + (" Evidence gaps: " + ", ".join(gap.replace("_", " ") for gap in item["evaluation_gaps"]) + "."
               if item.get("evaluation_gaps") else "")
            + (f" Advisory limitation: {item['advisory']['limitations']}."
               if item["advisory"].get("limitations") else "")
            + (f" Evidence: {item['evidence']['scanner_id']}/{item['evidence']['record_id']}."
               if branding.include_evidence else "")
            for item in report.get("vulnerabilities", [])
        ]
        yield "Advisory catalog reviews", [
            f"{item['advisory_id']} — reviewed {item['reviewed_on']}. "
            f"Version applicability verified by reviewer: {'yes' if item.get('version_verified') else 'unconfirmed'}. "
            f"References: {' '.join(item['references'])}."
            + (f" Provenance: {item['provenance']}." if item.get("provenance") else "")
            + (f" Limitation: {item['limitations']}." if item.get("limitations") else "")
            for item in (advisory_assessment or {}).get("catalog_reviews", [])
        ]
        alerts = report.get("edr_alerts", [])
        yield "Local detection summaries", [
            f"{item['detection_id']} — {item.get('timestamp') or 'time unavailable'} — "
            f"source severity {item.get('severity') or 'unavailable'}"
            for item in alerts
        ] if branding.include_evidence else [f"Local detection records: {len(alerts)}"]
        history = report.get("history") or {}
        history_lines = []
        if history.get("before") and history.get("after"):
            history_lines.append(f"Baseline: {history['before']}. Compared scan: {history['after']}.")
        history_lines += [
            f"Comparison unavailable across scanner versions: {scanner}"
            for scanner in history.get("incompatible_scanners", [])
        ]
        for item in history.get("changes", []):
            identifier = item["scanner_id"]
            if branding.include_evidence:
                identifier += f" / {item['record_id']}"
            history_lines.append(f"{identifier}: {item['change']}")
            if item.get("identity_ambiguous"):
                history_lines.append("Inventory identity could not be matched across scans.")
            elif branding.include_evidence:
                for label in ("before", "after"):
                    observation = item.get(label)
                    value = ("Unavailable in this scan" if observation is None else
                             json.dumps(observation["evidence"], ensure_ascii=False, sort_keys=True))
                    history_lines.append(f"{label.capitalize()}: {value}")
        yield "Historical changes", history_lines
        from .storage import finding_key

        tracking = {item["finding_key"]: item for item in history.get("remediation_tracking", [])}
        tracking.update((item["finding_key"], item) for item in report.get("remediation_tracking", []))
        yield "Unresolved issues and remediation tracking", [
            f"{item['finding_key']}: {item['current_status']} (previously {item['previous_status']})"
            for item in history.get("unresolved", [])
        ] + [
            f"{finding_key(item)}: {item['status']}" for item in report.get("findings", [])
            if item["status"] in ("fail", "needs_review", "unknown", "error")
        ] + [
            f"{item['finding_key']}: {item['status']} ({item['updated_at']})"
            for item in tracking.values()
        ]
        yield "Assessment limitations", report.get("limitations", [])

    yield "Report detail", [
        "The JSON assessment contains the full technical inventory and structured metadata. "
        "This summary includes selected evidence." if branding.include_evidence else
        "Technical evidence details are suppressed. This summary retains conclusions, scope, source coverage "
        "and remediation workflow keys. The JSON assessment retains technical evidence."
    ]


def publication(reports, format_name, branding) -> bytes:
    if format_name == "json":
        payload = reports[0] if len(reports) == 1 else {
            "report_type": "aggregate", "schema_version": 2, "assessments": reports,
        }
        return (json.dumps(payload, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode()
    sections = list(_report_sections(reports, branding))
    if format_name == "markdown":
        import re

        def escape(text):
            return re.sub(r"([\\\x60*_\[\]<>!#|])", r"\\\1",
                          "".join(c if c.isprintable() else " " for c in text))

        blocks = []
        for index, (heading, lines) in enumerate(sections):
            prefix = "#" if index == 0 else "##"
            items = "\n".join(f"- {escape(line)}" for line in (lines or ["None recorded."]))
            blocks.append(f"{prefix} {escape(heading)}\n\n{items}")
        return ("\n\n".join(blocks) + "\n").encode()
    if format_name != "pdf":
        raise ValueError("Unknown report format")
    return _pdf(sections, branding)


def _pdf(sections, branding):
    from io import BytesIO
    from xml.sax.saxutils import escape

    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    styles = getSampleStyleSheet()
    accent = colors.HexColor(branding.accent)
    styles["Title"].textColor = accent
    styles["Heading2"].textColor = accent
    body = styles["BodyText"]
    body.spaceAfter = 5
    for name in ("Title", "Heading2", "BodyText"):
        styles[name].splitLongWords = True

    def plain(value):
        chars = []
        for char in value:
            if char.isspace() and not char.isprintable():
                chars.append(" ")
                continue
            try:
                char.encode("cp1252")
            except UnicodeEncodeError:
                chars.append(f"[U+{ord(char):04X}]")
            else:
                chars.append(char if char.isprintable() else f"[U+{ord(char):04X}]")
        return escape("".join(chars))

    story = []
    for index, (title, lines) in enumerate(sections):
        story.append(Paragraph(plain(title), styles["Heading2" if index else "Title"]))
        for line in lines or ["None recorded."]:
            story.append(Paragraph(plain(line), body))
        story.append(Spacer(1, 8))

    def footer(canvas, document):
        canvas.setFillColor(accent)
        canvas.setFont("Helvetica", 9)
        canvas.drawRightString(document.pagesize[0] - 42, 30, f"Page {document.page}")

    buffer = BytesIO()
    document = SimpleDocTemplate(buffer, title=branding.title, author=branding.organization)
    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()
