"""Dispatch a single finished report to its selected format."""

from pathlib import Path

from honeypot_auditor.models import AuditReport
from honeypot_auditor.reporters.json_export import _report_payload, export
from honeypot_auditor.reporters.sarif import export_sarif

_EXPORT_SUFFIXES = (
    ".stix.json",
    ".misp.json",
    ".sarif",
    ".html",
    ".csv",
    ".md",
    ".markdown",
    ".json",
)


def _with_export_suffix(path: str | Path, suffix: str) -> Path:
    """Apply an export suffix without doubling compound endings (e.g. .stix.json)."""
    p = Path(path)
    s = suffix if suffix.startswith(".") else f".{suffix}"
    name = p.name
    if name.endswith(s):
        return p
    for known in _EXPORT_SUFFIXES:
        if name.endswith(known):
            return p.with_name(name[: -len(known)] + s)
    return p.with_name(name + s)


def export_report(report: AuditReport, out: str, fmt: str) -> Path:
    """Dispatch one finished report to the chosen file format."""
    from honeypot_auditor.reporters.misp_export import export_misp
    from honeypot_auditor.reporters.stix_export import export_stix
    from honeypot_auditor.reporters.text_export import (
        export_csv,
        export_html,
        export_markdown,
    )

    if fmt == "sarif":
        return export_sarif(report, str(_with_export_suffix(out, ".sarif")))
    if fmt == "html":
        return export_html(_report_payload(report), str(_with_export_suffix(out, ".html")))
    if fmt == "csv":
        return export_csv(_report_payload(report), str(_with_export_suffix(out, ".csv")))
    if fmt == "markdown":
        return export_markdown(_report_payload(report), str(_with_export_suffix(out, ".md")))
    if fmt == "stix":
        return export_stix(report, _with_export_suffix(out, ".stix.json"))
    if fmt == "misp":
        return export_misp(report, _with_export_suffix(out, ".misp.json"))
    return export(report, out)
