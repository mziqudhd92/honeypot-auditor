"""STIX 2.1 bundle export (file only; no live TAXII push)."""

from __future__ import annotations

import ipaddress
import json
import uuid
from pathlib import Path

from honeypot_auditor.models import AuditReport
from honeypot_auditor.reporters.cti_context import build_cti_context
from honeypot_auditor.reporters.json_export import write_owner_only


def _stix_id(obj_type: str) -> str:
    return f"{obj_type}--{uuid.uuid4()}"


def _stix_ts(raw: str) -> str:
    """Normalize timestamps to STIX 2.1 UTC with a ``Z`` designator."""
    text = (raw or "").strip()
    if not text:
        return "1970-01-01T00:00:00.000Z"
    if text.endswith("+00:00"):
        return text[:-6] + "Z"
    if text.endswith("-00:00"):
        return text[:-6] + "Z"
    if text.endswith("Z"):
        return text
    # Naive ISO local-ish stamps: treat as UTC for export consistency.
    if "T" in text and "+" not in text[10:] and text.count("-") <= 2:
        return text + "Z"
    return text


def _ip_sco_type(value: str) -> str:
    try:
        addr = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return "ipv4-addr"
    return "ipv6-addr" if isinstance(addr, ipaddress.IPv6Address) else "ipv4-addr"


def build_stix_bundle(report: AuditReport) -> dict:
    """Build a STIX 2.1 bundle using standard SCOs + Infrastructure + Indicator.

    Fingerprints (HASSH/JA3S/JA4S) ride as ``x_honeypot_auditor_*`` custom
    properties on the IP SCO (STIX-allowed vendor extensions) rather than
    inventing non-standard object types.

    Bundle objects themselves only carry ``type`` / ``id`` / ``objects`` (no
    ``spec_version`` on the Bundle). SDOs/SCOs keep ``spec_version: "2.1"``.
    """
    ctx = build_cti_context(report)
    objects: list[dict] = []
    created = _stix_ts(ctx.started_at or "")
    modified = _stix_ts(ctx.finished_at or created)

    ip_type = _ip_sco_type(ctx.resolved_ip)
    ip_obj: dict = {
        "type": ip_type,
        "spec_version": "2.1",
        "id": _stix_id(ip_type),
        "value": ctx.resolved_ip,
    }
    ssh = (ctx.observables or {}).get("ssh") or {}
    tls = (ctx.observables or {}).get("tls") or {}
    ntlm = (ctx.observables or {}).get("ntlm") or {}
    if ssh.get("hassh_server"):
        ip_obj["x_honeypot_auditor_hassh_server"] = ssh["hassh_server"]
    if tls.get("ja3s"):
        ip_obj["x_honeypot_auditor_ja3s"] = tls["ja3s"]
    if tls.get("ja4s"):
        ip_obj["x_honeypot_auditor_ja4s"] = tls["ja4s"]
    if ntlm.get("challenge"):
        ip_obj["x_honeypot_auditor_ntlm_challenge"] = ntlm["challenge"]
    objects.append(ip_obj)
    ip_id = ip_obj["id"]

    x509_id = ""
    if tls.get("cert_sha256"):
        x509_id = _stix_id("x509-certificate")
        objects.append(
            {
                "type": "x509-certificate",
                "spec_version": "2.1",
                "id": x509_id,
                "hashes": {"SHA-256": tls["cert_sha256"]},
            }
        )

    infra_id = _stix_id("infrastructure")
    objects.append(
        {
            "type": "infrastructure",
            "spec_version": "2.1",
            "id": infra_id,
            "created": created,
            "modified": modified,
            "name": f"honeypot-auditor:{ctx.target}",
            "infrastructure_types": ["honeypot"]
            if "Confirmed" in ctx.threat_level
            else ["unknown"],
            "description": (
                f"Honeyscore={ctx.score} threat={ctx.threat_level}; "
                f"observables={json.dumps(ctx.observables)[:400]}"
            ),
        }
    )
    objects.append(
        {
            "type": "relationship",
            "spec_version": "2.1",
            "id": _stix_id("relationship"),
            "created": created,
            "modified": modified,
            "relationship_type": "consists-of",
            "source_ref": infra_id,
            "target_ref": ip_id,
        }
    )
    if x509_id:
        objects.append(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": _stix_id("relationship"),
                "created": created,
                "modified": modified,
                "relationship_type": "related-to",
                "source_ref": infra_id,
                "target_ref": x509_id,
            }
        )
    for ind in ctx.triggered:
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": _stix_id("indicator"),
                "created": created,
                "modified": modified,
                "name": ind.id,
                "description": ind.detail or ind.title,
                "indicator_types": ["anomalous-activity"],
                "pattern": f"[{ip_type}:value = '{ctx.resolved_ip}']",
                "pattern_type": "stix",
                "valid_from": created,
                "x_honeypot_auditor_category": ind.category or "",
                "x_honeypot_auditor_fidelity": ind.fidelity or "",
            }
        )
    # STIX 2.1 Bundle: type, id, objects only (no spec_version on the Bundle itself).
    return {
        "type": "bundle",
        "id": _stix_id("bundle"),
        "objects": objects,
    }


def build_stix_bundle_many(reports: list[AuditReport]) -> dict:
    """Merge per-host STIX objects into one 2.1 bundle (subnet exports)."""
    objects: list[dict] = []
    for report in reports:
        objects.extend(build_stix_bundle(report).get("objects") or [])
    return {
        "type": "bundle",
        "id": _stix_id("bundle"),
        "objects": objects,
    }


def export_stix(report: AuditReport, path: str | Path) -> Path:
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    write_owner_only(dest, json.dumps(build_stix_bundle(report), indent=2) + "\n")
    return dest


def export_stix_many(reports: list[AuditReport], path: str | Path) -> Path:
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    write_owner_only(dest, json.dumps(build_stix_bundle_many(reports), indent=2) + "\n")
    return dest
