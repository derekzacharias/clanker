#!/usr/bin/env python3
"""Validate a Clanker Guard supervised platform-pilot evidence bundle.

Usage: validate-patch-pilot-evidence.py <evidence.json>

The validator enforces that a platform record marked PASSED contains live,
authorized, signed-installation evidence with operation/attempt/run/receipt
identifiers, native before/after observations and no obvious unredacted
credentials. BLOCKED records must state a non-empty blocker. Simulated/fake
fault evidence can never be promoted to a live platform PASSED record.
"""
from __future__ import annotations

import json
import re
import sys

REQUIRED_PLATFORMS = {
    "debian-12",
    "debian-13",
    "ubuntu-22.04",
    "ubuntu-24.04",
    "rocky-9",
    "rhel-9",
    "windows-11",
    "windows-server-2019",
    "windows-server-2022",
}

SECRET_PATTERNS = [
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{20,}"),
    re.compile(r"X-Guard-Token[\"'=:\s]+[A-Za-z0-9._-]{16,}", re.I),
    re.compile(r"enroll-token\s+[A-Za-z0-9._-]{16,}", re.I),
]


def secret_findings(value, path="$"):
    found = []
    if isinstance(value, dict):
        for key, child in value.items():
            found.extend(secret_findings(child, f"{path}.{key}"))
    elif isinstance(value, list):
        for idx, child in enumerate(value):
            found.extend(secret_findings(child, f"{path}[{idx}]"))
    elif isinstance(value, str):
        for pattern in SECRET_PATTERNS:
            if pattern.search(value):
                found.append(f"{path}: looks like an unredacted credential/token")
    return found


def require_string(errors, record, key, label=None):
    value = record.get(key)
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{record.get('platform', '?')}: {label or key} is required for PASSED")
        return False
    return True


def validate_record(record, bundle_errors, global_fields):
    errors = []
    platform = str(record.get("platform", "<missing>"))
    status = record.get("status")
    if status not in {"PASSED", "FAILED", "BLOCKED"}:
        errors.append(f"{platform}: status must be PASSED, FAILED or BLOCKED")
        return errors
    if status == "BLOCKED":
        if not str(record.get("blocker", "")).strip():
            errors.append(f"{platform}: BLOCKED requires a non-empty blocker")
        return errors
    if status == "FAILED":
        if not str(record.get("blocker", "")).strip():
            errors.append(f"{platform}: FAILED requires a non-empty failure/blocker detail")
        return errors

    # PASSED claims require complete live platform evidence.
    if record.get("evidence_class") != "live":
        errors.append(f"{platform}: PASSED requires evidence_class=live; simulated/mock evidence cannot prove live patching")
    auth = record.get("lab_authorization") or global_fields.get("lab_authorization") or {}
    if not auth.get("authorized") or not str(auth.get("reference", "")).strip():
        errors.append(f"{platform}: PASSED requires authorized lab reference")
    if not auth.get("disposable_or_snapshot"):
        errors.append(f"{platform}: PASSED requires disposable_or_snapshot=true")
    if not auth.get("console_recovery"):
        errors.append(f"{platform}: PASSED requires console_recovery=true")
    artifact = record.get("agent_artifact") or global_fields.get("agent_artifact") or {}
    if not artifact.get("signature_verified") or not str(artifact.get("sha256", "")).strip():
        errors.append(f"{platform}: PASSED requires signed, hash-verified agent artifact")
    for field in ("server_commit", "agent_commit"):
        if not str(record.get(field) or global_fields.get(field) or "").strip():
            errors.append(f"{platform}: PASSED requires {field}")
    service = record.get("service") or {}
    if not str(service.get("identity", "")).strip() or not service.get("privileged"):
        errors.append(f"{platform}: PASSED requires privileged service identity evidence")
    enrollment = record.get("enrollment") or {}
    if not str(enrollment.get("agent_id", "")).strip() or not enrollment.get("unique") or not enrollment.get("capability_ready"):
        errors.append(f"{platform}: PASSED requires unique enrolled endpoint with ready capability")
    source = record.get("update_source") or {}
    if not source.get("trusted") or not str(source.get("configured", "")).strip():
        errors.append(f"{platform}: PASSED requires trusted configured update source evidence")
    operation = record.get("operation") or {}
    if not str(operation.get("operation_id", "")).strip() or not operation.get("attempt_ids") or not operation.get("run_ids") or not str(operation.get("receipt_id", "")).strip():
        errors.append(f"{platform}: PASSED requires operation_id, attempt_ids, run_ids and receipt_id")
    commands = record.get("commands") or []
    if not commands:
        errors.append(f"{platform}: PASSED requires recorded commands")
    timestamps = record.get("timestamps") or {}
    if not timestamps.get("started_at") or not timestamps.get("finished_at"):
        errors.append(f"{platform}: PASSED requires started_at and finished_at timestamps")
    native = record.get("native_evidence") or {}
    if not str(native.get("before", "")).strip() or not str(native.get("after", "")).strip():
        errors.append(f"{platform}: PASSED requires before/after native evidence")
    if not str(native.get("health", "")).strip():
        errors.append(f"{platform}: PASSED requires health evidence")
    if record.get("scenario") in {"install", "staged_restart"} and native.get("before") and native.get("before") == native.get("after"):
        errors.append(f"{platform}: install/staged_restart PASSED requires distinct before/after evidence")
    if not str(record.get("recovery", {}).get("method", "")).strip():
        errors.append(f"{platform}: PASSED requires documented recovery method")
    return errors


def main(argv):
    if len(argv) != 2:
        print("usage: validate-patch-pilot-evidence.py <evidence.json>", file=sys.stderr)
        return 2
    try:
        with open(argv[1], "r", encoding="utf-8") as fh:
            bundle = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read evidence JSON: {exc}", file=sys.stderr)
        return 1
    errors = []
    if bundle.get("schema") != "clanker-guard-patch-pilot-evidence/v1":
        errors.append("schema must be clanker-guard-patch-pilot-evidence/v1")
    if not bundle.get("redaction_confirmed"):
        errors.append("redaction_confirmed must be true after reviewing logs/commands")
    errors.extend(secret_findings(bundle))
    records = bundle.get("records")
    if not isinstance(records, list) or not records:
        errors.append("records must be a non-empty list")
        records = []
    platforms = {str(r.get("platform", "")) for r in records if isinstance(r, dict)}
    missing = sorted(REQUIRED_PLATFORMS - platforms)
    if missing:
        errors.append("missing candidate platform records: " + ", ".join(missing))
    for record in records:
        if isinstance(record, dict):
            errors.extend(validate_record(record, errors, bundle))
    if errors:
        for err in errors:
            print("FAIL: " + err, file=sys.stderr)
        return 1
    passed = [r["platform"] for r in records if r.get("status") == "PASSED"]
    blocked = [r["platform"] for r in records if r.get("status") == "BLOCKED"]
    print(f"evidence bundle valid: passed={len(passed)} blocked={len(blocked)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
