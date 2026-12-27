"""Local persistent incident Memory Bank store for cross-session recall.

Provides a zero-cost, file-backed alternative to managed Vertex AI Memory Bank
so the agent can remember past Kubernetes incidents, root causes, and applied
fixes across separate local sessions. All stored text is redacted via
`redact_secrets` before being written to disk.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.log_analyzer import redact_secrets

DEFAULT_MEMORY_PATH = Path.home() / ".k8s-log-investigator" / "incident_memory.json"
MAX_MEMORY_RECORDS = 200
_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._-]{1,}")


def _resolve_memory_path() -> Path:
    override = os.getenv("K8S_MEMORY_STORE_PATH", "").strip()
    return Path(override).expanduser() if override else DEFAULT_MEMORY_PATH


def _load_records(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return [r for r in data if isinstance(r, dict)]
    except (OSError, json.JSONDecodeError):
        return []
    return []


def _save_records(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(records[-MAX_MEMORY_RECORDS:], indent=2), encoding="utf-8")


def save_incident_memory(
    workload: str,
    category: str,
    root_cause: str,
    remediation: str,
    namespace: str = "default",
    severity: str = "Medium",
    exit_code: str = "",
) -> dict[str, Any]:
    """Saves a redacted Kubernetes incident finding to persistent cross-session memory.

    Args:
        workload: Pod, Deployment, Service, or Node name involved in the incident.
        category: Issue classification (e.g., OOMKilled, ImagePullBackOff, NodeNotReady).
        root_cause: Concise summary of the confirmed root cause.
        remediation: Fix applied or recommended remediation.
        namespace: Kubernetes namespace (default "default", or "cluster" for node issues).
        severity: Incident severity (Critical, High, Medium, Low, Info).
        exit_code: Optional container exit code (e.g., "137").

    Returns:
        Structured dict confirming the saved memory record (with secret redaction count).
    """
    workload_clean = (workload or "").strip()
    category_clean = (category or "").strip()
    root_clean = (root_cause or "").strip()
    remediation_clean = (remediation or "").strip()

    if not workload_clean or not category_clean or not root_clean:
        return {
            "status": "error",
            "message": "workload, category, and root_cause are required to save incident memory.",
        }

    safe_root, r1 = redact_secrets(root_clean)
    safe_fix, r2 = redact_secrets(remediation_clean)
    redaction_count = r1 + r2

    record: dict[str, Any] = {
        "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "workload": workload_clean,
        "namespace": (namespace or "default").strip(),
        "category": category_clean,
        "severity": (severity or "Medium").strip(),
        "exit_code": str(exit_code).strip() if exit_code else None,
        "root_cause": safe_root,
        "remediation": safe_fix,
    }

    path = _resolve_memory_path()
    try:
        records = _load_records(path)
        records.append(record)
        _save_records(path, records)
    except OSError as exc:
        return {
            "status": "error",
            "message": f"Failed to persist incident memory: {exc}",
        }

    return {
        "status": "success",
        "memory_count": min(len(records), MAX_MEMORY_RECORDS),
        "redaction_count": redaction_count,
        "saved_record": record,
    }


def search_incident_memory(
    query: str,
    namespace: str = "",
    limit: int = 5,
) -> dict[str, Any]:
    """Searches past Kubernetes incident findings stored in persistent memory.

    Args:
        query: Workload name, failure category, symptom, or keyword to search for.
        namespace: Optional namespace filter (empty = search all namespaces).
        limit: Maximum number of matching incidents to return (1..20, default 5).

    Returns:
        Structured dict with matching past incidents ranked by keyword overlap and recency.
    """
    q = (query or "").strip()
    if not q:
        return {"status": "error", "message": "query must be a non-empty string."}

    safe_limit = max(1, min(int(limit or 5), 20))
    ns_filter = (namespace or "").strip().lower()
    query_tokens = set(_TOKEN_RE.findall(q.lower()))

    path = _resolve_memory_path()
    records = _load_records(path)
    if not records:
        return {
            "status": "success",
            "query": q,
            "match_count": 0,
            "matches": [],
            "message": "No past incidents are stored in memory yet.",
        }

    scored: list[tuple[int, int, dict[str, Any]]] = []
    for idx, rec in enumerate(records):
        if ns_filter and str(rec.get("namespace") or "").lower() != ns_filter:
            continue
        haystack = " ".join(
            str(rec.get(k) or "")
            for k in ("workload", "namespace", "category", "root_cause", "remediation", "exit_code")
        ).lower()
        haystack_tokens = set(_TOKEN_RE.findall(haystack))
        overlap = len(query_tokens & haystack_tokens)
        substring_bonus = 2 if q.lower() in haystack else 0
        score = overlap + substring_bonus
        if score > 0:
            scored.append((score, idx, rec))

    scored.sort(key=lambda item: (-item[0], -item[1]))
    matches = [item[2] for item in scored[:safe_limit]]

    return {
        "status": "success",
        "query": q,
        "match_count": len(matches),
        "total_stored": len(records),
        "matches": matches,
    }
