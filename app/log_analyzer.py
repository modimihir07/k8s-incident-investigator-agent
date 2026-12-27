"""Deterministic Kubernetes log parsing, redaction, and correlation engine."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

# Maximum characters allowed for single in-memory analysis to prevent runaway memory use.
MAX_INPUT_CHARS = 500_000
MAX_EVIDENCE_PER_FINDING = 5
MAX_TIMELINE_EVENTS = 40
MAX_TOP_ERRORS = 15

# Secret redaction patterns applied before returning any log excerpt.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]{8,}", re.IGNORECASE),
        "Bearer [REDACTED_TOKEN]",
    ),
    (
        re.compile(
            r"(Authorization\s*[:=]\s*)(?:Basic|Digest|Token)\s+[A-Za-z0-9._\-+/=]{6,}",
            re.IGNORECASE,
        ),
        r"\1[REDACTED_AUTH]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(
            r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^@\s]+)(@)"
        ),
        r"\1[REDACTED_PASSWORD]\3",
    ),
    (
        re.compile(
            r"""((?:["']?)(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|aws[_-]?secret[_-]?access[_-]?key|private[_-]?key|db[_-]?password)(?:["']?)\s*[:=]\s*)(["']?)([^\s,"'}\]]{4,})(\2)""",
            re.IGNORECASE,
        ),
        r"\1\2[REDACTED]\4",
    ),
)

_SEVERITY_RANK = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
    "Info": 0,
}

_EXIT_CODE_HINTS: dict[int, str] = {
    0: "Clean exit (no error).",
    1: "General application error or uncaught exception.",
    2: "Misuse of shell built-in or invalid CLI arguments.",
    126: "Command invoked cannot execute (permission or binary format issue).",
    127: "Command not found (missing binary or wrong entrypoint/PATH).",
    137: "Killed by SIGKILL — commonly OOMKilled (memory limit exceeded) or forced termination.",
    139: "Segmentation fault (SIGSEGV).",
    143: "Terminated by SIGTERM (graceful shutdown triggered by Kubernetes eviction/rollout/probe).",
    255: "Exit status out of range / fatal startup error.",
}


@dataclass(frozen=True)
class FailureSignature:
    """Signature definition for a known Kubernetes or application failure mode."""

    category: str
    severity: str
    confidence: str
    description: str
    remediation: str
    patterns: tuple[re.Pattern[str], ...]


FAILURE_SIGNATURES: tuple[FailureSignature, ...] = (
    FailureSignature(
        category="OOMKilled",
        severity="Critical",
        confidence="High",
        description="Container or process exceeded its memory limit and was killed by the kernel OOM killer or runtime.",
        remediation=(
            "Check container memory limits/requests via `kubectl describe pod <pod>` and `kubectl top pod`. "
            "Inspect heap/memory usage profiles for leaks, right-size `resources.limits.memory`, and tune runtime "
            "memory flags (e.g., JVM `-XX:MaxRAMPercentage`, Node `--max-old-space-size`)."
        ),
        patterns=(
            re.compile(r"\bOOMKilled\b", re.IGNORECASE),
            re.compile(r"out of memory:\s*killed process", re.IGNORECASE),
            re.compile(r"\bexit\s*code\s*[:=]?\s*137\b", re.IGNORECASE),
            re.compile(r"\bOutOfMemoryError\b"),
            re.compile(r"\bruntime:\s*out of memory\b", re.IGNORECASE),
            re.compile(r"\bcannot allocate memory\b", re.IGNORECASE),
        ),
    ),
    FailureSignature(
        category="CrashLoopBackOff",
        severity="High",
        confidence="High",
        description="Kubernetes is repeatedly restarting a container that keeps exiting unexpectedly.",
        remediation=(
            "Inspect logs from the previous crashed container (`kubectl logs <pod> -c <container> --previous`). "
            "Identify the underlying exit code or exception causing termination before adjusting restart policy."
        ),
        patterns=(
            re.compile(r"\bCrashLoopBackOff\b", re.IGNORECASE),
            re.compile(r"back-off restarting failed container", re.IGNORECASE),
        ),
    ),
    FailureSignature(
        category="ImagePullBackOff",
        severity="High",
        confidence="High",
        description="Kubelet cannot pull the container image from the configured registry.",
        remediation=(
            "Verify image name, tag, and registry URL. Confirm `imagePullSecrets` exist in the pod's namespace "
            "and have valid credentials, and verify node egress connectivity to the registry."
        ),
        patterns=(
            re.compile(r"\bImagePullBackOff\b", re.IGNORECASE),
            re.compile(r"\bErrImagePull\b", re.IGNORECASE),
            re.compile(r"manifest unknown", re.IGNORECASE),
            re.compile(r"pull access denied", re.IGNORECASE),
            re.compile(r"failed to pull and unpack image", re.IGNORECASE),
        ),
    ),
    FailureSignature(
        category="CreateContainerConfigError",
        severity="High",
        confidence="High",
        description="Container configuration references a missing Secret, ConfigMap, or key.",
        remediation=(
            "Run `kubectl describe pod <pod>` and verify that all referenced ConfigMaps, Secrets, and exact key "
            "names exist in the target namespace."
        ),
        patterns=(
            re.compile(r"\bCreateContainerConfigError\b", re.IGNORECASE),
            re.compile(r"\bCreateContainerError\b", re.IGNORECASE),
            re.compile(r"(?:secret|configmap)\s+[\"']?[\w.-]+[\"']?\s+not found", re.IGNORECASE),
            re.compile(r"couldn't find key\s+[\w.-]+\s+in", re.IGNORECASE),
        ),
    ),
    FailureSignature(
        category="ProbeFailure",
        severity="High",
        confidence="High",
        description="A Kubernetes liveness, readiness, or startup probe failed, causing traffic removal or restarts.",
        remediation=(
            "Check probe path, port, `initialDelaySeconds`, `timeoutSeconds`, and `failureThreshold`. "
            "Confirm the app starts fast enough under load and add a `startupProbe` for slow-starting workloads."
        ),
        patterns=(
            re.compile(r"\b(?:liveness|readiness|startup)\s+probe\s+failed\b", re.IGNORECASE),
            re.compile(r"\bUnhealthy\b.*probe", re.IGNORECASE),
        ),
    ),
    FailureSignature(
        category="DNS/Networking",
        severity="High",
        confidence="Medium",
        description="Service experienced DNS resolution failures, connection refusals, or network timeouts.",
        remediation=(
            "Verify target Service/DNS name and namespace, inspect `NetworkPolicy` rules, check CoreDNS pod health "
            "in `kube-system`, and confirm the destination port is listening."
        ),
        patterns=(
            re.compile(r"\bno such host\b", re.IGNORECASE),
            re.compile(r"\bname or service not known\b", re.IGNORECASE),
            re.compile(r"\btemporary failure in name resolution\b", re.IGNORECASE),
            re.compile(r"\bconnection refused\b|\bECONNREFUSED\b", re.IGNORECASE),
            re.compile(r"\bi/o timeout\b|\bETIMEDOUT\b|\bcontext deadline exceeded\b", re.IGNORECASE),
            re.compile(r"\bdial tcp\b.*connect:", re.IGNORECASE),
        ),
    ),
    FailureSignature(
        category="TLSCertificateError",
        severity="High",
        confidence="High",
        description="TLS handshake or certificate validation failed.",
        remediation=(
            "Check certificate expiration dates, CA trust bundle mounts, and hostname/SAN alignment. "
            "Renew expired certificates or verify cert-manager status."
        ),
        patterns=(
            re.compile(r"\bx509:\s*", re.IGNORECASE),
            re.compile(r"certificate signed by unknown authority", re.IGNORECASE),
            re.compile(r"certificate has expired", re.IGNORECASE),
            re.compile(r"CERTIFICATE_VERIFY_FAILED", re.IGNORECASE),
        ),
    ),
    FailureSignature(
        category="RBAC/Permission",
        severity="High",
        confidence="High",
        description="Request or container operation was denied due to insufficient RBAC, IAM, or filesystem permissions.",
        remediation=(
            "Verify the pod's `ServiceAccount`, `Role`/`ClusterRole`, and bindings using "
            "`kubectl auth can-i --as=system:serviceaccount:<ns>:<sa> <verb> <resource>`. "
            "For filesystem denials, review `securityContext` (`runAsUser`, `fsGroup`, `readOnlyRootFilesystem`)."
        ),
        patterns=(
            re.compile(r"\bis forbidden\b", re.IGNORECASE),
            re.compile(r"\bRBAC\b.*(?:denied|forbidden|error)", re.IGNORECASE),
            re.compile(r"\bpermission denied\b", re.IGNORECASE),
            re.compile(r"\bAccessDenied\b", re.IGNORECASE),
            re.compile(r"\bHTTP\s*(?:401|403)\b|\bstatus(?:\s*code)?\s*[:=]?\s*(?:401|403)\b", re.IGNORECASE),
        ),
    ),
    FailureSignature(
        category="Scheduling/ResourceExhaustion",
        severity="High",
        confidence="High",
        description="Pod could not be scheduled or node/container exhausted CPU, memory, disk, or file descriptors.",
        remediation=(
            "Check node capacity and allocatable resources (`kubectl describe nodes`), review pod resource requests, "
            "clean up disk/ephemeral storage pressure, or scale the cluster/node pool."
        ),
        patterns=(
            re.compile(r"\bInsufficient\s+(?:cpu|memory|nvidia\.com/gpu)\b", re.IGNORECASE),
            re.compile(r"\bFailedScheduling\b", re.IGNORECASE),
            re.compile(r"\b(?:DiskPressure|MemoryPressure|PIDPressure)\b", re.IGNORECASE),
            re.compile(r"\bEvicted\b", re.IGNORECASE),
            re.compile(r"\bno space left on device\b", re.IGNORECASE),
            re.compile(r"\btoo many open files\b", re.IGNORECASE),
        ),
    ),
    FailureSignature(
        category="Storage/VolumeError",
        severity="High",
        confidence="High",
        description="PersistentVolume or volume mount failed to attach or mount on the node.",
        remediation=(
            "Inspect PVC/PV binding (`kubectl get pvc,pv`), StorageClass events, and node attach limits. "
            "For `Multi-Attach error`, ensure ReadWriteOnce volumes are not mounted by multiple nodes simultaneously."
        ),
        patterns=(
            re.compile(r"\bFailedMount\b", re.IGNORECASE),
            re.compile(r"\bFailedAttachVolume\b", re.IGNORECASE),
            re.compile(r"MountVolume\.SetUp failed", re.IGNORECASE),
            re.compile(r"\bMulti-Attach error\b", re.IGNORECASE),
            re.compile(r"persistentvolumeclaim\s+[\"']?[\w.-]+[\"']?\s+not found", re.IGNORECASE),
        ),
    ),
    FailureSignature(
        category="Database/DependencyError",
        severity="High",
        confidence="Medium",
        description="Database or backing service error such as pool exhaustion, deadlock, or authentication failure.",
        remediation=(
            "Check database health, active connection limits, pool sizing, credential rotation/sync, "
            "and slow or deadlocking queries."
        ),
        patterns=(
            re.compile(r"\bdeadlock detected\b", re.IGNORECASE),
            re.compile(r"connection pool exhausted", re.IGNORECASE),
            re.compile(r"too many connections", re.IGNORECASE),
            re.compile(r"password authentication failed", re.IGNORECASE),
            re.compile(r"\bOperationalError\b|\bSQLException\b"),
        ),
    ),
    FailureSignature(
        category="ApplicationError",
        severity="Medium",
        confidence="Medium",
        description="Application-level crash, panic, unhandled exception, or non-zero exit code detected.",
        remediation=(
            "Review the full stack trace immediately surrounding the evidence lines, verify recent deployments "
            "and configuration changes, and reproduce locally or with debug logging."
        ),
        patterns=(
            re.compile(r"Traceback \(most recent call last\)"),
            re.compile(r"\bNullPointerException\b"),
            re.compile(r"\bpanic:\s+"),
            re.compile(r"\bUnhandledPromiseRejection\b"),
            re.compile(r"\bSIGSEGV\b|\bsegfault\b", re.IGNORECASE),
            re.compile(r"\bexit\s*code\s*[:=]?\s*(?!0\b|137\b)\d+\b", re.IGNORECASE),
        ),
    ),
)

# Line parsing regexes.
_PREFIX_RE = re.compile(r"\[pod/(?P<pod>[^/\]]+)(?:/(?P<container>[^\]]+))?\]\s*(?P<rest>.*)$")
_ISO_TS_RE = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
_LEVEL_RE = re.compile(
    r"\b(?P<level>FATAL|CRITICAL|PANIC|ERROR|ERR|WARN|WARNING|INFO|DEBUG|TRACE)\b",
    re.IGNORECASE,
)
_POD_KV_RE = re.compile(r"\bpod(?:Name|_name)?[=:\s]+[\"']?([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)[\"']?", re.IGNORECASE)
_NS_KV_RE = re.compile(r"\bnamespace[=:\s]+[\"']?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?)[\"']?", re.IGNORECASE)
_CONTAINER_KV_RE = re.compile(r"\bcontainer(?:Name|_name)?[=:\s]+[\"']?([a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)[\"']?", re.IGNORECASE)
_DESCRIBE_NAME_RE = re.compile(r"^(Name|Namespace):\s*([a-z0-9][a-z0-9._-]*)\s*$", re.IGNORECASE)
_EVENT_ROW_RE = re.compile(
    r"^(?P<type>Normal|Warning)\s+(?P<reason>[A-Za-z0-9_-]+)\s+(?P<age>\S+(?:\s+\([^)]+\))?)\s+(?P<from>\S+)\s+(?P<msg>.+)$"
)
_EXIT_CODE_RE = re.compile(r"\bexit\s*(?:code|status)\s*[:=]?\s*(\d{1,3})\b", re.IGNORECASE)

_NORMALIZE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE), "<UUID>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"\b0x[0-9a-f]+\b", re.IGNORECASE), "<HEX>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?\b"), "<TS>"),
    (re.compile(r"\b\d{2,}\b"), "<N>"),
)


def redact_secrets(text: str) -> tuple[str, int]:
    """Redact common credentials, tokens, passwords, and private keys from log text."""
    redacted = text
    total = 0
    for pattern, replacement in _SECRET_PATTERNS:
        redacted, count = pattern.subn(replacement, redacted)
        total += count
    return redacted, total


def _normalize_level(raw_level: str | None) -> str:
    if not raw_level:
        return "UNKNOWN"
    upper = raw_level.upper()
    if upper in {"FATAL", "CRITICAL", "PANIC"}:
        return "FATAL"
    if upper in {"ERROR", "ERR"}:
        return "ERROR"
    if upper in {"WARN", "WARNING"}:
        return "WARN"
    if upper == "INFO":
        return "INFO"
    if upper in {"DEBUG", "TRACE"}:
        return "DEBUG"
    return "UNKNOWN"


def _normalize_error_pattern(message: str) -> str:
    cleaned = message.strip()
    for pat, repl in _NORMALIZE_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned[:160]


def parse_log_line(line: str, line_number: int) -> dict[str, Any]:
    """Parse a single redacted log line into structured metadata."""
    text = line.strip()
    pod: str | None = None
    container: str | None = None
    namespace: str | None = None
    timestamp: str | None = None
    level = "UNKNOWN"
    message = text
    event_reason: str | None = None
    exit_code: int | None = None

    # kubectl logs --prefix format: [pod/my-pod/my-container] ... (start or mid-line)
    prefix_match = _PREFIX_RE.search(text)
    if prefix_match:
        pod = prefix_match.group("pod")
        container = prefix_match.group("container")
        if prefix_match.start() == 0:
            message = prefix_match.group("rest").strip()

    # Try JSON structured log line.
    json_candidate = message
    if json_candidate.startswith("{") and json_candidate.endswith("}"):
        try:
            payload = json.loads(json_candidate)
            if isinstance(payload, dict):
                ts_val = (
                    payload.get("timestamp")
                    or payload.get("ts")
                    or payload.get("time")
                    or payload.get("@timestamp")
                )
                if ts_val is not None:
                    timestamp = str(ts_val)
                lvl_val = payload.get("level") or payload.get("severity") or payload.get("lvl")
                if lvl_val is not None:
                    level = _normalize_level(str(lvl_val))
                msg_val = payload.get("message") or payload.get("msg") or payload.get("log") or payload.get("err")
                if msg_val is not None:
                    message = str(msg_val)
                pod = pod or (str(payload["pod"]) if payload.get("pod") else None)
                container = container or (str(payload["container"]) if payload.get("container") else None)
                namespace = namespace or (str(payload["namespace"]) if payload.get("namespace") else None)
                if payload.get("exitCode") is not None:
                    try:
                        exit_code = int(payload["exitCode"])
                    except (ValueError, TypeError):
                        pass
                elif payload.get("exit_code") is not None:
                    try:
                        exit_code = int(payload["exit_code"])
                    except (ValueError, TypeError):
                        pass
        except json.JSONDecodeError:
            pass

    # Fallback: kubectl describe Events row.
    if level == "UNKNOWN":
        event_match = _EVENT_ROW_RE.match(message)
        if event_match:
            ev_type = event_match.group("type")
            level = "WARN" if ev_type == "Warning" else "INFO"
            event_reason = event_match.group("reason")
            message = f"{ev_type} {event_reason}: {event_match.group('msg')}"

    # Fallback timestamp and level extraction.
    if timestamp is None:
        ts_match = _ISO_TS_RE.search(message)
        if ts_match:
            timestamp = ts_match.group("ts").replace(" ", "T")
    if level == "UNKNOWN":
        lvl_match = _LEVEL_RE.search(message)
        if lvl_match:
            level = _normalize_level(lvl_match.group("level"))

    # Metadata extraction.
    desc_match = _DESCRIBE_NAME_RE.match(text)
    if desc_match:
        key, val = desc_match.group(1).lower(), desc_match.group(2)
        if key == "name" and pod is None:
            pod = val
        elif key == "namespace" and namespace is None:
            namespace = val
    else:
        if pod is None:
            m = _POD_KV_RE.search(text)
            if m and m.group(1).lower() not in {"logs", "events", "describe", "info", "is", "was"}:
                pod = m.group(1)
        if namespace is None:
            m = _NS_KV_RE.search(text)
            if m and m.group(1).lower() not in {"is", "was", "not"}:
                namespace = m.group(1)
        if container is None:
            m = _CONTAINER_KV_RE.search(text)
            if m and m.group(1).lower() not in {"is", "was", "not", "failed", "image"}:
                container = m.group(1)

    if exit_code is None:
        ec_match = _EXIT_CODE_RE.search(text)
        if ec_match:
            exit_code = int(ec_match.group(1))

    return {
        "line_number": line_number,
        "timestamp": timestamp,
        "level": level,
        "pod": pod,
        "container": container,
        "namespace": namespace,
        "event_reason": event_reason,
        "exit_code": exit_code,
        "message": message,
        "raw": text,
    }


def analyze_log_text(
    log_text: str,
    source_name: str = "pasted_logs",
    line_number_offset: int = 0,
) -> dict[str, Any]:
    """Perform deterministic K8s log analysis with redaction and line-numbered evidence."""
    if not isinstance(log_text, str) or not log_text.strip():
        return {
            "status": "error",
            "source": source_name,
            "message": "Log input is empty or whitespace-only. Provide Kubernetes log text or a valid log file path.",
        }

    if line_number_offset < 0:
        return {
            "status": "error",
            "source": source_name,
            "message": "line_number_offset must be a non-negative integer.",
        }

    truncated_chars = False
    working_text = log_text
    if len(working_text) > MAX_INPUT_CHARS:
        working_text = working_text[:MAX_INPUT_CHARS]
        truncated_chars = True

    redacted_text, redaction_count = redact_secrets(working_text)
    raw_lines = redacted_text.splitlines()

    level_counts: Counter[str] = Counter()
    namespaces: set[str] = set()
    pods: set[str] = set()
    containers: set[str] = set()
    exit_codes: dict[int, list[int]] = {}
    timestamps: list[str] = []
    timeline_candidates: list[dict[str, Any]] = []
    error_patterns: dict[str, dict[str, Any]] = {}
    matched_evidence: dict[str, list[dict[str, Any]]] = {sig.category: [] for sig in FAILURE_SIGNATURES}
    matched_counts: Counter[str] = Counter()

    for idx, raw_line in enumerate(raw_lines, start=1 + line_number_offset):
        if not raw_line.strip():
            continue
        parsed = parse_log_line(raw_line, idx)
        lvl = parsed["level"]
        level_counts[lvl] += 1

        if parsed["namespace"]:
            namespaces.add(parsed["namespace"])
        if parsed["pod"]:
            pods.add(parsed["pod"])
        if parsed["container"]:
            containers.add(parsed["container"])
        if parsed["timestamp"]:
            timestamps.append(parsed["timestamp"])
        if parsed["exit_code"] is not None:
            exit_codes.setdefault(parsed["exit_code"], []).append(idx)

        line_matched = False
        for sig in FAILURE_SIGNATURES:
            if any(pat.search(parsed["raw"]) for pat in sig.patterns):
                line_matched = True
                matched_counts[sig.category] += 1
                evidence_list = matched_evidence[sig.category]
                if len(evidence_list) < MAX_EVIDENCE_PER_FINDING:
                    evidence_list.append(
                        {
                            "line_number": idx,
                            "timestamp": parsed["timestamp"],
                            "pod": parsed["pod"],
                            "container": parsed["container"],
                            "excerpt": parsed["raw"][:300],
                        }
                    )

        if lvl in {"FATAL", "ERROR", "WARN"} or line_matched or parsed["event_reason"]:
            timeline_candidates.append(
                {
                    "line_number": idx,
                    "timestamp": parsed["timestamp"],
                    "level": lvl,
                    "pod": parsed["pod"],
                    "container": parsed["container"],
                    "event": parsed["raw"][:240],
                }
            )

        if lvl in {"FATAL", "ERROR"} or (line_matched and lvl != "INFO"):
            norm = _normalize_error_pattern(parsed["message"])
            if norm not in error_patterns:
                error_patterns[norm] = {
                    "pattern": norm,
                    "count": 0,
                    "first_line": idx,
                    "last_line": idx,
                    "sample": parsed["raw"][:240],
                }
            entry = error_patterns[norm]
            entry["count"] += 1
            entry["last_line"] = idx

    # Build findings ordered by severity then match count.
    findings: list[dict[str, Any]] = []
    for sig in FAILURE_SIGNATURES:
        count = matched_counts[sig.category]
        if count > 0:
            findings.append(
                {
                    "category": sig.category,
                    "severity": sig.severity,
                    "confidence": sig.confidence,
                    "match_count": count,
                    "description": sig.description,
                    "remediation": sig.remediation,
                    "evidence": matched_evidence[sig.category],
                }
            )
    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), -f["match_count"]))

    # Determine overall severity.
    if findings:
        overall_severity = findings[0]["severity"]
    elif level_counts["FATAL"] > 0:
        overall_severity = "Critical"
    elif level_counts["ERROR"] > 0:
        overall_severity = "Medium"
    elif level_counts["WARN"] > 0:
        overall_severity = "Low"
    else:
        overall_severity = "Info"

    # Sort timeline chronologically where timestamps exist, preserving line order otherwise.
    def _timeline_sort_key(item: dict[str, Any]) -> tuple[int, str, int]:
        ts = item["timestamp"]
        return (0 if ts else 1, ts or "", item["line_number"])

    timeline = sorted(timeline_candidates, key=_timeline_sort_key)[:MAX_TIMELINE_EVENTS]

    top_errors = sorted(error_patterns.values(), key=lambda e: (-e["count"], e["first_line"]))[
        :MAX_TOP_ERRORS
    ]

    exit_code_summary = [
        {
            "exit_code": code,
            "meaning": _EXIT_CODE_HINTS.get(code, "Non-standard container exit code."),
            "lines": lines[:10],
        }
        for code, lines in sorted(exit_codes.items())
    ]

    time_range = None
    if timestamps:
        sorted_ts = sorted(timestamps)
        time_range = {"start": sorted_ts[0], "end": sorted_ts[-1]}

    warnings: list[str] = []
    if truncated_chars:
        warnings.append(
            f"Input exceeded {MAX_INPUT_CHARS:,} characters and was truncated before analysis."
        )
    if redaction_count > 0:
        warnings.append(
            f"Redacted {redaction_count} potential secret/token/credential value(s) from evidence."
        )

    return {
        "status": "success",
        "source": source_name,
        "overall_severity": overall_severity,
        "total_lines": len(raw_lines),
        "non_empty_lines": sum(1 for ln in raw_lines if ln.strip()),
        "truncated": truncated_chars,
        "redaction_count": redaction_count,
        "time_range": time_range,
        "level_counts": dict(level_counts),
        "entities": {
            "namespaces": sorted(namespaces),
            "pods": sorted(pods),
            "containers": sorted(containers),
        },
        "exit_codes": exit_code_summary,
        "findings": findings,
        "top_error_patterns": top_errors,
        "timeline": timeline,
        "warnings": warnings,
    }


def correlate_sources(
    sources: list[dict[str, str]],
    line_offsets: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Analyze and correlate multiple Kubernetes log sources into a unified timeline."""
    if not isinstance(sources, list) or not sources:
        return {
            "status": "error",
            "message": "Provide a non-empty list of sources, each with 'name' and 'content' keys.",
        }

    offsets = line_offsets or {}
    per_source: list[dict[str, Any]] = []
    unified_timeline: list[dict[str, Any]] = []
    pod_to_sources: dict[str, set[str]] = {}
    category_to_sources: dict[str, set[str]] = {}
    exit_code_to_sources: dict[int, set[str]] = {}
    highest_severity = "Info"

    for idx, src in enumerate(sources):
        if not isinstance(src, dict):
            per_source.append(
                {
                    "status": "error",
                    "source": f"source_{idx}",
                    "message": "Invalid source entry: expected a dict with 'name' and 'content'.",
                }
            )
            continue
        name = str(src.get("name") or f"source_{idx}")
        content = src.get("content", "")
        result = analyze_log_text(
            content,
            source_name=name,
            line_number_offset=offsets.get(name, 0),
        )
        per_source.append(result)
        if result["status"] != "success":
            continue

        sev = result["overall_severity"]
        if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(highest_severity, 0):
            highest_severity = sev

        for pod in result["entities"]["pods"]:
            pod_to_sources.setdefault(pod, set()).add(name)
        for finding in result["findings"]:
            category_to_sources.setdefault(finding["category"], set()).add(name)
        for ec in result["exit_codes"]:
            exit_code_to_sources.setdefault(ec["exit_code"], set()).add(name)
        for ev in result["timeline"]:
            unified_timeline.append({"source": name, **ev})

    successful = [r for r in per_source if r.get("status") == "success"]
    if not successful:
        return {
            "status": "error",
            "message": "No sources could be analyzed successfully.",
            "sources": per_source,
        }

    unified_timeline.sort(
        key=lambda item: (0 if item.get("timestamp") else 1, item.get("timestamp") or "", item["line_number"])
    )

    shared_pods = {p: sorted(s) for p, s in pod_to_sources.items() if len(s) > 1}
    shared_categories = {c: sorted(s) for c, s in category_to_sources.items() if len(s) > 1}
    shared_exit_codes = {str(ec): sorted(s) for ec, s in exit_code_to_sources.items() if len(s) > 1}

    return {
        "status": "success",
        "overall_severity": highest_severity,
        "source_count": len(sources),
        "analyzed_count": len(successful),
        "total_redaction_count": sum(r["redaction_count"] for r in successful),
        "shared_entities": {
            "pods": shared_pods,
            "categories": shared_categories,
            "exit_codes": shared_exit_codes,
        },
        "source_summaries": [
            {
                "source": r["source"],
                "overall_severity": r["overall_severity"],
                "total_lines": r["total_lines"],
                "truncated": r["truncated"],
                "time_range": r["time_range"],
                "findings_categories": [f["category"] for f in r["findings"]],
                "namespaces": r["entities"]["namespaces"],
                "pods": r["entities"]["pods"],
                "containers": r["entities"]["containers"],
                "exit_codes": r["exit_codes"],
                "redaction_count": r["redaction_count"],
                "warnings": r["warnings"],
            }
            for r in successful
        ],
        "findings_by_source": {r["source"]: r["findings"] for r in successful},
        "unified_timeline": unified_timeline[:60],
        "errors": [r for r in per_source if r.get("status") != "success"],
    }


def format_rca_json(analysis: dict[str, Any]) -> dict[str, Any]:
    """Convert a single-source or correlated analysis result into the canonical 6-section RCA JSON schema."""
    if analysis.get("status") != "success":
        return analysis

    is_multi = "findings_by_source" in analysis
    warnings: list[str] = list(analysis.get("warnings", []))
    errors: list[dict[str, Any]] = list(analysis.get("errors", []))

    if is_multi:
        summaries = analysis.get("source_summaries", [])
        sources = [s["source"] for s in summaries]
        namespaces = sorted({ns for s in summaries for ns in s.get("namespaces", [])})
        pods = sorted({p for s in summaries for p in s.get("pods", [])})
        containers = sorted({c for s in summaries for c in s.get("containers", [])})
        timestamps = [
            ts
            for s in summaries
            if s.get("time_range")
            for ts in (s["time_range"]["start"], s["time_range"]["end"])
        ]
        time_range = {"start": min(timestamps), "end": max(timestamps)} if timestamps else None
        redaction_count = int(analysis.get("total_redaction_count", 0))
        truncated = any(s.get("truncated", False) for s in summaries) or any(
            m.get("truncated", False) for m in analysis.get("file_metadata", [])
        )
        for s in summaries:
            warnings.extend(s.get("warnings", []))

        flattened_findings: list[dict[str, Any]] = []
        for src_name, src_findings in analysis.get("findings_by_source", {}).items():
            for finding in src_findings:
                flattened_findings.append({"source": src_name, **finding})
        flattened_findings.sort(
            key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), -f["match_count"])
        )

        exit_codes_map: dict[int, dict[str, Any]] = {}
        for s in summaries:
            for ec in s.get("exit_codes", []):
                code = ec["exit_code"]
                if code not in exit_codes_map:
                    exit_codes_map[code] = {
                        "exit_code": code,
                        "meaning": ec["meaning"],
                        "sources": [],
                    }
                if s["source"] not in exit_codes_map[code]["sources"]:
                    exit_codes_map[code]["sources"].append(s["source"])
        exit_codes = [exit_codes_map[c] for c in sorted(exit_codes_map)]
        timeline = analysis.get("unified_timeline", [])
        shared_entities = analysis.get("shared_entities", {})
    else:
        sources = [analysis.get("source", "unknown")]
        entities = analysis.get("entities", {})
        namespaces = entities.get("namespaces", [])
        pods = entities.get("pods", [])
        containers = entities.get("containers", [])
        time_range = analysis.get("time_range")
        redaction_count = int(analysis.get("redaction_count", 0))
        truncated = bool(analysis.get("file_truncated") or analysis.get("truncated"))
        flattened_findings = [
            {"source": sources[0], **f} for f in analysis.get("findings", [])
        ]
        exit_codes = analysis.get("exit_codes", [])
        timeline = [
            {"source": sources[0], **ev} for ev in analysis.get("timeline", [])
        ]
        shared_entities = None

    categories_ordered: list[str] = []
    for f in flattened_findings:
        if f["category"] not in categories_ordered:
            categories_ordered.append(f["category"])

    primary_finding = flattened_findings[0] if flattened_findings else None
    contributing = flattened_findings[1:] if len(flattened_findings) > 1 else []
    if primary_finding:
        confidence = primary_finding["confidence"]
    elif analysis.get("overall_severity") == "Info":
        confidence = "High"
    else:
        confidence = "Low"

    supporting_evidence: list[dict[str, Any]] = []
    for f in flattened_findings:
        for ev in f.get("evidence", []):
            supporting_evidence.append(
                {
                    "source": f["source"],
                    "category": f["category"],
                    **ev,
                }
            )

    remediation_items: list[dict[str, str]] = []
    seen_categories: set[str] = set()
    for f in flattened_findings:
        cat = f["category"]
        if cat not in seen_categories:
            seen_categories.add(cat)
            remediation_items.append(
                {
                    "category": cat,
                    "severity": f["severity"],
                    "action": f["remediation"],
                }
            )

    result: dict[str, Any] = {
        "schema_version": "1.0",
        "output_format": "json",
        "mode": "multi_source" if is_multi else "single_source",
        "status": "success",
        "executive_summary": {
            "severity": analysis.get("overall_severity", "Info"),
            "sources": sources,
            "affected_entities": {
                "namespaces": namespaces,
                "pods": pods,
                "containers": containers,
            },
            "time_range": time_range,
            "redaction_count": redaction_count,
            "truncated": truncated,
        },
        "issue_classification": {
            "primary_category": categories_ordered[0] if categories_ordered else None,
            "secondary_categories": categories_ordered[1:],
            "categories": categories_ordered,
        },
        "timeline": timeline,
        "root_cause_analysis": {
            "primary_finding": (
                {
                    "source": primary_finding["source"],
                    "category": primary_finding["category"],
                    "severity": primary_finding["severity"],
                    "confidence": primary_finding["confidence"],
                    "match_count": primary_finding["match_count"],
                    "description": primary_finding["description"],
                }
                if primary_finding
                else None
            ),
            "contributing_factors": [
                {
                    "source": f["source"],
                    "category": f["category"],
                    "severity": f["severity"],
                    "match_count": f["match_count"],
                    "description": f["description"],
                }
                for f in contributing
            ],
            "exit_codes": exit_codes,
            "confidence": confidence,
        },
        "supporting_evidence": supporting_evidence,
        "recommended_remediation": remediation_items,
        "warnings": list(dict.fromkeys(warnings)),
        "errors": errors,
    }
    if shared_entities is not None:
        result["shared_entities"] = shared_entities
    if "file_metadata" in analysis:
        result["file_metadata"] = analysis["file_metadata"]
    if "fetch_metadata" in analysis:
        result["fetch_metadata"] = analysis["fetch_metadata"]
    if "event_metadata" in analysis:
        result["event_metadata"] = analysis["event_metadata"]
    if "analyzed_line_range" in analysis:
        result["analyzed_line_range"] = analysis["analyzed_line_range"]
    return result
