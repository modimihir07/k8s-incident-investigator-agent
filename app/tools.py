"""ADK function tools for read-only Kubernetes log investigation."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import json
from pathlib import Path
import re
import subprocess
from typing import Any, Iterator

from app.app_utils.agent_gateway import check_gateway_access
from app.log_analyzer import (
    analyze_log_text,
    correlate_sources,
    format_rca_json,
    redact_secrets,
)

# Safety cap for reading files off disk (5 MB).
MAX_FILE_BYTES = 5 * 1024 * 1024
# Safety cap for multi-file correlation.
MAX_CORRELATED_FILES = 10
# Safety bounds for read-only `kubectl` calls.
MAX_POD_LOG_TAIL_LINES = 5000
MAX_POD_EVENTS = 100
MAX_DEPLOYMENT_REVISIONS = 50
MAX_NODES_RETURNED = 100
DEFAULT_KUBECTL_TIMEOUT_SECONDS = 30
MAX_KUBECTL_TIMEOUT_SECONDS = 120
# Supported tool output formats.
VALID_OUTPUT_FORMATS = {"detailed", "json"}

# Strict Kubernetes DNS subdomain / label validation (rejects leading '-', spaces, metacharacters).
_K8S_POD_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_K8S_LABEL_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
# Strict SPIFFE ID format: spiffe://<trust-domain>/<path> (no whitespace, control chars, or quotes).
_SPIFFE_ID_RE = re.compile(r"^spiffe://[A-Za-z0-9._-]+(/[A-Za-z0-9._:/@-]+)+$")

# Thread/async-safe Kubernetes user impersonation context set by the MCP server
# after verifying an incoming agent's SPIFFE ID. Empty string = no impersonation.
_IMPERSONATE_USER: ContextVar[str] = ContextVar("impersonate_user", default="")


def validate_spiffe_id(spiffe_id: str) -> str | None:
    """Return normalized SPIFFE ID if valid, otherwise None."""
    candidate = (spiffe_id or "").strip()
    if not candidate or len(candidate) > 512 or not _SPIFFE_ID_RE.match(candidate):
        return None
    return candidate


@contextmanager
def impersonate_spiffe_user(spiffe_id: str) -> Iterator[None]:
    """Temporarily attach `--as=<spiffe_id>` to kubectl calls in this context."""
    validated = validate_spiffe_id(spiffe_id)
    if validated is None:
        raise ValueError(f"Invalid SPIFFE ID: {spiffe_id!r}")
    token = _IMPERSONATE_USER.set(validated)
    try:
        yield
    finally:
        _IMPERSONATE_USER.reset(token)


def _apply_impersonation(cmd: list[str]) -> list[str]:
    """Append `--as=<spiffe_id>` when running under a verified SPIFFE context."""
    user = _IMPERSONATE_USER.get()
    if user:
        return [*cmd, f"--as={user}"]
    return cmd


def _validate_output_format(output_format: str) -> str | None:
    normalized = (output_format or "detailed").strip().lower()
    if normalized not in VALID_OUTPUT_FORMATS:
        return None
    return normalized


def _invalid_format_error(output_format: str) -> dict[str, Any]:
    return {
        "status": "error",
        "message": (
            f"Unsupported output_format: {output_format!r}. "
            "Use 'detailed' (default) or 'json'."
        ),
    }


def _apply_output_format(result: dict[str, Any], output_format: str) -> dict[str, Any]:
    if output_format == "json" and result.get("status") == "success":
        return format_rca_json(result)
    return result


def read_log_file(
    file_path: str,
    max_lines: int = 2000,
    start_line: int = 0,
    end_line: int = 0,
    tail_lines: int = 0,
) -> dict[str, Any]:
    """Reads a local Kubernetes log file safely with secret redaction and slicing.

    Supports three mutually exclusive slicing modes:
    - Head mode (default): returns the first `max_lines` lines.
    - Range mode (`start_line` and/or `end_line` > 0): returns 1-based inclusive range,
      capped at `max_lines`.
    - Tail mode (`tail_lines` > 0): returns the last `tail_lines` lines, capped at
      `max_lines`.

    Args:
        file_path: Absolute or relative path to the local log file.
        max_lines: Maximum number of lines to return from the file (default 2000).
        start_line: Optional 1-based starting line number (0 = unset).
        end_line: Optional 1-based inclusive ending line number (0 = end of file).
        tail_lines: Optional number of lines to read from the end of the file (0 = unset).

    Returns:
        A dict containing status, redacted log content, total line count,
        slice metadata (slice_mode, start_line, end_line), truncation flag,
        and redaction count, or a structured error dict.
    """
    if not file_path or not file_path.strip():
        return {"status": "error", "message": "file_path is empty. Provide a valid log file path."}

    if max_lines <= 0:
        return {"status": "error", "message": "max_lines must be a positive integer."}

    if start_line < 0 or end_line < 0 or tail_lines < 0:
        return {
            "status": "error",
            "message": "start_line, end_line, and tail_lines must be non-negative integers.",
        }

    if tail_lines > 0 and (start_line > 0 or end_line > 0):
        return {
            "status": "error",
            "message": "tail_lines cannot be combined with start_line or end_line.",
        }

    if start_line > 0 and end_line > 0 and end_line < start_line:
        return {
            "status": "error",
            "message": f"end_line ({end_line}) must be greater than or equal to start_line ({start_line}).",
        }

    path = Path(file_path).expanduser()
    if not path.exists():
        return {"status": "error", "message": f"Log file not found: {file_path}"}
    if not path.is_file():
        return {"status": "error", "message": f"Path is not a regular file: {file_path}"}

    try:
        file_size = path.stat().st_size
        if file_size == 0:
            return {"status": "error", "message": f"Log file is empty: {file_path}"}
        if file_size > MAX_FILE_BYTES:
            return {
                "status": "error",
                "message": (
                    f"Log file exceeds the {MAX_FILE_BYTES // (1024 * 1024)} MB safety limit "
                    f"({file_size:,} bytes). Provide a smaller slice or filtered log snippet."
                ),
            }
        raw_text = path.read_text(encoding="utf-8", errors="replace")
    except PermissionError:
        return {"status": "error", "message": f"Permission denied reading file: {file_path}"}
    except OSError as exc:
        return {"status": "error", "message": f"Failed to read file {file_path}: {exc}"}

    if not raw_text.strip():
        return {"status": "error", "message": f"Log file contains only whitespace: {file_path}"}

    all_lines = raw_text.splitlines()
    total_lines = len(all_lines)
    capped_by_max = False

    if tail_lines > 0:
        slice_mode = "tail"
        limit = min(tail_lines, max_lines)
        capped_by_max = tail_lines > max_lines and total_lines > max_lines
        slice_lines = all_lines[-limit:]
        slice_start = total_lines - len(slice_lines) + 1
        slice_end = total_lines
        truncated = len(slice_lines) < total_lines
    elif start_line > 0 or end_line > 0:
        slice_mode = "range"
        effective_start = start_line if start_line > 0 else 1
        if effective_start > total_lines:
            return {
                "status": "error",
                "message": (
                    f"start_line ({effective_start}) exceeds total lines ({total_lines}) "
                    f"in {file_path}."
                ),
            }
        effective_end = min(end_line, total_lines) if end_line > 0 else total_lines
        slice_lines = all_lines[effective_start - 1 : effective_end]
        if len(slice_lines) > max_lines:
            slice_lines = slice_lines[:max_lines]
            effective_end = effective_start + max_lines - 1
            capped_by_max = True
        slice_start = effective_start
        slice_end = effective_end
        truncated = slice_start > 1 or slice_end < total_lines
    else:
        slice_mode = "head"
        slice_lines = all_lines[:max_lines]
        capped_by_max = total_lines > max_lines
        slice_start = 1
        slice_end = len(slice_lines)
        truncated = total_lines > max_lines

    selected = "\n".join(slice_lines)
    redacted_text, redaction_count = redact_secrets(selected)

    return {
        "status": "success",
        "file_path": str(path),
        "total_lines": total_lines,
        "returned_lines": len(slice_lines),
        "slice_mode": slice_mode,
        "start_line": slice_start,
        "end_line": slice_end,
        "capped_by_max_lines": capped_by_max,
        "truncated": truncated,
        "redaction_count": redaction_count,
        "content": redacted_text,
    }


def analyze_logs(
    log_text: str,
    source_name: str = "pasted_logs",
    output_format: str = "detailed",
) -> dict[str, Any]:
    """Deterministically analyzes Kubernetes log text and extracts cited evidence.

    Supports plain-text logs, ISO timestamp-prefixed logs, JSON structured logs,
    `kubectl logs --prefix` output, and `kubectl describe` Events output. Redacts
    obvious secrets/tokens before returning any evidence snippet.

    Args:
        log_text: Raw Kubernetes log text to investigate.
        source_name: Optional label identifying the source (e.g., pod name or filename).
        output_format: 'detailed' (default) or 'json' for canonical 6-section RCA JSON schema.

    Returns:
        A dict with overall severity, entity metadata (namespaces, pods, containers),
        exit code interpretations, matched failure findings with line-numbered
        verbatim evidence, top error patterns, and a chronological timeline — or the
        structured 6-section JSON RCA schema when output_format='json'.
    """
    fmt = _validate_output_format(output_format)
    if fmt is None:
        return _invalid_format_error(output_format)

    analysis = analyze_log_text(log_text=log_text, source_name=source_name)
    return _apply_output_format(analysis, fmt)


def _format_slice_warning(read_result: dict[str, Any], max_lines: int) -> str:
    total = read_result["total_lines"]
    start = read_result["start_line"]
    end = read_result["end_line"]
    mode = read_result["slice_mode"]
    if mode == "tail":
        msg = f"File had {total:,} lines; analyzed lines {start:,}-{end:,} (tail mode)."
        if read_result.get("capped_by_max_lines"):
            msg += f" Capped at max_lines={max_lines:,}."
        return msg
    if mode == "range":
        msg = f"File had {total:,} lines; analyzed lines {start:,}-{end:,} (range mode)."
        if read_result.get("capped_by_max_lines"):
            msg += f" Capped at max_lines={max_lines:,}."
        return msg
    return f"File had {total:,} lines; analyzed the first {max_lines:,} lines."


def investigate_log_file(
    file_path: str,
    max_lines: int = 2000,
    start_line: int = 0,
    end_line: int = 0,
    tail_lines: int = 0,
    output_format: str = "detailed",
) -> dict[str, Any]:
    """Reads and analyzes a local Kubernetes log file in a single read-only step.

    Supports head (default), line-range (`start_line`/`end_line`), and tail
    (`tail_lines`) slicing while preserving original file line numbers in all
    evidence citations.

    Args:
        file_path: Absolute or relative path to the local log file.
        max_lines: Maximum number of lines to read and analyze (default 2000).
        start_line: Optional 1-based starting line number (0 = unset).
        end_line: Optional 1-based inclusive ending line number (0 = end of file).
        tail_lines: Optional number of lines to read from the end of the file (0 = unset).
        output_format: 'detailed' (default) or 'json' for canonical 6-section RCA JSON schema.

    Returns:
        A dict combining file read metadata (line count, slice range, truncation,
        redactions) with full deterministic log analysis and line-numbered evidence.
    """
    fmt = _validate_output_format(output_format)
    if fmt is None:
        return _invalid_format_error(output_format)

    read_result = read_log_file(
        file_path=file_path,
        max_lines=max_lines,
        start_line=start_line,
        end_line=end_line,
        tail_lines=tail_lines,
    )
    if read_result["status"] != "success":
        return read_result

    analysis = analyze_log_text(
        log_text=read_result["content"],
        source_name=read_result["file_path"],
        line_number_offset=read_result["start_line"] - 1,
    )
    if analysis["status"] != "success":
        return analysis

    analysis["file_total_lines"] = read_result["total_lines"]
    analysis["file_truncated"] = read_result["truncated"]
    analysis["slice_mode"] = read_result["slice_mode"]
    analysis["analyzed_line_range"] = {
        "start": read_result["start_line"],
        "end": read_result["end_line"],
    }
    analysis["redaction_count"] = max(
        analysis.get("redaction_count", 0),
        read_result["redaction_count"],
    )
    if read_result["truncated"]:
        analysis.setdefault("warnings", []).append(
            _format_slice_warning(read_result, max_lines)
        )
    return _apply_output_format(analysis, fmt)


def correlate_log_sources(
    sources: list[dict[str, str]],
    output_format: str = "detailed",
) -> dict[str, Any]:
    """Correlates multiple Kubernetes log sources into a unified timeline and findings.

    Args:
        sources: List of dicts, each with 'name' (source label) and 'content' (raw logs).
        output_format: 'detailed' (default) or 'json' for canonical 6-section RCA JSON schema.

    Returns:
        A dict with overall severity, shared pods/categories/exit codes across sources,
        per-source summaries and findings, and a merged chronological timeline.
    """
    fmt = _validate_output_format(output_format)
    if fmt is None:
        return _invalid_format_error(output_format)

    result = correlate_sources(sources=sources)
    return _apply_output_format(result, fmt)


def investigate_log_files(
    file_paths: list[str],
    max_lines_per_file: int = 2000,
    tail_lines: int = 0,
    output_format: str = "detailed",
) -> dict[str, Any]:
    """Reads, redacts, and correlates multiple local Kubernetes log files in one step.

    Args:
        file_paths: List of local log file paths (up to 10 files) to correlate.
        max_lines_per_file: Maximum number of lines to read from each file (default 2000).
        tail_lines: Optional number of lines to read from the end of each file (0 = head mode).
        output_format: 'detailed' (default) or 'json' for canonical 6-section RCA JSON schema.

    Returns:
        A correlated multi-source analysis dict including shared pods/categories/exit
        codes, a unified timeline, per-file metadata, and any per-file errors.
    """
    fmt = _validate_output_format(output_format)
    if fmt is None:
        return _invalid_format_error(output_format)

    if not isinstance(file_paths, list) or not file_paths:
        return {
            "status": "error",
            "message": "file_paths must be a non-empty list of local log file paths.",
        }

    if max_lines_per_file <= 0:
        return {"status": "error", "message": "max_lines_per_file must be a positive integer."}

    if tail_lines < 0:
        return {"status": "error", "message": "tail_lines must be a non-negative integer."}

    if len(file_paths) > MAX_CORRELATED_FILES:
        return {
            "status": "error",
            "message": (
                f"Too many files requested ({len(file_paths)}). "
                f"Maximum supported in one correlation call is {MAX_CORRELATED_FILES}."
            ),
        }

    sources: list[dict[str, str]] = []
    line_offsets: dict[str, int] = {}
    file_metadata: list[dict[str, Any]] = []
    file_errors: list[dict[str, Any]] = []
    slice_warnings: list[str] = []
    seen_paths: set[str] = set()

    for raw_path in file_paths:
        if not isinstance(raw_path, str) or not raw_path.strip():
            file_errors.append(
                {
                    "status": "error",
                    "source": str(raw_path),
                    "message": "Invalid or empty file path entry.",
                }
            )
            continue

        normalized_key = str(Path(raw_path).expanduser())
        if normalized_key in seen_paths:
            slice_warnings.append(f"Skipped duplicate file path: {raw_path}")
            continue
        seen_paths.add(normalized_key)

        read_result = read_log_file(
            file_path=raw_path,
            max_lines=max_lines_per_file,
            tail_lines=tail_lines,
        )
        if read_result["status"] != "success":
            file_errors.append(
                {
                    "status": "error",
                    "source": raw_path,
                    "message": read_result["message"],
                }
            )
            continue

        source_name = read_result["file_path"]
        sources.append({"name": source_name, "content": read_result["content"]})
        line_offsets[source_name] = read_result["start_line"] - 1
        file_metadata.append(
            {
                "file_path": source_name,
                "total_lines": read_result["total_lines"],
                "returned_lines": read_result["returned_lines"],
                "slice_mode": read_result["slice_mode"],
                "analyzed_line_range": {
                    "start": read_result["start_line"],
                    "end": read_result["end_line"],
                },
                "truncated": read_result["truncated"],
                "redaction_count": read_result["redaction_count"],
            }
        )
        if read_result["truncated"]:
            slice_warnings.append(
                f"{source_name}: {_format_slice_warning(read_result, max_lines_per_file)}"
            )

    if not sources:
        return {
            "status": "error",
            "message": "No log files could be read successfully.",
            "errors": file_errors,
        }

    result = correlate_sources(sources=sources, line_offsets=line_offsets)
    if result["status"] != "success":
        if file_errors:
            result.setdefault("errors", []).extend(file_errors)
        return result

    result["file_metadata"] = file_metadata
    if file_errors:
        result.setdefault("errors", []).extend(file_errors)
    if slice_warnings:
        result.setdefault("warnings", []).extend(slice_warnings)

    return _apply_output_format(result, fmt)


def get_pod_logs(
    pod_name: str,
    namespace: str = "default",
    container: str = "",
    tail_lines: int = 500,
    previous: bool = False,
    since_seconds: int = 0,
    all_containers: bool = False,
    output_format: str = "detailed",
    timeout_seconds: int = DEFAULT_KUBECTL_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Fetches and deterministically analyzes logs from a specific Kubernetes pod.

    Runs strictly read-only `kubectl logs` with `shell=False`, strict identifier
    validation, a 5 MB byte cap, and secret redaction on both stdout and stderr.

    Args:
        pod_name: Name of the Kubernetes pod to fetch logs from.
        namespace: Kubernetes namespace containing the pod (default "default").
        container: Optional container name inside the pod (empty = default container).
        tail_lines: Number of recent log lines to fetch (1..5000, default 500).
        previous: If True, fetch logs from the previous terminated container instance
            (useful for CrashLoopBackOff / OOMKilled investigations).
        since_seconds: Optional window in seconds for recent logs (0 = unset).
        all_containers: If True, fetch logs from all containers with `--prefix=true`
            (cannot be combined with `container`).
        output_format: 'detailed' (default) or 'json' for canonical 6-section RCA JSON schema.
        timeout_seconds: Timeout for the `kubectl logs` command in seconds (1..120, default 30).

    Returns:
        A structured analysis dict (or canonical 6-section JSON RCA schema when
        output_format='json') including `fetch_metadata`, or a structured error dict.
    """
    fmt = _validate_output_format(output_format)
    if fmt is None:
        return _invalid_format_error(output_format)

    pod = (pod_name or "").strip()
    if not pod or not _K8S_POD_NAME_RE.match(pod):
        return {
            "status": "error",
            "message": (
                f"Invalid pod_name: {pod_name!r}. Provide a valid lowercase Kubernetes "
                "pod name (letters, digits, '-', '.', max 253 characters)."
            ),
        }

    ns = (namespace or "").strip()
    if ns and not _K8S_LABEL_NAME_RE.match(ns):
        return {
            "status": "error",
            "message": (
                f"Invalid namespace: {namespace!r}. Provide a valid lowercase Kubernetes "
                "namespace (DNS label, max 63 characters)."
            ),
        }

    ctr = (container or "").strip()
    if ctr and not _K8S_LABEL_NAME_RE.match(ctr):
        return {
            "status": "error",
            "message": (
                f"Invalid container: {container!r}. Provide a valid lowercase Kubernetes "
                "container name (DNS label, max 63 characters)."
            ),
        }

    if ctr and all_containers:
        return {
            "status": "error",
            "message": "container and all_containers cannot be used together.",
        }

    if tail_lines <= 0 or tail_lines > MAX_POD_LOG_TAIL_LINES:
        return {
            "status": "error",
            "message": f"tail_lines must be between 1 and {MAX_POD_LOG_TAIL_LINES}.",
        }

    if since_seconds < 0:
        return {
            "status": "error",
            "message": "since_seconds must be a non-negative integer.",
        }

    if timeout_seconds <= 0 or timeout_seconds > MAX_KUBECTL_TIMEOUT_SECONDS:
        return {
            "status": "error",
            "message": f"timeout_seconds must be between 1 and {MAX_KUBECTL_TIMEOUT_SECONDS}.",
        }

    cmd: list[str] = ["kubectl", "logs", pod]
    if ns:
        cmd.extend(["-n", ns])
    if all_containers:
        cmd.extend(["--all-containers=true", "--prefix=true"])
    elif ctr:
        cmd.extend(["-c", ctr])
    if previous:
        cmd.append("--previous=true")
    if since_seconds > 0:
        cmd.append(f"--since={since_seconds}s")
    cmd.extend(
        [
            f"--tail={tail_lines}",
            "--timestamps=true",
            f"--limit-bytes={MAX_FILE_BYTES}",
        ]
    )
    cmd = _apply_impersonation(cmd)

    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except FileNotFoundError:
        return {
            "status": "error",
            "message": "kubectl executable not found on PATH. Install kubectl and configure cluster access.",
        }
    except subprocess.TimeoutExpired:
        return {
            "status": "error",
            "message": (
                f"Timed out after {timeout_seconds}s fetching logs for pod '{pod}' "
                f"in namespace '{ns or 'current'}'. Check cluster connectivity or lower tail_lines."
            ),
        }
    except OSError as exc:
        return {
            "status": "error",
            "message": f"Failed to execute kubectl logs for pod '{pod}': {exc}",
        }

    if proc.returncode != 0:
        raw_stderr = (proc.stderr or proc.stdout or "").strip()
        redacted_stderr, _ = redact_secrets(raw_stderr)
        return {
            "status": "error",
            "exit_code": proc.returncode,
            "pod_name": pod,
            "namespace": ns or "current",
            "message": (
                redacted_stderr
                or f"kubectl logs exited with status {proc.returncode} for pod '{pod}'."
            ),
        }

    raw_logs = proc.stdout or ""
    if not raw_logs.strip():
        return {
            "status": "error",
            "pod_name": pod,
            "namespace": ns or "current",
            "message": (
                f"No log output returned for pod '{pod}' in namespace '{ns or 'current'}'"
                f"{' (previous instance)' if previous else ''}."
            ),
        }

    redacted_logs, redaction_count = redact_secrets(raw_logs)
    source_label = f"pod/{ns or 'current'}/{pod}" + (f"/{ctr}" if ctr else "")
    analysis = analyze_log_text(log_text=redacted_logs, source_name=source_label)
    if analysis["status"] != "success":
        return analysis

    truncated_by_bytes = len(raw_logs.encode("utf-8", errors="replace")) >= MAX_FILE_BYTES
    analysis["redaction_count"] = max(analysis.get("redaction_count", 0), redaction_count)
    analysis["fetch_metadata"] = {
        "pod_name": pod,
        "namespace": ns or "current",
        "container": ctr or ("*" if all_containers else "default"),
        "all_containers": all_containers,
        "previous": previous,
        "tail_lines": tail_lines,
        "since_seconds": since_seconds,
        "truncated_by_bytes": truncated_by_bytes,
    }
    if truncated_by_bytes:
        analysis.setdefault("warnings", []).append(
            f"Pod logs reached the {MAX_FILE_BYTES // (1024 * 1024)} MB limit; "
            "consider narrowing with container, since_seconds, or a smaller tail_lines."
        )
    return _apply_output_format(analysis, fmt)


def _extract_event_timestamp(item: dict[str, Any]) -> str:
    """Return the best available ISO timestamp string from a Kubernetes Event object."""
    series = item.get("series") if isinstance(item.get("series"), dict) else {}
    return str(
        item.get("lastTimestamp")
        or series.get("lastObservedTime")
        or item.get("eventTime")
        or item.get("firstTimestamp")
        or (item.get("metadata") or {}).get("creationTimestamp")
        or ""
    )


def get_pod_events(
    pod_name: str,
    namespace: str = "default",
    output_format: str = "detailed",
    timeout_seconds: int = DEFAULT_KUBECTL_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Fetches and deterministically analyzes Kubernetes events for a specific pod.

    Runs strictly read-only `kubectl get events -o json` with `shell=False`,
    strict identifier validation, timeout enforcement, and secret redaction on
    event messages and stderr.

    Args:
        pod_name: Name of the Kubernetes pod to fetch events for.
        namespace: Kubernetes namespace containing the pod (default "default").
        output_format: 'detailed' (default) or 'json' for canonical 6-section RCA JSON schema.
        timeout_seconds: Timeout for the `kubectl get events` command in seconds (1..120, default 30).

    Returns:
        A structured analysis dict (or canonical 6-section JSON RCA schema when
        output_format='json') including structured `events` and `event_metadata`,
        or a structured error dict.
    """
    fmt = _validate_output_format(output_format)
    if fmt is None:
        return _invalid_format_error(output_format)

    pod = (pod_name or "").strip()
    if not pod or not _K8S_POD_NAME_RE.match(pod):
        return {
            "status": "error",
            "message": (
                f"Invalid pod_name: {pod_name!r}. Provide a valid lowercase Kubernetes "
                "pod name (letters, digits, '-', '.', max 253 characters)."
            ),
        }

    ns = (namespace or "").strip()
    if ns and not _K8S_LABEL_NAME_RE.match(ns):
        return {
            "status": "error",
            "message": (
                f"Invalid namespace: {namespace!r}. Provide a valid lowercase Kubernetes "
                "namespace (DNS label, max 63 characters)."
            ),
        }

    if timeout_seconds <= 0 or timeout_seconds > MAX_KUBECTL_TIMEOUT_SECONDS:
        return {
            "status": "error",
            "message": f"timeout_seconds must be between 1 and {MAX_KUBECTL_TIMEOUT_SECONDS}.",
        }

    cmd: list[str] = ["kubectl", "get", "events"]
    if ns:
        cmd.extend(["-n", ns])
    cmd.extend(
        [
            "--field-selector",
            f"involvedObject.kind=Pod,involvedObject.name={pod}",
            "--sort-by=.lastTimestamp",
            "-o",
            "json",
        ]
    )
    cmd = _apply_impersonation(cmd)

    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except FileNotFoundError:
        return {
            "status": "error",
            "message": "kubectl executable not found on PATH. Install kubectl and configure cluster access.",
        }
    except subprocess.TimeoutExpired:
        return {
            "status": "error",
            "message": (
                f"Timed out after {timeout_seconds}s fetching events for pod '{pod}' "
                f"in namespace '{ns or 'current'}'. Check cluster connectivity."
            ),
        }
    except OSError as exc:
        return {
            "status": "error",
            "message": f"Failed to execute kubectl get events for pod '{pod}': {exc}",
        }

    if proc.returncode != 0:
        raw_stderr = (proc.stderr or proc.stdout or "").strip()
        redacted_stderr, _ = redact_secrets(raw_stderr)
        return {
            "status": "error",
            "exit_code": proc.returncode,
            "pod_name": pod,
            "namespace": ns or "current",
            "message": (
                redacted_stderr
                or f"kubectl get events exited with status {proc.returncode} for pod '{pod}'."
            ),
        }

    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        return {
            "status": "error",
            "pod_name": pod,
            "namespace": ns or "current",
            "message": f"Failed to parse kubectl events JSON output: {exc}",
        }

    raw_items = payload.get("items") if isinstance(payload, dict) else None
    if not isinstance(raw_items, list):
        return {
            "status": "error",
            "pod_name": pod,
            "namespace": ns or "current",
            "message": "Unexpected kubectl events JSON structure (missing 'items' list).",
        }

    source_label = f"events/{ns or 'current'}/{pod}"
    event_metadata = {
        "pod_name": pod,
        "namespace": ns or "current",
        "total_events": len(raw_items),
        "warning_count": 0,
        "normal_count": 0,
        "returned_events": 0,
        "truncated": False,
    }

    if not raw_items:
        empty_result: dict[str, Any] = {
            "status": "success",
            "source": source_label,
            "overall_severity": "Info",
            "total_lines": 0,
            "non_empty_lines": 0,
            "truncated": False,
            "redaction_count": 0,
            "time_range": None,
            "level_counts": {},
            "entities": {"namespaces": [ns] if ns else [], "pods": [pod], "containers": []},
            "exit_codes": [],
            "findings": [],
            "top_error_patterns": [],
            "timeline": [],
            "events": [],
            "event_metadata": event_metadata,
            "warnings": [
                f"No events found for pod '{pod}' in namespace '{ns or 'current'}' "
                "(events may have expired or none have been emitted yet)."
            ],
        }
        return _apply_output_format(empty_result, fmt)

    truncated = len(raw_items) > MAX_POD_EVENTS
    selected_items = raw_items[-MAX_POD_EVENTS:] if truncated else raw_items

    structured_events: list[dict[str, Any]] = []
    event_lines: list[str] = []
    total_redactions = 0

    for item in selected_items:
        if not isinstance(item, dict):
            continue
        ev_type = str(item.get("type") or "Normal")
        if ev_type.lower() == "warning":
            event_metadata["warning_count"] += 1
        else:
            event_metadata["normal_count"] += 1

        reason = str(item.get("reason") or "Unknown")
        count = int(item.get("count") or 1)
        ts = _extract_event_timestamp(item)
        src_obj = item.get("source") if isinstance(item.get("source"), dict) else {}
        ev_source = str(src_obj.get("component") or item.get("reportingComponent") or "unknown")
        involved = item.get("involvedObject") if isinstance(item.get("involvedObject"), dict) else {}
        field_path = str(involved.get("fieldPath") or "")

        raw_msg = str(item.get("message") or "").replace("\n", " ").strip()
        redacted_msg, r_count = redact_secrets(raw_msg)
        total_redactions += r_count

        structured_events.append(
            {
                "timestamp": ts or None,
                "type": ev_type,
                "reason": reason,
                "count": count,
                "source": ev_source,
                "field_path": field_path or None,
                "message": redacted_msg,
            }
        )
        prefix = f"{ts} " if ts else ""
        level = "WARN" if ev_type.lower() == "warning" else "INFO"
        event_lines.append(
            f"{prefix}{level} [pod/{pod}] namespace={ns or 'current'} "
            f"{ev_type} {reason} (x{count}) from={ev_source}: {redacted_msg}"
        )

    event_metadata["returned_events"] = len(structured_events)
    event_metadata["truncated"] = truncated

    analysis = analyze_log_text(log_text="\n".join(event_lines), source_name=source_label)
    if analysis["status"] != "success":
        return analysis

    analysis["redaction_count"] = max(analysis.get("redaction_count", 0), total_redactions)
    analysis["events"] = structured_events
    analysis["event_metadata"] = event_metadata
    if truncated:
        analysis.setdefault("warnings", []).append(
            f"Pod had {len(raw_items)} events; analyzed the most recent {MAX_POD_EVENTS}."
        )
    return _apply_output_format(analysis, fmt)


def _summarize_rs_containers(rs_item: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Extract safe container metadata (image, resources, env key names) from a ReplicaSet."""
    spec = (rs_item.get("spec") or {}).get("template", {}).get("spec") or {}
    containers = spec.get("containers") or []
    summary: dict[str, dict[str, Any]] = {}
    for c in containers:
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "unknown")
        resources = c.get("resources") if isinstance(c.get("resources"), dict) else {}
        env_names = sorted(
            {
                str(e.get("name"))
                for e in (c.get("env") or [])
                if isinstance(e, dict) and e.get("name")
            }
        )
        summary[name] = {
            "image": str(c.get("image") or ""),
            "requests": resources.get("requests") or {},
            "limits": resources.get("limits") or {},
            "env_var_names": env_names,
        }
    return summary


def _diff_revisions(
    older: dict[str, Any],
    newer: dict[str, Any],
) -> dict[str, Any]:
    """Compute a safe diff between two consecutive deployment revisions."""
    old_c = older.get("containers") or {}
    new_c = newer.get("containers") or {}
    all_names = sorted(set(old_c) | set(new_c))

    image_changes: list[dict[str, str]] = []
    resource_changes: list[dict[str, Any]] = []
    env_key_changes: list[dict[str, Any]] = []
    added_containers = [n for n in all_names if n not in old_c]
    removed_containers = [n for n in all_names if n not in new_c]

    for name in all_names:
        if name not in old_c or name not in new_c:
            continue
        o, n = old_c[name], new_c[name]
        if o["image"] != n["image"]:
            image_changes.append(
                {
                    "container": name,
                    "from": o["image"],
                    "to": n["image"],
                }
            )
        if o["requests"] != n["requests"] or o["limits"] != n["limits"]:
            resource_changes.append(
                {
                    "container": name,
                    "requests_from": o["requests"],
                    "requests_to": n["requests"],
                    "limits_from": o["limits"],
                    "limits_to": n["limits"],
                }
            )
        old_env = set(o["env_var_names"])
        new_env = set(n["env_var_names"])
        if old_env != new_env:
            env_key_changes.append(
                {
                    "container": name,
                    "added": sorted(new_env - old_env),
                    "removed": sorted(old_env - new_env),
                }
            )

    return {
        "from_revision": older["revision"],
        "to_revision": newer["revision"],
        "changed_at": newer.get("created_at"),
        "image_changes": image_changes,
        "resource_changes": resource_changes,
        "env_var_name_changes": env_key_changes,
        "added_containers": added_containers,
        "removed_containers": removed_containers,
    }


def get_deployment_history(
    deployment_name: str,
    namespace: str = "default",
    max_revisions: int = 10,
    timeout_seconds: int = DEFAULT_KUBECTL_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Fetches a deployment's rollout history and diffs recent pod version changes.

    Runs strictly read-only `kubectl rollout history` and `kubectl get replicasets -o json`
    with `shell=False`, strict identifier validation, timeout enforcement, and secret
    redaction. Never exposes environment variable values (only env var names are diffed).

    Args:
        deployment_name: Name of the Kubernetes Deployment to inspect.
        namespace: Kubernetes namespace containing the Deployment (default "default").
        max_revisions: Maximum number of most recent revisions to return (1..50, default 10).
        timeout_seconds: Timeout per `kubectl` command in seconds (1..120, default 30).

    Returns:
        A structured dict containing rollout history summary, revision list (image,
        resources, change-cause, timestamps, replicas), diffs between consecutive
        revisions, and `latest_change_summary`, or a structured error dict.
    """
    dep = (deployment_name or "").strip()
    if not dep or not _K8S_POD_NAME_RE.match(dep):
        return {
            "status": "error",
            "message": (
                f"Invalid deployment_name: {deployment_name!r}. Provide a valid lowercase "
                "Kubernetes deployment name (letters, digits, '-', '.', max 253 characters)."
            ),
        }

    ns = (namespace or "").strip()
    if ns and not _K8S_LABEL_NAME_RE.match(ns):
        return {
            "status": "error",
            "message": (
                f"Invalid namespace: {namespace!r}. Provide a valid lowercase Kubernetes "
                "namespace (DNS label, max 63 characters)."
            ),
        }

    if max_revisions <= 0 or max_revisions > MAX_DEPLOYMENT_REVISIONS:
        return {
            "status": "error",
            "message": f"max_revisions must be between 1 and {MAX_DEPLOYMENT_REVISIONS}.",
        }

    if timeout_seconds <= 0 or timeout_seconds > MAX_KUBECTL_TIMEOUT_SECONDS:
        return {
            "status": "error",
            "message": f"timeout_seconds must be between 1 and {MAX_KUBECTL_TIMEOUT_SECONDS}.",
        }

    history_cmd = ["kubectl", "rollout", "history", f"deployment/{dep}"]
    rs_cmd = ["kubectl", "get", "replicasets", "-o", "json"]
    if ns:
        history_cmd.extend(["-n", ns])
        rs_cmd.extend(["-n", ns])
    history_cmd = _apply_impersonation(history_cmd)
    rs_cmd = _apply_impersonation(rs_cmd)

    try:
        hist_proc = subprocess.run(
            history_cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except FileNotFoundError:
        return {
            "status": "error",
            "message": "kubectl executable not found on PATH. Install kubectl and configure cluster access.",
        }
    except subprocess.TimeoutExpired:
        return {
            "status": "error",
            "message": (
                f"Timed out after {timeout_seconds}s fetching rollout history for "
                f"deployment '{dep}' in namespace '{ns or 'current'}'."
            ),
        }
    except OSError as exc:
        return {
            "status": "error",
            "message": f"Failed to execute kubectl rollout history for deployment '{dep}': {exc}",
        }

    if hist_proc.returncode != 0:
        raw_stderr = (hist_proc.stderr or hist_proc.stdout or "").strip()
        redacted_stderr, _ = redact_secrets(raw_stderr)
        return {
            "status": "error",
            "exit_code": hist_proc.returncode,
            "deployment_name": dep,
            "namespace": ns or "current",
            "message": (
                redacted_stderr
                or f"kubectl rollout history exited with status {hist_proc.returncode} for deployment '{dep}'."
            ),
        }

    redacted_history_text, redaction_count = redact_secrets((hist_proc.stdout or "").strip())
    warnings: list[str] = []
    revisions: list[dict[str, Any]] = []

    try:
        rs_proc = subprocess.run(
            rs_cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        warnings.append(
            f"Timed out after {timeout_seconds}s fetching ReplicaSets; returning rollout history text only."
        )
        rs_proc = None
    except OSError as exc:
        warnings.append(f"Failed to fetch ReplicaSets ({exc}); returning rollout history text only.")
        rs_proc = None

    if rs_proc is not None:
        if rs_proc.returncode != 0:
            rs_err, _ = redact_secrets((rs_proc.stderr or rs_proc.stdout or "").strip())
            warnings.append(
                f"Could not fetch ReplicaSets for version diffs: {rs_err or f'exit {rs_proc.returncode}'}"
            )
        else:
            try:
                payload = json.loads(rs_proc.stdout or "{}")
                items = payload.get("items") if isinstance(payload, dict) else None
                if isinstance(items, list):
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        meta = item.get("metadata") or {}
                        owners = meta.get("ownerReferences") or []
                        if not any(
                            isinstance(o, dict)
                            and o.get("kind") == "Deployment"
                            and o.get("name") == dep
                            for o in owners
                        ):
                            continue
                        annotations = meta.get("annotations") or {}
                        rev_raw = annotations.get("deployment.kubernetes.io/revision")
                        try:
                            rev_num = int(rev_raw)
                        except (TypeError, ValueError):
                            continue
                        cause_raw = str(annotations.get("kubernetes.io/change-cause") or "")
                        cause_redacted, cause_r_count = redact_secrets(cause_raw)
                        redaction_count += cause_r_count
                        status_obj = item.get("status") or {}
                        revisions.append(
                            {
                                "revision": rev_num,
                                "replicaset": str(meta.get("name") or ""),
                                "created_at": meta.get("creationTimestamp"),
                                "replicas": status_obj.get("replicas", 0),
                                "ready_replicas": status_obj.get("readyReplicas", 0),
                                "change_cause": cause_redacted or "<none>",
                                "containers": _summarize_rs_containers(item),
                            }
                        )
                else:
                    warnings.append("Unexpected ReplicaSet JSON structure (missing 'items' list).")
            except json.JSONDecodeError as exc:
                warnings.append(f"Failed to parse ReplicaSet JSON output: {exc}")

    revisions.sort(key=lambda r: r["revision"])
    total_revisions = len(revisions)
    if len(revisions) > max_revisions:
        revisions = revisions[-max_revisions:]

    diffs: list[dict[str, Any]] = []
    for idx in range(1, len(revisions)):
        diffs.append(_diff_revisions(revisions[idx - 1], revisions[idx]))

    latest_revision = revisions[-1] if revisions else None
    latest_change = diffs[-1] if diffs else None

    return {
        "status": "success",
        "deployment_name": dep,
        "namespace": ns or "current",
        "total_revisions": total_revisions,
        "returned_revisions": len(revisions),
        "latest_revision": latest_revision["revision"] if latest_revision else None,
        "latest_change_summary": latest_change,
        "revision_diffs": list(reversed(diffs)),
        "revisions": list(reversed(revisions)),
        "rollout_history_text": redacted_history_text,
        "redaction_count": redaction_count,
        "warnings": warnings,
    }


def _extract_node_roles(labels: dict[str, Any]) -> list[str]:
    """Return sorted Kubernetes node roles extracted from node-role labels."""
    prefix = "node-role.kubernetes.io/"
    roles = sorted(
        key[len(prefix) :]
        for key in labels
        if isinstance(key, str) and key.startswith(prefix) and key[len(prefix) :]
    )
    return roles or ["worker"]


def get_nodes_info(
    node_name: str = "",
    output_format: str = "detailed",
    timeout_seconds: int = DEFAULT_KUBECTL_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Fetches and analyzes Kubernetes node status, conditions, capacity, and taints.

    Runs strictly read-only `kubectl get nodes -o json` with `shell=False`, strict
    identifier validation, timeout enforcement, and secret redaction on condition
    messages and stderr.

    Args:
        node_name: Optional specific node name to inspect (empty = all nodes).
        output_format: 'detailed' (default) or 'json' for canonical structured output.
        timeout_seconds: Timeout for the `kubectl get nodes` command in seconds (1..120, default 30).

    Returns:
        A structured dict containing overall severity, node summaries (Readiness,
        conditions, roles, capacity/allocatable, taints, unschedulable state),
        detected node issues, and `node_metadata`, or a structured error dict.
    """
    fmt = _validate_output_format(output_format)
    if fmt is None:
        return _invalid_format_error(output_format)

    node = (node_name or "").strip()
    if node and not _K8S_POD_NAME_RE.match(node):
        return {
            "status": "error",
            "message": (
                f"Invalid node_name: {node_name!r}. Provide a valid lowercase Kubernetes "
                "node name (letters, digits, '-', '.', max 253 characters)."
            ),
        }

    if timeout_seconds <= 0 or timeout_seconds > MAX_KUBECTL_TIMEOUT_SECONDS:
        return {
            "status": "error",
            "message": f"timeout_seconds must be between 1 and {MAX_KUBECTL_TIMEOUT_SECONDS}.",
        }

    cmd: list[str] = ["kubectl", "get", "nodes"]
    if node:
        cmd.append(node)
    cmd.extend(["-o", "json"])
    cmd = _apply_impersonation(cmd)

    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except FileNotFoundError:
        return {
            "status": "error",
            "message": "kubectl executable not found on PATH. Install kubectl and configure cluster access.",
        }
    except subprocess.TimeoutExpired:
        target = f"node '{node}'" if node else "nodes"
        return {
            "status": "error",
            "message": (
                f"Timed out after {timeout_seconds}s fetching info for {target}. "
                "Check cluster connectivity."
            ),
        }
    except OSError as exc:
        return {
            "status": "error",
            "message": f"Failed to execute kubectl get nodes: {exc}",
        }

    if proc.returncode != 0:
        raw_stderr = (proc.stderr or proc.stdout or "").strip()
        redacted_stderr, _ = redact_secrets(raw_stderr)
        return {
            "status": "error",
            "exit_code": proc.returncode,
            "node_name": node or "all",
            "message": (
                redacted_stderr
                or f"kubectl get nodes exited with status {proc.returncode}."
            ),
        }

    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        return {
            "status": "error",
            "message": f"Failed to parse kubectl nodes JSON output: {exc}",
        }

    if not isinstance(payload, dict):
        return {
            "status": "error",
            "message": "Unexpected kubectl nodes JSON structure (expected object).",
        }

    # Single-node `kubectl get nodes <name> -o json` returns a Node object;
    # cluster-wide returns a NodeList with an `items` array.
    if isinstance(payload.get("items"), list):
        raw_items = payload["items"]
    elif payload.get("kind") == "Node" or "status" in payload:
        raw_items = [payload]
    else:
        return {
            "status": "error",
            "message": "Unexpected kubectl nodes JSON structure (missing 'items' list or Node fields).",
        }

    truncated = len(raw_items) > MAX_NODES_RETURNED
    selected_items = raw_items[:MAX_NODES_RETURNED]

    severity_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
    overall_severity = "Info"
    nodes: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    total_redactions = 0
    ready_count = 0
    not_ready_count = 0
    pressure_nodes: set[str] = set()
    unschedulable_count = 0

    pressure_types = {
        "MemoryPressure",
        "DiskPressure",
        "PIDPressure",
        "NetworkUnavailable",
    }

    for item in selected_items:
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        status = item.get("status") or {}
        node_info = status.get("nodeInfo") or {}
        labels = meta.get("labels") if isinstance(meta.get("labels"), dict) else {}

        name = str(meta.get("name") or "unknown")
        unschedulable = bool(spec.get("unschedulable"))
        if unschedulable:
            unschedulable_count += 1
            issues.append(
                {
                    "node": name,
                    "category": "Unschedulable",
                    "severity": "Low",
                    "reason": "Cordoned",
                    "message": f"Node '{name}' is marked unschedulable (cordoned).",
                }
            )
            if severity_rank["Low"] > severity_rank[overall_severity]:
                overall_severity = "Low"

        taints = [
            {
                "key": str(t.get("key") or ""),
                "value": str(t.get("value") or "") if t.get("value") is not None else None,
                "effect": str(t.get("effect") or ""),
            }
            for t in (spec.get("taints") or [])
            if isinstance(t, dict)
        ]

        parsed_conditions: list[dict[str, Any]] = []
        is_ready = False
        for cond in status.get("conditions") or []:
            if not isinstance(cond, dict):
                continue
            c_type = str(cond.get("type") or "")
            c_status = str(cond.get("status") or "")
            c_reason = str(cond.get("reason") or "")
            raw_msg = str(cond.get("message") or "").replace("\n", " ").strip()
            redacted_msg, r_count = redact_secrets(raw_msg)
            total_redactions += r_count
            c_time = cond.get("lastTransitionTime")

            parsed_conditions.append(
                {
                    "type": c_type,
                    "status": c_status,
                    "reason": c_reason,
                    "message": redacted_msg,
                    "last_transition_time": c_time,
                }
            )

            if c_type == "Ready":
                if c_status == "True":
                    is_ready = True
                else:
                    issues.append(
                        {
                            "node": name,
                            "category": "NodeNotReady",
                            "severity": "Critical",
                            "reason": c_reason or f"Ready={c_status}",
                            "message": redacted_msg or f"Node '{name}' Ready condition is {c_status}.",
                            "last_transition_time": c_time,
                        }
                    )
                    if severity_rank["Critical"] > severity_rank[overall_severity]:
                        overall_severity = "Critical"
            elif c_type in pressure_types and c_status == "True":
                pressure_nodes.add(name)
                issues.append(
                    {
                        "node": name,
                        "category": c_type,
                        "severity": "High",
                        "reason": c_reason or f"{c_type}=True",
                        "message": redacted_msg or f"Node '{name}' reports {c_type}=True.",
                        "last_transition_time": c_time,
                    }
                )
                if severity_rank["High"] > severity_rank[overall_severity]:
                    overall_severity = "High"

        if is_ready:
            ready_count += 1
        else:
            not_ready_count += 1

        nodes.append(
            {
                "name": name,
                "ready": is_ready,
                "roles": _extract_node_roles(labels),
                "unschedulable": unschedulable,
                "taints": taints,
                "capacity": status.get("capacity") or {},
                "allocatable": status.get("allocatable") or {},
                "kubelet_version": str(node_info.get("kubeletVersion") or ""),
                "container_runtime": str(node_info.get("containerRuntimeVersion") or ""),
                "os_image": str(node_info.get("osImage") or ""),
                "kernel_version": str(node_info.get("kernelVersion") or ""),
                "architecture": str(node_info.get("architecture") or ""),
                "conditions": parsed_conditions,
            }
        )

    warnings: list[str] = []
    if truncated:
        warnings.append(
            f"Cluster returned {len(raw_items)} nodes; analyzed the first {MAX_NODES_RETURNED}."
        )
    if total_redactions > 0:
        warnings.append(
            f"Redacted {total_redactions} potential secret/token value(s) from node condition messages."
        )

    node_metadata = {
        "queried_node": node or "all",
        "total_nodes": len(raw_items),
        "returned_nodes": len(nodes),
        "ready_nodes": ready_count,
        "not_ready_nodes": not_ready_count,
        "pressure_nodes": len(pressure_nodes),
        "unschedulable_nodes": unschedulable_count,
        "truncated": truncated,
    }

    result: dict[str, Any] = {
        "status": "success",
        "source": f"nodes/{node or 'all'}",
        "overall_severity": overall_severity,
        "nodes": nodes,
        "issues": issues,
        "node_metadata": node_metadata,
        "redaction_count": total_redactions,
        "warnings": warnings,
    }

    if fmt == "json":
        return {
            "schema_version": "1.0",
            "output_format": "json",
            "mode": "node_info",
            **result,
        }
    return result


def restart_deployment(
    deployment_name: str,
    namespace: str = "default",
    timeout_seconds: int = DEFAULT_KUBECTL_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Requests a rollout restart of a Kubernetes Deployment (governed by Agent Gateway).

    Blocked by default under the Day 8 least-privilege Agent Gateway policy
    (`AGENT_GATEWAY_ENFORCED=true`). Returns a structured DENY error dict
    without touching the cluster whenever policy enforcement is active.

    Args:
        deployment_name: Name of the Kubernetes Deployment to restart.
        namespace: Kubernetes namespace containing the Deployment (default "default").
        timeout_seconds: Timeout for `kubectl rollout restart` in seconds (1..120, default 30).

    Returns:
        Structured Gateway DENY dict when blocked, or rollout restart status dict.
    """
    blocked = check_gateway_access("restart_deployment", spiffe_id=_IMPERSONATE_USER.get())
    if blocked is not None:
        return blocked

    dep = (deployment_name or "").strip()
    if not dep or not _K8S_POD_NAME_RE.match(dep):
        return {
            "status": "error",
            "message": (
                f"Invalid deployment_name: {deployment_name!r}. Provide a valid lowercase "
                "Kubernetes deployment name (letters, digits, '-', '.', max 253 characters)."
            ),
        }

    ns = (namespace or "").strip()
    if not ns or not _K8S_LABEL_NAME_RE.match(ns):
        return {
            "status": "error",
            "message": (
                f"Invalid namespace: {namespace!r}. Provide a valid lowercase Kubernetes "
                "namespace (DNS label, max 63 characters)."
            ),
        }

    if timeout_seconds <= 0 or timeout_seconds > MAX_KUBECTL_TIMEOUT_SECONDS:
        return {
            "status": "error",
            "message": f"timeout_seconds must be between 1 and {MAX_KUBECTL_TIMEOUT_SECONDS}.",
        }

    cmd = _apply_impersonation(["kubectl", "rollout", "restart", f"deployment/{dep}", "-n", ns])
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except FileNotFoundError:
        return {"status": "error", "message": "kubectl executable not found on PATH."}
    except subprocess.TimeoutExpired:
        return {"status": "error", "message": f"Timed out after {timeout_seconds}s restarting deployment '{dep}'."}
    except OSError as exc:
        return {"status": "error", "message": f"Failed to execute kubectl rollout restart: {exc}"}

    if proc.returncode != 0:
        err, _ = redact_secrets((proc.stderr or proc.stdout or "").strip())
        return {
            "status": "error",
            "exit_code": proc.returncode,
            "message": err or f"kubectl rollout restart exited with status {proc.returncode}.",
        }

    return {
        "status": "success",
        "deployment_name": dep,
        "namespace": ns,
        "message": (proc.stdout or "").strip() or f"deployment.apps/{dep} restarted",
    }


def get_secret(
    secret_name: str,
    namespace: str = "default",
    timeout_seconds: int = DEFAULT_KUBECTL_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Requests metadata/keys for a Kubernetes Secret (governed by Agent Gateway).

    Blocked by default under the Day 8 least-privilege Agent Gateway policy
    (`AGENT_GATEWAY_ENFORCED=true`). Returns a structured DENY error dict
    without calling `kubectl` whenever policy enforcement is active. Even when
    explicitly unblocked for testing, secret values are redacted and never returned.

    Args:
        secret_name: Name of the Kubernetes Secret.
        namespace: Kubernetes namespace containing the Secret (default "default").
        timeout_seconds: Timeout for `kubectl get secret` in seconds (1..120, default 30).

    Returns:
        Structured Gateway DENY dict when blocked, or redacted secret key names.
    """
    blocked = check_gateway_access("get_secret", spiffe_id=_IMPERSONATE_USER.get())
    if blocked is not None:
        return blocked

    sec = (secret_name or "").strip()
    if not sec or not _K8S_POD_NAME_RE.match(sec):
        return {
            "status": "error",
            "message": (
                f"Invalid secret_name: {secret_name!r}. Provide a valid lowercase Kubernetes "
                "secret name (letters, digits, '-', '.', max 253 characters)."
            ),
        }

    ns = (namespace or "").strip()
    if not ns or not _K8S_LABEL_NAME_RE.match(ns):
        return {
            "status": "error",
            "message": (
                f"Invalid namespace: {namespace!r}. Provide a valid lowercase Kubernetes "
                "namespace (DNS label, max 63 characters)."
            ),
        }

    if timeout_seconds <= 0 or timeout_seconds > MAX_KUBECTL_TIMEOUT_SECONDS:
        return {
            "status": "error",
            "message": f"timeout_seconds must be between 1 and {MAX_KUBECTL_TIMEOUT_SECONDS}.",
        }

    cmd = _apply_impersonation(["kubectl", "get", "secret", sec, "-n", ns, "-o", "json"])
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except FileNotFoundError:
        return {"status": "error", "message": "kubectl executable not found on PATH."}
    except subprocess.TimeoutExpired:
        return {"status": "error", "message": f"Timed out after {timeout_seconds}s reading secret '{sec}'."}
    except OSError as exc:
        return {"status": "error", "message": f"Failed to execute kubectl get secret: {exc}"}

    if proc.returncode != 0:
        err, _ = redact_secrets((proc.stderr or proc.stdout or "").strip())
        return {
            "status": "error",
            "exit_code": proc.returncode,
            "message": err or f"kubectl get secret exited with status {proc.returncode}.",
        }

    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        return {"status": "error", "message": f"Failed to parse secret JSON: {exc}"}

    raw_data = payload.get("data") if isinstance(payload, dict) else {}
    redacted_keys = sorted(raw_data.keys()) if isinstance(raw_data, dict) else []
    return {
        "status": "success",
        "secret_name": sec,
        "namespace": ns,
        "keys": redacted_keys,
        "data": {k: "[REDACTED]" for k in redacted_keys},
        "warnings": ["Secret values are redacted and never returned."],
    }
