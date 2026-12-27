"""OpenTelemetry investigation metrics helper for Day 9 observability.

Records three core metrics per Kubernetes investigation using the already
installed `opentelemetry-api` package (zero new tracing libraries required):
  - `k8s_agent.investigation.duration_seconds`
  - `k8s_agent.investigation.tool_calls`
  - `k8s_agent.investigation.tokens`

Also evaluates the Cloud Monitoring p99 budget thresholds:
  - Duration budget: 120 seconds
  - Token budget:    50,000 tokens
"""

from __future__ import annotations

from typing import Any

DURATION_BUDGET_SECONDS = 120.0
TOKEN_BUDGET = 50_000
METER_NAME = "k8s_log_investigator.observability"

try:
    from opentelemetry import metrics as _otel_metrics

    _meter = _otel_metrics.get_meter(METER_NAME)
    _duration_hist = _meter.create_histogram(
        name="k8s_agent.investigation.duration_seconds",
        unit="s",
        description="End-to-end duration of a single Kubernetes investigation.",
    )
    _tool_calls_hist = _meter.create_histogram(
        name="k8s_agent.investigation.tool_calls",
        unit="1",
        description="Number of tool calls executed during an investigation.",
    )
    _tokens_hist = _meter.create_histogram(
        name="k8s_agent.investigation.tokens",
        unit="1",
        description="Total tokens consumed during an investigation.",
    )
    OTEL_AVAILABLE = True
except Exception:  # pragma: no cover - defensive fallback if OTel API unavailable
    _duration_hist = None
    _tool_calls_hist = None
    _tokens_hist = None
    OTEL_AVAILABLE = False


def check_investigation_budget(
    duration_seconds: float,
    tokens: int,
    duration_limit: float = DURATION_BUDGET_SECONDS,
    token_limit: int = TOKEN_BUDGET,
) -> dict[str, Any]:
    """Check whether an investigation exceeded duration or token budgets."""
    duration_exceeded = duration_seconds > duration_limit
    tokens_exceeded = tokens > token_limit
    breaches: list[str] = []
    if duration_exceeded:
        breaches.append(
            f"duration {duration_seconds:.2f}s exceeded budget ({duration_limit:.0f}s)"
        )
    if tokens_exceeded:
        breaches.append(f"tokens {tokens:,} exceeded budget ({token_limit:,})")

    return {
        "within_budget": not (duration_exceeded or tokens_exceeded),
        "duration_exceeded": duration_exceeded,
        "tokens_exceeded": tokens_exceeded,
        "duration_limit_seconds": duration_limit,
        "token_limit": token_limit,
        "breaches": breaches,
    }


def record_investigation_metrics(
    duration_seconds: float,
    tool_calls: int,
    tokens: int,
    agent_name: str = "k8s_log_investigator",
    status: str = "ok",
) -> dict[str, Any]:
    """Record duration, tool call count, and token usage for one investigation."""
    if duration_seconds < 0 or tool_calls < 0 or tokens < 0:
        return {
            "status": "error",
            "message": "duration_seconds, tool_calls, and tokens must be non-negative.",
        }

    attributes = {
        "gen_ai.agent.name": agent_name,
        "investigation.status": status,
    }
    if OTEL_AVAILABLE and _duration_hist and _tool_calls_hist and _tokens_hist:
        _duration_hist.record(float(duration_seconds), attributes)
        _tool_calls_hist.record(int(tool_calls), attributes)
        _tokens_hist.record(int(tokens), attributes)

    budget = check_investigation_budget(
        duration_seconds=float(duration_seconds),
        tokens=int(tokens),
    )
    return {
        "status": "success",
        "otel_recorded": OTEL_AVAILABLE,
        "metrics": {
            "duration_seconds": round(float(duration_seconds), 3),
            "tool_calls": int(tool_calls),
            "tokens": int(tokens),
        },
        "attributes": attributes,
        "budget": budget,
    }
