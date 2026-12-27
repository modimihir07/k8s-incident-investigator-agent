"""Local Agent Gateway least-privilege policy engine (Day 8).

Models Google Cloud Agent Gateway governance (`k8s-investigator-gateway`,
`governedAccessPath: AGENT_TO_ANYWHERE`) tied to an agent's SPIFFE identity:
- Explicitly allows approved read-only investigation tools.
- Explicitly denies mutating (`restart_deployment`) and secret-reading
  (`get_secret`) tools.
- Uses default-deny for any tool not listed in `allowed_tools`.

Enforcement is ON by default (`AGENT_GATEWAY_ENFORCED=true`).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

GATEWAY_NAME = "k8s-investigator-gateway"
GOVERNED_ACCESS_PATH = "AGENT_TO_ANYWHERE"

DEFAULT_ALLOWED_TOOLS: tuple[str, ...] = (
    "list_pods",
    "get_pod_logs",
    "get_pod_events",
    "get_deployment_history",
    "get_nodes_info",
    "investigate_kubernetes_logs",
    "analyze_logs",
    "correlate_log_sources",
    "search_incident_memory",
    "save_incident_memory",
)

DEFAULT_DENIED_TOOLS: tuple[str, ...] = (
    "restart_deployment",
    "get_secret",
)


def is_gateway_enforced() -> bool:
    """Return True unless AGENT_GATEWAY_ENFORCED is explicitly set to false/0/no."""
    raw = os.getenv("AGENT_GATEWAY_ENFORCED", "true").strip().lower()
    return raw not in ("false", "0", "no")


def load_gateway_policy() -> dict[str, Any]:
    """Load policy JSON from AGENT_GATEWAY_POLICY_PATH or return the default policy."""
    override = os.getenv("AGENT_GATEWAY_POLICY_PATH", "").strip()
    if override:
        path = Path(override).expanduser()
        if path.exists():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    return loaded
            except (OSError, json.JSONDecodeError):
                pass
    return {
        "gateway": GATEWAY_NAME,
        "governed_access_path": GOVERNED_ACCESS_PATH,
        "allowed_spiffe_ids": [],
        "allowed_tools": list(DEFAULT_ALLOWED_TOOLS),
        "denied_tools": list(DEFAULT_DENIED_TOOLS),
        "default_action": "DENY",
    }


def evaluate_gateway_policy(
    tool_name: str,
    spiffe_id: str = "",
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate whether `tool_name` is permitted by the Agent Gateway policy."""
    pol = policy if policy is not None else load_gateway_policy()
    gateway = str(pol.get("gateway") or GATEWAY_NAME)
    allowed_tools = set(pol.get("allowed_tools") or DEFAULT_ALLOWED_TOOLS)
    denied_tools = set(pol.get("denied_tools") or DEFAULT_DENIED_TOOLS)
    allowed_spiffe_ids = set(pol.get("allowed_spiffe_ids") or [])

    if allowed_spiffe_ids and spiffe_id not in allowed_spiffe_ids:
        return {
            "allowed": False,
            "decision": "DENY",
            "gateway": gateway,
            "tool_name": tool_name,
            "spiffe_id": spiffe_id or "none",
            "reason": (
                f"SPIFFE identity {spiffe_id or '<missing>'} is not authorized by "
                f"Agent Gateway '{gateway}'."
            ),
        }

    if tool_name in denied_tools:
        return {
            "allowed": False,
            "decision": "DENY",
            "gateway": gateway,
            "tool_name": tool_name,
            "spiffe_id": spiffe_id or "none",
            "reason": (
                f"Tool '{tool_name}' is explicitly denied by least-privilege policy "
                f"on Agent Gateway '{gateway}'."
            ),
        }

    if tool_name in allowed_tools:
        return {
            "allowed": True,
            "decision": "ALLOW",
            "gateway": gateway,
            "tool_name": tool_name,
            "spiffe_id": spiffe_id or "none",
            "reason": (
                f"Tool '{tool_name}' is allowed by read-only policy on "
                f"Agent Gateway '{gateway}'."
            ),
        }

    return {
        "allowed": False,
        "decision": "DENY",
        "gateway": gateway,
        "tool_name": tool_name,
        "spiffe_id": spiffe_id or "none",
        "reason": (
            f"Tool '{tool_name}' is denied by default-deny policy on "
            f"Agent Gateway '{gateway}'."
        ),
    }


def check_gateway_access(tool_name: str, spiffe_id: str = "") -> dict[str, Any] | None:
    """Return a structured DENY error dict if blocked by the Gateway, else None."""
    if not is_gateway_enforced():
        return None
    verdict = evaluate_gateway_policy(tool_name=tool_name, spiffe_id=spiffe_id)
    if verdict["allowed"]:
        return None
    return {
        "status": "error",
        "decision": "DENY",
        "gateway": verdict["gateway"],
        "tool_name": tool_name,
        "message": f"Blocked by Agent Gateway ({verdict['gateway']}): {verdict['reason']}",
    }
