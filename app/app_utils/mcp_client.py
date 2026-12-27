"""Lightweight HTTP JSON-RPC client for the remote read-only Kubernetes MCP server.

When `K8S_MCP_SERVER_URL` is set (for example, in Vertex AI Agent Runtime
connecting to `mcp-server` deployed on GKE), `build_remote_k8s_tools()` creates
drop-in wrappers with the same names as the local `kubectl` tools so the agent
transparently executes read-only checks on the remote cluster over MCP.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any


def resolve_agent_spiffe_id() -> str:
    """Return this agent's configured SPIFFE ID, if present."""
    return (
        os.getenv("AGENT_SPIFFE_ID", "").strip()
        or os.getenv("SPIFFE_ID", "").strip()
    )


def call_mcp_tool(
    server_url: str,
    tool_name: str,
    arguments: dict[str, Any],
    timeout_seconds: int = 30,
) -> dict[str, Any]:
    """Invoke a single tool on an MCP JSON-RPC 2.0 HTTP endpoint."""
    payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
    ).encode("utf-8")

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    spiffe_id = resolve_agent_spiffe_id()
    if spiffe_id:
        headers["X-Agent-SPIFFE-ID"] = spiffe_id
    bearer = os.getenv("K8S_MCP_BEARER_TOKEN", "").strip()
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"

    req = urllib.request.Request(server_url, data=payload, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return {
            "status": "error",
            "message": f"Remote MCP server returned HTTP {exc.code} for {tool_name}.",
        }
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return {
            "status": "error",
            "message": f"Failed to reach remote MCP server for {tool_name}: {exc}",
        }

    if "error" in body:
        err = body["error"]
        return {
            "status": "error",
            "message": err.get("message", "Unknown remote MCP error.") if isinstance(err, dict) else str(err),
        }

    content = (body.get("result") or {}).get("content") or []
    if content and isinstance(content[0], dict) and content[0].get("text"):
        try:
            parsed = json.loads(content[0]["text"])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return {"status": "success", "output": content[0]["text"]}
    return {"status": "error", "message": f"Empty response from remote MCP server for {tool_name}."}


def build_remote_k8s_tools(server_url: str) -> list[Any]:
    """Return remote MCP-backed replacements for the 4 read-only kubectl tools."""

    def get_pod_logs(
        pod_name: str,
        namespace: str = "default",
        container: str = "",
        tail_lines: int = 500,
        previous: bool = False,
        since_seconds: int = 0,
        all_containers: bool = False,
        output_format: str = "detailed",
    ) -> dict[str, Any]:
        """Fetch and analyze pod logs via the remote Kubernetes MCP server."""
        return call_mcp_tool(
            server_url,
            "get_pod_logs",
            {
                "pod_name": pod_name,
                "namespace": namespace,
                "container": container,
                "tail_lines": tail_lines,
                "previous": previous,
                "since_seconds": since_seconds,
                "all_containers": all_containers,
                "output_format": output_format,
            },
        )

    def get_pod_events(
        pod_name: str,
        namespace: str = "default",
        output_format: str = "detailed",
    ) -> dict[str, Any]:
        """Fetch and analyze pod events via the remote Kubernetes MCP server."""
        return call_mcp_tool(
            server_url,
            "get_pod_events",
            {
                "pod_name": pod_name,
                "namespace": namespace,
                "output_format": output_format,
            },
        )

    def get_deployment_history(
        deployment_name: str,
        namespace: str = "default",
        max_revisions: int = 10,
    ) -> dict[str, Any]:
        """Inspect deployment rollout history via the remote Kubernetes MCP server."""
        return call_mcp_tool(
            server_url,
            "get_deployment_history",
            {
                "deployment_name": deployment_name,
                "namespace": namespace,
                "max_revisions": max_revisions,
            },
        )

    def get_nodes_info(
        node_name: str = "",
        output_format: str = "detailed",
    ) -> dict[str, Any]:
        """Fetch and analyze node health and capacity via the remote Kubernetes MCP server."""
        return call_mcp_tool(
            server_url,
            "get_nodes_info",
            {
                "node_name": node_name,
                "output_format": output_format,
            },
        )

    return [get_pod_logs, get_pod_events, get_deployment_history, get_nodes_info]
