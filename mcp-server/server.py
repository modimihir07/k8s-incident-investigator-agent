"""Standalone strictly read-only Kubernetes MCP server.

Implements the Model Context Protocol (MCP) JSON-RPC 2.0 interface over HTTP
(`POST /mcp` and `GET /healthz`) using only the Python standard library and the
existing validated, secret-redacting tools in `app.tools`.

Run locally:
    python -m mcp_server.server --host 127.0.0.1 --port 8090

Or directly:
    python mcp-server/server.py --host 127.0.0.1 --port 8090
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

# Ensure repo root is importable when executed directly as `python mcp-server/server.py`.
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from app.tools import (  # noqa: E402
    get_deployment_history,
    get_nodes_info,
    get_pod_events,
    get_pod_logs,
)

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "k8s-readonly-mcp-server"
SERVER_VERSION = "1.0.0"

TOOL_REGISTRY: dict[str, tuple[Callable[..., dict[str, Any]], dict[str, Any]]] = {
    "get_pod_logs": (
        get_pod_logs,
        {
            "name": "get_pod_logs",
            "description": (
                "Fetch and analyze logs for a specific Kubernetes pod using strictly "
                "read-only kubectl logs with secret redaction."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pod_name": {"type": "string"},
                    "namespace": {"type": "string", "default": "default"},
                    "container": {"type": "string", "default": ""},
                    "tail_lines": {"type": "integer", "default": 500},
                    "previous": {"type": "boolean", "default": False},
                    "since_seconds": {"type": "integer", "default": 0},
                    "all_containers": {"type": "boolean", "default": False},
                    "output_format": {"type": "string", "default": "detailed"},
                },
                "required": ["pod_name"],
            },
        },
    ),
    "get_pod_events": (
        get_pod_events,
        {
            "name": "get_pod_events",
            "description": (
                "Fetch and analyze Kubernetes events scoped to a specific pod using "
                "read-only kubectl get events -o json."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pod_name": {"type": "string"},
                    "namespace": {"type": "string", "default": "default"},
                    "output_format": {"type": "string", "default": "detailed"},
                },
                "required": ["pod_name"],
            },
        },
    ),
    "get_deployment_history": (
        get_deployment_history,
        {
            "name": "get_deployment_history",
            "description": (
                "Inspect Deployment rollout history and diff image tags, resource "
                "requests/limits, and env var names across recent revisions."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "deployment_name": {"type": "string"},
                    "namespace": {"type": "string", "default": "default"},
                    "max_revisions": {"type": "integer", "default": 10},
                },
                "required": ["deployment_name"],
            },
        },
    ),
    "get_nodes_info": (
        get_nodes_info,
        {
            "name": "get_nodes_info",
            "description": (
                "Fetch and analyze Kubernetes node status, conditions, taints, "
                "cordoned state, and capacity/allocatable resources."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node_name": {"type": "string", "default": ""},
                    "output_format": {"type": "string", "default": "detailed"},
                },
            },
        },
    ),
}


def handle_mcp_request(payload: Any) -> dict[str, Any]:
    """Process a single MCP JSON-RPC 2.0 request and return a JSON-RPC response dict."""
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return {
            "jsonrpc": "2.0",
            "id": payload.get("id") if isinstance(payload, dict) else None,
            "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request."},
        }

    req_id = payload.get("id")
    method = payload.get("method")
    params = payload.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": [schema for _, schema in TOOL_REGISTRY.values()]},
        }

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if tool_name not in TOOL_REGISTRY:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {tool_name!r}"},
            }
        if not isinstance(arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Tool arguments must be an object."},
            }

        func, _ = TOOL_REGISTRY[tool_name]
        try:
            result = func(**arguments)
        except TypeError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Invalid arguments for {tool_name}: {exc}"},
            }
        is_error = isinstance(result, dict) and result.get("status") == "error"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(result, indent=2)}],
                "isError": is_error,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method!r}"},
    }


class _McpHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, body: dict[str, Any]) -> None:
        encoded = json.dumps(body).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._send_json(200, {"status": "ok", "server": SERVER_NAME, "version": SERVER_VERSION})
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/mcp":
            self._send_json(404, {"error": "Not found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(
                400,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                },
            )
            return
        response = handle_mcp_request(payload)
        self._send_json(200, response)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress noisy per-request logs in tests; write concise operational logs in prod.
        sys.stderr.write(f"[mcp-server] {format % args}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the read-only Kubernetes MCP server.")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8090, help="Bind port (default: 8090)")
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), _McpHandler)
    print(f"{SERVER_NAME} v{SERVER_VERSION} listening on http://{args.host}:{args.port}/mcp")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down MCP server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
