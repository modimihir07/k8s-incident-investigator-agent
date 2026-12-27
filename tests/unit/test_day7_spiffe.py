"""Unit tests for Day 7 SPIFFE Agent Identity and Kubernetes user impersonation."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.app_utils.mcp_client import call_mcp_tool
from app.tools import (
    get_deployment_history,
    get_nodes_info,
    get_pod_events,
    get_pod_logs,
    impersonate_spiffe_user,
    validate_spiffe_id,
)

_MCP_SERVER_PATH = Path(__file__).resolve().parents[2] / "mcp-server" / "server.py"
_spec = importlib.util.spec_from_file_location("k8s_mcp_server_day7", _MCP_SERVER_PATH)
assert _spec and _spec.loader
mcp_server = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mcp_server)

SAMPLE_SPIFFE_ID = (
    "spiffe://agents.global.proj-123456.system.id.goog/"
    "resources/aiplatform/projects/123456/locations/us-east1/reasoningEngines/987654"
)


class TestSpiffeValidation:
    def test_accepts_valid_spiffe_id(self) -> None:
        assert validate_spiffe_id(SAMPLE_SPIFFE_ID) == SAMPLE_SPIFFE_ID

    @pytest.mark.parametrize(
        "bad_id",
        [
            "",
            "not-a-spiffe-id",
            "http://example.com/agent",
            "spiffe://trust-domain",
            "spiffe://domain/agent with spaces",
            "spiffe://domain/agent\n--all-namespaces",
            "-spiffe://domain/agent",
        ],
    )
    def test_rejects_invalid_spiffe_ids(self, bad_id: str) -> None:
        assert validate_spiffe_id(bad_id) is None

    def test_impersonation_context_rejects_bad_id(self) -> None:
        with pytest.raises(ValueError):
            with impersonate_spiffe_user("invalid-id"):
                pass


class TestKubectlImpersonation:
    def test_appends_as_flag_to_all_kubectl_tools_and_resets(self) -> None:
        mock_logs = MagicMock(returncode=0, stdout="2026-12-27T10:00:00Z INFO ok\n", stderr="")
        mock_events = MagicMock(returncode=0, stdout=json.dumps({"items": []}), stderr="")
        mock_nodes = MagicMock(returncode=0, stdout=json.dumps({"kind": "NodeList", "items": []}), stderr="")
        mock_hist = MagicMock(returncode=0, stdout="REVISION CHANGE-CAUSE\n1 init\n", stderr="")
        mock_rs = MagicMock(returncode=0, stdout=json.dumps({"items": []}), stderr="")

        def _fake_run(cmd: list[str], **kwargs: object) -> MagicMock:
            if cmd[:2] == ["kubectl", "logs"]:
                return mock_logs
            if cmd[:3] == ["kubectl", "get", "events"]:
                return mock_events
            if cmd[:3] == ["kubectl", "get", "nodes"]:
                return mock_nodes
            if cmd[:3] == ["kubectl", "rollout", "history"]:
                return mock_hist
            return mock_rs

        with patch("app.tools.subprocess.run", side_effect=_fake_run) as mock_run:
            with impersonate_spiffe_user(SAMPLE_SPIFFE_ID):
                get_pod_logs("nginx", namespace="default")
                get_pod_events("nginx", namespace="default")
                get_deployment_history("nginx", namespace="default")
                get_nodes_info()

            # Outside the context, --as must NOT be attached.
            get_nodes_info()

        expected_flag = f"--as={SAMPLE_SPIFFE_ID}"
        calls = [c[0][0] for c in mock_run.call_args_list]
        assert len(calls) == 6  # logs, events, rollout history, replicasets, nodes, nodes(unscoped)
        for cmd in calls[:5]:
            assert expected_flag in cmd
        assert all(not arg.startswith("--as=") for arg in calls[5])


class TestMcpSpiffePropagationAndVerification:
    def test_mcp_client_attaches_spiffe_header(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AGENT_SPIFFE_ID", SAMPLE_SPIFFE_ID)
        fake_body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "content": [
                        {"type": "text", "text": json.dumps({"status": "success", "nodes": []})}
                    ]
                },
            }
        ).encode("utf-8")
        fake_resp = MagicMock()
        fake_resp.__enter__.return_value.read.return_value = fake_body

        with patch("app.app_utils.mcp_client.urllib.request.urlopen", return_value=fake_resp) as mock_open:
            call_mcp_tool("http://mcp.internal:8090/mcp", "get_nodes_info", {})

        req = mock_open.call_args[0][0]
        assert req.get_header("X-agent-spiffe-id") == SAMPLE_SPIFFE_ID

    def test_mcp_server_enforces_spiffe_requirement_and_allowlist(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("MCP_REQUIRE_SPIFFE", "true")
        monkeypatch.setenv("MCP_ALLOWED_SPIFFE_IDS", SAMPLE_SPIFFE_ID)

        # Missing header -> 401
        verified, code, msg = mcp_server.verify_spiffe_identity("")
        assert verified is None and code == 401 and "missing" in msg.lower()

        # Invalid format -> 401
        verified, code, _ = mcp_server.verify_spiffe_identity("not-spiffe")
        assert verified is None and code == 401

        # Valid format but not in allowlist -> 403
        other = "spiffe://other.domain/agents/rogue"
        verified, code, msg = mcp_server.verify_spiffe_identity(other)
        assert verified is None and code == 403 and "not authorized" in msg.lower()

        # Allowed SPIFFE ID -> 200
        verified, code, msg = mcp_server.verify_spiffe_identity(SAMPLE_SPIFFE_ID)
        assert verified == SAMPLE_SPIFFE_ID and code == 200 and msg == ""

    def test_mcp_server_handle_request_runs_under_impersonation(self) -> None:
        captured: list[str] = []

        def _fake_nodes(node_name: str = "", output_format: str = "detailed") -> dict[str, object]:
            from app.tools import _IMPERSONATE_USER

            captured.append(_IMPERSONATE_USER.get())
            return {"status": "success", "nodes": []}

        with patch.dict(mcp_server.TOOL_REGISTRY, {"get_nodes_info": (_fake_nodes, {})}):
            res = mcp_server.handle_mcp_request(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "get_nodes_info", "arguments": {}},
                },
                impersonate_spiffe_id=SAMPLE_SPIFFE_ID,
            )

        assert res["result"]["isError"] is False
        assert captured == [SAMPLE_SPIFFE_ID]
