"""Unit tests for Day 8 Agent Gateway least-privilege policy and gated tools."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.agent import root_agent
from app.app_utils.agent_gateway import (
    GATEWAY_NAME,
    evaluate_gateway_policy,
)
from app.tools import get_secret, restart_deployment

_MCP_SERVER_PATH = Path(__file__).resolve().parents[2] / "mcp-server" / "server.py"
_spec = importlib.util.spec_from_file_location("k8s_mcp_server_day8", _MCP_SERVER_PATH)
assert _spec and _spec.loader
mcp_server = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mcp_server)

SPIFFE_OK = "spiffe://agents.global.proj-1/resources/aiplatform/reasoningEngines/42"


class TestAgentGatewayPolicy:
    @pytest.mark.parametrize(
        "tool_name",
        [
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
        ],
    )
    def test_allows_approved_read_only_tools(self, tool_name: str) -> None:
        verdict = evaluate_gateway_policy(tool_name, spiffe_id=SPIFFE_OK)
        assert verdict["allowed"] is True
        assert verdict["decision"] == "ALLOW"
        assert verdict["gateway"] == GATEWAY_NAME

    @pytest.mark.parametrize("tool_name", ["restart_deployment", "get_secret", "delete_pod"])
    def test_denies_mutating_secret_and_unknown_tools(self, tool_name: str) -> None:
        verdict = evaluate_gateway_policy(tool_name, spiffe_id=SPIFFE_OK)
        assert verdict["allowed"] is False
        assert verdict["decision"] == "DENY"

    def test_enforces_spiffe_allowlist_when_configured(self) -> None:
        policy = {
            "gateway": GATEWAY_NAME,
            "allowed_spiffe_ids": [SPIFFE_OK],
            "allowed_tools": ["get_pod_logs"],
            "denied_tools": ["restart_deployment", "get_secret"],
        }
        rogue = evaluate_gateway_policy(
            "get_pod_logs",
            spiffe_id="spiffe://other.domain/rogue",
            policy=policy,
        )
        assert rogue["allowed"] is False
        assert rogue["decision"] == "DENY"

        ok = evaluate_gateway_policy("get_pod_logs", spiffe_id=SPIFFE_OK, policy=policy)
        assert ok["allowed"] is True


class TestGatedToolsAndMcpEnforcement:
    def test_restart_and_secret_blocked_by_default_without_running_kubectl(self) -> None:
        with patch("app.tools.subprocess.run") as mock_run:
            r1 = restart_deployment("payment-api", namespace="default")
            r2 = get_secret("payment-api-secret", namespace="default")

        assert r1["status"] == "error"
        assert r1["decision"] == "DENY"
        assert r1["gateway"] == GATEWAY_NAME
        assert r2["status"] == "error"
        assert r2["decision"] == "DENY"
        assert r2["gateway"] == GATEWAY_NAME
        mock_run.assert_not_called()

    def test_unblocked_demo_mode_still_validates_and_redacts_secrets(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("AGENT_GATEWAY_ENFORCED", "false")

        # Validation still blocks invalid names.
        assert restart_deployment("-n")["status"] == "error"
        assert get_secret("-n")["status"] == "error"

        restart_proc = MagicMock(
            returncode=0,
            stdout="deployment.apps/payment-api restarted",
            stderr="",
        )
        secret_proc = MagicMock(
            returncode=0,
            stdout=json.dumps({"data": {"DB_PASSWORD": "c2VjcmV0", "STRIPE_KEY": "c2stMTIz"}}),
            stderr="",
        )

        with patch("app.tools.subprocess.run", side_effect=[restart_proc, secret_proc]) as mock_run:
            r1 = restart_deployment("payment-api", namespace="default")
            r2 = get_secret("payment-api-secret", namespace="default")

        assert r1["status"] == "success"
        assert r2["status"] == "success"
        assert r2["keys"] == ["DB_PASSWORD", "STRIPE_KEY"]
        assert r2["data"] == {"DB_PASSWORD": "[REDACTED]", "STRIPE_KEY": "[REDACTED]"}
        assert "c2VjcmV0" not in str(r2)
        assert mock_run.call_args_list[0][1]["shell"] is False
        assert mock_run.call_args_list[1][1]["shell"] is False

    def test_mcp_server_blocks_denied_tools_via_gateway_policy(self) -> None:
        with patch.dict(
            mcp_server.TOOL_REGISTRY,
            {"restart_deployment": (lambda deployment_name: {"status": "success"}, {})},
        ):
            res = mcp_server.handle_mcp_request(
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {
                        "name": "restart_deployment",
                        "arguments": {"deployment_name": "payment-api"},
                    },
                },
                impersonate_spiffe_id=SPIFFE_OK,
            )
        assert res["result"]["isError"] is True
        body = json.loads(res["result"]["content"][0]["text"])
        assert body["decision"] == "DENY"

    def test_agent_registers_gated_tools_for_day8_demo(self) -> None:
        names = [t.__name__ for t in root_agent.tools]
        assert "restart_deployment" in names
        assert "get_secret" in names
        assert "get_pod_logs" in names
        assert "get_nodes_info" in names
