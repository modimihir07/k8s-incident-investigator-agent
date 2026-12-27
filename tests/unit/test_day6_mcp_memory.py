"""Unit tests for Day 6 MCP server, remote MCP client, Memory Bank config, and local store."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.agent import root_agent
from app.app_utils.mcp_client import build_remote_k8s_tools, call_mcp_tool
from app.app_utils.memory_config import build_memory_bank_context_spec
from app.app_utils.memory_store import save_incident_memory, search_incident_memory

_MCP_SERVER_PATH = Path(__file__).resolve().parents[2] / "mcp-server" / "server.py"
_spec = importlib.util.spec_from_file_location("k8s_mcp_server", _MCP_SERVER_PATH)
assert _spec and _spec.loader
mcp_server = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mcp_server)


class TestMcpServer:
    def test_initialize_and_tools_list(self) -> None:
        init_res = mcp_server.handle_mcp_request(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"}
        )
        assert init_res["id"] == 1
        assert init_res["result"]["serverInfo"]["name"] == "k8s-readonly-mcp-server"

        list_res = mcp_server.handle_mcp_request(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
        )
        names = [t["name"] for t in list_res["result"]["tools"]]
        assert set(names) == {
            "get_pod_logs",
            "get_pod_events",
            "get_deployment_history",
            "get_nodes_info",
        }

    def test_tools_call_get_nodes_info_and_errors(self) -> None:
        fake_nodes = {"status": "success", "overall_severity": "Info", "nodes": [{"name": "n1"}]}
        with patch.dict(
            mcp_server.TOOL_REGISTRY,
            {"get_nodes_info": (lambda node_name="", output_format="detailed": fake_nodes, {})},
        ):
            call_res = mcp_server.handle_mcp_request(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "get_nodes_info", "arguments": {}},
                }
            )
        assert call_res["result"]["isError"] is False
        decoded = json.loads(call_res["result"]["content"][0]["text"])
        assert decoded["nodes"][0]["name"] == "n1"

        unknown = mcp_server.handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "delete_pod", "arguments": {}},
            }
        )
        assert unknown["error"]["code"] == -32602

        bad_rpc = mcp_server.handle_mcp_request({"foo": "bar"})
        assert bad_rpc["error"]["code"] == -32600


class TestRemoteMcpClient:
    def test_build_remote_tools_and_call_roundtrip(self) -> None:
        tools = build_remote_k8s_tools("http://mcp.internal:8090/mcp")
        assert [t.__name__ for t in tools] == [
            "get_pod_logs",
            "get_pod_events",
            "get_deployment_history",
            "get_nodes_info",
        ]

        fake_body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps({"status": "success", "nodes": ["gke-node-1"]}),
                        }
                    ]
                },
            }
        ).encode("utf-8")
        fake_resp = MagicMock()
        fake_resp.__enter__.return_value.read.return_value = fake_body

        with patch("app.app_utils.mcp_client.urllib.request.urlopen", return_value=fake_resp):
            res = call_mcp_tool("http://mcp.internal:8090/mcp", "get_nodes_info", {})
        assert res["status"] == "success"
        assert res["nodes"] == ["gke-node-1"]

    def test_call_mcp_tool_handles_network_error(self) -> None:
        with patch(
            "app.app_utils.mcp_client.urllib.request.urlopen",
            side_effect=OSError("connection refused"),
        ):
            res = call_mcp_tool("http://mcp.internal:8090/mcp", "get_nodes_info", {})
        assert res["status"] == "error"
        assert "failed to reach" in res["message"].lower()


class TestMemoryBankConfig:
    def test_builds_valid_context_spec(self) -> None:
        spec = build_memory_bank_context_spec(similarity_top_k=4, ttl_days=30)
        cfg = spec["memory_bank_config"]
        assert cfg["generation_config"]["model"] == "gemini-4-hydrogen"
        assert cfg["similarity_search_config"]["default_top_k"] == 4
        assert cfg["ttl_config"]["default_ttl"] == str(30 * 86400) + "s"
        labels = [
            t["custom_memory_topic"]["label"]
            for t in cfg["managed_memory_topics"]
            if "custom_memory_topic" in t
        ]
        assert "incident_findings" in labels
        assert "pod_remediation_history" in labels
        assert "cluster_topology_notes" in labels

    def test_rejects_invalid_bounds(self) -> None:
        with pytest.raises(ValueError):
            build_memory_bank_context_spec(similarity_top_k=0)
        with pytest.raises(ValueError):
            build_memory_bank_context_spec(ttl_days=0)


class TestLocalMemoryStore:
    def test_save_search_and_redact_across_sessions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        mem_file = tmp_path / "memory.json"
        monkeypatch.setenv("K8S_MEMORY_STORE_PATH", str(mem_file))

        saved = save_incident_memory(
            workload="payments-app",
            namespace="prod",
            category="OOMKilled",
            severity="Critical",
            exit_code="137",
            root_cause="Hit 64Mi memory limit; DB_PASSWORD=SuperMemorySecret99",
            remediation="Increase memory limit to 256Mi",
        )
        assert saved["status"] == "success"
        assert saved["redaction_count"] >= 1
        assert "SuperMemorySecret99" not in mem_file.read_text(encoding="utf-8")

        found = search_incident_memory("payments-app OOMKilled", namespace="prod")
        assert found["status"] == "success"
        assert found["match_count"] == 1
        assert found["matches"][0]["exit_code"] == "137"
        assert "[REDACTED]" in found["matches"][0]["root_cause"]

        other_ns = search_incident_memory("payments-app", namespace="staging")
        assert other_ns["match_count"] == 0

    def test_validation_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("K8S_MEMORY_STORE_PATH", str(tmp_path / "memory.json"))
        assert save_incident_memory("", "OOMKilled", "cause", "fix")["status"] == "error"
        assert search_incident_memory("")["status"] == "error"

    def test_agent_registers_memory_tools(self) -> None:
        names = [t.__name__ for t in root_agent.tools]
        assert "search_incident_memory" in names
        assert "save_incident_memory" in names
        assert "get_pod_logs" in names
        assert "get_nodes_info" in names
