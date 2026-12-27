"""Unit tests for Kubernetes log analyzer and ADK tool wrappers."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from unittest.mock import MagicMock, patch

from app.agent import root_agent
from app.log_analyzer import (
    analyze_log_text,
    correlate_sources,
    format_rca_json,
    redact_secrets,
)
from app.tools import (
    MAX_CORRELATED_FILES,
    MAX_DEPLOYMENT_REVISIONS,
    MAX_FILE_BYTES,
    MAX_POD_EVENTS,
    MAX_POD_LOG_TAIL_LINES,
    analyze_logs,
    correlate_log_sources,
    get_deployment_history,
    get_nodes_info,
    get_pod_events,
    get_pod_logs,
    investigate_log_file,
    investigate_log_files,
    read_log_file,
)

SAMPLE_DIR = Path(__file__).resolve().parents[2] / "sample_logs"


class TestSecretRedaction:
    def test_redacts_bearer_jwt_password_and_key_value(self) -> None:
        raw = (
            "Authorization: Bearer abcdef1234567890\n"
            "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.signature12345\n"
            "postgres://admin:TopSecret123@db.internal:5432/app\n"
            '{"api_key": "sk-live-secret999999"}\n'
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n"
        )
        redacted, count = redact_secrets(raw)
        assert count >= 4
        assert "abcdef1234567890" not in redacted
        assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
        assert "TopSecret123" not in redacted
        assert "sk-live-secret999999" not in redacted
        assert "MIIEowIBAAKCAQEA" not in redacted
        assert "[REDACTED_PRIVATE_KEY]" in redacted
        assert "[REDACTED_TOKEN]" in redacted
        assert "[REDACTED_PASSWORD]" in redacted


class TestAnalyzeLogText:
    def test_empty_and_whitespace_inputs_return_error(self) -> None:
        assert analyze_log_text("")["status"] == "error"
        assert analyze_log_text("   \n\t  ")["status"] == "error"

    def test_detects_oom_and_crashloop_with_evidence_and_redaction(self) -> None:
        content = (SAMPLE_DIR / "oom_crashloop.log").read_text(encoding="utf-8")
        result = analyze_logs(content, source_name="oom_crashloop.log")

        assert result["status"] == "success"
        assert result["overall_severity"] == "Critical"
        assert result["redaction_count"] >= 2
        categories = [f["category"] for f in result["findings"]]
        assert "OOMKilled" in categories
        assert "CrashLoopBackOff" in categories
        assert "payments-api-7d9f8c6b5-x4k2m" in result["entities"]["pods"]
        assert "prod" in result["entities"]["namespaces"]
        assert any(ec["exit_code"] == 137 for ec in result["exit_codes"])

        oom_finding = next(f for f in result["findings"] if f["category"] == "OOMKilled")
        assert len(oom_finding["evidence"]) >= 1
        assert oom_finding["evidence"][0]["line_number"] > 0

        # Ensure secrets never leak into evidence or timeline.
        serialized = str(result)
        assert "SuperSecretPass99" not in serialized
        assert "fakeSignature12345" not in serialized

    def test_parses_jsonl_dns_and_probe_failures(self) -> None:
        content = (SAMPLE_DIR / "dns_probe_failure.jsonl").read_text(encoding="utf-8")
        result = analyze_logs(content, source_name="dns_probe_failure.jsonl")

        assert result["status"] == "success"
        assert result["overall_severity"] == "High"
        categories = [f["category"] for f in result["findings"]]
        assert "DNS/Networking" in categories
        assert "ProbeFailure" in categories
        assert "order-service-5c4d8-abc12" in result["entities"]["pods"]
        assert "checkout" in result["entities"]["namespaces"]
        assert result["time_range"] == {
            "start": "2026-12-19T11:00:01Z",
            "end": "2026-12-19T11:00:41Z",
        }
        # Duplicate DNS errors should collapse into one counted pattern.
        dns_pattern = next(p for p in result["top_error_patterns"] if "no such host" in p["pattern"])
        assert dns_pattern["count"] == 2

    def test_parses_kubectl_describe_events(self) -> None:
        content = (SAMPLE_DIR / "image_pull_events.txt").read_text(encoding="utf-8")
        result = analyze_logs(content, source_name="image_pull_events.txt")

        assert result["status"] == "success"
        categories = [f["category"] for f in result["findings"]]
        assert "ImagePullBackOff" in categories
        assert "worker-sync-6f8b9c4-p9q2r" in result["entities"]["pods"]
        assert "analytics" in result["entities"]["namespaces"]

    def test_handles_clean_logs_without_false_positives(self) -> None:
        clean = (
            "2026-12-19T12:00:00Z INFO Service started cleanly\n"
            "2026-12-19T12:00:05Z INFO Healthcheck OK\n"
        )
        result = analyze_logs(clean, source_name="healthy.log")
        assert result["status"] == "success"
        assert result["overall_severity"] == "Info"
        assert result["findings"] == []


class TestFileTools:
    def test_read_and_investigate_sample_file(self) -> None:
        path = str(SAMPLE_DIR / "oom_crashloop.log")
        read_res = read_log_file(path, max_lines=50)
        assert read_res["status"] == "success"
        assert read_res["truncated"] is False
        assert read_res["redaction_count"] >= 2
        assert "SuperSecretPass99" not in read_res["content"]

        inv_res = investigate_log_file(path, max_lines=50)
        assert inv_res["status"] == "success"
        assert inv_res["overall_severity"] == "Critical"
        assert inv_res["file_truncated"] is False

    def test_file_truncation_reports_warning(self) -> None:
        path = str(SAMPLE_DIR / "oom_crashloop.log")
        inv_res = investigate_log_file(path, max_lines=3)
        assert inv_res["status"] == "success"
        assert inv_res["file_truncated"] is True
        assert any("first 3 lines" in w for w in inv_res["warnings"])

    def test_file_tool_errors_return_structured_dicts(self, tmp_path: Path) -> None:
        assert read_log_file("")["status"] == "error"
        assert read_log_file(str(tmp_path / "missing.log"))["status"] == "error"
        assert read_log_file(str(tmp_path))["status"] == "error"
        assert read_log_file(str(SAMPLE_DIR / "oom_crashloop.log"), max_lines=0)["status"] == "error"

        empty_file = tmp_path / "empty.log"
        empty_file.write_text("", encoding="utf-8")
        assert read_log_file(str(empty_file))["status"] == "error"

    def test_line_range_and_tail_slicing_preserve_original_line_numbers(self, tmp_path: Path) -> None:
        lines = [
            f"2026-12-19T10:00:{i:02d}Z INFO [pod/api-0/api] Heartbeat {i}"
            for i in range(1, 11)
        ]
        lines[7] = "2026-12-19T10:00:08Z FATAL [pod/api-0/api] Container OOMKilled exit code 137"
        log_file = tmp_path / "large.log"
        log_file.write_text("\n".join(lines), encoding="utf-8")

        # Range mode covering lines 7-9 (1-based inclusive).
        range_read = read_log_file(str(log_file), start_line=7, end_line=9)
        assert range_read["status"] == "success"
        assert range_read["slice_mode"] == "range"
        assert range_read["start_line"] == 7
        assert range_read["end_line"] == 9
        assert range_read["returned_lines"] == 3
        assert range_read["truncated"] is True

        range_inv = investigate_log_file(str(log_file), start_line=7, end_line=9)
        assert range_inv["status"] == "success"
        assert range_inv["overall_severity"] == "Critical"
        assert range_inv["analyzed_line_range"] == {"start": 7, "end": 9}
        oom_finding = next(f for f in range_inv["findings"] if f["category"] == "OOMKilled")
        assert oom_finding["evidence"][0]["line_number"] == 8
        assert range_inv["exit_codes"][0]["lines"] == [8]
        assert any("lines 7-9 (range mode)" in w for w in range_inv["warnings"])

        # Tail mode covering last 4 lines (lines 7-10).
        tail_inv = investigate_log_file(str(log_file), tail_lines=4)
        assert tail_inv["status"] == "success"
        assert tail_inv["slice_mode"] == "tail"
        assert tail_inv["analyzed_line_range"] == {"start": 7, "end": 10}
        oom_tail = next(f for f in tail_inv["findings"] if f["category"] == "OOMKilled")
        assert oom_tail["evidence"][0]["line_number"] == 8
        assert any("lines 7-10 (tail mode)" in w for w in tail_inv["warnings"])

        # Tail capped by max_lines keeps the very end of the file.
        capped_tail = read_log_file(str(log_file), max_lines=2, tail_lines=5)
        assert capped_tail["status"] == "success"
        assert capped_tail["start_line"] == 9
        assert capped_tail["end_line"] == 10
        assert capped_tail["capped_by_max_lines"] is True

    def test_slicing_validation_errors(self, tmp_path: Path) -> None:
        log_file = tmp_path / "sample.log"
        log_file.write_text("line1\nline2\nline3\n", encoding="utf-8")

        assert read_log_file(str(log_file), start_line=-1)["status"] == "error"
        assert read_log_file(str(log_file), end_line=-1)["status"] == "error"
        assert read_log_file(str(log_file), tail_lines=-1)["status"] == "error"
        assert read_log_file(str(log_file), start_line=1, tail_lines=2)["status"] == "error"
        assert read_log_file(str(log_file), end_line=2, tail_lines=2)["status"] == "error"
        assert read_log_file(str(log_file), start_line=3, end_line=2)["status"] == "error"
        assert read_log_file(str(log_file), start_line=10)["status"] == "error"


class TestMultiFileInvestigation:
    def test_investigate_log_files_correlates_samples_and_reports_partial_errors(
        self, tmp_path: Path
    ) -> None:
        oom_path = str(SAMPLE_DIR / "oom_crashloop.log")
        dns_path = str(SAMPLE_DIR / "dns_probe_failure.jsonl")
        missing_path = str(tmp_path / "does_not_exist.log")

        result = investigate_log_files([oom_path, dns_path, oom_path, missing_path])
        assert result["status"] == "success"
        assert result["overall_severity"] == "Critical"
        assert result["analyzed_count"] == 2
        assert len(result["file_metadata"]) == 2
        assert len(result["errors"]) == 1
        assert missing_path in result["errors"][0]["source"]
        assert any("duplicate" in w.lower() for w in result["warnings"])
        # Secrets must remain redacted in correlated results.
        serialized = str(result)
        assert "SuperSecretPass99" not in serialized
        assert "fakeSignature12345" not in serialized

    def test_investigate_log_files_tail_preserves_line_numbers(self, tmp_path: Path) -> None:
        f1 = tmp_path / "app.log"
        f2 = tmp_path / "events.txt"
        f1.write_text(
            "2026-12-19T08:00:01Z INFO [pod/svc-1/app] boot\n"
            "2026-12-19T08:00:02Z INFO [pod/svc-1/app] ready\n"
            "2026-12-19T08:00:05Z FATAL [pod/svc-1/app] OOMKilled exit code 137\n",
            encoding="utf-8",
        )
        f2.write_text(
            "2026-12-19T08:00:06Z Warning OOMKilled [pod/svc-1/app] exit code 137\n",
            encoding="utf-8",
        )

        res = investigate_log_files([str(f1), str(f2)], tail_lines=1)
        assert res["status"] == "success"
        assert "svc-1" in res["shared_entities"]["pods"]
        f1_findings = res["findings_by_source"][str(f1)]
        oom = next(f for f in f1_findings if f["category"] == "OOMKilled")
        assert oom["evidence"][0]["line_number"] == 3

    def test_investigate_log_files_validation_errors(self, tmp_path: Path) -> None:
        assert investigate_log_files([])["status"] == "error"
        assert investigate_log_files([str(SAMPLE_DIR / "oom_crashloop.log")], max_lines_per_file=0)["status"] == "error"
        assert investigate_log_files([str(SAMPLE_DIR / "oom_crashloop.log")], tail_lines=-5)["status"] == "error"
        assert investigate_log_files([str(tmp_path / "missing.log")])["status"] == "error"
        too_many = [str(SAMPLE_DIR / f"f{i}.log") for i in range(MAX_CORRELATED_FILES + 1)]
        assert investigate_log_files(too_many)["status"] == "error"


class TestJsonOutputMode:
    def test_single_source_json_output_schema_and_redaction(self) -> None:
        path = str(SAMPLE_DIR / "oom_crashloop.log")
        res = investigate_log_file(path, output_format="json")

        assert res["status"] == "success"
        assert res["schema_version"] == "1.0"
        assert res["output_format"] == "json"
        assert res["mode"] == "single_source"
        for section in (
            "executive_summary",
            "issue_classification",
            "timeline",
            "root_cause_analysis",
            "supporting_evidence",
            "recommended_remediation",
            "warnings",
            "errors",
        ):
            assert section in res
        assert res["executive_summary"]["severity"] == "Critical"
        assert res["executive_summary"]["redaction_count"] >= 2
        assert res["issue_classification"]["primary_category"] == "OOMKilled"
        assert any(ec["exit_code"] == 137 for ec in res["root_cause_analysis"]["exit_codes"])
        assert len(res["supporting_evidence"]) >= 1
        assert len(res["recommended_remediation"]) >= 1
        serialized = str(res)
        assert "SuperSecretPass99" not in serialized
        assert "fakeSignature12345" not in serialized

    def test_multi_source_json_output_schema(self) -> None:
        res = investigate_log_files(
            [
                str(SAMPLE_DIR / "oom_crashloop.log"),
                str(SAMPLE_DIR / "dns_probe_failure.jsonl"),
            ],
            output_format="json",
        )
        assert res["status"] == "success"
        assert res["mode"] == "multi_source"
        assert res["executive_summary"]["severity"] == "Critical"
        assert len(res["executive_summary"]["sources"]) == 2
        assert "shared_entities" in res
        assert "file_metadata" in res
        assert len(res["supporting_evidence"]) >= 2

    def test_invalid_output_format_returns_error(self) -> None:
        assert analyze_logs("INFO ok", output_format="xml")["status"] == "error"
        assert investigate_log_file(str(SAMPLE_DIR / "oom_crashloop.log"), output_format="yaml")["status"] == "error"
        assert correlate_log_sources([], output_format="csv")["status"] == "error"
        assert investigate_log_files([], output_format="xml")["status"] == "error"
        assert format_rca_json({"status": "error", "message": "bad"})["status"] == "error"


class TestCorrelateSources:
    def test_correlates_multiple_sources(self) -> None:
        pod_logs = (
            "2026-12-19T09:00:01Z ERROR [pod/api-0/api] connection refused to db:5432\n"
            "2026-12-19T09:00:05Z FATAL [pod/api-0/api] Container terminated with exit code 137\n"
        )
        events = (
            "2026-12-19T09:00:06Z Warning OOMKilled [pod/api-0/api] Container api OOMKilled exit code 137\n"
        )
        result = correlate_log_sources(
            [
                {"name": "api-0.log", "content": pod_logs},
                {"name": "events.txt", "content": events},
            ]
        )
        assert result["status"] == "success"
        assert result["overall_severity"] == "Critical"
        assert result["analyzed_count"] == 2
        assert "api-0" in result["shared_entities"]["pods"]
        assert "OOMKilled" in result["shared_entities"]["categories"]
        assert "137" in result["shared_entities"]["exit_codes"]
        assert len(result["unified_timeline"]) >= 3

    def test_correlate_handles_invalid_inputs(self) -> None:
        assert correlate_sources([])["status"] == "error"
        assert correlate_sources([{"name": "empty", "content": "   "}])["status"] == "error"


class TestGetPodLogs:
    def test_fetches_analyzes_and_redacts_pod_logs(self) -> None:
        sample_stdout = (SAMPLE_DIR / "oom_crashloop.log").read_text(encoding="utf-8")
        mock_proc = MagicMock(returncode=0, stdout=sample_stdout, stderr="")

        with patch("app.tools.subprocess.run", return_value=mock_proc) as mock_run:
            result = get_pod_logs(
                pod_name="payments-api-7d9f8c6b5-x4k2m",
                namespace="prod",
                container="api",
                tail_lines=200,
                previous=True,
                since_seconds=300,
            )

        assert result["status"] == "success"
        assert result["overall_severity"] == "Critical"
        assert result["source"] == "pod/prod/payments-api-7d9f8c6b5-x4k2m/api"
        assert result["redaction_count"] >= 2
        assert result["fetch_metadata"] == {
            "pod_name": "payments-api-7d9f8c6b5-x4k2m",
            "namespace": "prod",
            "container": "api",
            "all_containers": False,
            "previous": True,
            "tail_lines": 200,
            "since_seconds": 300,
            "truncated_by_bytes": False,
        }
        serialized = str(result)
        assert "SuperSecretPass99" not in serialized
        assert "fakeSignature12345" not in serialized

        args, kwargs = mock_run.call_args
        assert kwargs["shell"] is False
        assert args[0] == [
            "kubectl",
            "logs",
            "payments-api-7d9f8c6b5-x4k2m",
            "-n",
            "prod",
            "-c",
            "api",
            "--previous=true",
            "--since=300s",
            "--tail=200",
            "--timestamps=true",
            f"--limit-bytes={MAX_FILE_BYTES}",
        ]

    def test_all_containers_sets_prefix_and_json_output_mode(self) -> None:
        stdout = (
            "2026-12-19T09:00:01Z [pod/api-0/app] ERROR OOMKilled exit code 137\n"
            "2026-12-19T09:00:02Z [pod/api-0/sidecar] INFO shutting down\n"
        )
        mock_proc = MagicMock(returncode=0, stdout=stdout, stderr="")

        with patch("app.tools.subprocess.run", return_value=mock_proc) as mock_run:
            result = get_pod_logs(
                pod_name="api-0",
                namespace="prod",
                all_containers=True,
                output_format="json",
            )

        assert result["status"] == "success"
        assert result["output_format"] == "json"
        assert result["mode"] == "single_source"
        assert result["executive_summary"]["severity"] == "Critical"
        assert result["issue_classification"]["primary_category"] == "OOMKilled"
        assert result["fetch_metadata"]["all_containers"] is True
        cmd = mock_run.call_args[0][0]
        assert "--all-containers=true" in cmd
        assert "--prefix=true" in cmd

    def test_validation_rejects_bad_names_and_flags(self) -> None:
        assert get_pod_logs("")["status"] == "error"
        assert get_pod_logs("-n")["status"] == "error"
        assert get_pod_logs("pod;rm -rf /")["status"] == "error"
        assert get_pod_logs("UPPERCASE")["status"] == "error"
        assert get_pod_logs("api-0", namespace="Bad_NS")["status"] == "error"
        assert get_pod_logs("api-0", container="-c")["status"] == "error"
        assert get_pod_logs("api-0", container="app", all_containers=True)["status"] == "error"
        assert get_pod_logs("api-0", tail_lines=0)["status"] == "error"
        assert get_pod_logs("api-0", tail_lines=MAX_POD_LOG_TAIL_LINES + 1)["status"] == "error"
        assert get_pod_logs("api-0", since_seconds=-1)["status"] == "error"
        assert get_pod_logs("api-0", timeout_seconds=0)["status"] == "error"
        assert get_pod_logs("api-0", output_format="xml")["status"] == "error"

    def test_subprocess_error_paths_and_stderr_redaction(self) -> None:
        with patch("app.tools.subprocess.run", side_effect=FileNotFoundError()):
            res = get_pod_logs("api-0")
            assert res["status"] == "error"
            assert "not found" in res["message"].lower()

        with patch(
            "app.tools.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["kubectl"], timeout=5),
        ):
            res = get_pod_logs("api-0", timeout_seconds=5)
            assert res["status"] == "error"
            assert "timed out" in res["message"].lower()

        err_proc = MagicMock(
            returncode=1,
            stdout="",
            stderr="Error from server: token=SecretToken98765 forbidden",
        )
        with patch("app.tools.subprocess.run", return_value=err_proc):
            res = get_pod_logs("api-0", namespace="prod")
            assert res["status"] == "error"
            assert res["exit_code"] == 1
            assert "SecretToken98765" not in res["message"]
            assert "[REDACTED]" in res["message"]

        empty_proc = MagicMock(returncode=0, stdout="   \n  ", stderr="")
        with patch("app.tools.subprocess.run", return_value=empty_proc):
            res = get_pod_logs("api-0", namespace="prod")
            assert res["status"] == "error"
            assert "no log output" in res["message"].lower()

    def test_agent_registers_get_pod_logs_instead_of_file_tools(self) -> None:
        tool_names = [t.__name__ for t in root_agent.tools]
        assert "get_pod_logs" in tool_names
        assert "get_pod_events" in tool_names
        assert "get_deployment_history" in tool_names
        assert "get_nodes_info" in tool_names
        assert "analyze_logs" in tool_names
        assert "correlate_log_sources" in tool_names
        assert "read_log_file" not in tool_names
        assert "investigate_log_file" not in tool_names
        assert "investigate_log_files" not in tool_names


class TestGetPodEvents:
    def test_fetches_parses_redacts_and_analyzes_events(self) -> None:
        event_list = {
            "items": [
                {
                    "type": "Normal",
                    "reason": "Scheduled",
                    "count": 1,
                    "lastTimestamp": "2026-12-19T10:00:01Z",
                    "source": {"component": "default-scheduler"},
                    "involvedObject": {"kind": "Pod", "name": "worker-0"},
                    "message": "Successfully assigned analytics/worker-0 to node-1",
                },
                {
                    "type": "Warning",
                    "reason": "Failed",
                    "count": 3,
                    "lastTimestamp": "2026-12-19T10:00:15Z",
                    "source": {"component": "kubelet"},
                    "involvedObject": {
                        "kind": "Pod",
                        "name": "worker-0",
                        "fieldPath": "spec.containers{worker}",
                    },
                    "message": (
                        "Error: ImagePullBackOff pulling image with password=SuperEventSecret99"
                    ),
                },
            ]
        }
        mock_proc = MagicMock(returncode=0, stdout=json.dumps(event_list), stderr="")

        with patch("app.tools.subprocess.run", return_value=mock_proc) as mock_run:
            result = get_pod_events(pod_name="worker-0", namespace="analytics")

        assert result["status"] == "success"
        assert result["source"] == "events/analytics/worker-0"
        assert result["overall_severity"] == "High"
        assert result["event_metadata"] == {
            "pod_name": "worker-0",
            "namespace": "analytics",
            "total_events": 2,
            "warning_count": 1,
            "normal_count": 1,
            "returned_events": 2,
            "truncated": False,
        }
        assert len(result["events"]) == 2
        assert result["redaction_count"] >= 1
        assert "ImagePullBackOff" in [f["category"] for f in result["findings"]]
        serialized = str(result)
        assert "SuperEventSecret99" not in serialized
        assert "[REDACTED]" in serialized

        args, kwargs = mock_run.call_args
        assert kwargs["shell"] is False
        assert args[0] == [
            "kubectl",
            "get",
            "events",
            "-n",
            "analytics",
            "--field-selector",
            "involvedObject.kind=Pod,involvedObject.name=worker-0",
            "--sort-by=.lastTimestamp",
            "-o",
            "json",
        ]

    def test_empty_events_and_json_output_mode_and_truncation(self) -> None:
        empty_proc = MagicMock(returncode=0, stdout=json.dumps({"items": []}), stderr="")
        with patch("app.tools.subprocess.run", return_value=empty_proc):
            empty_res = get_pod_events("api-0", namespace="prod")
            assert empty_res["status"] == "success"
            assert empty_res["overall_severity"] == "Info"
            assert empty_res["event_metadata"]["total_events"] == 0
            assert empty_res["events"] == []
            assert any("no events found" in w.lower() for w in empty_res["warnings"])

        many_items = [
            {
                "type": "Warning",
                "reason": "BackOff",
                "count": 1,
                "eventTime": f"2026-12-19T10:{i // 60:02d}:{i % 60:02d}Z",
                "reportingComponent": "kubelet",
                "message": f"Back-off restarting failed container #{i}",
            }
            for i in range(MAX_POD_EVENTS + 5)
        ]
        many_proc = MagicMock(
            returncode=0,
            stdout=json.dumps({"items": many_items}),
            stderr="",
        )
        with patch("app.tools.subprocess.run", return_value=many_proc):
            json_res = get_pod_events("api-0", namespace="prod", output_format="json")
            assert json_res["status"] == "success"
            assert json_res["output_format"] == "json"
            assert json_res["event_metadata"]["total_events"] == MAX_POD_EVENTS + 5
            assert json_res["event_metadata"]["returned_events"] == MAX_POD_EVENTS
            assert json_res["event_metadata"]["truncated"] is True
            assert json_res["issue_classification"]["primary_category"] == "CrashLoopBackOff"

    def test_validation_and_subprocess_errors(self) -> None:
        assert get_pod_events("")["status"] == "error"
        assert get_pod_events("--all-namespaces")["status"] == "error"
        assert get_pod_events("api-0", namespace="Bad_NS")["status"] == "error"
        assert get_pod_events("api-0", timeout_seconds=0)["status"] == "error"
        assert get_pod_events("api-0", output_format="yaml")["status"] == "error"

        with patch("app.tools.subprocess.run", side_effect=FileNotFoundError()):
            res = get_pod_events("api-0")
            assert res["status"] == "error"
            assert "not found" in res["message"].lower()

        with patch(
            "app.tools.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["kubectl"], timeout=5),
        ):
            res = get_pod_events("api-0", timeout_seconds=5)
            assert res["status"] == "error"
            assert "timed out" in res["message"].lower()

        err_proc = MagicMock(
            returncode=1,
            stdout="",
            stderr="Error from server: token=EventToken12345 forbidden",
        )
        with patch("app.tools.subprocess.run", return_value=err_proc):
            res = get_pod_events("api-0", namespace="prod")
            assert res["status"] == "error"
            assert res["exit_code"] == 1
            assert "EventToken12345" not in res["message"]
            assert "[REDACTED]" in res["message"]

        bad_json_proc = MagicMock(returncode=0, stdout="not-json", stderr="")
        with patch("app.tools.subprocess.run", return_value=bad_json_proc):
            res = get_pod_events("api-0", namespace="prod")
            assert res["status"] == "error"
            assert "parse" in res["message"].lower()


class TestGetDeploymentHistory:
    def test_diffs_revisions_and_excludes_env_values_and_foreign_rs(self) -> None:
        history_stdout = (
            "deployment.apps/payments-api\n"
            "REVISION  CHANGE-CAUSE\n"
            "1         initial deploy\n"
            "2         bump to v2\n"
        )
        replicasets = {
            "items": [
                {
                    "metadata": {
                        "name": "payments-api-rs1",
                        "creationTimestamp": "2026-12-18T10:00:00Z",
                        "annotations": {
                            "deployment.kubernetes.io/revision": "1",
                            "kubernetes.io/change-cause": "initial deploy",
                        },
                        "ownerReferences": [
                            {"kind": "Deployment", "name": "payments-api"}
                        ],
                    },
                    "spec": {
                        "template": {
                            "spec": {
                                "containers": [
                                    {
                                        "name": "api",
                                        "image": "ghcr.io/org/payments-api:v1.0.0",
                                        "resources": {"limits": {"memory": "512Mi"}},
                                        "env": [{"name": "DB_PASSWORD", "value": "SuperOldSecret1"}],
                                    }
                                ]
                            }
                        }
                    },
                    "status": {"replicas": 0, "readyReplicas": 0},
                },
                {
                    "metadata": {
                        "name": "payments-api-rs2",
                        "creationTimestamp": "2026-12-19T09:00:00Z",
                        "annotations": {
                            "deployment.kubernetes.io/revision": "2",
                            "kubernetes.io/change-cause": "bump to v2 token=SecretCause99",
                        },
                        "ownerReferences": [
                            {"kind": "Deployment", "name": "payments-api"}
                        ],
                    },
                    "spec": {
                        "template": {
                            "spec": {
                                "containers": [
                                    {
                                        "name": "api",
                                        "image": "ghcr.io/org/payments-api:v2.0.0",
                                        "resources": {"limits": {"memory": "256Mi"}},
                                        "env": [
                                            {"name": "DB_PASSWORD", "value": "SuperNewSecret2"},
                                            {"name": "FEATURE_FLAG_X", "value": "true"},
                                        ],
                                    }
                                ]
                            }
                        }
                    },
                    "status": {"replicas": 2, "readyReplicas": 1},
                },
                {
                    "metadata": {
                        "name": "other-deploy-rs1",
                        "annotations": {"deployment.kubernetes.io/revision": "1"},
                        "ownerReferences": [
                            {"kind": "Deployment", "name": "other-deploy"}
                        ],
                    },
                    "spec": {"template": {"spec": {"containers": []}}},
                },
            ]
        }

        def _fake_run(cmd: list[str], **kwargs: object) -> MagicMock:
            assert kwargs["shell"] is False
            if cmd[:3] == ["kubectl", "rollout", "history"]:
                return MagicMock(returncode=0, stdout=history_stdout, stderr="")
            return MagicMock(returncode=0, stdout=json.dumps(replicasets), stderr="")

        with patch("app.tools.subprocess.run", side_effect=_fake_run) as mock_run:
            result = get_deployment_history("payments-api", namespace="prod")

        assert result["status"] == "success"
        assert result["total_revisions"] == 2
        assert result["latest_revision"] == 2
        assert result["redaction_count"] >= 1
        assert mock_run.call_count == 2

        diff = result["latest_change_summary"]
        assert diff["from_revision"] == 1
        assert diff["to_revision"] == 2
        assert diff["image_changes"] == [
            {
                "container": "api",
                "from": "ghcr.io/org/payments-api:v1.0.0",
                "to": "ghcr.io/org/payments-api:v2.0.0",
            }
        ]
        assert diff["resource_changes"] == [
            {
                "container": "api",
                "requests_from": {},
                "requests_to": {},
                "limits_from": {"memory": "512Mi"},
                "limits_to": {"memory": "256Mi"},
            }
        ]
        assert diff["env_var_name_changes"] == [
            {"container": "api", "added": ["FEATURE_FLAG_X"], "removed": []}
        ]
        # Ensure neither secret env values nor change-cause tokens leak.
        serialized = str(result)
        assert "SuperOldSecret1" not in serialized
        assert "SuperNewSecret2" not in serialized
        assert "SecretCause99" not in serialized

    def test_degrades_gracefully_when_replicasets_call_fails(self) -> None:
        def _fake_run(cmd: list[str], **kwargs: object) -> MagicMock:
            if cmd[:3] == ["kubectl", "rollout", "history"]:
                return MagicMock(returncode=0, stdout="REVISION  CHANGE-CAUSE\n1  init\n", stderr="")
            return MagicMock(returncode=1, stdout="", stderr="replicasets forbidden")

        with patch("app.tools.subprocess.run", side_effect=_fake_run):
            result = get_deployment_history("payments-api", namespace="prod")

        assert result["status"] == "success"
        assert result["revisions"] == []
        assert "REVISION" in result["rollout_history_text"]
        assert any("replicasets" in w.lower() for w in result["warnings"])

    def test_validation_and_history_errors(self) -> None:
        assert get_deployment_history("")["status"] == "error"
        assert get_deployment_history("-n")["status"] == "error"
        assert get_deployment_history("payments-api", namespace="Bad_NS")["status"] == "error"
        assert get_deployment_history("payments-api", max_revisions=0)["status"] == "error"
        assert get_deployment_history("payments-api", max_revisions=MAX_DEPLOYMENT_REVISIONS + 1)["status"] == "error"
        assert get_deployment_history("payments-api", timeout_seconds=0)["status"] == "error"

        with patch("app.tools.subprocess.run", side_effect=FileNotFoundError()):
            res = get_deployment_history("payments-api")
            assert res["status"] == "error"
            assert "not found" in res["message"].lower()

        with patch(
            "app.tools.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["kubectl"], timeout=5),
        ):
            res = get_deployment_history("payments-api", timeout_seconds=5)
            assert res["status"] == "error"
            assert "timed out" in res["message"].lower()

        err_proc = MagicMock(returncode=1, stdout="", stderr="deployments.apps not found secret=TopSec99")
        with patch("app.tools.subprocess.run", return_value=err_proc):
            res = get_deployment_history("payments-api", namespace="prod")
            assert res["status"] == "error"
            assert res["exit_code"] == 1
            assert "TopSec99" not in res["message"]
            assert "[REDACTED]" in res["message"]


class TestGetNodesInfo:
    def test_parses_cluster_nodes_flags_issues_and_redacts_messages(self) -> None:
        node_list = {
            "kind": "NodeList",
            "items": [
                {
                    "metadata": {
                        "name": "worker-1",
                        "labels": {"node-role.kubernetes.io/control-plane": ""},
                    },
                    "spec": {"unschedulable": False, "taints": []},
                    "status": {
                        "capacity": {"cpu": "4", "memory": "16Gi", "pods": "110"},
                        "allocatable": {"cpu": "3800m", "memory": "15Gi", "pods": "110"},
                        "nodeInfo": {"kubeletVersion": "v1.36.1"},
                        "conditions": [
                            {
                                "type": "Ready",
                                "status": "True",
                                "reason": "KubeletReady",
                                "message": "kubelet is posting ready status",
                            }
                        ],
                    },
                },
                {
                    "metadata": {"name": "worker-2", "labels": {}},
                    "spec": {
                        "unschedulable": True,
                        "taints": [
                            {"key": "node.kubernetes.io/unreachable", "effect": "NoSchedule"}
                        ],
                    },
                    "status": {
                        "capacity": {"cpu": "4", "memory": "16Gi", "pods": "110"},
                        "allocatable": {"cpu": "3800m", "memory": "15Gi", "pods": "110"},
                        "nodeInfo": {"kubeletVersion": "v1.36.1"},
                        "conditions": [
                            {
                                "type": "Ready",
                                "status": "False",
                                "reason": "KubeletNotReady",
                                "message": "PLEG is not healthy token=NodeSecret999",
                            },
                            {
                                "type": "MemoryPressure",
                                "status": "True",
                                "reason": "KubeletHasInsufficientMemory",
                                "message": "kubelet has insufficient memory available",
                            },
                        ],
                    },
                },
            ],
        }
        mock_proc = MagicMock(returncode=0, stdout=json.dumps(node_list), stderr="")

        with patch("app.tools.subprocess.run", return_value=mock_proc) as mock_run:
            result = get_nodes_info()

        assert result["status"] == "success"
        assert result["overall_severity"] == "Critical"
        assert result["redaction_count"] >= 1
        assert result["node_metadata"] == {
            "queried_node": "all",
            "total_nodes": 2,
            "returned_nodes": 2,
            "ready_nodes": 1,
            "not_ready_nodes": 1,
            "pressure_nodes": 1,
            "unschedulable_nodes": 1,
            "truncated": False,
        }
        categories = [i["category"] for i in result["issues"]]
        assert "NodeNotReady" in categories
        assert "MemoryPressure" in categories
        assert "Unschedulable" in categories
        serialized = str(result)
        assert "NodeSecret999" not in serialized
        assert "[REDACTED]" in serialized

        args, kwargs = mock_run.call_args
        assert kwargs["shell"] is False
        assert args[0] == ["kubectl", "get", "nodes", "-o", "json"]

    def test_single_node_and_json_output_mode(self) -> None:
        single_node = {
            "kind": "Node",
            "metadata": {"name": "kind-demo-cluster-control-plane", "labels": {}},
            "spec": {},
            "status": {
                "conditions": [
                    {
                        "type": "Ready",
                        "status": "True",
                        "reason": "KubeletReady",
                        "message": "kubelet is posting ready status",
                    }
                ]
            },
        }
        mock_proc = MagicMock(returncode=0, stdout=json.dumps(single_node), stderr="")

        with patch("app.tools.subprocess.run", return_value=mock_proc) as mock_run:
            result = get_nodes_info(
                node_name="kind-demo-cluster-control-plane",
                output_format="json",
            )

        assert result["status"] == "success"
        assert result["output_format"] == "json"
        assert result["mode"] == "node_info"
        assert result["overall_severity"] == "Info"
        assert result["node_metadata"]["queried_node"] == "kind-demo-cluster-control-plane"
        assert result["node_metadata"]["ready_nodes"] == 1
        assert mock_run.call_args[0][0] == [
            "kubectl",
            "get",
            "nodes",
            "kind-demo-cluster-control-plane",
            "-o",
            "json",
        ]

    def test_validation_and_subprocess_errors(self) -> None:
        assert get_nodes_info(node_name="-A")["status"] == "error"
        assert get_nodes_info(node_name="BAD_NODE")["status"] == "error"
        assert get_nodes_info(timeout_seconds=0)["status"] == "error"
        assert get_nodes_info(output_format="yaml")["status"] == "error"

        with patch("app.tools.subprocess.run", side_effect=FileNotFoundError()):
            res = get_nodes_info()
            assert res["status"] == "error"
            assert "not found" in res["message"].lower()

        with patch(
            "app.tools.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["kubectl"], timeout=5),
        ):
            res = get_nodes_info(timeout_seconds=5)
            assert res["status"] == "error"
            assert "timed out" in res["message"].lower()

        err_proc = MagicMock(returncode=1, stdout="", stderr="nodes forbidden secret=TopSec88")
        with patch("app.tools.subprocess.run", return_value=err_proc):
            res = get_nodes_info()
            assert res["status"] == "error"
            assert "TopSec88" not in res["message"]
            assert "[REDACTED]" in res["message"]

        bad_json_proc = MagicMock(returncode=0, stdout="not-json", stderr="")
        with patch("app.tools.subprocess.run", return_value=bad_json_proc):
            res = get_nodes_info()
            assert res["status"] == "error"
            assert "parse" in res["message"].lower()
