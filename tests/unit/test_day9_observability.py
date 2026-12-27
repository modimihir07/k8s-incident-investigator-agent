"""Unit tests for Day 9 OpenTelemetry observability helper and governance document."""

from __future__ import annotations

from pathlib import Path

from app.app_utils.observability import (
    DURATION_BUDGET_SECONDS,
    TOKEN_BUDGET,
    check_investigation_budget,
    record_investigation_metrics,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestObservabilityMetrics:
    def test_record_metrics_within_budget(self) -> None:
        res = record_investigation_metrics(
            duration_seconds=37.0,
            tool_calls=5,
            tokens=12_400,
        )
        assert res["status"] == "success"
        assert res["metrics"] == {
            "duration_seconds": 37.0,
            "tool_calls": 5,
            "tokens": 12_400,
        }
        assert res["budget"]["within_budget"] is True
        assert res["budget"]["breaches"] == []

    def test_detects_duration_and_token_budget_breaches(self) -> None:
        dur_breach = check_investigation_budget(DURATION_BUDGET_SECONDS + 1, 10_000)
        assert dur_breach["within_budget"] is False
        assert dur_breach["duration_exceeded"] is True
        assert dur_breach["tokens_exceeded"] is False

        tok_breach = check_investigation_budget(25.0, TOKEN_BUDGET + 1)
        assert tok_breach["within_budget"] is False
        assert tok_breach["duration_exceeded"] is False
        assert tok_breach["tokens_exceeded"] is True

        both = check_investigation_budget(150.0, 60_000)
        assert len(both["breaches"]) == 2

    def test_rejects_negative_metric_values(self) -> None:
        assert record_investigation_metrics(-1.0, 2, 100)["status"] == "error"
        assert record_investigation_metrics(1.0, -1, 100)["status"] == "error"
        assert record_investigation_metrics(1.0, 2, -1)["status"] == "error"


class TestGovernanceDocument:
    def test_governance_doc_exists_and_covers_required_sections(self) -> None:
        gov_path = REPO_ROOT / "docs" / "governance" / "AGENT_GOVERNANCE.md"
        assert gov_path.exists()
        content = gov_path.read_text(encoding="utf-8")
        for required_term in (
            "Ownership and Escalation",
            "SPIFFE",
            "k8s-investigator-gateway",
            "restart_deployment",
            "get_secret",
            "Memory Bank",
            "90 days",
            "Change Management",
            "4.2",
            "3.0",
            "k8s-investigation-budget-exceeded-duration-or-tokens",
            "Telemetry Access Control",
        ):
            assert required_term in content, f"Missing expected governance term: {required_term}"
