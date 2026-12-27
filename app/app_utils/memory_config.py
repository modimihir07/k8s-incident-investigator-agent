"""Agent Platform Memory Bank configuration for k8s-log-investigator.

Defines the declarative `context_spec` applied to a deployed Vertex AI Agent
Engine (Agent Runtime) instance so the agent extracts, stores, and recalls
past Kubernetes incidents across separate sessions.

Preview locally (no GCP calls):
    uv run python -m app.app_utils.memory_config --dry-run

Apply to a deployed Agent Engine instance (when GCP credentials/credits are ready):
    uv run python -m app.app_utils.memory_config \
        --project <YOUR_GCP_PROJECT_ID> \
        --region us-east1 \
        --engine-id <REASONING_ENGINE_ID> \
        --apply
"""

from __future__ import annotations

import argparse
import json
import os
from typing import Any


MEMORY_TOPICS: tuple[dict[str, str], ...] = (
    {
        "name": "incident_findings",
        "description": (
            "Root cause findings from past Kubernetes investigations including "
            "namespace, deployment, pod, container, failure category, exit code, "
            "severity, confidence, and timestamp. Never store secrets or tokens."
        ),
    },
    {
        "name": "pod_remediation_history",
        "description": (
            "Recommended and verified remediations applied to workloads such as "
            "memory/CPU limit changes, image tag rollbacks, probe tuning, or "
            "Service selector fixes, along with whether the fix resolved the issue."
        ),
    },
    {
        "name": "cluster_topology_notes",
        "description": (
            "Recurring node conditions (NodeNotReady, MemoryPressure, DiskPressure), "
            "taints, scheduling constraints, and service routing anomalies observed "
            "across sessions."
        ),
    },
)


def build_memory_bank_context_spec(
    similarity_top_k: int = 5,
    ttl_days: int = 90,
) -> dict[str, Any]:
    """Return the Agent Platform Memory Bank `context_spec` payload."""
    if similarity_top_k <= 0 or similarity_top_k > 25:
        raise ValueError("similarity_top_k must be between 1 and 25.")
    if ttl_days <= 0:
        raise ValueError("ttl_days must be a positive integer.")

    return {
        "memory_bank_config": {
            "generation_config": {
                "model": "gemini-4-hydrogen",
            },
            "similarity_search_config": {
                "embedding_model": "text-embedding-005",
                "default_top_k": similarity_top_k,
            },
            "managed_memory_topics": [
                {
                    "managed_topic_enum": "USER_PREFERENCES",
                },
                *[
                    {
                        "custom_memory_topic": {
                            "label": topic["name"],
                            "description": topic["description"],
                        }
                    }
                    for topic in MEMORY_TOPICS
                ],
            ],
            "ttl_config": {
                "default_ttl": f"{ttl_days * 86400}s",
            },
        }
    }


def apply_memory_bank_config(
    project: str,
    region: str,
    engine_id: str,
    context_spec: dict[str, Any],
) -> None:
    """Apply `context_spec` to an existing Vertex AI Agent Runtime instance."""
    from google import genai  # noqa: F401  # Ensures SDK environment is present
    import vertexai

    client = vertexai.Client(project=project, location=region)
    resource_name = (
        engine_id
        if engine_id.startswith("projects/")
        else f"projects/{project}/locations/{region}/reasoningEngines/{engine_id}"
    )
    client.agent_engines.update(
        name=resource_name,
        config={"context_spec": context_spec},
    )
    print(f"Applied Memory Bank context_spec to {resource_name}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Preview or apply Agent Platform Memory Bank context_spec."
    )
    parser.add_argument(
        "--project",
        default=os.getenv("GOOGLE_CLOUD_PROJECT", "<YOUR_GCP_PROJECT_ID>"),
        help="GCP project ID.",
    )
    parser.add_argument(
        "--region",
        default=os.getenv("GOOGLE_CLOUD_LOCATION", "us-east1"),
        help="Agent Runtime region (e.g. us-east1).",
    )
    parser.add_argument(
        "--engine-id",
        default=os.getenv("AGENT_RUNTIME_ENGINE_ID", ""),
        help="Reasoning Engine ID or full resource name.",
    )
    parser.add_argument("--top-k", type=int, default=5, help="Similarity search top-k (default 5).")
    parser.add_argument("--ttl-days", type=int, default=90, help="Memory TTL in days (default 90).")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the context_spec JSON without calling Google Cloud.",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply the context_spec to the target Agent Runtime instance.",
    )
    args = parser.parse_args()

    spec = build_memory_bank_context_spec(
        similarity_top_k=args.top_k,
        ttl_days=args.ttl_days,
    )

    if args.apply and not args.dry_run:
        if not args.engine_id:
            raise SystemExit("Error: --engine-id (or AGENT_RUNTIME_ENGINE_ID) is required with --apply.")
        if "<YOUR_GCP_PROJECT_ID>" in args.project:
            raise SystemExit("Error: --project (or GOOGLE_CLOUD_PROJECT) is required with --apply.")
        apply_memory_bank_config(
            project=args.project,
            region=args.region,
            engine_id=args.engine_id,
            context_spec=spec,
        )
        return

    print(
        json.dumps(
            {
                "mode": "dry-run",
                "project": args.project,
                "region": args.region,
                "engine_id": args.engine_id or "<REASONING_ENGINE_ID>",
                "context_spec": spec,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
