"""Nosana decentralized GPU job definition generator & hybrid verifiable audit pipeline."""
from __future__ import annotations

from typing import Any

from .arweave import ArweaveReceipt, create_receipt
from .auditor import AuditReport, audit_manifest


def build_nosana_job_definition(
    manifest_url: str,
    image: str = "ghcr.io/kentsmallt/mcp-seal:1.0.0",
    model_id: str = "Qwen/Qwen2.5-7B-Instruct",
    gpu: bool = True,
) -> dict[str, Any]:
    """Generate a valid Nosana Job Definition v0.1 JSON for decentralized MCP auditing."""
    return {
        "version": "0.1",
        "type": "container",
        "meta": {
            "trigger": "cli",
            "project": "mcp-seal",
            "description": "Deterministic + open-weight LLM MCP security audit with Arweave receipt sealing",
        },
        "ops": [
            {
                "type": "container/run",
                "id": "mcp-seal-audit",
                "args": {
                    "image": image,
                    "gpu": gpu,
                    "cmd": [
                        "python3",
                        "-m",
                        "mcp_seal.cli",
                        "audit",
                        "--url",
                        manifest_url,
                        "--json",
                    ],
                    "env": {
                        "MCP_SEAL_SEMANTIC_MODEL": model_id,
                        "MCP_SEAL_MODE": "deterministic+semantic",
                        "PYTHONUNBUFFERED": "1",
                    },
                    "expose": 8080,
                },
            }
        ],
    }


def run_verifiable_pipeline(
    manifest: dict[str, Any],
    signing_key: str,
    nosana_job_id: str = "local-deterministic-sim",
) -> tuple[AuditReport, ArweaveReceipt]:
    """Execute deterministic audit and mint a tamper-evident Arweave receipt."""
    report = audit_manifest(manifest)
    receipt = create_receipt(report=report, signing_key=signing_key, nosana_job_id=nosana_job_id)
    return report, receipt
