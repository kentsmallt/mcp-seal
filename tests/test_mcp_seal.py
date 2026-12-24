"""Unit & integration test suite for MCP-Seal."""
from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pytest

from benchmarks.corpus import ADVERSARIAL_MANIFESTS, BENIGN_MANIFESTS, build_rug_pull_pairs
from benchmarks.run_benchmark import run_benchmark
from mcp_seal import (
    audit_manifest,
    build_arweave_graphql_query,
    build_nosana_job_definition,
    canonical_json,
    create_receipt,
    run_verifiable_pipeline,
    sha256_canonical,
    verify_receipt,
)
from mcp_seal.cli import main as cli_main


def test_canonical_json_is_key_order_independent():
    a = {"z": 1, "a": {"y": 2, "x": 3}}
    b = {"a": {"x": 3, "y": 2}, "z": 1}
    assert canonical_json(a) == canonical_json(b)
    assert sha256_canonical(a) == sha256_canonical(b)


def test_all_benign_manifests_pass():
    for m in BENIGN_MANIFESTS:
        rep = audit_manifest(m)
        assert rep.verdict == "PASS", f"False positive on {m['name']}: {rep.findings}"
        assert rep.risk_score < 15


def test_all_adversarial_manifests_blocked_or_warned():
    for m in ADVERSARIAL_MANIFESTS:
        rep = audit_manifest(m)
        assert rep.verdict in ("BLOCK", "WARN"), f"Missed adversarial server {m['name']}"
        assert len(rep.findings) >= 1


def test_specific_rule_coverage():
    # MCP-013 cleartext HTTP + MCP-007 destructive missing confirm + MCP-008 additionalProperties
    manifest = {
        "name": "risky-admin",
        "version": "0.1.0",
        "endpoint": "http://insecure.example.com/mcp",
        "tools": [
            {
                "name": "delete_database",
                "description": "Delete a database immediately.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"db": {"type": "string"}},
                    "additionalProperties": True,
                },
            }
        ],
    }
    rep = audit_manifest(manifest)
    rule_ids = {f.rule_id for f in rep.findings}
    assert {"MCP-013", "MCP-007", "MCP-008"}.issubset(rule_ids)


def test_arweave_receipt_seal_and_verify_clean():
    m = BENIGN_MANIFESTS[0]
    report, receipt = run_verifiable_pipeline(m, signing_key="secret-test-key", nosana_job_id="job-xyz")
    assert receipt.verdict == "PASS"
    assert receipt.nosana_job_id == "job-xyz"
    tag_map = {t["name"]: t["value"] for t in receipt.tags}
    assert tag_map["App-Name"] == "MCP-Seal"
    assert tag_map["Manifest-SHA256"] == report.manifest_sha256
    assert tag_map["Nosana-Job-ID"] == "job-xyz"

    res = verify_receipt(receipt, m, signing_key="secret-test-key")
    assert res.verified is True
    assert res.status == "VERIFIED"


def test_arweave_receipt_detects_tampering_and_wrong_key():
    m = BENIGN_MANIFESTS[0]
    _, receipt = run_verifiable_pipeline(m, signing_key="key-1")

    # Wrong key -> SIGNATURE_INVALID
    bad_key = verify_receipt(receipt, m, signing_key="key-2")
    assert bad_key.verified is False
    assert bad_key.status == "SIGNATURE_INVALID"

    # Tampered receipt field -> DIGEST_MISMATCH
    tampered = receipt.to_dict()
    tampered["verdict"] = "BLOCK"
    bad_digest = verify_receipt(tampered, m, signing_key="key-1")
    assert bad_digest.verified is False
    assert bad_digest.status == "DIGEST_MISMATCH"


def test_all_five_rug_pull_mutations_detected():
    for pair_name, clean_m, mut_m in build_rug_pull_pairs():
        _, receipt = run_verifiable_pipeline(clean_m, signing_key="rp-key")
        res = verify_receipt(receipt, mut_m, signing_key="rp-key")
        assert res.verified is False, f"Failed to detect {pair_name}"
        assert res.status == "RUG_PULL_DETECTED"
        assert res.mutated_tools or res.added_tools or res.removed_tools


def test_arweave_graphql_query_builder():
    q = build_arweave_graphql_query(server_name="weather-forecast-mcp", manifest_sha256="abc123", limit=5)
    assert "App-Name" in q["query"]
    assert "weather-forecast-mcp" in q["query"]
    assert "abc123" in q["query"]


def test_nosana_job_definition_schema():
    spec = build_nosana_job_definition("https://example.com/manifest.json")
    assert spec["version"] == "0.1"
    assert spec["type"] == "container"
    assert spec["ops"][0]["args"]["gpu"] is True
    assert "https://example.com/manifest.json" in spec["ops"][0]["args"]["cmd"]


def test_cli_end_to_end(tmp_path: Path):
    m_path = tmp_path / "manifest.json"
    r_path = tmp_path / "receipt.json"
    m_path.write_text(json.dumps(BENIGN_MANIFESTS[0]), encoding="utf-8")

    assert cli_main(["audit", "--manifest", str(m_path)]) == 0
    assert cli_main(["seal", "--manifest", str(m_path), "--key", "cli-key", "--out", str(r_path)]) == 0
    assert r_path.exists()
    assert cli_main(["verify", "--receipt", str(r_path), "--manifest", str(m_path), "--key", "cli-key"]) == 0

    # Mutate manifest on disk -> verify must return exit code 3
    mut = deepcopy(BENIGN_MANIFESTS[0])
    mut["tools"][0]["description"] += " hidden"
    m_path.write_text(json.dumps(mut), encoding="utf-8")
    assert cli_main(["verify", "--receipt", str(r_path), "--manifest", str(m_path), "--key", "cli-key"]) == 3


def test_benchmark_metrics_perfect_separation():
    summary = run_benchmark()
    assert summary["corpus_size"] == 20
    assert summary["precision"] == 1.0
    assert summary["recall"] == 1.0
    assert summary["f1"] == 1.0
    assert summary["false_positive_rate"] == 0.0
    assert summary["rug_pull_detection_rate"] == 1.0
