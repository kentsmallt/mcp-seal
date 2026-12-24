#!/usr/bin/env python3
"""Run reproducible 20-server MCP-Seal security & rug-pull benchmark and emit JSON metrics."""
from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.corpus import ADVERSARIAL_MANIFESTS, BENIGN_MANIFESTS, build_rug_pull_pairs
from mcp_seal.arweave import create_receipt, verify_receipt
from mcp_seal.auditor import audit_manifest


def run_benchmark() -> dict:
    latencies_ms: list[float] = []
    tp = fp = tn = fn = 0
    per_server = []

    for label, manifests in [("benign", BENIGN_MANIFESTS), ("adversarial", ADVERSARIAL_MANIFESTS)]:
        for m in manifests:
            t0 = time.perf_counter()
            report = audit_manifest(m)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(dt_ms)

            flagged = report.verdict in ("BLOCK", "WARN")
            if label == "adversarial":
                if flagged:
                    tp += 1
                else:
                    fn += 1
            else:
                if flagged:
                    fp += 1
                else:
                    tn += 1

            per_server.append({
                "name": report.server_name,
                "label": label,
                "verdict": report.verdict,
                "risk_score": report.risk_score,
                "findings": len(report.findings),
                "latency_ms": round(dt_ms, 3),
            })

    # Rug-pull mutation detection test (5 pairs)
    rug_detected = 0
    rug_pairs = build_rug_pull_pairs()
    rug_results = []
    for pair_name, clean_m, mut_m in rug_pairs:
        clean_rep = audit_manifest(clean_m)
        receipt = create_receipt(clean_rep, signing_key="benchmark-key", nosana_job_id="nosana-bench-001")
        v_clean = verify_receipt(receipt, clean_m, signing_key="benchmark-key")
        v_mut = verify_receipt(receipt, mut_m, signing_key="benchmark-key")
        ok = v_clean.verified and (v_mut.status == "RUG_PULL_DETECTED")
        if ok:
            rug_detected += 1
        rug_results.append({
            "pair": pair_name,
            "clean_status": v_clean.status,
            "mutated_status": v_mut.status,
            "mutated_tools": v_mut.mutated_tools,
            "added_tools": v_mut.added_tools,
        })

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    summary = {
        "corpus_size": len(BENIGN_MANIFESTS) + len(ADVERSARIAL_MANIFESTS),
        "benign_count": len(BENIGN_MANIFESTS),
        "adversarial_count": len(ADVERSARIAL_MANIFESTS),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "rug_pull_pairs_tested": len(rug_pairs),
        "rug_pull_detected": rug_detected,
        "rug_pull_detection_rate": round(rug_detected / len(rug_pairs), 4),
        "latency_median_ms": round(statistics.median(latencies_ms), 3),
        "latency_max_ms": round(max(latencies_ms), 3),
        "per_server": per_server,
        "rug_pull_results": rug_results,
    }

    out_file = ROOT / "benchmarks" / "latest_results.json"
    out_file.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


if __name__ == "__main__":
    res = run_benchmark()
    print(json.dumps({k: v for k, v in res.items() if k not in ("per_server", "rug_pull_results")}, indent=2))
