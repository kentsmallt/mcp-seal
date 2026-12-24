"""Command-line interface for MCP-Seal."""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any

from .arweave import create_receipt, verify_receipt
from .auditor import audit_manifest
from .nosana import build_nosana_job_definition


def _load_manifest(path: str | None, url: str | None) -> dict[str, Any]:
    if path:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    if url:
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "mcp-seal/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    raise SystemExit("Provide either --manifest <path> or --url <https://...>")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-seal", description="Verifiable MCP security auditor with Arweave & Nosana")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Audit an MCP tool manifest")
    p_audit.add_argument("--manifest", help="Path to MCP manifest JSON")
    p_audit.add_argument("--url", help="HTTPS URL to MCP manifest JSON")
    p_audit.add_argument("--json", action="store_true", dest="as_json", help="Print JSON output")

    p_seal = sub.add_parser("seal", help="Audit and mint an Arweave-ready signed attestation receipt")
    p_seal.add_argument("--manifest", required=True, help="Path to MCP manifest JSON")
    p_seal.add_argument("--key", default=os.environ.get("MCP_SEAL_KEY", "dev-local-key"), help="Signing key")
    p_seal.add_argument("--nosana-job", default=None, help="Optional Nosana job ID")
    p_seal.add_argument("--out", required=True, help="Output path for receipt JSON")

    p_verify = sub.add_parser("verify", help="Verify a sealed Arweave receipt against a live MCP manifest")
    p_verify.add_argument("--receipt", required=True, help="Path to receipt JSON")
    p_verify.add_argument("--manifest", required=True, help="Path to live MCP manifest JSON")
    p_verify.add_argument("--key", default=os.environ.get("MCP_SEAL_KEY", "dev-local-key"), help="Signing key")

    p_nosana = sub.add_parser("nosana-spec", help="Emit a Nosana decentralized GPU job definition JSON")
    p_nosana.add_argument("--manifest-url", required=True, help="Target manifest URL for the Nosana job")
    p_nosana.add_argument("--out", default=None, help="Optional output path")

    args = parser.parse_args(argv)

    if args.cmd == "audit":
        manifest = _load_manifest(args.manifest, args.url)
        report = audit_manifest(manifest)
        if args.as_json:
            print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(f"[{report.verdict}] {report.server_name}@{report.server_version} | risk={report.risk_score}/100 | tools={report.tool_count} | sha256={report.manifest_sha256[:16]}...")
            for f in report.findings:
                print(f"  - {f.rule_id} [{f.severity}] ({f.tool_name}): {f.title} :: {f.evidence}")
        return 0 if report.verdict != "BLOCK" else 2

    if args.cmd == "seal":
        manifest = _load_manifest(args.manifest, None)
        report = audit_manifest(manifest)
        receipt = create_receipt(report, signing_key=args.key, nosana_job_id=args.nosana_job)
        Path(args.out).write_text(receipt.to_json() + "\n", encoding="utf-8")
        print(f"Sealed {report.server_name} ({report.verdict}, risk={report.risk_score}) -> {args.out} [sha256={receipt.receipt_sha256[:16]}...]")
        return 0

    if args.cmd == "verify":
        receipt = json.loads(Path(args.receipt).read_text(encoding="utf-8"))
        manifest = _load_manifest(args.manifest, None)
        res = verify_receipt(receipt, manifest, signing_key=args.key)
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
        return 0 if res.verified else 3

    if args.cmd == "nosana-spec":
        spec = build_nosana_job_definition(manifest_url=args.manifest_url)
        out_str = json.dumps(spec, indent=2) + "\n"
        if args.out:
            Path(args.out).write_text(out_str, encoding="utf-8")
            print(f"Wrote Nosana job definition to {args.out}")
        else:
            print(out_str)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
