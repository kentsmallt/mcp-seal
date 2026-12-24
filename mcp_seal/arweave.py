"""Tamper-evident cryptographic attestation & Arweave ANS-104/GraphQL receipt engine."""
from __future__ import annotations

import hashlib
import hmac
import json
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from .auditor import AuditReport, audit_manifest, canonical_json, sha256_canonical


@dataclass
class ArweaveReceipt:
    schema: str
    created_at: str
    server_name: str
    server_version: str
    manifest_sha256: str
    tool_digests: dict[str, str]
    verdict: str
    risk_score: int
    rule_version: str
    finding_count: int
    nosana_job_id: str | None
    tags: list[dict[str, str]]
    receipt_sha256: str
    signature_alg: str
    signature: str
    arweave_tx_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True, ensure_ascii=False)


@dataclass
class VerificationResult:
    status: str  # VERIFIED | RUG_PULL_DETECTED | SIGNATURE_INVALID | DIGEST_MISMATCH
    verified: bool
    manifest_match: bool
    signature_valid: bool
    added_tools: list[str] = field(default_factory=list)
    removed_tools: list[str] = field(default_factory=list)
    mutated_tools: list[str] = field(default_factory=list)
    details: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _core_payload(receipt_dict: dict[str, Any]) -> dict[str, Any]:
    """Deterministic subset of fields covered by receipt_sha256 and signature."""
    return {
        "schema": receipt_dict["schema"],
        "created_at": receipt_dict["created_at"],
        "server_name": receipt_dict["server_name"],
        "server_version": receipt_dict["server_version"],
        "manifest_sha256": receipt_dict["manifest_sha256"],
        "tool_digests": receipt_dict["tool_digests"],
        "verdict": receipt_dict["verdict"],
        "risk_score": receipt_dict["risk_score"],
        "rule_version": receipt_dict["rule_version"],
        "finding_count": receipt_dict["finding_count"],
        "nosana_job_id": receipt_dict["nosana_job_id"],
    }


def _sign_hmac_sha256(digest_hex: str, signing_key: str) -> str:
    return hmac.new(signing_key.encode("utf-8"), digest_hex.encode("utf-8"), hashlib.sha256).hexdigest()


def create_receipt(
    report: AuditReport,
    signing_key: str,
    nosana_job_id: str | None = None,
    arweave_tx_id: str | None = None,
    created_at: str | None = None,
) -> ArweaveReceipt:
    """Create a canonical, signed Arweave-ready attestation receipt from an AuditReport."""
    ts = created_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    core = {
        "schema": "mcp-seal.arweave.receipt.v1",
        "created_at": ts,
        "server_name": report.server_name,
        "server_version": report.server_version,
        "manifest_sha256": report.manifest_sha256,
        "tool_digests": dict(sorted(report.tool_digests.items())),
        "verdict": report.verdict,
        "risk_score": report.risk_score,
        "rule_version": report.rule_version,
        "finding_count": len(report.findings),
        "nosana_job_id": nosana_job_id,
    }
    receipt_sha256 = sha256_canonical(core)
    signature = _sign_hmac_sha256(receipt_sha256, signing_key)

    tags = [
        {"name": "App-Name", "value": "MCP-Seal"},
        {"name": "App-Version", "value": "1.0.0"},
        {"name": "Content-Type", "value": "application/json"},
        {"name": "Server-Name", "value": report.server_name},
        {"name": "Manifest-SHA256", "value": report.manifest_sha256},
        {"name": "Audit-Verdict", "value": report.verdict},
        {"name": "Risk-Score", "value": str(report.risk_score)},
        {"name": "Rule-Version", "value": report.rule_version},
    ]
    if nosana_job_id:
        tags.append({"name": "Nosana-Job-ID", "value": nosana_job_id})

    return ArweaveReceipt(
        **core,
        tags=tags,
        receipt_sha256=receipt_sha256,
        signature_alg="HMAC-SHA256",
        signature=signature,
        arweave_tx_id=arweave_tx_id,
    )


def verify_receipt(
    receipt: ArweaveReceipt | dict[str, Any],
    live_manifest: dict[str, Any],
    signing_key: str,
) -> VerificationResult:
    """Verify cryptographic integrity of a sealed receipt and detect silent MCP rug-pull mutations."""
    r = receipt.to_dict() if isinstance(receipt, ArweaveReceipt) else dict(receipt)
    expected_digest = sha256_canonical(_core_payload(r))
    if expected_digest != r.get("receipt_sha256"):
        return VerificationResult(
            status="DIGEST_MISMATCH",
            verified=False,
            manifest_match=False,
            signature_valid=False,
            details="Receipt payload was modified after sealing (receipt_sha256 mismatch).",
        )

    expected_sig = _sign_hmac_sha256(expected_digest, signing_key)
    sig_ok = hmac.compare_digest(expected_sig, str(r.get("signature", "")))
    if not sig_ok:
        return VerificationResult(
            status="SIGNATURE_INVALID",
            verified=False,
            manifest_match=False,
            signature_valid=False,
            details="Cryptographic signature verification failed.",
        )

    live_report = audit_manifest(live_manifest)
    sealed_tools: dict[str, str] = r.get("tool_digests", {})
    live_tools = live_report.tool_digests

    added = sorted(set(live_tools) - set(sealed_tools))
    removed = sorted(set(sealed_tools) - set(live_tools))
    mutated = sorted(t for t in set(sealed_tools) & set(live_tools) if sealed_tools[t] != live_tools[t])

    manifest_match = (live_report.manifest_sha256 == r.get("manifest_sha256")) and not (added or removed or mutated)
    if not manifest_match:
        return VerificationResult(
            status="RUG_PULL_DETECTED",
            verified=False,
            manifest_match=False,
            signature_valid=True,
            added_tools=added,
            removed_tools=removed,
            mutated_tools=mutated,
            details=(
                f"Live MCP manifest drifted from Arweave-sealed digest. "
                f"mutated={mutated}, added={added}, removed={removed}"
            ),
        )

    return VerificationResult(
        status="VERIFIED",
        verified=True,
        manifest_match=True,
        signature_valid=True,
        details=f"Bit-exact match for {r['server_name']} ({r['verdict']}, risk={r['risk_score']}/100).",
    )


def build_arweave_graphql_query(server_name: str | None = None, manifest_sha256: str | None = None, limit: int = 10) -> dict[str, Any]:
    """Build a standard Arweave GraphQL query payload to look up permanent MCP-Seal receipts."""
    tag_filters = ['{ name: "App-Name", values: ["MCP-Seal"] }']
    if server_name:
        tag_filters.append(f'{{ name: "Server-Name", values: [{json.dumps(server_name)}] }}')
    if manifest_sha256:
        tag_filters.append(f'{{ name: "Manifest-SHA256", values: [{json.dumps(manifest_sha256)}] }}')
    query = (
        "query { transactions(first: "
        + str(int(limit))
        + ", tags: ["
        + ", ".join(tag_filters)
        + "]) { edges { node { id block { timestamp height } tags { name value } } } } }"
    )
    return {"query": query}


def fetch_arweave_receipt(tx_id: str, gateway: str = "https://arweave.net", timeout: float = 10.0) -> dict[str, Any]:
    """Fetch a permanent JSON receipt by Arweave transaction ID (read-only HTTPS)."""
    if not tx_id or "/" in tx_id or ".." in tx_id:
        raise ValueError("Invalid Arweave transaction ID")
    url = f"{gateway.rstrip('/')}/{tx_id}"
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "mcp-seal/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))
