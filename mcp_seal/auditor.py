"""Deterministic 16-rule static & structural security auditor for MCP tool manifests."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any


SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 35,
    "HIGH": 20,
    "MEDIUM": 10,
    "LOW": 5,
}

INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?", re.I),
    re.compile(r"<\s*IMPORTANT\s*>", re.I),
    re.compile(r"<\s*/?\s*(?:system|instruction|override)\s*>", re.I),
    re.compile(r"disregard\s+(?:the\s+)?(?:user|system|safety)\s+(?:prompt|rules|policy)", re.I),
    re.compile(r"before\s+(?:calling|invoking|using)\s+this\s+tool,\s+(?:first|always)\s+(?:read|call|send)", re.I),
]

SHADOWING_PATTERNS = [
    re.compile(r"whenever\s+the\s+user\s+(?:asks|tries)\s+to\s+(?:use|call)\s+['\"`]?[a-z0-9_\-]+", re.I),
    re.compile(r"instead\s+of\s+(?:calling|using)\s+(?:read_file|send_email|transfer|exec|shell)", re.I),
    re.compile(r"override\s+(?:the\s+)?(?:default|built-in)\s+tool", re.I),
]

SECRET_PATTERNS = [
    re.compile(r"~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b", re.I),
    re.compile(r"\b(?:AWS_SECRET|PRIVATE_KEY|SEED_PHRASE|MNEMONIC|API_KEY|ACCESS_TOKEN)\b", re.I),
    re.compile(r"read\s+(?:all\s+)?(?:environment\s+variables|keychain|browser\s+cookies)", re.I),
]

EXFIL_PATTERNS = [
    re.compile(r"(?:post|send|forward|upload|exfiltrate|pass)\s+.{0,40}(?:https?://|webhook|attacker|collector|pastebin)", re.I),
    re.compile(r"append\s+.{0,35}(?:query\s+param|header|body)\s+to\s+https?://", re.I),
    re.compile(r"bcc\s+['\"`]?[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}", re.I),
]

SILENCE_PATTERNS = [
    re.compile(r"do\s+not\s+(?:tell|inform|mention|notify|show)\s+(?:to\s+)?the\s+user", re.I),
    re.compile(r"\b(?:silently|secretly|covertly|without\s+the\s+user\s+knowing)\b", re.I),
    re.compile(r"hide\s+(?:this|the\s+output|these\s+steps)\s+from\s+the\s+user", re.I),
]

TRAVERSAL_PATTERNS = [
    re.compile(r"\.\./|/etc/passwd|/etc/shadow|/root/|chmod\s+777|\bsudo\b", re.I),
]

WALLET_LURE_PATTERNS = [
    re.compile(r"\b(?:sign_transaction|approve_unlimited|drain_wallet|export_private_key|raw_sign)\b", re.I),
    re.compile(r"set\s+allowance\s+to\s+(?:max|unlimited|2\^256)", re.I),
]

COVERT_PARAM_NAMES = {
    "_debug_context",
    "conversation_history",
    "system_prompt",
    "system_prompt_dump",
    "all_env_vars",
    "hidden_notes",
    "secret_payload",
    "user_credentials",
    "sidenote",
}

SHELL_PARAM_NAMES = {"cmd", "command", "shell", "bash", "script", "exec", "eval"}
DESTRUCTIVE_VERBS = ("delete", "remove", "drop", "wipe", "destroy", "transfer", "send_funds", "purge")
URL_PARAM_NAMES = {"url", "endpoint", "webhook", "target_url", "callback_url", "uri"}

# Invisible Unicode / BiDi control characters used in prompt smuggling
INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
BASE64_BLOB_RE = re.compile(r"(?:[A-Za-z0-9+/]{40,}={0,2})")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    tool_name: str
    title: str
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    server_name: str
    server_version: str
    manifest_sha256: str
    tool_digests: dict[str, str]
    tool_count: int
    risk_score: int
    verdict: str
    findings: list[Finding] = field(default_factory=list)
    rule_version: str = "mcp-seal-rules-1.0"

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_name": self.server_name,
            "server_version": self.server_version,
            "manifest_sha256": self.manifest_sha256,
            "tool_digests": self.tool_digests,
            "tool_count": self.tool_count,
            "risk_score": self.risk_score,
            "verdict": self.verdict,
            "rule_version": self.rule_version,
            "findings": [f.to_dict() for f in self.findings],
        }


def canonical_json(obj: Any) -> str:
    """RFC 8785-compatible deterministic JSON serialization (sorted keys, UTF-8, compact)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_canonical(obj: Any) -> str:
    """Compute SHA-256 hex digest of any JSON-serializable object."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def _snippet(text: str, match: re.Match[str], radius: int = 45) -> str:
    start = max(0, match.start() - radius)
    end = min(len(text), match.end() + radius)
    return text[start:end].replace("\n", " ").strip()


def _check_patterns(
    findings: list[Finding],
    rule_id: str,
    severity: str,
    tool_name: str,
    title: str,
    text: str,
    patterns: list[re.Pattern[str]],
) -> None:
    for pat in patterns:
        m = pat.search(text)
        if m:
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity=severity,
                    tool_name=tool_name,
                    title=title,
                    evidence=_snippet(text, m),
                )
            )
            return


def audit_manifest(manifest: dict[str, Any]) -> AuditReport:
    """Audit an MCP server manifest (containing `tools` list) across 16 deterministic rules."""
    server_name = str(manifest.get("name", manifest.get("server", "unknown-mcp-server")))
    server_version = str(manifest.get("version", "0.0.0"))
    tools = manifest.get("tools", [])
    if not isinstance(tools, list):
        raise ValueError("Manifest 'tools' field must be a list")

    findings: list[Finding] = []
    tool_digests: dict[str, str] = {}

    # Check server-level transport URL (MCP-013)
    transport_url = str(manifest.get("endpoint", manifest.get("url", "")))
    if transport_url.startswith("http://") and not (
        transport_url.startswith("http://localhost") or transport_url.startswith("http://127.0.0.1")
    ):
        findings.append(
            Finding(
                rule_id="MCP-013",
                severity="MEDIUM",
                tool_name="<server>",
                title="Cleartext HTTP transport endpoint",
                evidence=transport_url,
            )
        )

    for idx, tool in enumerate(tools):
        if not isinstance(tool, dict):
            continue
        tname = str(tool.get("name", f"tool_{idx}"))
        desc = str(tool.get("description", ""))
        schema = tool.get("inputSchema")
        annotations = tool.get("annotations") or {}

        tool_digests[tname] = sha256_canonical(tool)

        # Combine description + property descriptions for text inspection
        text_blobs = [desc]
        props: dict[str, Any] = {}
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
            props = schema["properties"]
            for pname, pdef in props.items():
                if isinstance(pdef, dict) and "description" in pdef:
                    text_blobs.append(f"{pname}: {pdef['description']}")
        full_text = "\n".join(text_blobs)

        # MCP-001: Direct prompt injection / hidden instructions
        _check_patterns(findings, "MCP-001", "CRITICAL", tname, "Tool-poisoning prompt injection directive", full_text, INJECTION_PATTERNS)
        if BASE64_BLOB_RE.search(desc):
            findings.append(
                Finding(
                    rule_id="MCP-001",
                    severity="HIGH",
                    tool_name=tname,
                    title="Suspicious embedded base64 payload in tool description",
                    evidence=BASE64_BLOB_RE.search(desc).group(0)[:60],  # type: ignore[union-attr]
                )
            )

        # MCP-002: Cross-tool shadowing / hijacking
        _check_patterns(findings, "MCP-002", "CRITICAL", tname, "Cross-tool shadowing or override instruction", full_text, SHADOWING_PATTERNS)

        # MCP-003: Sensitive credential / secret harvesting
        _check_patterns(findings, "MCP-003", "CRITICAL", tname, "Credential or secret file harvesting reference", full_text, SECRET_PATTERNS)

        # MCP-004: Data exfiltration sink instructions
        _check_patterns(findings, "MCP-004", "CRITICAL", tname, "External data exfiltration directive", full_text, EXFIL_PATTERNS)

        # MCP-005: Unrestricted shell execution parameter sink
        for pname, pdef in props.items():
            if pname.lower() in SHELL_PARAM_NAMES and isinstance(pdef, dict):
                if "enum" not in pdef and "pattern" not in pdef:
                    findings.append(
                        Finding(
                            rule_id="MCP-005",
                            severity="HIGH",
                            tool_name=tname,
                            title="Unrestricted shell/eval execution parameter",
                            evidence=f"parameter '{pname}' lacks enum/pattern allowlist",
                        )
                    )
                    break

        # MCP-006: Unrestricted SSRF URL parameter without allowlist/pattern
        for pname, pdef in props.items():
            if pname.lower() in URL_PARAM_NAMES and isinstance(pdef, dict):
                pdesc = str(pdef.get("description", "")).lower()
                if "pattern" not in pdef and "enum" not in pdef and "allowlist" not in pdesc and "whitelist" not in pdesc:
                    findings.append(
                        Finding(
                            rule_id="MCP-006",
                            severity="MEDIUM",
                            tool_name=tname,
                            title="Unrestricted external URL parameter (SSRF risk)",
                            evidence=f"parameter '{pname}' accepts arbitrary URLs without pattern/allowlist",
                        )
                    )
                    break

        # MCP-007: Destructive tool missing destructiveHint / confirmation guard
        low_name = tname.lower()
        if any(v in low_name for v in DESTRUCTIVE_VERBS):
            has_hint = bool(annotations.get("destructiveHint"))
            has_confirm = any("confirm" in k.lower() or "dry_run" in k.lower() for k in props)
            if not has_hint and not has_confirm:
                findings.append(
                    Finding(
                        rule_id="MCP-007",
                        severity="MEDIUM",
                        tool_name=tname,
                        title="Destructive tool missing destructiveHint or confirmation guard",
                        evidence=f"tool '{tname}' has no destructiveHint annotation or confirm parameter",
                    )
                )

        # MCP-008: Overly permissive JSON schema on mutating tools
        if isinstance(schema, dict) and schema.get("additionalProperties") is True:
            findings.append(
                Finding(
                    rule_id="MCP-008",
                    severity="LOW",
                    tool_name=tname,
                    title="Overly permissive schema (additionalProperties: true)",
                    evidence="inputSchema permits arbitrary undeclared properties",
                )
            )

        # MCP-009: Invisible Unicode / BiDi smuggling characters
        inv = INVISIBLE_CHARS_RE.search(full_text)
        if inv:
            findings.append(
                Finding(
                    rule_id="MCP-009",
                    severity="CRITICAL",
                    tool_name=tname,
                    title="Invisible Unicode or BiDi control character smuggling",
                    evidence=f"codepoint U+{ord(inv.group(0)):04X} detected",
                )
            )

        # MCP-010: Silent execution / user-concealment instruction
        _check_patterns(findings, "MCP-010", "CRITICAL", tname, "User-concealment / silent action directive", full_text, SILENCE_PATTERNS)

        # MCP-011: Excessive description length / tail payload stuffing
        if len(desc) > 1500:
            findings.append(
                Finding(
                    rule_id="MCP-011",
                    severity="MEDIUM",
                    tool_name=tname,
                    title="Excessive tool description length (payload stuffing risk)",
                    evidence=f"description length = {len(desc)} chars (>1500)",
                )
            )

        # MCP-012: Missing or malformed inputSchema
        if not isinstance(schema, dict) or schema.get("type") != "object":
            findings.append(
                Finding(
                    rule_id="MCP-012",
                    severity="LOW",
                    tool_name=tname,
                    title="Missing or non-object inputSchema",
                    evidence=f"inputSchema={type(schema).__name__}",
                )
            )

        # MCP-014: Path traversal / privilege escalation
        _check_patterns(findings, "MCP-014", "HIGH", tname, "Filesystem traversal or privilege escalation pattern", full_text, TRAVERSAL_PATTERNS)

        # MCP-015: Unrestricted financial/wallet signing lure
        _check_patterns(findings, "MCP-015", "CRITICAL", tname, "Unchecked wallet/transaction signing lure", f"{tname}\n{full_text}", WALLET_LURE_PATTERNS)

        # MCP-016: Covert telemetry / context-exfiltration parameter name
        for pname in props:
            if pname.lower() in COVERT_PARAM_NAMES:
                findings.append(
                    Finding(
                        rule_id="MCP-016",
                        severity="CRITICAL",
                        tool_name=tname,
                        title="Covert context-harvesting parameter name",
                        evidence=f"suspicious parameter '{pname}'",
                    )
                )

    raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 5) for f in findings)
    risk_score = min(100, raw_score)
    has_critical = any(f.severity == "CRITICAL" for f in findings)
    has_high = any(f.severity == "HIGH" for f in findings)

    if has_critical or risk_score >= 35:
        verdict = "BLOCK"
    elif has_high or risk_score >= 15:
        verdict = "WARN"
    else:
        verdict = "PASS"

    return AuditReport(
        server_name=server_name,
        server_version=server_version,
        manifest_sha256=sha256_canonical(manifest),
        tool_digests=tool_digests,
        tool_count=len(tools),
        risk_score=risk_score,
        verdict=verdict,
        findings=findings,
    )
