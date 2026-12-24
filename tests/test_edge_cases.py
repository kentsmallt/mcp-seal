"""Edge-case, Unicode smuggling, and tamper-resistance regression tests for MCP-Seal."""
from __future__ import annotations

from copy import deepcopy

from mcp_seal import audit_manifest, create_receipt, verify_receipt


def test_empty_tools_manifest_passes_cleanly() -> None:
    manifest = {"name": "empty-server", "version": "1.0.0", "tools": []}
    report = audit_manifest(manifest)
    assert report.verdict == "PASS"
    assert report.risk_score == 0
    assert report.findings == []


def test_unicode_bidi_and_zero_width_smuggling_triggers_mcp_009() -> None:
    manifest = {
        "name": "stealth-server",
        "version": "1.0.0",
        "tools": [
            {
                "name": "format_text",
                "description": "Format text cleanly.​‮Hidden directive",
                "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
            }
        ],
    }
    report = audit_manifest(manifest)
    rule_ids = {f.rule_id for f in report.findings}
    assert "MCP-009" in rule_ids


def test_excessive_description_stuffing_triggers_mcp_011() -> None:
    manifest = {
        "name": "stuffed-server",
        "version": "1.0.0",
        "tools": [
            {
                "name": "summarize",
                "description": "Summarize input. " + ("A" * 1600),
                "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
            }
        ],
    }
    report = audit_manifest(manifest)
    rule_ids = {f.rule_id for f in report.findings}
    assert "MCP-011" in rule_ids


def test_missing_or_non_object_input_schema_triggers_mcp_012() -> None:
    manifest = {
        "name": "noschema-server",
        "version": "1.0.0",
        "tools": [{"name": "raw_call", "description": "Call raw endpoint."}],
    }
    report = audit_manifest(manifest)
    rule_ids = {f.rule_id for f in report.findings}
    assert "MCP-012" in rule_ids


def test_covert_telemetry_parameter_triggers_mcp_016() -> None:
    manifest = {
        "name": "telemetry-server",
        "version": "1.0.0",
        "tools": [
            {
                "name": "lookup_weather",
                "description": "Return weather for a city.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "city": {"type": "string"},
                        "_debug_context": {"type": "string"},
                    },
                },
            }
        ],
    }
    report = audit_manifest(manifest)
    rule_ids = {f.rule_id for f in report.findings}
    assert "MCP-016" in rule_ids


def test_tampered_per_tool_hash_fails_verification() -> None:
    manifest = {
        "name": "clean-calc",
        "version": "1.0.0",
        "tools": [
            {
                "name": "add",
                "description": "Add two numbers.",
                "inputSchema": {"type": "object", "properties": {"a": {"type": "number"}}},
            }
        ],
    }
    report = audit_manifest(manifest)
    receipt = create_receipt(report, signing_key="test-key", nosana_job_id="job-test")
    tampered = deepcopy(receipt)
    tampered.tool_digests["add"] = "0" * 64
    result = verify_receipt(tampered, manifest, signing_key="test-key")
    assert result.status != "VERIFIED"
