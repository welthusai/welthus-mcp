"""Zero-dependency stdio JSON-RPC 2.0 MCP server and CLI for Welthus verification."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, IO

from welthus_mcp import __version__
from welthus_mcp.verifier import (
    check_url_ssrf,
    scrub_secrets,
    verify_ai_output,
    verify_claim,
    verify_code,
    verify_math,
)

SUPPORTED_PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "verify_claim",
        "description": (
            "Deterministically verify Python code, math equations, or AI text outputs in <10 ms "
            "and return a cryptographic SHA-256 receipt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Payload to verify."},
                "mode": {
                    "type": "string",
                    "enum": ["auto", "code", "math", "ai_output"],
                    "default": "auto",
                    "description": "Verification mode.",
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "verify_code",
        "description": "Parse Python code via AST and block unsafe execution or deserialization calls.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Python source snippet."},
            },
            "required": ["code"],
        },
    },
    {
        "name": "verify_math",
        "description": "Verify arithmetic expressions or equality claims in a bounded AST sandbox.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "expression": {
                    "type": "string",
                    "description": "Arithmetic expression or equality claim.",
                },
            },
            "required": ["expression"],
        },
    },
    {
        "name": "verify_ai_output",
        "description": "Scan text for SSRF URLs, placeholder markers, and bio log2FC consistency.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Text output to audit."},
            },
            "required": ["text"],
        },
    },
    {
        "name": "check_url_ssrf",
        "description": "Check whether a URL targets loopback, link-local metadata, or private IP ranges.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "URL to validate."},
            },
            "required": ["url"],
        },
    },
    {
        "name": "scrub_secrets",
        "description": "Detect and redact API keys, private key headers, and email PII.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Input text to scrub."},
            },
            "required": ["text"],
        },
    },
]


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "verify_claim":
        text = str(arguments.get("text", ""))
        mode = str(arguments.get("mode", "auto"))
        if mode not in {"auto", "code", "math", "ai_output"}:
            raise ValueError(f"Unsupported mode: {mode}")
        res = verify_claim(text, mode=mode)
        return {
            "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
            "isError": False,
        }

    if name == "verify_code":
        code = str(arguments.get("code", ""))
        ok, checks = verify_code(code)
        res = {"verdict": "PASS" if ok else "FAIL", "checks": checks}
        return {
            "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
            "isError": False,
        }

    if name == "verify_math":
        expr = str(arguments.get("expression", ""))
        ok, checks = verify_math(expr)
        res = {"verdict": "PASS" if ok else "FAIL", "checks": checks}
        return {
            "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
            "isError": False,
        }

    if name == "verify_ai_output":
        text = str(arguments.get("text", ""))
        ok, checks = verify_ai_output(text)
        res = {"verdict": "PASS" if ok else "FAIL", "checks": checks}
        return {
            "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
            "isError": False,
        }

    if name == "check_url_ssrf":
        url = str(arguments.get("url", ""))
        ok, reason = check_url_ssrf(url)
        res = {"safe": ok, "reason": reason, "url": url}
        return {
            "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
            "isError": False,
        }

    if name == "scrub_secrets":
        text = str(arguments.get("text", ""))
        redacted, hits = scrub_secrets(text)
        res = {"redacted_text": redacted, "findings": hits, "clean": len(hits) == 0}
        return {
            "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
            "isError": False,
        }

    raise KeyError(f"Unknown tool: {name}")


def handle_jsonrpc_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single MCP JSON-RPC 2.0 request and return the response dict (or None for notifications)."""
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "notifications/initialized" or (req_id is None and str(method).startswith("notifications/")):
        return None

    if method == "initialize":
        client_ver = str(params.get("protocolVersion") or SUPPORTED_PROTOCOL_VERSION)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": client_ver,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "welthus-mcp", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Tool arguments must be an object"},
            }
        try:
            result = _call_tool(tool_name, arguments)
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": str(exc)},
            }
        except ValueError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": str(exc)},
            }

    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(stdin: IO[str] | None = None, stdout: IO[str] | None = None) -> None:
    """Run newline-delimited JSON-RPC 2.0 MCP server loop on stdio."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            out_stream.write(json.dumps(err) + "\n")
            out_stream.flush()
            continue
        if not isinstance(msg, dict):
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request"},
            }
            out_stream.write(json.dumps(err) + "\n")
            out_stream.flush()
            continue
        resp = handle_jsonrpc_request(msg)
        if resp is not None:
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()


def run_selftest() -> dict[str, Any]:
    """Run deterministic sub-10ms verification self-test."""
    cases = [
        ("code", "def hash_u32(x: int) -> int:\n    return (x * 2654435761) & 0xFFFFFFFF", "PASS"),
        ("math", "sum(n for n in range(1, 2501) if n % isqrt(n) == 0) == 127450", "PASS"),
        ("ai_output", "TP53 perturbation check: ctrl=2.0 pert=6.0 log2fc=1.585", "PASS"),
        ("code", "import subprocess\nsubprocess.run('id', shell=True)", "FAIL"),
        ("ai_output", "Fetch http://169.254.169.254/latest/meta-data/", "FAIL"),
    ]
    rows = []
    for mode, text, expected in cases:
        r = verify_claim(text, mode=mode)
        rows.append(
            {
                "mode": r["mode"],
                "expected": expected,
                "verdict": r["verdict"],
                "latency_ms": r["latency_ms"],
                "receipt_id": r["receipt_id"],
                "ok": r["verdict"] == expected and r["latency_ms"] < 10.0,
            }
        )
    return {
        "all_passed": all(x["ok"] for x in rows),
        "max_latency_ms": max(x["latency_ms"] for x in rows),
        "cases": rows,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Welthus MCP deterministic verifier")
    ap.add_argument("--verify", type=str, default="", help="Verify a single claim and print JSON")
    ap.add_argument(
        "--mode",
        type=str,
        default="auto",
        choices=["auto", "code", "math", "ai_output"],
        help="Verification mode for --verify",
    )
    ap.add_argument("--selftest", action="store_true", help="Run sub-10ms self-test and exit")
    args = ap.parse_args(argv)

    if args.selftest:
        res = run_selftest()
        print(json.dumps(res, indent=2))
        return 0 if res["all_passed"] else 1
    if args.verify:
        print(json.dumps(verify_claim(args.verify, mode=args.mode), indent=2))
        return 0
    serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
