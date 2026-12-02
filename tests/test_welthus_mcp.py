"""Tests for welthus-mcp deterministic verifier and stdio JSON-RPC server."""

from __future__ import annotations

import io
import json

from welthus_mcp.server import handle_jsonrpc_request, main, serve_stdio
from welthus_mcp.verifier import (
    check_bio_claim,
    check_url_ssrf,
    scrub_secrets,
    verify_ai_output,
    verify_claim,
    verify_code,
    verify_math,
)


def test_verify_code_pass_and_fail() -> None:
    ok, checks = verify_code("def add(a: int, b: int) -> int:\n    return a + b")
    assert ok is True
    assert all(c["status"] == "PASS" for c in checks)

    bad_cases = [
        "def broken(:\n    pass",
        "import subprocess\nsubprocess.run('id', shell=True)",
        "eval('1+1')",
        "import pickle\npickle.loads(b'x')",
        "import yaml\nyaml.load('a: 1')",
    ]
    for snippet in bad_cases:
        ok_bad, _ = verify_code(snippet)
        assert ok_bad is False


def test_verify_math_oracles_and_bounds() -> None:
    ok, _ = verify_math("sum(n for n in range(1, 2501) if n % isqrt(n) == 0) == 127450")
    assert ok is True

    ok_eq, _ = verify_math("comb(10, 3) = 120")
    assert ok_eq is True

    bad_eq, _ = verify_math("2 ** 10 == 1000")
    assert bad_eq is False

    dos_pow, _ = verify_math("2 ** 1000000")
    assert dos_pow is False

    dos_fact, _ = verify_math("factorial(5000)")
    assert dos_fact is False


def test_ssrf_guard_blocks_internal_and_mapped_ipv6() -> None:
    assert check_url_ssrf("https://welthus.com/verify")[0] is True
    for bad in (
        "http://127.0.0.1:8080/admin",
        "http://localhost/health",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "file:///etc/passwd",
    ):
        safe, _ = check_url_ssrf(bad)
        assert safe is False


def test_scrub_secrets_and_bio_claim() -> None:
    fake_tok = "sk_" + "live_" + "abcdefghijkl1234"
    fake_mail = "sample.user" + "@" + "example.com"
    redacted, hits = scrub_secrets(f"token={fake_tok} mail={fake_mail}")
    assert "secret_pattern_redacted" in hits
    assert "email_pii_redacted" in hits
    assert "sk_live_" not in redacted
    assert fake_mail not in redacted

    assert check_bio_claim(1.585, 2.0, 6.0, 0.01) == []
    assert len(check_bio_claim(4.0, 2.0, 6.0, 0.01)) == 1
    assert check_bio_claim(1.585, 2.0, 6.0, 1.5) == ["adj_p_out_of_range"]


def test_verify_claim_receipt_and_sub10ms_latency() -> None:
    # Warm call latency check
    _ = verify_claim("2 + 2 == 4", mode="math")
    res = verify_claim("def mul(x: int) -> int:\n    return x * 3", mode="auto")
    assert res["verdict"] == "PASS"
    assert res["mode"] == "code"
    assert res["receipt_id"].startswith("WLT-")
    assert len(res["sha256_commitment"]) == 64
    assert res["latency_ms"] < 10.0

    ok_ai, _ = verify_ai_output("Check https://welthus.com/oss ctrl=2.0 pert=6.0 log2fc=1.585")
    assert ok_ai is True
    bad_ai, _ = verify_ai_output("TODO: finish this later")
    assert bad_ai is False


def test_mcp_stdio_jsonrpc_roundtrip() -> None:
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "verify_math", "arguments": {"expression": "comb(12, 4) == 495"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "check_url_ssrf", "arguments": {"url": "http://[::ffff:127.0.0.1]/"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "verify_claim", "arguments": {"text": "eval('os.system(\"id\")')"}},
        },
    ]
    stdin_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    stdout_buf = io.StringIO()
    serve_stdio(stdin=stdin_buf, stdout=stdout_buf)

    lines = [json.loads(ln) for ln in stdout_buf.getvalue().splitlines() if ln.strip()]
    assert len(lines) == 5  # notification produces no response
    assert lines[0]["result"]["serverInfo"]["name"] == "welthus-mcp"
    assert len(lines[1]["result"]["tools"]) == 6

    math_out = json.loads(lines[2]["result"]["content"][0]["text"])
    assert math_out["verdict"] == "PASS"

    ssrf_out = json.loads(lines[3]["result"]["content"][0]["text"])
    assert ssrf_out["safe"] is False

    claim_out = json.loads(lines[4]["result"]["content"][0]["text"])
    assert claim_out["verdict"] == "FAIL"


def test_unknown_method_and_cli_selftest() -> None:
    err = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 9, "method": "unknown/method"})
    assert err is not None and err["error"]["code"] == -32601
    assert main(["--selftest"]) == 0
