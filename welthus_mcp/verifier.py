"""Deterministic sub-10ms verification primitives for code, math, SSRF, and PII."""

from __future__ import annotations

import ast
import hashlib
import ipaddress
import math
import operator
import re
import time
import urllib.parse
from typing import Any

SERVER_SEED = "welthus-mcp-v1-2026"
MAX_INPUT_CHARS = 16384

SECRET_RE = re.compile(
    r"("
    r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}"
    r"|sk-(?:or-v1-|ant-)[A-Za-z0-9_-]{12,}"
    r"|gh[pousr]_[A-Za-z0-9]{16,}"
    r"|xai-[A-Za-z0-9]{16,}"
    r"|hf_[A-Za-z0-9]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r")"
)
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
PLACEHOLDER_URL_RE = re.compile(
    r"https?://(?:example\.com|your-domain\.com|localhost|127\.0\.0\.1)\b",
    re.I,
)
DANGEROUS_CALLS = frozenset(
    {"eval", "exec", "compile", "__import__", "system", "popen"}
)
DANGEROUS_METHODS = frozenset({"system", "popen"})
UNSAFE_DESERIALIZERS = {
    ("pickle", "load"),
    ("pickle", "loads"),
    ("marshal", "loads"),
    ("shelve", "open"),
}

SAFE_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}
SAFE_UNARYOPS = {ast.UAdd: operator.pos, ast.USub: operator.neg}
SAFE_FUNCS = {
    "abs": abs,
    "round": round,
    "min": min,
    "max": max,
    "sum": sum,
    "pow": pow,
    "len": len,
    "range": range,
    "sqrt": math.sqrt,
    "isqrt": math.isqrt,
    "floor": math.floor,
    "ceil": math.ceil,
    "gcd": math.gcd,
    "factorial": math.factorial,
    "comb": math.comb,
    "perm": math.perm,
    "log2": math.log2,
}


def scrub_secrets(text: str) -> tuple[str, list[str]]:
    """Redact API keys, private key headers, and email PII from text."""
    hits: list[str] = []
    out = text
    if SECRET_RE.search(out):
        hits.append("secret_pattern_redacted")
        out = SECRET_RE.sub("[REDACTED_SECRET]", out)
    if EMAIL_RE.search(out):
        hits.append("email_pii_redacted")
        out = EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    return out, hits


def _is_non_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_non_public_ip(ip.ipv4_mapped)
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def check_url_ssrf(raw_url: str) -> tuple[bool, str]:
    """Validate an HTTP(S) URL against loopback, private CIDR, and metadata SSRF targets."""
    cleaned = raw_url.strip()
    if PLACEHOLDER_URL_RE.search(cleaned):
        return False, "blocked_placeholder_or_local_url"
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False, "invalid_scheme_or_host"
    host = parsed.hostname.lower().strip("[]").rstrip(".")
    if host in {"localhost", "metadata.google.internal"} or host.endswith(
        (".local", ".internal", ".localhost")
    ):
        return False, f"blocked_internal_host:{host}"
    try:
        ip = ipaddress.ip_address(host)
        if _is_non_public_ip(ip):
            return False, f"blocked_non_public_ip:{ip}"
    except ValueError:
        pass
    return True, "ok"


def _safe_eval_cmp(node: ast.AST, env: dict[str, Any]) -> bool:
    if (
        not isinstance(node, ast.Compare)
        or len(node.ops) != 1
        or len(node.comparators) != 1
    ):
        raise ValueError("unsupported_comparison")
    left = _safe_eval_ast(node.left, env)
    right = _safe_eval_ast(node.comparators[0], env)
    op = node.ops[0]
    if isinstance(op, ast.Eq):
        return bool(left == right)
    if isinstance(op, ast.NotEq):
        return bool(left != right)
    if isinstance(op, ast.Lt):
        return bool(left < right)
    if isinstance(op, ast.LtE):
        return bool(left <= right)
    if isinstance(op, ast.Gt):
        return bool(left > right)
    if isinstance(op, ast.GtE):
        return bool(left >= right)
    raise ValueError("unsupported_cmp_op")


def _safe_eval_ast(node: ast.AST, env: dict[str, Any] | None = None) -> Any:
    env = env or {}
    if isinstance(node, ast.Expression):
        return _safe_eval_ast(node.body, env)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        raise ValueError(f"unknown_symbol:{node.id}")
    if isinstance(node, ast.UnaryOp) and type(node.op) in SAFE_UNARYOPS:
        return SAFE_UNARYOPS[type(node.op)](_safe_eval_ast(node.operand, env))
    if isinstance(node, ast.BinOp) and type(node.op) in SAFE_BINOPS:
        left = _safe_eval_ast(node.left, env)
        right = _safe_eval_ast(node.right, env)
        if isinstance(node.op, ast.Pow) and abs(right) > 10000:
            raise ValueError("exponent_bound_exceeded")
        return SAFE_BINOPS[type(node.op)](left, right)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in SAFE_FUNCS
    ):
        if node.keywords:
            raise ValueError("keyword_args_unsupported")
        fn = SAFE_FUNCS[node.func.id]
        args = [_safe_eval_ast(a, env) for a in node.args]
        if node.func.id == "range" and args:
            if max(abs(int(x)) for x in args) > 50000:
                raise ValueError("range_bound_exceeded")
        if node.func.id == "factorial" and args and int(args[0]) > 1000:
            raise ValueError("factorial_bound_exceeded")
        return fn(*args)
    if isinstance(node, ast.GeneratorExp) and len(node.generators) == 1:
        gen = node.generators[0]
        if not isinstance(gen.target, ast.Name):
            raise ValueError("unsupported_generator_target")
        it_vals = list(_safe_eval_ast(gen.iter, env))
        if len(it_vals) > 50000:
            raise ValueError("generator_bound_exceeded")
        out_list = []
        for item in it_vals:
            sub_env = dict(env)
            sub_env[gen.target.id] = item
            if all(_safe_eval_cmp(cond, sub_env) for cond in gen.ifs):
                out_list.append(_safe_eval_ast(node.elt, sub_env))
        return out_list
    if isinstance(node, ast.Compare):
        return _safe_eval_cmp(node, env)
    raise ValueError(f"unsupported_expr:{type(node).__name__}")


def verify_code(payload: str) -> tuple[bool, list[dict[str, str]]]:
    """Parse Python code via AST and block dangerous execution/deserialization primitives."""
    checks: list[dict[str, str]] = []
    try:
        tree = ast.parse(payload)
        checks.append(
            {"name": "python_ast_parse", "status": "PASS", "detail": "Valid Python AST"}
        )
    except SyntaxError as exc:
        checks.append(
            {
                "name": "python_ast_parse",
                "status": "FAIL",
                "detail": f"SyntaxError line {exc.lineno}: {exc.msg}",
            }
        )
        return False, checks

    unsafe: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in DANGEROUS_CALLS:
                unsafe.append(f"call:{node.func.id}")
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr in DANGEROUS_METHODS:
                    unsafe.append(f"method:{node.func.attr}")
                if isinstance(node.func.value, ast.Name):
                    pair = (node.func.value.id, node.func.attr)
                    if pair in UNSAFE_DESERIALIZERS:
                        unsafe.append(f"deserializer:{pair[0]}.{pair[1]}")
                    if pair == ("yaml", "load"):
                        loader_kw = next(
                            (k for k in node.keywords if k.arg == "Loader"), None
                        )
                        loader_name = (
                            ast.unparse(loader_kw.value)
                            if loader_kw is not None
                            else ""
                        )
                        if "SafeLoader" not in loader_name:
                            unsafe.append("unsafe_yaml_load")
            for kw in getattr(node, "keywords", []):
                if (
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    unsafe.append("subprocess_shell_true")

    if unsafe:
        checks.append(
            {
                "name": "unsafe_execution_scan",
                "status": "FAIL",
                "detail": ", ".join(sorted(set(unsafe))),
            }
        )
        return False, checks

    checks.append(
        {
            "name": "unsafe_execution_scan",
            "status": "PASS",
            "detail": "Zero dangerous calls, unsafe deserializers, or shell=True",
        }
    )
    return True, checks


def verify_math(payload: str) -> tuple[bool, list[dict[str, str]]]:
    """Evaluate exact arithmetic expressions or equality claims in a bounded AST sandbox."""
    checks: list[dict[str, str]] = []
    txt = payload.strip()

    def _compare_vals(lhs_val: Any, rhs_val: Any) -> bool:
        if isinstance(lhs_val, float) or isinstance(rhs_val, float):
            return abs(lhs_val - rhs_val) < 1e-9
        return bool(lhs_val == rhs_val)

    try:
        parsed = ast.parse(txt, mode="eval")
        if (
            isinstance(parsed.body, ast.Compare)
            and len(parsed.body.ops) == 1
            and isinstance(parsed.body.ops[0], ast.Eq)
        ):
            lhs_val = _safe_eval_ast(parsed.body.left)
            rhs_val = _safe_eval_ast(parsed.body.comparators[0])
            ok = _compare_vals(lhs_val, rhs_val)
            checks.append(
                {
                    "name": "exact_math_oracle",
                    "status": "PASS" if ok else "FAIL",
                    "detail": f"Computed {lhs_val} vs claimed {rhs_val}",
                }
            )
            return ok, checks
        val = _safe_eval_ast(parsed)
        checks.append(
            {
                "name": "exact_math_oracle",
                "status": "PASS",
                "detail": f"Evaluated exact value {val}",
            }
        )
        return True, checks
    except SyntaxError:
        if "=" in txt and "==" not in txt:
            lhs, rhs = txt.rsplit("=", 1)
            try:
                lhs_val = _safe_eval_ast(ast.parse(lhs.strip(), mode="eval"))
                rhs_val = _safe_eval_ast(ast.parse(rhs.strip(), mode="eval"))
                ok = _compare_vals(lhs_val, rhs_val)
                checks.append(
                    {
                        "name": "exact_math_oracle",
                        "status": "PASS" if ok else "FAIL",
                        "detail": f"Computed {lhs_val} vs claimed {rhs_val}",
                    }
                )
                return ok, checks
            except Exception as exc2:
                checks.append(
                    {
                        "name": "exact_math_oracle",
                        "status": "FAIL",
                        "detail": f"Parse/eval rejected: {exc2}",
                    }
                )
                return False, checks
        checks.append(
            {
                "name": "exact_math_oracle",
                "status": "FAIL",
                "detail": "Invalid math expression syntax",
            }
        )
        return False, checks
    except Exception as exc:
        checks.append(
            {
                "name": "exact_math_oracle",
                "status": "FAIL",
                "detail": f"Parse/eval rejected: {exc}",
            }
        )
        return False, checks


def check_bio_claim(
    claimed_log2fc: float,
    ctrl_expr: float,
    pert_expr: float,
    adj_p: float = 0.05,
) -> list[str]:
    """Verify biological fold-change claims against control/perturbation expression values."""
    issues: list[str] = []
    if not (0.0 <= adj_p <= 1.0):
        issues.append("adj_p_out_of_range")
    if ctrl_expr < 0 or pert_expr < 0:
        issues.append("negative_expression_value")
        return issues
    expected = math.log2((pert_expr + 1e-6) / (ctrl_expr + 1e-6))
    if abs(expected - claimed_log2fc) > 0.25:
        issues.append(
            f"log2fc_mismatch:expected_{expected:.3f}_vs_{claimed_log2fc:.3f}"
        )
    return issues


def verify_ai_output(payload: str) -> tuple[bool, list[dict[str, str]]]:
    """Audit text output for SSRF/placeholder URLs, bio claim consistency, and stub markers."""
    checks: list[dict[str, str]] = []
    passed = True

    urls = re.findall(r"https?://[^\s\"'<>]+", payload)
    blocked_urls: list[str] = []
    for u in urls:
        ok, _reason = check_url_ssrf(u)
        if not ok:
            blocked_urls.append(u)
    if blocked_urls:
        passed = False
        checks.append(
            {
                "name": "url_ssrf_and_placeholder_scan",
                "status": "FAIL",
                "detail": f"Blocked URLs: {', '.join(blocked_urls[:3])}",
            }
        )
    else:
        checks.append(
            {
                "name": "url_ssrf_and_placeholder_scan",
                "status": "PASS",
                "detail": f"Checked {len(urls)} URLs cleanly",
            }
        )

    bio_m = re.search(
        r"ctrl\s*=\s*(-?[0-9.]+).*?pert\s*=\s*(-?[0-9.]+).*?log2fc\s*=\s*(-?[0-9.]+)",
        payload,
        re.I | re.S,
    )
    if bio_m:
        ctrl, pert, claimed_fc = (
            float(bio_m.group(1)),
            float(bio_m.group(2)),
            float(bio_m.group(3)),
        )
        bio_issues = check_bio_claim(claimed_fc, ctrl, pert)
        ok_fc = len(bio_issues) == 0
        if not ok_fc:
            passed = False
        detail = (
            ", ".join(bio_issues)
            if bio_issues
            else f"Verified log2FC={claimed_fc:.3f} from ctrl={ctrl}, pert={pert}"
        )
        checks.append(
            {
                "name": "bio_perturbation_log2fc_gate",
                "status": "PASS" if ok_fc else "FAIL",
                "detail": detail,
            }
        )

    hedges = re.findall(
        r"\b(TODO|FIXME|placeholder|lorem ipsum|as an AI)\b", payload, re.I
    )
    if hedges:
        passed = False
        checks.append(
            {
                "name": "hallucination_placeholder_gate",
                "status": "FAIL",
                "detail": f"Found markers: {', '.join(hedges[:3])}",
            }
        )
    else:
        checks.append(
            {
                "name": "hallucination_placeholder_gate",
                "status": "PASS",
                "detail": "Zero placeholder or fallback markers",
            }
        )

    return passed, checks


def detect_mode(payload: str) -> str:
    """Infer whether payload is Python code, a math expression, or general AI output."""
    s = payload.strip()
    if any(
        k in s
        for k in ("def ", "import ", "subprocess", "eval(", "exec(", "return ")
    ):
        return "code"
    if ("==" in s or re.match(r"^[0-9a-zA-Z_+\-*/%().,\s=<>]+$", s)) and any(
        op in s for op in ("+", "*", "/", "%", "sum(", "pow(", "==", "=")
    ):
        return "math"
    return "ai_output"


def verify_claim(raw_text: str, mode: str = "auto") -> dict[str, Any]:
    """Run deterministic verification and return a SHA-256 cryptographic receipt."""
    t0 = time.perf_counter()
    clean_text, pii_hits = scrub_secrets(raw_text.strip()[:MAX_INPUT_CHARS])
    resolved_mode = detect_mode(clean_text) if mode == "auto" else mode

    checks: list[dict[str, str]] = []
    if pii_hits:
        checks.append(
            {
                "name": "secret_and_pii_hygiene",
                "status": "FAIL",
                "detail": ", ".join(pii_hits),
            }
        )
        hygiene_ok = False
    else:
        checks.append(
            {
                "name": "secret_and_pii_hygiene",
                "status": "PASS",
                "detail": "Zero secrets or raw emails",
            }
        )
        hygiene_ok = True

    if resolved_mode == "code":
        mode_ok, mode_checks = verify_code(clean_text)
    elif resolved_mode == "math":
        mode_ok, mode_checks = verify_math(clean_text)
    else:
        mode_ok, mode_checks = verify_ai_output(clean_text)
    checks.extend(mode_checks)

    all_ok = hygiene_ok and mode_ok
    verdict = "PASS" if all_ok else "FAIL"
    dt_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    in_hash = hashlib.sha256(clean_text.encode("utf-8")).hexdigest()
    commit = hashlib.sha256(
        f"{SERVER_SEED}:{resolved_mode}:{verdict}:{in_hash}".encode("utf-8")
    ).hexdigest()
    short_id = f"WLT-{commit[:12].upper()}"

    q_params = urllib.parse.urlencode(
        {
            "r": short_id,
            "v": verdict,
            "m": resolved_mode,
            "ms": f"{dt_ms:.3f}",
            "h": commit[:20],
        }
    )
    share_url = f"https://welthus.com/verify?{q_params}"
    github_pr_badge = (
        f"[![Welthus Verified](https://img.shields.io/badge/Welthus_Receipt-{short_id.replace('-', '--')}-0071E3)]"
        f"({share_url}) `{resolved_mode}: {verdict}` (`{dt_ms:.3f} ms`, `sha256:{commit[:12]}`)"
    )

    return {
        "receipt_id": short_id,
        "mode": resolved_mode,
        "verdict": verdict,
        "latency_ms": dt_ms,
        "input_sha256": in_hash,
        "sha256_commitment": commit,
        "checks": checks,
        "share_url": share_url,
        "github_pr_badge": github_pr_badge,
    }
