---
name: welthus-verify
description: Deterministically verify AI code, arithmetic claims, URLs for SSRF, and secret leaks in under 10 ms via Welthus MCP before execution or commit.
---

# Welthus Deterministic Verification Skill

Use this skill whenever an agent generates Python code, numeric or arithmetic claims, external URLs, or text that may contain secrets or placeholders.

## Quick Setup (Claude Code, Cursor, Windsurf)

Install locally in editable or standard mode with zero external runtime dependencies:

```bash
pip install git+https://github.com/welthusai/welthus-mcp.git
```

Add the server to your MCP client config (`~/.claude/mcp.json`, `.cursor/mcp.json`, or Windsurf `mcp_config.json`):

```json
{
  "mcpServers": {
    "welthus": {
      "command": "welthus-mcp"
    }
  }
}
```

Or run directly without modifying global packages:

```json
{
  "mcpServers": {
    "welthus": {
      "command": "python3",
      "args": ["-m", "welthus_mcp.server"]
    }
  }
}
```

## Available MCP Tools

1. `verify_claim(text, mode="auto")`: Auto-detects `code`, `math`, or `ai_output`, runs deterministic checks in under 10 ms, and emits a SHA-256 receipt (`WLT-...`).
2. `verify_code(code)`: Parses Python AST and rejects syntax errors, `eval`, `exec`, `os.system`, `subprocess(..., shell=True)`, `pickle.loads`, and unsafe `yaml.load`.
3. `verify_math(expression)`: Evaluates exact arithmetic and equality claims in a bounded AST sandbox.
4. `verify_ai_output(text)`: Checks URLs against SSRF/loopback/metadata targets, flags `TODO`/`FIXME`/placeholder strings, and validates `ctrl=... pert=... log2fc=...` claims.
5. `check_url_ssrf(url)`: Rejects `localhost`, `.internal`, `.local`, IPv4/IPv6 private CIDRs, link-local `169.254.169.254`, and IPv4-mapped IPv6 loopback addresses.
6. `scrub_secrets(text)`: Detects and redacts API keys, private key headers, and raw email addresses.

## Verification Rule

1. Call `verify_code` before executing generated Python snippets.
2. Call `verify_math` before citing computed sums, combinatorics, or exact equalities.
3. Call `check_url_ssrf` before fetching any agent-supplied or model-generated URL.
4. Call `scrub_secrets` before writing logs, telemetry, or public outputs.
