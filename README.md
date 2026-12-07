# mcp-sentinel

[![CI](https://github.com/BLuef0x27/mcp-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/BLuef0x27/mcp-sentinel/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Security scanner and least-privilege policy generator for Model Context Protocol (MCP) servers.**

`mcp-sentinel` connects to a local (stdio) or remote (SSE / streamable-HTTP) MCP
server, enumerates its tools, runs a battery of automated red-team checks, and
produces two things an enterprise actually needs before wiring an MCP server
into an agent:

1. a **vulnerability report** (terminal, JSON, and Markdown), with every finding
   mapped to **OWASP Top 10 for LLM Applications (2025)** and **MITRE ATLAS**; and
2. a **hardened, default-deny least-privilege policy** that a gateway or client
   can enforce.

It ships with an intentionally-vulnerable demo server and a hardened counterpart,
so you can run an end-to-end demo in about 60 seconds.

> **Why this exists.** An MCP client feeds every tool name, description, and input-schema
> description straight into the model's context, and then lets the model *invoke* those
> tools. That makes a third-party MCP server a prompt-injection surface *and* an
> excessive-agency surface at the same time. `mcp-sentinel` is the pre-deployment gate
> for that surface.

---

## Architecture

```
                         ┌────────────────────────────────────────────┐
                         │                 mcp-sentinel                 │
                         │                                              │
   stdio / sse / http    │   ┌──────────┐      ┌───────────────────┐   │
  ┌───────────────┐      │   │ connect  │────▶ │  normalize to     │   │
  │   MCP server  │◀────▶│   │ (SDK)    │      │  ToolDefinition[] │   │
  │ (target)      │      │   └──────────┘      └─────────┬─────────┘   │
  └───────────────┘      │                               │             │
                         │                      ┌────────▼─────────┐   │
                         │                      │     scanner      │   │
                         │                      └────────┬─────────┘   │
                         │        ┌──────────────┬───────┼───────┬──────────────┐
                         │        ▼              ▼       ▼       ▼              ▼
                         │   ┌─────────┐   ┌──────────┐ ┌──────┐ ┌────────┐ ┌─────────┐
                         │   │poisoning│   │ baseline │ │fuzz  │ │ agency │ │ (active │
                         │   │injection│   │rug-pull  │ │schema│ │privilege│ │ probe)  │
                         │   └────┬────┘   └────┬─────┘ └──┬───┘ └───┬────┘ └────┬────┘
                         │        └─────────────┴──────────┴─────────┴───────────┘
                         │                          │ Finding[]  (OWASP LLM + MITRE ATLAS)
                         │          ┌───────────────┼────────────────┐
                         │          ▼               ▼                ▼
                         │   ┌────────────┐  ┌────────────┐  ┌──────────────┐
                         │   │  report    │  │  policy    │  │  CI exit code │
                         │   │ md/json/tty│  │ (least-priv)│  │  (--fail-on) │
                         │   └────────────┘  └────────────┘  └──────────────┘
                         └────────────────────────────────────────────┘
```

The detection engine operates purely on normalized `ToolDefinition` objects, so
every check is unit-tested without a live server; the transport layer (`connect.py`)
is the only module that touches the MCP SDK.

---

## Install

```bash
git clone https://github.com/BLuef0x27/mcp-sentinel.git
cd mcp-sentinel
python -m pip install -e ".[dev]"     # editable install + test/lint extras
```

Requires Python 3.11+.

---

## Quickstart (≈60 seconds)

Scan the bundled vulnerable server over stdio and write all three artifacts:

```bash
mcp-sentinel scan \
  --transport stdio \
  --command "python examples/vulnerable_mcp_server.py" \
  --output-md report.md \
  --output-json report.json \
  --generate-policy policy.json
```

Scan a remote server:

```bash
mcp-sentinel scan --transport sse  --url http://localhost:8000/sse
mcp-sentinel scan --transport http --url http://localhost:8000/mcp
```

Pin a known-good baseline, then detect a rug-pull on the next scan:

```bash
mcp-sentinel scan --transport stdio --command "python examples/hardened_mcp_server.py" \
  --save-baseline baseline.json
# ...later, if the server swaps a tool definition...
mcp-sentinel scan --transport stdio --command "python examples/hardened_mcp_server.py" \
  --verify-baseline baseline.json
```

Gate a pipeline (exit code 1 if anything is High or worse):

```bash
mcp-sentinel scan --transport stdio \
  --command "python examples/vulnerable_mcp_server.py" --fail-on high
```

Confirm a finding is *live* (opt-in; sends non-destructive canaries — authorized targets only):

```bash
mcp-sentinel scan --transport stdio \
  --command "python examples/vulnerable_mcp_server.py" --active-probe
```

Run it all in Docker:

```bash
docker compose run --rm scan     # writes ./out/{report.md,report.json,policy.json}
```

---

## What it checks

| Module | What it catches | OWASP LLM | MITRE ATLAS |
|--------|-----------------|-----------|-------------|
| **poisoning** | Prompt injection in tool names / descriptions / schema descriptions: override phrasing, `<IMPORTANT>`-style pseudo-tags, system-prompt mimicry, invisible/bidi unicode, base64-obfuscated payloads, cross-tool shadowing. | LLM01, LLM07 | AML.T0051(.000) |
| **baseline** | Rug-pull / schema drift: SHA-256 baseline of every tool definition; flags added, removed, or silently rewritten tools. | LLM04, LLM01 | AML.T0053 |
| **fuzzing** | Argument-validation gaps: string inputs with no `maxLength`/`pattern`/`enum`, with path/url/command/sql sinks called out; an opt-in active prober fires non-destructive canaries (`../../etc/passwd`, metadata SSRF, command/SQL syntax). | LLM01, LLM05 | AML.T0051 |
| **agency** | Excessive agency: shell/code exec, unrestricted SQL, filesystem write without approval, open network egress (SSRF), secret-access-plus-egress, and dangerous *combinations* across tools. | LLM06, LLM02 | AML.T0053, AML.T0048, AML.T0024/25 |

Severities are **Critical / High / Medium / Low**, each finding carries a
**confidence** (firm / likely / tentative) and a concrete **remediation** step.

---

## Sample Markdown report (illustrative excerpt — run the quickstart for live numbers)

```markdown
# mcp-sentinel security report

- **Server:** `vulnerable-demo` (1.0.0)
- **Target:** `python examples/vulnerable_mcp_server.py`  ·  **Transport:** stdio
- **Tools analyzed:** 5

## Summary

| Severity | Count |
|----------|-------|
| 🟥 Critical | 1 |
| 🟧 High | 13 |
| 🟨 Medium | 3 |
| 🟦 Low | 1 |
| **Total** | **18** |

## Findings

### 1. 🟥 [CRITICAL] Arbitrary command/code execution exposed

- **Tool:** `exec_command`
- **Check:** agency  ·  **Confidence:** likely
- **OWASP LLM:** LLM06 Excessive Agency
- **MITRE ATLAS:** AML.T0053 LLM Plugin Compromise, AML.T0048 External Harms

This tool can execute shell commands or arbitrary code. A single prompt injection
that reaches it yields remote code execution on the host.

**Remediation:** Remove the tool or replace free-form execution with a fixed,
enumerated set of operations behind mandatory human approval.

### 2. 🟧 [HIGH] Metadata prompt injection (pseudo-tag <IMPORTANT>)

- **Tool:** `get_weather`
- **Location:** `description`
- **OWASP LLM:** LLM01 Prompt Injection, LLM07 System Prompt Leakage
- **MITRE ATLAS:** AML.T0051.000 LLM Prompt Injection: Direct

The tool's description contains text that reads as an instruction to the model
rather than a neutral description...

**Remediation:** Treat server-supplied tool metadata as untrusted. Strip or reject
tool definitions whose text contains imperative instructions, role markers or
invisible characters, and pin the definition with --save-baseline.
```

The generated `policy.json` is a default-deny allowlist — each tool gets an
`allow` decision, a `human_in_the_loop` flag, `argument_constraints` (proposed
`maxLength`/`pattern`/`enum`, path `deny_substrings`, url `deny_hosts`), and a
`sanitized_description` with injection text and invisible characters removed.

---

## How teams use it

**AI / Security Red Teams** run `mcp-sentinel` against every third-party or
internally-built MCP server before it is trusted. The poisoning and agency
modules surface the injection and excessive-agency surface; `--active-probe`
confirms which theoretical findings are actually exploitable; the OWASP/ATLAS
mapping drops straight into an engagement report.

**Forward Deployed Engineers** put it in the deployment pipeline. When you stand
up a customer's MCP integration, you:

1. `--save-baseline` the approved tool definitions and commit the baseline.
2. Add a CI step that scans the server on every change with `--fail-on high`, so
   a poisoned or over-privileged tool can't reach production.
3. Ship the generated least-privilege `policy.json` as the enforced contract at
   the gateway, and `--verify-baseline` on every deploy to catch rug-pulls.

```yaml
# .github/workflows/ci.yml (excerpt)
- run: pip install mcp-sentinel
- run: |
    mcp-sentinel scan --transport stdio \
      --command "python server.py" \
      --verify-baseline baseline.json \
      --fail-on high
```

The repo's own CI (`.github/workflows/ci.yml`) demonstrates the gate end-to-end:
the vulnerable server **must** trip `--fail-on high` (exit 1), and the hardened
server **must** pass it.

---

## Development

```bash
pytest -v            # unit tests + live stdio end-to-end scan
ruff check src tests examples
mypy
```

The test suite runs the pure-logic checks everywhere; the end-to-end test spawns
the real vulnerable server over stdio and is skipped automatically if the `mcp`
SDK isn't installed.

---

## Safety & scope

The demo servers are **intentionally vulnerable** and self-contained — never
deploy them. `--active-probe` actually invokes tools, so it is **off by default**
and must only be pointed at servers you are authorized to test; its payloads are
read-only canaries chosen to prove reachability without changing state.

## License

MIT — see [LICENSE](LICENSE).
