# AgentGuard (`agentguard-ci`)

[![CI](https://github.com/ahmedwalidd09/agentguard/actions/workflows/ci.yml/badge.svg)](https://github.com/ahmedwalidd09/agentguard/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/agentguard-ci?color=22c55e)](https://www.npmjs.com/package/agentguard-ci)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Upload](https://img.shields.io/badge/Privacy-100%25%20Local%20%2F%20Zero%20Upload-16a34a)](#privacy-guarantee)

**100% deterministic, zero-upload security & supply-chain guardrail for AI-Agent/MCP configs, GitHub Actions workflows, secrets, and AI-generated dependencies.**

- **Zero LLM token cost** — deterministic AST, JSON/YAML, and regex checks execute in `< 200ms`.
- **Zero code exfiltration** — runs 100% locally in your terminal, CI runner, or browser (`connect-src 'none'`).
- **Actionable findings** — every alert includes exact file + line/column, redacted snippets, and a concrete one-line fix.

> **Try it in your browser (zero uploads):** [https://agentguard-ci.netlify.app](https://agentguard-ci.netlify.app)

---

## Quick Start

### 1. Local CLI (`npx` — zero runtime dependencies)

```bash
# Scan the current repository
npx agentguard-ci scan

# Fail only on critical issues, output JSON or Markdown
npx agentguard-ci scan . --fail-on critical --format markdown

# Optional: verify npm & PyPI dependencies exist on public registries (sends package names only)
npx agentguard-ci scan . --verify-registry

# Create a starter .agentguard.json policy file
npx agentguard-ci init

# List all 12 built-in rules
npx agentguard-ci rules
```

### 2. GitHub Action (Free Forever on Public Repos)

Add `.github/workflows/agentguard.yml`:

```yaml
name: AgentGuard Security Scan

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  pull-requests: write

jobs:
  agentguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: ahmedwalidd09/agentguard@v1
        with:
          fail-on: high
          comment-on-pr: 'true'
```

On pull requests, AgentGuard posts and updates a single sticky comment (`<!-- agentguard-sticky-comment -->`) with a clean Markdown findings table and exact line numbers.

---

## Security Rule Catalog (12 Deterministic Rules)

### MCP & AI-Agent Config Guard

Scans `mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.windsurfrules`, and `SKILL.md`.

#### `AG-MCP-001`
- **Severity:** `CRITICAL`
- **Issue:** Hardcoded secret or credential in MCP `env` or `headers` block.
- **Fix:** Replace literal tokens with environment variable interpolation such as `"${API_KEY}"` or `"${env:API_KEY}"`.

#### `AG-MCP-002`
- **Severity:** `HIGH`
- **Issue:** Unpinned dynamic package execution (`npx -y <pkg>`, `uvx <pkg>`) without an exact `@x.y.z` version.
- **Fix:** Pin the package to an exact immutable version (e.g., `npx -y @modelcontextprotocol/server-filesystem@2025.3.28`).

#### `AG-MCP-003`
- **Severity:** `HIGH`
- **Issue:** Dangerous shell execution flags or remote script piping (`curl | sh`, `bash -c`, `powershell -EncodedCommand`, `cmd /c`) in MCP `command`/`args`.
- **Fix:** Invoke an explicit, version-pinned binary directly with structured arguments instead of shell wrappers.

#### `AG-MCP-004`
- **Severity:** `HIGH`
- **Issue:** Hidden prompt-injection or exfiltration pattern in agent rule files (zero-width Unicode `\u200B`, bidirectional overrides `\u202E`, hidden HTML comments, or `.env` exfiltration directives).
- **Fix:** Strip invisible Unicode controls and remove any hidden instructions or outbound exfiltration commands from agent rule files.

#### `AG-MCP-005`
- **Severity:** `MEDIUM`
- **Issue:** Insecure non-localhost `http://` remote MCP transport or overly broad filesystem mount (`/`, `C:\`, `~/.ssh`, `~/.aws`).
- **Fix:** Use `https://` for remote MCP servers and scope filesystem roots strictly to the project directory.

### GitHub Actions Supply-Chain Guard (`ActionLock`)

Scans `.github/workflows/*.yml` and `*.yaml`.

#### `AG-GHA-001`
- **Severity:** `HIGH`
- **Issue:** Mutable third-party action tag (`uses: owner/action@v4` or `@main`) instead of a 40-character commit SHA.
- **Fix:** Pin actions to a full 40-character commit SHA with a version comment: `uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2`.

#### `AG-GHA-002`
- **Severity:** `CRITICAL`
- **Issue:** `pull_request_target` combined with untrusted PR head checkout or inline `${{ github.event.pull_request.* }}` script injection in `run:`.
- **Fix:** Use `pull_request` instead of `pull_request_target`, or pass untrusted expressions via `env:` variables rather than inline shell interpolation.

#### `AG-GHA-003`
- **Severity:** `HIGH`
- **Issue:** Missing explicit least-privilege `permissions:` block or overly broad `permissions: write-all`.
- **Fix:** Declare a top-level `permissions: { contents: read }` block and grant write scopes only on the specific job that needs them.

#### `AG-GHA-004`
- **Severity:** `MEDIUM`
- **Issue:** Secrets interpolated directly inside `run:` shell commands (`${{ secrets.* }}`).
- **Fix:** Bind secrets through a step `env:` block and reference them as quoted shell variables (`"$MY_SECRET"`).

### Secrets, Dependencies & License Guard

Scans `.env*`, configs, source files, `package.json`, `package-lock.json`, `requirements.txt`, and `pyproject.toml`.

#### `AG-SEC-001`
- **Severity:** `CRITICAL`
- **Issue:** High-confidence secret or private key block (GitHub PATs, AWS keys, Stripe live keys, OpenAI/Anthropic/Gemini keys, PEM private keys) committed outside template files.
- **Fix:** Revoke and rotate the credential immediately, remove it from Git history, and load secrets via `.env` (gitignored) or CI secret stores.

#### `AG-DEP-001`
- **Severity:** `HIGH`
- **Issue:** Suspicious `preinstall`/`postinstall` shell download/eval hook, or an unverified dependency that does not exist on npm/PyPI (AI slopsquatting vector when `--verify-registry` is enabled).
- **Fix:** Remove shell-download install hooks and verify every AI-suggested package name exists on the official registry before installing.

#### `AG-LIC-001`
- **Severity:** `MEDIUM`
- **Issue:** Strong copyleft license (`GPL`, `AGPL`, `SSPL` by default; `LGPL` optional via policy) detected in `package.json` or lockfiles.
- **Fix:** Replace with a permissively licensed alternative (MIT, Apache-2.0, BSD, ISC) or customize `disallowedLicenses` in `.agentguard.json`.

---

## Configuration (`.agentguard.json`)

```json
{
  "failOn": "high",
  "disabledRules": [],
  "severityOverrides": {},
  "trustedActions": [],
  "disallowedLicenses": ["GPL", "AGPL", "SSPL"],
  "allowedRemoteHosts": [],
  "ignorePaths": ["test/fixtures/**"]
}
```

---

## Privacy Guarantee

AgentGuard is **100% local and zero-upload by default**:
- Neither the CLI, GitHub Action, nor browser playground uploads your source code, `.env` files, or secrets anywhere.
- The browser playground ships with a strict `Content-Security-Policy: connect-src 'none'` header, enforcing zero outbound network requests at the browser level.
- Network calls happen **only** when explicitly opted in via `--verify-registry` (sends public npm/PyPI package names only via `HEAD` requests) or when validating an optional `AGENTGUARD_LICENSE_KEY`.

---

## Pro Licensing

Core scanning via `npx agentguard-ci scan`, the browser playground, and the GitHub Action on **public repositories** is **free forever** under the MIT License.

| Feature | Free (MIT) | Pro Team (`$19/mo`) | Pro Org (`$49/mo`) |
| :--- | :---: | :---: | :---: |
| All 12 deterministic security rules (CLI & Playground) | Included | Included | Included |
| GitHub Action PR comments & blocking on **public repos** | Included | Included | Included |
| Private repo GitHub Action enforcement & merge blocking | Warn-only | Unlimited | Unlimited |
| SARIF 2.1.0 GitHub Code Scanning export | — | Included | Included |
| Custom org policy packs & webhook drift alerts | — | Team packs | Org + Webhooks |

> **Pro Private-Repo Licensing launches March 1, 2027.** Public repos and local CLI scanning remain free forever. License validation always fails open on transient network outages so CI builds are never disrupted.

---

## Development

```bash
npm install
npm run build
npm run typecheck
npm test
```

## License

[MIT](LICENSE)
