# Technical Architecture — AgentGuard (`agentguard-ci`)

## 1. Strategic Overview
- **Goal:** Build an organic-distribution developer security guardrail that launches **FREE v1.0 live THIS WEEK** (legal at age 17 on GitHub 13+, GitHub Marketplace Free Actions 13+, npm 13+/16+, and Netlify Free 13+/16+) to compound real GitHub stars, npm installs, and SEO age for 77 days—then switches on **Polar.sh recurring B2B team subscriptions (`\$19/mo` Team, `\$49/mo` Org)** on **March 1, 2027** (age 18).
- **Fixed Monthly Cost:** `\$0/month` (GitHub Free + npm Free + Netlify Free Commercial Tier + shared Cloudflare Worker D1 ledger from Project #1).
- **Unified Daily P&L:** Polar.sh Standard Webhooks (`order.paid`, `subscription.created`, `refund.created`) plug directly into Project #1's existing `C:\Users\moody\.gemini\antigravity\scratch\halal-tool-factory\infra\ledger-worker` so ONE Daily Telegram P&L Bot reports both Project #1 (5 Apify Actors) and Project #2 (`AgentGuard` MRR) every day at `00:00 UTC`.

## 2. Monorepo Directory Structure
```text
agentguard/
├── AGENTS.md                          # Auto-loaded workspace rules
├── ARCHITECTURE.md                    # This technical blueprint
├── PROJECT_STATE.md                   # Living progress tracker
├── package.json                       # npm workspaces root + scripts
├── tsconfig.base.json                 # Strict ESM TypeScript config
├── vitest.config.ts                   # Shared Vitest runner
├── .env.example                       # Optional dev/license env vars
├── action.yml                         # Root GitHub Marketplace Action definition (13+ publishable!)
├── PROMPTS/                           # Master copy-paste prompts (Chats 1–7)
├── packages/
│   ├── core/                          # Pure isomorphic TypeScript scanner (runs in Node AND Browser!)
│   │   ├── src/
│   │   │   ├── types.ts               # Finding, Severity, RuleId, ScanReport, PolicyConfig
│   │   │   ├── analyzers/
│   │   │   │   ├── mcpConfig.ts       # Analyzer #1: mcp.json, claude_desktop_config, AGENTS.md, .cursorrules
│   │   │   │   ├── actionLock.ts      # Analyzer #2: .github/workflows/*.yml SHA pinning, permissions, injection
│   │   │   │   ├── secretsAndEnv.ts   # Analyzer #3a: High-entropy & prefix secret leaks (.env, configs, code)
│   │   │   │   └── depsAndLicense.ts  # Analyzer #3b: Slopsquatting / hallucinated pkg check + GPL/AGPL license drift
│   │   │   ├── reporters/
│   │   │   │   ├── json.ts            # Machine-readable JSON report
│   │   │   │   ├── markdown.ts        # Zero-noise PR comment + badge (`Checked by AgentGuard`)
│   │   │   │   └── sarif.ts           # SARIF 2.1.0 for GitHub Code Scanning / Security tab
│   │   │   ├── license.ts             # Polar.sh License Key validator (with offline grace & free public-repo bypass)
│   │   │   └── index.ts
│   │   └── test/
│   └── cli/                           # Publishable npm package (`agentguard-ci` -> `npx agentguard-ci scan`)
│       ├── src/
│       │   ├── cli.ts                 # Subcommands: scan, init, pin-actions, explain
│       │   ├── fsScanner.ts           # Fast local repo walker honoring .gitignore + .agentguardignore
│       │   └── registryCheck.ts       # Optional online slopsquatting verification against public npm/PyPI APIs
│       └── test/
├── apps/
│   ├── action/                        # Bundled GitHub Action entrypoint (`dist/index.mjs` committed/built via esbuild)
│   │   ├── src/index.ts               # Reads PR diff/repo, posts sticky PR comment, uploads SARIF, enforces fail-on-severity
│   │   └── test/
│   └── web/                           # 100% Client-Side Browser Playground & Docs (Vite + React/Vanilla TS -> Netlify Free)
│       ├── src/                       # Paste mcp.json / workflow YAML / package.json -> instant zero-upload audit!
│       └── netlify.toml               # Clean headers, SPA fallback, future 301 redirect ready
└── .github/
    └── workflows/
        ├── ci.yml                     # Typecheck + unit tests + dogfooding AgentGuard on itself!
        └── release.yml                # Automated npm + GitHub Release publishing on `v*` tag
```

## 3. The 3 Core Security Analyzers (100% Deterministic, Zero LLM Cost)

### Analyzer #1: MCP & AI-Agent Config Guard (`mcpConfig.ts`)
Scans `mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, and `.windsurfrules`:
- `AG-MCP-001` (**CRITICAL**): Hardcoded API keys/tokens/secrets in MCP server `env` or `headers` blocks instead of `${ENV_VAR}` references.
- `AG-MCP-002` (**HIGH**): Unpinned dynamic package execution (`npx -y <pkg>`, `uvx <pkg>` without exact `@x.y.z` version pinning — supply-chain takeover vector).
- `AG-MCP-003` (**HIGH**): Dangerous shell/command-execution flags or piping remote URLs (`curl | sh`, `bash -c`, `powershell -EncodedCommand`, `cmd /c`) inside MCP server `command`/`args`.
- `AG-MCP-004` (**HIGH**): Suspicious hidden prompt-injection / exfiltration patterns in agent rule files (`AGENTS.md`, `.cursorrules`, `SKILL.md`) — zero-width Unicode smuggling (`\u200B`, bidirectional overrides `\u202E`), hidden HTML comments instructing secret exfiltration, or instructions to ignore safety rules / curl local `.env`.
- `AG-MCP-005` (**MEDIUM**): Insecure remote MCP transport (`http://` non-localhost endpoints) or wildcard filesystem/root mount paths (`/`, `C:\`, `~/.ssh`, `~/.aws`).

### Analyzer #2: GitHub Actions Supply-Chain Guard (`actionLock.ts`)
Scans `.github/workflows/*.yml` and `*.yaml`:
- `AG-GHA-001` (**HIGH**): Mutable third-party action tag (`uses: owner/action@v3` or `@main`) instead of a pinned 40-char commit SHA.
- `AG-GHA-002` (**CRITICAL**): `pull_request_target` combined with untrusted PR head checkout (`ref: ${{ github.event.pull_request.head.sha }}`) or inline `${{ github.event.pull_request.title/body }}` script injection in `run:`.
- `AG-GHA-003` (**HIGH**): Missing explicit least-privilege `permissions:` block or `permissions: write-all`.
- `AG-GHA-004` (**MEDIUM**): Secrets interpolated directly into shell command strings or `curl` commands rather than `env:` bindings.

### Analyzer #3: AI-Slop Dependency, License & Secret Guard (`secretsAndEnv.ts`, `depsAndLicense.ts`)
Scans `.env*`, source configs, `package.json`, lockfiles, and `requirements.txt`:
- `AG-SEC-001` (**CRITICAL**): Known secret patterns (GitHub PAT `ghp_`/`github_pat_`, AWS `AKIA`, Stripe `sk_live_`, OpenAI/Anthropic/Gemini keys, private PEM blocks, Telegram bot tokens, Polar/Apify tokens) committed outside `.env.example`.
- `AG-DEP-001` (**HIGH**): **Slopsquatting / Hallucinated Package Guard** — flags suspicious/non-existent npm or PyPI package names (verified cleanly via optional `--verify-registry` public HEAD check) or `postinstall` shell-download scripts.
- `AG-LIC-001` (**MEDIUM**): Copyleft license drift (detects `GPL`, `AGPL`, `SSPL` dependencies introduced in `package.json` / lockfiles against configurable org allowlist).

## 4. Monetization & Free vs. Pro Split (Activated March 1, 2027 via Polar.sh)
| Capability | Free Tier (Public Repos + Local CLI — Live Now at 17!) | Pro Team (`\$19/mo`) / Org (`\$49/mo`) via Polar.sh (March 1, 2027) |
| :--- | :---: | :---: |
| All 3 Core Analyzers locally (`npx agentguard-ci scan`) | Included | Included |
| Browser Zero-Upload Playground (Netlify Free) | Included | Included |
| GitHub Action PR Comments on **Public** Repos | Included | Included |
| GitHub Action Enforcement on **Private** Org Repos | Warn-only / 1 repo trial | Full CI Blocking + Unlimited Private Repos |
| SARIF 2.1.0 GitHub Security Tab + Custom Org Policy Rules | — | Included |
| Automated Slack/Discord/Webhook Compliance Alerts | — | Included (Org tier) |
