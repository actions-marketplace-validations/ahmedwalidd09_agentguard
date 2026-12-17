# Project State — AgentGuard (`agentguard-ci`)

- **Project #2 Role:** Live-at-17 Open-Source CLI + GitHub Marketplace Action + Netlify Browser Playground → Recurring B2B `Polar.sh` Subscriptions (`$19–$49/mo`) on **March 1, 2027**
- **Current Phase:** Chat 2 Complete → Ready for **Chat 3 (`agentguard-ci` CLI, Bundled GitHub Action & Polar.sh License Gate)**
- **Workspace Path:** `C:\Users\moody\.gemini\antigravity\scratch\agentguard`
- **npm Package Name:** `agentguard-ci` (verified available 2026-12-14)
- **GitHub Remote:** *(To be created & pushed as PUBLIC repo in Chat 5, or private during early dev)*
- **Linked Project #1 Ledger:** `C:\Users\moody\.gemini\antigravity\scratch\halal-tool-factory\infra\ledger-worker`

## Milestone Checklist

| Chat | Milestone | Recommended Model | Status | Unit Tests | Live Publish |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **0** | Council Verdict, Workspace Rules, Architecture & 7 Master Prompts | Gemini 4 Neon | Done (2026-12-14) | N/A | N/A |
| **1** | Monorepo, `packages/core` Engine, MCP Config Guard & Reporters | Gemini 4 Neon | Done (2026-12-14) | 18/18 passed (2 files) | Local |
| **2** | `ActionLock` (GHA Guard) + Secret, License & Slopsquatting Analyzers | Fast (`Flash`) | Done (2026-12-17) | 37/37 passed (5 files) | Local |
| **3** | `agentguard-ci` CLI, Bundled GitHub Action & Polar.sh License Gate | Fast (`Flash`) | Next | — | Local |
| **4** | Client-Side Browser Playground & Docs (`apps/web` for Netlify Free) | Fast (`Flash`) | Pending | — | Local |
| **5** | **Pre-18 Live Beta Launch!** (Public GitHub Action + npm + Netlify `13+`) | Gemini 4 Neon | Pending | — | **LIVE FREE (Age 17!)** |
| **6** | Unified P&L Bridge: Add Polar.sh Standard Webhooks to Project #1 `ledger-worker` | Gemini 4 Neon | Pending | — | Local Wrangler |
| **7** | **March 1, 2027 Monetization Day!** (Activate Polar.sh `$19/$49` + Live P&L) | Gemini 4 Neon | Scheduled (2027-03-01) | — | **LIVE PAID (Age 18!)** |

## Session Log
- **2026-12-14 (Chat 0):** 4-seat adversarial Council evaluated Tracks A–D, vetoed JetBrains (EU DSA home-address doxxing + 3x/yr breakage) and Figma (review jail + zero webhooks), verified 13+ legal live publishing on GitHub/GitHub Marketplace Actions/npm/Netlify, verified `agentguard-ci` available on npm, and scaffolded Project #2 Workspace Brain + all 7 Master Prompts.
- **2026-12-14 (Chat 1):** Scaffolded npm workspaces TypeScript ESM monorepo (`package.json`, `tsconfig.base.json`, `vitest.config.ts`, `.env.example`, `.github/workflows/ci.yml` with SHA-pinned actions and least-privilege `permissions: contents: read`). Built 100% browser-compatible `@agentguard/core` (`packages/core`) with strict Zod schemas (`types.ts`), zero-dependency JSON/JSONC location-preserving parser (`utils/jsonLoc.ts`), Analyzer #1 MCP & AI-Agent Config Guard (`analyzers/mcpConfig.ts`: `AG-MCP-001` through `AG-MCP-005` with secret redaction and exact line/column spans), pure `scanFiles()` runner + rule registry (`index.ts`), and JSON, Markdown (`Checked by AgentGuard` footer), and SARIF 2.1.0 reporters. Verified `npm run build`, `npm run typecheck`, and `npm test` (18/18 tests passed across 2 Vitest suites). Ready for Chat 2 (`PROMPTS/02_actionlock_and_deps.md`).
- **2026-12-17 (Chat 2):** Added pure-JS `yaml` dependency to `@agentguard/core` and built Analyzer #2 `ActionLock` (`analyzers/actionLock.ts`: `AG-GHA-001` through `AG-GHA-004` + deterministic `generatePinnedDiff()` helper), Analyzer #3a Secrets & Env Guard (`analyzers/secretsAndEnv.ts`: `AG-SEC-001` with `.env.example`/placeholder filtering and strict secret redaction), and Analyzer #3b Dependencies, Slopsquatting & Copyleft License Guard (`analyzers/depsAndLicense.ts`: `AG-DEP-001` install-hook detection + `extractPackageSpecs()` + offline-testable `verifyDependenciesForSlopsquatting()` via injected async verifier, and `AG-LIC-001` copyleft license drift configurable via `PolicyConfig.disallowedLicenses` defaulting to `GPL`, `AGPL`, `SSPL`, `LGPL`). Wired all 4 analyzers (12 rules total) into `DEFAULT_ANALYZERS` in `packages/core/src/index.ts`, verified browser compatibility (zero Node built-in imports in `packages/core/src`), and verified `npm run build`, `npm run typecheck`, and `npm test` (37/37 tests passed across 5 Vitest suites). Ready for Chat 3 (`PROMPTS/03_cli_and_github_action.md`).
