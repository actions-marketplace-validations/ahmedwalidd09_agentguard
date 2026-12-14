# AgentGuard — Always-On Workspace Rules

You are working on **AgentGuard** (`agentguard-ci`), an open-source, 100% Halal, deterministic security & supply-chain guardrail for **AI-Agent/MCP configs, GitHub Actions workflows, and AI-generated dependencies**.

- **Pre-18 Live Beta (Dec 2026 – Feb 2027):** Developer is 17 until **March 1, 2027**. Public **FREE** publishing on **GitHub (13+)**, **GitHub Marketplace Free Actions (13+)**, **npm (13+ / 16+ privacy)**, and **Netlify Free (13+ / 16+ privacy)** is 100% legal today!
- **Paid Monetization Gate (March 1, 2027):** **NEVER** instruct the user to open Polar.sh, Stripe, PayPal, Wise, or Cloudflare accounts before **March 1, 2027**, and never suggest falsifying age or KYC info. Build and test the Polar.sh license-validation + webhook integration cleanly offline/locally now, and activate paid billing on March 1, 2027.

## 1. Mandatory Session Startup & Handoff Protocol
1. At the start of every chat, read `PROJECT_STATE.md` and `ARCHITECTURE.md` before writing code.
2. Focus strictly on the single milestone assigned to this chat—do not jump ahead.
3. Before finishing any chat:
   - Run `npm run typecheck` and `npm test` and verify 0 errors.
   - Update `PROJECT_STATE.md` with exact deliverables, test counts, and the next chat number.
   - Commit cleanly to Git (never commit `.env` or secrets). Note on Windows in this environment: when running `git push` / `git pull` over HTTPS, pass `-c http.sslBackend=openssl` so Git honors `GIT_SSL_CAINFO` with full TLS verification.
   - End with the exact next step: open a fresh chat, select the recommended model, and paste the next `PROMPTS/0X_*.md` file.

## 2. Halal, Privacy & Ethical Guardrails (Non-Negotiable)
- Pure defensive software security & supply-chain hygiene: 100% Halal, zero *riba*, zero *maisir*, zero haram ads, zero deceptive dark patterns.
- **Zero Telemetry / Zero Code Exfiltration by Default:** The CLI, GitHub Action, and browser playground run **100% locally / client-side**. Never upload user source code, `.env` files, or secrets to any remote server! Only optional explicit package-existence checks (public npm/PyPI registry HEAD/GET requests for package names only, never file contents) or optional Polar.sh license-key validation calls may hit the network.
- **Zero False-Positive Spam:** Every security rule must have clear severity (`critical` | `high` | `medium` | `low`), deterministic AST/regex/JSON/YAML matching (NO LLM token burn at runtime!), exact file + line number, and a concrete one-line fix suggestion.

## 3. Engineering Standards
- **Stack:** Strict TypeScript (ESM, Node `>=22.15.0`), `vitest`, `zod`, zero headless browsers, zero heavy runtime dependencies.
- **Bundle Speed:** CLI and GitHub Action must execute in `< 3 seconds` on typical repos; browser playground (`apps/web`) must run 100% client-side with zero backend servers (`\$0/mo` on Netlify Free).
- **Business Model Hygiene (Free Public / Paid Private-Repo Pro):**
  - Core scanning on **public repos** and local `npx agentguard-ci scan` is **free forever** (MIT core) to maximize organic GitHub/npm adoption.
  - Pro features gated cleanly by `AGENTGUARD_LICENSE_KEY` (Polar.sh License Keys, activated March 1, 2027): private-repo org policy packs, custom rule overrides, SARIF compliance export, Slack/webhook drift alerts, and PR merge-blocking gates for private org repos.
  - License validation must gracefully fail-open with a clear notice if Polar's API is unreachable (never break a paying customer's CI build due to transient network glitches!).
