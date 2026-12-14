# Chat 2 Master Prompt — ActionLock (GHA Guard) & Secret/Dep/License Analyzers

- **Model to Select:** Fast Model (`Flash`) *(switch to Neon only if hitting a tricky YAML parser edge case)*
- **Prerequisite:** Chat 1 complete & passing in `PROJECT_STATE.md`

## Copy & Paste Into Chat 2

```text
Start Chat 2: Build Analyzer #2 (`ActionLock` GitHub Actions Supply-Chain Guard) and Analyzer #3 (Secrets, Slopsquatting Dependencies & Copyleft License Guard) inside `packages/core`.

1. Read `AGENTS.md`, `ARCHITECTURE.md`, `PROJECT_STATE.md`, and `packages/core/src/index.ts` first.
2. Keep ALL code inside `packages/core` 100% browser-compatible (zero Node `fs` imports; use pure-JS `yaml` parser).
3. Build `packages/core/src/analyzers/actionLock.ts`:
   - `AG-GHA-001` (HIGH): Flags mutable third-party `uses: owner/repo@tag` references not pinned to a 40-char commit SHA (ignores local `./` actions and explicitly trusted allowlist if configured), with clear fix guidance.
   - `AG-GHA-002` (CRITICAL): Flags `pull_request_target` workflows checking out untrusted PR head refs or interpolating `${{ github.event.pull_request.title/body/head.ref }}` inside `run:` blocks.
   - `AG-GHA-003` (HIGH): Flags missing top-level/job `permissions:` blocks or `permissions: write-all`.
   - `AG-GHA-004` (MEDIUM): Flags `${{ secrets.* }}` interpolated directly into shell `run:` commands or `curl` URLs instead of `env:` bindings.
   - Export a deterministic `generatePinnedDiff()` helper for auto-fix suggestions.
4. Build `packages/core/src/analyzers/secretsAndEnv.ts`:
   - `AG-SEC-001` (CRITICAL): Detects committed real-looking secrets (GitHub PATs, AWS `AKIA`, Stripe `sk_live_`, OpenAI/Anthropic/Gemini/Apify/Polar/Telegram tokens, PEM private keys) with strict false-positive filters (ignores `.env.example`, placeholder strings like `YOUR_KEY_HERE` / `example` / `xxxx`, and redacts matched secret values in output so findings NEVER echo raw secrets!).
5. Build `packages/core/src/analyzers/depsAndLicense.ts`:
   - `AG-DEP-001` (HIGH): Flags suspicious `postinstall`/`preinstall` shell-download scripts (`curl`, `wget`, `powershell`, `eval`) in `package.json` AND extracts external npm/PyPI package specs for optional slopsquatting registry existence verification (accepting an injected async verifier function so `core` stays pure & testable offline!).
   - `AG-LIC-001` (MEDIUM): Scans `package.json` / `package-lock.json` for copyleft license drift (`GPL`, `AGPL`, `SSPL`, `LGPL` configurable via `PolicyConfig.disallowedLicenses`).
6. Wire all analyzers into `packages/core/src/index.ts`, write comprehensive offline Vitest tests (including secret-redaction assertions and zero-false-positive checks against real clean workflows like our own `.github/workflows/ci.yml`), and verify `npm run build`, `npm run typecheck`, and `npm test` pass 100%.
7. Update `PROJECT_STATE.md`, commit cleanly, and tell me I'm ready for Chat 3 (`PROMPTS/03_cli_and_github_action.md`).
```
