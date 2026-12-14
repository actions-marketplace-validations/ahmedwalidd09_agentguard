# Chat 3 Master Prompt — npm CLI (`agentguard-ci`), GitHub Action & Polar.sh License Gate

- **Model to Select:** Fast Model (`Flash`)
- **Prerequisite:** Chat 2 complete & passing in `PROJECT_STATE.md`

## Copy & Paste Into Chat 3

```text
Start Chat 3: Build the publishable npm CLI (`packages/cli`), bundled GitHub Marketplace Action (`apps/action` + root `action.yml`), and Polar.sh License Key validator (`packages/core/src/license.ts`).

1. Read `AGENTS.md`, `ARCHITECTURE.md`, `PROJECT_STATE.md`, and `packages/core/src/index.ts` first.
2. Build `packages/core/src/license.ts`:
   - Clean Polar.sh License Key validation client (`POST https://api.polar.sh/v1/customer-portal/license-keys/validate` — verify exact current Polar v1 endpoint docs before coding!).
   - Enforces our clean Free vs. Pro split:
     - Public repos & local CLI core scans: **always free**, zero license check needed.
     - Private-repo CI blocking, SARIF export, custom org policy overrides, and Slack/webhook alerts: unlocked by `AGENTGUARD_LICENSE_KEY` (with graceful fail-open warning if Polar API is temporarily unreachable, and clear upgrade link placeholder ready for March 1, 2027).
3. Build `packages/cli` (package name: `agentguard-ci`, executable bin: `agentguard-ci` & `agentguard`):
   - `fsScanner.ts`: Fast repo walker honoring `.gitignore` and `.agentguardignore`, skipping `node_modules`/`.git`/binary files.
   - `registryCheck.ts`: Optional `--verify-registry` flag that checks npm (`https://registry.npmjs.org/<pkg>`) and PyPI (`https://pypi.org/pypi/<pkg>/json`) public endpoints (package names ONLY—zero code uploaded!) to catch AI-hallucinated/slopsquatted packages with polite rate limiting.
   - `cli.ts`: Commands `scan [dir]` (`--format text|json|markdown|sarif`, `--fail-on critical|high|medium`, `--verify-registry`, `--config`), `init` (writes starter `.agentguard.json`), and `rules` (lists all rules & severities).
4. Build `apps/action` + root `action.yml` (Node 20/24 GitHub Action):
   - Uses `esbuild` to bundle a single self-contained `apps/action/dist/index.mjs` so GitHub Marketplace users run it in <3 seconds with zero `npm install` step!
   - Reads repository files, runs `packages/core`, posts/updates a single clean sticky PR comment (`Checked by AgentGuard` badge — never spams duplicate comments), optionally writes SARIF output, and respects `fail-on` severity + Free-Public / Pro-Private licensing.
   - Add a dogfooding step to `.github/workflows/ci.yml` so AgentGuard scans its OWN repo on every push!
5. Write offline Vitest tests for CLI flags/exit codes, license fail-open behavior, and GitHub Action PR-comment generation (mocked GitHub API + Polar API). Verify `npm run build`, `npm run typecheck`, `npm test`, and run `node packages/cli/dist/cli.js scan .` on our own repo (must return 0 critical/high findings!).
6. Update `PROJECT_STATE.md`, commit cleanly, and tell me I'm ready for Chat 4 (`PROMPTS/04_web_playground_site.md`).
```
