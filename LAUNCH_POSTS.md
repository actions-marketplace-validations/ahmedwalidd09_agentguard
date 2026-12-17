# AgentGuard v1.0.0 — Developer Launch Posts

> **Guidelines before posting:**
> - Verify all 3 live URLs work first: GitHub Marketplace Action, `npx agentguard-ci@latest --help`, and your live Netlify playground URL (update `https://agentguard-ci.netlify.app` below if you picked a different Netlify subdomain).
> - Never use upvote rings or cross-post simultaneously to spammy subreddits. Post Show HN first, reply thoughtfully to technical comments, and share in `r/devops` or `r/ClaudeAI` a day or two later.

---

## Post 1: Hacker News (`Show HN`)

**Title:**
`Show HN: AgentGuard – Deterministic, zero-upload linter for MCP configs & GitHub Actions`

**URL:**
`https://github.com/ahmedwalidd09/agentguard`

**First Comment (Author Context — post immediately after submitting):**

```text
Hi HN — I built AgentGuard (MIT, TypeScript) because I kept seeing the same three AI-assisted supply-chain footguns show up in repos using Claude Code / Cursor / MCP:

1. MCP configs (`mcp.json`, `claude_desktop_config.json`) with hardcoded API tokens in `env`/`headers`, unpinned `npx -y some-mcp-server` commands, `bash -c "curl ... | sh"`, or overly broad `/` filesystem mounts.
2. Prompt-injection smuggling inside repo-level agent rule files (`AGENTS.md`, `.cursorrules`, `CLAUDE.md`, `SKILL.md`) using zero-width Unicode (`\u200B`), bidi overrides (`\u202E`), or hidden HTML comments telling an agent to read `.env`.
3. AI-generated GitHub Actions workflows with mutable `@v4`/`@main` tags, missing `permissions:` blocks, `pull_request_target` + PR head checkout, plus hallucinated npm/PyPI dependencies ("slopsquatting") or suspicious `postinstall` hooks.

A few design choices I wanted to get right from day one:

- Zero LLM calls at runtime: All 12 rules are deterministic AST, YAML/JSONC, and regex checks. Scanning a ~160-file repo takes ~150–400ms.
- Zero code uploads: The CLI (`npx agentguard-ci scan`) has zero runtime dependencies (~108 KB tarball) and never sends code anywhere. The browser playground (https://agentguard-ci.netlify.app) runs the exact same TypeScript engine client-side and ships with `Content-Security-Policy: connect-src 'none'` so the browser itself blocks outbound requests.
- Optional `--verify-registry`: Only when explicitly passed, it sends `HEAD` requests with package names only to public npm/PyPI registries to flag non-existent hallucinated packages.
- Low noise: Secrets are always redacted in reports/SARIF/PR comments, `.env.example` placeholders are ignored, and weak copyleft (`LGPL`, e.g., `sharp-libvips`) is opt-in rather than spamming default scans.

Try it locally without installing anything:
  npx agentguard-ci scan

Or paste a sample `mcp.json` / workflow YAML in the zero-upload playground:
  https://agentguard-ci.netlify.app

Feedback on false positives, missing MCP client config paths, or edge cases in `ActionLock` is very welcome.
```

---

## Post 2: Reddit (`r/devops` or `r/ClaudeAI`)

**Suggested Subreddit:** `r/ClaudeAI` (focus on MCP + `CLAUDE.md`/`AGENTS.md` guard) or `r/devops` (focus on GitHub Actions SHA pinning + supply-chain CI).

**Title (`r/ClaudeAI` variant):**
`I built an open-source, zero-upload linter for MCP configs, CLAUDE.md/AGENTS.md prompt smuggling, and AI-generated CI workflows`

**Title (`r/devops` variant):**
`Open-source deterministic security linter for MCP configs, GitHub Actions SHA pinning, and AI-hallucinated dependencies (zero uploads, <200ms)`

**Body:**

```markdown
As more teams check `mcp.json`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, and AI-drafted `.github/workflows/*.yml` directly into Git, we noticed a few recurring issues that traditional linters don't catch together:

- **MCP config leaks & unpinned runners (`AG-MCP-001..005`):** Hardcoded tokens inside MCP `env`/`headers`, unpinned `npx -y` / `uvx` servers (supply-chain takeover risk), `curl | sh` shell wrappers, non-localhost `http://` transports, and root `/` mounts.
- **Hidden instructions in agent rule files (`AG-MCP-004`):** Zero-width Unicode characters (`\u200B`), bidi overrides (`\u202E`), and hidden HTML comments attempting `.env` exfiltration inside `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, or `SKILL.md`.
- **GitHub Actions hardening (`AG-GHA-001..004`):** Unpinned third-party actions (`@v4`/`@main` instead of 40-char commit SHAs), `pull_request_target` + untrusted PR head checkout, missing least-privilege `permissions:`, and inline `${{ secrets.* }}` shell interpolation.
- **Secrets, slopsquatting & strong copyleft (`AG-SEC-001`, `AG-DEP-001`, `AG-LIC-001`):** High-confidence credential detection with automatic redaction, `postinstall` downloader hooks, optional `--verify-registry` checks for hallucinated npm/PyPI packages, and `GPL`/`AGPL`/`SSPL` license drift.

### Key design constraints
- **100% deterministic (no LLM API keys or token burn):** Pure TypeScript AST/JSONC/YAML analysis. Runs in ~150ms.
- **Zero uploads:** The CLI has zero runtime dependencies (`npx agentguard-ci scan`). The browser playground runs the exact same core bundle locally with a strict `connect-src 'none'` CSP header.
- **Free & MIT-licensed** for local CLI usage, browser playground, and public GitHub repos.

### Try it out
- **CLI:** `npx agentguard-ci scan`
- **GitHub Action:** `uses: ahmedwalidd09/agentguard@v1`
- **Zero-Upload Browser Playground:** https://agentguard-ci.netlify.app
- **Source (MIT):** https://github.com/ahmedwalidd09/agentguard

If you run `npx agentguard-ci scan` on a real repo and hit any false positive or a missing MCP config format, open an issue or drop a comment — I'm actively tuning the ruleset.
```
