# agentguard-ci

**100% deterministic, zero-upload security & supply-chain guardrail for AI-Agent/MCP configs, GitHub Actions workflows, secrets, and AI-generated dependencies.**

- **Zero runtime dependencies** — instant `npx` execution in `< 200ms`.
- **Zero LLM tokens / zero code uploads** — runs 100% locally.
- **12 deterministic rules** covering MCP configs (`mcp.json`, `AGENTS.md`, `.cursorrules`), GitHub Actions SHA pinning & injection (`ActionLock`), leaked secrets, slopsquatting (`--verify-registry`), and copyleft license drift.

## Usage

```bash
# Scan the current repository
npx agentguard-ci scan

# Output Markdown or JSON
npx agentguard-ci scan . --format markdown
npx agentguard-ci scan . --format json --fail-on critical

# Verify npm & PyPI dependencies exist on public registries (sends package names only)
npx agentguard-ci scan . --verify-registry

# Generate a starter .agentguard.json policy file
npx agentguard-ci init

# List all 12 built-in rules
npx agentguard-ci rules
```

## Links

- **GitHub Repository & Full Documentation:** https://github.com/ahmedwalidd09/agentguard
- **Zero-Upload Browser Playground:** https://agentguard-ci.netlify.app
- **GitHub Marketplace Action:** `uses: ahmedwalidd09/agentguard@v1`

## License

MIT
