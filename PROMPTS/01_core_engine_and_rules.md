# Chat 1 Master Prompt — Core Scanner Engine & MCP Config Guard

- **Model to Select:** `Gemini 4 Neon`
- **Prerequisite:** Active Workspace set to `C:\Users\moody\.gemini\antigravity\scratch\agentguard`

## Copy & Paste Into Chat 1

```text
Start Chat 1 (Core Scanner Engine & MCP Config Guard) for AgentGuard.

1. Read `AGENTS.md`, `ARCHITECTURE.md`, and `PROJECT_STATE.md` completely first.
2. Scaffold the npm workspaces TypeScript monorepo (`package.json`, `tsconfig.base.json`, `vitest.config.ts`, `.env.example`, `.github/workflows/ci.yml`). Keep `packages/core` 100% browser-compatible (zero Node `fs` imports inside `packages/core` so `apps/web` can run the exact same scanner client-side with zero uploads!).
3. Build `packages/core`:
   - `types.ts`: Strict Zod-validated types for `VirtualFile`, `Finding`, `Severity` (`critical`|`high`|`medium`|`low`), `ScanOptions`, `PolicyConfig`, `ScanReport`, and `RuleDefinition`.
   - `analyzers/mcpConfig.ts` (Analyzer #1 — MCP & AI-Agent Config Guard):
     - `AG-MCP-001` (CRITICAL): Hardcoded tokens/keys inside MCP `env`/`headers` blocks instead of `${VAR}` references.
     - `AG-MCP-002` (HIGH): Unpinned dynamic commands (`npx -y <pkg>`, `uvx <pkg>` without explicit version pinning).
     - `AG-MCP-003` (HIGH): Dangerous shell/remote-pipe commands (`curl | sh`, `bash -c`, `powershell -EncodedCommand`, `cmd /c`) inside MCP config `command`/`args`.
     - `AG-MCP-004` (HIGH): Prompt-injection / smuggling in `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.windsurfrules`, `SKILL.md` (zero-width Unicode `\u200B`/`\u202E`, hidden HTML comments requesting secret exfiltration or ignoring instructions).
     - `AG-MCP-005` (MEDIUM): Insecure non-localhost `http://` remote MCP URLs or overly broad root/SSH/AWS filesystem mounts.
   - `reporters/json.ts`, `reporters/markdown.ts` (clean PR comment table + `Checked by AgentGuard` footer), and `reporters/sarif.ts` (valid SARIF 2.1.0 schema).
   - `index.ts`: Pure `scanFiles(files, options)` runner + rule registry.
4. Write thorough offline Vitest unit tests in `packages/core/test/` covering positive detections, clean-file zero-false-positive checks, exact line numbers, and JSON/Markdown/SARIF reporter validity.
5. Run `npm install`, `npm run build`, `npm run typecheck`, and `npm test`; confirm 100% pass.
6. Update `PROJECT_STATE.md`, commit cleanly to Git, and tell me I'm ready for Chat 2 with `Flash` (`PROMPTS/02_actionlock_and_deps.md`).
```
