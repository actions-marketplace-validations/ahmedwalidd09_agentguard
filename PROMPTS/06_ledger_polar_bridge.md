# Chat 6 Master Prompt — Unified Daily P&L Bridge (Polar.sh Webhooks → Project #1 Ledger Worker)

- **Model to Select:** `Gemini 4 Neon`
- **Prerequisite:** Chat 5 complete (`AgentGuard` v1.0 live free!)

## Copy & Paste Into Chat 6

```text
Start Chat 6: Upgrade Project #1's existing `$0` Cloudflare Worker (`C:\Users\moody\.gemini\antigravity\scratch\halal-tool-factory\infra\ledger-worker`) so ONE unified Daily Telegram P&L Bot tracks BOTH Project #1 (5 Apify Actors) AND Project #2 (AgentGuard Polar.sh recurring B2B subscriptions)!

1. Read `AGENTS.md`, `PROJECT_STATE.md`, AND inspect `C:\Users\moody\.gemini\antigravity\scratch\halal-tool-factory\infra\ledger-worker\src\` (`index.ts`, `crypto.ts`, `schemas.ts`, `schema.sql`, `test/worker.test.ts`).
   *(Reminder: Still pre-March 1, 2027 — verify everything 100% locally via Vitest + `wrangler dev --local` + local D1 SQLite; do NOT create Cloudflare or Polar accounts yet!)*
2. Extend `infra/ledger-worker` cleanly (preserving 100% backwards compatibility with all existing 68 tests in `halal-tool-factory`!):
   - Add Standard Webhooks verification (`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64>` using constant-time Web Crypto HMAC-SHA256 + 5-minute replay window protection) for `POST /webhooks/polar`.
   - Handle Polar.sh events: `order.paid`, `subscription.created`, `subscription.revoked`, and `refund.created` (idempotent on `webhook-id` so retries never double-count revenue!).
   - Store exact settled USD amounts cleanly in D1 (`polar_orders` table or unified `revenue_ledger` view) alongside `usage_events`.
   - Upgrade the `00:00 UTC` Daily Telegram P&L Digest to show a clean breakdown:
     - Total Daily Net USD (Today vs Yesterday)
     - Project #1 (Apify Actors — est. net + runs + 5/5 health)
     - Project #2 (AgentGuard — exact Polar.sh settled sales/MRR + active subs)
     - Daily Opex: `$0.00`
3. Write thorough Vitest unit tests (including valid/invalid Standard Webhook signatures, replay rejection, duplicate `webhook-id` idempotency, refund subtraction, and unified Telegram message formatting) and verify ALL tests pass in `halal-tool-factory` (`npm run typecheck`, `npm test`, `npm run check:quality`, `npm run deploy:dry-run`) + local Wrangler `/__scheduled` smoke test!
4. Commit and push the upgrade to `halal-tool-factory` (`git -c http.sslBackend=openssl push origin main`) and update `PROJECT_STATE.md` in `agentguard`.
5. Tell me we are 100% ready for **March 1, 2027 (Chat 7 — `PROMPTS/07_march1_monetization.md`)**!
```
