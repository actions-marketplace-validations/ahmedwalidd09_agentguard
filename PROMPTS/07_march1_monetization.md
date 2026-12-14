# Chat 7 Master Prompt — March 1, 2027 Monetization Day! (Polar.sh Recurring B2B Activation)

- **Model to Select:** `Gemini 4 Neon`
- **Prerequisite:** Today is **March 1, 2027 or later** (you are officially 18!), Project #1's Cloudflare Worker (`infra/ledger-worker`) is deployed live, and Chat 6 passed 100%.

## Copy & Paste Into Chat 7

```text
Happy 18th Birthday — time to monetize AgentGuard! Start Chat 7 (Polar.sh Activation & Unified Live P&L).

1. Read `AGENTS.md`, `ARCHITECTURE.md`, and `PROJECT_STATE.md`.
2. Walk me step-by-step through my one-time legal 18+ Polar.sh setup (wait for my confirmation at each step):
   - Create my **Polar.sh** account (Starter plan: `$0/mo`, 5% + `$0.50`, Merchant of Record handling global VAT/tax automatically) and complete Stripe Connect Express KYC + bank/IBAN payout linking with my real 18+ ID.
   - Create two recurring B2B products with automatic **Polar License Keys** enabled:
     - **AgentGuard Pro Team** (`$19/mo` or `$190/yr`)
     - **AgentGuard Organization** (`$49/mo` or `$490/yr`)
   - Configure Polar.sh Standard Webhook pointing to `https://halal-tool-factory-ledger.<subdomain>.workers.dev/webhooks/polar` for `order.paid`, `subscription.created`, `subscription.revoked`, and `refund.created`, and save `POLAR_WEBHOOK_SECRET` via `wrangler secret put POLAR_WEBHOOK_SECRET`.
3. Update `apps/web` pricing buttons and `packages/core/src/license.ts` upgrade URLs with the real live Polar.sh checkout links + Polar Organization ID, test end-to-end with Polar Sandbox/test checkout, and verify the live webhook lands in D1 and appears in the Daily Telegram P&L Digest!
4. Publish `agentguard-ci` `v1.1.0` to npm + `v1` tag on GitHub Marketplace + redeploy `apps/web` on Netlify (optionally attaching a custom domain with a 1-line `301!` redirect in `netlify.toml`!).
5. Update `PROJECT_STATE.md` to `LIVE MONETIZED`, commit & push cleanly, and confirm BOTH Project #1 (Apify Actors) and Project #2 (AgentGuard MRR) are now reporting automatically to my phone every midnight UTC!
```
