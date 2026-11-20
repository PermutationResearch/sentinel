# Key rotation runbook

Operational steps for rotating credentials without unnecessary downtime. Automate reminders (calendar or ticket) only after this manual process is stable.

## 1. Admin API key (`ADMIN_API_KEY`)

1. Generate a new random secret (≥ 32 characters; use a password manager or `openssl rand -hex 32`).
2. Deploy with **both** keys temporarily: the app accepts a single `ADMIN_API_KEY` env var, so use a **short overlap window**:
   - Set the new key in your secret store and deploy.
   - Revoke old sessions that relied on the old key (they will start receiving 401/403).
3. If you use **`ADMIN_IP_ALLOWLIST`**, no change is required unless operators’ IPs change.
4. Audit: confirm `GET /health` and a read-only admin check (e.g. `GET /admin/metrics`) succeed with the new key from an allowed network.
5. Remove the old key from backups, runbooks, and CI secrets.

## 2. Tenant API keys (email / Privy users)

- Keys are issued by your auth flows (`POST /auth/register`, `POST /auth/privy`). There is no global “rotate all tenant keys” switch.
- To rotate a tenant key: add an operator or self-service **re-issue** path in your product (new key, invalidate old mapping in `store`), or have the user re-register if policy allows.
- Document per-tenant rotation in your customer-facing security page if you commit to SLAs.

## 3. Stripe

- Rotate **`STRIPE_SECRET_KEY`** in the Stripe Dashboard (roll keys) and update deployment env; use overlapping validity if Stripe supports it for your integration.
- **`STRIPE_WEBHOOK_SECRET`**: when creating a new webhook endpoint or rolling signing secret, update env and verify with a test event before revoking the old secret.

## 4. Proxy / encryption (`PROXY_ENCRYPTION_KEY`)

- If you rotate this, existing stored proxy tokens and encrypted fields may become unreadable. Plan a maintenance window: re-issue proxy tokens after rotation, or accept forced re-registration of proxy clients.

## 5. Privy, Resend, RPC / wallet keys

- Follow each provider’s rotation UI. Update env vars and deploy; run `GET /onboarding/checklist` with a test API key after deploy.

## 6. Observability and SIEM

- After rotation, watch structured logs for `sentinel.security.auth_lockout` and elevated 401/403 rates on `/auth/*` and admin routes.
- Point log drain (Datadog, CloudWatch, etc.) at the same project that receives GitHub Dependabot / CodeQL alerts so dependency and static findings sit beside runtime signals.

## 7. CI secrets

- Update GitHub Actions (or other CI) secrets when rotating **`ADMIN_API_KEY`** used in smoke jobs. Keep smoke admin keys **non-production** and scoped.
