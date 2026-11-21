# Private chat on one server

One Linux server runs everything: Caddy (HTTPS), the chat app, PostgreSQL,
Valkey (a Redis-compatible store) and SearXNG (free web search), as five
containers. Only Caddy is reachable
from the internet. It forwards `/chat` and Stripe's `/billing/webhook`. Every
other path returns 404.

Files here:

| File | What it is |
| --- | --- |
| `compose.yaml` | The five containers and their storage |
| `searxng/settings.yml` | SearXNG's settings: JSON output on, no rate limiter, safe search |
| `Dockerfile.chat` | The app image: Node only, no Python helpers |
| `Caddyfile` | HTTPS and the public paths |
| `postgres-init/10-app-role.sh` | Creates the app's own database role on first start |
| `gen-secrets.sh` | Writes `.env` and `app.env` with fresh secrets |
| `backup.sh` | Nightly database copy, kept 14 days |

## What you need first

- A small Linux server with a public IPv4 address. The earlier pick was an OVH
  VPS in Beauharnois. Ubuntu 24.04 is assumed below.
- A domain, with an `A` record for the chat host (for example
  `chat.example.com`) pointing at the server.
- Docker Engine with the Compose plugin, installed from Docker's own guide:
  <https://docs.docker.com/engine/install/ubuntu/>
- Accounts and keys (see "Settings to fill in").

## First start

1. Open the firewall for SSH, HTTP and HTTPS: TCP 22, 80, 443 and UDP 443.
   Docker publishes only Caddy's ports.
2. Put the code on the server, for example in `/opt/private-chat`.
3. Make the secrets (it refuses to overwrite existing files):

   ```bash
   cd /opt/private-chat/deploy && ./gen-secrets.sh chat.example.com you@example.com
   ```

4. Fill in the top part of `deploy/app.env` (see below). Leave the generated
   part alone. Changing it later signs everyone out and can lock existing
   accounts out of their data.
5. Start it:

   ```bash
   cd /opt/private-chat/deploy && docker compose up -d --build
   ```

6. Check it:
   - `docker compose ps`: `app`, `postgres` and `valkey` show `healthy`.
   - `docker compose logs app --tail 50`: no start-up errors. The app refuses
     to start, and says which setting is missing, if `app.env` is incomplete.
   - Open `https://chat.example.com/chat`. Caddy fetches the certificate on
     the first visit, which can take a few seconds.
   - Sign in with your own email, send a prompt, and check the side panel
     says "Encrypted · hardware verified".

## Settings to fill in (`app.env`)

| Setting | Where it comes from |
| --- | --- |
| `FREE_CHAT_UPSTREAM_API_KEY` | A Phala Confidential AI key from an account with credit. Use a new key, not one shared in chat. |
| `RESEND_API_KEY`, `REPORTS_FROM` | Resend: verify your domain, make a key, and use a sender on that domain such as `sign-in@example.com`. |
| `STRIPE_SECRET_KEY` | Stripe dashboard, Developers → API keys. |
| `STRIPE_PRICE_CHAT_PLUS`, `STRIPE_PRICE_CHAT_PRO` | Two monthly prices ($10 and $20) on one product. |
| `STRIPE_WEBHOOK_SECRET` | Add a webhook endpoint `https://chat.example.com/billing/webhook` with the events `checkout.session.completed`, `customer.subscription.updated` and `customer.subscription.deleted`, then copy its signing secret. |
| `BRAVE_SEARCH_API_KEY` | Optional. Web search already works through the server's own SearXNG, free. A Brave Search API key adds a paid fallback (about $5 per 1,000 searches) for when SearXNG's upstream engines rate-limit the server or find nothing. Search terms go to SearXNG's engines or Brave, outside the encrypted path. |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` | Optional. A Cloudflare Turnstile widget for the chat domain adds a bot check to sign-in. |

Also turn on Stripe's customer portal (Settings → Billing → Customer portal),
because "Manage subscription" opens it.

Try the whole payment path with Stripe test keys first. Switch to live keys
only after a test purchase changes the plan in the chat.

After editing `app.env`, apply it with `docker compose up -d`.

## Backups

```bash
crontab -e
```

Add this line (it runs at 03:15 every night):

```text
15 3 * * * /opt/private-chat/deploy/backup.sh >> /var/log/private-chat-backup.log 2>&1
```

Copies land in `deploy/backups/` on the same disk. Copy that folder off the
server as well, or a lost disk loses the backups too.

To restore a copy into an empty database:

```bash
cd /opt/private-chat/deploy && docker compose exec -T postgres pg_restore -U postgres -d sentinel --clean --if-exists < backups/FILE.dump
```

## Updating

```bash
cd /opt/private-chat && git pull && cd deploy && docker compose up -d --build
```

The app creates and updates its own tables on start.

## What is and is not checked yet

Checked on a development Mac, without a Docker daemon:

- Compose reads both env files.
- The signing key arrives with its line breaks intact, and Node accepts it.
- The app does not receive the PostgreSQL superuser password.
- Only Caddy publishes ports.
- `gen-secrets.sh` refuses to overwrite and writes owner-only files.
- The production settings check passes with `SENTINEL_OUTBOX_LOCAL_ARCHIVE`.

Not yet checked: building the image, the first boot of all five containers, SearXNG's answers from the server's address,
Caddy fetching a certificate, and a real Stripe test purchase. Do the checks
in "First start" step 6 on the server.
