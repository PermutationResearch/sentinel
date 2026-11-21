#!/bin/sh
# Makes deploy/.env and deploy/app.env with fresh random secrets.
# Usage: ./gen-secrets.sh chat.example.com you@example.com
#
# It never overwrites: if either file exists it stops, because replacing the
# secrets of a running server would lock out every account and break the
# database password. Needs OpenSSL with Ed25519 (any OpenSSL 3; set OPENSSL to
# pick a binary).
set -eu

domain="${1:-}"
email="${2:-}"
if [ -z "$domain" ] || [ -z "$email" ]; then
	echo "usage: $0 <chat domain> <contact email for HTTPS certificates>" >&2
	exit 64
fi

cd "$(dirname "$0")"
for f in .env app.env; do
	if [ -e "$f" ]; then
		echo "deploy/$f already exists; not touching it" >&2
		exit 1
	fi
done

openssl_bin="${OPENSSL:-openssl}"
rand() { "$openssl_bin" rand -hex 32; }

key_pem="$("$openssl_bin" genpkey -algorithm ed25519 2>/dev/null)" || {
	echo "this OpenSSL cannot make Ed25519 keys; set OPENSSL to an OpenSSL 3 binary" >&2
	exit 1
}
# One line, with \n escapes, inside double quotes: Compose turns them back
# into line breaks when it reads app.env.
key_line="$(printf '%s\n' "$key_pem" | awk 'BEGIN { ORS = "" } { if (NR > 1) print "\\n"; print }')"

umask 077

cat > .env <<EOF
# Read by Docker Compose. Keep this file private.
CHAT_DOMAIN=$domain
ACME_EMAIL=$email
POSTGRES_PASSWORD=$(rand)
APP_DB_PASSWORD=$(rand)
REDIS_PASSWORD=$(rand)
SEARXNG_SECRET=$(rand)
EOF

cat > app.env <<EOF
# Given to the app only. Keep this file private.

# ---- Fill these in before the first start ----
# Model provider (Phala Confidential AI) and its key.
FREE_CHAT_PROVIDER=phala
FREE_CHAT_UPSTREAM_API_KEY=
# Name shown on the chat page.
CHAT_APP_NAME=Private Chat
# Sign-in emails: a Resend key and a sender on a domain verified in Resend.
RESEND_API_KEY=
REPORTS_FROM=
# Stripe: secret key, the webhook's signing secret, and the two monthly prices.
STRIPE_SECRET_KEY=
STRIPE_WEBHOOK_SECRET=
STRIPE_PRICE_CHAT_PLUS=
STRIPE_PRICE_CHAT_PRO=
# Optional paid fallback for web search (Brave Search API), used when the
# server's own SearXNG fails or finds nothing. Empty means SearXNG only.
BRAVE_SEARCH_API_KEY=
# Optional bot check on sign-in (Cloudflare Turnstile). Leave both empty to skip.
TURNSTILE_SITE_KEY=
TURNSTILE_SECRET_KEY=

# ---- Generated; do not change after the first start ----
ADMIN_API_KEY=$(rand)
USER_AUTHORITY_ENCRYPTION_KEY=$(rand)
SECURITY_OUTBOX_WEBHOOK_SECRET=$(rand)
DASHBOARD_SESSION_SECRET=$(rand)
MFA_ENCRYPTION_KEY=$(rand)
AGENT_IDENTITY_HASH_KEY=$(rand)
PROBE_VERIFICATION_SECRET=$(rand)
PROXY_ENCRYPTION_KEY=$(rand)
VEILSTREAM_SESSION_SECRET=$(rand)
PAIRWISE_SUBJECT_SECRET=$(rand)
TRUST_RECEIPT_PRIVATE_KEY_PEM="$key_line"
EOF

echo "wrote deploy/.env and deploy/app.env; fill in the top part of app.env next"
