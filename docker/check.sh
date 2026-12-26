#!/usr/bin/env bash
# Builds the image, starts it on empty volumes over http and then https, and starts it again.
set -euo pipefail
cd "$(dirname "$0")/.."

env=$(mktemp)
export COMPOSE_PROJECT_NAME=busybody-check COMPOSE_ENV_FILES=$env
trap 'docker compose --profile tls down --volumes --rmi local >/dev/null 2>&1; rm -f "$env"' EXIT

configure() {
  {
    echo "BUSYBODY_URL=$1"
    echo "BUSYBODY_ADMIN_EMAIL=admin@example.com"
    for name in SECRET_KEY_BASE POSTGRES_PASSWORD BUSYBODY_OWNER_PASSWORD BUSYBODY_APP_PASSWORD; do
      echo "$name=$(printf '%s' "$name" | openssl dgst -sha256 -r | cut -d' ' -f1)"
    done
  } >"$env"
}

fail() {
  echo "FAILED: $1"
  docker compose --profile tls ps --all
  docker compose --profile tls logs --tail 50 | sed 's#log-in/[^ ]*#log-in/...#'
  exit 1
}

step() { echo "ok: $1"; }

echo >"$env"
docker compose config >/dev/null 2>&1 && fail "compose starts without its secrets"
step "compose refuses to start without its secrets"

configure http://localhost:4000
docker compose up --build --detach --wait app || fail "it does not start"
[ "$(curl -fsS http://localhost:4000/healthz)" = ok ] || fail "/healthz does not answer"
link=$(docker compose logs --no-log-prefix app | grep -o 'http://localhost:4000/users/log-in/[^ ]*' | head -1)
curl -fsS -o /dev/null "$link" || fail "the sign-in link does not open"
step "it starts on empty volumes, and the sign-in link opens"

docker compose exec -T app sh -c '
  [ "$(id -u)" = 1000 ] && ! touch /app/x 2>/dev/null && [ "$(stat -c %a /data/keys/secret.keys)" = 600 ]
' || fail "the user, the file system or the key file is not as it should be"
step "it is not root, cannot write to its own files, and its key is private"

log=$(docker compose run --rm -T --no-deps -e BUSYBODY_URL=nonsense app \
  sh -c '/app/bin/busybody start; find / -name "*.dump" 2>/dev/null' 2>&1) || true
grep -q "BUSYBODY_URL must be" <<<"$log" || fail "a wrong address is not explained"
! grep -q "^/.*dump" <<<"$log" || fail "a failed start leaves a crash dump"
step "a failed start says why, and leaves no crash dump"

key() { docker compose exec -T app sha256sum /data/keys/secret.keys; }
before=$(key)
docker compose down
configure https://localhost
docker compose --profile tls up --detach --wait || fail "it does not start again, behind Caddy"
[ "$(key)" = "$before" ] || fail "it has another key"
healthy() { [ "$(curl -kfsS https://localhost/healthz)" = ok ]; }
for _ in $(seq 30); do healthy 2>/dev/null && break || sleep 1; done
healthy || fail "Caddy does not reach it"
step "it starts again on the same volumes, behind Caddy"

curl -ks -o /dev/null -H "X-Forwarded-For: 203.0.113.9" "https://localhost/feeds/none.txt?token=wrong"
client=$(docker compose exec -T db psql -U postgres -At busybody -c \
  "SELECT regexp_replace(key, '.*:', '') FROM attempts WHERE key LIKE 'feed-%'")
caddy=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' \
  "$(docker compose --profile tls ps --quiet caddy)")
grep -Eqx '[0-9.]+' <<<"$client" || fail "it stored no single address for a request: $client"
! grep -qwF "$client" <<<"203.0.113.9 $caddy" ||
  fail "it takes $client for the client, which is Caddy or forged"
step "behind Caddy, it knows the address of the client"

docker compose stop app
curl -ks -o /dev/null "https://localhost/feeds/none.txt?token=visible-secret"
log=$(docker compose --profile tls logs caddy)
grep -q "token=REDACTED" <<<"$log" || fail "Caddy logged no request"
! grep -q visible-secret <<<"$log" || fail "Caddy logged a token"
step "Caddy does not log the token of a blocklist while busybody is down"
