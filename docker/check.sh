#!/usr/bin/env bash
# Builds the image, starts it on empty volumes over http and then https, and starts it again.
set -euo pipefail
# After a pipe, grep without -q: that stops at the first match, and the command before it then fails.
cd "$(dirname "$0")/.."

env=$(mktemp)
override=$(mktemp)
export COMPOSE_PROJECT_NAME=busybody-check COMPOSE_ENV_FILES=$env COMPOSE_FILE=compose.yaml:$override
# Another program can hold 443, on the machines of GitHub too.
cat >"$override" <<'YAML'
services:
  migrate: {image: busybody-check}
  app: {image: busybody-check, ports: !override ["127.0.0.1:4040:4000"]}
  caddy: {ports: !override ["127.0.0.1:8443:443"]}
YAML
trap 'docker compose --profile tls down --volumes --rmi local >/dev/null 2>&1; rm -f "$env" "$override"' EXIT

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
  echo "FAILED: $1" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  docker compose --profile tls ps --all
  docker compose --profile tls logs --tail 50 | sed 's#log-in/[^ ]*#log-in/...#'
  exit 1
}

step() { echo "ok: $1"; }

through_caddy() { curl -ks --connect-to localhost:443:localhost:8443 "$@"; }

echo >"$env"
docker compose config >/dev/null 2>&1 && fail "compose starts without its secrets"
step "compose refuses to start without its secrets"

configure http://localhost:4040
docker compose up --build --detach --wait app || fail "it does not start"
[ "$(curl -fsS http://localhost:4040/healthz)" = ok ] || fail "/healthz does not answer"
link=$(docker compose logs --no-log-prefix app | grep -o 'http://localhost:4040/users/log-in/[^ ]*' | head -1)
curl -fsS -o /dev/null "$link" || fail "the sign-in link does not open"
curl -fsS http://localhost:4040/users/log-in | grep 'id="no-email"' >/dev/null ||
  fail "the login page offers email, which cannot be sent"
step "it starts on empty volumes, and the sign-in link opens"

release() { docker compose exec -T app /app/bin/busybody eval "Busybody.Release.$1(\"admin@example.com\")"; }
link=$(release sign_in_link | grep -o 'http://localhost:4040/users/log-in/[^ ]*') ||
  fail "the command prints no sign-in link"
curl -fsS -o /dev/null "$link" || fail "the link of the command does not open"
! docker compose logs app | grep -F "${link##*/}" >/dev/null || fail "the link of the command is in the log"
release reset_two_step | grep "is off for admin@example.com" >/dev/null || fail "two-step sign-in is not reset"
step "somebody who is locked out can be let in from the server"

docker compose exec -T app sh -c '
  [ "$(id -u)" = 1000 ] && ! touch /app/x 2>/dev/null && [ "$(stat -c %a /data/keys/secret.keys)" = 600 ]
' || fail "the user, the file system or the key file is not as it should be"
step "it is not root, cannot write to its own files, and its key is private"

as_app() {
  docker compose exec -T -e PGPASSWORD="$(sed -n 's/^BUSYBODY_APP_PASSWORD=//p' "$env")" db \
    psql -h 127.0.0.1 -U busybody_app --set ON_ERROR_STOP=1 -At "${2:-busybody}" -c "$1" 2>&1 </dev/null
}
as_app "INSERT INTO audit_events (actor, action, subject, inserted_at) VALUES ('a', 'b', 'c', now())" \
  >/dev/null || fail "the app role cannot add an audit event"
[ "$(as_app "SELECT rolsuper FROM pg_roles WHERE rolname = current_user")" = f ] ||
  fail "the app role is a superuser"
[ "$(as_app "SELECT current_setting('statement_timeout') || current_setting('idle_in_transaction_session_timeout')")" = 1min1min ] ||
  fail "the app role has no time limits"
[ "$(as_app "SELECT datlocprovider FROM pg_database WHERE datname = 'busybody'")" = b ] ||
  fail "the order of text comes from the operating system"
while read -r statement; do
  answer=$(as_app "$statement") && fail "the app role may: $statement"
  grep -q "permission denied\|must be owner" <<<"$answer" || fail "$statement: $answer"
  echo "refused: $statement"
done <<'SQL'
UPDATE audit_events SET actor = 'x'
DELETE FROM audit_events
TRUNCATE audit_events
DROP TRIGGER audit_events_append_only ON audit_events
ALTER TABLE audit_events DISABLE TRIGGER ALL
INSERT INTO schema_migrations (version) VALUES (1)
DELETE FROM schema_migrations
INSERT INTO installed_presets (key) VALUES ('x')
DELETE FROM installed_presets
CREATE TABLE mine (id int)
CREATE TEMPORARY TABLE mine (id int)
CREATE ROLE mine
COPY audit_events TO PROGRAM 'cat'
COPY audit_events FROM '/etc/passwd'
SELECT pg_read_file('/etc/passwd')
SQL
answer=$(as_app "SELECT 1" postgres) && fail "the app role may connect to another database"
grep -q "permission denied" <<<"$answer" || fail "connecting to another database: $answer"
step "the app role cannot change the audit log, the schema or the server"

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
healthy() { [ "$(through_caddy https://localhost/healthz)" = ok ]; }
for _ in $(seq 30); do healthy 2>/dev/null && break || sleep 1; done
healthy || fail "Caddy does not reach it"
step "it starts again on the same volumes, behind Caddy"

through_caddy -o /dev/null -H "X-Forwarded-For: 203.0.113.9" "https://localhost/feeds/none.txt?token=wrong"
client=$(docker compose exec -T db psql -U postgres -At busybody -c \
  "SELECT regexp_replace(key, '.*:', '') FROM attempts WHERE key LIKE 'feed-%'")
caddy=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' \
  "$(docker compose --profile tls ps --quiet caddy)")
grep -Eqx '[0-9.]+' <<<"$client" || fail "it stored no single address for a request: $client"
! grep -qwF "$client" <<<"203.0.113.9 $caddy" ||
  fail "it takes $client for the client, which is Caddy or forged"
step "behind Caddy, it knows the address of the client"

link=$(release sign_in_link | grep -o 'https://localhost/users/log-in/[^ ]*') || fail "no sign-in link"
jar=$(mktemp)
csrf=$(through_caddy -c "$jar" "$link" | grep -o 'name="_csrf_token"[^>]*value="[^"]*"' | head -1 |
  sed 's/.*value="//; s/"$//')
cookies=$(through_caddy -b "$jar" -D - -o /dev/null --data-urlencode "_csrf_token=$csrf" \
  --data-urlencode "user[token]=${link##*/}" -d "user[remember_me]=true" \
  https://localhost/users/log-in | grep -i '^set-cookie:') || fail "signing in sets no cookies"
rm -f "$jar"
for name in _busybody_key _busybody_web_user_remember_me; do
  cookie=$(grep "$name=" <<<"$cookies") || fail "signing in does not set $name"
  grep -qi '; secure' <<<"$cookie" && grep -qi '; httponly' <<<"$cookie" ||
    fail "$name is not Secure and HttpOnly"
done
step "behind Caddy, the cookies are Secure and HttpOnly"

websocket() {
  through_caddy --http1.1 --max-time 5 -o /dev/null -w '%{http_code}' -H "Origin: $1" \
    -H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" \
    -H "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==" "https://localhost/live/websocket?vsn=2.0.0" || true
}
[ "$(websocket https://localhost)" = 101 ] || fail "the WebSocket does not open"
[ "$(websocket https://evil.example)" = 403 ] || fail "the WebSocket opens for another website"
step "behind Caddy, the WebSocket refuses another website"

redirected=$(curl -s -o /dev/null -w '%{redirect_url}' -H "Host: busybody.example" \
  http://localhost:4040/users/log-in/visible-secret)
[ "$redirected" = https://localhost/users/log-in/visible-secret ] || fail "http does not lead to https"
! docker compose logs app | grep visible-secret >/dev/null || fail "a redirect to https logged a token"
step "a redirect to https logs no token"

docker compose stop app
through_caddy -o /dev/null "https://localhost/feeds/none.txt?token=visible-secret"
through_caddy -o /dev/null -H "Referer: https://localhost/users/log-in/visible-secret" https://localhost/
through_caddy -o /dev/null "https://localhost/users/log-in/visible-secret"
log=$(docker compose --profile tls logs caddy)
grep -q "token=REDACTED" <<<"$log" && grep -q "log-in/REDACTED" <<<"$log" ||
  fail "Caddy logged no request"
! grep -q visible-secret <<<"$log" || fail "Caddy logged a token"
step "Caddy logs no token while busybody is down"
