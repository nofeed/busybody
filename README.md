<p align="center"><img src="priv/static/images/icon.png" alt="" width="120"></p>
<h1 align="center">busybody</h1>
<p align="center">Open-source cyber threat intelligence for security analysts.</p>

busybody reads public lists of malicious IP addresses, networks, domains, URLs and file hashes. It
merges them and scores each value from 0 to 100. Paste an alert to see what the lists say about it,
or publish your own blocklist at an address that a firewall can read.

![A search: the pasted text, and what the sources know about each value in it](docs/images/search.png)

> [!WARNING]
> This is early software, to try out. There is no release yet, so you build it from source.
> **Do not connect a firewall you depend on:** nothing stops a blocklist yet when it suddenly
> grows or changes a lot.

## Install

You need Docker with Compose, and a server with 2 GB of memory.

```console
$ git clone https://github.com/nofeed/busybody.git
$ cd busybody
$ cp env.example .env      # then fill it in
$ docker compose up --build --detach
$ docker compose logs app | grep log-in
```

The last command prints a link that signs in the first admin. It works once, for 15 minutes.
`docker compose restart app` makes a new one. You then set up two-step sign-in with an authenticator
app, and choose a password under Settings.

This serves http://localhost:4000, on that machine only. To open busybody to others, point a domain
at the server, set `BUSYBODY_URL=https://your.domain` in `.env`, and add `--profile tls` before
`up`. Caddy then gets a certificate and serves ports 80 and 443.

### Update

```console
$ git pull
$ docker compose up --build --detach
```

Back up first. Until the first release, tables can change without a migration, and such an update
needs an empty database.

### Back up

```console
$ docker compose exec -T db pg_dump -U postgres -Fc busybody > busybody.dump
$ docker compose cp app:/data/keys/secret.keys secret.keys
```

The database holds the passwords of sources and the two-step secrets, encrypted. `secret.keys`
decrypts them, and without it they are lost. Keep the two files apart, and keep a copy of `.env`.
The dump also has password hashes and email addresses, so encrypt it, and use an encrypted disk for
the server.

To restore on a new server, use the same `.env` and start from empty volumes:

```console
$ docker compose up --build --detach --wait db
$ docker compose exec -T db pg_restore -U postgres --clean --if-exists -d busybody < busybody.dump
$ docker compose up --build --detach --wait
$ docker compose exec -T app sh -c 'cat > /data/keys/secret.keys' < secret.keys
$ docker compose restart app
```

## Sources

| Source | Reports | Key | At first start |
|---|---|---|---|
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | Networks run by criminals | No | On |
| [Feodo Tracker](https://feodotracker.abuse.ch/) | Botnet servers | No | On |
| [IPsum](https://github.com/stamparm/ipsum) | Addresses found on three or more blocklists | No | On |
| [ThreatFox](https://threatfox.abuse.ch/) | IPs, domains, URLs and hashes, with the malware family | Yes | Off |
| [URLhaus](https://urlhaus.abuse.ch/) | URLs that spread malware | Yes | Off |
| [MalwareBazaar](https://bazaar.abuse.ch/) | Hashes of malware samples | Yes | Off |

Admins can add TAXII 2.1 servers and other lists on the Sources page.

The last three need a free Auth-Key from [auth.abuse.ch](https://auth.abuse.ch/). Their
[terms](https://abuse.ch/terms-of-use/) say that commercial use may need a paid subscription. Your
server downloads every list itself, under your own agreement with its provider. DROP data is © The
Spamhaus Project.

## How it decides

- **Score:** the most confident source counts most. Other sources that agree raise the score, and
  it falls as the reports get older. The page of a value lists the reasons.
- **Expiry:** addresses expire 30 days after the last report, domains and URLs after 90, and hashes
  after a year. A value that leaves a complete list stops counting after two reads without it.
- **False positives:** marking a value takes it off every blocklist, with every network around it.
- **Never block:** nothing on this list reaches a blocklist. It starts with public DNS servers and
  large providers. Add your own addresses and domains.
- **Private addresses** in a source are rejected. A malware URL on GitHub blocks that URL, and
  GitHub stays reachable.

Admins invite people. Analysts search, mark false positives and edit blocklists. Admins also manage
users, sources and the “Never block” list.

## Blocklists

Each has an address, as text or CSV, and a token that is shown once:

```console
$ curl -H "Authorization: Bearer $TOKEN" https://your.domain/feeds/firewall.txt
```

If a download fails or breaks off, keep the list your firewall has.
Replace it only after a complete one.

Clients that cannot send a header can add `?token=…` to the address. The token then ends up in the
logs of any proxy on the way. The Caddy that comes with busybody hides it. With another proxy, hide
it there.

## Locked out

These commands run on the server, for an account that exists. Both go in the audit log.

```console
$ docker compose exec app /app/bin/busybody eval 'Busybody.Release.sign_in_link("you@example.com")'
$ docker compose exec app /app/bin/busybody eval 'Busybody.Release.reset_two_step("you@example.com")'
```

The first prints a link that works once, for 15 minutes. The second turns off two-step sign-in for
somebody who lost their phone and their backup codes, and signs them out.

## Change the key of the secrets

```console
$ docker compose exec app /app/bin/busybody eval 'Busybody.Release.rotate_key()'
$ docker compose restart app
$ docker compose exec app /app/bin/busybody eval 'Busybody.Release.retire_keys()'
```

Then back up `secret.keys` again.

## With a PostgreSQL of your own

busybody never logs what people paste, but the errors of PostgreSQL can quote it. Set
`log_error_verbosity = terse`, as `compose.yaml` does, and leave `log_statement`,
`log_min_duration_statement` and `log_parameter_max_length_on_error` off. The first line of an error
can still quote a value.
[docker/create-roles.sh](docker/create-roles.sh) has the roles and the database to create.

## Development

You need [Nix](https://nixos.org/download/) and [devenv](https://devenv.sh/getting-started/). They
bring Elixir 1.20, Erlang/OTP 29 and PostgreSQL.

```console
$ devenv up -d         # starts PostgreSQL
$ devenv shell
$ mix setup            # dependencies, database, default sources
$ mix phx.server       # http://localhost:4000
```

The log has a link that signs in `admin@example.com`. `devenv test` runs every check, as CI does.
In `devenv shell`, `check-medallion` tests TAXII against the reference server of OASIS, in Docker.

[SECURITY.md](SECURITY.md) says how to report a vulnerability.

## Not there yet

- A guard for a blocklist that suddenly changes
- A JSON API
- A signed image to download
- Enrichment, and exports for SIEMs

## Licence

[AGPL-3.0-only](LICENSE)
