<p align="center"><img src="priv/static/images/icon.png" alt="" width="160"></p>

# busybody

Open-source cyber threat intelligence for security analysts.

busybody collects lists of malicious IP addresses, domains, URLs and file hashes from public feeds,
merges what they say, and scores each one. It runs as one Elixir application plus PostgreSQL: no
Redis, OpenSearch or message broker.

> **Status: early development.** You can look up indicators and publish blocklists today. There is
> no Docker image yet, so do not put it online.
> See the [roadmap](#roadmap).

## What works today

- **Feeds on a schedule.** Failed fetches are recorded and retried, with longer waits each time.
- **One record per indicator.** Values are brought to one form, duplicates are merged, and what
  each source said is kept, with its original record.
- **A score you can explain.** From 0 to 100, based on the most confident source, how many others
  agree, and how old the reports are.
- **Search.** Paste IPs, networks, domains, URLs or hashes, defanged or not. An address is also found
  through a known network around it, and a network through the known addresses inside it.
- **A page for each indicator**, with the reasons for its score and what each source says.
- **Blocklists for firewalls.** A blocklist is a saved filter at an address of its own, as plain text
  or CSV, protected by a token. You can add values by hand, and keep your own addresses off it.
- **False positives.** Marking one takes it off every blocklist, with every network that contains it.
- **Expiry.** Addresses expire after 30 days, domains and URLs after 90, hashes after a year,
  unless a source reports them again. A value that has left a complete list stops counting sooner,
  after two reads without it.
- **No self-inflicted outages.** Private and reserved addresses in feeds are rejected. A malware URL
  on a shared host such as GitHub never turns into an entry for the whole host. A “Never block” list
  holds your own addresses and services, next to public DNS servers and large providers.
- **Users by invitation.** Nobody can register. Admins manage users and the “Never block” list, and
  analysts search, mark false positives, and make and edit blocklists.
- **Feeds from the internet only.** A source cannot read addresses of your own network, not even
  through DNS or a redirect.

## Sources

| Source | Reports | Key | At first start |
|---|---|---|---|
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | Networks run by criminals | No | On |
| [Feodo Tracker](https://feodotracker.abuse.ch/) | Botnet servers | No | On |
| [IPsum](https://github.com/stamparm/ipsum) | Addresses found on three or more blocklists | No | On |
| [ThreatFox](https://threatfox.abuse.ch/) | IPs, domains, URLs and hashes, with the malware family | Yes | Off |
| [URLhaus](https://urlhaus.abuse.ch/) | URLs that spread malware | Yes | Off |
| [MalwareBazaar](https://bazaar.abuse.ch/) | Hashes of malware samples | Yes | Off |

The last three need a free Auth-Key from [auth.abuse.ch](https://auth.abuse.ch/). Their
[terms](https://abuse.ch/terms-of-use/) say that commercial use may require a paid subscription, so
read them before you turn these on. Each installation downloads the feeds itself, under its own
agreement with the provider. DROP data is © The Spamhaus Project.

## Development

You need [Nix](https://nixos.org/download/) and [devenv](https://devenv.sh/getting-started/), which
provide Elixir 1.20, Erlang/OTP 29 and PostgreSQL.

```console
$ git clone https://github.com/nofeed/busybody.git
$ cd busybody
$ devenv up -d         # starts PostgreSQL
$ devenv shell
$ mix setup            # dependencies, database, default sources
$ mix phx.server       # http://localhost:4000
```

The first start logs a link to sign in as `admin@example.com`, or the address in
`BUSYBODY_ADMIN_EMAIL`. It works once, for 15 minutes. Start the server again to get a new one.

Feeds that need no key start to download within a minute. To give the abuse.ch sources a key, set
`ABUSECH_AUTH_KEY` in the environment.

`devenv test` runs every check, and CI runs the same command. A check that fails is named, with its
error, on the page of the CI run, and a test that passes the second time is called flaky. Every night
CI runs the tests 10 times on `main`, looks for security advisories (`check-advisories`) and builds the
image without a cache. `check-medallion`, in
`devenv shell`, tests TAXII against the reference server of OASIS. It needs Docker.

## Locked out

These commands run on the server, for an account that exists. The first prints a link to sign in,
which works once, for 15 minutes. The second turns off two-step sign-in for somebody who lost their
phone and their backup codes. It also signs them out. Both go in the audit log.

```console
$ docker compose exec app /app/bin/busybody eval 'Busybody.Release.sign_in_link("you@example.com")'
$ docker compose exec app /app/bin/busybody eval 'Busybody.Release.reset_two_step("you@example.com")'
```

## Keys

The keys of sources and the two-step secrets of users are encrypted in the database. The keys that
read them are in `/data/keys/secret.keys`, which the first start creates, or in
`BUSYBODY_SECRET_KEYS`. **Back them up apart from the database: a database backup without them
cannot give those secrets back.** To change the key, run `Busybody.Release.rotate_key()`, restart,
then run `Busybody.Release.retire_keys()`.

## Logs of PostgreSQL

busybody never logs what people paste into the search page, but PostgreSQL has a log of its own, and
its errors can name values. Set `log_error_verbosity = terse` to leave out most of them. The first
line of an error can still quote a value. Turning on `log_statement`, `log_min_duration_statement` or
`log_parameter_max_length_on_error`, which are off by default, can log pasted values too.

## Roadmap

Version 0.1:

- [x] Feeds, deduplication, scoring and expiry
- [x] Search by value or network, and a page for each indicator
- [x] Blocklists that a firewall can fetch from a URL
- [x] Users by invitation, with roles
- [ ] A page to manage sources
- [x] Limits on sign-in attempts and feed pulls
- [x] Two-step sign-in, required for admins
- [ ] JSON API with an OpenAPI description
- [ ] `docker compose up`, with a signed image and SBOM

Later: pasting whole reports with [defang](https://github.com/nofeed/defang), TAXII sources with
[deniro](https://github.com/nofeed/deniro), ATT&CK and STIX export with
[stix](https://github.com/nofeed/stix), enrichment, and exports for SIEMs.

## Licence

[AGPL-3.0-only](LICENSE).
