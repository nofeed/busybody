# Decisions

Choices the phase 1 spec left open. Newest first.

## 2026-12-25 (Nicholas)

- **A network written as one of its hosts is refused**, such as `1.2.3.4/24`, for includes, excludes
  and the "Never block" list, IPv4 and IPv6: "Enter 1.2.3.4 or 1.2.3.0/24." One such value refuses
  the whole submission, and nothing is written. Entries stored before this can't be repaired,
  because the original text wasn't kept.
- **Search shows such a value as two rows**, the network and the host. For "these N values" the host
  is ticked and the network isn't. Ticking the network is a clear choice, so it may be saved.
- **Two readers of pasted text.** Blocklist and "Never block" fields hold lists of values: split on
  spaces, commas and lines, then `Defang.refang/1` and `Normalise.classify/1`. Search reads the whole
  text with `Defang.extract/2` and `lists: true`, which reads a line where every word is a value as a
  list, so `evil.zz` and `dc01.internal` are found alone or in a list, and "see foo.zz" in a sentence
  is not. In running text `evil.com.zz` still gives `evil.com`, with low confidence, which goes under
  "Maybe not indicators".
- **Every value is shown defanged** (implementation), also in titles and messages, with a Copy button
  that gives the plain value. Descriptions and labels are shown as the source wrote them.
- **Search highlights the pasted text on the server** (implementation), from the byte positions of the
  matches, so no script handles the text. `Defang.Match.char_range/2` is for highlighting in the
  browser, and isn't used. Highlighted values are shown defanged; after 1,000 the text is cut.
- **What search looks up** (implementation). Private, loopback, link-local, documentation, multicast
  and reserved values are "internal, not looked up", URLs with such a host too. A network that only
  overlaps such a range is looked up. Domains that may be file names, and hashes the text doesn't call
  hashes, are looked up too, but sit in a collapsed group that says how many of them are known.
- **Reading a paste stops after 5 seconds:** "This text took too long to read. Paste a smaller part."
  It runs beside the page. A new search or a closed page stops it, and the text is never logged. Each
  group shows its first 1,000 rows with the full total; "these N values" means all of them.
- **The page of Spamhaus DROP shows its credit**, and the date and copyright lines of the list. The
  plain-text feeds don't change. These are the comments above the first network, at most 10 lines of
  200 characters, as they were when the list was last read whole. Any list from `www.spamhaus.org`
  gets the credit (implementation).
- **A run says why it rejected values**, with counts and no values. A run that read no
  record has failed, and is retried: every one was not valid, of an unknown shape, rejected by stix, or
  had a NUL character. If some could be read and none was wanted (not public, one host's network, too
  large), the run is fine, and the Sources page says that nothing was stored, and why.
- **The image is Debian slim**, because the start script of a release needs a shell. Compose builds it
  from source, and nothing is published yet.
- **PostgreSQL has three roles**: the superuser only makes the other two, `busybody_owner` migrates and
  owns the tables, and `busybody_app` runs busybody. After every migration, `Release.migrate/0` leaves
  that one only `SELECT` and `INSERT` on `audit_events`, and `SELECT` on `schema_migrations`.
- **A release has no Erlang distribution**, because everybody with the image would know its cookie.
  Server commands use `eval`, and `rpc`, `remote` and `stop` don't work. It writes no crash dumps.
- **Default sources are installed once each.** Their keys stay in `installed_presets`, so an upgrade
  does not bring back one that was renamed or deleted, nor change one that is there (Nicholas).
- **Until the first published image, migrations only create the schema**, each table once in its final
  form. They are edited in place, and databases are dropped and made again. After it, a merged
  migration is never edited, and every later one is checked by excellent_migrations (Nicholas).
- **A STIX object is stored once**, in `source_objects`, however many values it names. Its reports keep
  its id and a SHA-256 of its content, so a revocation and "unchanged" work as before (implementation).
- **A sample with two hashes of one type is several files**: its hashes are stored, but not linked. A
  file has at most four, one of each type. A hash that files with different ids share stays with the
  first one stored, even if a later one is right; the later file's other hashes are linked (Nicholas,
  2026-12-26).
- **A pull may take 5 minutes** and holds a database connection meanwhile. The version of a list and its
  rows come from one statement, so they always describe the same data (implementation).
- **`BUSYBODY_URL` replaces `PHX_HOST`** and is required in production: links are built from its scheme,
  host and port. Plain http is refused for any host but `localhost` and `127.0.0.1` (implementation).
- **A fetch that raises an unexpected exception ends as failed**, with the type of the exception as the
  reason and without its message, and is tried again like any failure (implementation).
- **An include is at most a /16 in IPv4 and a /32 in IPv6**, also when typed by hand. A stored entry
  that is larger is never served.
- **A blocklist takes values in their normal form only**, so `::ffff:45.0.0.0/104` can't pass for a
  small network. Its page marks each include that is not served, with the reason: too large, on the
  "Never block" list, or a false positive.
- **"These N values" counts only what was pasted.** A pasted address known only through a network gets
  its own row. Related values that weren't pasted can't be ticked.
- **A tick stays when the filters change** (implementation), but only values that the filters show are
  counted and saved, and the page says how many ticked values they hide. An address inside a known
  network is filtered by the verdict of that network.
- **Reading, looking up or saving a paste that crashes logs only the module of the exception**, and the
  error code if it comes from PostgreSQL. Never the message or the detail, which may name a value.
- **Our PostgreSQL container sets `log_error_verbosity = terse`** (step 11a), and the README recommends
  it. `log_parameter_max_length_on_error` stays 0, and statement and duration logging stay off. We
  don't promise that no value is ever logged: the main message of an error can still quote one.
- **"These N values"** leaves out values on the "Never block" list and networks larger than the
  bounds, and names them with the reason before saving. N is counted on the server from the search
  result, and the ticked values are identified by their place in it. Every value is checked again
  when it is saved. The other list fields still refuse the whole submission.
- **The list is made on the search page**, which shows its token once. Values and token never go
  through an address.
- **A blocklist may have no filter:** no types and no verdicts together. It serves exactly its added
  values, minus "Never block". Types without verdicts, or the reverse, stay an error.
- **"Maybe not indicators" are shown unticked**, as a network written as one of its hosts is. Domains
  with low confidence belong there too: `see evil.com.zz now` gives `evil.com`, unsure.
- **A bare `::` in a sentence is not read as an address**, because it is more likely code. On a line
  of its own it is, and is marked reserved.
- **DROP stays a text file** until Spamhaus announces when the text files end.

## 2026-12-24 (Nicholas)

- **The source form** shows the connector's settings and secrets, plus name, interval and
  confidence. Provider, TLP, TTL, minimum IPv4 prefix and accepted tags keep their defaults or
  preset values.
- **Admins add TAXII servers and lists.** abuse.ch sources are presets: they are edited, for their
  Auth-Key, and never added again.
- **"Test connection" is for TAXII only.** For the other sources, "Run now" is the test.
- **A source's page shows its last 20 runs**, newest first, with no paging.
- **"New today (UTC)"** on the Sources page counts from midnight UTC, and says so.
- **"Not run yet"** is the status of an enabled source that has never run.
- **A missing secret** reads "Needs an Auth-Key" for abuse.ch and "Needs credentials" for TAXII.
- **Disabling a source cancels its queued fetch.** A job whose source is disabled when it starts is
  cancelled and records no run. A fetch already running may finish.
- **Plain http is an opt-in of the list connector**, a yes/no setting in its config, off when
  absent. Presets show it, off; TAXII never has it. `HTTP.request/1` takes http only when the
  connector passes an explicit option, so `HTTP.attach/1`, and deniro with it, stays HTTPS-only.
  Saving an http URL without the opt-in fails. The address check and pinning are the same over
  http. Changing only the opt-in keeps the cursor. One test of the Host header connects to a real
  server on `127.0.0.1`, with the same Mimic stub as medallion below.
- **http and a secret never go together.** `Source.changeset/2` refuses the opt-in with a stored or
  new secret, for every connector, and a request for a source with both is refused too. The opt-in
  is never cleared silently.
- **Nothing is unpacked.** This replaces the 1a spec's streaming unpacker. Feed requests send
  `accept-encoding: identity`, and a reply with any other `Content-Encoding` is refused ("the server
  sent a compressed reply"). A list whose body starts with the gzip or zip signature is refused
  ("compressed files aren't supported"), even when the signature is split between chunks. The 50 MB
  limit on the wire is the only cap. Unpacking comes when a list we want needs it.
- **medallion runs behind TLS, in containers, in a separate CI job.** `test/medallion` comes from
  deniro, with its pinned medallion commit, and a TLS proxy in the same compose file. Its tests are
  tagged `:medallion` and excluded by default, so `devenv test` needs no Docker; the job runs on
  every pull request and on main, with actions pinned to a commit and images to a digest. In
  that test, Mimic makes `Normalise.normalise/2` give no tags for `127.0.0.1`: the lookup, pinning
  and certificate check stay real, and the same URL without the stub is refused. The test CA is
  trusted through `:req_options`. Nothing in `lib/` or `config/` changes for it.

## 2026-12-24 (implementation)

The terms of every preset, read on this date. **No page says anything about use in a hosted
service**, so none forbids it or charges for it.

- **Spamhaus DROP stays on.** Commercial use: "free for any use", at no cost "regardless of size or
  business type". "When used in a product, credit for the use must be given to The Spamhaus
  Project, and the date and copy text should remain with the file and data." At most one download a
  day; ours is daily. The name Spamhaus may not appear in marketing. The text file we read will be
  deprecated in favour of JSON, with notice. https://www.spamhaus.org/blocklists/do-not-route-or-peer/,
  https://www.spamhaus.org/blocklists/drop-fair-use-policy/
- **Feodo Tracker stays on.** CC0, "for both commercial and non-commercial purposes" (section 3.4 of
  the abuse.ch terms, updated 2026-10-21). https://abuse.ch/terms-of-use/
- **IPsum stays on.** Commercial use: its licence is the Unlicense, "for any purpose, commercial or
  non-commercial". It combines more than 30 public lists and says nothing of their terms. Updated
  every 24 hours; ours is daily. https://github.com/stamparm/ipsum
- **ThreatFox, URLhaus and MalwareBazaar stay off** until an admin accepts the terms. Free access is
  "for not-for-profit purposes"; commercial use "may require a paid subscription" (sections 3.1 and
  4.1). Since the notice of 2025-07-29, organisations that gain commercially and don't contribute
  much are sent to a paid version. The page shows that before the terms can be accepted.
  https://abuse.ch/blog/creating-sustainability-for-abuse-ch-and-its-community/

## 2026-12-23 (Nicholas)

- **Only tags about where a value points keep it off blocklists.** Normalise keeps defang's
  special-range tags and their `overlaps_` forms. `:unknown_tld` and `:ambiguous` describe how a
  value is written, so `evil.zz` and `setup.sh` are stored without tags and listed.
- **A network written with host bits is never put on a blocklist** because of one host: `1.2.3.4/24`
  may be a host with its netmask. A source that sends one has it counted as rejected, and the tag
  `:host_bits` is never stored.
- **Two objects of one source on the same value.** A source has one report for each value. In one
  batch, entries of the same value are merged: a live entry beats a revoked one, then a whole entry
  a partial one, and between equals the last one read wins. Against the stored report, a revoked
  entry expires it only if the same object wrote it (the same `raw["id"]`, not nil), and a partial
  entry replaces a live, whole report only if the same object wrote it; otherwise the report stays
  and the entry counts as `unchanged`. **Limit:** when two live indicators name a value and the one
  that wrote the report last is revoked, the report expires until the other is sent again. A
  report for each object would fix it; that changes the data model, so not in 1a.
- **The API root is never set by a form.** `Source.config_changeset/2` ignores an `"api_root"` in
  its params and keeps the stored one while the URL stays, also when the collection changes. Only a
  connection test stores it.
- **An odd abuse.ch record never stops a run.** A record whose fields are missing or of another
  type, or whose dates don't read, is counted as rejected ("of an unknown shape"), and the rest of
  the reply is stored. A ThreatFox record without a confidence takes the source's.
- **A fetch saves its cursor only while the source reads the same feed.** A new URL or collection
  clears the cursor and raises `feed_version` on the source; a running fetch saves its cursor only
  where `feed_version` is still the one it read. If it changed, the run stops after that batch and
  ends as `ok`: the records already stored stay, and the next fetch reads the new feed from the
  start. Editing a source read before another such change raises `Ecto.StaleEntryError`.

## 2026-12-21 (Nicholas)

- **The client's address behind a proxy** comes from `X-Forwarded-For`, and only when the request
  comes from an address or network in `BUSYBODY_TRUSTED_PROXIES`, which is empty unless set. The
  client is the last entry that is not a trusted proxy; a malformed entry leaves the proxy's
  address. `Forwarded`, `X-Real-IP` and similar headers are never read, because a proxy such as
  Caddy passes them on from the client. `remote_ip` was tried and dropped: it reads the header
  from any peer, and it depends on `combine` 0.10.0, last released in 2017, only to parse
  `Forwarded`.

- **Secrets are encrypted by busybody itself, not with Cloak.** `cloak` 1.1.4 and `cloak_ecto`
  1.3.0, both last released 2024-04-06, have open advisories with no fixed release:
  EEF-CVE-2026-95105 (HIGH, AES-CTR has no authentication) and EEF-CVE-2026-94206 (MEDIUM, the
  PBKDF2 field ignores its iteration count). busybody would not have used either, but
  `mix hex.audit` fails while they are in the lock. `Busybody.Secrets` uses AES-256-GCM from
  Erlang's `:crypto`: a random 12-byte IV for each value, a 16-byte tag, a version byte and the key
  id in each ciphertext.
- **The additional data is the table and column**, such as `sources.secrets`, so a value copied
  to another column does not decrypt. Copying one to another row of the same column is out of
  scope: anyone who can write the database can already change a source's URL or clear an admin's
  two-step. Ecto types never see the row, so binding to it would mean decrypting by hand at every
  read.
- **Keys** are exactly 32 random bytes, in a ring with the current key first. It comes from
  `BUSYBODY_SECRET_KEYS`, or else from `/data/keys/secret.keys` (`BUSYBODY_SECRET_KEY_FILE`),
  which first boot creates at mode 0600 and which is written whole and synced before it replaces
  the old one. busybody refuses to start with a key of any other length.
- **Rotation is two commands**: `Busybody.Release.rotate_key()` adds a key, with an id such as
  `2026-12-21.2`, and encrypts every secret with it. After a restart, `retire_keys()` encrypts what
  was written meanwhile and removes the old keys, but refuses, naming the row, while one cannot be
  read. With the keys in the environment, both print the value to set instead.
- **A secret no key reads loads as empty**, with a warning that names the column and the key id,
  never the value. Ecto types do not see the row id, so the warning cannot name the row;
  `rotate_key()` lists those rows. The Sources page will show such a source as "needs key".

- **Attempts are counted in the database**, so the rule of no process state outside Oban and PubSub
  stands, and counts hold across restarts. Counts older than a day are deleted every hour.
- **An account waits after 5 wrong passwords in a row**: 1 minute, then 2, 4 and so on, up to an
  hour. A refused attempt does not make the wait longer, so a stranger can keep an admin out for an
  hour at most at a time. Unknown addresses wait the same way, so the wait tells nothing.
- **Limits per IP address**: 10 sign-ins a minute, 5 emailed links an hour, 5 uses of a link
  (email, invitation or setup) an hour, and 60 pulls of each feed a minute. Feeds answer 429 with
  `Retry-After`. Behind a reverse proxy, see the client's address above.
- **The audit log records each sign-in and each failure**, with the IP address. A failure for an
  address nobody has records "unknown address", not what was typed.
- **Two-step sign-in** (TOTP, with `nimble_totp` and `eqrcode`) is required for admins and open to
  analysts. It follows a password and a sign-in link alike, every time: no browser is trusted. An
  admin without it can only set it up, including someone just made admin.
- **A lost phone**: 10 backup codes, each working once, shown only when it is turned on. Another
  admin can reset it from the Users page, which signs the user out. A server command for the last
  admin comes with the Docker step. Every reset goes in the audit log.
- **Wrong codes** make the user wait as wrong passwords do, counted apart from them, and a code from
  the app works once. A secret the key cannot read accepts no code, so a lost key locks accounts
  out rather than letting them in.

## 2026-12-20 (Nicholas)

- **Sources cannot read internal addresses.** Allowing some would be a setting of the server only,
  never of the web pages. It waits until somebody needs it.
- **One company per instance.** A security provider runs one for each customer.
- **`BUSYBODY_ENCRYPTION_KEY`** encrypts the keys of sources, apart from `SECRET_KEY_BASE`.
  Replaced on 2026-12-21 by the key ring of `Busybody.Secrets`.
- **Networks larger than /16** are rejected, except /12 in Spamhaus DROP, which lists a few.
- **Pasted searches stay out of the address**, because they can hold personal data. Reload clears them.
- **abuse.ch sources ship disabled.** Its terms say commercial use of ThreatFox, URLhaus and
  MalwareBazaar "may require a paid subscription". An admin enters their own Auth-Key and confirms
  the terms, and the audit log records it. Feodo Tracker is CC0, but its datasets were empty on this date.
- **First sign-in needs no mail server.** First boot prints a short-lived sign-in link for
  `BUSYBODY_ADMIN_EMAIL` to the log. Admins create links for new users. There is no public
  registration, and SMTP is optional.

## 2026-12-20 (implementation)

- **Scoring** ages a report relative to its own life, from full confidence down to half at expiry.
  A fixed half-life would clear file hashes as fast as IP addresses.
- **Non-public addresses** are found by bit prefix, so a CIDR that contains a private range is
  rejected too, not only one inside it. URLs whose host is such an address are also rejected.
- **International domains** are accepted only as punycode (`xn--`).
- **Ingest speed** (2026-12-20, development Mac): 100,000 new IP addresses in about 30 seconds, in
  batches of 1,000, with the Erlang VM steady at about 90 MB. PostgreSQL's memory is not measured yet.
- **Feeds**: Feodo Tracker and Spamhaus DROP are presets of the list connector, with IPsum (public
  domain) as the extra free list. These three need no key and start enabled.
- **URLhaus** reports only the URL, never its host. Much malware sits on shared hosts such as
  GitHub, and blocking those would break the customer's network.
- **No Broadway.** Feeds are pulled, and read lazily in batches, so a slow database slows the download.
- **Redirects of feeds are not followed.** An admin enters the final address. This also keeps API keys
  from being sent to another host. Feeds must use HTTPS, and may be 50 MB.
- **Invitations work for 24 hours**, because an admin passes them on by hand. Links by email and the
  first admin's link work for 15 minutes.
- **Only admins delete blocklists and replace their tokens**, because both cut off a firewall.
- **Nobody changes their own role or removes themselves**, so there is always an admin.
- **Pages score again when they are shown**, because the stored score is from the last report.
- **Times** are formatted by the browser, which knows its time zone. The server needs no time zone data.
- **Blocklist tokens are shown once**, because only their hash is stored. "Copy URL" later gives the
  address without the token.
- **Blocklists prefer missing a threat to breaking a network.** An excluded address also keeps out
  networks that overlap it, and a false positive keeps out networks that contain it.
- **Scores are stored again every night, all of them**, because blocklists filter on the stored
  score. Rescoring every live observable takes about 30 s per million, so there are no decay
  buckets to keep. Expiry is always checked at query time (`expires_at > now`).
- **`ETag` is a digest of the list.** `If-Modified-Since` is ignored: a value that expires changes the
  list without changing any date.
- **Pulls** keep the last time for each user agent and address, not a row for every request.
- **Speed**: a list of all 36,500 indicators takes about 0.15 s, and about 1.3 s with 500 false
  positives and 500 excludes.
