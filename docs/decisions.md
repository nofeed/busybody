# Decisions

Choices the phase 1 spec left open. Newest first.

## 2026-12-20 (Nicholas)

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
- **Stored keys** are encrypted with a key derived from `SECRET_KEY_BASE`. Changing it means entering them again.
- **Searches are in the address** (`/?q=`), so "back" and reload keep them. That limits one search to about
  7,500 characters, because servers and proxies refuse longer addresses.
- **Pages score again when they are shown**, because the stored score is from the last report.
- **Times** are formatted by the browser, which knows its time zone. The server needs no time zone data.
