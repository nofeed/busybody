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
