# Changelog

## [Unreleased]

`maildns` builds a mail domain's DNS plan and compares it with resolver answers. It exposes separate ownership, inbound and outbound results.

Support a custom MAIL FROM subdomain for SPF on relays.

Plan and check optional discovery, submission, MTA-STS and TLS reporting records.

Add RelayRoutes to remove local MX preference groups and lower priority backups.

Check an independent public MX and require evidence for a gateway's last hop.

Add DNSSEC-aware MX selection, CNAME-aware SMTP TLSA discovery, DANE-EE
and DANE-TA verification and aggregate report policy lines.

Check an operator-selected DNSBL with positive and negative control records.
