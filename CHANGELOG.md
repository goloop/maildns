# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-23

First release.

### Added
- DNS plan for a mail domain, compared with resolver answers, with separate ownership, inbound and outbound results.
- Custom MAIL FROM subdomain for SPF on relays.
- Optional discovery, submission, MTA-STS and TLS reporting records.
- MX discovery with `Routes`, and `RelayRoutes` to remove local MX preference groups and lower priority backups.
- Independent public MX check that requires evidence for the last hop of a gateway.
- DNSSEC-aware MX selection, SMTP TLSA discovery, DANE-EE and DANE-TA verification.
- DNSBL checks with positive and negative control records.
