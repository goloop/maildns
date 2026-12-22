# maildns

## Setup

Pass ASCII DNS names, the intended address and the egress IP to Plan.
Keep the token and public key unique to this claim. Records returns logical
TXT values. Never overwrite an existing SPF record without merging legitimate
sources. Set Relay when the external transport manages its own PTR.

Check requires Tests from the caller's authentication and transport probes.
A matching token or key proves ownership. Inbound also needs MX, host
address and listener. Outbound needs passing SPF, signature, key, policy and
transport results. Direct delivery requires a forward-confirmed PTR. Keep
activation separate and bind each verdict to its configuration revision.
Unknown means fresh verification could not complete.

## Delivery

Routes handles DNS MX preference and implicit delivery. ErrNullMX represents
an explicit refusal to receive mail. Use RelayRoutes with local hostnames
and addresses to exclude the relay, all its peers at the same preference
and any less preferred MX records. Check for ErrLoop and bound the context
for address lookups. Supply a resolver that randomizes ties. Apply network
restrictions when dialing each host.

STSVersion reads the DNS id. Cache successful HTTPS
policies according to MaxAge. ParseSTS accepts documents up to 64 KiB.
Matches limits wildcard matches to one label. Enforce certificate validation
as a separate step before transferring message data.

Set SPFDomain to a custom envelope subdomain when a relay rewrites MAIL FROM.

## Optional client and policy records

Services.Records plans IMAPS, TLS submission and STARTTLS submission SRV
records for nonzero ports. Use a direct A or AAAA owner as the target.
Discovery adds aliases for autoconfig and autodiscover. Provide HTTPS with
a certificate per public hostname. Enable TLSReports after the local
tlsrpt mailbox is usable. Set STSHost to plan its alias and test the HTTPS
policy before setting an alphanumeric STSID. Change the id with the policy.

Services.Check runs up to eight lookups using the supplied context.
Unknown indicates an inconclusive DNS error. Warning includes absence or
a different record. The result does not change Plan.Check or replace a
client, policy or certificate test.

## Inbound gateway

Set `Plan.Gateway` and `Plan.GatewayIP` only when a separate operator-facing
MX forwards mail to the final server. The MX and its address alone cannot
establish forwarding. Set `Tests.Gateway` to `Pass` after checking the authenticated
last hop for this domain and this gateway. Leaving the field empty produces
`Unknown` even if DNS is correct. The gateway cannot satisfy the sending
server's forward-confirmed reverse address check.

## DANE for SMTP

Use DANERoutes with a trusted validating resolver and absolute ASCII names.
The resolver owns DNSSEC validation, including all CNAMEs. Never rely on an
AD bit carried across an untrusted connection. Use each returned host in
order and call Policy with the address family used by your dialer. A DNS
error skips this host. Do not reuse results beyond this delivery attempt.

A Required policy mandates TLS even when all associations are unsupported.
If Usable, use the policy's ServerName for SNI and VerifyConnection as the
TLS peer authenticator in place of the usual public CA check. Disable session
caching across destinations. A failed check precludes delivery to the host.
For other cases, keep the application's STS and TLS requirements.

Usage 3 checks the actual end entity and its association. Usage 2 verifies
the chain and a DNS subject alternative name including the original and
expanded next hop. Full CA certificates may be supplied in DNS. For digest
or public key trust anchors the CA must appear in the handshake. Supported
selectors are certificate and SPKI, with full, SHA-256 and SHA-512 matching.
The preferred digest is SHA-512 for each usage and selector when present.
Unsupported secure records still require TLS. The limit is 128 records,
65535 association bytes in total, 32760 each, and 64 certificates.

## DNS lists

Use DNSBL only with permission for the chosen service. ListLookup must use
the operator's resolver and distinguish NXDOMAIN from NODATA. Configure
the resolver to preserve the list's loopback response codes. Each check
performs at most three queries, including both RFC 5782 controls. Cache
and rate limit outside this package. Do not log query names containing
service keys. A Clear result applies only to that list and that query.
Do not use a result as the sole reason for refusing a message.
