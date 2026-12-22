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
