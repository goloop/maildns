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
an explicit refusal to receive mail. Apply network restrictions when actually
dialing each host. STSVersion reads the DNS id. Cache successful HTTPS
policies according to MaxAge. ParseSTS accepts documents up to 64 KiB.
Matches limits wildcard matches to one label. Enforce certificate validation
as a separate step before transferring message data.

Set SPFDomain to a custom envelope subdomain when a relay rewrites MAIL FROM.
