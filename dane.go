package maildns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// ErrDANE indicates an unsuccessful TLSA authentication. Do not try the
// same exchange with ordinary PKIX or in cleartext.
var ErrDANE = errors.New("maildns: DANE authentication failed")

// ErrDNSSEC identifies a failed or inconsistent validation lookup. DNSSEC
// errors must not be mistaken for unsigned data or lack of a TLSA record.
var ErrDNSSEC = errors.New("maildns: DNSSEC lookup failed")

// MXSet includes the final owner after alias expansion. Secure must
// describe the entire lookup including redirects and negative answers.
type MXSet struct {
	Canonical string
	Records   []*net.MX
	Secure    bool
}

// AddressSet describes the requested address family at a mail exchanger.
// InitialSecure indicates that at least the initial name was authenticated.
// Set Secure only when the full chain through the addresses is secure.
type AddressSet struct {
	Canonical             string
	Addresses             []netip.Addr
	InitialSecure, Secure bool
}

// TLSASet includes every record in the answer, even unsupported ones.
type TLSASet struct {
	Records []TLSA
	Secure  bool
}

// DANEResolver is backed by a trusted DNSSEC validator. Lookup methods
// receive absolute names. LookupAddressSet takes "ip4" or "ip6" and a
// hostname. LookupTLSASet takes the complete service name. Return empty
// sets for authenticated denial or ordinary absence, errors for bogus,
// indeterminate and failed lookups. Do not trust AD over a public network.
type DANEResolver interface {
	Resolver
	LookupMXSet(context.Context, string) (MXSet, error)
	LookupAddressSet(context.Context, string, string) (AddressSet, error)
	LookupTLSASet(context.Context, string) (TLSASet, error)
}

// ExchangeSet keeps the validated next hop and its original MX result
// together. It applies to one delivery attempt.
type ExchangeSet struct {
	resolver          DANEResolver
	hosts             []string
	domain, canonical string
	secure            bool
}

// Hosts returns exchanges ordered by preference.
func (s ExchangeSet) Hosts() []string { return slices.Clone(s.hosts) }

// Secure reports whether the next hop, including implicit MX selection,
// was authenticated by the resolver.
func (s ExchangeSet) Secure() bool { return s.secure }

type fixedMX struct {
	Resolver
	records []*net.MX
}

func (m fixedMX) LookupMX(context.Context, string) ([]*net.MX, error) { return m.records, nil }

// DANERoutes uses the exact MX answer that supplied the security status.
// It retains the preference and local loop rules of RelayRoutes. For an
// insecure MX lookup this implementation uses pre-DANE transport policy.
func DANERoutes(ctx context.Context, resolver DANEResolver, domain string, names []string, addresses []netip.Addr) (ExchangeSet, error) {
	var s ExchangeSet
	d := name(domain)
	if resolver == nil || !strings.Contains(d, ".") {
		return s, ErrConfig
	}
	mx, err := resolver.LookupMXSet(ctx, d+".")
	if err != nil {
		return s, errors.Join(ErrDNSSEC, err)
	}
	target := name(mx.Canonical)
	if !strings.Contains(target, ".") {
		return s, ErrDNSSEC
	}
	for _, v := range mx.Records {
		if v == nil || (v.Host != "." && name(v.Host) == "") {
			return s, ErrDNSSEC
		}
	}
	if len(mx.Records) == 0 {
		for _, v := range names {
			if name(v) == d {
				return s, ErrLoop
			}
		}
	}
	hosts, err := RelayRoutes(ctx, fixedMX{resolver, mx.Records}, target, names, addresses)
	if err != nil {
		return s, err
	}
	return ExchangeSet{resolver, hosts, d, target, mx.Secure}, nil
}

// Policy discovers the SMTP TLSA policy for host on TCP port 25. Use a
// family matching the actual dial. A lookup error disqualifies this host
// even when STS validation would succeed. The zero policy permits use of
// the application's regular transport policy.
func (s ExchangeSet) Policy(ctx context.Context, network, host string) (DANEPolicy, error) {
	var empty DANEPolicy
	h := name(host)
	if s.resolver == nil || !slices.Contains(s.hosts, h) || (network != "ip4" && network != "ip6") {
		return empty, ErrConfig
	}
	if !s.secure {
		return empty, nil
	}
	ips, err := s.resolver.LookupAddressSet(ctx, network, h+".")
	if err != nil {
		return empty, errors.Join(ErrDNSSEC, err)
	}
	if len(ips.Addresses) == 0 {
		return empty, ErrNoRoute
	}
	canonical := name(ips.Canonical)
	if canonical == "" {
		return empty, ErrDNSSEC
	}
	if !ips.Secure && (!ips.InitialSecure || h == canonical) {
		return empty, nil
	}
	candidates := []string{h}
	if ips.Secure && h != canonical {
		candidates = []string{canonical, h}
	}
	for _, base := range candidates {
		if len(base) > 244 {
			return empty, ErrDNSSEC
		}
		rr, err := s.resolver.LookupTLSASet(ctx, "_25._tcp."+base+".")
		if err != nil {
			return empty, errors.Join(ErrDNSSEC, err)
		}
		if !rr.Secure || len(rr.Records) == 0 {
			continue
		}
		return newDANEPolicy(base, s.domain, s.canonical, rr.Records)
	}
	return empty, nil
}
