package maildns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// ErrLoop reports that no exchanger is preferred to the relay itself.
var ErrLoop = errors.New("maildns: mail routing loop")

// ErrMXLimit reports that the first preference group alone exceeds the
// local address inspection limit. No alternative route was selected.
var ErrMXLimit = errors.New("maildns: too many equal preference exchanges")

// Routes returns preferred MX hosts, preserving resolver order among ties.
// An implicit MX is used only on an empty MX answer with address records.
// Dialers must separately enforce address and egress policy at connect time.
func Routes(ctx context.Context, dns Resolver, domain string) ([]string, error) {
	return RelayRoutes(ctx, dns, domain, nil, nil)
}

// RelayRoutes also removes every exchange of equal or worse preference
// than a local name or address, including aliases (RFC 5321, Section 5.1).
// With local addresses set, inspect up to 32 distinct hostnames. Do not use
// partial preference groups when a local address might be missed. A temporary
// lookup failure alone does not rule out other exchanges. Apply a separate
// connect-time guard against DNS changes and forbidden destinations.
func RelayRoutes(ctx context.Context, dns Resolver, domain string, names []string, addresses []netip.Addr) ([]string, error) {
	d := name(domain)
	if d == "" || dns == nil || !strings.Contains(d, ".") {
		return nil, ErrConfig
	}
	local := make(map[string]bool, len(names))
	for _, v := range names {
		h := name(v)
		if h == "" {
			return nil, ErrConfig
		}
		local[h] = true
	}
	ips := make(map[netip.Addr]bool, len(addresses))
	for _, a := range addresses {
		if !a.IsValid() || a.Zone() != "" {
			return nil, ErrConfig
		}
		ips[a.Unmap()] = true
	}
	self := func(found []netip.Addr) bool {
		return slices.ContainsFunc(found, func(a netip.Addr) bool { return ips[a.Unmap()] })
	}
	records, err := dns.LookupMX(ctx, d+".")
	if err != nil && !absent(err) {
		return nil, err
	}
	if len(records) == 0 {
		found, e := dns.LookupNetIP(ctx, "ip", d+".")
		if e != nil && !absent(e) {
			return nil, e
		}
		if len(found) == 0 {
			return nil, ErrNoRoute
		}
		if local[d] || self(found) {
			return nil, ErrLoop
		}
		return []string{d}, nil
	}
	if len(records) == 1 && records[0] != nil && records[0].Host == "." && records[0].Pref == 0 {
		return nil, ErrNullMX
	}
	records = slices.Clone(records)
	records = slices.DeleteFunc(records, func(v *net.MX) bool { return v == nil || name(v.Host) == "" })
	slices.SortStableFunc(records, func(a, b *net.MX) int { return int(a.Pref) - int(b.Pref) })
	var targets []string
	for len(records) > 0 {
		start, pref := len(targets), records[0].Pref
		for len(records) > 0 && records[0].Pref == pref {
			host := name(records[0].Host)
			records = records[1:]
			if local[host] {
				if start == 0 {
					return nil, ErrLoop
				}
				return targets[:start], nil
			}
			if slices.Contains(targets, host) {
				continue
			}
			if len(targets) == 32 {
				if len(ips) == 0 && len(local) == 0 {
					return targets, nil
				}
				if start == 0 {
					return nil, ErrMXLimit
				}
				return targets[:start], nil
			}
			targets = append(targets, host)
		}
		if len(ips) != 0 {
			for _, host := range targets[start:] {
				found, _ := dns.LookupNetIP(ctx, "ip", host+".")
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if self(found) {
					if start == 0 {
						return nil, ErrLoop
					}
					return targets[:start], nil
				}
			}
		}
		if len(targets) == 32 {
			break
		}
	}
	if len(targets) == 0 {
		return nil, ErrNoRoute
	}
	return targets, nil
}
