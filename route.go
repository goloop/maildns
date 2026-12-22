package maildns

import (
	"context"
	"net"
	"slices"
	"strings"
)

// Routes returns preferred MX hosts, preserving resolver order among ties.
// An implicit MX is used only on an empty MX answer with address records.
// Dialers must separately enforce address and egress policy at connect time.
func Routes(ctx context.Context, dns Resolver, domain string) ([]string, error) {
	d := name(domain)
	if d == "" || dns == nil || !strings.Contains(d, ".") {
		return nil, ErrConfig
	}
	records, err := dns.LookupMX(ctx, d+".")
	if err != nil && !absent(err) {
		return nil, err
	}
	if len(records) == 0 {
		ips, e := dns.LookupNetIP(ctx, "ip", d+".")
		if e != nil && !absent(e) {
			return nil, e
		}
		if len(ips) == 0 {
			return nil, ErrNoRoute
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
	for _, rec := range records {
		host := name(rec.Host)
		if !slices.Contains(targets, host) {
			targets = append(targets, host)
		}
		if len(targets) >= 32 {
			break
		}
	}
	if len(targets) == 0 {
		return nil, ErrNoRoute
	}
	return targets, nil
}
