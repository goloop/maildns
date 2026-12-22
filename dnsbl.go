package maildns

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

const (
	Listed = "listed"
	Clear  = "clear"
)

// ListAnswer contains A record return codes, never dialable endpoints.
// Set NXDomain only for a DNS name error. NOERROR with no records cannot
// establish absence from a list that signals absence with NXDOMAIN.
type ListAnswer struct {
	Codes    []netip.Addr
	NXDomain bool
}

// ListLookup resolves one absolute DNSBL name through a trusted resolver.
type ListLookup func(context.Context, string) (ListAnswer, error)

// ListResult intentionally omits the query, zone and resolver error. They
// can include a subscription key. Reason is set only for unknown results.
type ListResult struct {
	Status string
	Reason string
	Codes  []string
}

// DNSBL checks a single IP against an operator-authorized DNSBL zone.
// The implementation accepts 127.0.0.0/16 response codes and treats
// 127.255.255.0/24 as service errors. Only an NXDOMAIN response after
// both positive and negative control checks can return Clear. Use zones
// with these conventions. Rate limit at the caller, never per message.
func DNSBL(ctx context.Context, lookup ListLookup, zone string, ip netip.Addr) ListResult {
	zone = name(zone)
	if !strings.Contains(zone, ".") || len(zone) > 189 || !ip.IsValid() || ip.Zone() != "" || lookup == nil {
		return inconclusive("configuration")
	}
	ip = ip.Unmap()
	plus, minus := netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")
	if ip.Is6() {
		plus = netip.AddrFrom16(plus.As16())
		minus = netip.AddrFrom16(minus.As16())
	}
	ask := func(addr netip.Addr) ListResult {
		if ctx.Err() != nil {
			return inconclusive("resolver")
		}
		rr, err := lookup(ctx, reversedIP(addr)+"."+zone+".")
		if err != nil {
			return inconclusive("resolver")
		}
		if rr.NXDomain && len(rr.Codes) == 0 {
			return ListResult{Status: Clear, Codes: []string{}}
		}
		if rr.NXDomain || len(rr.Codes) == 0 || len(rr.Codes) > 64 {
			return inconclusive("answer")
		}
		var values []string
		for _, code := range rr.Codes {
			if !code.Is4() {
				return inconclusive("answer")
			}
			a := code.As4()
			if a[0] == 127 && a[1] == 255 && a[2] == 255 {
				return inconclusive("restricted")
			}
			if a[0] != 127 || a[1] != 0 {
				return inconclusive("answer")
			}
			values = append(values, code.String())
		}
		slices.Sort(values)
		return ListResult{Status: Listed, Codes: slices.Compact(values)}
	}
	if r := ask(plus); r.Status != Listed {
		if r.Status == Unknown {
			return r
		}
		return inconclusive("positive")
	}
	if r := ask(minus); r.Status != Clear {
		if r.Status == Unknown {
			return r
		}
		return inconclusive("negative")
	}
	return ask(ip)
}

func inconclusive(reason string) ListResult {
	return ListResult{Status: Unknown, Reason: reason, Codes: []string{}}
}

func reversedIP(ip netip.Addr) string {
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	}
	b := ip.As16()
	digits := hex.EncodeToString(b[:])
	var out strings.Builder
	out.Grow(63)
	for i := len(digits) - 1; i >= 0; i-- {
		if i < len(digits)-1 {
			out.WriteByte('.')
		}
		out.WriteByte(digits[i])
	}
	return out.String()
}
