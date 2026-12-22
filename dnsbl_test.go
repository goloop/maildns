package maildns

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestListControls(t *testing.T) {
	pos := ListAnswer{Codes: []netip.Addr{netip.MustParseAddr("127.0.0.2")}}
	neg := ListAnswer{NXDomain: true}
	bad := ListAnswer{Codes: []netip.Addr{netip.MustParseAddr("127.255.255.254"), pos.Codes[0]}}
	other := ListAnswer{Codes: []netip.Addr{netip.MustParseAddr("192.0.2.4")}}
	for _, tc := range []struct {
		replies      []ListAnswer
		want, reason string
	}{
		{[]ListAnswer{pos, neg, neg}, Clear, ""},
		{[]ListAnswer{pos, neg, pos}, Listed, ""},
		{[]ListAnswer{neg}, Unknown, "positive"},
		{[]ListAnswer{pos, pos}, Unknown, "negative"},
		{[]ListAnswer{pos, neg, bad}, Unknown, "restricted"},
		{[]ListAnswer{pos, bad}, Unknown, "restricted"},
		{[]ListAnswer{bad}, Unknown, "restricted"},
		{[]ListAnswer{pos, neg, other}, Unknown, "answer"},
		{[]ListAnswer{pos, neg, {}}, Unknown, "answer"},
		{[]ListAnswer{pos, neg}, Unknown, "resolver"},
	} {
		calls := []string{}
		result := DNSBL(t.Context(), func(_ context.Context, q string) (ListAnswer, error) {
			calls = append(calls, q)
			if len(calls) > len(tc.replies) {
				return ListAnswer{}, errors.New("contains a credential")
			}
			return tc.replies[len(calls)-1], nil
		}, "key.list.test.", netip.MustParseAddr("192.0.2.33"))
		want := []string{"2.0.0.127.key.list.test.", "1.0.0.127.key.list.test.", "33.2.0.192.key.list.test."}
		if result.Status != tc.want || result.Reason != tc.reason || !slices.Equal(want[:len(calls)], calls) {
			t.Fatal(result, calls)
		}
		if result.Status == Listed && !slices.Equal(result.Codes, []string{"127.0.0.2"}) {
			t.Fatal(result)
		}
	}
}

func TestListIPv6(t *testing.T) {
	var calls []string
	lookup := func(ctx context.Context, q string) (ListAnswer, error) {
		calls = append(calls, q)
		if len(calls) == 2 {
			return ListAnswer{NXDomain: true}, nil
		}
		return ListAnswer{Codes: []netip.Addr{netip.MustParseAddr("127.0.1.61"), netip.MustParseAddr("127.0.1.2"), netip.MustParseAddr("127.0.1.2")}}, nil
	}
	ip := netip.MustParseAddr("2001:db8::a")
	result := DNSBL(t.Context(), lookup, "ip.example.org", ip)
	if result.Status != Listed || len(calls) != 3 || len(result.Codes) != 2 ||
		!strings.HasPrefix(calls[0], "2.0.0.0.0.0.f.7.f.f.f.f.") ||
		!strings.HasPrefix(calls[1], "1.0.0.0.0.0.f.7.f.f.f.f.") ||
		!strings.HasPrefix(calls[2], "a.0.") || !strings.HasSuffix(calls[2], "8.b.d.0.1.0.0.2.ip.example.org.") {
		t.Fatal(calls, result)
	}
	if DNSBL(t.Context(), lookup, "wrong", ip).Reason != "configuration" {
		t.Fatal("zone")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if DNSBL(canceled, lookup, "example.org", ip).Reason != "resolver" || len(calls) != 3 {
		t.Fatal(calls)
	}
}
