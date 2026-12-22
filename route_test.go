package maildns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"
)

type relayZone struct {
	zone
	locals map[string]bool
}

func (z relayZone) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if z.locals[host] {
		return []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.33")}, nil
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.2")}, nil
}

func TestRelayRoutes(t *testing.T) {
	z := relayZone{zone{mx: []*net.MX{
		{Pref: 10, Host: "primary.example."},
		{Pref: 15, Host: "peer.example."},
		{Pref: 15, Host: "local.example."},
		{Pref: 20, Host: "last.example."},
	}}, map[string]bool{}}
	check := func(names []string, ips []netip.Addr, want []string, wantErr error) {
		t.Helper()
		got, err := RelayRoutes(t.Context(), z, "dest.example", names, ips)
		if !errors.Is(err, wantErr) || !slices.Equal(got, want) {
			t.Fatalf("%v %v", got, err)
		}
	}
	check([]string{"LOCAL.Example"}, nil, []string{"primary.example"}, nil)
	check([]string{"primary.example."}, nil, nil, ErrLoop)
	check([]string{"local.example"}, []netip.Addr{{}}, nil, ErrConfig)
	check([]string{"a..example"}, nil, nil, ErrConfig)
	z.locals["local.example."] = true
	check(nil, []netip.Addr{ip}, []string{"primary.example"}, nil)
	z.mx[0].Pref = 15
	check(nil, []netip.Addr{ip}, nil, ErrLoop)
	z.mx = nil
	z.locals["dest.example."] = true
	check(nil, []netip.Addr{ip}, nil, ErrLoop)
	for i := range 33 {
		z.mx = append(z.mx, &net.MX{Pref: 20, Host: fmt.Sprintf("mail%d.test.", i)})
	}
	check(nil, []netip.Addr{ip}, nil, ErrMXLimit)
	z.mx[0].Pref = 10
	check(nil, []netip.Addr{ip}, []string{"mail0.test"}, nil)
}
