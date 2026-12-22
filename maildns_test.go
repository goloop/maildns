package maildns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

var ip = netip.MustParseAddr("192.0.2.33")

type zone struct {
	txt    map[string][]string
	mx     []*net.MX
	ip     []netip.Addr
	ptr    string
	outage string
}

func (z zone) LookupTXT(_ context.Context, q string) ([]string, error) {
	if z.outage == q {
		return nil, &net.DNSError{IsTimeout: true}
	}
	return z.txt[q], nil
}
func (z zone) LookupMX(_ context.Context, q string) ([]*net.MX, error) { return z.mx, nil }
func (z zone) LookupNetIP(_ context.Context, network, q string) ([]netip.Addr, error) {
	return z.ip, nil
}
func (z zone) LookupAddr(_ context.Context, q string) ([]string, error) { return []string{z.ptr}, nil }
func TestPlan(t *testing.T) {
	p := Plan{Domain: "example.org", Hostname: "mx.example.net", Selector: "s", Token: "0123456789abcdef", DKIM: "v=DKIM1; k=rsa; p=Example", HostIP: ip, SourceIP: ip}
	z := zone{txt: map[string][]string{}, mx: []*net.MX{{Host: "MX.example.net.", Pref: 10}}, ip: []netip.Addr{ip}, ptr: "mx.example.net."}
	tests := Tests{SPF: Pass, DMARC: Pass, Signature: Pass, Listener: Pass, Transport: Pass}
	assert := func(proof, in, out string) {
		t.Helper()
		e, err := p.Check(t.Context(), z, tests)
		if err != nil || e.Ownership != proof || e.Inbound != in || e.Outbound != out {
			t.Fatalf("%+v %v", e, err)
		}
	}
	assert(Fail, Fail, Fail)
	z.txt["_mail-verify.example.org."] = []string{p.Token}
	assert(Pass, Pass, Fail)
	z.txt["s._domainkey.example.org."] = []string{"v=DKIM1;p=Wrong"}
	assert(Pass, Pass, Fail)
	z.txt["s._domainkey.example.org."] = []string{"v=DKIM1;p=Example"}
	delete(z.txt, "_mail-verify.example.org.")
	assert(Pass, Pass, Pass)
	tests.SPF = Fail
	assert(Pass, Pass, Fail)
	tests.SPF = Pass
	z.ptr = "other.example.net."
	assert(Pass, Pass, Fail)
	p.Relay = true
	p.SPFDomain = "bounce.example.org"
	records, err := p.Records()
	if err != nil || records[3].Name != p.SPFDomain {
		t.Fatal(records, err)
	}
	p.SPFDomain = "notexample.org"
	if _, err = p.Records(); err == nil {
		t.Fatal("accepted unrelated envelope domain")
	}
	p.SPFDomain = ""
	assert(Pass, Pass, Pass)
	z.mx = nil
	assert(Pass, Fail, Pass)
	z.outage = "s._domainkey.example.org."
	assert(Unknown, Fail, Unknown)
}
func TestRoutes(t *testing.T) {
	z := zone{mx: []*net.MX{{Host: "."}}}
	if _, err := Routes(t.Context(), z, "example.com"); !errors.Is(err, ErrNullMX) {
		t.Fatal(err)
	}
	z.mx = []*net.MX{{Host: "b.example.org", Pref: 20}, {Host: "a.example.org.", Pref: 10}}
	hosts, e := Routes(t.Context(), z, "example.com")
	if e != nil || !slices.Equal(hosts, []string{"a.example.org", "b.example.org"}) {
		t.Fatal(hosts, e)
	}
	z.mx = nil
	if _, e = Routes(t.Context(), z, "example.com"); !errors.Is(e, ErrNoRoute) {
		t.Fatal(e)
	}
	z.ip = []netip.Addr{ip}
	if hosts, e = Routes(t.Context(), z, "example.com"); e != nil || hosts[0] != "example.com" {
		t.Fatal(hosts, e)
	}
}
func TestSTS(t *testing.T) {
	z := zone{txt: map[string][]string{"_mta-sts.example.org.": {"v=STSv1; id=123abc;"}}}
	if id, err := STSVersion(t.Context(), z, "example.org"); err != nil || id != "123abc" {
		t.Fatal(err)
	}
	p, err := ParseSTS("version: STSv1\r\nmode: enforce\r\nmx: *.example.org\r\nmx: mail.test\r\nmax_age: 3600\r\n")
	if err != nil || p.MaxAge != time.Hour || !p.Matches("mx.example.org.") || p.Matches("deep.mx.example.org") || p.Matches("example.org") || !p.Matches("MAIL.TEST") {
		t.Fatal(p, err)
	}
	for _, raw := range []string{"", "version: STSv1\nmode: enforce\nmax_age: 1", "version: STSv1\nmode: none\nmax_age: 40000000", "mode: none\nversion: STSv1\nmax_age: 0"} {
		if _, e := ParseSTS(raw); e == nil {
			t.Fatal(raw)
		}
	}
}
func FuzzSTS(f *testing.F) {
	f.Add("version: STSv1\nmode: testing\nmx: *.example.org\nmax_age: 86400")
	f.Fuzz(func(t *testing.T, s string) {
		if p, err := ParseSTS(s); err == nil && p.Matches("") {
			t.Fatal("empty host")
		}
	})
}

type gatewayZone struct {
	zone
	ingress netip.Addr
}

func (z gatewayZone) LookupNetIP(_ context.Context, _, q string) ([]netip.Addr, error) {
	if q == "gateway.host.test." {
		return []netip.Addr{z.ingress}, nil
	}
	return z.ip, nil
}
func TestGateway(t *testing.T) {
	p := Plan{Domain: "a.test", Hostname: "mail.node.test", Selector: "mail", DKIM: "v=DKIM1;p=key", Token: "1234567890123456", HostIP: ip, SourceIP: ip,
		Gateway: "gateway.host.test", GatewayIP: netip.MustParseAddr("2001:db8::6")}
	z := gatewayZone{zone: zone{txt: map[string][]string{"mail._domainkey.a.test.": {p.DKIM}}, ip: []netip.Addr{ip}, ptr: p.Hostname, mx: []*net.MX{{Host: "gateway.host.test."}}}, ingress: p.GatewayIP}
	tests := Tests{Listener: Pass, Transport: Pass, SPF: Pass, DMARC: Pass, Signature: Pass}
	check := func(in, out string) {
		t.Helper()
		ev, e := p.Check(t.Context(), z, tests)
		if e != nil || ev.Inbound != in || ev.Outbound != out {
			t.Fatalf("%+v %v", ev, e)
		}
	}
	check(Unknown, Pass)
	tests.Gateway = Pass
	check(Pass, Pass)
	z.mx[0].Host = p.Hostname
	check(Fail, Pass)
	z.mx[0].Host = p.Gateway
	z.ingress = ip
	check(Fail, Pass)
	z.ingress = p.GatewayIP
	p.SourceIP = p.GatewayIP
	check(Pass, Fail)
	for _, invalid := range []string{p.Hostname, "", "localhost", "mx..test"} {
		p.Gateway = invalid
		if _, e := p.Records(); e == nil {
			t.Fatal(invalid)
		}
	}
	p.Gateway = "gateway.host.test"
	p.GatewayIP = netip.Addr{}
	if _, e := p.Records(); e == nil {
		t.Fatal("missing gateway IP")
	}
}
