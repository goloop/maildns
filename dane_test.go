package maildns

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

type secureZone struct {
	zone
	exchange MXSet
	target   AddressSet
	rr       map[string]TLSASet
	fail     string
	calls    []string
}

func (s *secureZone) ask(q string) error {
	s.calls = append(s.calls, q)
	if s.fail == q {
		return context.DeadlineExceeded
	}
	return nil
}
func (s *secureZone) LookupMXSet(_ context.Context, q string) (MXSet, error) {
	return s.exchange, s.ask(q)
}
func (s *secureZone) LookupAddressSet(_ context.Context, network, q string) (AddressSet, error) {
	return s.target, s.ask(network + " " + q)
}
func (s *secureZone) LookupTLSASet(_ context.Context, q string) (TLSASet, error) {
	return s.rr[q], s.ask(q)
}

func TestDANERoutes(t *testing.T) {
	const h = "mx.remote.test"
	const cname = "edge.test"
	const direct = "_25._tcp." + h + "."
	const alias = "_25._tcp." + cname + "."
	rr := TLSASet{Secure: true, Records: []TLSA{{3, 1, 1, make([]byte, 32)}}}
	s := &secureZone{
		zone:     zone{mx: []*net.MX{{Host: "different.test."}}, ip: []netip.Addr{ip}},
		exchange: MXSet{Canonical: "remote.test.", Secure: true, Records: []*net.MX{{Host: h + ".", Pref: 5}, {Host: "local.test.", Pref: 10}, {Host: "backup.test.", Pref: 12}}},
		target:   AddressSet{Canonical: cname + ".", Addresses: []netip.Addr{ip}, Secure: true},
		rr:       map[string]TLSASet{direct: rr},
	}
	get := func() (ExchangeSet, error) {
		return DANERoutes(t.Context(), s, "user.test", []string{"local.test"}, nil)
	}
	route, err := get()
	if err != nil || !route.Secure() || !slices.Equal(route.Hosts(), []string{h}) {
		t.Fatal(route, err)
	}
	query := func() (DANEPolicy, error) {
		s.calls = nil
		return route.Policy(t.Context(), "ip4", h)
	}
	if _, e := route.Policy(t.Context(), "ip6", "other.test"); !errors.Is(e, ErrConfig) {
		t.Fatal(e)
	}
	if _, e := route.Policy(t.Context(), "ip", h); !errors.Is(e, ErrConfig) {
		t.Fatal(e)
	}
	p, err := query()
	if err != nil || !p.Required() || !p.Usable() || p.ServerName() != h ||
		!slices.Equal(s.calls, []string{"ip4 " + h + ".", alias, direct}) || !slices.Equal(p.refs, []string{h, "user.test", "remote.test"}) {
		t.Fatal(p, s.calls, err)
	}
	s.rr[alias] = rr
	if p, e := query(); e != nil || p.ServerName() != cname || len(s.calls) != 2 {
		t.Fatal(p, e, s.calls)
	}
	s.rr[alias] = TLSASet{Secure: true, Records: []TLSA{{1, 1, 1, make([]byte, 32)}}}
	if p, e := query(); e != nil || !p.Required() || p.Usable() || p.VerifyConnection(tls.ConnectionState{}) == nil {
		t.Fatal(p, e)
	}
	s.rr[alias] = TLSASet{Records: rr.Records}
	if p, e := query(); e != nil || p.ServerName() != h {
		t.Fatal(p, e)
	}
	for _, q := range []string{"ip4 " + h + ".", alias, direct} {
		s.fail = q
		if p, e := query(); !errors.Is(e, ErrDNSSEC) || !errors.Is(e, context.DeadlineExceeded) || p.Required() {
			t.Fatal(p, e)
		}
	}
	s.fail = ""
	s.target.Secure = false
	s.target.InitialSecure = true
	if p, e := query(); e != nil || p.ServerName() != h || slices.Contains(s.calls, alias) {
		t.Fatal(p, s.calls, e)
	}
	s.target.InitialSecure = false
	if p, e := query(); e != nil || p.Required() || len(s.calls) != 1 {
		t.Fatal(p, s.calls, e)
	}
	s.target.Addresses = nil
	if _, e := query(); !errors.Is(e, ErrNoRoute) {
		t.Fatal(e)
	}
	s.exchange.Secure = false
	route, err = get()
	if err != nil || route.Secure() {
		t.Fatal(route, err)
	}
	if p, e := query(); e != nil || p.Required() || len(s.calls) != 0 {
		t.Fatal(p, e)
	}
	s.exchange.Records = nil
	if r, e := get(); e != nil || !slices.Equal(r.Hosts(), []string{"remote.test"}) {
		t.Fatal(r, e)
	}
	if _, e := DANERoutes(t.Context(), s, "user.test", []string{"user.test"}, nil); !errors.Is(e, ErrLoop) {
		t.Fatal(e)
	}
	s.exchange.Records = []*net.MX{{Host: "."}}
	if _, e := get(); !errors.Is(e, ErrNullMX) {
		t.Fatal(e)
	}
	s.exchange.Records = []*net.MX{nil}
	if _, e := get(); !errors.Is(e, ErrDNSSEC) {
		t.Fatal(e)
	}
	s.fail = "user.test."
	if _, e := get(); !errors.Is(e, ErrDNSSEC) {
		t.Fatal(e)
	}
}

func testChain(t *testing.T, name string, expired bool) (*x509.Certificate, *x509.Certificate) {
	t.Helper()
	rootPub, rootKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	pub, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, NotBefore: now.Add(-4 * time.Hour), NotAfter: now.Add(4 * time.Hour), KeyUsage: x509.KeyUsageCertSign}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{name}, NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if expired {
		leaf.NotAfter = now.Add(-time.Hour)
	}
	makeCert := func(c *x509.Certificate, key ed25519.PublicKey) *x509.Certificate {
		raw, e := x509.CreateCertificate(rand.Reader, c, ca, key, rootKey)
		if e != nil {
			t.Fatal(e)
		}
		parsed, e := x509.ParseCertificate(raw)
		if e != nil {
			t.Fatal(e)
		}
		return parsed
	}
	return makeCert(leaf, pub), makeCert(ca, rootPub)
}

func TestTLSAAssociations(t *testing.T) {
	leaf, ca := testChain(t, "example.org", false)
	other, wrong := testChain(t, "elsewhere.test", false)
	expired, old := testChain(t, "mx.example.org", true)
	check := func(want bool, certs []*x509.Certificate, rr ...TLSA) DANEPolicy {
		t.Helper()
		p, e := newDANEPolicy("mx.example.org", "example.org", "real.test", rr)
		if e != nil || !p.Required() {
			t.Fatal(p, e)
		}
		e = p.VerifyConnection(tls.ConnectionState{PeerCertificates: certs})
		if (e == nil) != want {
			t.Fatal(p.lines, e)
		}
		return p
	}
	digest := func(raw []byte) []byte { v := sha256.Sum256(raw); return v[:] }
	chain := []*x509.Certificate{leaf, ca}
	check(true, chain, TLSA{2, 1, 1, digest(ca.RawSubjectPublicKeyInfo)})
	check(true, chain, TLSA{2, 1, 0, ca.RawSubjectPublicKeyInfo})
	check(true, chain, TLSA{2, 0, 1, digest(ca.Raw)})
	check(true, chain[:1], TLSA{2, 0, 0, ca.Raw})
	check(false, chain[:1], TLSA{2, 0, 1, digest(ca.Raw)})
	check(false, chain, TLSA{2, 0, 0, wrong.Raw})
	check(false, chain, TLSA{2, 0, 1, digest(leaf.Raw)})
	check(false, []*x509.Certificate{other, wrong}, TLSA{2, 0, 0, wrong.Raw})
	check(false, []*x509.Certificate{expired, old}, TLSA{2, 0, 0, old.Raw})
	check(true, []*x509.Certificate{expired}, TLSA{3, 0, 0, expired.Raw})
	check(true, []*x509.Certificate{other}, TLSA{3, 1, 0, other.RawSubjectPublicKeyInfo})
	check(true, chain, TLSA{3, 0, 1, digest(other.Raw)}, TLSA{3, 0, 1, digest(leaf.Raw)})
	check(false, chain, TLSA{3, 0, 1, digest(other.Raw)})
	check(false, chain, TLSA{3, 1, 1, digest(leaf.Raw)})
	check(false, chain, TLSA{1, 1, 1, digest(leaf.RawSubjectPublicKeyInfo)})
	check(false, nil, TLSA{3, 0, 0, leaf.Raw})
	check(false, []*x509.Certificate{nil}, TLSA{3, 0, 0, leaf.Raw})
	strong := sha512.Sum512(leaf.Raw)
	bad := TLSA{3, 0, 2, make([]byte, 64)}
	medium := TLSA{3, 0, 1, digest(leaf.Raw)}
	check(false, chain, bad, medium)
	check(true, chain, bad, TLSA{3, 0, 0, leaf.Raw})
	check(true, chain, bad, TLSA{3, 1, 1, digest(leaf.RawSubjectPublicKeyInfo)})
	check(true, chain, medium, TLSA{3, 0, 2, make([]byte, 7)})
	check(true, chain, medium, TLSA{3, 0, 2, strong[:]})
	p := check(true, chain, medium, medium)
	medium.Data[0] ^= 1
	lines := p.Lines()
	lines[0] = "changed"
	if len(p.Lines()) != 1 || p.Lines()[0] == lines[0] || p.VerifyConnection(tls.ConnectionState{PeerCertificates: chain}) != nil {
		t.Fatal("mutable policy")
	}
	if _, e := newDANEPolicy("mx.example.org", "", "", make([]TLSA, 129)); !errors.Is(e, ErrDNSSEC) {
		t.Fatal(e)
	}
}
