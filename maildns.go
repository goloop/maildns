// Package maildns plans DNS records for a mail domain and compares them
// with evidence from a resolver. It makes no DNS changes. Callers supply
// authentication results and decide when a ready route should go live.
package maildns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// Resolver is the part of net.Resolver used for public evidence.
type Resolver interface {
	LookupTXT(context.Context, string) ([]string, error)
	LookupMX(context.Context, string) ([]*net.MX, error)
	LookupAddr(context.Context, string) ([]string, error)
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

const (
	Pass    = "pass"
	Fail    = "fail"
	Unknown = "unknown"
	Warning = "warning"
)

var (
	ErrConfig  = errors.New("maildns: invalid configuration")
	ErrNullMX  = errors.New("maildns: domain accepts no mail")
	ErrNoRoute = errors.New("maildns: no mail route")
)

// Plan holds operator-selected values. Token and DKIM must be unique to the
// domain claim. HostIP is the server address. SourceIP is the actual egress IP.
type Plan struct {
	Domain, Hostname, Selector, DKIM, Token string
	HostIP, SourceIP                        netip.Addr
	// Relay omits direct-delivery PTR requirements. The caller must verify
	// the TLS transport and SPF authorization of the relay separately.
	Relay bool
	// SPF is the suggested policy. Leave empty for a single address policy.
	SPF string
	// SPFDomain optionally names a custom envelope subdomain on a relay.
	SPFDomain string
	// Gateway names a separate public MX. Set GatewayIP and supply
	// independent evidence of forwarding through Tests.Gateway.
	Gateway   string
	GatewayIP netip.Addr
}

// Record is a logical record. Split long TXT values into multiple strings
// within the same record if a DNS editor requires that syntax.
type Record struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Check records evidence for a single test. DNS errors that do not prove
// absence produce Unknown and must not activate a new route.
type Check struct {
	Record
	Actual []string `json:"actual"`
	Status string   `json:"status"`
}

// Evidence keeps control, routing and outbound authorization independent.
type Evidence struct {
	Checks                       []Check
	Ownership, Inbound, Outbound string
}

// Tests are supplied by a mail authenticator and live transport checks.
// Each value must be Pass, Fail, or Unknown. Empty values mean Unknown.
type Tests struct {
	SPF, DMARC, Signature, Listener, Transport string
	// Gateway verifies the authenticated last hop for this domain.
	Gateway string
}

func name(s string) string {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if s == "" || len(s) > 253 {
		return ""
	}
	for _, part := range strings.Split(s, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return ""
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return ""
			}
		}
	}
	return s
}

func (p Plan) exchange() string {
	if p.Gateway != "" {
		return name(p.Gateway)
	}
	return name(p.Hostname)
}

// Records returns the recommended DNS configuration in a stable order.
func (p Plan) Records() ([]Record, error) {
	d, h, s := name(p.Domain), name(p.Hostname), name(p.Selector)
	if !strings.Contains(d, ".") || !strings.Contains(h, ".") || s == "" || len(s)+len(d) > 240 ||
		len(p.Token) < 16 || len(p.Token) > 200 || strings.ContainsAny(p.Token+p.SPF+p.DKIM, "\r\n\x00") ||
		!strings.Contains(p.DKIM, "p=") || !p.HostIP.IsValid() || !p.SourceIP.IsValid() || p.SourceIP.Zone() != "" || p.HostIP.Zone() != "" {
		return nil, ErrConfig
	}
	typ := "A"
	if p.HostIP.Is6() {
		typ = "AAAA"
	}
	mx := p.exchange()
	if p.Gateway != "" || p.GatewayIP.IsValid() {
		if mx == h || !strings.Contains(mx, ".") || !p.GatewayIP.IsValid() || p.GatewayIP.Zone() != "" || p.GatewayIP.Is4In6() {
			return nil, ErrConfig
		}
	}
	envelope := d
	if p.SPFDomain != "" {
		envelope = name(p.SPFDomain)
		if !p.Relay || !strings.HasSuffix(envelope, "."+d) {
			return nil, ErrConfig
		}
	}
	spf := p.SPF
	if spf == "" {
		mechanism := "ip4:"
		if p.SourceIP.Is6() {
			mechanism = "ip6:"
		}
		spf = "v=spf1 " + mechanism + p.SourceIP.String() + " -all"
	}
	records := []Record{
		{"ownership", "TXT", "_mail-verify." + d, p.Token},
		{"hostname", typ, h, p.HostIP.String()},
		{"mx", "MX", d, "10 " + mx + "."},
		{"spf", "TXT", envelope, spf},
		{"dkim", "TXT", s + "._domainkey." + d, p.DKIM},
		{"dmarc", "TXT", "_dmarc." + d, "v=DMARC1; p=none; rua=mailto:dmarc@" + d},
	}
	if p.Gateway != "" {
		kind := "A"
		if p.GatewayIP.Is6() {
			kind = "AAAA"
		}
		records = append(records, Record{"gateway", kind, mx, p.GatewayIP.String()})
	}
	if !p.Relay {
		records = append(records, Record{"ptr", "PTR", p.SourceIP.String(), h + "."})
	}
	return records, nil
}

func absent(e error) bool {
	var d *net.DNSError
	return errors.As(e, &d) && d.IsNotFound
}
func verdict(value string) string {
	if value == Pass || value == Fail {
		return value
	}
	return Unknown
}
func all(states ...string) string {
	result := Pass
	for _, state := range states {
		if state == Fail {
			return Fail
		}
		if state != Pass {
			result = Unknown
		}
	}
	return result
}
func either(a, b string) string {
	if a == Pass || b == Pass {
		return Pass
	}
	if a == Fail && b == Fail {
		return Fail
	}
	return Unknown
}

func keyValue(txt string) string {
	var key string
	seen := map[string]bool{}
	for _, s := range strings.Split(txt, ";") {
		if strings.TrimSpace(s) == "" {
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		k = strings.TrimSpace(k)
		v = strings.Join(strings.Fields(v), "")
		if !ok || seen[k] {
			return ""
		}
		seen[k] = true
		switch k {
		case "v":
			if v != "DKIM1" {
				return ""
			}
		case "k":
			if v != "rsa" && v != "ed25519" {
				return ""
			}
		case "p":
			key = v
		}
	}
	return key
}

// Check compares records and composes a readiness verdict. Ownership needs
// either an exact token or the expected key. Publishing an arbitrary MX,
// SPF or DMARC record never proves ownership.
func (p Plan) Check(ctx context.Context, dns Resolver, tests Tests) (Evidence, error) {
	records, err := p.Records()
	if err != nil || dns == nil {
		return Evidence{}, ErrConfig
	}
	var out Evidence
	forward := Fail
	states := map[string]string{}
	for _, rec := range records {
		c := Check{Record: rec, Actual: []string{}, Status: Fail}
		var e error
		switch rec.Type {
		case "TXT":
			c.Actual, e = dns.LookupTXT(ctx, rec.Name+".")
			switch rec.ID {
			case "ownership":
				if slices.Contains(c.Actual, rec.Value) {
					c.Status = Pass
				}
			case "dkim":
				if len(c.Actual) == 1 && keyValue(rec.Value) != "" && keyValue(c.Actual[0]) == keyValue(rec.Value) {
					c.Status = Pass
				}
			case "spf":
				c.Status = verdict(tests.SPF)
			case "dmarc":
				c.Status = verdict(tests.DMARC)
			}
		case "A", "AAAA":
			var ips []netip.Addr
			ips, e = dns.LookupNetIP(ctx, "ip", rec.Name+".")
			expected := p.HostIP
			if rec.ID == "gateway" {
				expected = p.GatewayIP
			}
			for _, ip := range ips {
				c.Actual = append(c.Actual, ip.String())
				if ip.Unmap() == expected.Unmap() {
					c.Status = Pass
				}
			}
			if rec.ID == "gateway" {
				// The public MX cannot establish the sending host's PTR.
				break
			}
			for _, ip := range ips {
				if ip.Unmap() == p.SourceIP.Unmap() {
					forward = Pass
				}
			}
			if e != nil && !absent(e) {
				forward = Unknown
			}
		case "MX":
			var mx []*net.MX
			mx, e = dns.LookupMX(ctx, rec.Name+".")
			for _, v := range mx {
				if v == nil {
					continue
				}
				c.Actual = append(c.Actual, fmt.Sprintf("%d %s", v.Pref, v.Host))
				if name(v.Host) == p.exchange() {
					c.Status = Pass
				}
			}
		case "PTR":
			c.Actual, e = dns.LookupAddr(ctx, p.SourceIP.String())
			for _, v := range c.Actual {
				if name(v) == name(p.Hostname) {
					c.Status = forward
				}
			}
		}
		if e != nil && !absent(e) {
			c.Status = Unknown
		}
		if c.Actual == nil {
			c.Actual = []string{}
		}
		states[rec.ID] = c.Status
		out.Checks = append(out.Checks, c)
	}
	out.Ownership = either(states["ownership"], states["dkim"])
	out.Inbound = all(out.Ownership, states["hostname"], states["mx"], tests.Listener)
	if p.Gateway != "" {
		out.Inbound = all(out.Inbound, states["gateway"], tests.Gateway)
	}
	out.Outbound = all(out.Ownership, states["spf"], states["dkim"], states["dmarc"], tests.Signature, tests.Transport)
	if !p.Relay {
		out.Outbound = all(out.Outbound, states["ptr"])
	}
	return out, nil
}
