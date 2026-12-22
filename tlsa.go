package maildns

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
)

// TLSA is the RDATA of one certificate association (RFC 6698).
type TLSA struct {
	Usage, Selector, Matching uint8
	Data                      []byte
}

// String returns the record's RDATA for DNS presentation or TLS reports.
func (v TLSA) String() string {
	return fmt.Sprintf("%d %d %d %x", v.Usage, v.Selector, v.Matching, v.Data)
}

// DANEPolicy describes one SMTP exchange. Any secure TLSA set requires
// TLS. When Usable is true, authenticate with VerifyConnection and use
// ServerName for SNI. Reject on failure, including on resumed connections.
type DANEPolicy struct {
	base    string
	refs    []string
	lines   []string
	records []TLSA
}

// Required reports whether the host has signaled mandatory TLS.
func (p DANEPolicy) Required() bool { return p.base != "" }

// Usable reports whether at least one effective record can authenticate TLS.
func (p DANEPolicy) Usable() bool { return len(p.records) != 0 }

// ServerName is the TLSA base domain for SNI and reporting.
func (p DANEPolicy) ServerName() string { return p.base }

// Lines returns the sorted TLSA RRset for aggregate TLS reporting.
func (p DANEPolicy) Lines() []string { return slices.Clone(p.lines) }

func (v TLSA) usable() bool {
	if (v.Usage != 2 && v.Usage != 3) || v.Selector > 1 {
		return false
	}
	switch v.Matching {
	case 0:
		if v.Selector == 1 {
			_, err := x509.ParsePKIXPublicKey(v.Data)
			return err == nil
		}
		cert, err := x509.ParseCertificate(v.Data)
		return err == nil && (v.Usage == 3 || cert.IsCA)
	case 1:
		return len(v.Data) == sha256.Size
	case 2:
		return len(v.Data) == sha512.Size
	}
	return false
}

func newDANEPolicy(base, original, expanded string, rr []TLSA) (DANEPolicy, error) {
	if len(rr) == 0 || len(rr) > 128 {
		return DANEPolicy{}, ErrDNSSEC
	}
	p := DANEPolicy{base: base, refs: []string{base}}
	for _, ref := range []string{original, expanded} {
		if !slices.Contains(p.refs, ref) {
			p.refs = append(p.refs, ref)
		}
	}
	// Retain full associations and only the strongest supported digest
	// per usage and selector, after discarding malformed records.
	var strongest [4][2]uint8
	total := 0
	for _, v := range rr {
		total += len(v.Data)
		if total > 65535 || len(v.Data) > 32760 {
			return DANEPolicy{}, ErrDNSSEC
		}
		p.lines = append(p.lines, v.String())
		if !v.usable() {
			continue
		}
		strongest[v.Usage][v.Selector] = max(strongest[v.Usage][v.Selector], v.Matching)
		v.Data = slices.Clone(v.Data)
		p.records = append(p.records, v)
	}
	slices.Sort(p.lines)
	p.lines = slices.Compact(p.lines)
	p.records = slices.DeleteFunc(p.records, func(v TLSA) bool {
		return v.Matching != 0 && v.Matching < strongest[v.Usage][v.Selector]
	})
	return p, nil
}

func (v TLSA) matches(cert *x509.Certificate) bool {
	data := cert.Raw
	if v.Selector == 1 {
		data = cert.RawSubjectPublicKeyInfo
	}
	switch v.Matching {
	case 1:
		hash := sha256.Sum256(data)
		data = hash[:]
	case 2:
		hash := sha512.Sum512(data)
		data = hash[:]
	}
	return bytes.Equal(v.Data, data)
}

// VerifyConnection authenticates a TLS peer against an already validated
// DANE policy. DANE-EE matches the leaf association without PKIX name or
// expiry checks. DANE-TA builds a server chain to the selected CA, checks
// validity and matches a DNS subject alternative name (RFC 9525). Full
// trust anchor certificates can be provided directly by DNS. No system
// trust store is consulted. An empty or unsupported policy fails closed.
func (p DANEPolicy) VerifyConnection(state tls.ConnectionState) error {
	chain := state.PeerCertificates
	if !p.Usable() || len(chain) == 0 || len(chain) > 64 {
		return ErrDANE
	}
	for _, c := range chain {
		if c == nil || len(c.Raw) == 0 || len(c.RawSubjectPublicKeyInfo) == 0 {
			return ErrDANE
		}
	}
	leaf := chain[0]
	for _, v := range p.records {
		if v.Usage == 3 && v.matches(leaf) {
			return nil
		}
	}
	// An association for a trust anchor never turns the leaf into a CA.
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	for _, cert := range chain[1:] {
		if !cert.IsCA || bytes.Equal(cert.Raw, leaf.Raw) {
			continue
		}
		intermediates.AddCert(cert)
		for _, v := range p.records {
			if v.Usage == 2 && v.matches(cert) {
				roots.AddCert(cert)
				break
			}
		}
	}
	for _, v := range p.records {
		if v.Usage == 2 && v.Selector == 0 && v.Matching == 0 {
			cert, err := x509.ParseCertificate(v.Data)
			if err == nil && cert.IsCA && !bytes.Equal(cert.Raw, leaf.Raw) {
				roots.AddCert(cert)
			}
		}
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if _, err := leaf.Verify(opts); err != nil {
		return ErrDANE
	}
	for _, ref := range p.refs {
		if leaf.VerifyHostname(ref) == nil {
			return nil
		}
	}
	return ErrDANE
}
