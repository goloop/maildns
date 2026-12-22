package maildns

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
)

// ServiceResolver is the subset of net.Resolver needed for optional records.
type ServiceResolver interface {
	LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error)
	LookupCNAME(context.Context, string) (string, error)
	LookupTXT(context.Context, string) ([]string, error)
}

// Services plans optional DNS independently of the delivery gates. Zero
// ports suppress unavailable listeners. Set STSHost before requesting an
// HTTPS certificate and set STSID only after testing the policy endpoint.
type Services struct {
	Domain, Hostname               string
	IMAPS, Submissions, Submission uint16
	Discovery, STSHost, TLSReports bool
	STSID                          string
}

// Records returns SRV targets for RFC 6186 and RFC 8314, optional HTTP
// endpoint aliases and RFC 8460 / 8461 TXT records. Hostname must be a
// canonical name with address records. Do not use a CNAME as an SRV target.
func (s Services) Records() ([]Record, error) {
	d, h := name(s.Domain), name(s.Hostname)
	if !strings.Contains(d, ".") || !strings.Contains(h, ".") || len(d) > 253-len("_submissions._tcp.") {
		return nil, ErrConfig
	}
	records := []Record{}
	for _, service := range []struct {
		id   string
		port uint16
	}{
		{"imaps", s.IMAPS}, {"submissions", s.Submissions}, {"submission", s.Submission},
	} {
		if service.port == 0 {
			continue
		}
		records = append(records, Record{service.id, "SRV", "_" + service.id + "._tcp." + d, fmt.Sprintf("0 1 %d %s.", service.port, h)})
	}
	addHost := func(label string) {
		if label+"."+d != h {
			records = append(records, Record{label, "CNAME", label + "." + d, h + "."})
		}
	}
	if s.Discovery {
		if s.IMAPS == 0 || s.Submissions == 0 && s.Submission == 0 {
			return nil, ErrConfig
		}
		addHost("autoconfig")
		addHost("autodiscover")
	}
	if s.TLSReports {
		records = append(records, Record{"tlsrpt", "TXT", "_smtp._tls." + d, "v=TLSRPTv1; rua=mailto:tlsrpt@" + d})
	}
	if s.STSHost {
		addHost("mta-sts")
	}
	if s.STSID != "" {
		if !s.STSHost || !validSTSID(s.STSID) {
			return nil, ErrConfig
		}
		records = append(records, Record{"sts", "TXT", "_mta-sts." + d, "v=STSv1; id=" + s.STSID})
	}
	return records, nil
}

// Check compares exact recommendations. Different but potentially usable
// values are warnings. A match proves DNS publication only, never that a
// server, certificate, mailbox or HTTPS policy actually works.
func (s Services) Check(ctx context.Context, dns ServiceResolver) ([]Check, error) {
	recs, err := s.Records()
	if err != nil || dns == nil {
		return nil, ErrConfig
	}
	out := make([]Check, len(recs))
	var wg sync.WaitGroup
	for i, r := range recs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := Check{Record: r, Actual: []string{}, Status: Warning}
			var e error
			switch r.Type {
			case "SRV":
				var values []*net.SRV
				_, values, e = dns.LookupSRV(ctx, r.ID, "tcp", name(s.Domain)+".")
				for _, v := range values {
					if v == nil {
						continue
					}
					host := name(v.Target)
					c.Actual = append(c.Actual, fmt.Sprintf("%d %d %d %s.", v.Priority, v.Weight, v.Port, host))
				}
				slices.Sort(c.Actual)
			case "CNAME":
				var host string
				host, e = dns.LookupCNAME(ctx, r.Name+".")
				if host = name(host); host != "" && host != r.Name {
					c.Actual = []string{host + "."}
				}
			case "TXT":
				var rows []string
				rows, e = dns.LookupTXT(ctx, r.Name+".")
				c.Actual = append(c.Actual, rows...)
			}
			if e != nil && !absent(e) {
				c.Status = Unknown
			} else if e == nil && len(c.Actual) == 1 && c.Actual[0] == r.Value {
				c.Status = Pass
			}
			out[i] = c
		}()
	}
	wg.Wait()
	return out, nil
}
