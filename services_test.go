package maildns

import (
	"context"
	"net"
	"strings"
	"testing"
)

type discoveryZone struct{ service Services }

func (z discoveryZone) LookupSRV(_ context.Context, service, proto, domain string) (string, []*net.SRV, error) {
	ports := map[string]uint16{"imaps": 993, "submissions": 465, "submission": 587}
	return "", []*net.SRV{{Target: "MX.Example.ORG.", Port: ports[service], Weight: 1}}, nil
}
func (z discoveryZone) LookupCNAME(_ context.Context, q string) (string, error) {
	return "mx.example.org.", nil
}
func (z discoveryZone) LookupTXT(_ context.Context, q string) ([]string, error) {
	if strings.HasPrefix(q, "_mta-sts.") {
		return []string{"v=STSv1; id=V1"}, nil
	}
	return []string{"v=TLSRPTv1; rua=mailto:tlsrpt@example.org"}, nil
}

type missing struct{ discoveryZone }

func (missing) LookupCNAME(_ context.Context, q string) (string, error) { return q, nil }
func (missing) LookupTXT(_ context.Context, q string) ([]string, error) {
	return nil, &net.DNSError{IsTimeout: true}
}

func TestServiceRecords(t *testing.T) {
	ctx := context.Background()
	s := Services{Domain: "example.org", Hostname: "mx.example.org", IMAPS: 993, Submissions: 465, Submission: 587, Discovery: true, TLSReports: true, STSHost: true, STSID: "V1"}
	list, err := s.Check(ctx, discoveryZone{s})
	if err != nil || len(list) != 8 {
		t.Fatal(err, list)
	}
	for _, item := range list {
		if item.Status != Pass {
			t.Fatal(item)
		}
	}
	if list[1].Name != "_submissions._tcp.example.org" || list[1].Value != "0 1 465 mx.example.org." {
		t.Fatal(list[1])
	}
	list, err = s.Check(ctx, missing{})
	if err != nil || list[3].Status != Warning || list[5].Status != Unknown {
		t.Fatal(list, err)
	}
	s.STSID = "v=bad"
	if _, err = s.Records(); err != ErrConfig {
		t.Fatal("malformed policy version")
	}
	s.STSID = ""
	s.Submission = 0
	s.Submissions = 0
	if _, err = s.Records(); err != ErrConfig {
		t.Fatal("discovery without submission")
	}
	s.Discovery = false
	s.Hostname = "mta-sts.example.org"
	recs, err := s.Records()
	if err != nil || len(recs) != 2 {
		t.Fatal("self-alias or absent listener advertised", recs)
	}
	if _, err = s.Check(ctx, nil); err != ErrConfig {
		t.Fatal(err)
	}
	s.Domain = "bad..org"
	if _, err = s.Records(); err != ErrConfig {
		t.Fatal(err)
	}
}
