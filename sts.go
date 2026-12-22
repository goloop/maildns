package maildns

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

var ErrSTS = errors.New("maildns: invalid MTA-STS policy")

// STSVersion returns the MTA-STS TXT id or an empty string when absent.
// The id is an opaque string, with no ordering across revisions.
func STSVersion(ctx context.Context, dns Resolver, d string) (string, error) {
	d = name(d)
	if d == "" || dns == nil {
		return "", ErrConfig
	}
	list, err := dns.LookupTXT(ctx, "_mta-sts."+d+".")
	if err != nil && !absent(err) {
		return "", err
	}
	id := ""
	for _, v := range list {
		tags := strings.Split(v, ";")
		if strings.TrimSpace(tags[0]) != "v=STSv1" {
			continue
		}
		if id != "" {
			return "", ErrSTS
		}
		for _, field := range tags[1:] {
			key, value, _ := strings.Cut(strings.TrimSpace(field), "=")
			if key != "id" {
				continue
			}
			if id != "" || !validSTSID(value) {
				return "", ErrSTS
			}
			id = value
		}
		if id == "" {
			return "", ErrSTS
		}
	}
	return id, nil
}

// STSPolicy is a validated RFC 8461 policy file. Fetch the file over HTTPS
// with certificate validation and no redirects. Cache it by recipient domain.
type STSPolicy struct {
	Mode   string
	MaxAge time.Duration
	MX     []string
}

// ParseSTS parses an MTA-STS policy document.
func ParseSTS(s string) (STSPolicy, error) {
	var p STSPolicy
	if len(s) > 65536 {
		return p, ErrSTS
	}
	seen := map[string]bool{}
	for i, line := range strings.Split(strings.TrimSpace(s), "\n") {
		key, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		v = strings.TrimSpace(v)
		if !ok || key == "" || v == "" || i == 0 && key != "version" || key != "mx" && seen[key] {
			return STSPolicy{}, ErrSTS
		}
		seen[key] = true
		switch key {
		case "version":
			if v != "STSv1" {
				return STSPolicy{}, ErrSTS
			}
		case "mode":
			if v != "enforce" && v != "testing" && v != "none" {
				return STSPolicy{}, ErrSTS
			}
			p.Mode = v
		case "max_age":
			secs, e := strconv.ParseUint(v, 10, 32)
			if e != nil || secs > 31557600 {
				return STSPolicy{}, ErrSTS
			}
			p.MaxAge = time.Duration(secs) * time.Second
		case "mx":
			if name(strings.TrimPrefix(v, "*.")) == "" || strings.HasSuffix(v, ".") {
				return STSPolicy{}, ErrSTS
			}
			p.MX = append(p.MX, strings.ToLower(v))
		}
	}
	if !seen["mode"] || !seen["max_age"] || p.Mode != "none" && len(p.MX) == 0 {
		return STSPolicy{}, ErrSTS
	}
	return p, nil
}

// Matches checks the MX name only. Enforced delivery additionally requires
// authenticated TLS for that specific MX.
func (p STSPolicy) Matches(host string) bool {
	h := name(host)
	if h == "" {
		return false
	}
	_, parent, ok := strings.Cut(h, ".")
	for _, pattern := range p.MX {
		if h == pattern || ok && pattern == "*."+parent {
			return true
		}
	}
	return false
}

func validSTSID(value string) bool {
	if len(value) < 1 || len(value) > 32 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}
