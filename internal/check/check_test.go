package check

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeDNS is an in-memory Resolver.
type fakeDNS struct {
	txt map[string][]string
	mx  map[string][]*net.MX
}

func (f fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := f.txt[name]; ok {
		return v, nil
	}
	return nil, errors.New("no such host")
}

func (f fakeDNS) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if v, ok := f.mx[name]; ok {
		return v, nil
	}
	return nil, errors.New("no such host")
}

func TestSPF(t *testing.T) {
	cases := []struct {
		name string
		txt  map[string][]string
		want Status
		has  string
	}{
		{"missing", map[string][]string{"d.test": {"hello"}}, Fail, "no SPF record"},
		{"hardfail", map[string][]string{"d.test": {"v=spf1 mx -all"}}, OK, "ends with -all"},
		{"softfail", map[string][]string{"d.test": {"v=spf1 a ~all"}}, OK, "ends with ~all"},
		{"neutral", map[string][]string{"d.test": {"v=spf1 a ?all"}}, Warn, "?all"},
		{"open", map[string][]string{"d.test": {"v=spf1 +all"}}, Fail, "+all"},
		{"bare all is +all", map[string][]string{"d.test": {"v=spf1 all"}}, Fail, "+all"},
		{"no all", map[string][]string{"d.test": {"v=spf1 a"}}, Warn, "no terminating all"},
		{"two records", map[string][]string{"d.test": {"v=spf1 -all", "v=spf1 ~all"}}, Fail, "2 SPF records"},
		{"case insensitive", map[string][]string{"d.test": {"V=SPF1 MX -ALL"}}, OK, "ends with -all"},
		{"ptr", map[string][]string{"d.test": {"v=spf1 ptr -all"}}, Warn, "ptr"},
		{"include missing", map[string][]string{"d.test": {"v=spf1 include:gone.test -all"}}, Fail, "gone.test"},
		{
			"redirect",
			map[string][]string{"d.test": {"v=spf1 redirect=r.test"}, "r.test": {"v=spf1 mx -all"}},
			OK, "ends with -all",
		},
		{
			"include loop",
			map[string][]string{"d.test": {"v=spf1 include:a.test -all"}, "a.test": {"v=spf1 include:d.test -all"}},
			Fail, "loop",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SPF(context.Background(), fakeDNS{txt: tc.txt}, "d.test")
			if got.Status != tc.want || !strings.Contains(got.Message, tc.has) {
				t.Fatalf("got %s %q, want %s containing %q", got.Status, got.Message, tc.want, tc.has)
			}
		})
	}
}

func TestSPFLookupLimit(t *testing.T) {
	// 11 terms that each need a DNS lookup.
	rec := "v=spf1 " + strings.Repeat("a ", 6) + strings.Repeat("mx ", 5) + "-all"
	got := SPF(context.Background(), fakeDNS{txt: map[string][]string{"d.test": {rec}}}, "d.test")
	if got.Status != Fail || !strings.Contains(got.Message, "11/10") {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}

	// 8 lookups is a warning, not a failure.
	rec = "v=spf1 " + strings.Repeat("a ", 8) + "-all"
	got = SPF(context.Background(), fakeDNS{txt: map[string][]string{"d.test": {rec}}}, "d.test")
	if got.Status != Warn || !strings.Contains(got.Message, "8/10") {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}

	// Nested includes are counted: 1 include + 3 inside + 1 include + 2 inside = 7... plus top-level a.
	txt := map[string][]string{
		"d.test":  {"v=spf1 a include:i1.test include:i2.test -all"},
		"i1.test": {"v=spf1 a mx ip4:192.0.2.0/24 -all"},
		"i2.test": {"v=spf1 a -all"},
	}
	got = SPF(context.Background(), fakeDNS{txt: txt}, "d.test")
	if !strings.Contains(got.Message, "6/10") || got.Status != OK {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}
}

func TestSPFSameIncludeTwice(t *testing.T) {
	txt := map[string][]string{
		"d.test": {"v=spf1 include:s.test include:s.test -all"},
		"s.test": {"v=spf1 ip4:192.0.2.1 -all"},
	}
	got := SPF(context.Background(), fakeDNS{txt: txt}, "d.test")
	if got.Status != OK {
		t.Fatalf("repeated include must not be treated as a loop: %s %q", got.Status, got.Message)
	}
}

func TestDMARC(t *testing.T) {
	cases := []struct {
		name string
		rec  string
		want Status
		has  string
	}{
		{"reject", "v=DMARC1; p=reject; rua=mailto:r@d.test", OK, "policy reject"},
		{"quarantine no rua", "v=DMARC1; p=quarantine", OK, "no rua"},
		{"none", "v=DMARC1; p=none; rua=mailto:r@d.test", Warn, "monitoring only"},
		{"pct", "v=DMARC1; p=reject; pct=25", Warn, "25%"},
		{"bad policy", "v=DMARC1; p=allow", Fail, "invalid p="},
		{"no policy", "v=DMARC1; rua=mailto:r@d.test", Fail, "invalid p="},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dns := fakeDNS{txt: map[string][]string{"_dmarc.d.test": {tc.rec}}}
			got := DMARC(context.Background(), dns, "d.test")
			if got.Status != tc.want || !strings.Contains(got.Message, tc.has) {
				t.Fatalf("got %s %q, want %s containing %q", got.Status, got.Message, tc.want, tc.has)
			}
		})
	}
	if got := DMARC(context.Background(), fakeDNS{}, "d.test"); got.Status != Fail {
		t.Fatalf("missing record must fail, got %s", got.Status)
	}
}

func TestDKIM(t *testing.T) {
	dns := fakeDNS{txt: map[string][]string{
		"good._domainkey.d.test":    {"v=DKIM1; k=rsa; p=MIGfMA0GCSq"},
		"split._domainkey.d.test":   {"v=DKIM1; k=rsa; ", "p=MIGfMA0GCSq"},
		"revoked._domainkey.d.test": {"v=DKIM1; p="},
	}}
	ctx := context.Background()

	if got := DKIM(ctx, dns, "d.test", nil); got.Status != Skip {
		t.Fatalf("no selectors must skip, got %s", got.Status)
	}
	if got := DKIM(ctx, dns, "d.test", []string{"good", "split"}); got.Status != OK {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}
	got := DKIM(ctx, dns, "d.test", []string{"good", "revoked", "absent"})
	if got.Status != Fail || !strings.Contains(got.Message, "revoked") || !strings.Contains(got.Message, "absent: not found") {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}
}

func TestMTASTSAndMX(t *testing.T) {
	ctx := context.Background()
	dns := fakeDNS{
		txt: map[string][]string{"_mta-sts.d.test": {"v=STSv1; id=20240101"}},
		mx: map[string][]*net.MX{
			"d.test":    {{Host: "mx1.d.test.", Pref: 10}},
			"null.test": {{Host: ".", Pref: 0}},
		},
	}
	if got := MTASTS(ctx, dns, "d.test"); got.Status != OK {
		t.Fatalf("got %s", got.Status)
	}
	if got := MTASTS(ctx, dns, "other.test"); got.Status != Warn {
		t.Fatalf("got %s", got.Status)
	}
	if got := MX(ctx, dns, "d.test"); got.Status != OK || got.Message != "mx1.d.test" {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}
	if got := MX(ctx, dns, "null.test"); got.Status != OK || !strings.Contains(got.Message, "null MX") {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}
	if got := MX(ctx, dns, "none.test"); got.Status != Warn {
		t.Fatalf("got %s", got.Status)
	}
}

func tlsTarget(t *testing.T) (host string, port int, roots *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	p, _ := strconv.Atoi(u.Port())
	roots = x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return u.Hostname(), p, roots
}

func TestTLS(t *testing.T) {
	host, port, roots := tlsTarget(t)
	base := DefaultOptions()
	base.Roots = roots
	base.Timeout = 5 * time.Second
	ctx := context.Background()
	leafEnd := func() time.Time {
		// httptest certificates are valid for decades; use the real expiry.
		o := base
		o.Now = time.Now
		r := TLS(ctx, host, port, o)
		return time.Now().Add(time.Duration(*r.Value * float64(time.Second)))
	}()

	t.Run("healthy", func(t *testing.T) {
		got := TLS(ctx, host, port, base)
		if got.Status != OK || got.Value == nil || *got.Value <= 0 {
			t.Fatalf("got %s %q", got.Status, got.Message)
		}
	})
	t.Run("warn window", func(t *testing.T) {
		o := base
		o.Now = func() time.Time { return leafEnd.Add(-10 * 24 * time.Hour) }
		got := TLS(ctx, host, port, o)
		if got.Status != Warn || !strings.Contains(got.Message, "expires in") {
			t.Fatalf("got %s %q", got.Status, got.Message)
		}
	})
	t.Run("fail window", func(t *testing.T) {
		o := base
		o.Now = func() time.Time { return leafEnd.Add(-3 * 24 * time.Hour) }
		if got := TLS(ctx, host, port, o); got.Status != Fail {
			t.Fatalf("got %s %q", got.Status, got.Message)
		}
	})
	t.Run("expired", func(t *testing.T) {
		o := base
		o.Now = func() time.Time { return leafEnd.Add(24 * time.Hour) }
		got := TLS(ctx, host, port, o)
		if got.Status != Fail || !strings.Contains(got.Message, "expired") || *got.Value >= 0 {
			t.Fatalf("got %s %q", got.Status, got.Message)
		}
	})
	t.Run("untrusted chain", func(t *testing.T) {
		o := base
		o.Roots = x509.NewCertPool() // empty: the test CA is not trusted
		got := TLS(ctx, host, port, o)
		if got.Status != Fail || !strings.Contains(got.Message, "chain does not verify") {
			t.Fatalf("got %s %q", got.Status, got.Message)
		}
	})
	t.Run("connection refused", func(t *testing.T) {
		got := TLS(ctx, "127.0.0.1", 1, base)
		if got.Status != Fail || !strings.Contains(got.Message, "cannot connect") {
			t.Fatalf("got %s %q", got.Status, got.Message)
		}
	})
}

func TestReportWorstIgnoresSkip(t *testing.T) {
	r := Report{Results: []Result{{Status: OK}, {Status: Skip}, {Status: Warn}}}
	if r.Worst() != Warn {
		t.Fatalf("got %s", r.Worst())
	}
	if (Report{Results: []Result{{Status: Skip}}}).Worst() != OK {
		t.Fatal("only-skip report must be ok")
	}
}
