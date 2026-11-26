package exporter

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/soheiltaherpoor/domainwatch/internal/check"
)

type emptyDNS struct{}

func (emptyDNS) LookupTXT(context.Context, string) ([]string, error) {
	return nil, errors.New("no such host")
}
func (emptyDNS) LookupMX(context.Context, string) ([]*net.MX, error) {
	return nil, errors.New("no such host")
}

func TestParseTargets(t *testing.T) {
	in := "# my domains\nExample.COM  s1,s2   # main\n\nexample.org\n"
	got, err := ParseTargets(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Domain != "example.com" || len(got[0].Selectors) != 2 || got[1].Domain != "example.org" {
		t.Fatalf("got %+v", got)
	}
	for _, bad := range []string{"https://example.com\n", "localhost\n", "a.test b c\n", "user@a.test\n"} {
		if _, err := ParseTargets(strings.NewReader(bad)); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestMetrics(t *testing.T) {
	o := check.DefaultOptions()
	o.Timeout = time.Second
	o.TLSPort = 1 // nothing listens: tls check fails fast, which is what we assert on
	ex := New([]Target{{Domain: "b.test"}, {Domain: `a"x.test`, Selectors: []string{"s1"}}}, emptyDNS{}, o)
	ex.RunOnce(context.Background())

	rec := httptest.NewRecorder()
	ex.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()

	for _, want := range []string{
		`domainwatch_check_status{domain="b.test",check="tls"} 2`,
		`domainwatch_check_status{domain="b.test",check="spf"} 2`,
		`domainwatch_check_status{domain="b.test",check="mta-sts"} 1`,
		`domainwatch_check_status{domain="a\"x.test",check="dkim"} 2`,
		"domainwatch_domains 2",
		"# TYPE domainwatch_check_status gauge",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q\n%s", want, body)
		}
	}
	// b.test has no selectors, so dkim is skipped and must not be exported.
	if strings.Contains(body, `domain="b.test",check="dkim"`) {
		t.Error("skipped check was exported")
	}
	// a"x.test sorts before b.test.
	if strings.Index(body, `a\"x.test`) > strings.Index(body, `domain="b.test"`) {
		t.Error("domains are not sorted")
	}
}

func TestHealthz(t *testing.T) {
	ex := New(nil, emptyDNS{}, check.DefaultOptions())
	rec := httptest.NewRecorder()
	ex.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != "ok" {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
}
