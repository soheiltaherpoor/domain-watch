// Package check implements the individual domain health checks.
package check

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"time"
)

// Status is the outcome of a single check.
type Status int

const (
	// OK means the check passed.
	OK Status = iota
	// Warn means the check passed with a weakness worth fixing.
	Warn
	// Fail means the check found a real problem.
	Fail
	// Skip means the check was not run (for example, no DKIM selectors given).
	Skip
)

func (s Status) String() string {
	switch s {
	case OK:
		return "ok"
	case Warn:
		return "warn"
	case Fail:
		return "fail"
	default:
		return "skip"
	}
}

// MarshalJSON renders the status as its lowercase name.
func (s Status) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// Result is the outcome of one named check.
type Result struct {
	Check   string   `json:"check"`
	Status  Status   `json:"status"`
	Message string   `json:"message"`
	Value   *float64 `json:"value,omitempty"` // TLS: seconds until expiry
}

// Report holds all results for one domain.
type Report struct {
	Domain  string    `json:"domain"`
	Results []Result  `json:"results"`
	At      time.Time `json:"checked_at"`
}

// Worst returns the most severe status in the report; Skip is ignored.
func (r Report) Worst() Status {
	worst := OK
	for _, res := range r.Results {
		if res.Status != Skip && res.Status > worst {
			worst = res.Status
		}
	}
	return worst
}

// Resolver is the DNS surface the checks need. *net.Resolver satisfies it,
// and tests substitute a fake.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
}

// Options tunes a run of all checks.
type Options struct {
	DKIMSelectors []string
	TLSPort       int
	WarnDays      int
	FailDays      int
	Timeout       time.Duration
	Now           func() time.Time
	Roots         *x509.CertPool // nil means the system roots
}

// DefaultOptions returns sensible defaults.
func DefaultOptions() Options {
	return Options{
		TLSPort:  443,
		WarnDays: 21,
		FailDays: 7,
		Timeout:  10 * time.Second,
		Now:      time.Now,
	}
}
