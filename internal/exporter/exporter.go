// Package exporter runs the checks on a schedule and serves the latest
// results in the Prometheus text exposition format.
package exporter

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/soheiltaherpoor/domainwatch/internal/check"
)

// Target is one domain to watch plus its DKIM selectors.
type Target struct {
	Domain    string
	Selectors []string
}

// ParseTargets reads one target per line: "domain [selector1,selector2]".
// Blank lines and anything after # are ignored.
func ParseTargets(r io.Reader) ([]Target, error) {
	var out []Target
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) > 2 {
			return nil, fmt.Errorf("line %d: expected \"domain [selectors]\", got %d fields", n, len(f))
		}
		d := strings.ToLower(f[0])
		if strings.ContainsAny(d, "/:@ ") || !strings.Contains(d, ".") {
			return nil, fmt.Errorf("line %d: %q is not a bare domain name", n, f[0])
		}
		t := Target{Domain: d}
		if len(f) == 2 {
			t.Selectors = strings.Split(f[1], ",")
		}
		out = append(out, t)
	}
	return out, sc.Err()
}

// Exporter holds the latest report for every target.
type Exporter struct {
	targets  []Target
	resolver check.Resolver
	opts     check.Options

	mu      sync.RWMutex
	reports map[string]check.Report
	lastRun time.Time
}

// New builds an Exporter.
func New(targets []Target, r check.Resolver, o check.Options) *Exporter {
	return &Exporter{targets: targets, resolver: r, opts: o, reports: map[string]check.Report{}}
}

// RunOnce checks every target (up to four at a time) and stores the results.
func (e *Exporter) RunOnce(ctx context.Context) {
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, t := range e.targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(t Target) {
			defer wg.Done()
			defer func() { <-sem }()
			o := e.opts
			o.DKIMSelectors = t.Selectors
			rep := check.Run(ctx, e.resolver, t.Domain, o)
			e.mu.Lock()
			e.reports[t.Domain] = rep
			e.mu.Unlock()
		}(t)
	}
	wg.Wait()
	e.mu.Lock()
	e.lastRun = e.opts.Now()
	e.mu.Unlock()
}

// Loop runs RunOnce immediately and then every interval until ctx ends.
func (e *Exporter) Loop(ctx context.Context, interval time.Duration) {
	e.RunOnce(ctx)
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			e.RunOnce(ctx)
		}
	}
}

func esc(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return strings.ReplaceAll(s, "\n", `\n`)
}

// WriteMetrics renders the latest results in Prometheus text format.
func (e *Exporter) WriteMetrics(w io.Writer) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	domains := make([]string, 0, len(e.reports))
	for d := range e.reports {
		domains = append(domains, d)
	}
	sort.Strings(domains)

	fmt.Fprintln(w, "# HELP domainwatch_check_status Check result: 0=ok, 1=warn, 2=fail. Skipped checks are omitted.")
	fmt.Fprintln(w, "# TYPE domainwatch_check_status gauge")
	for _, d := range domains {
		for _, r := range e.reports[d].Results {
			if r.Status == check.Skip {
				continue
			}
			fmt.Fprintf(w, "domainwatch_check_status{domain=\"%s\",check=\"%s\"} %d\n", esc(d), esc(r.Check), int(r.Status))
		}
	}
	fmt.Fprintln(w, "# HELP domainwatch_tls_seconds_remaining Seconds until the leaf TLS certificate expires (negative once expired).")
	fmt.Fprintln(w, "# TYPE domainwatch_tls_seconds_remaining gauge")
	for _, d := range domains {
		for _, r := range e.reports[d].Results {
			if r.Check == "tls" && r.Value != nil {
				fmt.Fprintf(w, "domainwatch_tls_seconds_remaining{domain=\"%s\"} %.0f\n", esc(d), *r.Value)
			}
		}
	}
	fmt.Fprintln(w, "# HELP domainwatch_last_run_timestamp_seconds Unix time of the last completed run of all checks.")
	fmt.Fprintln(w, "# TYPE domainwatch_last_run_timestamp_seconds gauge")
	fmt.Fprintf(w, "domainwatch_last_run_timestamp_seconds %d\n", e.lastRun.Unix())
	fmt.Fprintln(w, "# HELP domainwatch_domains Number of domains being watched.")
	fmt.Fprintln(w, "# TYPE domainwatch_domains gauge")
	fmt.Fprintf(w, "domainwatch_domains %d\n", len(e.targets))
}

// Handler serves /metrics and /healthz.
func (e *Exporter) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		e.WriteMetrics(w)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	return mux
}
