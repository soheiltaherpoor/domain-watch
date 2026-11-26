package check

import (
	"context"
	"strings"
)

// Run executes every check for one domain and returns the combined report.
func Run(ctx context.Context, r Resolver, domain string, o Options) Report {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	ctx, cancel := context.WithTimeout(ctx, o.Timeout*3)
	defer cancel()
	return Report{
		Domain: domain,
		At:     o.Now(),
		Results: []Result{
			TLS(ctx, domain, o.TLSPort, o),
			MX(ctx, r, domain),
			SPF(ctx, r, domain),
			DKIM(ctx, r, domain, o.DKIMSelectors),
			DMARC(ctx, r, domain),
			MTASTS(ctx, r, domain),
		},
	}
}
