package check

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// parseTags splits a "k=v; k=v" record into a lowercase-keyed map.
func parseTags(rec string) map[string]string {
	tags := map[string]string{}
	for _, part := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		tags[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return tags
}

// DMARC checks the _dmarc record on the exact domain given. It does not walk
// up to an organizational domain, because that needs the public suffix list.
func DMARC(ctx context.Context, r Resolver, domain string) Result {
	res := Result{Check: "dmarc"}
	txts, err := r.LookupTXT(ctx, "_dmarc."+domain)
	if err != nil {
		res.Status = Fail
		res.Message = fmt.Sprintf("no DMARC record: %v", err)
		return res
	}
	recs := findRecord(txts, "v=DMARC1")
	switch {
	case len(recs) == 0:
		res.Status = Fail
		res.Message = "no DMARC record"
		return res
	case len(recs) > 1:
		res.Status = Fail
		res.Message = fmt.Sprintf("%d DMARC records (only one is allowed)", len(recs))
		return res
	}

	tags := parseTags(recs[0])
	policy := strings.ToLower(tags["p"])
	var notes []string
	switch policy {
	case "reject", "quarantine":
		res.Status = OK
		notes = append(notes, "policy "+policy)
	case "none":
		res.Status = Warn
		notes = append(notes, "policy none (monitoring only, nothing is blocked)")
	default:
		res.Status = Fail
		res.Message = fmt.Sprintf("missing or invalid p= tag (%q)", tags["p"])
		return res
	}
	if pct, ok := tags["pct"]; ok {
		if n, err := strconv.Atoi(pct); err == nil && n < 100 {
			if res.Status == OK {
				res.Status = Warn
			}
			notes = append(notes, fmt.Sprintf("applies to only %d%% of mail", n))
		}
	}
	if tags["rua"] == "" {
		notes = append(notes, "no rua reporting address")
	}
	res.Message = strings.Join(notes, "; ")
	return res
}

// DKIM checks that each selector publishes a key. Selectors cannot be
// discovered through DNS, so with none configured the check is skipped.
func DKIM(ctx context.Context, r Resolver, domain string, selectors []string) Result {
	res := Result{Check: "dkim"}
	if len(selectors) == 0 {
		res.Status = Skip
		res.Message = "no selectors configured (selectors cannot be discovered via DNS)"
		return res
	}
	var bad, good []string
	for _, sel := range selectors {
		name := sel + "._domainkey." + domain
		txts, err := r.LookupTXT(ctx, name)
		if err != nil {
			bad = append(bad, fmt.Sprintf("%s: not found", sel))
			continue
		}
		rec := strings.Join(txts, "")
		tags := parseTags(rec)
		switch {
		case tags["p"] == "" && strings.Contains(rec, "p="):
			bad = append(bad, fmt.Sprintf("%s: key revoked (empty p=)", sel))
		case tags["p"] == "":
			bad = append(bad, fmt.Sprintf("%s: no p= public key", sel))
		default:
			good = append(good, sel)
		}
	}
	if len(bad) > 0 {
		res.Status = Fail
		res.Message = strings.Join(bad, "; ")
		return res
	}
	res.Status = OK
	res.Message = "keys published for " + strings.Join(good, ", ")
	return res
}

// MTASTS checks for an MTA-STS TXT record. It does not fetch the policy file.
func MTASTS(ctx context.Context, r Resolver, domain string) Result {
	res := Result{Check: "mta-sts"}
	txts, err := r.LookupTXT(ctx, "_mta-sts."+domain)
	if err != nil || len(findRecord(txts, "v=STSv1")) == 0 {
		res.Status = Warn
		res.Message = "no MTA-STS record (optional, protects inbound mail against TLS downgrade)"
		return res
	}
	res.Status = OK
	res.Message = "MTA-STS record published (policy file not fetched)"
	return res
}

// MX checks that the domain can receive mail.
func MX(ctx context.Context, r Resolver, domain string) Result {
	res := Result{Check: "mx"}
	mxs, err := r.LookupMX(ctx, domain)
	if err != nil || len(mxs) == 0 {
		res.Status = Warn
		res.Message = "no MX records: the domain cannot receive mail"
		return res
	}
	if len(mxs) == 1 && strings.Trim(mxs[0].Host, ".") == "" {
		res.Status = OK
		res.Message = "null MX: the domain declares it receives no mail"
		return res
	}
	hosts := make([]string, 0, len(mxs))
	for _, m := range mxs {
		hosts = append(hosts, strings.TrimSuffix(m.Host, "."))
	}
	res.Status = OK
	res.Message = strings.Join(hosts, ", ")
	return res
}
