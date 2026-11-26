package check

import (
	"context"
	"fmt"
	"strings"
)

const spfLookupLimit = 10

// findRecord returns the TXT strings that start with the given version tag
// (case-insensitive), matching either the tag alone or the tag plus a
// separator.
func findRecord(txts []string, tag string) []string {
	var out []string
	for _, t := range txts {
		t = strings.TrimSpace(t)
		if len(t) >= len(tag) && strings.EqualFold(t[:len(tag)], tag) {
			rest := t[len(tag):]
			if rest == "" || rest[0] == ' ' || rest[0] == ';' {
				out = append(out, t)
			}
		}
	}
	return out
}

type spfState struct {
	lookups int
	ptr     bool
	seen    map[string]bool
}

// SPF checks the domain's SPF record: presence, uniqueness, the terminating
// "all" mechanism, and the RFC 7208 limit of 10 DNS-querying terms.
//
// The lookup count follows include and redirect recursively. It counts
// include, a, mx, ptr, exists and redirect, and does not count the extra
// address lookups a matching mx entry would trigger at evaluation time.
func SPF(ctx context.Context, r Resolver, domain string) Result {
	res := Result{Check: "spf"}
	st := &spfState{seen: map[string]bool{}}
	all, err := spfWalk(ctx, r, domain, st, true)
	if err != nil {
		res.Status = Fail
		res.Message = err.Error()
		return res
	}

	res.Status = OK
	var notes []string
	switch all {
	case "-all", "~all":
		notes = append(notes, "ends with "+all)
	case "?all":
		res.Status = Warn
		notes = append(notes, "ends with ?all (neutral: no protection)")
	case "+all":
		res.Status = Fail
		notes = append(notes, "ends with +all (allows anyone to send)")
	default:
		res.Status = Warn
		notes = append(notes, "no terminating all or redirect")
	}
	notes = append(notes, fmt.Sprintf("%d/%d DNS lookups", st.lookups, spfLookupLimit))
	switch {
	case st.lookups > spfLookupLimit:
		res.Status = Fail
		notes = append(notes, "over the limit: receivers return permerror")
	case st.lookups >= 8 && res.Status == OK:
		res.Status = Warn
		notes = append(notes, "close to the limit")
	}
	if st.ptr {
		if res.Status == OK {
			res.Status = Warn
		}
		notes = append(notes, "uses discouraged ptr mechanism")
	}
	res.Message = strings.Join(notes, "; ")
	return res
}

// spfWalk loads one SPF record and recurses into include and redirect. It
// returns the terminating all mechanism of the top-level record (following a
// redirect when there is one).
func spfWalk(ctx context.Context, r Resolver, domain string, st *spfState, top bool) (string, error) {
	if st.seen[domain] {
		return "", fmt.Errorf("SPF include loop at %s", domain)
	}
	st.seen[domain] = true

	txts, err := r.LookupTXT(ctx, domain)
	if err != nil {
		if top {
			return "", fmt.Errorf("cannot read TXT for %s: %v", domain, err)
		}
		return "", fmt.Errorf("SPF target %s not found: %v", domain, err)
	}
	recs := findRecord(txts, "v=spf1")
	switch {
	case len(recs) == 0:
		if top {
			return "", fmt.Errorf("no SPF record")
		}
		return "", fmt.Errorf("SPF target %s has no SPF record", domain)
	case len(recs) > 1:
		return "", fmt.Errorf("%d SPF records at %s (RFC 7208 allows exactly one)", len(recs), domain)
	}

	all := ""
	redirect := ""
	for _, term := range strings.Fields(recs[0])[1:] {
		low := strings.ToLower(term)
		switch {
		case low == "all" || low == "+all" || low == "-all" || low == "~all" || low == "?all":
			all = low
			if all == "all" {
				all = "+all"
			}
		case strings.HasPrefix(low, "redirect="):
			st.lookups++
			redirect = term[len("redirect="):]
		case strings.HasPrefix(strings.TrimLeft(low, "+-~?"), "include:"):
			st.lookups++
			target := term[strings.Index(low, "include:")+len("include:"):]
			if _, err := spfWalk(ctx, r, target, st, false); err != nil {
				return "", err
			}
			delete(st.seen, target) // the same include may appear on separate branches
		default:
			bare := strings.TrimLeft(low, "+-~?")
			name := bare
			if i := strings.IndexAny(bare, ":/="); i >= 0 {
				name = bare[:i]
			}
			switch name {
			case "a", "mx", "exists":
				st.lookups++
			case "ptr":
				st.lookups++
				st.ptr = true
			}
		}
		if st.lookups > spfLookupLimit+5 {
			return "", fmt.Errorf("SPF expands past %d DNS lookups; stopping", spfLookupLimit+5)
		}
	}

	if redirect != "" && all == "" {
		return spfWalk(ctx, r, redirect, st, false)
	}
	return all, nil
}
