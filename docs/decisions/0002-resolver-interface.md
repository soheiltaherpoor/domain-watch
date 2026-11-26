# 2. Put DNS behind a small interface

Status: accepted

## Context

SPF is the hard part of this tool (nesting, loops, redirects, lookup limits). Testing it against live DNS is slow, flaky and cannot reproduce a loop or a record with two SPF entries.

## Decision

The checks depend on a `Resolver` interface with `LookupTXT` and `LookupMX`. `*net.Resolver` satisfies it; tests pass an in-memory fake.

## Consequences

- Every SPF, DMARC and DKIM case is a table-driven unit test with no network.
- The interface exposes only what the checks need, so switching to a custom resolver (for example one that talks to a specific DNS server) is a few lines.
- DNS error types are not modelled: a timeout and an NXDOMAIN both surface as a failed check. Revisit if false alerts become a problem.
