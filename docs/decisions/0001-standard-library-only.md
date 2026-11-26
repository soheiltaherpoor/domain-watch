# 1. Use only the Go standard library

Status: accepted

## Context

The tool is meant to be dropped onto a monitoring host or into a `scratch` container and left alone for years. Each dependency adds supply-chain surface and upgrade work.

## Decision

No third-party modules. Flag parsing uses `flag`, the exporter writes the Prometheus text format by hand, DNS uses `net`, TLS uses `crypto/tls` and `crypto/x509`.

## Consequences

- `go.mod` has no `require` lines, builds are reproducible with `-trimpath`, and the static binary is under 6 MB.
- Subcommands are hand-rolled and flags must precede positional arguments.
- No client library for Prometheus: the format is simple (gauges only), but any future histogram or counter would justify revisiting this.
