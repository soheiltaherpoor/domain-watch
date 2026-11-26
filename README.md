# domainwatch

[![CI](https://github.com/soheiltaherpoor/domainwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/soheiltaherpoor/domainwatch/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Check TLS expiry plus SPF, DKIM, DMARC, MX and MTA-STS for your domains. One static Go binary under 6 MB, no dependencies beyond the standard library. Run it as a CLI in CI, or as a Prometheus exporter.

## Why

Expired certificates and broken mail DNS records are the dullest outages there are, and they happen in every company that runs more than a couple of domains. Typical causes: a Let's Encrypt renewal that silently stopped, a second SPF record added by someone else, an SPF record that grew past the 10-lookup limit after adding one more SaaS include, or a DMARC policy left on `p=none` for two years. `domainwatch` turns each of those into a status you can alert on.

## Quick start

```sh
# Build from source (Go 1.22+)
go install github.com/soheiltaherpoor/domainwatch/cmd/domainwatch@latest

# One-off check; flags go before the domain names
domainwatch check -selector s1,s2 example.com example.org
```

Example output (illustrative):

```text
example.com
  [ OK ] tls      expires in 63 days (2027-01-28), chain valid
  [ OK ] mx       mx1.example.com, mx2.example.com
  [ OK ] spf      ends with -all; 4/10 DNS lookups
  [ OK ] dkim     keys published for s1, s2
  [WARN] dmarc    policy none (monitoring only, nothing is blocked); no rua reporting address
  [WARN] mta-sts  no MTA-STS record (optional, protects inbound mail against TLS downgrade)
```

Add `-json` for machine-readable output. The exit code is `0` when everything is OK, `1` for warnings, `2` for failures and `3` for usage or runtime errors, so it drops straight into a CI job or a cron check.

## Run as a Prometheus exporter

Create a targets file, one domain per line, with optional DKIM selectors:

```text
# domain            dkim selectors
example.com         s1,s2
example.org
```

```sh
domainwatch serve -targets targets.txt -listen :9199 -interval 1h
```

Or with Docker (see [Dockerfile](Dockerfile); `scratch` base image, runs as a non-root user):

```sh
docker build -t domainwatch .
docker run --rm -p 9199:9199 -v "$PWD/targets.txt:/targets.txt:ro" domainwatch
```

| Metric | Meaning |
|---|---|
| `domainwatch_check_status{domain,check}` | `0` ok, `1` warn, `2` fail. Skipped checks are not exported. |
| `domainwatch_tls_seconds_remaining{domain}` | Seconds until the leaf certificate expires; negative once expired. |
| `domainwatch_last_run_timestamp_seconds` | Unix time the last full run finished. |
| `domainwatch_domains` | Number of domains in the targets file. |

`/healthz` returns `ok`. Ready-made alert rules are in [examples/alerts.yml](examples/alerts.yml).

## What each check does

| Check | Passes when | Warns | Fails |
|---|---|---|---|
| `tls` | Chain verifies for the hostname and the certificate has at least `-warn-days` (21) left | Fewer than `-warn-days` left | Fewer than `-fail-days` (7) left, expired, untrusted chain, or cannot connect |
| `mx` | At least one MX, or a null MX | No MX records | none |
| `spf` | Exactly one record, ends in `-all` or `~all`, at most 7 DNS lookups | `?all`, no `all`, 8–10 lookups, uses `ptr` | No record, several records, `+all`, include loop or missing include, more than 10 lookups |
| `dkim` | Every given selector publishes a non-empty `p=` key | none | A selector is missing, revoked or has no key. Skipped when no selectors are given |
| `dmarc` | `p=reject` or `p=quarantine` at 100% | `p=none`, or `pct` below 100 | No record, several records, missing or invalid `p=` |
| `mta-sts` | `_mta-sts` TXT record present | Record missing | none |

## How it was tested

- Unit tests drive every check through a fake resolver, so SPF edge cases (loops, redirects, nested includes, the 10-lookup limit, repeated includes) run without network access.
- The TLS check runs against a local `httptest` TLS server, with the clock moved forward to exercise the warn, fail and expired paths, and with an empty root pool to prove untrusted chains fail.
- The exporter tests assert exact metric lines, label escaping, ordering and that skipped checks are omitted.
- `go test -race ./...` runs in CI on every push.

Not covered yet: tests against live DNS, and a `promtool test rules` suite for the example alerts.

## Known limits and trade-offs

- **DNS errors count as failures.** A resolver timeout and a missing record both fail the check, so a flaky resolver can raise alerts. The example alert rules wait two hours (`for: 2h`) for this reason.
- **DMARC is looked up on the exact domain** you list. It does not walk up to the organizational domain, because that needs the public suffix list; list the parent domain as well.
- **SPF lookup counting is an approximation.** It follows `include` and `redirect` and counts `include`, `a`, `mx`, `ptr`, `exists` and `redirect`. It does not model the extra address lookups an `mx` term causes at evaluation time.
- **DKIM selectors cannot be discovered** through DNS, so you must list them.
- **MTA-STS checks the DNS record only**, not the policy file served over HTTPS.
- **No DNSSEC validation.** Results are as trustworthy as your resolver.

Design decisions are recorded in [docs/decisions](docs/decisions).

## Development

```sh
make test     # gofmt check, go vet, go test -race
make build    # static binary in ./bin
make demo     # check example.com (needs network)
```

## License

MIT, see [LICENSE](LICENSE). Security reports: see [SECURITY.md](SECURITY.md).
