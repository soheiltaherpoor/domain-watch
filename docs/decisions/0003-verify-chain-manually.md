# 3. Read the certificate first, verify the chain second

Status: accepted

## Context

With normal verification the TLS handshake fails on an expired or untrusted certificate, and the tool would only be able to say "handshake failed". For monitoring we want the expiry time of whatever the server presents, plus a separate verdict on trust.

## Decision

Dial with `InsecureSkipVerify` to obtain the peer certificates, then call `x509.Certificate.Verify` ourselves with the hostname, the presented intermediates and a configurable root pool. Expiry is reported from the leaf even when verification fails.

## Consequences

- The `tls_seconds_remaining` metric exists for expired and untrusted certificates too, which is what alerting needs.
- Verification is explicit and tested (empty root pool must fail), so skipping it is not a silent default.
- A server with a hostname mismatch fails the check with the verifier's message rather than being hidden behind a handshake error.
