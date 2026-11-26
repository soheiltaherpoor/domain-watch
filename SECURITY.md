# Security policy

If you find a vulnerability in domainwatch, please report it privately through GitHub's "Report a vulnerability" button on the Security tab of this repository, rather than in a public issue.

domainwatch only makes outbound DNS queries and outbound TLS connections to the domains you list, and serves read-only metrics. Do not expose the metrics port to the internet; put it behind your Prometheus network or a reverse proxy.
