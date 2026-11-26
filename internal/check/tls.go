package check

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
)

// TLS connects to host:port, reads the leaf certificate and reports how long
// it is still valid. The handshake skips verification so an expired or
// untrusted certificate can still be inspected; the chain is then verified
// explicitly and reported as a failure if it does not validate.
func TLS(ctx context.Context, host string, port int, o Options) Result {
	res := Result{Check: "tls"}
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: o.Timeout},
		Config:    &tls.Config{ServerName: host, InsecureSkipVerify: true}, //nolint:gosec // verified manually below
	}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		res.Status = Fail
		res.Message = fmt.Sprintf("cannot connect to %s:%d: %v", host, port, err)
		return res
	}
	defer conn.Close()

	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		res.Status = Fail
		res.Message = "server presented no certificate"
		return res
	}
	leaf := certs[0]
	now := o.Now()
	left := leaf.NotAfter.Sub(now)
	secs := left.Seconds()
	res.Value = &secs

	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, verr := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         o.Roots,
		Intermediates: inter,
		CurrentTime:   now,
	})

	days := int(left.Hours() / 24)
	expiry := leaf.NotAfter.UTC().Format("2006-01-02")
	switch {
	case left <= 0:
		res.Status = Fail
		res.Message = fmt.Sprintf("certificate expired on %s", expiry)
	case verr != nil:
		res.Status = Fail
		res.Message = fmt.Sprintf("chain does not verify: %v", verr)
	case days < o.FailDays:
		res.Status = Fail
		res.Message = fmt.Sprintf("expires in %d days (%s)", days, expiry)
	case days < o.WarnDays:
		res.Status = Warn
		res.Message = fmt.Sprintf("expires in %d days (%s)", days, expiry)
	default:
		res.Status = OK
		res.Message = fmt.Sprintf("expires in %d days (%s), chain valid", days, expiry)
	}
	return res
}
