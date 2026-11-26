// Command domainwatch checks TLS expiry and mail-authentication DNS records.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/soheiltaherpoor/domainwatch/internal/check"
	"github.com/soheiltaherpoor/domainwatch/internal/exporter"
)

var version = "dev"

const usage = `domainwatch %s

Usage:
  domainwatch check [flags] domain...    run all checks once and print the result
  domainwatch serve [flags]              run checks on a schedule, expose /metrics
  domainwatch version

Flags go before the domain names. Run "domainwatch check -h" or "domainwatch serve -h".

Exit codes for check: 0 all ok, 1 warnings, 2 failures, 3 usage or runtime error.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(3)
	}
	var code int
	switch os.Args[1] {
	case "check":
		code = runCheck(os.Args[2:])
	case "serve":
		code = runServe(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Printf(usage, version)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		fmt.Fprintf(os.Stderr, usage, version)
		code = 3
	}
	os.Exit(code)
}

func commonFlags(fs *flag.FlagSet, o *check.Options) {
	fs.IntVar(&o.TLSPort, "tls-port", o.TLSPort, "TLS port to inspect")
	fs.IntVar(&o.WarnDays, "warn-days", o.WarnDays, "warn when the certificate expires in fewer days than this")
	fs.IntVar(&o.FailDays, "fail-days", o.FailDays, "fail when the certificate expires in fewer days than this")
	fs.DurationVar(&o.Timeout, "timeout", o.Timeout, "per-step network timeout")
}

func runCheck(args []string) int {
	o := check.DefaultOptions()
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	commonFlags(fs, &o)
	sel := fs.String("selector", "", "comma-separated DKIM selectors to verify")
	asJSON := fs.Bool("json", false, "print JSON instead of text")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 3
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "check: give at least one domain")
		return 3
	}
	if *sel != "" {
		o.DKIMSelectors = strings.Split(*sel, ",")
	}

	worst := check.OK
	var reports []check.Report
	for _, d := range fs.Args() {
		rep := check.Run(context.Background(), net.DefaultResolver, d, o)
		reports = append(reports, rep)
		if w := rep.Worst(); w > worst {
			worst = w
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(reports)
	} else {
		for _, rep := range reports {
			printReport(rep)
		}
	}
	return int(worst)
}

func printReport(rep check.Report) {
	fmt.Println(rep.Domain)
	for _, r := range rep.Results {
		tag := map[check.Status]string{check.OK: " OK ", check.Warn: "WARN", check.Fail: "FAIL", check.Skip: "SKIP"}[r.Status]
		fmt.Printf("  [%s] %-8s %s\n", tag, r.Check, r.Message)
	}
}

func runServe(args []string) int {
	o := check.DefaultOptions()
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	commonFlags(fs, &o)
	file := fs.String("targets", "", "file with one \"domain [selector1,selector2]\" per line (required)")
	listen := fs.String("listen", ":9199", "address to serve /metrics on")
	every := fs.Duration("interval", time.Hour, "time between runs")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 3
	}
	if *file == "" {
		fmt.Fprintln(os.Stderr, "serve: -targets is required")
		return 3
	}
	f, err := os.Open(*file)
	if err != nil {
		fmt.Fprintln(os.Stderr, "serve:", err)
		return 3
	}
	targets, err := exporter.ParseTargets(f)
	f.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, "serve:", err)
		return 3
	}
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "serve: no targets in", *file)
		return 3
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ex := exporter.New(targets, net.DefaultResolver, o)
	go ex.Loop(ctx, *every)

	srv := &http.Server{Addr: *listen, Handler: ex.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	fmt.Fprintf(os.Stderr, "watching %d domains every %s, metrics on %s/metrics\n", len(targets), *every, *listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "serve:", err)
		return 3
	}
	return 0
}
