package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

type config struct {
	target  string
	timeout time.Duration
	asJSON  bool
}

func parseConfig(args []string) (config, error) {
	fs := flag.NewFlagSet("chain", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	timeout := fs.Duration("timeout", 10*time.Second, "dial timeout")
	asJSON := fs.Bool("json", false, "write the report as JSON")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if fs.NArg() != 1 {
		return config{}, fmt.Errorf("usage: chain [-json] [-timeout 10s] host[:port]")
	}
	if *timeout <= 0 {
		return config{}, fmt.Errorf("timeout must be positive")
	}
	return config{target: fs.Arg(0), timeout: *timeout, asJSON: *asJSON}, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	cfg, err := parseConfig(args)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	host, addr, err := normalizeTarget(cfg.target)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	certs, err := fetchChain(addr, host, cfg.timeout)
	if err != nil {
		fmt.Fprintf(stderr, "fetch %s: %v\n", addr, err)
		return 1
	}
	report := buildReport(cfg.target, certs, time.Now())
	if err := printReport(stdout, report, cfg.asJSON); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
