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

func main() {
	fmt.Fprintln(os.Stderr, "chain: TLS chain printer")
	os.Exit(2)
}
