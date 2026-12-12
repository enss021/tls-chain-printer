package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"text/tabwriter"
	"time"
)

type link struct {
	Index     int      `json:"index"`
	Subject   string   `json:"subject"`
	Issuer    string   `json:"issuer"`
	NotBefore string   `json:"not_before"`
	NotAfter  string   `json:"not_after"`
	DaysLeft  int      `json:"days_left"`
	IsCA      bool     `json:"is_ca"`
	DNSNames  []string `json:"dns_names,omitempty"`
	SHA256    string   `json:"sha256"`
}

type report struct {
	Target      string `json:"target"`
	FetchedAt   string `json:"fetched_at"`
	ChainLength int    `json:"chain_length"`
	Links       []link `json:"links"`
}

func normalizeTarget(raw string) (string, string, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", "", fmt.Errorf("target is empty")
	}
	if strings.Contains(target, "://") {
		return "", "", fmt.Errorf("target must be host[:port], not a URL")
	}
	if host, port, err := net.SplitHostPort(target); err == nil {
		if host == "" || port == "" {
			return "", "", fmt.Errorf("target %q is missing a host or port", target)
		}
		return host, net.JoinHostPort(host, port), nil
	}
	if strings.Count(target, ":") > 0 {
		return "", "", fmt.Errorf("target %q needs a host:port form", target)
	}
	return target, net.JoinHostPort(target, "443"), nil
}

func fetchChain(addr, serverName string, timeout time.Duration) ([]*x509.Certificate, error) {
	dialer := &net.Dialer{Timeout: timeout}
	cfg := &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("server returned no certificates")
	}
	certs := make([]*x509.Certificate, len(state.PeerCertificates))
	copy(certs, state.PeerCertificates)
	return certs, nil
}

func buildReport(target string, certs []*x509.Certificate, now time.Time) report {
	links := make([]link, 0, len(certs))
	for i, cert := range certs {
		sum := sha256.Sum256(cert.Raw)
		links = append(links, link{
			Index:     i + 1,
			Subject:   cert.Subject.String(),
			Issuer:    cert.Issuer.String(),
			NotBefore: cert.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:  cert.NotAfter.UTC().Format(time.RFC3339),
			DaysLeft:  int(cert.NotAfter.Sub(now).Hours() / 24),
			IsCA:      cert.IsCA,
			DNSNames:  append([]string(nil), cert.DNSNames...),
			SHA256:    hex.EncodeToString(sum[:]),
		})
	}
	return report{
		Target:      target,
		FetchedAt:   now.UTC().Format(time.RFC3339),
		ChainLength: len(links),
		Links:       links,
	}
}

func printReport(w io.Writer, rep report, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	fmt.Fprintf(w, "target: %s\n", rep.Target)
	fmt.Fprintf(w, "fetched: %s\n\n", rep.FetchedAt)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "#\tDAYS\tCA\tNOT AFTER\tSUBJECT")
	for _, l := range rep.Links {
		ca := "no"
		if l.IsCA {
			ca = "yes"
		}
		fmt.Fprintf(tw, "%d\t%d\t%s\t%s\t%s\n", l.Index, l.DaysLeft, ca, l.NotAfter, l.Subject)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(rep.Links) > 0 {
		fmt.Fprintf(w, "\nleaf issuer: %s\n", rep.Links[0].Issuer)
		fmt.Fprintf(w, "leaf sha256: %s\n", rep.Links[0].SHA256)
	}
	return nil
}
