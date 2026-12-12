package main

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func testCert(common string, notAfter time.Time, ca bool) *x509.Certificate {
	return &x509.Certificate{
		Raw:       []byte(common),
		Subject:   pkix.Name{CommonName: common},
		Issuer:    pkix.Name{CommonName: "Test Issuer"},
		NotBefore: notAfter.Add(-90 * 24 * time.Hour),
		NotAfter:  notAfter,
		IsCA:      ca,
		DNSNames:  []string{"example.org"},
	}
}

func TestNormalizeTarget(t *testing.T) {
	cases := []struct {
		in      string
		host    string
		addr    string
		wantErr bool
	}{
		{in: "example.org", host: "example.org", addr: "example.org:443"},
		{in: "example.org:8443", host: "example.org", addr: "example.org:8443"},
		{in: "[::1]:443", host: "::1", addr: "[::1]:443"},
		{in: "", wantErr: true},
		{in: "https://example.org", wantErr: true},
		{in: "example.org:443:extra", wantErr: true},
	}
	for _, tc := range cases {
		host, addr, err := normalizeTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("normalizeTarget(%q) expected error", tc.in)
			}
			continue
		}
		if err != nil {
			t.Fatalf("normalizeTarget(%q): %v", tc.in, err)
		}
		if host != tc.host || addr != tc.addr {
			t.Fatalf("normalizeTarget(%q) = %q, %q; want %q, %q", tc.in, host, addr, tc.host, tc.addr)
		}
	}
}

func TestBuildReport(t *testing.T) {
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	leaf := testCert("leaf", now.Add(30*24*time.Hour), false)
	root := testCert("root", now.Add(365*24*time.Hour), true)
	rep := buildReport("example.org:443", []*x509.Certificate{leaf, root}, now)
	if rep.ChainLength != 2 {
		t.Fatalf("ChainLength = %d, want 2", rep.ChainLength)
	}
	if rep.Links[0].DaysLeft != 30 {
		t.Fatalf("leaf days left = %d, want 30", rep.Links[0].DaysLeft)
	}
	if rep.Links[0].Subject != "CN=leaf" {
		t.Fatalf("leaf subject = %q", rep.Links[0].Subject)
	}
	if rep.Links[0].SHA256 == "" {
		t.Fatal("leaf fingerprint is empty")
	}
	if !rep.Links[1].IsCA {
		t.Fatal("root link should be marked as a CA")
	}
}

func TestPrintReportJSON(t *testing.T) {
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	rep := buildReport("example.org:443", []*x509.Certificate{testCert("leaf", now.Add(30*24*time.Hour), false)}, now)
	var buf bytes.Buffer
	if err := printReport(&buf, rep, true); err != nil {
		t.Fatalf("printReport JSON: %v", err)
	}
	var decoded report
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if decoded.Target != rep.Target || decoded.ChainLength != 1 {
		t.Fatalf("decoded report = %+v", decoded)
	}
}

func TestPrintReportTable(t *testing.T) {
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	rep := buildReport("example.org:443", []*x509.Certificate{testCert("leaf", now.Add(30*24*time.Hour), false)}, now)
	var buf bytes.Buffer
	if err := printReport(&buf, rep, false); err != nil {
		t.Fatalf("printReport table: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "CN=leaf") || !strings.Contains(out, "leaf issuer") {
		t.Fatalf("table output missing fields:\n%s", out)
	}
}
