package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersionAndUsage(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := realMain([]string{"version"}, &out, &errOut); code != 0 || strings.TrimSpace(out.String()) != "dev" {
		t.Fatalf("version: code %d, out %q", code, out.String())
	}
	out.Reset()
	if code := realMain(nil, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "Usage") {
		t.Fatalf("no args: code %d", code)
	}
	if code := realMain([]string{"nope"}, &out, &errOut); code != 2 {
		t.Fatalf("unknown command: code %d", code)
	}
}

func TestEnrollNeedsServerAndToken(t *testing.T) {
	t.Setenv("DATASHIELD_ENROLLMENT_TOKEN", "")
	var out, errOut bytes.Buffer
	if code := realMain([]string{"enroll", "--server", "https://x.example"}, &out, &errOut); code != 1 {
		t.Fatalf("want exit 1 without a token, got %d", code)
	}
	errOut.Reset()
	if code := realMain([]string{"enroll", "--server", "http://x.example", "--token", "dsenr_x"}, &out, &errOut); code != 1 ||
		!strings.Contains(errOut.String(), "https") {
		t.Fatalf("want https error, got %d %q", code, errOut.String())
	}
}
