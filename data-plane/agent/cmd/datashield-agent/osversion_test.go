package main

import (
	"runtime"
	"strings"
	"testing"
)

func TestParseOSRelease(t *testing.T) {
	for in, want := range map[string]string{
		"NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n": "Ubuntu 24.04.1 LTS",
		"# comment\nNAME=Fedora Linux\nVERSION_ID=41\n":                               "Fedora Linux 41",
		"NAME='Arch Linux'\n": "Arch Linux",
		"":                    "",
	} {
		if got := parseOSRelease(strings.NewReader(in)); got != want {
			t.Errorf("parseOSRelease(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOSVersionNamesThisSystem(t *testing.T) {
	v := osVersion()
	switch runtime.GOOS {
	case "windows":
		if !strings.HasPrefix(v, "Windows") {
			t.Errorf("osVersion() = %q", v)
		}
	case "linux":
		if v == "" {
			t.Error("osVersion() is empty on Linux")
		}
	}
	if p := platform(); p == "" || p == "darwin" {
		t.Errorf("platform() = %q", p)
	}
}
