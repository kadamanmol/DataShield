//go:build windows

package main

import "testing"

func TestWindowsVersionName(t *testing.T) {
	for _, c := range []struct{ product, display, build, want string }{
		{"Windows 10 Pro", "23H2", "22631", "Windows 11 23H2 (build 22631)"},
		{"Windows 10 Enterprise", "22H2", "19045", "Windows 10 22H2 (build 19045)"},
		{"Windows Server 2022 Datacenter", "21H2", "20348", "Windows Server 2022 Datacenter (build 20348)"},
		{"", "", "", "Windows"},
	} {
		if got := windowsVersionName(c.product, c.display, c.build); got != c.want {
			t.Errorf("%+v: got %q", c, got)
		}
	}
}
