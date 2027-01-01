//go:build windows

package main

import (
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// otherOSVersion names the Windows release from the registry: "Windows 11 23H2 (build 22631)".
// ProductName still says Windows 10 on Windows 11, so the build number decides.
func otherOSVersion() string {
	var k syscall.Handle
	path, _ := syscall.UTF16PtrFromString(`SOFTWARE\Microsoft\Windows NT\CurrentVersion`)
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, path, 0, syscall.KEY_READ, &k) != nil {
		return "Windows"
	}
	defer syscall.RegCloseKey(k) //nolint:errcheck // read-only key
	return windowsVersionName(regString(k, "ProductName"), regString(k, "DisplayVersion"), regString(k, "CurrentBuildNumber"))
}

func windowsVersionName(product, display, build string) string {
	name := "Windows"
	switch n, _ := strconv.Atoi(build); {
	case strings.Contains(product, "Server"):
		name = strings.TrimSpace(strings.TrimPrefix(product, "Microsoft "))
	case n >= 22000:
		name = "Windows 11"
	case n > 0:
		name = "Windows 10"
	}
	if display != "" && !strings.Contains(product, "Server") {
		name += " " + display
	}
	if build != "" {
		name += " (build " + build + ")"
	}
	if len(name) > 100 {
		name = name[:100]
	}
	return name
}

func regString(k syscall.Handle, name string) string {
	n, _ := syscall.UTF16PtrFromString(name)
	var typ, size uint32
	if syscall.RegQueryValueEx(k, n, nil, &typ, nil, &size) != nil || typ != syscall.REG_SZ || size < 2 || size > 512 {
		return ""
	}
	buf := make([]uint16, size/2)
	if syscall.RegQueryValueEx(k, n, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &size) != nil {
		return ""
	}
	return strings.TrimSpace(syscall.UTF16ToString(buf))
}
