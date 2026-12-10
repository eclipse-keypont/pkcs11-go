// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

// Package mockmodule compiles the C mock PKCS #11 modules under the packages'
// testdata directories into shared objects for their tests. It is imported only
// from _test.go files.
//
// The mocks include internal/headers/platform.h. When the vendored OASIS
// headers are present next to it, they are used, as in the default build. When
// they are not, as in a source package repacked without them (Debian removes
// them, see issue #64), the mocks are compiled against the system header set
// instead, located with pkg-config as cryptoki/headers_system.go does for the
// binding itself.
package mockmodule

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// systemHeadersPackage is the pkg-config package that provides the system
// PKCS #11 headers; it matches the #cgo pkg-config line of
// cryptoki/headers_system.go.
const systemHeadersPackage = "nss"

// Build compiles the C source src into a shared object in a fresh temporary
// directory and returns its path. headersDir is the directory that holds
// platform.h (internal/headers); defines are passed as -D options and ldflags
// are appended after the source. It skips the test where there is no Unix-style
// C compiler, and fails it if the module does not compile.
func Build(t testing.TB, headersDir, src string, defines []string, ldflags ...string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the mock module is built with a Unix-style toolchain")
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	if _, err := exec.LookPath(cc); err != nil {
		t.Skipf("no C compiler to build the mock module: %v", err)
	}
	headers, err := filepath.Abs(headersDir)
	if err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(t.TempDir(), "mock.so")
	args := []string{"-shared", "-fPIC", "-I", headers}
	args = append(args, headerFlags(t, headers)...)
	args = append(args, "-o", out)
	for _, d := range defines {
		args = append(args, "-D"+d)
	}
	args = append(args, src)
	args = append(args, ldflags...)
	// #nosec G204 G702 -- test-only: cc is $CC or "cc"; all other arguments are fixed paths, flags or test defines.
	if b, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
		t.Fatalf("building mock module %s: %v\n%s", src, err, b)
	}
	return out
}

// headerFlags returns the extra compiler flags that select the PKCS #11 header
// set: none when the vendored pkcs11.h is in headers, otherwise the system
// header mode of platform.h and the pkg-config include flags.
func headerFlags(t testing.TB, headers string) []string {
	t.Helper()
	if _, err := os.Stat(filepath.Join(headers, "pkcs11.h")); err == nil {
		return nil
	}
	// #nosec G204 -- fixed command and argument.
	b, err := exec.Command("pkg-config", "--cflags", systemHeadersPackage).Output()
	if err != nil {
		t.Fatalf("the vendored PKCS #11 headers are absent from %s and "+
			"pkg-config --cflags %s failed: %v", headers, systemHeadersPackage, err)
	}
	return append([]string{"-DPKCS11_USE_SYSTEM_HEADERS"}, strings.Fields(string(b))...)
}
