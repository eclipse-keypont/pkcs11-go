// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

package cryptoki

import (
	"errors"
	"strings"
	"testing"
)

func TestErrorString(t *testing.T) {
	if got := Error(CKR_PIN_INCORRECT).Error(); !strings.Contains(got, "CKR_PIN_INCORRECT") {
		t.Fatalf("known code: got %q, want it to mention CKR_PIN_INCORRECT", got)
	}
	if got := Error(0x7FFFFFFF).Error(); !strings.Contains(got, "0x7FFFFFFF") {
		t.Fatalf("unknown code: got %q, want a hex rendering", got)
	}
	if err := toError(CKR_OK); err != nil {
		t.Fatalf("CKR_OK should map to nil, got %v", err)
	}
}

func TestNewBadPath(t *testing.T) {
	_, err := New("/nonexistent/definitely-not-a-pkcs11-module.so")
	if err == nil {
		t.Fatal("expected an error loading a nonexistent module")
	}
	// A dynamic-loader failure is a plain Go error, not a Cryptoki CK_RV.
	var ckErr Error
	if errors.As(err, &ckErr) {
		t.Fatalf("loader failure should not surface as a CK_RV: %v", err)
	}
	if !strings.Contains(err.Error(), "cryptoki: loading") {
		t.Fatalf("unexpected error shape: %v", err)
	}
}

// TestNewRejectsNULByte checks a path carrying a NUL byte is refused before it
// reaches C (CWE-158). C.CString stops at the NUL while filepath.IsAbs,
// filepath.Clean in the callers and an allow-list comparison all see the whole
// string, so without this check the loader would open a prefix of the path and
// the library that loaded would not be the library that was validated. The
// path is absolute, so the error must point at the NUL rather than at an
// absolute-path failure.
func TestNewRejectsNULByte(t *testing.T) {
	_, err := New("/tmp/x/libpoc.so\x00/opt/allowlisted/vendor.so")
	if err == nil {
		t.Fatal("New accepted a module path containing a NUL byte")
	}
	if !strings.Contains(err.Error(), "NUL") {
		t.Fatalf("error does not identify the NUL byte: %v", err)
	}
}

// TestNewRelativePath checks a relative path is still refused, and that it is
// refused before the NUL-byte check: the absolute-path error exists since the
// first release, so a path that is both relative and NUL-bearing keeps
// reporting that one.
func TestNewRelativePath(t *testing.T) {
	if _, err := New("libpoc.so"); err == nil || !strings.Contains(err.Error(), "must be absolute") {
		t.Fatalf("New(relative) = %v, want the must-be-absolute error", err)
	}
	if _, err := New("libpoc.so\x00/vendor.so"); err == nil || !strings.Contains(err.Error(), "must be absolute") {
		t.Fatalf("New(relative with NUL) = %v, want the must-be-absolute error first", err)
	}
}
