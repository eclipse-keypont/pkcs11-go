// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

package cryptoki

import (
	"fmt"
	"strings"
	"testing"
	"unsafe"
)

// TestCMallocNonNil checks the NULL-checking allocator returns usable memory
// for a normal request. The failure path (C.malloc returning NULL) cannot be
// triggered portably, so only the success contract is asserted here.
func TestCMallocNonNil(t *testing.T) {
	p := cMalloc(16)
	if p == nil {
		t.Fatal("cMalloc(16) returned nil")
	}
	free(p)
}

// TestCAttributesNormalTemplate checks the common path still builds the array
// and reports the right element count after the overflow guard was added.
func TestCAttributesNormalTemplate(t *testing.T) {
	tmpl := []*Attribute{
		NewAttribute(CKA_CLASS, uint(CKO_SECRET_KEY)),
		NewAttribute(CKA_LABEL, "k"),
	}
	arr, n, freeAttrs, err := cAttributes(tmpl)
	if err != nil {
		t.Fatalf("cAttributes: %v", err)
	}
	defer freeAttrs()
	if arr == nil {
		t.Fatal("cAttributes returned nil array for a non-empty template")
	}
	if uint(n) != uint(len(tmpl)) {
		t.Fatalf("cAttributes count = %d, want %d", uint(n), len(tmpl))
	}
}

// TestCAttributesEmptyTemplate checks the empty template short-circuit.
func TestCAttributesEmptyTemplate(t *testing.T) {
	arr, n, freeAttrs, err := cAttributes(nil)
	defer freeAttrs()
	if err != nil || arr != nil || n != 0 {
		t.Fatalf("cAttributes(nil) = (%v, %d, %v), want (nil, 0, nil)", arr, n, err)
	}
}

// TestCAttributesFits exercises the pure overflow predicate behind
// cAttributes' guard (CWE-190): a count whose n * elemSize would exceed
// maxOutBuf must be rejected, and the boundary must be exact.
func TestCAttributesFits(t *testing.T) {
	const elem = 24 // representative sizeof(CK_ATTRIBUTE)
	limit := int(uint64(maxOutBuf) / uint64(elem))

	if !cAttributesFits(limit, elem) {
		t.Fatalf("cAttributesFits(%d, %d) = false, want true (boundary)", limit, elem)
	}
	if cAttributesFits(limit+1, elem) {
		t.Fatalf("cAttributesFits(%d, %d) = true, want false (one past boundary)", limit+1, elem)
	}
	if cAttributesFits(-1, elem) {
		t.Fatal("cAttributesFits(-1, ...) = true, want false")
	}
	if cAttributesFits(1, 0) {
		t.Fatal("cAttributesFits(1, 0) = true, want false (zero element size)")
	}
	if !cAttributesFits(0, elem) {
		t.Fatal("cAttributesFits(0, ...) = false, want true")
	}
}

// TestMaxListLenSane is a guard-rail on the list bound: it must be positive and
// small enough to be a meaningful cap, yet far above any real token's counts.
func TestMaxListLenSane(t *testing.T) {
	if maxListLen <= 0 {
		t.Fatalf("maxListLen = %d, want positive", maxListLen)
	}
	if maxListLen > 1<<24 {
		t.Fatalf("maxListLen = %d, unexpectedly large", maxListLen)
	}
}

// TestCAttributeArray checks the shared allocation helper still returns usable
// memory for a normal count, so tightening the guard did not break the paths
// cAttributes and GetAttributeValue take.
func TestCAttributeArray(t *testing.T) {
	arr := cAttributeArray(2, "test")
	if arr == nil {
		t.Fatal("cAttributeArray(2) returned nil")
	}
	free(unsafe.Pointer(arr))
}

// TestCAttributeArrayEmptyCount checks a zero count yields no allocation rather
// than C.malloc(0), whose NULL return cMalloc turns into a panic. Both callers
// guard an empty template today; the helper is the one place the array is sized,
// so it does not depend on them. unsafe.Slice is what the callers build over the
// result, so a nil pointer must be a usable empty slice, not a panic.
func TestCAttributeArrayEmptyCount(t *testing.T) {
	arr := cAttributeArray(0, "test")
	if arr != nil {
		t.Fatalf("cAttributeArray(0) = %v, want nil", arr)
	}
	if got := len(unsafe.Slice(arr, 0)); got != 0 {
		t.Fatalf("unsafe.Slice(nil, 0) has length %d, want 0", got)
	}
}

// TestCAttributeArrayRejectsAbsurdCount proves the overflow guard fires before
// any allocation (CWE-190), on both callers' path. maxOutBuf elements is far
// past maxOutBuf / sizeof(CK_ATTRIBUTE), so the guard is reached without
// building a template of that size; that is why the helper takes a count rather
// than a slice, mirroring cAttributesFits. cAttributes' panic wording is
// asserted verbatim because it predates the helper and a caller may match it.
func TestCAttributeArrayRejectsAbsurdCount(t *testing.T) {
	for _, who := range []string{"cAttributes", "GetAttributeValue"} {
		t.Run(who, func(t *testing.T) {
			want := fmt.Sprintf("cryptoki: %s: template too large (%d attributes)", who, maxOutBuf)
			defer func() {
				r := recover()
				if r == nil {
					t.Fatalf("cAttributeArray(%d, %q) did not panic, want the overflow guard", maxOutBuf, who)
				}
				if got := fmt.Sprint(r); !strings.Contains(got, want) {
					t.Fatalf("panic = %q, want %q", got, want)
				}
			}()
			_ = cAttributeArray(maxOutBuf, who)
		})
	}
}
