// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

package cryptoki

import (
	"bytes"
	"testing"
	"unsafe"
)

// TestNewPSSParamsRejectsNegativeSalt checks the signed→unsigned guard (M-P7):
// a negative salt length must panic rather than be converted to a huge
// CK_ULONG and handed to the token.
func TestNewPSSParamsRejectsNegativeSalt(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic for negative PSS salt length")
		}
	}()
	NewPSSParams(CKM_SHA256, CKG_MGF1_SHA256, -1)
}

// TestNewPSSParamsAcceptsZeroSalt checks the boundary: a zero salt length is
// valid (PSS with no salt) and must not panic.
func TestNewPSSParamsAcceptsZeroSalt(t *testing.T) {
	p := NewPSSParams(CKM_SHA256, CKG_MGF1_SHA256, 0)
	if p == nil {
		t.Fatal("NewPSSParams(..., 0) returned nil")
	}
}

// TestGCMParamsSizeSane checks the exported struct size matches the OASIS v3.2
// six-field layout: three pointers plus three CK_ULONGs. A different value
// means the vendored header is not the spec struct (P18).
func TestGCMParamsSizeSane(t *testing.T) {
	want := 3*unsafe.Sizeof(uintptr(0)) + 3*ULongSize
	if GCMParamsSize != want {
		t.Fatalf("GCMParamsSize = %d, want %d (3 pointers + 3 CK_ULONG)", GCMParamsSize, want)
	}
}

// TestGCMParamsFreeDefersWhileInUse checks the M-P10 guard: Free called while a
// build() is outstanding must not release the buffers; the release happens when
// the build's cleanup runs.
func TestGCMParamsFreeDefersWhileInUse(t *testing.T) {
	p := NewGCMParams([]byte("0123456789ab"), []byte("aad"), 128)

	_, _, done := p.build() // simulate an in-flight Init

	p.Free() // must defer, not free
	if p.gp == nil {
		t.Fatal("Free released the struct while a build was in flight")
	}
	if !p.freePending {
		t.Fatal("Free did not mark the release as pending")
	}

	done() // build cleanup runs → deferred release happens
	if p.gp != nil {
		t.Fatal("deferred Free did not release the struct after build cleanup")
	}
}

// TestGCMParamsFreeIdempotent checks Free is safe to call repeatedly and after
// the deferred release has already run.
func TestGCMParamsFreeIdempotent(t *testing.T) {
	p := NewGCMParams([]byte("0123456789ab"), nil, 128)
	p.Free()
	p.Free()
	if p.gp != nil {
		t.Fatal("Free left the struct allocated")
	}
}

// TestGCMParamsIgnoresModuleWrittenFields checks that IV and Free use the
// sizes and pointers GCMParams allocated, not the ones in the CK_GCM_PARAMS
// struct, which the module is free to write. A larger ulIvLen or ulAADLen
// would otherwise make IV read, and Free scrub, past the allocations.
func TestGCMParamsIgnoresModuleWrittenFields(t *testing.T) {
	iv := []byte("0123456789ab")
	p := NewGCMParams(iv, []byte("associated data"), 128)
	defer p.Free()

	p.gp.ulIvLen <<= 20
	p.gp.ulAADLen <<= 20
	if got := p.IV(); !bytes.Equal(got, iv) {
		t.Fatalf("IV() with an enlarged ulIvLen = %d bytes, want the %d-byte allocation", len(got), len(iv))
	}

	// A shorter length the module reports is honoured.
	p.gp.ulIvLen = 8
	if got := p.IV(); !bytes.Equal(got, iv[:8]) {
		t.Fatalf("IV() with ulIvLen 8 = %x, want %x", got, iv[:8])
	}

	// A replaced pointer is not followed.
	p.gp.pIv = nil
	if got := p.IV(); !bytes.Equal(got, iv[:8]) {
		t.Fatalf("IV() with pIv cleared = %x, want %x", got, iv[:8])
	}
}

// signAdditionalContextLayout and hashSignAdditionalContextLayout mirror
// CK_SIGN_ADDITIONAL_CONTEXT and CK_HASH_SIGN_ADDITIONAL_CONTEXT on platforms
// where CK_ULONG is as wide as a Go uint.
type signAdditionalContextLayout struct {
	hedgeVariant uint
	pContext     *byte
	ulContextLen uint
}

type hashSignAdditionalContextLayout struct {
	signAdditionalContextLayout
	hash uint
}

func requireULongIsUint(t *testing.T) {
	t.Helper()
	if ULongSize != unsafe.Sizeof(uint(0)) {
		t.Skipf("CK_ULONG is %d bytes, layout mirror assumes %d", ULongSize, unsafe.Sizeof(uint(0)))
	}
}

// checkContext checks the hedge preference and context string in a built
// CK_SIGN_ADDITIONAL_CONTEXT prefix.
func checkContext(t *testing.T, got signAdditionalContextLayout, hedgeVariant uint, context []byte) {
	t.Helper()
	if got.hedgeVariant != hedgeVariant {
		t.Errorf("hedgeVariant = %#x, want %#x", got.hedgeVariant, hedgeVariant)
	}
	if got.ulContextLen != uint(len(context)) {
		t.Fatalf("ulContextLen = %d, want %d", got.ulContextLen, len(context))
	}
	if len(context) == 0 {
		if got.pContext != nil {
			t.Errorf("pContext = %p, want nil for an empty context", got.pContext)
		}
		return
	}
	if got.pContext == nil {
		t.Fatal("pContext is nil for a non-empty context")
	}
	if b := unsafe.Slice(got.pContext, got.ulContextLen); !bytes.Equal(b, context) {
		t.Errorf("pContext = %q, want %q", b, context)
	}
}

func TestNewSignAdditionalContext(t *testing.T) {
	requireULongIsUint(t)
	for _, context := range [][]byte{nil, []byte("context"), bytes.Repeat([]byte{'c'}, maxSignContextLen)} {
		params, err := NewSignAdditionalContext(CKH_DETERMINISTIC_REQUIRED, context)
		if err != nil {
			t.Fatalf("NewSignAdditionalContext(%d-byte context) = %v", len(context), err)
		}
		ptr, size, done := params.build()
		if uintptr(size) != unsafe.Sizeof(signAdditionalContextLayout{}) {
			done()
			t.Fatalf("size = %d, want %d", size, unsafe.Sizeof(signAdditionalContextLayout{}))
		}
		checkContext(t, *(*signAdditionalContextLayout)(ptr), CKH_DETERMINISTIC_REQUIRED, context)
		done()
	}
}

func TestNewHashSignAdditionalContext(t *testing.T) {
	requireULongIsUint(t)
	for _, context := range [][]byte{nil, []byte("context"), bytes.Repeat([]byte{'c'}, maxSignContextLen)} {
		params, err := NewHashSignAdditionalContext(CKH_HEDGE_REQUIRED, CKM_SHA512, context)
		if err != nil {
			t.Fatalf("NewHashSignAdditionalContext(%d-byte context) = %v", len(context), err)
		}
		ptr, size, done := params.build()
		if uintptr(size) != unsafe.Sizeof(hashSignAdditionalContextLayout{}) {
			done()
			t.Fatalf("size = %d, want %d", size, unsafe.Sizeof(hashSignAdditionalContextLayout{}))
		}
		got := *(*hashSignAdditionalContextLayout)(ptr)
		checkContext(t, got.signAdditionalContextLayout, CKH_HEDGE_REQUIRED, context)
		if got.hash != CKM_SHA512 {
			t.Errorf("hash = %#x, want CKM_SHA512 (%#x)", got.hash, uint(CKM_SHA512))
		}
		done()
	}
}

// TestSignAdditionalContextRejectsLongContext checks that a context over the
// 255-byte FIPS 204/205 limit is rejected with an error instead of reaching
// the token.
func TestSignAdditionalContextRejectsLongContext(t *testing.T) {
	long := make([]byte, maxSignContextLen+1)
	signParams, signErr := NewSignAdditionalContext(CKH_HEDGE_PREFERRED, long)
	hashParams, hashErr := NewHashSignAdditionalContext(CKH_HEDGE_PREFERRED, CKM_SHA256, long)
	for _, tc := range []struct {
		name   string
		params MechanismParams
		err    error
	}{
		{"NewSignAdditionalContext", signParams, signErr},
		{"NewHashSignAdditionalContext", hashParams, hashErr},
	} {
		if tc.err == nil {
			t.Errorf("%s accepted a %d-byte context", tc.name, len(long))
		}
		if tc.params != nil {
			t.Errorf("%s returned non-nil params with an error", tc.name)
		}
	}
}

// TestSignAdditionalContextRejectsInvalidFields checks that a hedge variant or
// pre-hash outside the defined values is rejected, including a value that a
// 32-bit CK_ULONG (Windows) would otherwise truncate to a valid one.
func TestSignAdditionalContextRejectsInvalidFields(t *testing.T) {
	shift := 32
	high := uint(1) << shift // 0 where uint is 32 bits; those cases are skipped
	for _, tc := range []struct {
		name         string
		hedgeVariant uint
		hash         uint
		badHedge     bool // NewSignAdditionalContext must reject it too
		needs64      bool
	}{
		{"unknown hedge variant", 3, CKM_SHA256, true, false},
		{"hedge variant over 32 bits", high | CKH_HEDGE_REQUIRED, CKM_SHA256, true, true},
		{"SHA-1 pre-hash", CKH_HEDGE_PREFERRED, CKM_SHA_1, false, false},
		{"SHA-512_224 pre-hash", CKH_HEDGE_PREFERRED, CKM_SHA512_224, false, false},
		{"SHA-512_256 pre-hash", CKH_HEDGE_PREFERRED, CKM_SHA512_256, false, false},
		{"non-digest pre-hash", CKH_HEDGE_PREFERRED, CKM_ML_DSA, false, false},
		{"pre-hash over 32 bits", CKH_HEDGE_PREFERRED, high | CKM_SHA256, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needs64 && high == 0 {
				t.Skip("uint is 32 bits on this platform")
			}
			if tc.badHedge {
				if params, err := NewSignAdditionalContext(tc.hedgeVariant, nil); err == nil || params != nil {
					t.Errorf("NewSignAdditionalContext(%#x) = %v, %v; want nil params and an error", tc.hedgeVariant, params, err)
				}
			}
			if params, err := NewHashSignAdditionalContext(tc.hedgeVariant, tc.hash, nil); err == nil || params != nil {
				t.Errorf("NewHashSignAdditionalContext(%#x, %#x) = %v, %v; want nil params and an error", tc.hedgeVariant, tc.hash, params, err)
			}
		})
	}
}

// TestSignAdditionalContextCopiesContext checks that the built parameter holds
// the context from construction time, not whatever the caller's slice holds
// when the operation starts.
func TestSignAdditionalContextCopiesContext(t *testing.T) {
	requireULongIsUint(t)
	ctx := []byte("original")
	signParams, err := NewSignAdditionalContext(CKH_HEDGE_PREFERRED, ctx)
	if err != nil {
		t.Fatalf("NewSignAdditionalContext: %v", err)
	}
	hashParams, err := NewHashSignAdditionalContext(CKH_HEDGE_PREFERRED, CKM_SHA256, ctx)
	if err != nil {
		t.Fatalf("NewHashSignAdditionalContext: %v", err)
	}
	copy(ctx, "mutated!")

	for name, params := range map[string]MechanismParams{
		"NewSignAdditionalContext":     signParams,
		"NewHashSignAdditionalContext": hashParams,
	} {
		ptr, _, done := params.build()
		got := *(*signAdditionalContextLayout)(ptr)
		if b := unsafe.Slice(got.pContext, got.ulContextLen); !bytes.Equal(b, []byte("original")) {
			t.Errorf("%s: context = %q, want the bytes from construction time", name, b)
		}
		done()
	}
}
