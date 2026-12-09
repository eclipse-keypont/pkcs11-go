// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

package cryptoki

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

import (
	"encoding/binary"
	"fmt"
	"unsafe"
)

// This file holds the cgo marshalling helpers shared by the operation methods:
// copying Go bytes into C heap memory, building the CK_ATTRIBUTE and
// CK_MECHANISM structures Cryptoki expects, and reading results back. Every
// allocation returns a free func the caller must defer.

const (
	maxOutBuf  = 64 << 20 // 64 MiB per output operation
	maxRetries = 8        // maximum CKR_BUFFER_TOO_SMALL retries in outOp
	// maxListLen bounds the number of entries a module may report for a
	// slot/mechanism list before we allocate for it. A malicious or buggy
	// module could otherwise report an enormous count and make us allocate (or
	// index) far beyond anything a real token exposes.
	maxListLen = 1 << 20 // 1,048,576 entries
)

// cBytes copies b into C heap memory and returns the pointer and its length.
// For an empty slice it returns (nil, 0). The caller frees the pointer (free is
// a no-op on nil; use zfree when the bytes are secret).
func cBytes(b []byte) (unsafe.Pointer, C.CK_ULONG) {
	if len(b) == 0 {
		return nil, 0
	}
	return C.CBytes(b), C.CK_ULONG(len(b))
}

// cInput is cBytes for the data a Cryptoki call consumes: a message, a
// ciphertext, a signature, associated data. It never returns NULL. An empty
// slice gets a one-byte allocation, so the module sees a valid pointer with a
// zero length. PKCS #11 does not say that a NULL buffer is acceptable when the
// length is 0, and modules differ: SoftHSM2 rejects it with CKR_ARGUMENTS_BAD,
// which makes a legitimate empty input — the digest of "", AES-GCM over
// associated data only — impossible. The caller frees the pointer as with
// cBytes.
//
// Keep cBytes where NULL means "absent": a mechanism parameter or attribute
// value, and a PIN, where NULL selects the protected authentication path.
func cInput(b []byte) (unsafe.Pointer, C.CK_ULONG) {
	if len(b) == 0 {
		return cMalloc(1), 0
	}
	return C.CBytes(b), C.CK_ULONG(len(b))
}

// zfree scrubs n bytes at p (defeating dead-store elimination) and frees it.
// It is a no-op on a nil pointer. Use it instead of free for any C buffer that
// held secret material: a PIN, plaintext, key bytes, or a sensitive attribute.
func zfree(p unsafe.Pointer, n C.CK_ULONG) {
	if p == nil {
		return
	}
	if n > 0 {
		C.ck_memzero(p, cSize(n))
	}
	C.free(p)
}

// cSize converts a Cryptoki length (CK_ULONG) into the size_t that malloc,
// calloc and ck_memzero take. Under ILP32 (linux/386, linux/arm) the two are
// distinct Go types of the same width, so Go requires the conversion spelled
// out; it goes through ck_size (see shim.h) because the equivalent Go-side
// C.size_t(n) is a no-op under LP64 that golangci-lint's unconvert flags as
// unnecessary. The cast never narrows: CK_ULONG is the platform's unsigned long
// and size_t is never the narrower of the two (equal under ILP32 and LP64,
// wider under Windows' LLP64).
//
// cSize only converts; it does not bound n. Every caller bounds the length it
// allocates for first (maxOutBuf, or an allocation capacity it recorded), so a
// bogus module-reported value cannot drive an oversized allocation.
func cSize(n C.CK_ULONG) C.size_t {
	return C.ck_size(n)
}

// cMalloc allocates n bytes of C heap memory and panics if the allocation
// fails. A NULL return from C.malloc would otherwise be dereferenced by the
// caller; allocation failure here means the process is out of memory, which is
// unrecoverable, so a panic is the honest response. Use it for the internal
// marshalling helpers that have no error channel; functions that return an
// error should check C.malloc themselves and report it.
func cMalloc(n C.size_t) unsafe.Pointer {
	p := C.malloc(n)
	if p == nil {
		panic("cryptoki: C.malloc failed (out of memory)")
	}
	return p
}

// ckULong encodes v as the platform's native CK_ULONG bytes. The width of
// CK_ULONG differs by platform (8 bytes on most Unix, 4 on Windows), so this
// must go through the C type rather than assuming a fixed size. It panics if v
// does not fit the platform's CK_ULONG (e.g. a value >= 2^32 on Windows),
// turning silent truncation into a visible programming error.
func ckULong(v uint) []byte {
	cv := C.CK_ULONG(v)
	if uint(cv) != v {
		panic("cryptoki: value overflows CK_ULONG on this platform")
	}
	return C.GoBytes(unsafe.Pointer(&cv), C.int(unsafe.Sizeof(cv)))
}

// ULongSize is the width in bytes of a CK_ULONG on this platform: 8 under LP64
// (Linux, macOS), 4 under Windows' LLP64 model and on 32-bit targets. A Go uint
// is 64 bits everywhere, so the two are not interchangeable — code that decodes
// an attribute value by reinterpreting its address as a *uint reads past the
// end of the value on Windows and gets garbage in the high half.
const ULongSize = C.sizeof_CK_ULONG

// ULongToBytes encodes v as exactly one CK_ULONG in the platform's native byte
// order, for use as a raw mechanism parameter (CK_MAC_GENERAL_PARAMS, say) or
// an attribute value built by hand. NewAttribute already applies this to int
// and uint values, so a template does not need it.
//
// It panics if v does not fit the platform's CK_ULONG: a truncated parameter is
// a programming error that the token has no way to report back.
func ULongToBytes(v uint) []byte {
	return ckULong(v)
}

// BytesToULong decodes a CK_ULONG returned by a Cryptoki call — typically an
// attribute value from GetAttributeValue, where Cryptoki hands back raw bytes
// whose width is the token's, not Go's.
//
// Tokens are not always exact about that width, so a value shorter than a
// CK_ULONG is zero-extended (SoftHSM returns a 4-byte CKA_PARAMETER_SET, for
// instance) and anything beyond the first CK_ULONG is ignored. An empty or nil
// slice decodes to 0, matching Cryptoki's "attribute absent" convention.
func BytesToULong(b []byte) uint {
	var buf [ULongSize]byte
	copy(buf[:], b)

	if ULongSize < 8 {
		return uint(binary.NativeEndian.Uint32(buf[:]))
	}
	return uint(binary.NativeEndian.Uint64(buf[:]))
}

// ckBBool encodes a Cryptoki CK_BBOOL (one byte: CK_TRUE or CK_FALSE).
func ckBBool(b bool) []byte {
	if b {
		return []byte{1}
	}
	return []byte{0}
}

// cMechanism builds a CK_MECHANISM from m and returns a pointer plus a free
// func. A nil m yields a nil pointer (for calls that take no mechanism).
//
// It is the point every operation passes a Mechanism to the module, so it
// enforces the installed mechanism policy (see checkMechanismUse) and returns
// the policy's error without allocating anything.
//
// A structured parameter (m.params) is marshalled into C memory by its build
// method, which also owns the cleanup of any nested pointers; otherwise the raw
// Parameter bytes are copied. Either way the returned free releases everything.
func cMechanism(m *Mechanism) (C.CK_MECHANISM_PTR, func(), error) {
	if m == nil {
		return nil, func() {}, nil
	}
	if err := checkMechanismUse(m); err != nil {
		return nil, nil, err
	}
	mech := (*C.CK_MECHANISM)(cMalloc(C.size_t(unsafe.Sizeof(C.CK_MECHANISM{}))))
	mech.mechanism = C.CK_MECHANISM_TYPE(m.Mechanism)

	if m.params != nil {
		ptr, plen, freeParam := m.params.build()
		mech.pParameter = C.CK_VOID_PTR(ptr)
		mech.ulParameterLen = plen
		return mech, func() {
			freeParam()
			C.free(unsafe.Pointer(mech))
		}, nil
	}

	param, plen := cBytes(m.Parameter)
	mech.pParameter = C.CK_VOID_PTR(param)
	mech.ulParameterLen = plen
	return mech, func() {
		// A mechanism parameter may carry sensitive values (e.g. an IV); scrub it.
		zfree(param, plen)
		C.free(unsafe.Pointer(mech))
	}, nil
}

// cAttributes builds a C array of CK_ATTRIBUTE from a Go template and returns
// the pointer, the element count, and a free func. An empty template yields a
// nil pointer with count 0. The free func scrubs every value buffer before
// releasing it, because a template can carry key material (e.g. CKA_VALUE on
// C_CreateObject / C_UnwrapKey). It refuses what checkTemplate refuses.
func cAttributes(tmpl []*Attribute) (C.CK_ATTRIBUTE_PTR, C.CK_ULONG, func(), error) {
	n := len(tmpl)
	if n == 0 {
		return nil, 0, func() {}, nil
	}
	if err := checkTemplate(tmpl); err != nil {
		return nil, 0, nil, err
	}
	// cAttributeArray guards n * sizeof(CK_ATTRIBUTE) against overflow: on a
	// 32-bit target a large n would wrap the multiplication and make the
	// unsafe.Slice below describe more elements than were allocated.
	arr := cAttributeArray(n, "cAttributes")
	list := unsafe.Slice(arr, n)
	type buf struct {
		p unsafe.Pointer
		n C.CK_ULONG
	}
	values := make([]buf, 0, n)
	for i, a := range tmpl {
		list[i]._type = C.CK_ATTRIBUTE_TYPE(a.Type)
		p, l := cBytes(a.Value)
		if p != nil {
			values = append(values, buf{p, l})
		}
		list[i].pValue = C.CK_VOID_PTR(p)
		list[i].ulValueLen = l
	}
	return arr, C.CK_ULONG(n), func() {
		for _, b := range values {
			zfree(b.p, b.n)
		}
		C.free(unsafe.Pointer(arr))
	}, nil
}

// checkTemplate refuses what cAttributes cannot hand to a module: a nil entry,
// and an attribute whose value is itself a template (see isTemplateAttribute).
// Such a value is an array of CK_ATTRIBUTE, each holding a pointer, while
// cAttributes copies a value as flat bytes: a module would follow whatever
// pointers those bytes spell.
func checkTemplate(tmpl []*Attribute) error {
	for i, a := range tmpl {
		if a == nil {
			return fmt.Errorf("cryptoki: template entry %d is nil", i)
		}
		if isTemplateAttribute(a.Type) {
			return fmt.Errorf("cryptoki: %s holds a nested template, which is not supported", AttributeName(a.Type))
		}
	}
	return nil
}

// cAttributesFits reports whether n elements of elemSize bytes each fit within
// maxOutBuf without overflowing the size computation. It is the pure predicate
// behind cAttributes' overflow guard, split out so it can be tested without
// allocating a template large enough to trip it.
func cAttributesFits(n int, elemSize uintptr) bool {
	if n < 0 || elemSize == 0 {
		return false
	}
	return uint64(n) <= uint64(maxOutBuf)/uint64(elemSize)
}

// cAttributeArray allocates a C array of n CK_ATTRIBUTE structures and returns
// its pointer; the caller must C.free it. It is the one place the array's size
// is computed, and it guards that computation against overflow: n *
// sizeof(CK_ATTRIBUTE) must fit, or on a 32-bit target the multiplication wraps
// and the unsafe.Slice the caller builds over the result describes more
// elements than were allocated. who names the caller for the panic message.
//
// Both callers pass a caller-supplied count — a template, or the attribute list
// GetAttributeValue fills in — so an absurd n is a programming error rather
// than a runtime condition, and a panic is the honest response. Take the count
// rather than a slice so the guard can be tested with a count no allocation
// could reach; see cAttributesFits.
//
// An empty array is a nil pointer, as cAttributes returns for an empty template.
// That is also what keeps a zero count from reaching cMalloc: C.malloc(0) may
// return NULL, which cMalloc panics on, and both callers guard n == 0 today but
// this is the one place the array is sized, so it does not rely on them.
func cAttributeArray(n int, who string) *C.CK_ATTRIBUTE {
	if n == 0 {
		return nil
	}
	elem := unsafe.Sizeof(C.CK_ATTRIBUTE{})
	if !cAttributesFits(n, elem) {
		panic(fmt.Sprintf("cryptoki: %s: template too large (%d attributes)", who, n))
	}
	return (*C.CK_ATTRIBUTE)(cMalloc(C.size_t(n) * C.size_t(elem)))
}

// outOp runs a Cryptoki call that writes a variable-length byte result using
// the standard two-pass length convention: call once with a NULL buffer to
// learn the size, allocate, then call again. call receives the output buffer
// (nil on the sizing pass) and a pointer to the length.
//
// If the data pass reports CKR_BUFFER_TOO_SMALL — which a module is permitted
// to do when the precise size only becomes known on the second call — the
// length out-parameter has been updated to the required size, so we reallocate
// and retry rather than failing the operation. The result buffer is scrubbed
// before being freed, since for Decrypt/DecryptFinal it holds plaintext.
// Retries are bounded by maxRetries and the buffer size by maxOutBuf.
//
// A successful sizing pass and a CKR_BUFFER_TOO_SMALL leave the operation
// active on the token. When outOp gives up after either — the size is over
// maxOutBuf, or the retries ran out — it ends the operation with end, so the
// session is not left holding it (see abandon). end is nil for a call that
// runs no operation.
func outOp(end opEnder, call func(out C.CK_BYTE_PTR, outLen *C.CK_ULONG) C.CK_RV) ([]byte, error) {
	var n C.CK_ULONG
	if err := toError(uint(call(nil, &n))); err != nil {
		return nil, err
	}
	for retries := 0; retries < maxRetries; retries++ {
		if uint64(n) > maxOutBuf {
			return nil, abandon(end, outputTooLarge(n))
		}
		// The NULL-output call above is a sizing pass, not necessarily
		// execution or finalization of the cryptographic operation. When it
		// reports zero bytes we must still run the data pass: for
		// Decrypt/DecryptFinal an AEAD provider may report zero plaintext
		// bytes for tag-only ciphertext while deferring tag verification until
		// the data pass, so returning success here would bypass authentication
		// and could leave the token's operation active. Allocate at least one
		// byte to obtain a non-NULL output pointer, advertise a zero-length
		// output capacity, and check the operation's return status before
		// returning an empty result.
		want := n
		allocCap := n
		if allocCap == 0 {
			allocCap = 1
		}
		// allocCap is the allocation size. Save it before the callback, which
		// receives &n and may overwrite it: on a non-CKR_BUFFER_TOO_SMALL error
		// the returned length need not be valid allocation metadata, and using
		// it for cleanup could write past the allocation. Always scrub and free
		// using allocCap, and require a successful returned length to fit both
		// allocCap and maxOutBuf before copying it out.
		buf := cMalloc(cSize(allocCap))
		// Advertise the real output capacity (zero when sizing reported none)
		// so the provider does not write past the allocation.
		n = want
		rv := uint(call((C.CK_BYTE_PTR)(buf), &n))
		if rv == CKR_BUFFER_TOO_SMALL {
			// n now holds the larger required size; scrub the old allocation
			// using its saved capacity before freeing it, then reallocate.
			zfree(buf, allocCap)
			if uint64(n) > maxOutBuf {
				return nil, abandon(end, outputTooLarge(n))
			}
			continue
		}
		if err := toError(rv); err != nil {
			zfree(buf, allocCap)
			return nil, err
		}
		// A successful call must not report more than the capacity we
		// advertised; otherwise C.GoBytes would read past the buffer, or, when
		// the sizing pass reported zero, return the uninitialised byte behind
		// the one-byte allocation.
		if n > want {
			zfree(buf, allocCap)
			return nil, fmt.Errorf("cryptoki: output size %d exceeds the %d-byte buffer", uint64(n), uint64(want))
		}
		if n == 0 {
			zfree(buf, allocCap)
			return []byte{}, nil
		}
		out := C.GoBytes(buf, C.int(n))
		zfree(buf, allocCap)
		return out, nil
	}
	return nil, abandon(end, fmt.Errorf("cryptoki: outOp: CKR_BUFFER_TOO_SMALL after %d retries", maxRetries))
}

// outputTooLarge is the error for a module-reported output size over maxOutBuf.
func outputTooLarge(n C.CK_ULONG) error {
	return fmt.Errorf("%w: %d bytes, limit %d", ErrOutputTooLarge, uint64(n), uint64(maxOutBuf))
}

// opEnder ends the token operation an outOp call leaves active when it gives
// up part-way. It is nil for a call that runs no operation (C_WrapKey,
// C_GetOperationState).
type opEnder func() error

// endOp returns the opEnder for the operations flags names on session sh. It
// asks C_SessionCancel first and, if that fails, calls each operation's
// C_*Init with a NULL mechanism, which v3.0 defines as ending the operation.
// Both are v3 behaviour, so a module without a v3.2 interface is not asked at
// all: a v2 module is not required to expect a NULL mechanism.
func endOp(m *C.ckModule, sh SessionHandle, flags uint) opEnder {
	h := C.CK_SESSION_HANDLE(sh)
	return func() error {
		if C.ck_has_v32(m) == 0 {
			return Error(CKR_FUNCTION_NOT_SUPPORTED)
		}
		err := toError(uint(C.ck_session_cancel(m, h, C.CK_FLAGS(flags))))
		if err == nil {
			return nil
		}
		inits := [...]struct {
			flag uint
			init func() C.CK_RV
		}{
			{CKF_ENCRYPT, func() C.CK_RV { return C.ck_encrypt_init(m, h, nil, 0) }},
			{CKF_DECRYPT, func() C.CK_RV { return C.ck_decrypt_init(m, h, nil, 0) }},
			{CKF_DIGEST, func() C.CK_RV { return C.ck_digest_init(m, h, nil) }},
			{CKF_SIGN, func() C.CK_RV { return C.ck_sign_init(m, h, nil, 0) }},
			{CKF_VERIFY, func() C.CK_RV { return C.ck_verify_init(m, h, nil, 0) }},
		}
		for _, op := range inits {
			if flags&op.flag != 0 && toError(uint(op.init())) != nil {
				return err
			}
		}
		return nil
	}
}

// abandon ends the operation outOp is giving up on and returns err. When the
// operation could not be ended, the error also wraps ErrOperationActive, so
// the caller knows the session still carries it.
func abandon(end opEnder, err error) error {
	if end == nil {
		return err
	}
	if endErr := end(); endErr != nil {
		return fmt.Errorf("%w; %w (%w)", err, ErrOperationActive, endErr)
	}
	return err
}
