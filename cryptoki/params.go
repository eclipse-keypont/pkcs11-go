// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

package cryptoki

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

import (
	"bytes"
	"fmt"
	"sync"
	"unsafe"
)

// MechanismParams is a structured mechanism parameter whose CK_*_PARAMS C
// struct contains pointers and therefore cannot be expressed as a flat byte
// slice. Build one with the New*Params constructors and pass it to
// NewMechanismWithParams.
//
// The interface is sealed (build is unexported): only this package provides
// implementations. build allocates the parameter, and any buffers it points
// at, in C memory and returns a free that releases all of them. It is called
// once per operation by cMechanism, so callers never manage the C memory.
type MechanismParams interface {
	build() (ptr unsafe.Pointer, length C.CK_ULONG, free func())
}

// ── AES-GCM (CK_GCM_PARAMS) ──────────────────────────────────────────────────

// GCMParams holds the CK_GCM_PARAMS block for an AES-GCM operation. Unlike the
// other MechanismParams implementations whose C memory is freed after the Init
// call, GCMParams keeps the C struct alive until Free is called explicitly. This
// is required for HSMs that write a token-generated IV back into pIv during
// C_Encrypt (UseGCMIVFromHSM / CloudHSM behaviour). Call IV after Encrypt to
// retrieve the written-back value; call Free once the operation is complete.
//
// The caller owns that lifetime. Free guards only the C_EncryptInit or
// C_DecryptInit call itself (see Free); it cannot tell whether the module still
// holds the block for the C_Encrypt or C_Decrypt that follows. Calling Free
// between Init and the end of the operation hands the module freed memory.
//
// Vendor compatibility (P18): the OASIS v3.2 CK_GCM_PARAMS has six fields
// (pIv, ulIvLen, ulIvBits, pAAD, ulAADLen, ulTagBits) and is 48 bytes on LP64
// (three pointers plus three CK_ULONGs, all 8 bytes). Some older vendor headers
// omit ulIvBits and define a five-field struct; passing this struct to such a
// module misaligns pAAD/ulAADLen. This binding always uses the spec struct from
// the vendored OASIS header. A module built against a non-conforming header is
// not supported; GCMParamsSize is exported so callers can assert the layout
// they are compiling against.
type GCMParams struct {
	mu  sync.Mutex
	gp  *C.CK_GCM_PARAMS
	iv  unsafe.Pointer
	aad unsafe.Pointer
	// ivLen and aadLen are the sizes of the iv and aad allocations. The module
	// can write to gp, so IV and Free never take a pointer or a length from it.
	ivLen  C.CK_ULONG
	aadLen C.CK_ULONG
	// inUse counts outstanding build() calls whose returned free has not yet
	// run. Free defers the actual release while inUse > 0 so it cannot free the
	// AAD/IV buffers out from under an in-flight Init (M-P10).
	inUse       int
	freePending bool
}

// GCMParamsSize is the size in bytes of the CK_GCM_PARAMS struct this binding
// passes to the module: 48 on LP64 (Linux/macOS), 36 on LLP64 (Windows 64-bit),
// 24 on 32-bit targets. It is exported so a caller can detect a vendor header
// whose layout differs.
const GCMParamsSize = C.sizeof_CK_GCM_PARAMS

// NewGCMParams returns the parameters for AES-GCM (CKM_AES_GCM): the IV/nonce,
// optional additional authenticated data, and the authentication tag length in
// bits (commonly 128). Pass a nil iv when the HSM generates the nonce itself
// (UseGCMIVFromHSM); the allocated pIv buffer will receive the token-written
// value and can be read back via IV after C_Encrypt returns.
//
// tagBits must be a byte-aligned length in (0, 128]. A zero or out-of-range tag
// length is rejected with a panic: some modules would otherwise accept it and
// produce effectively unauthenticated ciphertext, which is a silent security
// failure rather than a recoverable runtime error.
func NewGCMParams(iv, aad []byte, tagBits int) *GCMParams {
	if tagBits <= 0 || tagBits > 128 || tagBits%8 != 0 {
		panic(fmt.Sprintf("cryptoki: NewGCMParams: tagBits must be byte-aligned in (0,128], got %d", tagBits))
	}
	gp := (*C.CK_GCM_PARAMS)(cMalloc(C.size_t(unsafe.Sizeof(C.CK_GCM_PARAMS{}))))
	ivPtr, ivLen := cBytes(iv)
	aadPtr, aadLen := cBytes(aad)
	gp.pIv = (C.CK_BYTE_PTR)(ivPtr)
	gp.ulIvLen = ivLen
	gp.ulIvBits = C.CK_ULONG(len(iv) * 8)
	gp.pAAD = (C.CK_BYTE_PTR)(aadPtr)
	gp.ulAADLen = aadLen
	gp.ulTagBits = C.CK_ULONG(tagBits)
	return &GCMParams{gp: gp, iv: ivPtr, aad: aadPtr, ivLen: ivLen, aadLen: aadLen}
}

// NewGCMParamsHSMIV returns GCM parameters for operations where the HSM
// generates the IV itself (UseGCMIVFromHSM / CloudHSM behaviour). A zeroed
// pIv buffer of ivLen bytes is pre-allocated so the token has somewhere to
// write the nonce back. ivLen must be positive (AES-GCM typically uses 12).
// Call IV after C_Encrypt to retrieve the written-back value; call Free once
// the operation is complete.
func NewGCMParamsHSMIV(ivLen int, aad []byte, tagBits int) *GCMParams {
	if tagBits <= 0 || tagBits > 128 || tagBits%8 != 0 {
		panic(fmt.Sprintf("cryptoki: NewGCMParamsHSMIV: tagBits must be byte-aligned in (0,128], got %d", tagBits))
	}
	if ivLen <= 0 {
		panic(fmt.Sprintf("cryptoki: NewGCMParamsHSMIV: ivLen must be positive, got %d", ivLen))
	}
	gp := (*C.CK_GCM_PARAMS)(cMalloc(C.size_t(unsafe.Sizeof(C.CK_GCM_PARAMS{}))))
	ivPtr := cMalloc(C.size_t(ivLen))
	C.ck_memzero(ivPtr, C.size_t(ivLen))
	aadPtr, aadLen := cBytes(aad)
	gp.pIv = (C.CK_BYTE_PTR)(ivPtr)
	gp.ulIvLen = C.CK_ULONG(ivLen)
	gp.ulIvBits = C.CK_ULONG(ivLen * 8)
	gp.pAAD = (C.CK_BYTE_PTR)(aadPtr)
	gp.ulAADLen = aadLen
	gp.ulTagBits = C.CK_ULONG(tagBits)
	return &GCMParams{gp: gp, iv: ivPtr, aad: aadPtr, ivLen: C.CK_ULONG(ivLen), aadLen: aadLen}
}

// build implements MechanismParams. The returned free func only marks the
// build as finished; call Free explicitly once the full operation (Init +
// Encrypt/Decrypt) is done. Panics if called after Free.
func (p *GCMParams) build() (unsafe.Pointer, C.CK_ULONG, func()) {
	p.mu.Lock()
	if p.gp == nil {
		p.mu.Unlock()
		panic("cryptoki: GCMParams.build called after Free")
	}
	p.inUse++
	p.mu.Unlock()
	return unsafe.Pointer(p.gp), C.CK_ULONG(unsafe.Sizeof(C.CK_GCM_PARAMS{})), func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.inUse--
		if p.inUse == 0 && p.freePending {
			p.freeLocked()
		}
	}
}

// IV reads the IV currently stored in the pIv buffer. After C_Encrypt on an
// HSM that generates its own nonce, this returns the token-written value. It
// reads the buffer this GCMParams allocated, never further: when the module
// has reported a shorter ulIvLen, only that many bytes are returned, and a
// longer one, or a replaced pIv, is ignored.
func (p *GCMParams) IV() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gp == nil || p.iv == nil {
		return nil
	}
	n := min(p.gp.ulIvLen, p.ivLen)
	if n == 0 {
		return nil
	}
	return C.GoBytes(p.iv, C.int(n))
}

// Free releases the C memory. Safe to call more than once. Must be called
// after C_Encrypt or C_Decrypt (and any IV read-back via IV) is complete.
//
// If a build() is still outstanding (an Init call in flight), Free defers the
// release until that build's cleanup runs, so it cannot free the AAD/IV buffers
// while the Init call is still reading them (M-P10). That is the only window
// it covers: once Init has returned, Free releases the memory at once, even if
// the operation has not finished.
func (p *GCMParams) Free() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gp == nil {
		return
	}
	if p.inUse > 0 {
		p.freePending = true
		return
	}
	p.freeLocked()
}

// freeLocked releases the C memory. The caller must hold p.mu.
func (p *GCMParams) freeLocked() {
	if p.gp == nil {
		return
	}
	zfree(p.iv, p.ivLen)
	p.iv = nil
	zfree(p.aad, p.aadLen)
	p.aad = nil
	C.free(unsafe.Pointer(p.gp))
	p.gp = nil
	p.freePending = false
}

// ── RSA-OAEP (CK_RSA_PKCS_OAEP_PARAMS) ───────────────────────────────────────

type oaepParams struct {
	hashAlg    uint
	mgf        uint
	source     uint
	sourceData []byte
}

// NewOAEPParams returns the parameters for RSA-OAEP (CKM_RSA_PKCS_OAEP):
// the hash mechanism (e.g. CKM_SHA256), the MGF (e.g. CKG_MGF1_SHA256), the
// source type (CKZ_DATA_SPECIFIED, or 0 with nil sourceData for none) and any
// label/source bytes.
func NewOAEPParams(hashAlg, mgf, source uint, sourceData []byte) MechanismParams {
	return &oaepParams{hashAlg: hashAlg, mgf: mgf, source: source, sourceData: sourceData}
}

// hashMechanisms reports the digests OAEP runs on, for the mechanism policy.
func (p *oaepParams) hashMechanisms() []uint {
	return withMGFHash([]uint{p.hashAlg}, p.mgf)
}

func (p *oaepParams) build() (unsafe.Pointer, C.CK_ULONG, func()) {
	op := (*C.CK_RSA_PKCS_OAEP_PARAMS)(cMalloc(C.size_t(unsafe.Sizeof(C.CK_RSA_PKCS_OAEP_PARAMS{}))))
	src, srcLen := cBytes(p.sourceData)
	op.hashAlg = C.CK_MECHANISM_TYPE(p.hashAlg)
	op.mgf = C.CK_RSA_PKCS_MGF_TYPE(p.mgf)
	op.source = C.CK_RSA_PKCS_OAEP_SOURCE_TYPE(p.source)
	op.pSourceData = C.CK_VOID_PTR(src)
	op.ulSourceDataLen = srcLen
	return unsafe.Pointer(op), C.CK_ULONG(unsafe.Sizeof(C.CK_RSA_PKCS_OAEP_PARAMS{})), func() {
		free(src)
		C.free(unsafe.Pointer(op))
	}
}

// ── RSA-PSS (CK_RSA_PKCS_PSS_PARAMS) ─────────────────────────────────────────

type pssParams struct {
	hashAlg uint
	mgf     uint
	saltLen int
}

// NewPSSParams returns the parameters for RSA-PSS signatures (e.g.
// CKM_SHA256_RSA_PKCS_PSS): the hash mechanism, the MGF, and the salt length in
// bytes. The underlying C struct has no pointers, but a typed constructor keeps
// usage consistent with the other parameter kinds.
func NewPSSParams(hashAlg, mgf uint, saltLen int) MechanismParams {
	if saltLen < 0 {
		// CK_RSA_PKCS_PSS_PARAMS.sLen is a CK_ULONG; a negative int would be
		// converted to a huge unsigned value and handed to the token (M-P7).
		panic(fmt.Sprintf("cryptoki: NewPSSParams: saltLen must be non-negative, got %d", saltLen))
	}
	return &pssParams{hashAlg: hashAlg, mgf: mgf, saltLen: saltLen}
}

// hashMechanisms reports the digests PSS runs on, for the mechanism policy.
func (p *pssParams) hashMechanisms() []uint {
	return withMGFHash([]uint{p.hashAlg}, p.mgf)
}

// withMGFHash appends the digest behind mgf to hashes, when it has one.
func withMGFHash(hashes []uint, mgf uint) []uint {
	if h, ok := mgfHash[mgf]; ok {
		hashes = append(hashes, h)
	}
	return hashes
}

func (p *pssParams) build() (unsafe.Pointer, C.CK_ULONG, func()) {
	pp := (*C.CK_RSA_PKCS_PSS_PARAMS)(cMalloc(C.size_t(unsafe.Sizeof(C.CK_RSA_PKCS_PSS_PARAMS{}))))
	pp.hashAlg = C.CK_MECHANISM_TYPE(p.hashAlg)
	pp.mgf = C.CK_RSA_PKCS_MGF_TYPE(p.mgf)
	pp.sLen = C.CK_ULONG(p.saltLen)
	return unsafe.Pointer(pp), C.CK_ULONG(unsafe.Sizeof(C.CK_RSA_PKCS_PSS_PARAMS{})), func() {
		C.free(unsafe.Pointer(pp))
	}
}

// ── ECDH1 derive (CK_ECDH1_DERIVE_PARAMS) ────────────────────────────────────

type ecdh1Params struct {
	kdf        uint
	sharedData []byte
	publicData []byte
}

// NewECDH1DeriveParams returns the parameters for ECDH1 key derivation
// (CKM_ECDH1_DERIVE): the key-derivation function (e.g. CKD_NULL), optional
// shared data, and the other party's public EC point (publicData).
func NewECDH1DeriveParams(kdf uint, sharedData, publicData []byte) MechanismParams {
	return &ecdh1Params{kdf: kdf, sharedData: sharedData, publicData: publicData}
}

// hashMechanisms reports the digest the ECDH1 KDF runs on, for the mechanism
// policy. CKD_NULL has none.
func (p *ecdh1Params) hashMechanisms() []uint {
	if h, ok := kdfHash[p.kdf]; ok {
		return []uint{h}
	}
	return nil
}

func (p *ecdh1Params) build() (unsafe.Pointer, C.CK_ULONG, func()) {
	ep := (*C.CK_ECDH1_DERIVE_PARAMS)(cMalloc(C.size_t(unsafe.Sizeof(C.CK_ECDH1_DERIVE_PARAMS{}))))
	shared, sharedLen := cBytes(p.sharedData)
	public, publicLen := cBytes(p.publicData)
	ep.kdf = C.CK_EC_KDF_TYPE(p.kdf)
	ep.pSharedData = (C.CK_BYTE_PTR)(shared)
	ep.ulSharedDataLen = sharedLen
	ep.pPublicData = (C.CK_BYTE_PTR)(public)
	ep.ulPublicDataLen = publicLen
	return unsafe.Pointer(ep), C.CK_ULONG(unsafe.Sizeof(C.CK_ECDH1_DERIVE_PARAMS{})), func() {
		zfree(shared, sharedLen)
		free(public)
		C.free(unsafe.Pointer(ep))
	}
}

// ── PQC context and hedge preferences (CK_SIGN_ADDITIONAL_CONTEXT) ───────────

// maxSignContextLen is the longest context string ML-DSA (FIPS 204) and
// SLH-DSA (FIPS 205) accept.
const maxSignContextLen = 255

// checkSignContext validates the fields shared by CK_SIGN_ADDITIONAL_CONTEXT
// and CK_HASH_SIGN_ADDITIONAL_CONTEXT. Accepting only the three defined hedge
// variants also means the value always fits the platform's CK_ULONG, so it
// cannot be truncated on its way to the module (CK_ULONG is 32 bits on
// Windows).
func checkSignContext(fn string, hedgeVariant uint, context []byte) error {
	switch hedgeVariant {
	case CKH_HEDGE_PREFERRED, CKH_HEDGE_REQUIRED, CKH_DETERMINISTIC_REQUIRED:
	default:
		return fmt.Errorf("cryptoki: %s: unknown hedge variant %#x", fn, hedgeVariant)
	}
	if len(context) > maxSignContextLen {
		return fmt.Errorf("cryptoki: %s: context must be at most %d bytes, got %d", fn, maxSignContextLen, len(context))
	}
	return nil
}

// hashSignDigests are the digests the generic CKM_HASH_ML_DSA and
// CKM_HASH_SLH_DSA accept as a pre-hash: those that PKCS #11 v3.2 names for the
// fixed mechanisms (Table 284) and that have a digest mechanism. The v3.2 text
// itself does not restrict the hash field, so this list is a deliberate choice.
// SHA-512/224 and SHA-512/256 are left out on purpose: FIPS 204 allows them,
// but no PKCS #11 v3.2 HashML-DSA or HashSLH-DSA mechanism names them. SHAKE128
// and SHAKE256 have no digest mechanism in v3.2. The v3.3 drafts allocate
// CKM_SHAKE_128 and CKM_SHAKE_256; revisit this list when the headers move to
// v3.3.
var hashSignDigests = map[uint]bool{
	CKM_SHA224:   true,
	CKM_SHA256:   true,
	CKM_SHA384:   true,
	CKM_SHA512:   true,
	CKM_SHA3_224: true,
	CKM_SHA3_256: true,
	CKM_SHA3_384: true,
	CKM_SHA3_512: true,
}

type signAdditionalContext struct {
	hedgeVariant uint
	pContext     []byte
}

// NewSignAdditionalContext returns the parameters for the signature mechanisms
// whose parameter is a CK_SIGN_ADDITIONAL_CONTEXT: CKM_ML_DSA, CKM_SLH_DSA, and
// every fixed pre-hash variant CKM_HASH_ML_DSA_<HASH> and
// CKM_HASH_SLH_DSA_<HASH>. It is NOT the parameter for the generic
// CKM_HASH_ML_DSA / CKM_HASH_SLH_DSA, which take a
// CK_HASH_SIGN_ADDITIONAL_CONTEXT (NewHashSignAdditionalContext): a module
// rejects a parameter whose length is not the struct its mechanism expects,
// SoftHSM with CKR_MECHANISM_PARAM_INVALID.
//
// hedgeVariant is one of:
//
//   - CKH_HEDGE_PREFERRED: sign with a fresh random nonce where the module
//     supports it, and fall back to deterministic signing where it does not.
//     The fallback drops the FIPS 204/205 hedging that mitigates side-channel
//     and fault-injection attacks on the signing key.
//   - CKH_HEDGE_REQUIRED: refuse to sign rather than fall back. Use this when
//     the mitigation is a requirement.
//   - CKH_DETERMINISTIC_REQUIRED: deterministic signatures, byte-identical for
//     identical inputs.
//
// Any other hedgeVariant is rejected with an error and nil params.
//
// context is bound into the signature and must match on verification; it may be
// empty and is at most 255 bytes (FIPS 204, FIPS 205). A longer context is
// rejected with an error and nil params, which must not be passed on: a
// Mechanism built with nil params signs with no context at all. The bytes are
// copied, so the caller may reuse or wipe its slice afterwards.
func NewSignAdditionalContext(hedgeVariant uint, context []byte) (MechanismParams, error) {
	if err := checkSignContext("NewSignAdditionalContext", hedgeVariant, context); err != nil {
		return nil, err
	}
	return &signAdditionalContext{
		hedgeVariant: hedgeVariant,
		pContext:     bytes.Clone(context),
	}, nil
}

func (p *signAdditionalContext) build() (unsafe.Pointer, C.CK_ULONG, func()) {
	pp := (*C.CK_SIGN_ADDITIONAL_CONTEXT)(cMalloc(C.size_t(unsafe.Sizeof(C.CK_SIGN_ADDITIONAL_CONTEXT{}))))
	context, contextLen := cBytes(p.pContext)
	pp.hedgeVariant = C.CK_HEDGE_TYPE(p.hedgeVariant)
	pp.pContext = C.CK_BYTE_PTR(context)
	pp.ulContextLen = contextLen
	return unsafe.Pointer(pp), C.CK_ULONG(unsafe.Sizeof(C.CK_SIGN_ADDITIONAL_CONTEXT{})), func() {
		zfree(context, contextLen)
		C.free(unsafe.Pointer(pp))
	}
}

// ── PQC context and hedge preferences (CK_HASH_SIGN_ADDITIONAL_CONTEXT) ──────

type hashSignAdditionalContext struct {
	hedgeVariant uint
	pContext     []byte
	hash         uint
}

// NewHashSignAdditionalContext returns the parameters for the two generic
// pre-hash mechanisms, CKM_HASH_ML_DSA and CKM_HASH_SLH_DSA. The fixed pre-hash
// variants (CKM_HASH_ML_DSA_SHA256, CKM_HASH_SLH_DSA_SHA3_512, ...) take a
// CK_SIGN_ADDITIONAL_CONTEXT instead (NewSignAdditionalContext).
//
// hash is the digest the caller applied to the message, and it is bound into
// the signature along with its FIPS 204/205 AlgorithmIdentifier: the message
// passed to Sign and Verify must be exactly the output of that digest, at its
// full length (64 bytes for SHA-512 and SHA3-512, 32 for SHA-256 and SHA3-256,
// ...).
// Naming a different hash than the one that produced the bytes yields a
// signature over data the verifier will not reconstruct; some modules detect a
// wrong-length input and others do not.
//
// hash must be one of the digests PKCS #11 v3.2 names for the fixed pre-hash
// mechanisms (Table 284): CKM_SHA224, CKM_SHA256, CKM_SHA384, CKM_SHA512, or
// CKM_SHA3_224 through CKM_SHA3_512. Any other value is rejected with an error
// and nil params, including SHA-512/224 and SHA-512/256, which FIPS 204 allows
// but PKCS #11 v3.2 does not name for HashML-DSA or HashSLH-DSA. No HashML-DSA
// or HashSLH-DSA mechanism offers SHA-1, and SHAKE pre-hashing has fixed
// mechanisms of its own (CKM_HASH_ML_DSA_SHAKE128 and _SHAKE256, and their
// SLH-DSA equivalents).
//
// hedgeVariant and context are as for NewSignAdditionalContext, including the
// errors returned for an unknown hedge variant or a context over 255 bytes.
func NewHashSignAdditionalContext(hedgeVariant uint, hash uint, context []byte) (MechanismParams, error) {
	if err := checkSignContext("NewHashSignAdditionalContext", hedgeVariant, context); err != nil {
		return nil, err
	}
	if !hashSignDigests[hash] {
		return nil, fmt.Errorf("cryptoki: NewHashSignAdditionalContext: hash %#x is not one of the pre-hash digests PKCS #11 v3.2 names for HashML-DSA and HashSLH-DSA (SHA-224/256/384/512, SHA3-224/256/384/512)", hash)
	}
	return &hashSignAdditionalContext{
		hedgeVariant: hedgeVariant,
		pContext:     bytes.Clone(context),
		hash:         hash,
	}, nil
}

// hashMechanisms reports the digest this parameter binds, so the mechanism
// policy judges CKM_HASH_ML_DSA and CKM_HASH_SLH_DSA the same way whether the
// caller used the structured constructor or raw parameter bytes.
func (p *hashSignAdditionalContext) hashMechanisms() []uint {
	return []uint{p.hash}
}

func (p *hashSignAdditionalContext) build() (unsafe.Pointer, C.CK_ULONG, func()) {
	pp := (*C.CK_HASH_SIGN_ADDITIONAL_CONTEXT)(cMalloc(C.size_t(unsafe.Sizeof(C.CK_HASH_SIGN_ADDITIONAL_CONTEXT{}))))
	context, contextLen := cBytes(p.pContext)
	pp.hedgeVariant = C.CK_HEDGE_TYPE(p.hedgeVariant)
	pp.pContext = C.CK_BYTE_PTR(context)
	pp.ulContextLen = contextLen
	pp.hash = C.CK_MECHANISM_TYPE(p.hash)
	return unsafe.Pointer(pp), C.CK_ULONG(unsafe.Sizeof(C.CK_HASH_SIGN_ADDITIONAL_CONTEXT{})), func() {
		zfree(context, contextLen)
		C.free(unsafe.Pointer(pp))
	}
}
