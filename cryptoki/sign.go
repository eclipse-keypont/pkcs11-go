// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

package cryptoki

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

// SignInit initialises a signature operation with a private key (C_SignInit).
func (c *Ctx) SignInit(sh SessionHandle, m *Mechanism, key ObjectHandle) error {
	mod, release, err := c.grab()
	if err != nil {
		return err
	}
	defer release()
	mech, freeMech, err := cMechanism(m)
	if err != nil {
		return err
	}
	defer freeMech()
	return toError(uint(C.ck_sign_init(mod, C.CK_SESSION_HANDLE(sh), mech, C.CK_OBJECT_HANDLE(key))))
}

// Sign signs data in a single part and returns the signature (C_Sign).
func (c *Ctx) Sign(sh SessionHandle, data []byte) ([]byte, error) {
	m, release, err := c.grab()
	if err != nil {
		return nil, err
	}
	defer release()
	p, n := cInput(data)
	defer zfree(p, n)
	return outOp(endOp(m, sh, CKF_SIGN), func(out C.CK_BYTE_PTR, outLen *C.CK_ULONG) C.CK_RV {
		return C.ck_sign(m, C.CK_SESSION_HANDLE(sh), (C.CK_BYTE_PTR)(p), n, out, outLen)
	})
}

// SignUpdate feeds another part of the message into a multi-part signature
// (C_SignUpdate).
func (c *Ctx) SignUpdate(sh SessionHandle, part []byte) error {
	m, release, err := c.grab()
	if err != nil {
		return err
	}
	defer release()
	p, n := cInput(part)
	defer zfree(p, n)
	return toError(uint(C.ck_sign_update(m, C.CK_SESSION_HANDLE(sh), (C.CK_BYTE_PTR)(p), n)))
}

// SignFinal finishes a multi-part signature and returns the signature
// (C_SignFinal).
func (c *Ctx) SignFinal(sh SessionHandle) ([]byte, error) {
	m, release, err := c.grab()
	if err != nil {
		return nil, err
	}
	defer release()
	return outOp(endOp(m, sh, CKF_SIGN), func(out C.CK_BYTE_PTR, outLen *C.CK_ULONG) C.CK_RV {
		return C.ck_sign_final(m, C.CK_SESSION_HANDLE(sh), out, outLen)
	})
}

// VerifyInit initialises a verification operation with a public key
// (C_VerifyInit).
func (c *Ctx) VerifyInit(sh SessionHandle, m *Mechanism, key ObjectHandle) error {
	mod, release, err := c.grab()
	if err != nil {
		return err
	}
	defer release()
	mech, freeMech, err := cMechanism(m)
	if err != nil {
		return err
	}
	defer freeMech()
	return toError(uint(C.ck_verify_init(mod, C.CK_SESSION_HANDLE(sh), mech, C.CK_OBJECT_HANDLE(key))))
}

// Verify checks a signature over data in a single part (C_Verify). A nil error
// means the signature is valid; an invalid signature reports CKR_SIGNATURE_*.
func (c *Ctx) Verify(sh SessionHandle, data, signature []byte) error {
	m, release, err := c.grab()
	if err != nil {
		return err
	}
	defer release()
	p, n := cInput(data)
	defer zfree(p, n)
	sig, sn := cInput(signature)
	defer free(sig)
	rv := C.ck_verify(m, C.CK_SESSION_HANDLE(sh), (C.CK_BYTE_PTR)(p), n, (C.CK_BYTE_PTR)(sig), sn)
	return toError(uint(rv))
}

// VerifyUpdate feeds another part of the message into a multi-part verification
// (C_VerifyUpdate).
func (c *Ctx) VerifyUpdate(sh SessionHandle, part []byte) error {
	m, release, err := c.grab()
	if err != nil {
		return err
	}
	defer release()
	p, n := cInput(part)
	defer zfree(p, n)
	return toError(uint(C.ck_verify_update(m, C.CK_SESSION_HANDLE(sh), (C.CK_BYTE_PTR)(p), n)))
}

// VerifyFinal finishes a multi-part verification against the given signature
// (C_VerifyFinal).
func (c *Ctx) VerifyFinal(sh SessionHandle, signature []byte) error {
	m, release, err := c.grab()
	if err != nil {
		return err
	}
	defer release()
	sig, sn := cInput(signature)
	defer free(sig)
	return toError(uint(C.ck_verify_final(m, C.CK_SESSION_HANDLE(sh), (C.CK_BYTE_PTR)(sig), sn)))
}
