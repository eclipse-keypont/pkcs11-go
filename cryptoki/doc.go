// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
// SPDX-License-Identifier: MIT

// Package cryptoki is a low-level Go binding for the OASIS PKCS #11 (Cryptoki)
// v3.2 cryptographic token interface.
//
// It wraps a PKCS #11 module (a shared library such as a vendor HSM driver or
// SoftHSM) closely, exposing the Cryptoki C API as Go methods on a Ctx while
// applying Go idiom where it improves safety and ergonomics. Use it when you
// need direct control — streaming multi-part operations, attribute queries,
// slot event polling, operation-state save/restore; otherwise the higher-level
// helpers in module path .../p11 cover the common cases.
//
// Three things are worth knowing before reading the rest of the API:
//
// A failed call returns an error carrying the CK_RV, never the constant itself.
// Sensitive values travel as []byte and are zeroed through Wipe rather than
// living on as immutable strings. And a mechanism is built by NewMechanism from
// raw parameter bytes for the structs with no pointers inside, or by
// NewMechanismWithParams with one of the New*Params constructors (GCM, OAEP,
// PSS, ECDH1, ML-DSA, SLH-DSA, additional-context) for those that have them,
// because nested pointers have to be marshalled into C memory.
//
// The constant set in zconst.go is generated directly from the OASIS header
// pkcs11t.h by ./cmd/genconst; see the repository-root NOTICE.md for the headers'
// provenance and license. This binding is an independent, clean-room
// implementation derived solely from the OASIS PKCS #11 v3.2 specification and
// its published C headers.
package cryptoki

//go:generate go run ../cmd/genconst -header ../internal/headers/pkcs11t.h -out zconst.go -errout zerror.go -attrout zattr.go -pkg cryptoki
