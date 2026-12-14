// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
// SPDX-License-Identifier: MIT

package cryptoki_test

import (
	"fmt"

	"github.com/eclipse-keypont/pkcs11-go/cryptoki"
)

// ExampleAttributeName names a CK_ATTRIBUTE type for logs and error messages,
// preferring the current spelling where the header gives one value two names.
// This one needs no token, so `go test` runs it.
func ExampleAttributeName() {
	fmt.Println(cryptoki.AttributeName(cryptoki.CKA_LABEL))
	fmt.Println(cryptoki.AttributeName(cryptoki.CKA_ECDSA_PARAMS))
	fmt.Println(cryptoki.AttributeName(0x80000001))

	// Output:
	// CKA_LABEL
	// CKA_EC_PARAMS
	// 0x80000001
}

// ExampleNewGCMParams builds the CK_GCM_PARAMS block for AES-GCM. The IV is
// read back from the block, which is how a caller retrieves the nonce when the
// token generated it (NewGCMParamsHSMIV). Callers own the lifetime: Free once
// the operation is complete, never between Init and the operation itself.
func ExampleNewGCMParams() {
	nonce := []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b,
	}
	params := cryptoki.NewGCMParams(nonce, []byte("header"), 128)
	defer params.Free()

	fmt.Printf("%x\n", params.IV())

	// Output:
	// 000102030405060708090a0b
}

// ExampleNewMechanism shows the two constructors: raw parameter bytes for the
// mechanisms whose CK_*_PARAMS struct has no pointers (a CBC IV here), and
// NewMechanismWithParams for those that do. A mechanism policy, if installed,
// is consulted here and a rejected mechanism panics.
func ExampleNewMechanism() {
	iv := make([]byte, 16)
	cbc := cryptoki.NewMechanism(cryptoki.CKM_AES_CBC_PAD, iv)
	fmt.Printf("%#x with %d bytes of parameter\n", cbc.Mechanism, len(cbc.Parameter))

	params := cryptoki.NewGCMParams(iv[:12], nil, 128)
	defer params.Free()
	gcm := cryptoki.NewMechanismWithParams(cryptoki.CKM_AES_GCM, params)
	fmt.Printf("%#x\n", gcm.Mechanism)
}
