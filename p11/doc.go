// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
// SPDX-License-Identifier: MIT

// Package p11 is an ergonomic, object-oriented layer over the low-level
// cryptoki binding. Instead of threading a *cryptoki.Ctx and raw handles
// through every call, it exposes Module, Slot, Session, Object and typed key
// values whose methods carry that context for you. Start with OpenModule:
//
//	mod, err := p11.OpenModule("/usr/lib/softhsm/libsofthsm2.so")
//	if err != nil {
//		log.Fatal(err)
//	}
//	defer mod.Close()
//
//	slots, err := mod.Slots()
//	sess, err := slots[0].OpenWriteSession()
//	defer sess.Close()
//	pin := []byte("1234")
//	defer cryptoki.Wipe(pin)
//	err = sess.Login(pin)
//
// Mechanisms and attributes remain the cryptoki types (*cryptoki.Mechanism,
// *cryptoki.Attribute), built with cryptoki.NewMechanism and
// cryptoki.NewAttribute, so the full low-level vocabulary stays available.
//
// Working code for each step is in the package's examples: a whole session,
// finding a key by label, generating AES and RSA keys, signing and verifying,
// copying an object, and ML-KEM encapsulation and decapsulation. They are
// compiled by the test suite, so they cannot drift from the API.
//
// Two conventions differ from the C API and are deliberate. PINs, key material
// and plaintext travel as []byte so the binding can zero them once it is done
// with them (cryptoki.Wipe), rather than pinning an immutable Go string in the
// heap. And every method returns an error instead of a CK_RV: a failing call is
// a Go error wrapping the returns code, never a constant to compare.
package p11
