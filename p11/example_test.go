// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
// SPDX-License-Identifier: MIT

package p11_test

import (
	"fmt"
	"log"

	"github.com/eclipse-keypont/pkcs11-go/cryptoki"
	"github.com/eclipse-keypont/pkcs11-go/p11"
)

// These examples are compiled by `go test` but not executed: each one needs a
// PKCS #11 module, and an example without an "// Output:" comment runs nowhere.
// Being compiled is the point — the API they show cannot drift from the code.
// pkg.go.dev renders them on the package page.

// Example is the shape of a session: open the module, pick a token, log in, use
// the token rather than the key material.
func Example() {
	mod, err := p11.OpenModule("/usr/lib/softhsm/libsofthsm2.so")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = mod.Close() }()

	slots, err := mod.Slots()
	if err != nil || len(slots) == 0 {
		log.Fatalf("no token: %v", err)
	}
	sess, err := slots[0].OpenWriteSession()
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	// PINs travel as []byte so the binding can zero them once the token has
	// them, instead of leaving an immutable Go string in the heap.
	pin := []byte("1234")
	defer cryptoki.Wipe(pin)
	if err := sess.Login(pin); err != nil {
		log.Fatal(err)
	}
	defer func() { _ = sess.Logout() }()

	iv, err := sess.GenerateRandom(16)
	if err != nil {
		log.Fatal(err)
	}
	key, err := sess.GenerateKey(
		cryptoki.NewMechanism(cryptoki.CKM_AES_KEY_GEN, nil),
		[]*cryptoki.Attribute{
			cryptoki.NewAttribute(cryptoki.CKA_TOKEN, false),
			cryptoki.NewAttribute(cryptoki.CKA_VALUE_LEN, 32),
			cryptoki.NewAttribute(cryptoki.CKA_ENCRYPT, true),
			cryptoki.NewAttribute(cryptoki.CKA_DECRYPT, true),
		},
	)
	if err != nil {
		log.Fatal(err)
	}

	mech := cryptoki.NewMechanism(cryptoki.CKM_AES_CBC_PAD, iv)
	ct, err := key.Encrypt(mech, []byte("hello, token"))
	if err != nil {
		log.Fatal(err)
	}
	pt, err := key.Decrypt(mech, ct)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(pt))
}

// ExampleModule_SupportsV32 gates the v3.2-only calls: a v2.x module has no
// ML-KEM, no stateless verify and no authenticated wrap.
func ExampleModule_SupportsV32() {
	mod, err := p11.OpenModule("/usr/lib/softhsm/libsofthsm2.so")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = mod.Close() }()

	if !mod.SupportsV32() {
		fmt.Println("module speaks PKCS #11 v2.x: ML-KEM and ML-DSA unavailable")
		return
	}
	fmt.Println("module speaks PKCS #11 v3.2")
}

// ExampleSession_FindSecretKey looks a key up by label instead of keeping a
// handle: handles do not survive the session that produced them.
func ExampleSession_FindSecretKey() {
	mod, err := p11.OpenModule("/usr/lib/softhsm/libsofthsm2.so")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = mod.Close() }()

	slots, err := mod.Slots()
	if err != nil || len(slots) == 0 {
		log.Fatalf("no token: %v", err)
	}
	sess, err := slots[0].OpenSession()
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	key, err := sess.FindSecretKey("my-aes-key")
	if err != nil {
		log.Fatal(err)
	}
	label, err := key.Object().Label()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(label)
}

// ExampleSession_GenerateKeyPair generates an RSA pair on the token and signs
// with the private half. The key material never leaves the module.
func ExampleSession_GenerateKeyPair() {
	mod, err := p11.OpenModule("/usr/lib/softhsm/libsofthsm2.so")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = mod.Close() }()

	slots, err := mod.Slots()
	if err != nil || len(slots) == 0 {
		log.Fatalf("no token: %v", err)
	}
	sess, err := slots[0].OpenWriteSession()
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	kp, err := sess.GenerateKeyPair(
		cryptoki.NewMechanism(cryptoki.CKM_RSA_PKCS_KEY_PAIR_GEN, nil),
		[]*cryptoki.Attribute{
			cryptoki.NewAttribute(cryptoki.CKA_TOKEN, false),
			cryptoki.NewAttribute(cryptoki.CKA_MODULUS_BITS, 2048),
			cryptoki.NewAttribute(cryptoki.CKA_PUBLIC_EXPONENT, []byte{0x01, 0x00, 0x01}),
			cryptoki.NewAttribute(cryptoki.CKA_VERIFY, true),
		},
		[]*cryptoki.Attribute{
			cryptoki.NewAttribute(cryptoki.CKA_TOKEN, false),
			cryptoki.NewAttribute(cryptoki.CKA_SIGN, true),
		},
	)
	if err != nil {
		log.Fatal(err)
	}
	_ = kp
}

// ExamplePrivateKey_Sign signs through the token and verifies with the public
// half. NewMechanism returns *cryptoki.Mechanism; the hash is named by the
// mechanism (CKM_SHA256_RSA_PKCS) rather than computed here.
func ExamplePrivateKey_Sign() {
	mod, err := p11.OpenModule("/usr/lib/softhsm/libsofthsm2.so")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = mod.Close() }()

	slots, err := mod.Slots()
	if err != nil || len(slots) == 0 {
		log.Fatalf("no token: %v", err)
	}
	sess, err := slots[0].OpenSession()
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	priv, err := sess.FindPrivateKey("my-signing-key")
	if err != nil {
		log.Fatal(err)
	}
	pub, err := sess.FindPublicKey("my-signing-key")
	if err != nil {
		log.Fatal(err)
	}

	mech := cryptoki.NewMechanism(cryptoki.CKM_SHA256_RSA_PKCS, nil)
	message := []byte("message")
	sig, err := priv.Sign(mech, message)
	if err != nil {
		log.Fatal(err)
	}
	if err := pub.Verify(mech, message, sig); err != nil {
		log.Fatal(err)
	}
}

// ExampleObject_Copy duplicates an object under a new label. The copy is a
// separate token object: destroying it leaves the original in place.
func ExampleObject_Copy() {
	mod, err := p11.OpenModule("/usr/lib/softhsm/libsofthsm2.so")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = mod.Close() }()

	slots, err := mod.Slots()
	if err != nil || len(slots) == 0 {
		log.Fatalf("no token: %v", err)
	}
	sess, err := slots[0].OpenWriteSession()
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	key, err := sess.FindSecretKey("my-aes-key")
	if err != nil {
		log.Fatal(err)
	}
	copyOf, err := key.Object().Copy([]*cryptoki.Attribute{
		cryptoki.NewAttribute(cryptoki.CKA_LABEL, "my-aes-key-backup"),
	})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = copyOf.Destroy() }()
}

// ExamplePublicKey_Encapsulate runs ML-KEM (FIPS 203) encapsulation: the token
// produces the ciphertext and the shared secret, and both are keys it holds.
// It needs a v3.2 module.
func ExamplePublicKey_Encapsulate() {
	mod, err := p11.OpenModule("/usr/lib/softhsm/libsofthsm2.so")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = mod.Close() }()
	if !mod.SupportsV32() {
		fmt.Println("needs a PKCS #11 v3.2 module")
		return
	}

	slots, err := mod.Slots()
	if err != nil || len(slots) == 0 {
		log.Fatalf("no token: %v", err)
	}
	sess, err := slots[0].OpenWriteSession()
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	sharedKeyTemplate := []*cryptoki.Attribute{
		cryptoki.NewAttribute(cryptoki.CKA_CLASS, uint(cryptoki.CKO_SECRET_KEY)),
		cryptoki.NewAttribute(cryptoki.CKA_KEY_TYPE, uint(cryptoki.CKK_AES)),
		cryptoki.NewAttribute(cryptoki.CKA_VALUE_LEN, 32),
		cryptoki.NewAttribute(cryptoki.CKA_TOKEN, false),
		cryptoki.NewAttribute(cryptoki.CKA_ENCRYPT, true),
		cryptoki.NewAttribute(cryptoki.CKA_DECRYPT, true),
	}

	kp, err := sess.GenerateKeyPair(
		cryptoki.NewMechanism(cryptoki.CKM_ML_KEM_KEY_PAIR_GEN, nil),
		[]*cryptoki.Attribute{
			cryptoki.NewAttribute(cryptoki.CKA_TOKEN, false),
			cryptoki.NewAttribute(cryptoki.CKA_PARAMETER_SET, uint(cryptoki.CKP_ML_KEM_768)),
			cryptoki.NewAttribute(cryptoki.CKA_ENCAPSULATE, true),
		},
		[]*cryptoki.Attribute{
			cryptoki.NewAttribute(cryptoki.CKA_TOKEN, false),
			cryptoki.NewAttribute(cryptoki.CKA_DECAPSULATE, true),
		},
	)
	if err != nil {
		log.Fatal(err)
	}

	mech := cryptoki.NewMechanism(cryptoki.CKM_ML_KEM, nil)
	ciphertext, encKey, err := kp.Public.Encapsulate(mech, sharedKeyTemplate)
	if err != nil {
		log.Fatal(err)
	}
	decKey, err := kp.Private.Decapsulate(mech, ciphertext, sharedKeyTemplate)
	if err != nil {
		log.Fatal(err)
	}
	_ = encKey
	_ = decKey // encKey and decKey hold the same shared secret
}
