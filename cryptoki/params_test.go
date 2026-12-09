// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

package cryptoki

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

// genAESKey generates a session AES key with the given extra attributes.
func genAESKey(t *testing.T, sh SessionHandle, bits int, extra ...*Attribute) ObjectHandle {
	t.Helper()
	tmpl := append([]*Attribute{
		NewAttribute(CKA_CLASS, uint(CKO_SECRET_KEY)),
		NewAttribute(CKA_KEY_TYPE, uint(CKK_AES)),
		NewAttribute(CKA_VALUE_LEN, bits/8),
		NewAttribute(CKA_TOKEN, false),
	}, extra...)
	key, err := testCtx.GenerateKey(sh, NewMechanism(CKM_AES_KEY_GEN, nil), tmpl)
	if err != nil {
		t.Fatalf("GenerateKey(AES-%d): %v", bits, err)
	}
	t.Cleanup(func() {
		if err := testCtx.DestroyObject(sh, key); err != nil {
			t.Errorf("DestroyObject failed: %v", err)
		}
	})

	return key
}

// genMLDSAKeyPair generates an ML-DSA-44 token key pair.
func genMLDSAKeyPair(t *testing.T, sh SessionHandle) (pub, priv ObjectHandle) {
	t.Helper()
	public := []*Attribute{
		NewAttribute(CKA_CLASS, CKO_PUBLIC_KEY),
		NewAttribute(CKA_KEY_TYPE, CKK_ML_DSA),
		NewAttribute(CKA_TOKEN, true),
		NewAttribute(CKA_VERIFY, true),
		NewAttribute(CKA_PARAMETER_SET, CKP_ML_DSA_44),
	}
	private := []*Attribute{
		NewAttribute(CKA_TOKEN, true),
		NewAttribute(CKA_PRIVATE, true),
		NewAttribute(CKA_SIGN, true),
		NewAttribute(CKA_SENSITIVE, true),
		NewAttribute(CKA_EXTRACTABLE, false),
	}
	pub, priv, err := testCtx.GenerateKeyPair(sh, NewMechanism(CKM_ML_DSA_KEY_PAIR_GEN, nil), public, private)
	if err != nil {
		t.Fatalf("GenerateKeyPair(CKM_ML_DSA_KEY_PAIR_GEN): %v", err)
	}
	t.Cleanup(func() {
		if err := testCtx.DestroyObject(sh, pub); err != nil {
			t.Errorf("DestroyObject failed: %v", err)
		}
		if err := testCtx.DestroyObject(sh, priv); err != nil {
			t.Errorf("DestroyObject failed: %v", err)
		}
	})

	return pub, priv
}

// signVerifyContext signs message under signMech, checks the signature
// verifies under signMech, and checks it does not verify under wrongMech,
// whose parameters differ only in the context string.
func signVerifyContext(t *testing.T, sh SessionHandle, pub, priv ObjectHandle, signMech, wrongMech *Mechanism, message []byte) {
	t.Helper()
	if err := testCtx.SignInit(sh, signMech, priv); err != nil {
		t.Fatalf("initialize ML-DSA signing: %v", err)
	}
	signVerifyContextInitialized(t, sh, pub, signMech, wrongMech, message)
}

// signVerifyContextInitialized is signVerifyContext for a caller that has
// already initialized signing with signMech on sh.
func signVerifyContextInitialized(t *testing.T, sh SessionHandle, pub ObjectHandle, signMech, wrongMech *Mechanism, message []byte) {
	t.Helper()
	sig, err := testCtx.Sign(sh, message)
	if err != nil {
		t.Fatalf("sign ML-DSA message: %v", err)
	}

	if err := testCtx.VerifyInit(sh, signMech, pub); err != nil {
		t.Fatalf("initialize ML-DSA verification: %v", err)
	}
	if err := testCtx.Verify(sh, message, sig); err != nil {
		t.Fatalf("verify ML-DSA signature: %v", err)
	}

	// The context is bound to the signature, so a different one must fail.
	if err := testCtx.VerifyInit(sh, wrongMech, pub); err != nil {
		t.Fatalf("initialize ML-DSA verification with wrong context: %v", err)
	}
	if err := testCtx.Verify(sh, message, sig); !errors.Is(err, Error(CKR_SIGNATURE_INVALID)) {
		t.Fatalf("verify ML-DSA signature with wrong context: got %v, want CKR_SIGNATURE_INVALID", err)
	}
}

// signTwice signs message twice under mech, so a test can show whether the
// hedge preference reached the token rather than being dropped.
func signTwice(t *testing.T, sh SessionHandle, priv ObjectHandle, mech *Mechanism, message []byte) (first, second []byte) {
	t.Helper()
	sign := func() []byte {
		t.Helper()
		if err := testCtx.SignInit(sh, mech, priv); err != nil {
			t.Fatalf("initialize signing: %v", err)
		}
		sig, err := testCtx.Sign(sh, message)
		if err != nil {
			t.Fatalf("sign message: %v", err)
		}
		return sig
	}
	return sign(), sign()
}

func TestIntegrationAESGCM(t *testing.T) {
	sh := requireMech(t, CKM_AES_KEY_GEN, CKM_AES_GCM)
	key := genAESKey(t, sh, 256, NewAttribute(CKA_ENCRYPT, true), NewAttribute(CKA_DECRYPT, true))

	iv, err := testCtx.GenerateRandom(sh, 12) // 96-bit GCM nonce
	if err != nil {
		t.Fatalf("GenerateRandom(iv): %v", err)
	}
	aad := []byte("associated header")
	plain := []byte("authenticated and encrypted")
	mech := NewMechanismWithParams(CKM_AES_GCM, NewGCMParams(iv, aad, 128))

	if err := testCtx.EncryptInit(sh, mech, key); err != nil {
		t.Fatalf("EncryptInit(GCM): %v", err)
	}
	ct, err := testCtx.Encrypt(sh, plain)
	if err != nil {
		t.Fatalf("Encrypt(GCM): %v", err)
	}
	if len(ct) <= len(plain) {
		t.Fatalf("GCM ciphertext (%d) should exceed plaintext (%d) by the tag", len(ct), len(plain))
	}

	if err := testCtx.DecryptInit(sh, mech, key); err != nil {
		t.Fatalf("DecryptInit(GCM): %v", err)
	}
	pt, err := testCtx.Decrypt(sh, ct)
	if err != nil {
		t.Fatalf("Decrypt(GCM): %v", err)
	}
	if !bytes.Equal(pt, plain) {
		t.Fatalf("GCM round-trip = %q, want %q", pt, plain)
	}
}

func TestIntegrationRSAOAEP(t *testing.T) {
	sh := requireMech(t, CKM_RSA_PKCS_KEY_PAIR_GEN, CKM_RSA_PKCS_OAEP)

	pub, priv, err := testCtx.GenerateKeyPair(sh,
		NewMechanism(CKM_RSA_PKCS_KEY_PAIR_GEN, nil),
		[]*Attribute{
			NewAttribute(CKA_TOKEN, false),
			NewAttribute(CKA_ENCRYPT, true),
			NewAttribute(CKA_MODULUS_BITS, 2048),
			NewAttribute(CKA_PUBLIC_EXPONENT, []byte{0x01, 0x00, 0x01}),
		},
		[]*Attribute{
			NewAttribute(CKA_TOKEN, false),
			NewAttribute(CKA_PRIVATE, true),
			NewAttribute(CKA_DECRYPT, true),
		},
	)
	if err != nil {
		t.Fatalf("GenerateKeyPair(RSA): %v", err)
	}

	mech := NewMechanismWithParams(CKM_RSA_PKCS_OAEP,
		NewOAEPParams(CKM_SHA256, CKG_MGF1_SHA256, CKZ_DATA_SPECIFIED, nil))
	secret := []byte("a short secret")

	if err := testCtx.EncryptInit(sh, mech, pub); err != nil {
		t.Fatalf("EncryptInit(OAEP): %v", err)
	}
	ct, err := testCtx.Encrypt(sh, secret)
	if err != nil {
		t.Fatalf("Encrypt(OAEP): %v", err)
	}
	if err := testCtx.DecryptInit(sh, mech, priv); err != nil {
		t.Fatalf("DecryptInit(OAEP): %v", err)
	}
	pt, err := testCtx.Decrypt(sh, ct)
	if err != nil {
		t.Fatalf("Decrypt(OAEP): %v", err)
	}
	if !bytes.Equal(pt, secret) {
		t.Fatalf("OAEP round-trip = %q, want %q", pt, secret)
	}
}

func TestIntegrationECDH1Derive(t *testing.T) {
	sh := requireMech(t, CKM_EC_KEY_PAIR_GEN, CKM_ECDH1_DERIVE)

	// DER-encoded OID for the NIST P-256 curve (prime256v1).
	p256 := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}

	genEC := func(name string) (pub, priv ObjectHandle) {
		var err error
		pub, priv, err = testCtx.GenerateKeyPair(sh,
			NewMechanism(CKM_EC_KEY_PAIR_GEN, nil),
			[]*Attribute{
				NewAttribute(CKA_TOKEN, false),
				NewAttribute(CKA_EC_PARAMS, p256),
				NewAttribute(CKA_DERIVE, true),
			},
			[]*Attribute{
				NewAttribute(CKA_TOKEN, false),
				NewAttribute(CKA_PRIVATE, true),
				NewAttribute(CKA_DERIVE, true),
			},
		)
		if err != nil {
			t.Fatalf("GenerateKeyPair(EC %s): %v", name, err)
		}
		return pub, priv
	}

	ecPoint := func(pub ObjectHandle) []byte {
		attrs, err := testCtx.GetAttributeValue(sh, pub, []*Attribute{NewAttribute(CKA_EC_POINT, nil)})
		if err != nil {
			t.Fatalf("GetAttributeValue(CKA_EC_POINT): %v", err)
		}
		return attrs[0].Value
	}

	pubA, privA := genEC("A")
	pubB, privB := genEC("B")

	derive := func(priv ObjectHandle, peerPoint []byte) ObjectHandle {
		mech := NewMechanismWithParams(CKM_ECDH1_DERIVE, NewECDH1DeriveParams(CKD_NULL, nil, peerPoint))
		key, err := testCtx.DeriveKey(sh, mech, priv, []*Attribute{
			NewAttribute(CKA_CLASS, uint(CKO_SECRET_KEY)),
			NewAttribute(CKA_KEY_TYPE, uint(CKK_AES)),
			NewAttribute(CKA_VALUE_LEN, 32),
			NewAttribute(CKA_TOKEN, false),
			NewAttribute(CKA_ENCRYPT, true),
			NewAttribute(CKA_DECRYPT, true),
		})
		if err != nil {
			t.Fatalf("DeriveKey(ECDH1): %v", err)
		}
		return key
	}

	keyA := derive(privA, ecPoint(pubB))
	keyB := derive(privB, ecPoint(pubA))

	if !aesRoundTrip(t, sh, keyA, keyB) {
		t.Fatal("ECDH1 derived secrets differ between the two parties")
	}
}

func TestIntegrationAuthenticatedWrap(t *testing.T) {
	sh := requireMech(t, CKM_AES_KEY_GEN, CKM_AES_GCM)

	kek := genAESKey(t, sh, 256, NewAttribute(CKA_WRAP, true), NewAttribute(CKA_UNWRAP, true))
	target := genAESKey(t, sh, 256,
		NewAttribute(CKA_EXTRACTABLE, true),
		NewAttribute(CKA_ENCRYPT, true),
		NewAttribute(CKA_DECRYPT, true))

	iv, err := testCtx.GenerateRandom(sh, 12)
	if err != nil {
		t.Fatalf("GenerateRandom(iv): %v", err)
	}
	aad := []byte("wrap-context-v1")
	// AAD is passed to the authenticated-wrap call directly, so the GCM params
	// carry only the nonce and tag length.
	mech := NewMechanismWithParams(CKM_AES_GCM, NewGCMParams(iv, nil, 128))

	wrapped, err := testCtx.WrapKeyAuthenticated(sh, mech, kek, target, aad)
	if err != nil {
		if errors.Is(err, Error(CKR_FUNCTION_NOT_SUPPORTED)) || errors.Is(err, Error(CKR_MECHANISM_INVALID)) {
			t.Skipf("token does not support authenticated wrap with AES-GCM: %v", err)
		}
		t.Fatalf("WrapKeyAuthenticated: %v", err)
	}

	unwrapTmpl := []*Attribute{
		NewAttribute(CKA_CLASS, uint(CKO_SECRET_KEY)),
		NewAttribute(CKA_KEY_TYPE, uint(CKK_AES)),
		NewAttribute(CKA_TOKEN, false),
		NewAttribute(CKA_ENCRYPT, true),
		NewAttribute(CKA_DECRYPT, true),
	}
	unwrapped, err := testCtx.UnwrapKeyAuthenticated(sh, mech, kek, wrapped, aad, unwrapTmpl)
	if err != nil {
		t.Fatalf("UnwrapKeyAuthenticated: %v", err)
	}
	if !aesRoundTrip(t, sh, target, unwrapped) {
		t.Fatal("authenticated-unwrapped key does not match the original")
	}

	// Tampered associated data must make the unwrap fail authentication.
	if _, err := testCtx.UnwrapKeyAuthenticated(sh, mech, kek, wrapped, []byte("wrong-context"), unwrapTmpl); err == nil {
		t.Fatal("UnwrapKeyAuthenticated accepted wrong associated data")
	}
}

func TestIntegrationNewSignAdditionalContext(t *testing.T) {
	sh := requireMech(t, CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA)
	pub, priv := genMLDSAKeyPair(t, sh)

	message := []byte("message-to-sign")
	for _, hedgeVariant := range []uint{CKH_HEDGE_PREFERRED, CKH_HEDGE_REQUIRED, CKH_DETERMINISTIC_REQUIRED} {
		mech := NewMechanismWithParams(CKM_ML_DSA, mustParams(t)(NewSignAdditionalContext(hedgeVariant, []byte("some context"))))
		wrong := NewMechanismWithParams(CKM_ML_DSA, mustParams(t)(NewSignAdditionalContext(hedgeVariant, []byte("other context"))))
		signVerifyContext(t, sh, pub, priv, mech, wrong, message)
	}

	// The hedge preference reaches the token: FIPS 204 deterministic signing
	// is reproducible, and hedged signing is not.
	ctx := []byte("some context")
	det := NewMechanismWithParams(CKM_ML_DSA, mustParams(t)(NewSignAdditionalContext(CKH_DETERMINISTIC_REQUIRED, ctx)))
	if a, b := signTwice(t, sh, priv, det, message); !bytes.Equal(a, b) {
		t.Error("CKH_DETERMINISTIC_REQUIRED produced two different signatures")
	}
	hedged := NewMechanismWithParams(CKM_ML_DSA, mustParams(t)(NewSignAdditionalContext(CKH_HEDGE_REQUIRED, ctx)))
	if a, b := signTwice(t, sh, priv, hedged, message); bytes.Equal(a, b) {
		t.Error("CKH_HEDGE_REQUIRED produced two identical signatures")
	}

	// The context is optional. A nil one must still reach the token as a
	// parameter and still be bound: the signature must not verify under a
	// non-empty context.
	empty := NewMechanismWithParams(CKM_ML_DSA, mustParams(t)(NewSignAdditionalContext(CKH_HEDGE_PREFERRED, nil)))
	withCtx := NewMechanismWithParams(CKM_ML_DSA, mustParams(t)(NewSignAdditionalContext(CKH_HEDGE_PREFERRED, ctx)))
	signVerifyContext(t, sh, pub, priv, empty, withCtx, message)
}

func TestIntegrationNewHashSignAdditionalContext(t *testing.T) {
	sh := requireMech(t, CKM_ML_DSA_KEY_PAIR_GEN, CKM_HASH_ML_DSA)
	pub, priv := genMLDSAKeyPair(t, sh)

	for _, tc := range []struct {
		name         string
		hedgeVariant uint
		hash         uint
		size         int
	}{
		{"SHA512", CKH_HEDGE_PREFERRED, CKM_SHA512, 64},
		{"SHA3_256", CKH_HEDGE_REQUIRED, CKM_SHA3_256, 32},
		{"SHA256", CKH_DETERMINISTIC_REQUIRED, CKM_SHA256, 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The message is the digest, computed outside the token.
			message := make([]byte, tc.size)
			if _, err := rand.Read(message); err != nil {
				t.Fatalf("generate message: %v", err)
			}
			mech := NewMechanismWithParams(CKM_HASH_ML_DSA, mustParams(t)(NewHashSignAdditionalContext(tc.hedgeVariant, tc.hash, []byte("some context"))))
			wrong := NewMechanismWithParams(CKM_HASH_ML_DSA, mustParams(t)(NewHashSignAdditionalContext(tc.hedgeVariant, tc.hash, []byte("other context"))))

			checkPreHashInit(t, testCtx.SignInit(sh, mech, priv), tc.name, "signing")
			signVerifyContextInitialized(t, sh, pub, mech, wrong, message)
		})
	}

	// The named hash reaches the token: its AlgorithmIdentifier is bound into
	// the signature, so a signature made under SHA-512 must not verify under
	// SHA3-512. Both have 64-byte outputs, so a module that checks the digest
	// length cannot reject the second one for that reason instead.
	t.Run("wrong hash", func(t *testing.T) {
		ctx := []byte("some context")
		digest := make([]byte, 64)
		if _, err := rand.Read(digest); err != nil {
			t.Fatalf("generate digest: %v", err)
		}
		sha512 := NewMechanismWithParams(CKM_HASH_ML_DSA, mustParams(t)(NewHashSignAdditionalContext(CKH_HEDGE_PREFERRED, CKM_SHA512, ctx)))
		sha3512 := NewMechanismWithParams(CKM_HASH_ML_DSA, mustParams(t)(NewHashSignAdditionalContext(CKH_HEDGE_PREFERRED, CKM_SHA3_512, ctx)))

		checkPreHashInit(t, testCtx.SignInit(sh, sha512, priv), "SHA512", "signing")
		sig, err := testCtx.Sign(sh, digest)
		if err != nil {
			t.Fatalf("sign SHA-512 digest: %v", err)
		}
		checkPreHashInit(t, testCtx.VerifyInit(sh, sha3512, pub), "SHA3_512", "verification")
		if err := testCtx.Verify(sh, digest, sig); !errors.Is(err, Error(CKR_SIGNATURE_INVALID)) {
			t.Fatalf("verify with the wrong hash: got %v, want CKR_SIGNATURE_INVALID", err)
		}
	})
}

// checkPreHashInit handles the error from initializing a HashML-DSA operation
// with the named pre-hash. Which pre-hashes CKM_HASH_ML_DSA accepts is up to the
// token, and is not implied by the token listing the digest mechanism itself,
// so a rejection of the parameter skips the test instead of failing it.
func checkPreHashInit(t *testing.T, err error, hash, operation string) {
	t.Helper()
	if err == nil {
		return
	}
	if errors.Is(err, Error(CKR_MECHANISM_PARAM_INVALID)) || errors.Is(err, Error(CKR_MECHANISM_INVALID)) {
		t.Skipf("token does not accept %s as a HashML-DSA pre-hash: %v", hash, err)
	}
	t.Fatalf("initialize HashML-DSA %s with %s pre-hash: %v", operation, hash, err)
}

// TestIntegrationFixedHashSignAdditionalContext checks that the fixed
// pre-hash variants take a CK_SIGN_ADDITIONAL_CONTEXT, not the hash struct
// the generic CKM_HASH_ML_DSA takes.
func TestIntegrationFixedHashSignAdditionalContext(t *testing.T) {
	sh := requireMech(t, CKM_ML_DSA_KEY_PAIR_GEN, CKM_HASH_ML_DSA_SHA256)
	pub, priv := genMLDSAKeyPair(t, sh)

	// The fixed mechanism hashes the message itself.
	message := []byte("message-to-sign")
	mech := NewMechanismWithParams(CKM_HASH_ML_DSA_SHA256, mustParams(t)(NewSignAdditionalContext(CKH_HEDGE_PREFERRED, []byte("some context"))))
	wrong := NewMechanismWithParams(CKM_HASH_ML_DSA_SHA256, mustParams(t)(NewSignAdditionalContext(CKH_HEDGE_PREFERRED, []byte("other context"))))
	signVerifyContext(t, sh, pub, priv, mech, wrong, message)
}

func TestPolicyChecksHashSignAdditionalContext(t *testing.T) {
	SetMechanismPolicy(MechanismPolicyFunc(RejectWeakMechanisms))
	t.Cleanup(func() { SetMechanismPolicy(nil) })

	weak := &Mechanism{
		Mechanism: CKM_HASH_ML_DSA,
		// NewHashSignAdditionalContext refuses SHA-1 itself; build the value
		// directly so the policy is still tested as a second layer.
		params: &hashSignAdditionalContext{hedgeVariant: CKH_HEDGE_PREFERRED, hash: CKM_SHA_1},
	}
	if err := checkMechanismUse(weak); err == nil {
		t.Fatal("checkMechanismUse(structured SHA-1 pre-hash) = nil, want policy error")
	}

	strong := &Mechanism{
		Mechanism: CKM_HASH_ML_DSA,
		params:    mustParams(t)(NewHashSignAdditionalContext(CKH_HEDGE_PREFERRED, CKM_SHA512, nil)),
	}
	if err := checkMechanismUse(strong); err != nil {
		t.Fatalf("checkMechanismUse(structured SHA-512 pre-hash) = %v, want nil", err)
	}
}

// mustParams returns a function that unwraps a MechanismParams constructor's
// result, failing the test on an error.
func mustParams(t *testing.T) func(MechanismParams, error) MechanismParams {
	t.Helper()
	return func(p MechanismParams, err error) MechanismParams {
		t.Helper()
		if err != nil {
			t.Fatalf("build mechanism params: %v", err)
		}
		return p
	}
}
