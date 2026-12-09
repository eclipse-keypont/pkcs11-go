// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

package p11

import (
	"fmt"
	"sync"

	"github.com/eclipse-keypont/pkcs11-go/cryptoki"
)

// Session is an open session on a token. It is the entry point for finding,
// creating and generating objects, and for login.
//
// A PKCS #11 session is a single state machine: an init→…→final operation
// sequence (e.g. EncryptInit then Encrypt) must not interleave with another
// operation on the same session, even when the module was initialised with OS
// locking. Session guards each compound operation it performs with mu, so the
// convenience methods on SecretKey/PublicKey/PrivateKey are safe to call from
// multiple goroutines that share one Session. If you drop down to the raw
// cryptoki.Ctx via Handle(), you take over that responsibility.
type Session struct {
	ctx    *cryptoki.Ctx
	handle cryptoki.SessionHandle
	mu     sync.Mutex
	// closed is set by Close. Objects created from this session check it so a
	// handle cannot be used after the session it belongs to is gone (M-P12).
	closed bool
}

// checkOpen reports an error if the session has been closed. The caller must
// hold s.mu.
func (s *Session) checkOpen() error {
	if s.closed {
		return fmt.Errorf("p11: session is closed")
	}
	return nil
}

// Handle returns the underlying cryptoki session handle, for dropping down to
// the low-level API when needed. Operations issued through the handle bypass
// the Session mutex; serialise them yourself.
func (s *Session) Handle() cryptoki.SessionHandle { return s.handle }

// Info returns information about the session (C_GetSessionInfo).
func (s *Session) Info() (cryptoki.SessionInfo, error) {
	return s.ctx.GetSessionInfo(s.handle)
}

// Login logs in as the normal user (CKU_USER). The PIN is taken as []byte so it
// can be wiped after use (cryptoki.Wipe).
func (s *Session) Login(pin []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ctx.Login(s.handle, cryptoki.CKU_USER, pin)
}

// LoginSecurityOfficer logs in as the security officer (CKU_SO).
func (s *Session) LoginSecurityOfficer(pin []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ctx.Login(s.handle, cryptoki.CKU_SO, pin)
}

// LoginAs logs in with an explicit user type.
func (s *Session) LoginAs(userType uint, pin []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ctx.Login(s.handle, userType, pin)
}

// Logout logs the current user out (C_Logout).
func (s *Session) Logout() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ctx.Logout(s.handle)
}

// InitPIN sets the normal user's PIN from a security-officer session
// (C_InitPIN).
func (s *Session) InitPIN(pin []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ctx.InitPIN(s.handle, pin)
}

// SetPIN changes the logged-in user's PIN (C_SetPIN).
func (s *Session) SetPIN(oldPIN, newPIN []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ctx.SetPIN(s.handle, oldPIN, newPIN)
}

// GenerateRandom returns length random bytes from the token (C_GenerateRandom).
func (s *Session) GenerateRandom(length int) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ctx.GenerateRandom(s.handle, length)
}

// Close closes the session (C_CloseSession). It is idempotent: a second call is
// a no-op. After Close, objects obtained from the session report an error
// rather than issuing calls on a dead handle.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.ctx.CloseSession(s.handle)
}

// CreateObject creates an object from a template (C_CreateObject). Secure
// defaults (CKA_SENSITIVE, CKA_EXTRACTABLE, CKA_PRIVATE) are added for any the
// template does not set (P11).
func (s *Session) CreateObject(template []*cryptoki.Attribute) (Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpen(); err != nil {
		return Object{}, err
	}
	h, err := s.ctx.CreateObject(s.handle, withSecureDefaults(template, true))
	if err != nil {
		return Object{}, err
	}
	return Object{session: s, handle: h}, nil
}

// GenerateKey generates a secret key (C_GenerateKey). Secure defaults
// (CKA_SENSITIVE, CKA_EXTRACTABLE, CKA_PRIVATE) are added for any the template
// does not set (P11).
func (s *Session) GenerateKey(mechanism *cryptoki.Mechanism, template []*cryptoki.Attribute) (SecretKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpen(); err != nil {
		return SecretKey{}, err
	}
	h, err := s.ctx.GenerateKey(s.handle, mechanism, withSecureDefaults(template, true))
	if err != nil {
		return SecretKey{}, err
	}
	return SecretKey{session: s, handle: h}, nil
}

// GenerateKeyPair generates a public/private key pair (C_GenerateKeyPair).
// Secure defaults are applied to the private template (CKA_SENSITIVE,
// CKA_EXTRACTABLE, CKA_PRIVATE) and to the public template (CKA_PRIVATE) for
// any the caller does not set (P11).
func (s *Session) GenerateKeyPair(mechanism *cryptoki.Mechanism, publicTemplate, privateTemplate []*cryptoki.Attribute) (KeyPair, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpen(); err != nil {
		return KeyPair{}, err
	}
	pub, priv, err := s.ctx.GenerateKeyPair(s.handle, mechanism,
		withSecureDefaults(publicTemplate, false), withSecureDefaults(privateTemplate, true))
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{
		Public:  PublicKey{session: s, handle: pub},
		Private: PrivateKey{session: s, handle: priv},
	}, nil
}

// maxFoundObjects bounds the objects one FindObjects call collects. A search
// ends when the module returns an empty batch; the bound stops one whose
// module never does.
const maxFoundObjects = 1 << 20

// FindObjects returns every object matching the template. An empty template
// matches all objects in the session's view. The whole find sequence
// (Init→Find…→Final) is held under the session mutex so it cannot interleave
// with another operation. More than maxFoundObjects matches is an error.
func (s *Session) FindObjects(template []*cryptoki.Attribute) ([]Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.ctx.FindObjectsInit(s.handle, template); err != nil {
		return nil, err
	}
	var found []Object
	for {
		batch, err := s.ctx.FindObjects(s.handle, 32)
		if err != nil {
			_ = s.ctx.FindObjectsFinal(s.handle)
			return nil, err
		}
		if len(batch) == 0 {
			break
		}
		if len(found)+len(batch) > maxFoundObjects {
			_ = s.ctx.FindObjectsFinal(s.handle)
			return nil, fmt.Errorf("p11: FindObjects: more than %d objects matched", maxFoundObjects)
		}
		for _, h := range batch {
			found = append(found, Object{session: s, handle: h})
		}
	}
	if err := s.ctx.FindObjectsFinal(s.handle); err != nil {
		return found, err
	}
	return found, nil
}

// FindObject returns the single object matching the template, erroring if none
// or more than one match.
func (s *Session) FindObject(template []*cryptoki.Attribute) (Object, error) {
	objs, err := s.FindObjects(template)
	if err != nil {
		return Object{}, err
	}
	switch len(objs) {
	case 0:
		return Object{}, fmt.Errorf("p11: no object matched the template")
	case 1:
		return objs[0], nil
	default:
		return Object{}, fmt.Errorf("p11: %d objects matched the template, expected one", len(objs))
	}
}

// FindSecretKey returns the unique secret key with the given label that is a
// private object (CKA_PRIVATE = true), the default for a key this package
// creates. Only a logged-in user can create a private object, whereas many
// tokens let any R/W session create a public one, so a public secret key
// carrying the label says nothing about who made it. The session must be
// logged in to see private objects. To find a secret key with CKA_PRIVATE =
// false, call FindObject with an explicit template.
func (s *Session) FindSecretKey(label string) (SecretKey, error) {
	o, err := s.findByClassAndLabel(cryptoki.CKO_SECRET_KEY, label, true)
	return SecretKey(o), err
}

// FindPublicKey returns the unique public key with the given label.
//
// A public key is normally a public object (CKA_PRIVATE = false), and many
// tokens let any R/W session create one without logging in, so the label
// alone does not say who created the key. Before trusting it, for example to
// verify signatures or to encrypt to it, check it against something you trust,
// such as its private half or a certificate.
func (s *Session) FindPublicKey(label string) (PublicKey, error) {
	o, err := s.findByClassAndLabel(cryptoki.CKO_PUBLIC_KEY, label, false)
	return PublicKey(o), err
}

// FindPrivateKey returns the unique private key with the given label that is a
// private object (CKA_PRIVATE = true), the default for a key this package
// creates. As for FindSecretKey, the session must be logged in, and a private
// key with CKA_PRIVATE = false needs FindObject with an explicit template.
func (s *Session) FindPrivateKey(label string) (PrivateKey, error) {
	o, err := s.findByClassAndLabel(cryptoki.CKO_PRIVATE_KEY, label, true)
	return PrivateKey(o), err
}

// findByClassAndLabel returns the unique object of the given class and label,
// and, when private is set, only among private objects (CKA_PRIVATE = true).
func (s *Session) findByClassAndLabel(class uint, label string, private bool) (Object, error) {
	tmpl := []*cryptoki.Attribute{
		cryptoki.NewAttribute(cryptoki.CKA_CLASS, class),
		cryptoki.NewAttribute(cryptoki.CKA_LABEL, label),
	}
	if private {
		tmpl = append(tmpl, cryptoki.NewAttribute(cryptoki.CKA_PRIVATE, true))
	}
	return s.FindObject(tmpl)
}
