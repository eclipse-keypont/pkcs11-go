// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

package p11

import (
	"path/filepath"
	"testing"

	"github.com/eclipse-keypont/pkcs11-go/internal/mockmodule"
)

// TestFindObjectsBounded checks that FindObjects stops, with an error, once
// more than maxFoundObjects objects have come back, against a module whose
// search never returns the empty batch that ends it.
func TestFindObjectsBounded(t *testing.T) {
	lib := mockmodule.Build(t, filepath.Join("..", "internal", "headers"),
		filepath.Join("testdata", "findmock", "mock.c"), nil)

	mod, err := OpenModule(lib)
	if err != nil {
		t.Fatalf("OpenModule: %v", err)
	}
	defer func() { _ = mod.Close() }()
	slots, err := mod.Slots()
	if err != nil || len(slots) != 1 {
		t.Fatalf("Slots = %v, %v, want one slot", slots, err)
	}
	sess, err := slots[0].OpenSession()
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if objs, err := sess.FindObjects(nil); err == nil {
		t.Fatalf("FindObjects = %d objects, want an error past %d", len(objs), maxFoundObjects)
	}
}
