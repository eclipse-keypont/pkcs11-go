// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

package cryptoki

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/eclipse-keypont/pkcs11-go/internal/mockmodule"
)

// compileTestModule compiles the C source src (relative to this package) into
// a shared object, with the given preprocessor defines, and returns its
// absolute path. It skips the test where no C compiler is available.
func compileTestModule(t *testing.T, src string, defines ...string) string {
	t.Helper()
	return mockmodule.Build(t, filepath.Join("..", "internal", "headers"), src, defines, "-lpthread")
}

// TestFinalizeWakesBlockingWait checks that Finalize, the specification's way
// to wake a blocking C_WaitForSlotEvent, is not itself held up by that wait,
// and that Destroy then completes.
func TestFinalizeWakesBlockingWait(t *testing.T) {
	ctx, err := New(compileTestModule(t, filepath.Join("testdata", "waitmock", "mock.c")))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := ctx.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	waited := make(chan error, 1)
	go func() {
		_, err := ctx.WaitForSlotEvent(0)
		waited <- err
	}()

	// The mock lists a slot only while a wait is parked in it.
	deadline := time.Now().Add(5 * time.Second)
	for {
		slots, err := ctx.GetSlotList(false)
		if err != nil {
			t.Fatalf("GetSlotList: %v", err)
		}
		if len(slots) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("WaitForSlotEvent never blocked in the module")
		}
		time.Sleep(time.Millisecond)
	}

	finalized := make(chan error, 1)
	go func() { finalized <- ctx.Finalize() }()
	select {
	case err := <-finalized:
		if err != nil {
			t.Fatalf("Finalize: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Finalize did not return while WaitForSlotEvent was blocked")
	}

	select {
	case err := <-waited:
		if !errors.Is(err, Error(CKR_CRYPTOKI_NOT_INITIALIZED)) {
			t.Fatalf("WaitForSlotEvent = %v, want CKR_CRYPTOKI_NOT_INITIALIZED", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("WaitForSlotEvent did not return after Finalize")
	}

	destroyed := make(chan struct{})
	go func() {
		ctx.Destroy()
		close(destroyed)
	}()
	select {
	case <-destroyed:
	case <-time.After(5 * time.Second):
		t.Fatal("Destroy did not return")
	}
}
