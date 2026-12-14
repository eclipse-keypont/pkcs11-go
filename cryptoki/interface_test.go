// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

package cryptoki

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/eclipse-keypont/pkcs11-go/internal/mockmodule"
)

// buildMockModule compiles testdata/ifacemock/mock.c into a shared object
// with the given preprocessor defines and returns its absolute path. It skips
// the test where no C compiler is available.
func buildMockModule(t *testing.T, defines ...string) string {
	t.Helper()
	return mockmodule.Build(t, filepath.Join("..", "internal", "headers"),
		filepath.Join("testdata", "ifacemock", "mock.c"), defines)
}

// dispatch names the function list the binding sends the common (2.x) entry
// points through, as the mock module's C_GetInfo reveals it.
type dispatch int

const (
	viaBase    dispatch = iota // the 2.x list from C_GetFunctionList
	viaV32                     // the 3.2 list (its C_GetInfo is NULL)
	viaUnknown                 // a 3.3 or 4.0 list read as if it were 3.2
)

func (d dispatch) String() string {
	return [...]string{"the 2.x list", "the 3.2 list", "a list of unknown layout"}[d]
}

// commonDispatch reports which function list ctx dispatches C_GetInfo through.
func commonDispatch(t *testing.T, ctx *Ctx) dispatch {
	t.Helper()
	info, err := ctx.GetInfo()
	switch {
	case err == nil && info.CryptokiVersion == (Version{Major: 2, Minor: 40}):
		return viaBase
	case errors.Is(err, Error(CKR_FUNCTION_NOT_SUPPORTED)):
		return viaV32
	case errors.Is(err, Error(CKR_VENDOR_DEFINED)):
		return viaUnknown
	}
	t.Fatalf("GetInfo = %+v, %v: matches no list of the mock module", info, err)
	return 0
}

// TestInterfaceNegotiation checks that the binding finds a module's PKCS #11
// 3.2 interface whether or not it is the module's default, and that it never
// reads a function list reporting another version (3.3, 4.0) as a 3.2 list:
// that list's layout is not known, and the PKCS #11 v3.3 working draft headers
// insert functions among the existing entries. Without a 3.2 list, the common
// entry points must go through the 2.x list from C_GetFunctionList.
func TestInterfaceNegotiation(t *testing.T) {
	cases := []struct {
		name    string
		defines []string
		wantV32 bool
		want    dispatch
	}{
		// The default interface is 3.0; 3.2 has to be asked for by version.
		{"Default30Offers32", nil, true, viaV32},
		// The module refuses version lookups; its default interface is 3.2.
		{"Default32", []string{"MOCK_DEFAULT_32"}, true, viaV32},
		{"Only30", []string{"MOCK_ONLY_30"}, false, viaBase},
		// The module refuses version lookups and its default interface is
		// 3.3; no 3.2 interface is offered at all.
		{"Default33", []string{"MOCK_DEFAULT_33"}, false, viaBase},
		// As Default33, but C_GetInterfaceList lists a 3.2 interface.
		{"Default33Lists32", []string{"MOCK_DEFAULT_33_LISTS_32"}, true, viaV32},
		// A new major version promises nothing about the 3.2 layout.
		{"Default40", []string{"MOCK_DEFAULT_40"}, false, viaBase},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx, err := New(buildMockModule(t, c.defines...))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer ctx.Destroy()
			if got := ctx.SupportsV32(); got != c.wantV32 {
				t.Fatalf("SupportsV32() = %v, want %v", got, c.wantV32)
			}
			if got := commonDispatch(t, ctx); got != c.want {
				t.Fatalf("common entry points go through %v, want %v", got, c.want)
			}
		})
	}
}

// TestNullFunctionPointer checks that a function-list entry the module left
// NULL is reported as CKR_FUNCTION_NOT_SUPPORTED rather than called. Every
// entry of the mock's function lists is NULL.
func TestNullFunctionPointer(t *testing.T) {
	ctx, err := New(buildMockModule(t, "MOCK_DEFAULT_32"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ctx.Destroy()

	notSupported := Error(CKR_FUNCTION_NOT_SUPPORTED)
	if err := ctx.Initialize(); !errors.Is(err, notSupported) {
		t.Errorf("Initialize = %v, want CKR_FUNCTION_NOT_SUPPORTED", err)
	}
	if _, err := ctx.GetInfo(); !errors.Is(err, notSupported) {
		t.Errorf("GetInfo = %v, want CKR_FUNCTION_NOT_SUPPORTED", err)
	}
	if _, err := ctx.GetSlotList(false); !errors.Is(err, notSupported) {
		t.Errorf("GetSlotList = %v, want CKR_FUNCTION_NOT_SUPPORTED", err)
	}
	if err := ctx.SessionCancel(1, CKF_ENCRYPT); !errors.Is(err, notSupported) {
		t.Errorf("SessionCancel = %v, want CKR_FUNCTION_NOT_SUPPORTED", err)
	}
}
