// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestValidateValueAcceptsRealForms checks the value grammar admits the shapes
// that actually occur in pkcs11t.h.
func TestValidateValueAcceptsRealForms(t *testing.T) {
	ok := []string{
		"0x00000000",
		"1",
		"true",
		"false",
		"^uint(0)",
		"(CKF_ARRAY_ATTRIBUTE | 0x211)",
		"CKM_VENDOR_DEFINED",
		"(0x80000000 | 0x00000001)",
		"0x0000000000000001",
	}
	for _, v := range ok {
		if err := validateValue("CK_TEST", v); err != nil {
			t.Errorf("validateValue(%q) = %v, want nil", v, err)
		}
	}
}

// TestValidateValueRejectsInjection checks that values which could break out of
// the generated const block are refused (M-P1).
func TestValidateValueRejectsInjection(t *testing.T) {
	bad := []string{
		"",                // empty
		"1; var x = 1",    // statement separator
		"1 // comment",    // line comment
		"1 /* comment */", // block comment
		`"string"`,        // string literal
		"1\n2",            // newline
		"foo()",           // call
		"1 `raw`",         // raw string
		"1 \\ 2",          // backslash
		"1 {2}",           // braces
		"1 'c'",           // rune literal
	}
	for _, v := range bad {
		if err := validateValue("CK_TEST", v); err == nil {
			t.Errorf("validateValue(%q) = nil, want error", v)
		}
	}
}

// TestParseRejectsInjectedHeader checks that a tampered header fails the build
// rather than emitting injected source.
func TestParseRejectsInjectedHeader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pkcs11t.h")
	body := "#define CKM_EVIL 1; var pwned = 1\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parse(path); err == nil {
		t.Fatal("parse accepted an injected macro value, want error")
	}
}

// TestParseAcceptsCleanHeader checks a well-formed header still parses.
func TestParseAcceptsCleanHeader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pkcs11t.h")
	body := strings.Join([]string{
		"#define CK_TRUE 1",
		"#define CKM_AES_CBC 0x00001082",
		"#define CKF_ARRAY_ATTRIBUTE 0x40000000",
		"#define CKR_OK 0x00000000",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	defs, err := parse(path)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(defs) != 4 {
		t.Fatalf("parsed %d defines, want 4", len(defs))
	}
	got := map[string]string{}
	for _, d := range defs {
		got[d.name] = d.value
	}
	if got["CK_TRUE"] != "true" {
		t.Errorf("CK_TRUE = %q, want true", got["CK_TRUE"])
	}
}

// TestParseSkipsPlatformMacros checks that a header set which defines the C
// platform glue in pkcs11t.h itself, as NSS does, still generates valid Go:
// CK_PTR ("*") once reached gofmt and failed with "expected '==', found '='".
func TestParseSkipsPlatformMacros(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pkcs11t.h")
	body := strings.Join([]string{
		"#define CK_TRUE 1",
		"#define CK_FALSE 0",
		"#define CK_PTR *",
		"#define CK_NULL_PTR 0",
		"#define CK_CALLBACK_FUNCTION(rtype, func) rtype(PR_CALLBACK *func)",
		"#define CKM_AES_CBC 0x00001082UL",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	defs, err := parse(path)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, d := range defs {
		if d.name == "CK_PTR" || d.name == "CK_NULL_PTR" || strings.HasPrefix(d.name, "CK_CALLBACK") {
			t.Errorf("parse kept platform macro %s = %q", d.name, d.value)
		}
	}
	if len(defs) != 3 {
		t.Fatalf("parsed %d defines, want 3", len(defs))
	}
	if _, err := render("cryptoki", path, defs); err != nil {
		t.Fatalf("render: %v", err)
	}
}

// TestParseAddsAliasSpellings checks that a header set using one spelling of a
// renamed macro still yields both spellings, so the generated API does not
// depend on which header set was used, and that NSS-only internals are dropped.
func TestParseAddsAliasSpellings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pkcs11t.h")
	body := strings.Join([]string{
		"#define CKA_PKCS_TRUST_SERVER_AUTH 0x0000062cUL",
		"#define CKF_MULTI_MESSAGE 0x00000020UL",
		"#define CKK_INVALID_KEY_TYPE 0xffffffffUL",
		"#define CK_PKCS5_PBKD2_PARAMS_PTR_BOUNDARY 8192",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	defs, err := parse(path)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := map[string]string{}
	for _, d := range defs {
		got[d.name] = d.value
	}
	// The value moves to the canonical PKCS #11 name, so the generated line is
	// the same as with the OASIS header; NSS's spelling becomes the alias.
	if got["CKA_TRUST_SERVER_AUTH"] != "0x0000062c" {
		t.Errorf("CKA_TRUST_SERVER_AUTH = %q, want the value", got["CKA_TRUST_SERVER_AUTH"])
	}
	if got["CKA_PKCS_TRUST_SERVER_AUTH"] != "CKA_TRUST_SERVER_AUTH" {
		t.Errorf("CKA_PKCS_TRUST_SERVER_AUTH = %q, want alias of CKA_TRUST_SERVER_AUTH", got["CKA_PKCS_TRUST_SERVER_AUTH"])
	}
	if got["CKF_MULTI_MESSGE"] != "CKF_MULTI_MESSAGE" {
		t.Errorf("CKF_MULTI_MESSGE = %q, want alias of CKF_MULTI_MESSAGE", got["CKF_MULTI_MESSGE"])
	}
	for _, foreign := range []string{"CKK_INVALID_KEY_TYPE", "CK_PKCS5_PBKD2_PARAMS_PTR_BOUNDARY"} {
		if _, ok := got[foreign]; ok {
			t.Errorf("parse kept non-PKCS #11 macro %s", foreign)
		}
	}

	// AttributeName must report the PKCS #11 spelling in either mode.
	src, _, err := renderAttributes("cryptoki", path, defs)
	if err != nil {
		t.Fatalf("renderAttributes: %v", err)
	}
	if !strings.Contains(string(src), `CKA_TRUST_SERVER_AUTH: "CKA_TRUST_SERVER_AUTH"`) {
		t.Errorf("ckaNames does not use the PKCS #11 spelling:\n%s", src)
	}
}

// TestParseAddsAliasesFromOASISHeader is the mirror case: the OASIS spelling is
// present and the NSS one is added, so a program written against NSS's header
// still compiles with the vendored headers.
func TestParseAddsAliasesFromOASISHeader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pkcs11t.h")
	body := strings.Join([]string{
		"#define CKA_TRUST_SERVER_AUTH 0x0000062cUL",
		"#define CKF_MULTI_MESSAGE 0x00000020UL",
		"#define CKF_MULTI_MESSGE CKF_MULTI_MESSAGE",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	defs, err := parse(path)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := map[string]string{}
	for _, d := range defs {
		got[d.name] = d.value
	}
	if got["CKA_PKCS_TRUST_SERVER_AUTH"] != "CKA_TRUST_SERVER_AUTH" {
		t.Errorf("CKA_PKCS_TRUST_SERVER_AUTH = %q, want alias of CKA_TRUST_SERVER_AUTH", got["CKA_PKCS_TRUST_SERVER_AUTH"])
	}
	if _, dup := got["CKF_MULTI_MESSGE"]; !dup {
		t.Error("CKF_MULTI_MESSGE missing")
	}
	if len(defs) != 4 {
		t.Errorf("parsed %d defines, want 4 (no duplicate alias)", len(defs))
	}
}

// TestValidateValueRejectsNonExpression checks that a value made only of
// allowed characters but not forming an expression is reported by name.
func TestValidateValueRejectsNonExpression(t *testing.T) {
	for _, v := range []string{"*", "|", "( )", "0x1 |"} {
		if err := validateValue("CKX_TEST", v); err == nil {
			t.Errorf("validateValue(%q) = nil, want error", v)
		}
	}
}

// TestRenderErrorsOnlyCKR checks the error table includes only CKR_ names.
func TestRenderErrorsOnlyCKR(t *testing.T) {
	defs := []define{
		{name: "CKR_OK", value: "0x00000000"},
		{name: "CKM_AES_CBC", value: "0x00001082"},
		{name: "CKR_ARGUMENTS_BAD", value: "0x00000007"},
	}
	src, n, err := renderErrors("cryptoki", "pkcs11t.h", defs)
	if err != nil {
		t.Fatalf("renderErrors: %v", err)
	}
	if n != 2 {
		t.Errorf("renderErrors counted %d, want 2", n)
	}
	if strings.Contains(string(src), "CKM_AES_CBC") {
		t.Error("renderErrors emitted a non-CKR name")
	}
}

// TestRenderAttributesOneNamePerValue checks that the CKA name table holds only
// CKA_ names and resolves a shared value to one name: an alias never displaces
// the name it aliases, and a later literal definition supersedes an earlier one.
func TestRenderAttributesOneNamePerValue(t *testing.T) {
	defs := []define{
		{name: "CKF_ARRAY_ATTRIBUTE", value: "0x40000000"},
		{name: "CKA_CLASS", value: "0x00000000"},
		{name: "CKA_SUBPRIME_BITS", value: "0x00000134"},
		{name: "CKA_SUB_PRIME_BITS", value: "CKA_SUBPRIME_BITS"},
		{name: "CKA_ECDSA_PARAMS", value: "0x00000180"},
		{name: "CKA_EC_PARAMS", value: "0x00000180"},
		{name: "CKA_WRAP_TEMPLATE", value: "(CKF_ARRAY_ATTRIBUTE | 0x00000211)"},
		{name: "CKM_AES_CBC", value: "0x00001082"},
	}
	src, n, err := renderAttributes("cryptoki", "pkcs11t.h", defs)
	if err != nil {
		t.Fatalf("renderAttributes: %v", err)
	}
	if n != 4 {
		t.Errorf("renderAttributes counted %d, want 4", n)
	}
	got := string(src)
	for _, want := range []string{`CKA_SUBPRIME_BITS: "CKA_SUBPRIME_BITS"`, `CKA_EC_PARAMS: "CKA_EC_PARAMS"`, `CKA_WRAP_TEMPLATE: "CKA_WRAP_TEMPLATE"`} {
		if !strings.Contains(strings.Join(strings.Fields(got), " "), want) {
			t.Errorf("renderAttributes output lacks %s", want)
		}
	}
	for _, unwanted := range []string{"CKA_SUB_PRIME_BITS", "CKA_ECDSA_PARAMS", "CKM_AES_CBC"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("renderAttributes emitted %s", unwanted)
		}
	}
}

// TestRenderAttributesRejectsUnevaluable checks that a CKA_ define whose value
// cannot be computed fails generation instead of vanishing from the table.
func TestRenderAttributesRejectsUnevaluable(t *testing.T) {
	defs := []define{
		{name: "CKA_MYSTERY", value: "(CKF_UNDEFINED | 0x1)"},
	}
	if _, _, err := renderAttributes("cryptoki", "pkcs11t.h", defs); err == nil {
		t.Fatal("renderAttributes accepted an unevaluable CKA_ value, want error")
	}
}

// TestRenderIsHeaderIndependent checks the property the repack recipe relies
// on: two header sets that describe the same PKCS #11 constants — different
// spelling of the renamed names, different hex case, different order, NSS
// platform glue and internals — generate byte-identical Go files. repack-check
// asserts this on the real headers.
func TestRenderIsHeaderIndependent(t *testing.T) {
	oasis := strings.Join([]string{
		"#define CK_TRUE 1",
		"#define CKA_TRUST_SERVER_AUTH 0x0000062cUL",
		"#define CKM_SHA3_256_KEY_DERIVATION 0x00000397UL",
		"#define CKM_SHA3_256_KEY_DERIVE CKM_SHA3_256_KEY_DERIVATION",
		"#define CKF_MULTI_MESSAGE 0x00000020UL",
		"#define CKF_MULTI_MESSGE CKF_MULTI_MESSAGE",
		"#define CKR_OK 0x00000000UL",
		"",
	}, "\n")
	nss := strings.Join([]string{
		"#define CK_PTR *",
		"#define CKA_PKCS_TRUST_SERVER_AUTH 0x0000062CUL",
		"#define CKM_SHA3_256_KEY_DERIVATION 0x00000397UL",
		"#define CKM_SHA3_256_KEY_DERIVE 0x00000397UL",
		"#define CKF_MULTI_MESSAGE 0x00000020UL",
		"#define CKK_INVALID_KEY_TYPE 0xffffffffUL",
		"#define CK_TRUE 1",
		"#define CKR_OK 0x00000000UL",
		"",
	}, "\n")

	dir := t.TempDir()
	var srcs [2][]define
	for i, body := range []string{oasis, nss} {
		sub := filepath.Join(dir, string(rune('a'+i)))
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(sub, "pkcs11t.h")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		defs, err := parse(path)
		if err != nil {
			t.Fatalf("parse set %d: %v", i, err)
		}
		srcs[i] = defs
	}

	for _, name := range []string{"consts", "errors", "attributes"} {
		var a, b []byte
		var errA, errB error
		switch name {
		case "consts":
			a, errA = render("cryptoki", "pkcs11t.h", srcs[0])
			b, errB = render("cryptoki", "pkcs11t.h", srcs[1])
		case "errors":
			a, _, errA = renderErrors("cryptoki", "pkcs11t.h", srcs[0])
			b, _, errB = renderErrors("cryptoki", "pkcs11t.h", srcs[1])
		case "attributes":
			a, _, errA = renderAttributes("cryptoki", "pkcs11t.h", srcs[0])
			b, _, errB = renderAttributes("cryptoki", "pkcs11t.h", srcs[1])
		}
		if errA != nil || errB != nil {
			t.Fatalf("%s: render: %v / %v", name, errA, errB)
		}
		if string(a) != string(b) {
			t.Errorf("%s differ between header sets:\n--- oasis ---\n%s\n--- nss ---\n%s", name, a, b)
		}
	}
}
