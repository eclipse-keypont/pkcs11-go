// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

// Command genconst translates the #define constants in the OASIS PKCS #11 type
// header (pkcs11t.h) into a Go source file of untyped constants, together with
// the CKR_ and CKA_ name tables behind Error.Error and AttributeName.
//
// It is an independent implementation: it parses the OASIS header directly and
// applies the C-to-Go value rewrites required by the spec's value forms. Run it
// via `go generate ./cryptoki/...`; the produced file is committed to the repo.
//
// Usage:
//
//	go run ./cmd/genconst -header internal/headers/pkcs11t.h -out cryptoki/zconst.go -pkg cryptoki
package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"go/format"
	"go/parser"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// A define is one accepted "#define CK... value" line.
type define struct {
	name  string // the C macro name, e.g. CKM_ML_KEM
	value string // the Go-ready right-hand side
}

// defineRE matches an object-like macro whose name begins with "CK". Group 1 is
// the name, group 2 is the raw value (up to a comment or end of line).
var defineRE = regexp.MustCompile(`^#define\s+(CK[0-9A-Z_a-z]*)\s+([^/]+?)\s*(?:/\*.*)?$`)

// intSuffixRE strips C integer suffixes (U, L, UL, ULL, ...) from a numeric
// literal while leaving identifiers and operators untouched.
var intSuffixRE = regexp.MustCompile(`\b(0[xX][0-9A-Fa-f]+|[0-9]+)[uUlL]+\b`)

// hexLitRE matches a C hexadecimal literal so its digits can be folded to one
// case. OASIS's header writes 0x0000062c, NSS's 0x0000062C for the same value;
// normalising keeps the generated file byte-identical between header sets.
var hexLitRE = regexp.MustCompile(`0[xX][0-9A-Fa-f]+`)

// valueRE is the allowlist of characters permitted in a translated macro value.
// It admits integer literals, CK_* identifiers, the boolean literals, and the C
// operators that survive translation. It deliberately excludes the characters
// that could terminate the constant and begin a new Go statement or comment
// (; { } " ' ` \ and newlines), so a tampered header cannot inject code into the
// generated source (M-P1).
var valueRE = regexp.MustCompile("^[0-9A-Za-z_()|&^~+*/<> \t-]+$")

// callRE matches an identifier immediately followed by "(", i.e. a function
// call. The only call form the header legitimately produces is the all-ones
// word "^uint(0)"; every other call is rejected (M-P1).
var callRE = regexp.MustCompile(`[0-9A-Za-z_]\s*\(`)

// platformMacros are CK-prefixed object-like macros that some header sets
// define in pkcs11t.h but that are C platform glue rather than PKCS #11
// constants. NSS's pkcs11t.h, for example, defines CK_PTR as "*" and
// CK_NULL_PTR as "0"; the vendored OASIS headers leave both to the consumer
// (see internal/headers/platform.h). Skipping them keeps the generated Go API
// identical whichever header set it is generated from.
var platformMacros = map[string]bool{
	"CK_PTR":      true,
	"CK_NULL_PTR": true,
}

// aliasPairs lists macros that header sets spell differently. The first name is
// the canonical PKCS #11 spelling and always carries the value; the second is
// the spelling NSS uses, or the typo the OASIS header keeps as an alias. Both
// names are emitted whichever a header defines, so both builds expose the same
// API and generate the same source.
var aliasPairs = [][2]string{
	{"CKA_TRUST_SERVER_AUTH", "CKA_PKCS_TRUST_SERVER_AUTH"},
	{"CKA_TRUST_CLIENT_AUTH", "CKA_PKCS_TRUST_CLIENT_AUTH"},
	{"CKA_TRUST_CODE_SIGNING", "CKA_PKCS_TRUST_CODE_SIGNING"},
	{"CKA_TRUST_EMAIL_PROTECTION", "CKA_PKCS_TRUST_EMAIL_PROTECTION"},
	{"CKA_TRUST_TIME_STAMPING", "CKA_PKCS_TRUST_TIME_STAMPING"},
	{"CKA_TRUST_OCSP_SIGNING", "CKA_PKCS_TRUST_OCSP_SIGNING"},
	{"CKF_MULTI_MESSAGE", "CKF_MULTI_MESSGE"},
	{"CKM_SHA3_224_KEY_DERIVATION", "CKM_SHA3_224_KEY_DERIVE"},
	{"CKM_SHA3_256_KEY_DERIVATION", "CKM_SHA3_256_KEY_DERIVE"},
	{"CKM_SHA3_384_KEY_DERIVATION", "CKM_SHA3_384_KEY_DERIVE"},
	{"CKM_SHA3_512_KEY_DERIVATION", "CKM_SHA3_512_KEY_DERIVE"},
	{"CKM_SHAKE_128_KEY_DERIVATION", "CKM_SHAKE_128_KEY_DERIVE"},
	{"CKM_SHAKE_256_KEY_DERIVATION", "CKM_SHAKE_256_KEY_DERIVE"},
	// The misspelling is the macro name the headers actually define.
	{"CKM_DSA_PROBABILISTIC_PARAMETER_GEN", "CKM_DSA_PROBABLISTIC_PARAMETER_GEN"}, //nolint:misspell // header spelling
}

// hiddenAttributeAliases are the names in aliasPairs that must not become the
// canonical name in the ckaNames table: AttributeName reports the PKCS #11
// spelling, so that it reads the same whichever header set generated the file.
var hiddenAttributeAliases = map[string]bool{
	"CKA_PKCS_TRUST_SERVER_AUTH":      true,
	"CKA_PKCS_TRUST_CLIENT_AUTH":      true,
	"CKA_PKCS_TRUST_CODE_SIGNING":     true,
	"CKA_PKCS_TRUST_EMAIL_PROTECTION": true,
	"CKA_PKCS_TRUST_TIME_STAMPING":    true,
	"CKA_PKCS_TRUST_OCSP_SIGNING":     true,
}

// foreignMacros are CK-prefixed macros that some header sets define but that are
// not PKCS #11 constants: NSS keeps a few internals in pkcs11t.h. Skipping them
// keeps the generated API identical whichever header set it is generated from.
var foreignMacros = map[string]bool{
	"CKK_INVALID_KEY_TYPE":               true,
	"CK_PKCS5_PBKD2_PARAMS_PTR_BOUNDARY": true,
}

func main() {
	var headerPath, outPath, errPath, attrPath, pkg string
	flag.StringVar(&headerPath, "header", "internal/headers/pkcs11t.h", "path to OASIS pkcs11t.h")
	flag.StringVar(&outPath, "out", "cryptoki/zconst.go", "path to the generated constants file")
	flag.StringVar(&errPath, "errout", "cryptoki/zerror.go", "path to the generated CKR name table")
	flag.StringVar(&attrPath, "attrout", "cryptoki/zattr.go", "path to the generated CKA name table")
	flag.StringVar(&pkg, "pkg", "cryptoki", "package name for the generated files")
	flag.Parse()

	defines, err := parse(headerPath)
	if err != nil {
		log.Fatalf("genconst: %v", err)
	}

	src, err := render(pkg, headerPath, defines)
	if err != nil {
		log.Fatalf("genconst: rendering %s: %v", outPath, err)
	}
	// #nosec G306 -- generated Go source is committed to the repo, so 0644 is
	// required (world-readable, not a secret).
	if err := os.WriteFile(outPath, src, 0o644); err != nil {
		log.Fatalf("genconst: writing %s: %v", outPath, err)
	}
	log.Printf("genconst: wrote %d constants to %s", len(defines), outPath)

	errSrc, n, err := renderErrors(pkg, headerPath, defines)
	if err != nil {
		log.Fatalf("genconst: rendering %s: %v", errPath, err)
	}
	// #nosec G306 -- generated Go source is committed to the repo, so 0644 is
	// required (world-readable, not a secret).
	if err := os.WriteFile(errPath, errSrc, 0o644); err != nil {
		log.Fatalf("genconst: writing %s: %v", errPath, err)
	}
	log.Printf("genconst: wrote %d CKR names to %s", n, errPath)

	attrSrc, n, err := renderAttributes(pkg, headerPath, defines)
	if err != nil {
		log.Fatalf("genconst: rendering %s: %v", attrPath, err)
	}
	// #nosec G306 -- generated Go source is committed to the repo, so 0644 is
	// required (world-readable, not a secret).
	if err := os.WriteFile(attrPath, attrSrc, 0o644); err != nil {
		log.Fatalf("genconst: writing %s: %v", attrPath, err)
	}
	log.Printf("genconst: wrote %d CKA names to %s", n, attrPath)
}

// parse reads every accepted CK* object-like macro from the header.
func parse(path string) ([]define, error) {
	// #nosec G304 -- path is a build-time CLI flag pointing at the vendored
	// OASIS header; this is a code generator, not a network-facing handler.
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var out []define
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		m := defineRE.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		if platformMacros[m[1]] {
			continue
		}
		if foreignMacros[m[1]] {
			continue
		}
		value := translate(m[1], m[2])
		if err := validateValue(m[1], value); err != nil {
			return nil, fmt.Errorf("%s: %w", m[1], err)
		}
		out = append(out, define{name: m[1], value: value})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	defines := addAliases(out)
	// Sorted by name so the generated source does not depend on the order in
	// which a header set lists its macros. Prefixes stay contiguous, which is
	// what render groups on.
	sort.Slice(defines, func(i, j int) bool { return defines[i].name < defines[j].name })
	return defines, nil
}

// addAliases makes every pair in aliasPairs appear as a canonical define with
// the value and an alias of it, whichever spelling the header used. That keeps
// the generated source byte-identical between header sets: the numeric literal
// always lands on the canonical (PKCS #11) name, and the other spelling is
// always "alias = canonical".
func addAliases(defines []define) []define {
	index := make(map[string]int, len(defines))
	for i, d := range defines {
		index[d.name] = i
	}
	for _, pair := range aliasPairs {
		canonical, other := pair[0], pair[1]
		_, hasCanon := index[canonical]
		iOther, hasOther := index[other]
		switch {
		case hasCanon && hasOther:
			// Keep the canonical value, drop any independent value the other
			// spelling carried, so both header sets generate the same line.
			defines[iOther].value = canonical
		case hasCanon:
			defines = insertAfter(defines, index, canonical, other)
		case hasOther:
			// The header knows only the alternate spelling: move its value to
			// the canonical name and turn the alternate into the alias.
			defines[iOther].name = canonical
			index[canonical] = iOther
			delete(index, other)
			defines = insertAfter(defines, index, canonical, other)
		}
	}
	return defines
}

// insertAfter places define{name: missing, value: present} immediately after
// the present define.
func insertAfter(defines []define, index map[string]int, present, missing string) []define {
	at := index[present] + 1
	defines = append(defines, define{})
	copy(defines[at+1:], defines[at:])
	defines[at] = define{name: missing, value: present}
	for name, i := range index {
		if i >= at {
			index[name] = i + 1
		}
	}
	index[missing] = at
	return defines
}

// validateValue rejects a translated value that is not a safe constant
// expression. It is the build-time guard against code injection through a
// tampered pkcs11t.h: the generator splices the value verbatim into a Go const
// block, so anything outside the constant grammar (a string, a call, a
// statement, a comment introducer) must fail the build rather than be emitted
// (M-P1).
func validateValue(name, v string) error {
	if v == "" {
		return fmt.Errorf("%s: empty value", name)
	}
	if !valueRE.MatchString(v) {
		return fmt.Errorf("%s: value %q contains characters outside the constant grammar", name, v)
	}
	if strings.Contains(v, "//") || strings.Contains(v, "/*") {
		return fmt.Errorf("%s: value %q contains a comment introducer", name, v)
	}
	if v != "^uint(0)" && callRE.MatchString(v) {
		return fmt.Errorf("%s: value %q contains a function call", name, v)
	}
	// The character allowlist admits operator-only values such as "*", which
	// are not expressions and would otherwise surface as an opaque gofmt error
	// pointing at a line of the generated file.
	if _, err := parser.ParseExpr(v); err != nil {
		return fmt.Errorf("%s: value %q is not a constant expression", name, v)
	}
	return nil
}

// translate rewrites a C macro value into an equivalent Go expression.
func translate(name, raw string) string {
	v := strings.TrimSpace(raw)
	switch name {
	case "CK_TRUE":
		return "true"
	case "CK_FALSE":
		return "false"
	}
	// (~0UL) and friends denote an all-ones unsigned word; Go spells unary
	// bitwise complement as ^ and needs an explicit unsigned operand.
	if collapse(v) == "(~0)" {
		return "^uint(0)"
	}
	// Drop C integer suffixes wherever they appear (also inside parens).
	v = intSuffixRE.ReplaceAllString(v, "$1")
	// Fold hexadecimal literals to lower case so a header that writes
	// 0x0000062C and one that writes 0x0000062c generate the same source.
	v = hexLitRE.ReplaceAllStringFunc(v, strings.ToLower)
	// Tidy spacing around a bitwise-OR alias such as (CKF_ARRAY_ATTRIBUTE|0x211).
	if strings.HasPrefix(v, "(") && strings.Contains(v, "|") {
		v = strings.ReplaceAll(v, "|", " | ")
		v = strings.Join(strings.Fields(v), " ")
	}
	return v
}

// collapse removes whitespace and integer suffixes so value forms can be
// compared structurally (e.g. "( ~0UL )" -> "(~0)").
func collapse(v string) string {
	v = intSuffixRE.ReplaceAllString(v, "$1")
	return strings.Join(strings.Fields(v), "")
}

// writeBanner emits the preamble shared by every generated file.
//
// The SPDX tag below is written *into* the generated file; it does not license
// this generator, which carries its own header at the top of the source. The
// REUSE markers keep the linter from parsing `MIT\n\n` out of the Go string
// literal as an invalid licence expression.
func writeBanner(b *bytes.Buffer, pkg, header string) {
	fmt.Fprintf(b, "// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors\n")
	// REUSE-IgnoreStart
	fmt.Fprintf(b, "// SPDX-License-Identifier: MIT\n\n")
	// REUSE-IgnoreEnd
	fmt.Fprintf(b, "// Code generated by \"go run ./cmd/genconst\"; DO NOT EDIT.\n")
	// Only the base name goes in: the vendored copy and a distribution's system
	// copy are the same file, and the generated source must not depend on where
	// it was read from. The banner names the file and the spec version, not the
	// vendor, because either header set can be the input.
	fmt.Fprintf(b, "// Source: %s, PKCS #11 v3.2 type header. See NOTICE.md for provenance.\n\n", filepath.Base(header))
	fmt.Fprintf(b, "package %s\n\n", pkg)
}

// render emits gofmt'd source for the parsed defines, grouping by macro prefix.
func render(pkg, header string, defines []define) ([]byte, error) {
	var b bytes.Buffer
	writeBanner(&b, pkg, header)
	fmt.Fprintf(&b, "const (\n")

	prevPrefix := ""
	for _, d := range defines {
		if p := prefix(d.name); p != prevPrefix {
			if prevPrefix != "" {
				b.WriteByte('\n')
			}
			prevPrefix = p
		}
		fmt.Fprintf(&b, "\t%s = %s\n", d.name, d.value)
	}
	fmt.Fprintf(&b, ")\n")

	return format.Source(b.Bytes())
}

// renderErrors emits a map from every CKR_ return value to its symbolic name,
// used by (cryptoki.Error).Error. It returns the source and the entry count.
func renderErrors(pkg, header string, defines []define) ([]byte, int, error) {
	values, err := evaluate(defines)
	if err != nil {
		return nil, 0, err
	}
	type entry struct {
		value uint64
		name  string
	}
	var entries []entry
	for _, d := range defines {
		if !strings.HasPrefix(d.name, "CKR_") {
			continue
		}
		v, ok := values[d.name]
		if !ok {
			continue
		}
		entries = append(entries, entry{v, d.name})
	}
	// Sorted by value so the table does not depend on the order in which a
	// header set happens to list the macros.
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].value != entries[j].value {
			return entries[i].value < entries[j].value
		}
		return entries[i].name < entries[j].name
	})

	var b bytes.Buffer
	writeBanner(&b, pkg, header)
	fmt.Fprintf(&b, "// ckrNames maps a Cryptoki CK_RV return value to its CKR_ symbol.\n")
	fmt.Fprintf(&b, "var ckrNames = map[Error]string{\n")

	for _, e := range entries {
		fmt.Fprintf(&b, "\t%s: %q,\n", e.name, e.name)
	}
	fmt.Fprintf(&b, "}\n")

	src, err := format.Source(b.Bytes())
	return src, len(entries), err
}

// renderAttributes emits a map from every CK_ATTRIBUTE_TYPE value the header
// defines to the one CKA_ symbol cryptoki.AttributeName reports for it. It
// returns the source and the entry count.
//
// Two header names can share a value, and a Go map literal cannot hold the same
// key twice, so each value gets exactly one name:
//
//   - A define whose value is another macro's name is an alias kept for source
//     compatibility (CKA_SUB_PRIME_BITS is CKA_SUBPRIME_BITS); it never takes
//     the value over from the name it aliases.
//   - Otherwise a later define supersedes an earlier one with the same value,
//     which is how the header introduces a replacement name: CKA_EC_PARAMS
//     follows the deprecated CKA_ECDSA_PARAMS.
//   - The names in hiddenAttributeAliases are skipped outright, so the PKCS #11
//     spelling is reported even when the header set only knows NSS's spelling.
func renderAttributes(pkg, header string, defines []define) ([]byte, int, error) {
	values, err := evaluate(defines)
	if err != nil {
		return nil, 0, err
	}

	names := map[uint64]string{}
	for _, d := range defines {
		if !strings.HasPrefix(d.name, "CKA_") {
			continue
		}
		if hiddenAttributeAliases[d.name] {
			continue
		}
		v := values[d.name]
		if _, seen := names[v]; !seen {
			names[v] = d.name
		} else if isIdentifier(d.value) {
			continue
		} else {
			names[v] = d.name
		}
	}
	// Sorted by value so the table does not depend on the order in which a
	// header set happens to list the attributes.
	order := make([]uint64, 0, len(names))
	for v := range names {
		order = append(order, v)
	}
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })

	var b bytes.Buffer
	writeBanner(&b, pkg, header)
	fmt.Fprintf(&b, "// ckaNames maps a CK_ATTRIBUTE_TYPE to the CKA_ symbol AttributeName reports\n")
	fmt.Fprintf(&b, "// for it. A value the header gives two names maps to the current one.\n")
	fmt.Fprintf(&b, "var ckaNames = map[uint]string{\n")
	for _, v := range order {
		fmt.Fprintf(&b, "\t%s: %q,\n", names[v], names[v])
	}
	fmt.Fprintf(&b, "}\n")

	src, err := format.Source(b.Bytes())
	return src, len(order), err
}

// evaluate computes the numeric value of every define whose translated value is
// an integer literal, another define's name, or a parenthesised "|" of those,
// which are the forms pkcs11t.h uses for constants. It fails if a CKA_ define
// has any other form, so that a header change cannot silently drop an attribute
// from the generated name table.
func evaluate(defines []define) (map[string]uint64, error) {
	values := map[string]uint64{}
	// The defines are sorted by name, so a value that refers to another macro
	// can precede it (CKA_ALLOWED_MECHANISMS uses CKF_ARRAY_ATTRIBUTE). Resolve
	// to a fixed point instead of relying on header order.
	pending := defines
	for len(pending) > 0 {
		var next []define
		for _, d := range pending {
			if v, ok := evalExpr(d.value, values); ok {
				values[d.name] = v
			} else {
				next = append(next, d)
			}
		}
		if len(next) == len(pending) {
			break
		}
		pending = next
	}
	for _, d := range pending {
		if strings.HasPrefix(d.name, "CKA_") {
			return nil, fmt.Errorf("%s: cannot evaluate value %q", d.name, d.value)
		}
	}
	return values, nil
}

// evalExpr evaluates one translated define value against the values known so
// far. It reports false for any form other than a literal, a name or "|".
func evalExpr(expr string, known map[string]uint64) (uint64, bool) {
	e := strings.TrimSpace(expr)
	if strings.HasPrefix(e, "(") && strings.HasSuffix(e, ")") {
		e = e[1 : len(e)-1]
	}
	var total uint64
	for _, term := range strings.Split(e, "|") {
		term = strings.TrimSpace(term)
		if v, err := strconv.ParseUint(term, 0, 64); err == nil {
			total |= v
			continue
		}
		v, ok := known[term]
		if !ok {
			return 0, false
		}
		total |= v
	}
	return total, true
}

// identRE matches a bare C macro name.
var identRE = regexp.MustCompile(`^[A-Za-z_][0-9A-Za-z_]*$`)

// isIdentifier reports whether a translated define value is a bare macro name,
// that is, whether the define is an alias for another one.
func isIdentifier(v string) bool {
	return identRE.MatchString(strings.TrimSpace(v))
}

// prefix returns the leading token of a macro name up to its first underscore,
// e.g. "CKM" for "CKM_ML_KEM". It is used only to insert blank-line grouping.
func prefix(name string) string {
	if i := strings.IndexByte(name, '_'); i >= 0 {
		return name[:i]
	}
	return name
}
