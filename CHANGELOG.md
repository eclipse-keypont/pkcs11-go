<!--
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
SPDX-License-Identifier: MIT
-->

# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versions here describe the Go API of the `cryptoki` and `p11` packages. They are
independent of the PKCS #11 specification revision the binding targets, which is
[OASIS PKCS #11 v3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html).

## [Unreleased]

### Fixed

- The `cryptoki` package now compiles on Windows. The Cryptoki structures are
  byte-packed there, and cgo omits the fields that packing leaves misaligned
  (`CK_MECHANISM.pParameter`, `CK_ATTRIBUTE.pValue` and others), so the Go code
  naming them did not build. Those fields are now accessed through C helpers in
  `shim.h`, and structure sizes come from C, because Go rounds a packed
  `CK_ECDH1_DERIVE_PARAMS` up from 28 to 32 bytes and a module rejects that
  length. The layout passed to modules on other platforms is unchanged. The
  `windows/amd64` CI build job is enabled again.

## [1.6.3] - 2026-12-15

### Added

- `p11/example_test.go` and `cryptoki/example_test.go`: the worked examples the
  README used to carry as one 130-line snippet now live as Go examples, compiled
  by the test suite and rendered by pkg.go.dev. Two of them carry an `// Output:`
  comment and run in `go test`; the rest need a token, so they compile only.
  `README.md` links to them instead of duplicating them, which is what stops the
  documented API from drifting from the real one.
- `CONTRIBUTING.md` and `docs/packaging.md`, `docs/releasing.md`: the checks CI
  runs, the repack recipe for archives that cannot ship the OASIS headers, and
  the verification/release-bump rules, moved out of the README.

### Fixed

- The loader no longer reads a function list that reports a version other than
  3.2 as a `CK_FUNCTION_LIST_3_2`. It used to accept any list reporting 3.2 or
  later, including a newer 3.x or any 4.x, from a module's default interface,
  and then send every call through it, the common 2.x entry points included.
  Nothing promises that a newer list starts with the 3.2 layout. The PKCS #11
  v3.3 working-draft headers insert the new v3.3 functions among the existing
  entries: in them the 2.x `CK_FUNCTION_LIST` grows from 68 to 82 entries and
  `C_SignInit` moves from slot 42 to 49. A module built from those headers would
  have had its calls sent to the wrong functions. The list is now used as a 3.2
  list only when it reports exactly 3.2.

### Changed

- The v3.2 interface is looked for in three places, in order:
  `C_GetInterface("PKCS 11", {3, 2})`, the module's default interface, and now
  `C_GetInterfaceList`. The new last step finds the 3.2 interface of a module
  that refuses lookups by version and whose default interface is a newer
  version.
- A module that offers only a newer interface (3.3, 4.0) and no 3.2 interface
  now reports `SupportsV32() == false`. Its common entry points go through the
  2.x list from `C_GetFunctionList`, as before, and the v3.2-only methods return
  `CKR_FUNCTION_NOT_SUPPORTED`. Before, such a module reported `true` and every
  call was routed through a list whose layout was not known.
- PKCS #11 v3.2 remains the version this binding targets. v3.3 is still a
  working draft, so a layout other than 3.2 is not supported until it is
  published.
- `README.md` restructured from 608 to about 250 lines: one Quick start instead
  of a combined snippet, `go get` added, the duplicate "Building from the
  headers" merged into the header section, the four "run a CI check" sections
  folded into `CONTRIBUTING.md`, the layout tree refreshed, and all link
  definitions collected at the end.
- `SECURITY.md` rewritten to the Eclipse Foundation section names and cut from
  112 to about 90 lines. The "Supported versions" table named `v1.2.x` as active
  development and `v1.1.x` as receiving fixes until 1.2.0 shipped, five minors
  after the fact; it is now one sentence of practice — fixes land on `main` and
  ship in the next tagged release, with no long-term-support branch.
- One copyright holder, in one form: `2026 Contributors to the Eclipse KeyPont
  project` in every `SPDX-FileCopyrightText` tag, and `Copyright (c) 2026
  Contributors to the Eclipse KeyPont project` in `LICENSE` and
  `LICENSES/MIT.txt`, whose MIT notice clause is what the grant hangs on. The
  tags drop the `Copyright (c)` prefix because the tag already states it — the
  form the [REUSE FAQ](https://reuse.software/faq/#standard-copyright) recommends.
  `README.md` no longer claimed a second holder, `Copyright © 2026 The Eclipse
  Foundation.`, that existed nowhere else in the tree, and no longer scoped the
  MIT grant to "the Go code and `internal/headers/platform.h`" — that phrasing
  read as an inventory and left `cryptoki/testdata/*.c` and the `*.md` files
  looking exempt. The one exception is the three vendored OASIS headers, and it
  is now stated as one. `make reuse` fails if a notice drifts from the holder or
  loses the OASIS exception (#80).

## [1.6.2] - 2026-12-11

### Changed

- Build and check toolchain bumped from `go1.27.4` to `go1.27.5` in
  `.go-version`, the file CodeQL, fuzz, gosec, govulncheck and lint read through
  `go-version-file: .go-version`, and therefore the toolchain the release gates
  run on. `go1.27.5` is the security release of 2026-12-08: it fixes
  `GO-2026-7038` (`CVE-2026-97050`), excessive memory consumption from unused
  JSON errors when decoding in `encoding/json` — present in `go1.27.5` only,
  with no 1.26 backport — and five `net/http`, `net/http/httputil`, `mime` and
  `mime/multipart` advisories (`GO-2026-7037`, `GO-2026-7039`, `GO-2026-7049`,
  `GO-2026-7051`, `GO-2026-7052`) fixed in `go1.26.12` and `go1.27.5`. None is
  reachable from this module: it has no dependencies outside the standard
  library and does not import `encoding/json`, so `govulncheck` reported zero
  reachable vulnerabilities on `go1.27.4`. The point of the bump is that the
  scanners should not themselves run on a toolchain carrying known advisories.
  The `go` directive in `go.mod` stays at `1.21.0` — it is the floor a consumer
  compiles against, not this project's build toolchain (#70).

## [1.6.1] - 2026-12-11

### Fixed

- `internal/headers/platform.h` no longer carries its include target in a macro
  named `PKCS11_H`. A macro keeps its value while the file it names is being
  read, so a PKCS #11 header whose include guard is spelled `PKCS11_H` would see
  the guard as already defined, skip its whole body, and the `#undef` that
  follows would leave nothing behind: the only symptom is cgo failing to
  resolve every `C.CK_*` type, which reads like a cgo defect rather than an
  empty translation unit. Both header sets this module builds against — the
  vendored OASIS headers and NSS — guard with `_PKCS11_H_`, so nothing failed.
  The macro is now `PKCS11_HEADER_INCLUDE` and the reason is recorded at the
  include site, so it is not renamed back. No behavioural change: the generated
  constants are unchanged.

## [1.6.0] - 2026-12-10

### Fixed

- `cmd/genconst` now emits both spellings of the names that header sets spell
  differently: the six `CKA_TRUST_*` attributes that NSS calls
  `CKA_PKCS_TRUST_*`, and `CKF_MULTI_MESSAGE`/`CKF_MULTI_MESSGE`. A Debian
  build, which regenerates from NSS's `pkcs11t.h`, therefore exports the same
  constants as one generated from the vendored OASIS headers, and `AttributeName`
  reports the PKCS #11 spelling in both. NSS internals that are not PKCS #11
  constants (`CKK_INVALID_KEY_TYPE`, `CK_PKCS5_PBKD2_PARAMS_PTR_BOUNDARY`) are
  no longer exported.
- `cmd/genconst` output no longer depends on which header set it read. Integer
  literals are folded to one case, macros are emitted in name order, the
  attribute and error tables are ordered by value, an alias always leaves the
  value on the PKCS #11 spelling, and the per-constant trailing comments are no
  longer copied (NSS words them differently). Regenerating from NSS's
  `pkcs11t.h` now produces byte-identical `zconst.go`, `zerror.go` and
  `zattr.go`, which `make repack-check` asserts with `cmp`. The committed files
  lose their trailing comments as a result, and the banner now names the header
  file and the specification revision rather than OASIS.

## [1.5.2] - 2026-12-10

### Fixed

- `cmd/genconst` can now regenerate `zconst.go`, `zerror.go` and `zattr.go`
  from NSS's `pkcs11t.h`, as Debian must do after removing the OASIS headers
  (#64). NSS defines the platform macros `CK_PTR` (`*`) and `CK_NULL_PTR` in
  that header; `CK_PTR` was copied into the Go const block and generation
  failed with `expected '==', found '='`. Both are now skipped, so the generated
  API matches whichever header set it is generated from, and a value that is
  not a constant expression is reported by macro name. Output from the vendored
  OASIS headers is unchanged.
- The tests' C mock modules now build when the vendored OASIS headers have been
  repacked out: they used `-I internal/headers` only and found no `pkcs11.h`.
  The compile helper, previously copied three times, is now
  `internal/mockmodule`, which falls back to `pkg-config --cflags nss` and
  system-header mode when the vendored `pkcs11.h` is absent.

### Changed

- The README's recipe for distributions that cannot ship the OASIS headers now
  describes what Debian's build needs and what has been checked against it:
  deleting the build-tag line instead of passing `-tags` (packages that depend
  on this one cannot pass it), regenerating the `z*.go` files from NSS's
  `pkcs11t.h`, and listing `libnss3-dev` and `pkg-config` as dependencies of
  the package that ships the Go source.

### Added

- `make repack-check` replays that recipe in a scratch copy: OASIS headers and
  generated files removed, build tag dropped, constants regenerated from the
  system `pkcs11t.h`, then vet, build and test. CI runs it in a `debian:sid`
  container on every pull request.

## [1.5.1] - 2026-12-09

### Changed

- `go.mod` no longer carries a `toolchain` directive. It named go1.27.4, so
  every consumer's go command offered — or, where `GOTOOLCHAIN` allowed it,
  silently performed — a toolchain switch while building this module, even
  though the `go` directive's floor is 1.21.0 and the binding builds on it. The
  Go version this project's own CI uses is still pinned in `.go-version`, which
  the workflows now read instead of `go.mod`.

## [1.5.0] - 2026-12-09

### Added

- Opt-in `pkcs11_system_headers` build tag: compiles the cgo binding against
  the PKCS #11 headers installed on the build machine (NSS, Network Security
  Services, Mozilla's cryptography library, via `pkg-config: nss`, which also
  brings in the NSPR include directory) instead of the vendored OASIS ones. Intended for distributions that cannot ship the OASIS files — Debian
  packaging, see #64 — and built and tested by CI next to the default mode.
  `make build-system-headers`, `make vet-system-headers` and
  `make test-system-headers` wrap the tagged commands. The default build is
  unchanged; `NOTICE.md` records the NSS/MPL-2.0 and RSA notices.
- REUSE 3.3 compliance: every file declares `SPDX-FileCopyrightText` and
  `SPDX-License-Identifier`, the licence texts live in `LICENSES/`, and the three
  vendored OASIS headers — which must stay byte-for-byte verbatim — are declared
  in `internal/headers/REUSE.toml` under the local identifier
  `LicenseRef-OASIS-IPR-Policy` (the OASIS IPR Policy is not on the SPDX License
  List). `LICENSES/MIT.txt` is a verbatim copy of `LICENSE`, and `make reuse`
  fails if the two drift apart. `make reuse` and a CI REUSE workflow lint it;
  `NOTICE.md` explains the layout and why REUSE does not replace repacking.
- Repack recipe for distributions that cannot ship the OASIS headers: the three
  directory-qualified paths to exclude, a `Files-Excluded` header and the
  `GOFLAGS=-tags=pkcs11_system_headers` line for a Debian package, the
  `libnss3-dev` / `pkg-config` build dependencies, and the caveat that repacking
  needs the source archive rather than the module proxy zip. `NOTICE.md` links to
  it from its REUSE section; the recipe lives under Packaging in the README.

### Changed

- All copyright notices use one string, `Copyright (c) 2026 The Eclipse
  Foundation and pkcs11-go Contributors`. The per-file SPDX headers said
  "Authors" while `LICENSE` said "Contributors"; both named the same holders, so
  this is a wording change only and carries no licensing effect. One spelling
  means an SPDX or REUSE report collects a single holder.

## [1.4.3] - 2026-12-09

### Changed

- `go.mod` no longer carries a `toolchain` directive. It named go1.27.4, so
  every consumer's go command offered — or, where `GOTOOLCHAIN` allowed it,
  silently performed — a toolchain switch while building this module, even
  though the `go` directive's floor is 1.21.0 and the binding builds on it. The
  Go version this project's own CI uses is still pinned in `.go-version`, which
  the workflows now read instead of `go.mod`.

## [1.4.2] - 2026-12-07

### Fixed

- `cryptoki` builds on 32-bit targets (`linux/386`, `linux/arm`). Four places
  passed a `CK_ULONG` length where the C side takes a `size_t` — `ck_memzero`
  in `zfree`, plus `cMalloc` in `outOp` and `EncapsulateKey` and `calloc` in
  `GetAttributeValue`. Go's cgo type checker rejects that because the two C
  typedefs are distinct Go types of the same width under ILP32; under LP64 and
  on Windows the conversions were no-ops and compiled silently. The lengths are
  now widened by `ck_size` (see `cryptoki/shim.h`), which cannot narrow.
  Reported by Simon Josefsson for the Debian i386 build (#58).

### Changed

- CI now builds `linux/386` (and runs the unit tests on it), `linux/arm`
  (armv7), `linux/arm64`, `linux/riscv64` and `linux/s390x` (big-endian), and
  runs the macOS job on both the Apple silicon and Intel images, pinned instead
  of following `macos-latest`.

## [1.4.1] - 2026-12-07

### Security

- `cryptoki.New` now refuses a module path that contains a NUL byte. `C.CString`
  stops at the first NUL, while `filepath.IsAbs`, the callers' `filepath.Clean` and an
  allow-list comparison all see the whole string, so the dynamic loader would open a
  prefix of the path — the library that loaded was not the library that was validated.
  `New` returns an error naming the offset of the NUL. The absolute-path check and its
  wording are unchanged and still come first.
- `GetAttributeValue` now guards its `CK_ATTRIBUTE` array size computation, as
  `cAttributes` already did. On a 32-bit target an attribute count large enough to wrap
  `n * sizeof(CK_ATTRIBUTE)` allocated a too-small block while `unsafe.Slice` described
  `n` elements, so the binding wrote past the allocation. Both callers share one
  helper, which panics with the attribute count instead of continuing; `cAttributes`'
  panic message is unchanged.

## [1.4.0] - 2026-12-03

### Added

- `NewSignAdditionalContext` builds the `CK_SIGN_ADDITIONAL_CONTEXT` parameters for
  `CKM_ML_DSA`, `CKM_SLH_DSA` and the fixed pre-hash variants (`CKM_HASH_ML_DSA_SHA256`,
  `CKM_HASH_SLH_DSA_SHAKE128`, ...): the hedge preference and an optional context string
  bound to the signature.
- `NewHashSignAdditionalContext` builds the `CK_HASH_SIGN_ADDITIONAL_CONTEXT` parameters
  for `CKM_HASH_ML_DSA` and `CKM_HASH_SLH_DSA`, which add the mechanism type of the hash
  used to digest the message.

  Both return an error for a context over 255 bytes (the FIPS 204 and FIPS 205 limit) or
  an unknown hedge variant, and `NewHashSignAdditionalContext` also for a hash other than
  SHA-224, SHA-256, SHA-384, SHA-512 or SHA3-224 through SHA3-512, the digests PKCS #11 v3.2
  names for its pre-hash mechanisms.

### Fixed

- `cryptoki` builds on macOS again. Secret buffers were scrubbed with `explicit_bzero`,
  which macOS does not provide; they now use `memset_s` there.

## [1.3.0] - 2026-11-26

### Security

- An operation the binding gives up on part-way is now ended on the session. When a module
  reported an output over the 64 MiB limit, or kept answering `CKR_BUFFER_TOO_SMALL`, the
  call failed but the operation stayed active, so every later `C_*Init` of the same kind on
  that session failed with `CKR_OPERATION_ACTIVE`. The binding now ends it with
  `C_SessionCancel`, or with a `C_*Init` call that has a NULL mechanism, the v3.0
  convention. A module that supports neither, including any module without a v3.2
  interface, keeps the operation, and the error then wraps the new `ErrOperationActive` so
  the caller can close the session.
- Every method that passes a template to the module now refuses an attribute whose value is
  itself a template (`CKA_WRAP_TEMPLATE`, `CKA_UNWRAP_TEMPLATE`, `CKA_DERIVE_TEMPLATE`,
  `CKA_ENCAPSULATE_TEMPLATE`, `CKA_DECAPSULATE_TEMPLATE`, and any other array attribute
  except `CKA_ALLOWED_MECHANISMS`). The binding passes values as flat bytes, and a module
  reads such a value as `CK_ATTRIBUTE` structures that hold pointers. `GetAttributeValue`
  already refused them.
- `p11`'s `Session.FindSecretKey` and `Session.FindPrivateKey` now find only private
  objects (`CKA_PRIVATE = true`). Only a logged-in user can create a private object, while
  many tokens let any R/W session create a public one, so a public key carrying the
  requested label no longer stands in for the real one. `FindPublicKey` cannot apply this
  check, since public keys are public objects; its documentation now says to check a found
  public key against something trusted.
- The mechanism policy now judges the digests named inside a raw `Parameter` as well as a
  structured one: the OAEP and PSS hash and MGF, the KDF of ECDH1, ECMQV and the ECDH AES
  key wraps, the PRF of HKDF and SP 800-108, and the hash of HashML-DSA and HashSLH-DSA.
  The parameter is decoded with the platform's C struct layouts. While a policy is
  installed, a raw parameter that cannot be decoded is refused: one shorter than its
  struct, and one for `CKM_RSA_AES_KEY_WRAP`, whose OAEP digests sit behind a pointer.
- `RejectWeakMechanisms` now also refuses MD2-RSA and the MD2 key derivation, RIPEMD-128,
  `CKM_SHA_1_KEY_GEN`, RC2-CBC-PAD, the single-DES feedback modes and `ENCRYPT_DATA`
  derivations, CDMF, CAST and CAST3, SKIPJACK and KEA, the LYNKS and SET key wraps, the
  SSLv3 and TLS 1.0/1.1 key derivations and PRF, and the remaining PBE and PBA schemes on
  MD5 and SHA-1. Three-key triple DES, CAST5, IDEA, Blowfish and vendor-defined
  mechanisms stay allowed; install an allow-list for a stricter policy.
- `GCMParams.IV` and `GCMParams.Free` no longer take a pointer or a length from the
  `CK_GCM_PARAMS` struct, which the module may write to. A module that enlarged `ulIvLen`
  or `ulAADLen` made them read, and scrub, past the IV and AAD allocations. They now use
  the sizes `GCMParams` allocated; `IV` still honours a shorter `ulIvLen`.
- Counts and lengths a module reports are now checked before the binding indexes or
  allocates with them: the second-pass counts of `GetSlotList` and `GetMechanismList`
  against the list they were given, the count of `FindObjects` against its buffer, and the
  value lengths of `GetAttributeValue` against the 64 MiB limit. A module that reported
  more made the binding panic.
- A variable-length output whose data pass reports more bytes than the capacity it was
  given is now an error. When the sizing pass reported no output, the one-byte buffer
  allocated for the data pass could be returned without the module having written it.
- `EncapsulateKey` now refuses an empty ciphertext and a missing key handle. A sizing pass
  that reported no ciphertext left the data pass with a NULL buffer, which only asks for
  the length again, and the call returned success with no ciphertext.
- A function-list entry the module leaves NULL now answers `CKR_FUNCTION_NOT_SUPPORTED`
  instead of being called, which crashed the process.
- `p11`'s `Session.FindObjects` now stops with an error after 1,048,576 objects. A search
  ends only when the module returns an empty batch, so a module that never did kept the
  call looping and allocating.

### Added

- `Ctx.SessionCancel` (`C_SessionCancel`).
- `ErrOutputTooLarge`, wrapped by the error for an output over the 64 MiB limit, and
  `ErrOperationActive`, wrapped when an operation the binding gave up on is still active
  on the session.

### Changed

- `NewMechanismWithParams` no longer panics when the installed mechanism policy rejects a
  digest its parameter names (the OAEP or PSS hash and MGF, the ECDH1 KDF). The operation the
  `Mechanism` is used for returns the policy's error instead, as it already did. Those digests
  often come from data, such as the `alg` header of a JWE, and the panic let that data crash
  the process. A mechanism the policy rejects outright still panics, as with `NewMechanism`.
- A `nil` entry in a template is now an error rather than a panic.
- The `GCMParams` documentation now says that the caller owns the parameter block's
  lifetime until `Encrypt`/`Decrypt` has finished: `Free` defers only while an Init call
  is in flight. Two entries in the 1.2.0-rc1 and 1.2.0 notes below that claimed it covered
  the whole operation are corrected here.
- `p11`: `FindSecretKey` and `FindPrivateKey` no longer find a key with
  `CKA_PRIVATE = false`. Keys this package creates are private by default. For a key that
  is not, call `FindObject` with an explicit template.
- Build and test toolchain bumped from `go1.27.3` to `go1.27.4` (`toolchain` directive in
  `go.mod` and `.go-version`). go1.27.4 fixes `GO-2026-6859` in `net/http`, which
  `govulncheck` flagged on go1.27.3. CI reads the toolchain through
  `go-version-file: go.mod`.

### Fixed

- `GetAttributeValue` can read `CKA_ALLOWED_MECHANISMS` again. It carries
  `CKF_ARRAY_ATTRIBUTE` but is a flat array of mechanism types, not a template, and was
  refused along with the templates.

## [1.2.0] - 2026-10-26

The final release of the 1.2.0 line. This section lists everything since [1.1.1],
including the changes first published in [1.2.0-rc1] through [1.2.0-rc4].

### Added

- `cryptoki.MechanismPolicy` (interface) and `cryptoki.MechanismPolicyFunc`
  (adapter), with `SetMechanismPolicy` to install a process-wide policy and
  `RejectWeakMechanisms` as a ready-made policy that refuses MD2/MD5/SHA-1,
  single-DES, RC2/RC4, and the SSLv3 MACs. `NewMechanism` and
  `NewMechanismWithParams` consult the policy and panic on a rejected mechanism,
  so a weak-algorithm selection fails at construction rather than at the token.
  The default (nil) policy permits every mechanism.
- `cryptoki.GCMParamsSize` — the size of the native `CK_GCM_PARAMS` (48 bytes on
  LP64), so callers can size a parameter block without importing `"C"`.
- `cryptoki.Mlock` and `cryptoki.Munlock` — best-effort page pinning of a byte
  slice (mlock/munlock) so secret material is not written to swap. Documented as
  defence-in-depth only: the Go GC may move or copy the backing array, so keep
  secrets inside the HSM where possible.
- `cryptoki.AttributeName`, which returns the `CKA_` symbol for an attribute type
  (`"CKA_LABEL"`), or a hex code for a type the header does not name, for use in logs
  and error messages. The names are generated from the OASIS v3.2 header by
  `cmd/genconst` into `cryptoki/zattr.go`, alongside the existing `CKR_` table. Where
  the header gives one value two names, the current one is reported: `CKA_EC_PARAMS`
  over the deprecated `CKA_ECDSA_PARAMS`, `CKA_SUBPRIME_BITS` over its alias
  `CKA_SUB_PRIME_BITS`. crypto11 uses it to render attribute sets instead of keeping
  its own copy of the names.
- `SECURITY.md`: how to report a vulnerability privately (GitHub private vulnerability
  reporting or the Eclipse Foundation security team), which versions receive fixes, and what
  is in scope for a binding that loads native PKCS #11 modules.

### Changed

- `p11.Session.CreateObject`, `GenerateKey`, and `GenerateKeyPair` now apply
  secure-by-default attributes for any the caller does not set:
  `CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`, and (for private/secret objects)
  `CKA_PRIVATE=true`. An explicit value always wins, so this only fills gaps; a
  caller that needs an extractable key must now set `CKA_EXTRACTABLE=true` itself.
- `p11.Session.Close` is idempotent, and `Object`/`SecretKey`/`PublicKey`/
  `PrivateKey` operations now fail fast with an error on a closed session instead
  of issuing calls on a dead handle.
- `cryptoki.NewPSSParams` rejects a negative salt length (panics, matching the
  constructor convention used elsewhere in the package).
- `cryptoki.GCMParams.Free` defers the native free while a GCM operation is in
  flight, so a caller cannot free the parameter block out from under an active
  `Encrypt`/`Decrypt`.
- The common (2.x) entry points now dispatch through the module's >= 3.2 function
  list when it advertises one, falling back to the base 2.x list otherwise.
- Build and test toolchain bumped from `go1.27.1` to `go1.27.3` (`toolchain`
  directive in `go.mod` and `.go-version`). go1.27.2 fixed the `net/http` and
  `net/http/internal/http2` standard-library vulnerabilities; go1.27.3 fixes the
  `crypto/x509` vulnerability `GO-2026-6809` ("distrust compromised intermediate
  certificates"). CI reads the toolchain through `go-version-file: go.mod`.
- **`gosec` pinned to a `master` commit** (`7157726`, `x/tools` v0.52.0) in
  `.github/workflows/gosec.yml` and the `Makefile`, instead of the v2.29.0 release. The
  v2.29.0 release links `golang.org/x/tools` v0.49.0, which cannot decode the go1.27.2
  export data (version 5 is greater than the maximum supported version 4) and fails the
  scan with an import error. Move back to a tagged release once one ships
  `x/tools` >= v0.50.0.
- CI's "generated files are up to date" check now covers `cryptoki/zerror.go` and
  `cryptoki/zattr.go` as well as `cryptoki/zconst.go`.

### Security

- `cAttributes` computed its native allocation size from an unbounded attribute
  count, so a count large enough to wrap the multiplication could make
  `unsafe.Slice` write out of bounds (CWE-190). The count is now bounds-checked
  against the output cap before allocating, and every `C.malloc` in the package
  panics on a NULL return rather than dereferencing it.
- `GetSlotList` and `GetMechanismList` now cap the module-reported count, and
  `EncapsulateKey` caps the reported ciphertext length, so a module cannot drive
  an unbounded native allocation (CWE-789).
- The four combined streaming operations (`DigestEncryptUpdate`,
  `DecryptDigestUpdate`, `SignEncryptUpdate`, `DecryptVerifyUpdate`) now scrub
  their input buffers before freeing them, matching the rest of the package
  (CWE-226).
- `cmd/genconst` now validates every translated macro value against a
  constant-expression allowlist and rejects comment introducers and function
  calls, so a tampered `pkcs11t.h` fails the build instead of injecting code into
  the generated source (CWE-94). Generated output is unchanged.
- Hardened `EncapsulateKey` against a module that reports a ciphertext length larger than
  the buffer it was given: the length is now checked against the allocation, and a key the
  module created on a failed data pass is destroyed.
- `p11` now applies the same secure defaults (`CKA_SENSITIVE`, `CKA_EXTRACTABLE`,
  `CKA_PRIVATE`) to keys created by `Unwrap`, `Derive`, `Encapsulate` and `Decapsulate` as
  it already did to `CreateObject`, `GenerateKey` and `GenerateKeyPair`.
- The mechanism policy set by `SetMechanismPolicy` is now enforced for every operation,
  including mechanisms built as struct literals and the digests named inside OAEP, PSS and
  ECDH1 parameters.
- `GetAttributeValue` now refuses `CKA_ENCAPSULATE_TEMPLATE` and
  `CKA_DECAPSULATE_TEMPLATE` as array attributes, and zeroes value buffers.

### Fixed

- `GCMParams` could be freed while an operation still referenced it; `Free` now
  tracks in-flight use and defers the free until the operation completes.
- **Zero-length input is passed as a valid buffer.** `Sign`, `Verify`, `Encrypt`,
  `Decrypt`, `Digest`, their `Update` variants, the combined dual-function calls,
  `VerifySignature*`, `DecapsulateKey`, `WrapKeyAuthenticated`/`UnwrapKeyAuthenticated`,
  `UnwrapKey`, `SeedRandom` and `SetOperationState` handed the module a NULL pointer for
  an empty slice. PKCS #11 does not promise that NULL is acceptable when the length is 0,
  and SoftHSM2 rejects it with `CKR_ARGUMENTS_BAD`, so the digest or signature of an
  empty message, and AES-GCM over associated data only, could not be computed. Every data
  input now gets a non-NULL buffer with length 0. This replaces the one-off workaround
  `SignUpdate` and `VerifyUpdate` already carried. Mechanism parameters, attribute
  values and PINs are unchanged, since for those NULL means "absent".
- **A module's v3.2 interface is found when it is not the default.** The loader called
  `C_GetInterface("PKCS 11", NULL, …)`, which returns the module's *default* interface. A
  module whose default is 3.0 but which also implements 3.2 was therefore reported by
  `SupportsV32` as lacking it, and the v3.2 calls (ML-KEM encapsulation, `VerifySignature`,
  authenticated wrapping) failed with `CKR_FUNCTION_NOT_SUPPORTED`. The loader now asks for
  version 3.2 by name first and falls back to the default interface. A mock module built by
  the new `TestInterfaceNegotiation` covers both paths and a 3.0-only module.
- **`CK_UNAVAILABLE_INFORMATION` on Windows.** A module writes it as ~0 in the width of
  `CK_ULONG`, which is 32 bits on Windows, while the Go constant is `^uint(0)`, 64 bits
  everywhere. The session counters and memory fields of `TokenInfo`, and the result of
  `GetObjectSize`, therefore never compared equal to `CK_UNAVAILABLE_INFORMATION` on Windows:
  a token reporting "unavailable" read as 4294967295. Those values are now mapped to the Go
  constant on every platform.
- **`Finalize` wakes a blocking `WaitForSlotEvent`.** `WaitForSlotEvent` without
  `CKF_DONT_BLOCK` blocks in `C_WaitForSlotEvent` until a token event, and held the `Ctx`
  read lock for the whole call. `Finalize` takes the write lock, so it waited for a wait
  that only it could end; once `Finalize` was queued for the write lock, every other call
  on the `Ctx` queued behind it and the module froze. `WaitForSlotEvent` now drops the lock
  before it calls into the module and registers itself so that `Destroy` does not unload
  the library under a wait still running in it. No API or security change.

### Known limitations

- `Mlock`/`Munlock` are best effort and cannot make a Go slice a reliable secret
  store (the GC may move the backing array). Prefer non-extractable, sensitive
  keys held in the HSM.
- The Windows cgo build and the SoftHSM integration job are disabled in CI
  (`if: false` in `ci.yml`) pending fixes, so this release is verified by unit
  tests, lint, and the vulnerability and fuzz jobs only. Note that the CK_ULONG
  work above targets Windows' LLP64 width but is not currently exercised by a
  Windows CI run.

## [1.2.0-rc4] - 2026-10-20

### Security

- Hardened `EncapsulateKey` against a module that reports a ciphertext length larger than
  the buffer it was given: the length is now checked against the allocation, and a key the
  module created on a failed data pass is destroyed.
- `p11` now applies the same secure defaults (`CKA_SENSITIVE`, `CKA_EXTRACTABLE`,
  `CKA_PRIVATE`) to keys created by `Unwrap`, `Derive`, `Encapsulate` and `Decapsulate` as
  it already did to `CreateObject`, `GenerateKey` and `GenerateKeyPair`.
- The mechanism policy set by `SetMechanismPolicy` is now enforced for every operation,
  including mechanisms built as struct literals and the digests named inside OAEP, PSS and
  ECDH1 parameters.
- `GetAttributeValue` now refuses `CKA_ENCAPSULATE_TEMPLATE` and
  `CKA_DECAPSULATE_TEMPLATE` as array attributes, and zeroes value buffers.

### Added

- `SECURITY.md`: how to report a vulnerability privately (GitHub private vulnerability
  reporting or the Eclipse Foundation security team), which versions receive fixes, and what
  is in scope for a binding that loads native PKCS #11 modules.
- `cryptoki.AttributeName`, which returns the `CKA_` symbol for an attribute type
  (`"CKA_LABEL"`), or a hex code for a type the header does not name, for use in logs
  and error messages. The names are generated from the OASIS v3.2 header by
  `cmd/genconst` into `cryptoki/zattr.go`, alongside the existing `CKR_` table. Where
  the header gives one value two names, the current one is reported: `CKA_EC_PARAMS`
  over the deprecated `CKA_ECDSA_PARAMS`, `CKA_SUBPRIME_BITS` over its alias
  `CKA_SUB_PRIME_BITS`. crypto11 uses it to render attribute sets instead of keeping
  its own copy of the names.

### Changed

- CI's "generated files are up to date" check now covers `cryptoki/zerror.go` and
  `cryptoki/zattr.go` as well as `cryptoki/zconst.go`.

### Fixed

- **Zero-length input is passed as a valid buffer.** `Sign`, `Verify`, `Encrypt`,
  `Decrypt`, `Digest`, their `Update` variants, the combined dual-function calls,
  `VerifySignature*`, `DecapsulateKey`, `WrapKeyAuthenticated`/`UnwrapKeyAuthenticated`,
  `UnwrapKey`, `SeedRandom` and `SetOperationState` handed the module a NULL pointer for
  an empty slice. PKCS #11 does not promise that NULL is acceptable when the length is 0,
  and SoftHSM2 rejects it with `CKR_ARGUMENTS_BAD`, so the digest or signature of an
  empty message, and AES-GCM over associated data only, could not be computed. Every data
  input now gets a non-NULL buffer with length 0. This replaces the one-off workaround
  `SignUpdate` and `VerifyUpdate` already carried. Mechanism parameters, attribute
  values and PINs are unchanged, since for those NULL means "absent".
- **A module's v3.2 interface is found when it is not the default.** The loader called
  `C_GetInterface("PKCS 11", NULL, …)`, which returns the module's *default* interface. A
  module whose default is 3.0 but which also implements 3.2 was therefore reported by
  `SupportsV32` as lacking it, and the v3.2 calls (ML-KEM encapsulation, `VerifySignature`,
  authenticated wrapping) failed with `CKR_FUNCTION_NOT_SUPPORTED`. The loader now asks for
  version 3.2 by name first and falls back to the default interface. A mock module built by
  the new `TestInterfaceNegotiation` covers both paths and a 3.0-only module.
- **`CK_UNAVAILABLE_INFORMATION` on Windows.** A module writes it as ~0 in the width of
  `CK_ULONG`, which is 32 bits on Windows, while the Go constant is `^uint(0)`, 64 bits
  everywhere. The session counters and memory fields of `TokenInfo`, and the result of
  `GetObjectSize`, therefore never compared equal to `CK_UNAVAILABLE_INFORMATION` on Windows:
  a token reporting "unavailable" read as 4294967295. Those values are now mapped to the Go
  constant on every platform.
- **`Finalize` wakes a blocking `WaitForSlotEvent`.** `WaitForSlotEvent` without
  `CKF_DONT_BLOCK` blocks in `C_WaitForSlotEvent` until a token event, and held the `Ctx`
  read lock for the whole call. `Finalize` takes the write lock, so it waited for a wait
  that only it could end; once `Finalize` was queued for the write lock, every other call
  on the `Ctx` queued behind it and the module froze. `WaitForSlotEvent` now drops the lock
  before it calls into the module and registers itself so that `Destroy` does not unload
  the library under a wait still running in it. No API or security change.

## [1.2.0-rc3] - 2026-10-14

Re-cut of [1.2.0-rc2] on `main`. The rc3 tag was created on the `release/1.2.0`
branch; this section carries the identical content on `main`. See [1.2.0-rc2] for
the earlier re-cut note.

### Changed

- Build and test toolchain bumped from `go1.27.1` to `go1.27.2` (`toolchain` directive in
  `go.mod` and `.go-version`). go1.27.2 is a patch release that fixes the `net/http` and
  `net/http/internal/http2` standard-library vulnerabilities flagged by `govulncheck` on
  go1.27.1. CI reads the toolchain through `go-version-file: go.mod`.
- **`gosec` pinned to a `master` commit** (`7157726`, `x/tools` v0.52.0) in
  `.github/workflows/gosec.yml` and the `Makefile`, instead of the v2.29.0 release. The
  v2.29.0 release links `golang.org/x/tools` v0.49.0, which cannot decode the go1.27.2
  export data (version 5 is greater than the maximum supported version 4) and fails the
  scan with an import error. Move back to a tagged release once one ships
  `x/tools` >= v0.50.0.

## [1.2.0-rc2] - 2026-10-06

Re-cut of [1.2.0-rc1] on the `release/1.2.0` branch, based on `main` at
`d4c143c`. The rc1 tag was created on the `integration/security-fixes` branch,
which was squash-merged into `main` as `d4c143c`; the squash rewrote the branch
commits, so the rc1 tag pointed at a commit that is not in `main`'s history. rc2
carries the identical content and is tagged on `release/1.2.0`. See [1.2.0-rc1]
for the consolidated list of changes.

## [1.2.0-rc1] - 2026-10-01

Release candidate for 1.2.0: fixes the remaining findings from the consolidated
security review of the `cryptoki` and `p11` packages. It adds a mechanism policy,
secure-by-default key templates, and page-pinning helpers; the rest are internal
memory-safety, input-validation, and build-hardening fixes.

### Added

- `cryptoki.MechanismPolicy` (interface) and `cryptoki.MechanismPolicyFunc`
  (adapter), with `SetMechanismPolicy` to install a process-wide policy and
  `RejectWeakMechanisms` as a ready-made policy that refuses MD2/MD5/SHA-1,
  single-DES, RC2/RC4, and the SSLv3 MACs. `NewMechanism` and
  `NewMechanismWithParams` consult the policy and panic on a rejected mechanism,
  so a weak-algorithm selection fails at construction rather than at the token.
  The default (nil) policy permits every mechanism.
- `cryptoki.GCMParamsSize` — the size of the native `CK_GCM_PARAMS` (48 bytes on
  LP64), so callers can size a parameter block without importing `"C"`.
- `cryptoki.Mlock` and `cryptoki.Munlock` — best-effort page pinning of a byte
  slice (mlock/munlock) so secret material is not written to swap. Documented as
  defence-in-depth only: the Go GC may move or copy the backing array, so keep
  secrets inside the HSM where possible.

### Changed

- `p11.Session.CreateObject`, `GenerateKey`, and `GenerateKeyPair` now apply
  secure-by-default attributes for any the caller does not set:
  `CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`, and (for private/secret objects)
  `CKA_PRIVATE=true`. An explicit value always wins, so this only fills gaps; a
  caller that needs an extractable key must now set `CKA_EXTRACTABLE=true` itself.
- `p11.Session.Close` is idempotent, and `Object`/`SecretKey`/`PublicKey`/
  `PrivateKey` operations now fail fast with an error on a closed session instead
  of issuing calls on a dead handle.
- `cryptoki.NewPSSParams` rejects a negative salt length (panics, matching the
  constructor convention used elsewhere in the package).
- `cryptoki.GCMParams.Free` defers the native free while a GCM operation is in
  flight, so a caller cannot free the parameter block out from under an active
  `Encrypt`/`Decrypt`.
- The common (2.x) entry points now dispatch through the module's >= 3.2 function
  list when it advertises one, falling back to the base 2.x list otherwise.

### Security

- `cAttributes` computed its native allocation size from an unbounded attribute
  count, so a count large enough to wrap the multiplication could make
  `unsafe.Slice` write out of bounds (CWE-190). The count is now bounds-checked
  against the output cap before allocating, and every `C.malloc` in the package
  panics on a NULL return rather than dereferencing it.
- `GetSlotList` and `GetMechanismList` now cap the module-reported count, and
  `EncapsulateKey` caps the reported ciphertext length, so a module cannot drive
  an unbounded native allocation (CWE-789).
- The four combined streaming operations (`DigestEncryptUpdate`,
  `DecryptDigestUpdate`, `SignEncryptUpdate`, `DecryptVerifyUpdate`) now scrub
  their input buffers before freeing them, matching the rest of the package
  (CWE-226).
- `cmd/genconst` now validates every translated macro value against a
  constant-expression allowlist and rejects comment introducers and function
  calls, so a tampered `pkcs11t.h` fails the build instead of injecting code into
  the generated source (CWE-94). Generated output is unchanged.

### Fixed

- `GCMParams` could be freed while an operation still referenced it; `Free` now
  tracks in-flight use and defers the free until the operation completes.

### Known limitations

- `Mlock`/`Munlock` are best effort and cannot make a Go slice a reliable secret
  store (the GC may move the backing array). Prefer non-extractable, sensitive
  keys held in the HSM.
- The Windows cgo build and the SoftHSM integration job remain disabled in CI
  (`if: false` in `ci.yml`).

## [1.1.1] - 2026-09-17

Security release: fixes six findings from the Synapse hunt of the `cryptoki`
package. None change the exported Go API; all are internal cgo memory-safety,
input-validation, and loader-hardening fixes.

### Security

- `GetAttributeValue` scrubbed each attribute's buffer using the length the
  token wrote back (`ulValueLen`) rather than the size that was allocated, so a
  token that reported a larger length left the tail of the buffer unscrubbed and
  could steer the `zfree`/`ck_memzero` span past the allocation (CWE-787). The
  allocation size is now recorded separately from the `CK_ATTRIBUTE` and used for
  both scrubbing and the copy back into Go.
- `outOp` — the two-pass length-query helper behind `Encrypt`, `Decrypt`,
  `Digest`, `Sign`, `GenerateRandom`, and friends — freed its scratch buffer
  using the mutable `*CK_ULONG` the callback fills in, and trusted that same
  length when copying the result into Go. A token that grew the length on the
  data pass could make `C.GoBytes` read past the allocation (CWE-787). The
  allocation capacity is now saved before the callback and used for cleanup, and
  the returned length is bounds-checked against it.
- `GetAttributeValue` passed nested array attributes (`CKA_WRAP_TEMPLATE`,
  `CKA_UNWRAP_TEMPLATE`, `CKA_DERIVE_TEMPLATE`, `CKA_ALLOWED_MECHANISMS`, or any
  type with `CKF_ARRAY_ATTRIBUTE` set) to the native call with their `pValue`
  left uninitialized, since the Go side never allocates for the nested template
  (CWE-824). Array attributes are now rejected up front with an error rather than
  handed to the token.
- `outOp` returned an empty result immediately when the sizing pass reported zero
  bytes, skipping the data pass entirely — so a zero-length `Encrypt`/`Sign`/
  `Digest` never ran the operation and never checked its return code (CWE-345).
  The data pass now always runs (allocating at least one byte to advertise a
  non-nil buffer), and its return status is checked before returning.
- The Windows module loader used `LOAD_WITH_ALTERED_SEARCH_PATH`, which lets a
  PKCS #11 module's DLL dependencies resolve from the application's working
  directory and other untrusted search locations (CWE-427). `LoadLibraryExA` now
  uses `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`, so
  dependencies resolve only from the module's own directory and the system
  directory. An empty module path is rejected up front.

### Fixed

- The integration test harness (`setupToken`) initialized the first free slot
  unconditionally, which would erase an already-initialized token if one was
  present (CWE-20). It now inspects each slot's token info and refuses to proceed
  unless it finds one not marked `CKF_TOKEN_INITIALIZED`.

## [1.1.0] - 2026-09-04

The final release of the 1.1.0 line. This section lists everything since 1.0.0,
including the changes first published in [1.1.0-rc1].

### Added

- `ULongSize`, `ULongToBytes`, and `BytesToULong` in `cryptoki` — the CK_ULONG
  codec, previously private as `ckULong`, is now exported in both directions.
  Cryptoki returns attribute values at the token's CK_ULONG width (8 bytes under
  LP64, 4 under Windows' LLP64), while a Go `uint` is 64 bits everywhere, so
  callers had to import `"C"` for `sizeof(CK_ULONG)` or guess. Consumers can now
  decode a CK_ULONG without cgo. `BytesToULong` zero-extends a value shorter than
  a CK_ULONG (SoftHSM returns a 4-byte `CKA_PARAMETER_SET`) and ignores anything
  past the first one, so a quirky token cannot make a caller read off the end.
  Refs [eclipse-keypont/crypto11#103](https://github.com/eclipse-keypont/crypto11/pull/103),
  where reinterpreting an attribute value as a `*uint` left garbage in the high
  half on Windows and broke `FindAllKeyPairs`.
- Native Go fuzz targets for the CK_ULONG codec (`ULongToBytes` / `BytesToULong`)
  and for `NewAttribute`'s `[]byte` and `string` encoding — the pure-Go paths
  that handle arbitrary token-supplied bytes rather than the cgo call boundary.
  Also satisfies OpenSSF Scorecard's Fuzzing check.
- `fuzz.yml` workflow running each target well past its seed corpus, triggered
  by pushing a `v*-rc*` tag or via `workflow_dispatch`.
- This changelog. GitHub Release notes are generated from commits and live only
  on the Releases page; the changelog ships inside the module and the signed
  source archive, where auditors and `go get` consumers can actually reach it.

### Changed

- The version is now derived from the git tags instead of being declared in the
  source. `cryptoki/version.go`, the `Release` variable it held, and the `release`
  build tag are all gone: `make release BUMP=major|minor|patch|rc|final` computes
  the next version from the newest `v*` tag, `make next` previews it, and
  `make version` reports `git describe`. A hand-maintained constant could drift
  from the tag it was supposed to name — `Release` had sat at 0.1.0 while the
  repository was tagged v1.1.0-rc1 — and there is no longer a constant to drift.
  `PRE=rc1` keeps a pre-release identifier on a major/minor/patch bump, and
  `VERSION=x.y.z` overrides the arithmetic.

### Fixed

- `make release` and `make version` could not run at all: `cryptoki/version.go`
  redeclared the `Version` type already defined in `cryptoki/types.go`, so the
  package failed to compile under `-tags release`. Neither target compiles Go
  code any more, and `make release` additionally refuses to tag unless this file
  carries a dated section for the computed version and the tag is unused.
- Makefile tool guards passed on a dead version-manager shim. `command -v` asks
  whether a name resolves, not whether it runs, and a goenv shim stays on PATH
  for every tool it has ever seen. The shared `require` macro now probes by
  running the tool and treats exit 127 as missing; applied to `golangci-lint`,
  `govulncheck`, `lint-fix` (previously unguarded), and `curl`.

### Documentation

- README records the project's place in [Eclipse Keypont](https://projects.eclipse.org/projects/technology.keypont),
  documents the changelog and the release procedure, and reworks the badge rows.

### Known limitations

- The Windows cgo build and the SoftHSM integration job are disabled in CI
  (`if: false` in `ci.yml`) pending fixes, so this release is verified by unit
  tests, lint, and the vulnerability and fuzz jobs only. Note that the CK_ULONG
  work above targets Windows' LLP64 width but is not currently exercised by a
  Windows CI run.

## [1.1.0-rc1] - 2026-08-03

Release candidate for [1.1.0]; see that section for the consolidated list.

## [1.0.0] - 2026-07-08

Initial release: a clean-room binding derived from the OASIS PKCS #11 v3.2
specification and its C headers, with no code copied from existing bindings.

### Added

- `cryptoki` — the low-level binding: module loading (Unix `dlopen`, Windows
  `LoadLibrary`), the full v2.x surface (slots, tokens, sessions, login, objects,
  attributes, find, digest, encrypt/decrypt, sign/verify, key generation,
  wrap/unwrap/derive, random), structured mechanism parameters (`NewGCMParams`,
  `NewOAEPParams`, `NewPSSParams`, `NewECDH1DeriveParams`), and the v3.2 entry
  points — ML-KEM encapsulate/decapsulate, stateless `VerifySignature`,
  authenticated wrap, and session validation flags — dispatched via the 3.2
  interface.
- `p11` — the high-level layer: `Module`, `Slot`, `Session`, `Object`, and typed
  `SecretKey` / `PublicKey` / `PrivateKey` / `KeyPair` values.
- `cmd/genconst` — clean-room generator producing `cryptoki/zconst.go` from the
  vendored OASIS headers, pinned at commit `858bfc8b`.
- Supply-chain pipeline: GPG/SSH-signed tags, a deterministic source archive with
  SHA-256 and a keyless cosign signature, SLSA3 provenance, and an end-to-end
  `slsa-verifier` job that fails the release rather than shipping broken
  provenance. Releases are gated on the lint and govulncheck workflows.
- CI: build and test, golangci-lint, CodeQL, govulncheck, dependency review,
  OpenSSF Scorecard, and gitleaks secret scanning, with all GitHub Actions
  pinned to commit SHAs.
- MIT `LICENSE` for the Go code, and `NOTICE.md` covering the OASIS copyright
  and IPR policy for the three headers vendored verbatim under
  `internal/headers/`.

[Unreleased]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.6.3...HEAD
[1.6.3]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.6.2...v1.6.3
[1.6.2]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.6.1...v1.6.2
[1.6.1]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.5.2...v1.6.0
[1.5.2]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.5.1...v1.5.2
[1.5.1]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.4.2...v1.5.0
[1.4.3]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.4.2...v1.4.3
[1.4.2]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.1.1...v1.2.0
[1.2.0-rc4]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.2.0-rc3...v1.2.0-rc4
[1.2.0-rc3]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.2.0-rc2...v1.2.0-rc3
[1.2.0-rc2]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.2.0-rc1...v1.2.0-rc2
[1.2.0-rc1]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.1.1...v1.2.0-rc1
[1.1.1]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.0.0...v1.1.0
[1.1.0-rc1]: https://github.com/eclipse-keypont/pkcs11-go/compare/v1.0.0...v1.1.0-rc1
[1.0.0]: https://github.com/eclipse-keypont/pkcs11-go/releases/tag/v1.0.0
