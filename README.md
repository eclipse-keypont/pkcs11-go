<!--
SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
SPDX-License-Identifier: MIT
-->

# pkcs11-go

<!-- Badges: every one is drawn by shields.io with style=flat-square, so they share a height, a
     typeface and a corner radius. GitHub's own actions/workflows/*/badge.svg, pkg.go.dev's badge
     and api.scorecard.dev's badge each render at their own metrics and take no style parameter,
     which is why the shields.io equivalents are used instead. The two rows are deliberate: what
     the project is, then whether it is healthy. Every URL in this file is an absolute
     eclipse-keypont one on purpose, so a fork's README keeps pointing at upstream. -->
[![Licence](https://img.shields.io/github/license/eclipse-keypont/pkcs11-go?style=flat-square&logo=opensourceinitiative&logoColor=white&color=1f6feb)](./LICENSE)
[![Go Reference](https://img.shields.io/badge/pkg.go.dev-reference-007d9c?style=flat-square&logo=go&logoColor=white)](https://pkg.go.dev/github.com/eclipse-keypont/pkcs11-go)
[![Release](https://img.shields.io/github/v/release/eclipse-keypont/pkcs11-go?style=flat-square&logo=github&logoColor=white&color=1f6feb)](https://github.com/eclipse-keypont/pkcs11-go/releases/latest)
[![Changelog](https://img.shields.io/badge/changelog-v1.x-1f6feb?style=flat-square&logo=keepachangelog&logoColor=white)](./CHANGELOG.md)

[![Build](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/pkcs11-go/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=build)](https://github.com/eclipse-keypont/pkcs11-go/actions/workflows/ci.yml)
[![Lint](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/pkcs11-go/lint.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=lint)](https://github.com/eclipse-keypont/pkcs11-go/actions/workflows/lint.yml)
[![Vulnerability scan](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/pkcs11-go/govulncheck.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=vulnerability%20scan)](https://github.com/eclipse-keypont/pkcs11-go/actions/workflows/govulncheck.yml)
[![Security scan](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/pkcs11-go/gosec.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=security%20scan)](https://github.com/eclipse-keypont/pkcs11-go/actions/workflows/gosec.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/pkcs11-go/codeql.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=codeql)](https://github.com/eclipse-keypont/pkcs11-go/actions/workflows/codeql.yml)
[![Fuzz](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/pkcs11-go/fuzz.yml?style=flat-square&logo=githubactions&logoColor=white&label=fuzz)](https://github.com/eclipse-keypont/pkcs11-go/actions/workflows/fuzz.yml)
[![Secret scan](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/pkcs11-go/secret-scan.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=secret%20scan)](https://github.com/eclipse-keypont/pkcs11-go/actions/workflows/secret-scan.yml)
[![Release build](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/pkcs11-go/release.yml?style=flat-square&logo=githubactions&logoColor=white&label=release%20build)](https://github.com/eclipse-keypont/pkcs11-go/actions/workflows/release.yml)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/eclipse-keypont/pkcs11-go?style=flat-square&logo=openssf&logoColor=white&label=openssf%20scorecard)](https://scorecard.dev/viewer/?uri=github.com/eclipse-keypont/pkcs11-go)

A Go binding for the [OASIS PKCS #11 (Cryptoki) v3.2][spec] cryptographic token
interface, including post-quantum (ML-KEM / ML-DSA) and other v3.2 additions.

```go
import "github.com/eclipse-keypont/pkcs11-go/cryptoki"
```

## Part of Eclipse KeyPont

pkcs11-go is part of [Eclipse KeyPont](https://projects.eclipse.org/projects/technology.keypont), alongside
[crypto11](https://github.com/eclipse-keypont/crypto11) and [gose](https://github.com/eclipse-keypont/gose).
*KeyPont* — "key" plus the French *pont* ("bridge") — reflects the project's goal: bridging Go
applications to cryptographic keys held in HSMs and other PKCS#11-backed hardware.

### How pkcs11-go fits in

```mermaid
%%{init: {"flowchart": {"nodeSpacing": 16, "rankSpacing": 32, "padding": 8}}}%%
flowchart TB
    APP["your Go application"]
    GOSE(["gose<br/>JOSE · JWT · JWK · JWS · JWKS"])
    C11(["crypto11<br/>crypto.Signer / crypto.Decrypter"])
    P11(["pkcs11-go<br/>cryptoki + p11"])
    DRV["vendor PKCS #11 driver"]
    HSM{{"HSM / TPM · keys"}}

    APP --> GOSE
    APP --> C11
    GOSE --> C11
    C11 --> P11
    P11 <-->|"PKCS #11 C API<br/>up to v3.2"| DRV
    DRV <-->|"USB · network · TPM"| HSM

    classDef main fill:#1f6feb,stroke:#1f6feb,color:#fff,font-weight:bold,font-size:16px
    class P11 main
```

## Quick start

The `p11` package provides an ergonomic, object-oriented API over the raw
`cryptoki` binding.

```go
import (
    "github.com/eclipse-keypont/pkcs11-go/cryptoki"
    "github.com/eclipse-keypont/pkcs11-go/p11"
)

// Open the module and initialize.
mod, err := p11.OpenModule("/path/to/libsofthsmv3.so")
if err != nil {
    log.Fatal(err)
}
defer mod.Close()

// Find a token by label (all slots including empty ones).
all, _ := mod.AllSlots()
var slot p11.Slot
for _, s := range all {
    if ti, err := s.TokenInfo(); err == nil && ti.Label == "mytoken" {
        slot = s
        break
    }
}

// Open a read-write session and log in.
sess, err := slot.OpenWriteSession()
if err != nil {
    log.Fatal(err)
}
defer sess.Close()
if err := sess.Login([]byte("1234")); err != nil {
    log.Fatal(err)
}
defer sess.Logout()

// Generate an AES-256 key.
key, err := sess.GenerateKey(
    cryptoki.NewMechanism(cryptoki.CKM_AES_KEY_GEN, nil),
    []*cryptoki.Attribute{
        cryptoki.NewAttribute(cryptoki.CKA_TOKEN, true),
        cryptoki.NewAttribute(cryptoki.CKA_LABEL, "my-aes-key"),
        cryptoki.NewAttribute(cryptoki.CKA_VALUE_LEN, 32),
        cryptoki.NewAttribute(cryptoki.CKA_ENCRYPT, true),
        cryptoki.NewAttribute(cryptoki.CKA_DECRYPT, true),
    },
)
if err != nil {
    log.Fatal(err)
}

// Encrypt and decrypt with AES-CBC-PAD.
iv, _ := sess.GenerateRandom(16)
mech := cryptoki.NewMechanism(cryptoki.CKM_AES_CBC_PAD, iv)
ct, err := key.Encrypt(mech, []byte("hello, token"))
if err != nil {
    log.Fatal(err)
}
pt, err := key.Decrypt(mech, ct)
fmt.Println(string(pt)) // hello, token

// Find a key created in a previous session.
found, err := sess.FindSecretKey("my-aes-key")
if err != nil {
    log.Fatal(err)
}
label, _ := found.Object().Label()
fmt.Println(label) // my-aes-key

// Generate an RSA key pair and sign.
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
sigMech := cryptoki.NewMechanism(cryptoki.CKM_SHA256_RSA_PKCS, nil)
sig, err := kp.Private.Sign(sigMech, []byte("message"))
if err != nil {
    log.Fatal(err)
}
if err := kp.Public.Verify(sigMech, []byte("message"), sig); err != nil {
    log.Fatal(err)
}

// Copy an existing object with a new label.
copy, err := found.Object().Copy([]*cryptoki.Attribute{
    cryptoki.NewAttribute(cryptoki.CKA_LABEL, "my-aes-key-backup"),
})
if err != nil {
    log.Fatal(err)
}
defer copy.Destroy()

// ML-KEM (FIPS 203) encapsulation / decapsulation (v3.2 module required).
if mod.SupportsV32() {
    mlkemKP, _ := sess.GenerateKeyPair(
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
    sharedKeyTemplate := []*cryptoki.Attribute{
        cryptoki.NewAttribute(cryptoki.CKA_CLASS, uint(cryptoki.CKO_SECRET_KEY)),
        cryptoki.NewAttribute(cryptoki.CKA_KEY_TYPE, uint(cryptoki.CKK_AES)),
        cryptoki.NewAttribute(cryptoki.CKA_VALUE_LEN, 32),
        cryptoki.NewAttribute(cryptoki.CKA_TOKEN, false),
        cryptoki.NewAttribute(cryptoki.CKA_ENCRYPT, true),
        cryptoki.NewAttribute(cryptoki.CKA_DECRYPT, true),
    }
    ciphertext, encKey, _ := mlkemKP.Public.Encapsulate(
        cryptoki.NewMechanism(cryptoki.CKM_ML_KEM, nil), sharedKeyTemplate)
    decKey, _ := mlkemKP.Private.Decapsulate(
        cryptoki.NewMechanism(cryptoki.CKM_ML_KEM, nil), ciphertext, sharedKeyTemplate)
    _ = encKey
    _ = decKey // encKey and decKey hold the same shared secret
}
```

The `cryptoki` package gives direct access to every PKCS #11 entry point for
callers that need finer control (streaming multi-part operations, attribute
queries, slot event polling, operation-state save/restore, etc.).

## Background & OASIS C header provenance

`github.com/eclipse-keypont/pkcs11-go` is a **clean-room implementation** of OASIS PKCS#11 in Golang. Every constant, type, and
function signature is derived directly from the OASIS PKCS #11 v3.2 specification
and its official C headers (`pkcs11.h`, `pkcs11t.h`, `pkcs11f.h`). The constant
set is regenerated from those headers by our own generator (`cmd/genconst`).

The three C headers vendored under [`internal/headers/`](./internal/headers/) are
taken **verbatim** from the official OASIS PKCS #11 Technical Committee repository:

| File        | Role                                                     |
|-------------|----------------------------------------------------------|
| `pkcs11.h`  | Top-level include                                        |
| `pkcs11t.h` | All types, structures, and constants                     |
| `pkcs11f.h` | Function-list X-macros (one entry per Cryptoki function) |

**Exact source:**

```
Repository : https://github.com/oasis-tcs/pkcs11
Commit     : 858bfc8b93ded02a40886e2321240b5978e1aa42
Path       : published/3-02/
Spec       : PKCS #11 Cryptoki v3.2
             https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html
```

**SHA-256 integrity digests:**

```
3a205ff9a12247108193d124571fac88e38b59f1273e462baa1b5e00cd182fa0  pkcs11f.h
bbc8a26569ce56e0dea540f03dffd56be305175e8e61cad2b8fffd7c65dbf6d8  pkcs11.h
95738fdcd9b5c9c73f55f9132aefa87354556cec1c46f681b8a2000b8b5dbccb  pkcs11t.h
```

These files are **never hand-edited**. To verify integrity or re-fetch from the
pinned commit:

```bash
make refresh-headers   # re-downloads from the exact commit above and prints sha256sums
```

The full OASIS copyright notice and IPR policy statement for these headers is in
[`NOTICE.md`](./NOTICE.md).

The vendored set is the default and the only one this repository distributes.
An opt-in build tag, `pkcs11_system_headers`, compiles against the PKCS #11
headers already installed on the build machine (NSS, Network Security Services,
Mozilla's cryptography library, on Debian, via `pkg-config`) for distributions
that cannot ship the OASIS files:

```bash
make build-system-headers   # go build -tags pkcs11_system_headers ./...
```

See [“Optional build against system headers
(NSS)”](./NOTICE.md#optional-build-against-system-headers-nss) for what changes
and how the two header sets are licensed.

## State of the Art: Other Go PKCS #11 Projects

This section compares `github.com/eclipse-keypont/pkcs11-go` to other projects.

### `github.com/miekg/pkcs11`

> This is a SOTA as of June 2026. Project `miekg/pkcs11` might add new features in the future, including support for PKCS#11 v3.2. We did [miekg/pkcs11/pull/191](https://github.com/miekg/pkcs11/pull/191) for this prior to choose to create a new clean-room implementation with `eclipse-keypont/pkcs11-go`.

[`miekg/pkcs11`][miekg] is a widely used Go PKCS #11 binding and covers
the v2.x API well. `github.com/eclipse-keypont/pkcs11-go` is an independent
project with different goals than `miekg/pkcs11`:

- **PKCS #11 v3.2** — full support for post-quantum algorithms (ML-KEM, ML-DSA,
  SLH-DSA), stateless verify, authenticated wrap, and KEM encapsulation /
  decapsulation; `miekg/pkcs11` targets older PKCS11 v2.x
- **Security hardening** — PINs and sensitive buffers are passed as `[]byte` and
  scrubbed (zeroed) before being freed; attribute value buffers holding key
  material are zeroised on release
- **Layered API** — `cryptoki` for direct, low-level control; `p11` for an
  ergonomic object-oriented interface on top
- **Clean-room constants** — generated directly from the vendored OASIS headers
  at a pinned commit, not transcribed by hand
- **modern hardened CICD** — `eclipse-keypont/pkcs11-go` is using state of the art Github Actions to ensure security scanning, openssf scorecard, secret scanning, code quality monitoring, and release automation with release signing and SLSA support.

No code is shared between the two projects. The only common ground is the shape
of the underlying C API, which is fixed by the OASIS standard.

[spec]: https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html
[miekg]: https://github.com/miekg/pkcs11

## License

- The Go code and `internal/headers/platform.h` are MIT licensed —
  Copyright © 2026 The Eclipse Foundation. See [LICENSE](./LICENSE).
- The three vendored OASIS headers under [`internal/headers/`](./internal/headers/)
  remain under their own OASIS copyright and the OASIS IPR Policy; they are
  redistributed verbatim. See [NOTICE.md](./NOTICE.md).

## Layout

```
pkcs11-go/
├── cryptoki/            # low-level cgo binding (Ctx, types, errors, params)
│   ├── doc.go           #   package doc + //go:generate directive
│   └── zconst.go        #   generated constants (DO NOT EDIT)
├── p11/                 # high-level, object-oriented helpers (built on cryptoki)
├── cmd/genconst/        # clean-room header→constants generator
├── internal/headers/    # vendored OASIS v3.2 headers + platform.h shim
├── CHANGELOG.md         # release-to-release changes (Keep a Changelog)
├── NOTICE.md            # OASIS copyright / IPR notice for the vendored headers
└── Makefile             # headers / generate / build / test / integration / release
```

## Building from the headers

The OASIS headers are vendored at the pinned commit above. To regenerate the
Go constants after a header refresh:

```bash
make refresh-headers   # re-fetch from the pinned commit, print sha256sums
make generate          # regenerate cryptoki/zconst.go from pkcs11t.h
make build test        # compile and run unit tests
```

## Packaging

This module is a library, not an application: there is no runtime artifact to
ship. cgo links the C half into the consumer's binary, so the only shared object
involved at run time is the PKCS #11 module itself — `libsofthsm2.so`, a vendor
HSM client — which the system or the vendor already provides. For that reason
this project deliberately publishes no `.deb`, `.rpm` or other binary packages:
what it releases is a signed tag and a signed source archive, which is what a
distribution rebuilds from anyway. A prebuilt artifact would also bake in the
builder's glibc version and `CK_ULONG` width, the very properties a consumer of
this binding cares about.

If you are packaging the module for a distribution, these are the properties
that matter:

- **Build requirements.** A C compiler (`gcc`/`clang`) and `CGO_ENABLED=1`. The
  three OASIS headers are vendored under `internal/headers/`, so a build needs no
  network access (unless you repack them out, see below), and SoftHSM is needed
  only for the integration tests.
- **Go version.** The `go` directive in `go.mod` is the floor, and `go.mod`
  carries no `toolchain` directive, so nothing in the module forces a version on
  a consumer. The version this project's CI uses is pinned in `.go-version`, and
  the workflows read it from there. A hermetic or offline build should set
  `GOTOOLCHAIN=local` so the go command never switches toolchain on its own.
- **Generated files are committed.** `cryptoki/zconst.go`, `zerror.go` and
  `zattr.go` are checked in, so `make build` and `go build` never run the
  generator and never need `curl`.
- **Unit tests need no token.** They run against no HSM; the integration tests
  self-skip unless `PKCS11_MODULE` points at a module.
- **32-bit and non-amd64 targets are supported** and built in CI; `CK_ULONG` is
  read from the C headers at build time (`ULongSize`) rather than assumed.

A build that mirrors what a packager would do:

```bash
GOTOOLCHAIN=local CGO_ENABLED=1 GOFLAGS=-trimpath go build ./...
GOTOOLCHAIN=local go test ./...
```

If you package this module and would like it mentioned here, please open an
issue.

### If your distribution cannot ship the OASIS headers

The three vendored headers carry the OASIS copyright and are distributed under
the OASIS IPR Policy (see [`NOTICE.md`](./NOTICE.md)). If that is not acceptable
for your archive — Debian `main` takes this view (issue #64) — build against the
PKCS #11 headers of NSS (Network Security Services, MPL-2.0) instead. Four
steps; `make repack-check` replays them, and CI runs it in `debian:sid` on
every pull request.

1. **Repack the OASIS headers out.** The paths are directory-qualified, unlike a
   flat-layout binding's bare `pkcs11.h`. Keep `internal/headers/platform.h`
   (MIT, original work) and `NOTICE.md`. For Debian, in `debian/copyright`:

   ```
   Files-Excluded:
    LICENSES/LicenseRef-OASIS-IPR-Policy.txt
    internal/headers/REUSE.toml
    internal/headers/pkcs11.h
    internal/headers/pkcs11f.h
    internal/headers/pkcs11t.h
   ```

2. **Make system-header mode unconditional** by deleting the first line of
   `cryptoki/headers_system.go`, `//go:build pkcs11_system_headers`. A build tag
   is not enough in an archive: packages that depend on this one compile its
   cgo code too and cannot be made to pass the tag. That one line is the only
   source change; `platform.h` needs none.

3. **Regenerate the constants from the system header.** `cryptoki/zconst.go`,
   `zerror.go` and `zattr.go` are generated from `pkcs11t.h`; delete them and
   point the generator's input at NSS's copy. The output is byte-identical to the
   committed files, which `make repack-check` asserts. In `debian/rules`:

   ```make
   export DH_GOLANG_GO_GENERATE := 1

   execute_before_dh_auto_configure:
   	rm -fv cryptoki/zconst.go cryptoki/zerror.go cryptoki/zattr.go
   	ln -sv /usr/include/nss/pkcs11t.h internal/headers/pkcs11t.h
   ```

4. **Dependencies.** `libnss3-dev` and `pkg-config` (`nss-devel` on the RHEL
   family) at build time, and also as run-time dependencies of the binary
   package that ships the Go source (`Depends:` of the `-dev` package in
   Debian), because every package that imports this one compiles its cgo code.
   NSS's `pkcs11.h` includes `prtypes.h`, and `nss.pc` also emits
   `-I/usr/include/nspr`, which is why `pkg-config` is used rather than a bare
   `-I/usr/include/nss`.

The tests then run as usual with `go test ./...`: the C mock modules they
compile switch to the system headers when the vendored ones are absent. Unit
tests need no token; integration tests self-skip without `PKCS11_MODULE`.

The Go API generated from NSS's header differs from the vendored one only
where the two header sets name things differently: NSS spells the six
`CKA_TRUST_*` attributes `CKA_PKCS_TRUST_*` and does not carry OASIS's
misspelt `CKF_MULTI_MESSGE`. Nothing in this module uses those names.

Repack from the GitHub source archive. If you package the module proxy zip
instead, you cannot strip files, and the OASIS headers arrive with no way to
remove them.

## Linting

CI runs [golangci-lint][golangci] (v2) via `.golangci.yml`. Run the same checks
locally before pushing:

```bash
# One-time install of the v2 binary (matches CI's `version: latest`):
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
# Ensure $(go env GOPATH)/bin is on your PATH, then:

make lint       # report issues (same as the CI Lint workflow)
make lint-fix   # auto-fix the mechanically-fixable findings
```

Linting compiles cgo, so a C toolchain (`gcc`/`clang`) is required; no HSM is
needed.

## Licensing hygiene

Every file declares its copyright holder and SPDX licence under the FSFE
[REUSE][reuse] specification (v3.3). CI runs the same check as:

```bash
# One-time install:
pipx install reuse

make reuse      # reuse lint (same as the CI REUSE workflow)
```

The licence texts are in `LICENSES/`; `LICENSES/MIT.txt` is a verbatim copy of
the root `LICENSE` (the `make reuse` step fails if they diverge). The three
vendored OASIS headers stay byte-for-byte verbatim, so they carry no SPDX comment
header; they are declared in `internal/headers/REUSE.toml` instead. See
[`NOTICE.md`](./NOTICE.md) for what that means for the OASIS copyright.

## Security scanning

CI runs [gosec][gosec] (v2) via `.github/workflows/gosec.yml` — a static-analysis
security scanner that flags insecure code patterns in this module itself,
complementing the [govulncheck][govulncheck] dependency-CVE scan. Run the same
check locally before pushing:

```bash
# One-time install (matches CI's pinned version):
go install github.com/securego/gosec/v2/cmd/gosec@latest
# Ensure $(go env GOPATH)/bin is on your PATH, then:

make gosec   # report issues (same as the CI Security Scan workflow)
```

[golangci]: https://golangci-lint.run
[gosec]: https://github.com/securego/gosec
[govulncheck]: https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck
[reuse]: https://reuse.software

## Testing against a real token

Unit tests need no HSM. Integration tests load a PKCS #11 module via
`PKCS11_MODULE`. [SoftHSMv3][softhsm] is recommended for full v3.2 / PQC
coverage; `libsofthsm2.so` also works and the v3.2-only tests self-skip.

```bash
make integration PKCS11_MODULE=/path/to/libsofthsmv3.so
```

[softhsm]: https://github.com/pqctoday-org/pqctoday-hsm

## Supported platforms

The binding is cgo: it needs a C toolchain to build and a PKCS #11 module
(`.so`/`.dylib`) to run. `CK_ULONG` is read from the C headers at build time
(`ULongSize`) rather than assumed, so the 4-byte width of ILP32 targets and of
Windows' LLP64 model and the 8-byte width of LP64 targets are both handled.

| Target | CI |
| --- | --- |
| `linux/amd64` | build, vet, unit tests |
| `linux/386` | build, vet, unit tests |
| `linux/arm` (armv7) | build, vet |
| `linux/arm64` | build, vet |
| `linux/riscv64` | build, vet |
| `linux/s390x` (big-endian) | build, vet |
| `macos/arm64` (Apple silicon) | build, vet, unit tests |
| `macos/amd64` (Intel) | build, vet, unit tests |
| `windows/amd64` | not yet supported: the `LoadLibrary` path needs patching |

Only `linux/386` runs the unit tests among the cross-compiled targets: an i386
binary executes natively on the x86_64 runner, whereas the others would need an
emulator. Integration tests are run on `linux/amd64` only, against SoftHSM.

## Releases & verification

As a Go library, integrity for `go get` consumers is already provided by the Go
module ecosystem: `go.sum` pins content hashes and the public checksum database
[`sum.golang.org`][sumdb] — a tamper-evident transparency log — is checked on
every fetch. You do not need to configure anything for that.

On top of that, each release is independently signed and attested:

- **Signed tags.** Release tags are GPG/SSH-signed (`git tag -s`). Verify with:
  ```bash
  git verify-tag v1.0.0
  ```
- **Signed source archive + SLSA3 provenance.** Pushing a `v*` tag runs
  [`release.yml`](.github/workflows/release.yml), which attaches to the GitHub
  Release a source archive (`pkcs11-go-<tag>.tar.gz`), its SHA-256, a keyless
  [cosign][cosign] signature bundle, and a [SLSA3][slsa] provenance
  (`*.intoto.jsonl`). These serve auditors and OpenSSF Scorecard; `go get` does
  not use them. Verify a downloaded archive with:
  ```bash
  # cosign signature (keyless, GitHub OIDC identity):
  cosign verify-blob \
    --bundle pkcs11-go-v1.0.0.tar.gz.cosign.bundle \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp '^https://github.com/eclipse-keypont/pkcs11-go/.github/workflows/release.yml@refs/tags/v1.0.0$' \
    pkcs11-go-v1.0.0.tar.gz

  # SLSA provenance:
  slsa-verifier verify-artifact \
    --provenance-path pkcs11-go-v1.0.0.tar.gz.intoto.jsonl \
    --source-uri github.com/eclipse-keypont/pkcs11-go \
    --source-tag v1.0.0 \
    pkcs11-go-v1.0.0.tar.gz
  ```

Release-to-release changes are recorded in [CHANGELOG.md](./CHANGELOG.md). The
GitHub Release notes are generated from commits and live only on the Releases
page; the changelog ships inside the module and the signed source archive.

The version lives in the git tags and nowhere else — no constant in the Go code
to bump, and nothing to drift out of step with the tag it names.

```bash
make version           # what git says HEAD is: v1.1.0-rc1-2-gb49e180-dirty
make next BUMP=minor   # the version that bump would cut: 1.2.0
```

To cut a release: rename the changelog's `## [Unreleased]` heading to the new
version and date, then run `make release` with the bump you want. It derives the
version from the newest `v*` tag and refuses to tag if the changelog has no dated
section for it, or if the tag already exists.

```bash
make release BUMP=minor            # 1.1.0-rc1 -> 1.2.0
make release BUMP=rc               # 1.1.0-rc1 -> 1.1.0-rc2
make release BUMP=final            # 1.1.0-rc1 -> 1.1.0
make release BUMP=minor PRE=rc1    # 1.1.0     -> 1.2.0-rc1
make release VERSION=2.0.0         # override the arithmetic entirely
```

`major`, `minor`, and `patch` drop any pre-release identifier unless `PRE` keeps
one; `rc` increments the trailing digits of the current one. The bump reads the
local tags, so run `git fetch --tags` first if the clone may be behind.

[sumdb]: https://sum.golang.org
[cosign]: https://github.com/sigstore/cosign
[slsa]: https://slsa.dev

## Status

Implemented and tested against SoftHSMv3 (PKCS #11 v3.2):

- **`cryptoki`** — the low-level binding: module loading (Unix `dlopen` /
  Windows `LoadLibrary`), the full v2.x surface (slots, tokens, sessions, login,
  objects, attributes, find, digest, encrypt/decrypt, sign/verify, key
  generation, wrap/unwrap/derive, random), structured mechanism parameters
  (`NewGCMParams`/`NewOAEPParams`/`NewPSSParams`/`NewECDH1DeriveParams`/`NewSignAdditionalContext`/`NewHashSignAdditionalContext`),
  and the v3.2 entry points (ML-KEM encapsulate/decapsulate, stateless
  `VerifySignature`, authenticated wrap, session validation flags) dispatched
  via the 3.2 interface.
- **`p11`** — the high-level layer: `Module`, `Slot`, `Session`, `Object`, and
  typed `SecretKey` / `PublicKey` / `PrivateKey` / `KeyPair` values.

Coverage: ML-KEM, ML-DSA, SLH-DSA, AES-GCM/CBC, RSA-OAEP/PKCS, ECDH1, AES key
wrap, and authenticated wrap all round-trip in the integration suite.
