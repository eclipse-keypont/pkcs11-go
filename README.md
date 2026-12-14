<!--
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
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

```sh
go get github.com/eclipse-keypont/pkcs11-go
```

## Part of Eclipse KeyPont

pkcs11-go is part of [Eclipse KeyPont](https://projects.eclipse.org/projects/technology.keypont),
alongside [crypto11](https://github.com/eclipse-keypont/crypto11) and
[gose](https://github.com/eclipse-keypont/gose).
*KeyPont* — "key" plus the French *pont* ("bridge") — reflects the project's goal: bridging Go
applications to cryptographic keys held in HSMs and other PKCS#11-backed hardware.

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

`p11` is the ergonomic, object-oriented layer; `cryptoki` is the binding underneath it.

```go
import (
    "fmt"
    "log"

    "github.com/eclipse-keypont/pkcs11-go/cryptoki"
    "github.com/eclipse-keypont/pkcs11-go/p11"
)

mod, err := p11.OpenModule("/path/to/libsofthsmv3.so")
if err != nil {
    log.Fatal(err)
}
defer mod.Close()

// Find a token by label, open a read-write session and log in.
all, _ := mod.AllSlots()
var slot p11.Slot
for _, s := range all {
    if ti, err := s.TokenInfo(); err == nil && ti.Label == "mytoken" {
        slot = s
        break
    }
}
sess, err := slot.OpenWriteSession()
if err != nil {
    log.Fatal(err)
}
defer sess.Close()
if err := sess.Login([]byte("1234")); err != nil {
    log.Fatal(err)
}
defer sess.Logout()

// Generate an AES-256 key and round-trip a message through the token.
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
iv, _ := sess.GenerateRandom(16)
mech := cryptoki.NewMechanism(cryptoki.CKM_AES_CBC_PAD, iv)
ct, err := key.Encrypt(mech, []byte("hello, token"))
if err != nil {
    log.Fatal(err)
}
pt, err := key.Decrypt(mech, ct)
if err != nil {
    log.Fatal(err)
}
fmt.Println(string(pt)) // hello, token
```

RSA signing, object copy, key lookup and ML-KEM encapsulation are compiled as examples rather
than printed here, so they cannot drift from the API:

<https://pkg.go.dev/github.com/eclipse-keypont/pkcs11-go/p11#example-package>

## What is implemented

Tested against [SoftHSMv3](https://github.com/pqctoday-org/pqctoday-hsm) (PKCS #11 v3.2) and
[SoftHSMv2](https://github.com/softhsm/SoftHSMv2):

- **`cryptoki`** — module loading (`dlopen`, and `LoadLibrary` on Windows), the full v2.x surface
  (slots, tokens, sessions, login, objects, attributes, find, digest, encrypt/decrypt,
  sign/verify, key generation, wrap/unwrap/derive, random), structured mechanism parameters
  (`NewGCMParams`, `NewOAEPParams`, `NewPSSParams`, `NewECDH1DeriveParams`,
  `NewSignAdditionalContext`, `NewHashSignAdditionalContext`), and the v3.2 entry points (ML-KEM
  encapsulate/decapsulate, stateless `VerifySignature`, authenticated wrap, session validation
  flags) dispatched through the 3.2 interface.
- **`p11`** — `Module`, `Slot`, `Session`, `Object`, and typed `SecretKey`, `PublicKey`,
  `PrivateKey` and `KeyPair` values.

ML-KEM, ML-DSA, SLH-DSA, AES-GCM/CBC, RSA-OAEP/PKCS, ECDH1, AES key wrap and authenticated wrap
all round-trip in the integration suite.

## Supported platforms

The binding is cgo: it needs a C toolchain to build and a PKCS #11 module (`.so`/`.dylib`) to run.
`CK_ULONG` is read from the C headers at build time (`ULongSize`) rather than assumed, so the
4-byte width of ILP32 targets and of Windows' LLP64 model, and the 8-byte width of LP64 targets,
are all handled.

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
| `windows/amd64` | loader written, build job disabled until it is fixed |

Only `linux/386` runs the unit tests among the cross-compiled targets: an i386 binary executes
natively on the x86_64 runner, whereas the others would need an emulator. Integration tests run on
`linux/amd64` only, against SoftHSMv3.

## State of the art

The other Go PKCS #11 binding worth naming is [`miekg/pkcs11`][miekg]: widely used, and it covers the
v2.x API well. This is an independent project with different goals, and no code is shared — the only
common ground is the shape of the C API, which the OASIS standard fixes.

- **PKCS #11 v3.2** — post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA), stateless verify,
  authenticated wrap, KEM encapsulation and decapsulation.
- **Security hardening** — PINs and sensitive buffers travel as `[]byte` and are zeroed before
  being freed; attribute buffers holding key material are wiped on release
  ([`cryptoki.Wipe`](https://pkg.go.dev/github.com/eclipse-keypont/pkcs11-go/cryptoki#Wipe)).
- **Layered API** — `cryptoki` for direct control, `p11` for the object-oriented interface.
- **Clean-room constants** — generated from the vendored OASIS C headers at a pinned commit, not
  transcribed by hand.

## The two APIs, and the layout

`cryptoki` exposes every PKCS #11 entry point for callers that need finer control — streaming
multi-part operations, attribute queries, slot event polling, operation-state save/restore. `p11`
builds `Module`, `Slot`, `Session`, `Object` and typed keys on top of it, so most callers never
touch a `*cryptoki.Ctx`.

```
pkcs11-go/
├── cryptoki/            # low-level cgo binding: Ctx, types, errors, params
│   ├── doc.go           #   package doc + //go:generate directive
│   └── z*.go            #   generated constants, CKR and CKA tables (do not edit)
├── p11/                 # object-oriented helpers built on cryptoki
├── cmd/genconst/        # pkcs11t.h → Go constants (OASIS or NSS C header)
├── internal/headers/    # vendored OASIS C headers, platform.h shim, REUSE.toml
├── internal/mockmodule/ # C mock modules the tests compile and load
├── docs/                # packaging and releasing notes
├── LICENSES/            # MIT and the OASIS IPR policy text
├── CHANGELOG.md         # release-to-release changes (Keep a Changelog)
├── CONTRIBUTING.md      # checks CI runs, commit sign-off, integration testing
├── NOTICE.md            # OASIS copyright / IPR notice, header digests
├── SECURITY.md          # reporting channels, disclosure window, scope
└── Makefile             # generate / build / test / lint / reuse / release
```

## The OASIS C headers

The constant set is derived from the OASIS PKCS #11 v3.2 specification and its official C headers,
and regenerated from those C headers by `cmd/genconst`. The generator takes the header as an
argument (`-header`), so the same code also runs against NSS's `pkcs11t.h` when the OASIS C headers
are repacked out. The three C headers vendored under
[`internal/headers/`](./internal/headers/) are taken **verbatim** from the OASIS Technical
Committee repository, and are never hand-edited:

```
Repository : https://github.com/oasis-tcs/pkcs11
Commit     : 858bfc8b93ded02a40886e2321240b5978e1aa42
Path       : published/3-02/

3a205ff9a12247108193d124571fac88e38b59f1273e462baa1b5e00cd182fa0  pkcs11f.h
bbc8a26569ce56e0dea540f03dffd56be305175e8e61cad2b8fffd7c65dbf6d8  pkcs11.h
95738fdcd9b5c9c73f55f9132aefa87354556cec1c46f681b8a2000b8b5dbccb  pkcs11t.h
```

```sh
make refresh-headers   # re-fetch from the pinned commit and print sha256sums
make generate          # regenerate cryptoki/zconst.go, zerror.go, zattr.go
```

The OASIS copyright and IPR policy statement for these files is in [`NOTICE.md`](./NOTICE.md).
An opt-in build tag, `pkcs11_system_headers`, compiles against the NSS C headers already installed
on the build machine, located through `pkg-config`, for distributions that cannot redistribute the
OASIS C headers — `make build-system-headers`. NSS is Mozilla's Network Security Services, under
`MPL-2.0`, [`mozilla/nss`](https://github.com/mozilla/nss). See [Packaging for
distributions](./docs/packaging.md) for the four-step repack, and
[`NOTICE.md`](./NOTICE.md#optional-build-against-system-headers-nss) for what changes and how the
two header sets are licensed.

## Packaging for distributions

This module is a library, not an application: cgo links the C half into the consumer's binary, so
there is no runtime artifact to ship, and the project publishes signed tags and signed source
archives rather than `.deb`/`.rpm` packages. If you package it, four properties matter: a C
compiler with `CGO_ENABLED=1`, `go.mod`'s `go` directive as the floor with no `toolchain`
directive, generated files committed so the build needs no network, and unit tests that need no
token.

If your archive cannot carry the OASIS C headers — Debian `main` takes that view (issue #64) — see
[docs/packaging.md](./docs/packaging.md) for the four-step repack against the NSS C headers and the
`debian/copyright` `Files-Excluded` block. `make repack-check` replays it, and CI runs that in
`debian:sid` on every pull request.

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the checks CI runs and how to run them locally
(`make lint`, `make gosec`, `make govulncheck`, `make reuse`, `make test`, `make integration`),
the commit sign-off requirement, and how to test against a real token.

## Releases and verification

`go.sum` and [`sum.golang.org`][sumdb] already protect `go get`. On top of that, release tags are
signed, and each GitHub Release carries a source archive with its SHA-256, a keyless
[cosign][cosign] bundle and a [SLSA3][slsa] provenance. Release-to-release changes are in
[CHANGELOG.md](./CHANGELOG.md); the version lives in the git tags and nowhere else.

Verification commands, the tag-verification recipe and the release-bump rules are in
[docs/releasing.md](./docs/releasing.md).

## Security

Do not open a public issue for a suspected vulnerability. [SECURITY.md](./SECURITY.md) lists the
private reporting channels, what to include, the disclosure window and the scope of what this
binding promises.

## License

- This project is MIT licensed — Copyright (c) 2026 Contributors to the Eclipse
  KeyPont project. See [LICENSE](./LICENSE).
- Exception: the three OASIS PKCS #11 C headers vendored verbatim under
  [`internal/headers/`](./internal/headers/) keep their own OASIS copyright and
  are redistributed under the OASIS IPR Policy, not MIT. See
  [NOTICE.md](./NOTICE.md).

[spec]: https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html
[miekg]: https://github.com/miekg/pkcs11
[sumdb]: https://sum.golang.org
[cosign]: https://github.com/sigstore/cosign
[slsa]: https://slsa.dev
