<!--
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
SPDX-License-Identifier: MIT
-->

# Packaging for distributions

This module is a library, not an application: there is no runtime artifact to ship. cgo links the C
half into the consumer's binary, so the only shared object involved at run time is the PKCS #11
module itself — `libsofthsm2.so` from SoftHSMv2, `libsofthsmv3.so` from SoftHSMv3, or a vendor HSM
client — which the system or the vendor already provides. For that reason this project deliberately
publishes no `.deb`, `.rpm` or other binary packages: what it releases is a signed tag and a signed
source archive, which is what a distribution rebuilds from anyway. A prebuilt artifact would also
bake in the builder's glibc version and `CK_ULONG` width, the very properties a consumer of this
binding cares about.

Two PKCS #11 modules appear throughout this project's documentation and CI, and they are different
projects:

| Name | Upstream | Module | Speaks |
| --- | --- | --- | --- |
| **SoftHSMv2** | [`softhsm/SoftHSMv2`](https://github.com/softhsm/SoftHSMv2) | `libsofthsm2.so` | PKCS #11 v2.4; ML-DSA added in [`62c20ed`](https://github.com/softhsm/SoftHSMv2/commit/62c20ed415f1), ML-KEM in [`3129355`](https://github.com/softhsm/SoftHSMv2/commit/31293555b382) |
| **SoftHSMv3** | [`pqctoday-org/pqctoday-hsm`](https://github.com/pqctoday-org/pqctoday-hsm) | `libsofthsmv3.so` | PKCS #11 v3.2 |

Neither is a dependency of this module: a build needs neither, and a consumed build links neither.
They are what the unit and integration tests load, and what a packager can use to run this module's
test suite. Use the names as written here — `SoftHSMv2`, `SoftHSMv3` — rather than "SoftHSM"
unqualified, because the two answer differently about v3.2 and PQC.

## Properties that matter to a packager

- **Build requirements.** A C compiler (`gcc`/`clang`) and `CGO_ENABLED=1`. The three OASIS C
  headers are vendored under `internal/headers/`, so a build needs no network access (unless you
  repack them out, below). SoftHSMv2 or SoftHSMv3 is needed only to run the integration tests.
- **Go version.** The `go` directive in `go.mod` is the floor, and `go.mod` carries no `toolchain`
  directive, so nothing in the module forces a version on a consumer. The version this project's CI
  uses is pinned in `.go-version`, and the workflows read it from there. A hermetic or offline build
  should set `GOTOOLCHAIN=local` so the go command never switches toolchain on its own.
- **Generated files are committed.** `cryptoki/zconst.go`, `zerror.go` and `zattr.go` are checked
  in, so `make build` and `go build` never run the generator and never need `curl`.
- **Unit tests need no token.** They run against no HSM; the integration tests self-skip unless
  `PKCS11_MODULE` points at a module.
- **32-bit and non-amd64 targets are supported** and built in CI; `CK_ULONG` is read from the C
  headers at build time (`ULongSize`) rather than assumed.

A build that mirrors what a packager would do:

```sh
GOTOOLCHAIN=local CGO_ENABLED=1 GOFLAGS=-trimpath go build ./...
GOTOOLCHAIN=local go test ./...
```

If you package this module and would like it mentioned here, please open an issue.

## When the OASIS C headers cannot be shipped

The three vendored C headers carry the OASIS copyright and are distributed under the OASIS IPR
Policy (see [`NOTICE.md`](../NOTICE.md)). If that is not acceptable for your archive — Debian
`main` takes this view (issue #64) — build against the NSS C headers instead: NSS (Network Security
Services) is Mozilla's cryptography library, [mozilla/nss](https://github.com/mozilla/nss) on
GitHub, under MPL-2.0. Four steps; `make repack-check` replays them, and CI runs it in `debian:sid`
on every pull request. [`NOTICE.md`](../NOTICE.md#optional-build-against-system-headers-nss) says
what actually changes in the build and how the two header sets are licensed.

The three files are in that repository under
[`lib/util/`](https://github.com/mozilla/nss/tree/master/lib/util) —
[`pkcs11.h`](https://github.com/mozilla/nss/blob/master/lib/util/pkcs11.h),
[`pkcs11t.h`](https://github.com/mozilla/nss/blob/master/lib/util/pkcs11t.h) and
[`pkcs11f.h`](https://github.com/mozilla/nss/blob/master/lib/util/pkcs11f.h) — and a development
package installs the same names under `/usr/include/nss/`:
`libnss3-dev` on Debian and Ubuntu, `nss-devel` on the RHEL family. `pkg-config --cflags nss` prints
that include directory, which is how `cryptoki/headers_system.go` and the mock modules find it.

1. **Repack the OASIS C headers out.** The paths are directory-qualified, unlike a flat-layout
   binding's bare `pkcs11.h`. Keep `internal/headers/platform.h` (MIT, original work) and
   `NOTICE.md`. For Debian, in `debian/copyright`:

   ```
   Files-Excluded:
    LICENSES/LicenseRef-OASIS-IPR-Policy.txt
    internal/headers/REUSE.toml
    internal/headers/pkcs11.h
    internal/headers/pkcs11f.h
    internal/headers/pkcs11t.h
   ```

2. **Make system-header mode unconditional** by deleting the first line of
   `cryptoki/headers_system.go`, `//go:build pkcs11_system_headers`. A build tag is not enough in
   an archive: packages that depend on this one compile its cgo code too and cannot be made to
   pass the tag. That one line is the only source change; `platform.h` needs none.

3. **Regenerate the constants from the NSS C header.** `cryptoki/zconst.go`, `zerror.go` and
   `zattr.go` are generated from `pkcs11t.h`; delete them and point the generator's input at NSS's
   copy. The output is byte-identical to the committed files, which `make repack-check` asserts. In
   `debian/rules`:

   ```make
   export DH_GOLANG_GO_GENERATE := 1

   execute_before_dh_auto_configure:
   	rm -fv cryptoki/zconst.go cryptoki/zerror.go cryptoki/zattr.go
   	ln -sv /usr/include/nss/pkcs11t.h internal/headers/pkcs11t.h
   ```

4. **Dependencies.** `libnss3-dev` and `pkg-config` (`nss-devel` on the RHEL family) at build time,
   and also as run-time dependencies of the binary package that ships the Go source (`Depends:` of
   the `-dev` package in Debian), because every package that imports this one compiles its cgo
   code. NSS's `pkcs11.h` includes `prtypes.h`, and `nss.pc` also emits `-I/usr/include/nspr`,
   which is why `pkg-config` is used rather than a bare `-I/usr/include/nss`.

The tests then run as usual with `go test ./...`: the C mock modules they compile switch to the
NSS C headers when the vendored ones are absent. Unit tests need no token; integration tests
self-skip without `PKCS11_MODULE`.

The Go API generated from NSS's C header differs from the vendored one only where the two C
header sets name things differently: NSS spells the six `CKA_TRUST_*` attributes
`CKA_PKCS_TRUST_*` and does not carry OASIS's misspelt `CKF_MULTI_MESSGE`. Nothing in this module
uses those names.

Repack from the GitHub source archive. If you package the module proxy zip instead, you cannot
strip files, and the OASIS C headers arrive with no way to remove them.
