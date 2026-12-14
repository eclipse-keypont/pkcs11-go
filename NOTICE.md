<!--
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
SPDX-License-Identifier: MIT
-->

# Vendored OASIS PKCS #11 headers

The `internal/headers/` directory vendors three header files **verbatim** from
the OASIS PKCS #11 Technical Committee:

| File         | Origin                                              |
|--------------|-----------------------------------------------------|
| `pkcs11.h`   | OASIS PKCS #11 v3.2 — general include header         |
| `pkcs11t.h`  | OASIS PKCS #11 v3.2 — type and constant definitions  |
| `pkcs11f.h`  | OASIS PKCS #11 v3.2 — function list / X-macro list   |

Upstream source: <https://github.com/oasis-tcs/pkcs11>
Specification:   <https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html>

`internal/headers/platform.h` is **not** an OASIS file. It is original work
(Copyright (c) 2026 Contributors to the Eclipse KeyPont project, MIT) that supplies the five
platform-configuration macros the OASIS headers require callers to define, per
the documentation block at the top of `pkcs11.h`.

## License of the OASIS headers

Each OASIS header carries this notice, which is retained unmodified:

> Copyright (c) OASIS Open 2016, 2019, 2024. All Rights Reserved.
> Distributed under the terms of the OASIS IPR Policy,
> [http://www.oasis-open.org/policies-guidelines/ipr], AS-IS, WITHOUT ANY
> IMPLIED OR EXPRESS WARRANTY; there is no warranty of MERCHANTABILITY, FITNESS
> FOR A PARTICULAR PURPOSE or NONINFRINGEMENT of the rights of others.

The OASIS IPR Policy permits reproduction and distribution of these published
header files. Their OASIS copyright **must remain intact** — do not edit these
three `.h` files. If they need updating, replace them with fresh upstream copies
(`make refresh-headers`) and re-run `make generate`.

The MIT license that covers the rest of this repository applies to the original
Go code and `platform.h`, **not** to the OASIS-copyrighted headers, which remain
under the OASIS notice above.

## Machine-readable licensing (REUSE)

Every file in this repository declares its copyright holder and SPDX licence
under the [REUSE specification](https://reuse.software) v3.3; `make reuse` lints
that, and the REUSE workflow runs it on every push and pull request.

- The licence text for the MIT-licensed files is in `LICENSES/MIT.txt`; the root
  `LICENSE` stays for readers and for conventions that expect it, but the REUSE
  tooling reads `LICENSES/` only. The two files hold the same text and
  `make reuse` fails if they ever diverge — copy `LICENSE` over
  `LICENSES/MIT.txt` when editing one.
- The three vendored OASIS headers must stay byte-for-byte verbatim, so they
  cannot carry SPDX comment headers. They are declared instead in
  `internal/headers/REUSE.toml`, which is why that file exists next to them.
- Their terms are recorded as `LicenseRef-OASIS-IPR-Policy` — a local identifier,
  because the OASIS IPR Policy is a committee policy and not on the SPDX License
  List. The notice and a pointer to the policy document are in
  `LICENSES/LicenseRef-OASIS-IPR-Policy.txt`.

Every copyright notice in the tree uses one holder — in the SPDX tags as
`SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project`, in
`LICENSE` and `LICENSES/MIT.txt` as `Copyright (c) 2026 Contributors to the
Eclipse KeyPont project` — so an SPDX or REUSE report collects a single holder
rather than several spellings of it. The `Copyright (c)` prefix is dropped from
the tags because the tag already states it; the REUSE FAQ recommends the form
`SPDX-FileCopyrightText: [year] [copyright holder]`.

*The Eclipse KeyPont project* is the umbrella over this repository, `crypto11`
and `gose`, <https://github.com/eclipse-keypont>. Naming the umbrella rather than
this single repository is deliberate: `crypto11` depends on `pkcs11-go` and `gose`
depends on `crypto11`, so a distribution that packages the chain collects one
holder instead of one per repository. "Contributors" is the umbrella term on
purpose — the notice covers the original Eclipse Keypont work and later
contributions from outside it, which copyright does not distinguish, and every
author of a file holds copyright in it whether or not they maintain it.

Two consequences, both enforced by `make reuse`:

- A notice that drifts from that holder — a `©`, a re-added `Copyright (c)`
  prefix, `maintainers`, `authors`, a renamed umbrella — fails the build, because
  the phrasing of a copyright statement is what a downstream summary quotes.
- The one exception is the three vendored OASIS headers, declared in
  `internal/headers/REUSE.toml` as above. They keep the OASIS notice verbatim;
  the MIT grant does not apply to them.

`reuse` describes who holds what and under which terms; it deliberately does not
say which files a distributor may ship. Repacking the OASIS headers out of a
source archive is a downstream decision — see [Optional build against system
headers](#optional-build-against-system-headers-nss) for the supported way to
build without them, and the [repack recipe](./README.md#if-your-distribution-cannot-ship-the-oasis-headers)
in the README for the paths to exclude.

## Optional build against system headers (NSS)

The vendored OASIS headers are the default and the only headers this repository
distributes. An opt-in build tag switches compilation to a PKCS #11 header set
already installed on the machine:

```sh
go build -tags pkcs11_system_headers ./...
go test  -tags pkcs11_system_headers ./...
```

This exists because Debian cannot ship the OASIS headers (see
<https://github.com/eclipse-keypont/pkcs11-go/issues/64>): a package there can
build against NSS (Network Security Services, Mozilla's cryptography library),
<https://github.com/nss-dev/nss>, instead. In
this mode `internal/headers/platform.h` includes `<pkcs11.h>` with angle
brackets and leaves the five `CK_*` macros to the system headers, and
`cryptoki/headers_system.go` adds `pkg-config: nss` so the NSPR include
directory comes along too. Debian's package is `libnss3-dev`; RHEL family
distributions call it `nss-devel`.

The NSS headers used in this mode are **not** part of this repository: they are
read from the build host and neither vendored nor redistributed. They are
licensed differently from the OASIS files:

- NSS is licensed under the Mozilla Public License 2.0 (`MPL-2.0`), the notice
  NSS puts at the top of each file: *"This Source Code Form is subject to the
  terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
  distributed with this file, You can obtain one at
  http://mozilla.org/MPL/2.0/."*
- NSS's `pkcs11.h`, `pkcs11t.h` and `pkcs11f.h` additionally retain the legacy
  RSA Security notice: *"Copyright (C) 1994-1999 RSA Security Inc. Licence to
  copy this document is granted provided that it is identified as 'RSA Security
  In.c Public-Key Cryptography Standards (PKCS)' in all material mentioning or
  referencing this document."* The originals are at
  <https://github.com/nss-dev/nss>.

Building against those headers does not change the licence of this repository's
code and does not link NSS into the binary: the cgo binding still loads whatever
PKCS #11 shared object it is given. It does mean the build depends on the
system's header set, and that the two header sets must be kept compatible; the
CI `system-headers` job builds and tests this mode alongside the default one.

## Integrity

Recorded SHA-256 digests of the vendored upstream headers:

```
3a205ff9a12247108193d124571fac88e38b59f1273e462baa1b5e00cd182fa0  pkcs11f.h
bbc8a26569ce56e0dea540f03dffd56be305175e8e61cad2b8fffd7c65dbf6d8  pkcs11.h
95738fdcd9b5c9c73f55f9132aefa87354556cec1c46f681b8a2000b8b5dbccb  pkcs11t.h
```
