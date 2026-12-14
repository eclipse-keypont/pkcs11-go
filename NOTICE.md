<!--
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
SPDX-License-Identifier: MIT
-->

# Vendored OASIS PKCS #11 C headers

The `internal/headers/` directory vendors three header files **verbatim** from the
OASIS PKCS #11 Technical Committee:

| File         | Origin                                              |
|--------------|-----------------------------------------------------|
| `pkcs11.h`   | OASIS PKCS #11 v3.2 — general include header         |
| `pkcs11t.h`  | OASIS PKCS #11 v3.2 — type and constant definitions  |
| `pkcs11f.h`  | OASIS PKCS #11 v3.2 — function list / X-macro list   |

Exact source, and the SHA-256 of each file:

```
Repository : https://github.com/oasis-tcs/pkcs11
Commit     : 858bfc8b93ded02a40886e2321240b5978e1aa42
Path       : published/3-02/
Spec       : https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html

3a205ff9a12247108193d124571fac88e38b59f1273e462baa1b5e00cd182fa0  pkcs11f.h
bbc8a26569ce56e0dea540f03dffd56be305175e8e61cad2b8fffd7c65dbf6d8  pkcs11.h
95738fdcd9b5c9c73f55f9132aefa87354556cec1c46f681b8a2000b8b5dbccb  pkcs11t.h
```

`make refresh-headers` re-fetches from that commit and prints the same digests.

`internal/headers/platform.h` is **not** an OASIS file. It is original work
(Copyright (c) 2026 Contributors to the Eclipse KeyPont project, MIT) that supplies the five
platform-configuration macros the OASIS C headers require callers to define, per
the documentation block at the top of `pkcs11.h`.

## License of the OASIS C headers

Each OASIS C header carries this notice, which is retained unmodified:

> Copyright (c) OASIS Open 2016, 2019, 2024. All Rights Reserved.
> Distributed under the terms of the OASIS IPR Policy,
> [http://www.oasis-open.org/policies-guidelines/ipr], AS-IS, WITHOUT ANY
> IMPLIED OR EXPRESS WARRANTY; there is no warranty of MERCHANTABILITY, FITNESS
> FOR A PARTICULAR PURPOSE or NONINFRINGEMENT of the rights of others.

The OASIS IPR Policy permits reproduction and distribution of these published
header files. Their OASIS copyright **must remain intact** — do not edit these
three `.h` files. If they need updating, replace them with fresh upstream copies
and re-run `make generate`.

The MIT license that covers the rest of this repository applies to the original
Go code and `platform.h`, **not** to the OASIS-copyrighted headers, which remain
under the OASIS notice above.

## Machine-readable licensing (REUSE)

Every file declares its holder and licence under the [REUSE
specification](https://reuse.software) v3.3; `make reuse` lints that in CI.

- Licence texts are in `LICENSES/`. `MIT.txt` covers everything except the three
  OASIS C headers, whose terms are `LicenseRef-OASIS-IPR-Policy` — a local
  identifier, because the OASIS IPR Policy is a committee policy and not on the
  SPDX License List. `LICENSES/MIT.txt` must stay identical to `LICENSE`: `reuse`
  reads only the former, humans read the latter.
- The OASIS C headers stay byte-for-byte verbatim and therefore carry no SPDX
  comment; they are declared in `internal/headers/REUSE.toml`, which is why that
  file sits next to them.
- One holder, one spelling: `2026 Contributors to the Eclipse KeyPont project` in
  every `SPDX-FileCopyrightText` tag, and `Copyright (c) 2026 Contributors to the
  Eclipse KeyPont project` in `LICENSE` and `LICENSES/MIT.txt`. The umbrella is
  named rather than this repository — `crypto11` depends on `pkcs11-go`, `gose` on
  `crypto11` — so a distribution packaging the chain reports one holder.
  *Contributors*, because every author of a file holds copyright in it, maintainer
  or not. `make reuse` fails on a `©`, a re-added `Copyright (c)` prefix,
  `maintainers`, `authors` or a renamed umbrella: the exact phrasing is what a
  downstream summary quotes.

`reuse` says who holds what, not which files a distributor may ship. Repacking the
OASIS C headers out is a downstream decision — see [Optional build against system
headers](#optional-build-against-system-headers-nss) and the [repack
recipe](./docs/packaging.md#when-the-oasis-c-headers-cannot-be-shipped).

## Optional build against system headers (NSS)

The vendored OASIS C headers are the default and the only headers this repository
distributes. An opt-in build tag switches compilation to a PKCS #11 header set
already installed on the machine:

```sh
go build -tags pkcs11_system_headers ./...
go test  -tags pkcs11_system_headers ./...
```

This exists because Debian cannot ship the OASIS C headers (see
<https://github.com/eclipse-keypont/pkcs11-go/issues/64>): a package there can
build against NSS (Network Security Services, Mozilla's cryptography library),
<https://github.com/mozilla/nss>, instead. In this mode `internal/headers/platform.h`
includes `<pkcs11.h>` with angle brackets and leaves the five `CK_*` macros to the
system headers, and `cryptoki/headers_system.go` adds `pkg-config: nss` so the
NSPR include directory comes along too. Debian's package is `libnss3-dev`; RHEL
family distributions call it `nss-devel`.

The NSS C headers used in this mode are **not** part of this repository: they are
read from the build host and neither vendored nor redistributed. They are
licensed differently from the OASIS C headers:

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
  <https://github.com/mozilla/nss>.

Building against those headers does not change the licence of this repository's
code and does not link NSS into the binary: the cgo binding still loads whatever
PKCS #11 shared object it is given. It does mean the build depends on the
system's header set, and that the two header sets must be kept compatible; the
CI `system-headers` job builds and tests this mode alongside the default one.
