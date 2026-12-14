<!--
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
SPDX-License-Identifier: MIT
-->

# Contributing

Contributions are welcome, as issues or pull requests. This project is an Eclipse Foundation
project: contributors sign the [Eclipse Contributor Agreement](https://www.eclipse.org/legal/eca/)
once, and every commit carries a `Signed-off-by` trailer (`git commit -s`). Pull requests are
reviewed by a committer other than the author.

## Checks CI runs, and how to run them locally

| Check | Locally | Workflow |
| --- | --- | --- |
| build, vet, unit tests | `make build vet test` | `ci.yml` |
| linting | `make lint`, `make lint-fix` | `lint.yml` |
| static security analysis | `make gosec` | `gosec.yml` |
| dependency vulnerabilities | `make govulncheck` | `govulncheck.yml` |
| SPDX / REUSE compliance | `make reuse` | `reuse.yml` |
| generated files are current | `make generate && git diff --exit-code` | `ci.yml` |
| system-header build (NSS) | `make build-system-headers vet-system-headers test-system-headers` | `ci.yml` |
| repack against the NSS C headers | `make repack-check` | `ci.yml` |

Tools CI pins, and the one-time install for each:

```sh
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest   # make lint
go install github.com/securego/gosec/v2/cmd/gosec@latest                   # make gosec
go install golang.org/x/vuln/cmd/govulncheck@latest                        # make govulncheck
uv tool install reuse                                                      # make reuse
```

`uv tool install` puts `reuse` on your `PATH` in an isolated environment, the same thing `pipx
install` does; `uvx reuse lint` runs it once without installing anything, which is enough to check a
single tree by hand but not to run `make reuse`, which calls the `reuse` binary.

`make lint` compiles cgo, so it needs a C toolchain (`gcc`/`clang`) and no HSM. `make reuse` also
fails if `LICENSES/MIT.txt` drifts from `LICENSE`, or if a copyright notice departs from the one
holder the project uses — see [`NOTICE.md`](./NOTICE.md).

## Testing against a real token

Unit tests need no HSM. Integration tests load a PKCS #11 module via `PKCS11_MODULE`, and the two
modules this project tests against are separate projects — use the names as written:

- **SoftHSMv3** ([`pqctoday-org/pqctoday-hsm`](https://github.com/pqctoday-org/pqctoday-hsm),
  module `libsofthsmv3.so`) speaks PKCS #11 v3.2 and is what the full v3.2 / PQC coverage needs.
  This is the recommended module for the integration suite.
- **SoftHSMv2** ([`softhsm/SoftHSMv2`](https://github.com/softhsm/SoftHSMv2), module
  `libsofthsm2.so`) speaks PKCS #11 v2.4: the v3.2-only tests self-skip against it. ML-DSA and
  ML-KEM were added to it in commits
  [`62c20ed`](https://github.com/softhsm/SoftHSMv2/commit/62c20ed415f1) and
  [`3129355`](https://github.com/softhsm/SoftHSMv2/commit/31293555b382), so a SoftHSMv2 built from
  source also exercises the PQC paths.

```sh
# against SoftHSMv3, the full suite:
make integration PKCS11_MODULE=/path/to/libsofthsmv3.so

# only the v3.2 / PQC tests:
make integration-v32 PKCS11_MODULE=/path/to/libsofthsmv3.so

# against SoftHSMv2; the v3.2-only tests skip:
make integration PKCS11_MODULE=/path/to/libsofthsm2.so
```

The unit tests build small C mock modules from `cryptoki/testdata` and `p11/testdata` through
`internal/mockmodule`, which is why they need a C compiler but no token. They use the vendored
OASIS C headers, or the NSS C header set when the vendored ones are absent.

## The vendored OASIS C headers

`cryptoki/zconst.go`, `zerror.go` and `zattr.go` are generated from `internal/headers/pkcs11t.h`
and committed. After a header refresh, or after touching `pkcs11t.h`, run `make generate`;
CI fails if the regenerated files differ from what is committed. Never hand-edit a generated file
or one of the three OASIS C headers — see [`NOTICE.md`](./NOTICE.md).

## Commits

Write a message that explains why the change is needed, not a restatement of the diff. Sign the
commit and sign it off:

```sh
git commit -S -s
```

Releases are tagged by a maintainer and signed by hand; see [Releases and
verification](./docs/releasing.md).
