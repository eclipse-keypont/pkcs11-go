<!--
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
SPDX-License-Identifier: MIT
-->

# Releases and verification

## What `go get` already guarantees

For consumers, integrity comes from the module ecosystem: `go.sum` pins content hashes, and the
public checksum database [`sum.golang.org`](https://sum.golang.org) — a tamper-evident
transparency log — is checked on every fetch. Nothing needs configuring for that.

## What a release adds

On top of the above, every release is independently signed and attested.

**Signed tags.** Release tags are signed (`git tag -s`). Verify one with:

```sh
git verify-tag v1.6.2
```

**Signed source archive, cosign bundle, SLSA3 provenance.** Pushing a `v*` tag runs
[`release.yml`](../.github/workflows/release.yml), which attaches to the GitHub Release a source
archive (`pkcs11-go-<tag>.tar.gz`), its SHA-256, a keyless [cosign](https://github.com/sigstore/cosign)
signature bundle, and a [SLSA3](https://slsa.dev) provenance (`*.intoto.jsonl`). These serve
auditors and OpenSSF Scorecard; `go get` does not use them. Verify a downloaded archive with:

```sh
# cosign signature (keyless, GitHub OIDC identity):
cosign verify-blob \
  --bundle pkcs11-go-v1.6.2.tar.gz.cosign.bundle \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/eclipse-keypont/pkcs11-go/.github/workflows/release.yml@refs/tags/v1.6.2$' \
  pkcs11-go-v1.6.2.tar.gz

# SLSA provenance:
slsa-verifier verify-artifact \
  --provenance-path pkcs11-go-v1.6.2.tar.gz.intoto.jsonl \
  --source-uri github.com/eclipse-keypont/pkcs11-go \
  --source-tag v1.6.2 \
  pkcs11-go-v1.6.2.tar.gz
```

Release-to-release changes are recorded in [CHANGELOG.md](../CHANGELOG.md). The GitHub Release
notes are generated from commits and live only on the Releases page; the changelog ships inside
the module and the signed source archive.

## Where the version comes from

The version lives in the git tags and nowhere else — no constant in the Go code to bump, and
nothing to drift out of step with the tag it names.

```sh
make version           # what git says HEAD is: v1.6.1-2-gb49e180-dirty
make next BUMP=minor   # the version that bump would cut: 1.7.0
```

## Cutting a release

Rename the changelog's `## [Unreleased]` heading to the new version and date, then run `make
release` with the bump you want. It derives the version from the newest `v*` tag and refuses to tag
if the changelog has no dated section for it, or if the tag already exists.

```sh
make release BUMP=patch            # 1.6.2       -> 1.6.3
make release BUMP=minor            # 1.6.2       -> 1.7.0
make release BUMP=rc               # 1.7.0-rc.1  -> 1.7.0-rc.2
make release BUMP=final            # 1.7.0-rc.2  -> 1.7.0
make release BUMP=minor PRE=rc.1   # 1.6.2       -> 1.7.0-rc.1
make release VERSION=2.0.0         # override the arithmetic entirely
```

`major`, `minor` and `patch` drop any pre-release identifier unless `PRE` keeps one; `rc`
increments the trailing digits of the current one. Release candidates use a dot — `vX.Y.Z-rc.N` —
because `rc.2` compares numerically whereas `rc2` compares alphabetically and sorts after `rc10`.
The bump reads the local tags, so run `git fetch --tags` first if the clone may be behind.

Tags are signed by hand; do not push one from a script.
