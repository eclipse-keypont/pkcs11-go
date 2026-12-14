# SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
# SPDX-License-Identifier: MIT
#
# Makefile for github.com/eclipse-keypont/pkcs11-go — PKCS #11 v3.2 binding.
#
# This is an independent, clean-room binding derived from the OASIS PKCS #11
# v3.2 specification and its C headers (inspired by miekg/pkcs11, no code copied).
#
# The three official OASIS PKCS #11 v3.2 headers are downloaded verbatim into
# internal/headers/ from the OASIS pkcs11 GitHub repository (commit
# 858bfc8b93ded02a40886e2321240b5978e1aa42). They must never be hand-edited.
# After any header refresh, re-run `make generate` to regenerate the constants.

OASIS_COMMIT := 858bfc8b93ded02a40886e2321240b5978e1aa42
OASIS        := https://raw.githubusercontent.com/oasis-tcs/pkcs11/$(OASIS_COMMIT)/published/3-02
HEADER_DIR   := internal/headers
CHANGELOG    := CHANGELOG.md

.PHONY: all headers refresh-headers generate build build-system-headers vet \
        vet-system-headers test test-system-headers repack-check \
        integration integration-v32 lint lint-fix gosec govulncheck clean-headers \
        reuse version next release

all: headers generate build test

# ── Tool preconditions ───────────────────────────────────────────────────────
# $(call require,<binary>,<how to install it>) — fail early with an install hint.
#
# Probes by running the tool, not `command -v`: a goenv shim stays on PATH even
# when the tool is not installed for the active Go version, so `command -v` says
# yes and the build dies later. Exit 127 (missing binary or dead shim) is the
# only status treated as missing; tools without --version exit 1 or 2 and pass.
#
# A hint must not contain a comma — make would read it as another $(call) argument.
define require
@$(1) --version >/dev/null 2>&1; \
if [ $$? -eq 127 ]; then \
    echo "$(1) not found. Install it with:"; \
    echo "  $(2)"; \
    exit 1; \
fi
endef

# ── Download official OASIS headers ──────────────────────────────────────────
headers: $(HEADER_DIR)/pkcs11t.h $(HEADER_DIR)/pkcs11f.h $(HEADER_DIR)/pkcs11.h

$(HEADER_DIR)/pkcs11t.h:
	$(call require,curl,sudo apt-get install curl)
	curl -sSfL "$(OASIS)/pkcs11t.h" -o $@

$(HEADER_DIR)/pkcs11f.h:
	$(call require,curl,sudo apt-get install curl)
	curl -sSfL "$(OASIS)/pkcs11f.h" -o $@

$(HEADER_DIR)/pkcs11.h:
	$(call require,curl,sudo apt-get install curl)
	curl -sSfL "$(OASIS)/pkcs11.h" -o $@

# Force re-download even when files already exist, then record their digests.
refresh-headers:
	$(call require,curl,sudo apt-get install curl)
	curl -sSfL "$(OASIS)/pkcs11t.h" -o $(HEADER_DIR)/pkcs11t.h
	curl -sSfL "$(OASIS)/pkcs11f.h" -o $(HEADER_DIR)/pkcs11f.h
	curl -sSfL "$(OASIS)/pkcs11.h"  -o $(HEADER_DIR)/pkcs11.h
	@cd $(HEADER_DIR) && sha256sum pkcs11f.h pkcs11.h pkcs11t.h
	@echo "Refreshed all three official OASIS v3.2 headers. Run 'make generate'."

# ── Code generation ──────────────────────────────────────────────────────────
# cryptoki/zconst.go is generated from internal/headers/pkcs11t.h by the
# //go:generate directive in cryptoki/doc.go (cmd/genconst). Must be re-run
# after `make headers` or `make refresh-headers`.
generate:
	go generate ./...

# ── Build ────────────────────────────────────────────────────────────────────
build:
	go build ./...

# ── System-header mode ───────────────────────────────────────────────────────
# Compiles against the PKCS #11 header set installed on the machine (NSS,
# Network Security Services, Mozilla's cryptography library, on Debian) via
# pkg-config: nss, instead of the vendored OASIS headers. This is
# the route Debian packaging takes for the licence reasons in NOTICE.md; it is
# opt-in and both modes are built in CI so the two header sets cannot drift
# apart unnoticed.
build-system-headers:
	go build -tags pkcs11_system_headers ./...

vet-system-headers:
	go vet -tags pkcs11_system_headers ./...

test-system-headers:
	go test -tags pkcs11_system_headers ./...

# ── Repack check ─────────────────────────────────────────────────────────────
# Replays, in a scratch copy of the working tree, what a distribution that
# cannot ship the OASIS headers does (Debian, issue #64): delete the three OASIS
# headers and the generated z*.go files, make headers_system.go unconditional
# (no build tag, since reverse dependencies cannot pass one), regenerate the
# z*.go files from the system pkcs11t.h, compare them byte for byte with the
# committed ones, then vet, build and test. Needs
# libnss3-dev and pkg-config. The copy is left in a fresh mktemp directory,
# whose path is printed. CI runs this in a debian:sid container.
repack-check:
	@set -e; \
	dir=$$(mktemp -d); \
	echo "repack-check: working in $$dir"; \
	tar --exclude=.git -cf - . | tar -xf - -C "$$dir"; \
	cd "$$dir"; \
	mkdir .baseline; \
	cp cryptoki/zconst.go cryptoki/zerror.go cryptoki/zattr.go .baseline/; \
	rm -f $(HEADER_DIR)/pkcs11.h $(HEADER_DIR)/pkcs11f.h $(HEADER_DIR)/pkcs11t.h \
	      $(HEADER_DIR)/REUSE.toml LICENSES/LicenseRef-OASIS-IPR-Policy.txt \
	      cryptoki/zconst.go cryptoki/zerror.go cryptoki/zattr.go; \
	grep -v '^//go:build pkcs11_system_headers$$' cryptoki/headers_system.go > headers_system.go.tmp; \
	mv headers_system.go.tmp cryptoki/headers_system.go; \
	ln -s "$$(pkg-config --variable=includedir nss)/pkcs11t.h" $(HEADER_DIR)/pkcs11t.h; \
	echo "repack-check: regenerating from $$(readlink $(HEADER_DIR)/pkcs11t.h)"; \
	go generate ./cryptoki/; \
	echo "repack-check: checking the output matches the committed files"; \
	for f in zconst zerror zattr; do \
	    cmp cryptoki/$$f.go .baseline/$$f.go || { \
	        echo "$$f.go differs between the OASIS and NSS header sets" >&2; exit 1; }; \
	done; \
	go vet ./...; \
	go build ./...; \
	go test ./...

# ── Vet ──────────────────────────────────────────────────────────────────────
vet:
	go vet ./...

# ── Lint ─────────────────────────────────────────────────────────────────────
# Runs golangci-lint (v2) against .golangci.yml — the same checks as the CI
# Lint workflow, so you can catch issues before pushing. cgo needs a C toolchain
# (gcc/clang); SoftHSM is NOT required for linting.
#
# Install the linter (v2, matching CI's `version: latest`):
#   go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
# Ensure $(go env GOPATH)/bin is on your PATH, then `golangci-lint version`.
GOLANGCI_LINT ?= golangci-lint
GOLANGCI_LINT_INSTALL_HINT := go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest

lint:
	$(call require,$(GOLANGCI_LINT),$(GOLANGCI_LINT_INSTALL_HINT))
	$(GOLANGCI_LINT) run ./...

# Auto-fix the mechanically-fixable findings (formatting, some conversions):
lint-fix:
	$(call require,$(GOLANGCI_LINT),$(GOLANGCI_LINT_INSTALL_HINT))
	$(GOLANGCI_LINT) run --fix ./...

# ── Vulnerability scan ───────────────────────────────────────────────────────
# Runs govulncheck (reachability-aware, cross-checked against the Go vuln DB) —
# the same check as the CI govulncheck workflow (.github/workflows/govulncheck.yml).
#
# Install govulncheck:
#   go install golang.org/x/vuln/cmd/govulncheck@latest
GOVULNCHECK ?= govulncheck

govulncheck:
	$(call require,$(GOVULNCHECK),go install golang.org/x/vuln/cmd/govulncheck@latest)
	$(GOVULNCHECK) -show verbose ./...

# ── Security scan ────────────────────────────────────────────────────────────
# Runs gosec (https://github.com/securego/gosec) — a static-analysis security
# scanner for Go code. Complements govulncheck (dependency CVEs) by flagging
# insecure code patterns in this module itself — the same check as the CI gosec
# workflow (.github/workflows/gosec.yml).
#
# -exclude-generated skips machine-produced files: the cgo wrappers in the Go
# build cache (cryptoki/shim.c) and the committed zconst.go/zerror.go. Without
# it gosec reports a dozen G115 integer-overflow false positives in the cgo
# output, which cannot carry a #nosec annotation.
#
# Install gosec (same version as CI):
#   go install github.com/securego/gosec/v2/cmd/gosec@71577268350e1e0f2f1491de1ef53f1227b43c1f
#
# Pinned to gosec master (x/tools v0.52.0) instead of the v2.29.0 release:
# v2.29.0 links x/tools v0.49.0, which cannot decode the go1.27.5 export data
# (version 5 > maximum supported 4) and fails the scan. Move back to a tagged
# release once one ships x/tools >= v0.50.0.
GOSEC ?= gosec

gosec:
	$(call require,$(GOSEC),go install github.com/securego/gosec/v2/cmd/gosec@71577268350e1e0f2f1491de1ef53f1227b43c1f)
	$(GOSEC) -exclude-generated ./...

# ── REUSE compliance ─────────────────────────────────────────────────────────
# Every file declares its copyright holder and SPDX licence under the FSFE REUSE
# specification v3.3 (https://reuse.software) — the same check as the CI REUSE
# workflow. The licence texts live in LICENSES/. The three vendored OASIS headers
# must stay byte-for-byte verbatim (see NOTICE.md), so they cannot carry comment
# headers and are declared in internal/headers/REUSE.toml instead.
#
# Install the linter (either way):
#   uv tool install reuse
#   pipx install reuse
REUSE ?= reuse

# One holder, spelled one way. A copyright statement's exact phrasing is what a
# downstream summary quotes, so a notice that drifts is a defect even when it
# names the same people: "©" against "(c)", a re-added "Copyright" prefix,
# "maintainers" or "authors" against "Contributors", a renamed umbrella — each
# one splits one holder into two in an SPDX or REUSE report. The canonical form
# is the one the REUSE FAQ recommends,
# https://reuse.software/faq/#standard-copyright — the tag, then the year and the
# copyright holder, with no "Copyright (c)" prefix inside it.
# The MIT text in LICENSE still needs its "Copyright (c) ..." notice, because
# that clause is what the licence grants on.
COPYRIGHT_YEAR   ?= 2026
COPYRIGHT_HOLDER ?= Contributors to the Eclipse KeyPont project
SPDX_COPYRIGHT   := SPDX-FileCopyrightText: $(COPYRIGHT_YEAR) $(COPYRIGHT_HOLDER)
PLAIN_COPYRIGHT  := Copyright (c) $(COPYRIGHT_YEAR) $(COPYRIGHT_HOLDER)
# The OASIS headers keep the OASIS notice; their declaration is the one table.
COPYRIGHT_EXEMPT ?= internal/headers/REUSE.toml

reuse:
	$(call require,$(REUSE),uv tool install reuse)
	@cmp -s LICENSE LICENSES/MIT.txt || { \
	    echo "LICENSES/MIT.txt has drifted from LICENSE."; \
	    echo "REUSE reads LICENSES/, humans and other tooling read LICENSE:"; \
	    echo "  cp LICENSE LICENSES/MIT.txt"; \
	    exit 1; \
	}
	@drifting=$$(git grep -n -E '^[[:blank:]]*[#*/;-]*[[:blank:]]*SPDX-FileCopyrightText:' -- \
	        $$(git ls-files | grep -v -x -F '$(COPYRIGHT_EXEMPT)') \
	    | awk -v want='$(SPDX_COPYRIGHT)' '{ \
	        line = $$0; sub(/^[^:]*:[0-9]+:/, "", line); \
	        sub(/^[[:blank:]]*[#*\/;-]*[[:blank:]]*/, "", line); \
	        if (line != want) print $$0 }') ; \
	if [ -n "$$drifting" ]; then \
	    echo "Copyright notices have drifted from the one holder this project uses."; \
	    echo "  tag form:   $(SPDX_COPYRIGHT)"; \
	    echo "  prose form: $(PLAIN_COPYRIGHT)"; \
	    echo "  exempt:     $(COPYRIGHT_EXEMPT)"; \
	    echo; \
	    echo "$$drifting"; \
	    exit 1; \
	fi
	@plain=$$(sed -n '3p' LICENSE) ; \
	if [ "$$plain" != "$(PLAIN_COPYRIGHT)" ]; then \
	    echo "LICENSE line 3 is not the canonical copyright notice."; \
	    echo "  expected: $(PLAIN_COPYRIGHT)"; \
	    echo "  found:    $$plain"; \
	    exit 1; \
	fi
	$(REUSE) lint

# ── Tests ────────────────────────────────────────────────────────────────────
test:
	go test ./...

# Integration tests use a single PKCS11_MODULE for both PKCS #11 v2.4 and v3.2.
#
# SoftHSMv3 (https://github.com/pqctoday/softhsmv3) is recommended because it
# implements v3.2 while remaining fully backward-compatible with v2.4.
# System-installed libsofthsm2.so also works; v3.2/PQC tests will self-skip.
#
# No external tools required — token initialisation is done entirely via the
# PKCS#11 API (C_InitToken / C_InitPIN).
#
# Build SoftHSMv3 from source:
#   git clone https://github.com/pqctoday/softhsmv3
#   cd softhsmv3
#   cmake -B build -DCMAKE_BUILD_TYPE=Release
#   cmake --build build -j$(nproc)
#
# Run all integration tests (v2.4 compat + v3.2):
#   make integration PKCS11_MODULE=$PWD/softhsmv3/build/src/lib/libsofthsmv3.so
#
# Run only v3.2/PQC tests:
#   make integration-v32 PKCS11_MODULE=$PWD/softhsmv3/build/src/lib/libsofthsmv3.so

PKCS11_MODULE ?=
PKCS11_PIN    ?= 1234

integration:
	@if [ -z "$(PKCS11_MODULE)" ]; then \
	    echo ""; \
	    echo "Error: PKCS11_MODULE is not set."; \
	    echo ""; \
	    echo "Example:"; \
	    echo "  make integration PKCS11_MODULE=/path/to/libsofthsmv3.so"; \
	    echo ""; \
	    exit 1; \
	fi
	PKCS11_MODULE="$(PKCS11_MODULE)" PKCS11_PIN="$(PKCS11_PIN)" \
	    go test -v ./...

# Run only the v3.2 / PQC tests (faster when iterating on new algorithms):
# ML-KEM, ML-DSA, SLH-DSA, stateless verify, validation flags, key wrap.
V32_TESTS := TestIntegrationMLKEM|TestIntegrationMLDSA|TestIntegrationSLHDSA|TestIntegrationStatelessVerify|TestIntegrationGetSessionValidationFlags|TestIntegrationAESKeyWrap|TestIntegrationAuthenticatedWrap

integration-v32:
	@if [ -z "$(PKCS11_MODULE)" ]; then \
	    echo "Error: PKCS11_MODULE is not set."; \
	    exit 1; \
	fi
	PKCS11_MODULE="$(PKCS11_MODULE)" PKCS11_PIN="$(PKCS11_PIN)" \
	    go test -v -run '$(V32_TESTS)' ./...

# ── clean-headers ────────────────────────────────────────────────────────────
# Removes the downloaded OASIS headers (run `make headers` to restore them).
# Keeps platform.h, which is part of this repository.
clean-headers:
	rm -f $(HEADER_DIR)/pkcs11t.h $(HEADER_DIR)/pkcs11f.h $(HEADER_DIR)/pkcs11.h

# ── Release ───────────────────────────────────────────────────────────────────
# Git tags are the single source of truth for the version: nothing in the Go
# code carries one. `make release` derives the next version from the most recent
# v* tag and the bump you ask for; no build artifacts are produced or uploaded.
#
#   * make version           print what git says HEAD is (git describe)
#   * make next BUMP=minor   print the version that BUMP would cut
#   * Rename CHANGELOG.md's "## [Unreleased]" to "## [$VERSION] - <date>"
#   * make release BUMP=minor  (commits "Release $VERSION", tags, pushes)
#
# BUMP, applied to the newest v* tag (say v1.1.0-rc1 or v1.1.0):
#
#   major  1.1.0-rc1 -> 2.0.0     minor  1.1.0-rc1 -> 1.2.0
#   patch  1.1.0-rc1 -> 1.1.1     rc     1.1.0-rc1 -> 1.1.0-rc2
#   final  1.1.0-rc1 -> 1.1.0
#
# major/minor/patch drop any pre-release identifier, so they always move to a
# final version; add PRE to keep one (BUMP=minor PRE=rc1 -> 1.2.0-rc1), which is
# how the first candidate of a new line is cut. rc increments the trailing digits
# of the current identifier and so requires the newest tag to have one; final
# strips it. VERSION=x.y.z overrides the whole computation — the escape hatch for
# the first tag in a repository or a version this arithmetic will not produce.
#
# The changelog step is enforced, not documented: `make release` refuses to tag
# unless CHANGELOG.md carries a dated section for the computed version. It is
# easy to forget, and a tag cannot be taken back. Cutting a tag that already
# exists is refused for the same reason.
#
# The tag is created with `git tag -s` (GPG/SSH-signed, per your git signing
# config) so consumers can `git verify-tag v$VERSION`. Pushing the tag triggers
# .github/workflows/release.yml, which builds a signed source archive with SLSA3
# provenance. `go get` consumers still rely on go.sum + sum.golang.org.
#
# NEXT_VERSION prints the version BUMP/VERSION select, and is the one place that
# arithmetic lives; both `next` and `release` read it. It needs the tags to be
# present locally — a shallow or tagless clone (CI's default checkout) can only
# use VERSION.
define NEXT_VERSION
set -eu
if [ -n "$${VERSION:-}" ]; then printf '%s\n' "$$VERSION"; exit 0; fi
case "$${BUMP:-}" in
    major|minor|patch|rc|final) ;;
    "") echo "BUMP is not set. Use one of:" >&2
        echo "  make release BUMP=major|minor|patch|rc|final [PRE=rc1]" >&2
        echo "  make release VERSION=1.2.0" >&2
        exit 1 ;;
    *)  echo "BUMP=$$BUMP is not one of major, minor, patch, rc, final." >&2
        exit 1 ;;
esac
last=$$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null || true)
if [ -z "$$last" ]; then
    echo "No v* tag found: nothing to bump from." >&2
    echo "  Fetch the tags (git fetch --tags), or cut the first release with" >&2
    echo "  make release VERSION=1.0.0" >&2
    exit 1
fi
base=$${last#v}
pre=""
case $$base in
    *-*) pre=$${base#*-}; base=$${base%%-*} ;;
esac
major=$${base%%.*}
rest=$${base#*.}
minor=$${rest%%.*}
patch=$${rest#*.}
case "$$BUMP" in
    major)  major=$$((major + 1)); minor=0; patch=0; pre=$${PRE:-} ;;
    minor)  minor=$$((minor + 1)); patch=0; pre=$${PRE:-} ;;
    patch)  patch=$$((patch + 1)); pre=$${PRE:-} ;;
    final)
        if [ -z "$$pre" ]; then
            echo "BUMP=final needs $$last to be a pre-release; it is already final." >&2
            exit 1
        fi
        pre="" ;;
    rc)
        if [ -z "$$pre" ]; then
            echo "BUMP=rc needs $$last to carry a pre-release identifier." >&2
            echo "  For the first candidate of a new version, name the bump it" >&2
            echo "  belongs to: make release BUMP=minor PRE=rc1" >&2
            exit 1
        fi
        stem=$$(printf '%s' "$$pre" | sed 's/[0-9]*$$//')
        num=$$(printf '%s' "$$pre" | sed 's/^.*[^0-9]//')
        pre="$$stem$$((num + 1))" ;;
esac
v="$$major.$$minor.$$patch"
if [ -n "$$pre" ]; then v="$$v-$$pre"; fi
printf '%s\n' "$$v"
endef
export NEXT_VERSION

# What git says HEAD is: the newest tag, commits since it, the abbreviated SHA,
# and -dirty when the tree has uncommitted changes.
version:
	@git describe --tags --always --dirty 2>/dev/null \
	    || { echo "not a git repository (or no commits yet)" >&2; exit 1; }

next:
	@sh -c "$$NEXT_VERSION"

release:
	@v=$$(sh -c "$$NEXT_VERSION"); \
	if git rev-parse -q --verify "refs/tags/v$$v" >/dev/null; then \
	    echo "Tag v$$v already exists."; \
	    exit 1; \
	fi; \
	if ! grep -q "^## \[$$v\] - " $(CHANGELOG); then \
	    echo "$(CHANGELOG) has no released section for $$v."; \
	    echo "  Rename '## [Unreleased]' to '## [$$v] - $$(date +%Y-%m-%d)',"; \
	    echo "  then update the link definitions at the foot of the file."; \
	    exit 1; \
	fi; \
	echo "Committing release $$v"; \
	git commit -am "Release $$v"; \
	git tag -s "v$$v" -m "Release v$$v"; \
	echo "Pushing release $$v"; \
	git push --tags; \
	git push; \
	echo "Released $$v"
