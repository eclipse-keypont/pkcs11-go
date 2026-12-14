// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
// SPDX-License-Identifier: MIT

// Package headers holds the OASIS PKCS #11 v3.2 C header files used by the
// cryptoki package via CGo. The package contains no Go code; it exists solely
// so that go mod vendor copies the .h files alongside the Go sources.
//
// The opt-in pkcs11_system_headers build tag compiles the cgo binding against
// the PKCS #11 headers installed on the machine instead; the files here are then
// unused at build time but stay vendored so the default build remains the
// self-contained one.
//
// See the repository-root NOTICE.md for copyright and licence information.
package headers
