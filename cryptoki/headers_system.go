//go:build pkcs11_system_headers

// SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
// SPDX-License-Identifier: MIT

package cryptoki

/*
#cgo CFLAGS: -DPKCS11_USE_SYSTEM_HEADERS
#cgo pkg-config: nss
*/
import "C"

// Build-tag file that switches cgo from the vendored OASIS PKCS #11 headers to
// the system header set:
//
//	go build -tags pkcs11_system_headers ./...
//
// pkg-config, not a bare -I/usr/include/nss: NSS (Network Security Services,
// Mozilla's cryptography library) ships a pkcs11.h that includes prtypes.h,
// so the compiler also needs the NSPR include directory, and the nss .pc file
// provides both (-I/usr/include/nss -I/usr/include/nspr on Debian). The define
// is what internal/headers/platform.h keys on to include <pkcs11.h> with angle
// brackets and to skip the five CK_* macros that the system headers define
// themselves.
//
// Only the headers change: the module still loads whatever PKCS #11 shared
// object New is given, so this must be tested against the same modules as the
// default build. The system header set is not vendored and no NSS code is
// linked; see the repository-root NOTICE.md.
