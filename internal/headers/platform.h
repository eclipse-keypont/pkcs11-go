/*
 * platform.h — Cryptoki platform-configuration shim.
 *
 * SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
 * SPDX-License-Identifier: MIT
 *
 * PKCS #11 requires the consumer to supply five platform-specific macros and a
 * structure-packing convention *before* including <pkcs11.h>. The required
 * macros and their typical Unix definitions are documented verbatim in the
 * header comment block at the top of the OASIS pkcs11.h. This file provides
 * those definitions for the cgo binding and then pulls in the unmodified OASIS
 * headers. It deliberately contains no PKCS #11 declarations of its own — only
 * the configuration the spec demands of every caller.
 *
 * Derived solely from the OASIS PKCS #11 v3.2 header documentation; it is not a
 * copy of any third-party Go binding's helper header.
 *
 * System-header mode (build tag pkcs11_system_headers, -DPKCS11_USE_SYSTEM_HEADERS)
 * pulls in the PKCS #11 headers installed on the machine instead of the vendored
 * OASIS ones — NSS (Network Security Services, Mozilla's cryptography library)
 * on Debian and its derivatives. Those header sets define the
 * five macros themselves, so this file must not define them again (a differing
 * redefinition is a warning, and some sets define the pointers with a calling
 * convention we would otherwise override). Only NULL_PTR stays unconditional:
 * it is not part of the system headers' macro block but shim.c uses it. The
 * include uses angle brackets so it skips the vendored copies, which are
 * reached only by the quoted includes of the C surface (shim.h includes this
 * file by relative path) and never through a -I search path.
 */

#ifndef ECLIPSE_KEYPONT_PKCS11_PLATFORM_H
#define ECLIPSE_KEYPONT_PKCS11_PLATFORM_H 1

#ifdef PKCS11_USE_SYSTEM_HEADERS

/* The system header set supplies CK_PTR, CK_DECLARE_FUNCTION,
 * CK_DEFINE_FUNCTION, CK_DECLARE_FUNCTION_POINTER and CK_CALLBACK_FUNCTION. */
#  define PKCS11_HEADER_INCLUDE <pkcs11.h>

#else /* vendored OASIS headers */

/* 1. CK_PTR: the indirection string for making a pointer to an object. */
#  define CK_PTR *

/* 2/3. Cryptoki function declarations/definitions. On Unix no special export
 *      decoration is needed, so the name is emitted as-is. */
#  define CK_DECLARE_FUNCTION(returnType, name)         returnType name
#  define CK_DEFINE_FUNCTION(returnType, name)          returnType name

/* 4. Pointer to a Cryptoki API function. */
#  define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (* name)

/* 5. Pointer to an application-supplied callback function. */
#  define CK_CALLBACK_FUNCTION(returnType, name)        returnType (* name)

#  define PKCS11_HEADER_INCLUDE "pkcs11.h"

#endif /* PKCS11_USE_SYSTEM_HEADERS */

/* NULL_PTR: the null pointer value. Not one of the five macros, and shim.c
 * needs it, so it is defined in both modes. */
#ifndef NULL_PTR
#define NULL_PTR 0
#endif

/* Cryptoki mandates 1-byte structure packing (see the packing note at the top
 * of pkcs11.h). On Windows this packing is required for ABI compatibility with
 * loaded modules, so force it there unless the caller already asked for it.
 * On typical Unix ABIs the natural layout already matches, so packing is left
 * off to keep cgo field access straightforward. */
#if defined(_WIN32) && !defined(PACKED_STRUCTURES)
#  define PACKED_STRUCTURES 1
#endif

/* The include target is carried in a macro of its own, PKCS11_HEADER_INCLUDE,
 * and deliberately not in one named after the header. A macro holds its value
 * while the included file is read, so naming it PKCS11_H would hide the whole
 * header from any set whose include guard is spelled PKCS11_H: the guard would
 * read as already defined, and the #undef below would then leave no trace of
 * why nothing was declared. Both sets reached here today guard with a prefixed
 * name (_PKCS11_H_), so the hazard is latent rather than active. */
#ifdef PACKED_STRUCTURES
#  pragma pack(push, 1)
#  include PKCS11_HEADER_INCLUDE
#  pragma pack(pop)
#else
#  include PKCS11_HEADER_INCLUDE
#endif

#undef PKCS11_HEADER_INCLUDE

/*
 * Naturally aligned mirror of CK_INFO.
 *
 * When the Cryptoki structures are byte-packed, Go's cgo refuses to expose
 * fields that fall on unaligned offsets. Reading CK_INFO therefore goes through
 * this default-aligned copy. The field layout is dictated by the spec's
 * definition of CK_INFO (§3.1).
 */
typedef struct alignedCKInfo {
	CK_VERSION  cryptokiVersion;
	CK_UTF8CHAR manufacturerID[32];
	CK_FLAGS    flags;
	CK_UTF8CHAR libraryDescription[32];
	CK_VERSION  libraryVersion;
} alignedCKInfo;

#endif /* ECLIPSE_KEYPONT_PKCS11_PLATFORM_H */
