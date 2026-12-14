/*
 * mock.c — a stand-in PKCS #11 module for the interface-negotiation tests.
 *
 * SPDX-FileCopyrightText: Copyright (c) 2026 The Eclipse Foundation and pkcs11-go Contributors
 * SPDX-License-Identifier: MIT
 *
 * It implements only what loading needs, C_GetFunctionList, C_GetInterface
 * and C_GetInterfaceList. The interfaces it offers depend on how it is
 * compiled:
 *
 *   (default)                 default interface 3.0, version 3.2 available on request
 *   MOCK_DEFAULT_32           default interface 3.2, lookups by version refused
 *   MOCK_ONLY_30              a 3.0 interface only
 *   MOCK_DEFAULT_33           default interface 3.3, lookups by version refused,
 *                             no 3.2 interface listed
 *   MOCK_DEFAULT_33_LISTS_32  as MOCK_DEFAULT_33, but C_GetInterfaceList also
 *                             lists a 3.2 interface
 *   MOCK_DEFAULT_40           default interface 4.0, lookups by version refused
 *
 * Every function-list entry is NULL except C_GetInfo, which tells the tests
 * which list the binding dispatches the common entry points through:
 *
 *   the 2.x list (C_GetFunctionList)   CKR_OK, cryptokiVersion 2.40
 *   the 3.0 and 3.2 lists              NULL, so CKR_FUNCTION_NOT_SUPPORTED
 *   the 3.3 and 4.0 lists              CKR_VENDOR_DEFINED
 *
 * The 3.3 and 4.0 lists stand for a list whose layout the binding does not
 * know. They are declared with the 3.2 layout only so that C_GetInfo sits
 * where a binding that wrongly read them as 3.2 lists would call it: reaching
 * it is the failure the tests look for.
 */

#include <string.h>

#include "platform.h"

static CK_RV getinfo20(CK_INFO_PTR pInfo) {
	if (pInfo == NULL_PTR) {
		return CKR_ARGUMENTS_BAD;
	}
	memset(pInfo, ' ', sizeof(*pInfo));
	pInfo->cryptokiVersion.major = 2;
	pInfo->cryptokiVersion.minor = 40;
	pInfo->flags = 0;
	pInfo->libraryVersion.major = 1;
	pInfo->libraryVersion.minor = 0;
	return CKR_OK;
}

static CK_RV getinfo_unknown_layout(CK_INFO_PTR pInfo) {
	(void)pInfo;
	return CKR_VENDOR_DEFINED;
}

static CK_FUNCTION_LIST list20 = {.version = {2, 40}, .C_GetInfo = getinfo20};
static CK_FUNCTION_LIST_3_0 list30 = {{3, 0}};
static CK_FUNCTION_LIST_3_2 list32 = {{3, 2}};
static CK_FUNCTION_LIST_3_2 list33 = {.version = {3, 3}, .C_GetInfo = getinfo_unknown_layout};
static CK_FUNCTION_LIST_3_2 list40 = {.version = {4, 0}, .C_GetInfo = getinfo_unknown_layout};

static CK_INTERFACE iface30 = {(CK_CHAR_PTR) "PKCS 11", &list30, 0};
static CK_INTERFACE iface32 = {(CK_CHAR_PTR) "PKCS 11", &list32, 0};
static CK_INTERFACE iface33 = {(CK_CHAR_PTR) "PKCS 11", &list33, 0};
static CK_INTERFACE iface40 = {(CK_CHAR_PTR) "PKCS 11", &list40, 0};

/* The interfaces C_GetInterfaceList reports, the default first. */
#if defined(MOCK_DEFAULT_32)
static CK_INTERFACE_PTR listed[] = {&iface32};
#elif defined(MOCK_ONLY_30)
static CK_INTERFACE_PTR listed[] = {&iface30};
#elif defined(MOCK_DEFAULT_33)
static CK_INTERFACE_PTR listed[] = {&iface33};
#elif defined(MOCK_DEFAULT_33_LISTS_32)
static CK_INTERFACE_PTR listed[] = {&iface33, &iface32};
#elif defined(MOCK_DEFAULT_40)
static CK_INTERFACE_PTR listed[] = {&iface40};
#else
static CK_INTERFACE_PTR listed[] = {&iface30, &iface32};
#endif

#define LISTED_COUNT ((CK_ULONG)(sizeof(listed) / sizeof(listed[0])))

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR ppFunctionList) {
	if (ppFunctionList == NULL_PTR) {
		return CKR_ARGUMENTS_BAD;
	}
	*ppFunctionList = &list20;
	return CKR_OK;
}

CK_RV C_GetInterfaceList(CK_INTERFACE_PTR pInterfacesList, CK_ULONG_PTR pulCount) {
	if (pulCount == NULL_PTR) {
		return CKR_ARGUMENTS_BAD;
	}
	if (pInterfacesList == NULL_PTR) {
		*pulCount = LISTED_COUNT;
		return CKR_OK;
	}
	if (*pulCount < LISTED_COUNT) {
		*pulCount = LISTED_COUNT;
		return CKR_BUFFER_TOO_SMALL;
	}
	for (CK_ULONG i = 0; i < LISTED_COUNT; i++) {
		pInterfacesList[i] = *listed[i];
	}
	*pulCount = LISTED_COUNT;
	return CKR_OK;
}

static int is_version(CK_VERSION_PTR v, CK_BYTE major, CK_BYTE minor) {
	return v->major == major && v->minor == minor;
}

CK_RV C_GetInterface(CK_UTF8CHAR_PTR pInterfaceName, CK_VERSION_PTR pVersion,
                     CK_INTERFACE_PTR_PTR ppInterface, CK_FLAGS flags) {
	(void)flags;
	if (ppInterface == NULL_PTR) {
		return CKR_ARGUMENTS_BAD;
	}
	if (pInterfaceName != NULL_PTR && strcmp((const char *)pInterfaceName, "PKCS 11") != 0) {
		return CKR_ARGUMENTS_BAD;
	}
#if defined(MOCK_DEFAULT_32) || defined(MOCK_DEFAULT_33) || \
    defined(MOCK_DEFAULT_33_LISTS_32) || defined(MOCK_DEFAULT_40)
	/* These modules refuse lookups by version and answer with their default. */
	if (pVersion != NULL_PTR) {
		return CKR_ARGUMENTS_BAD;
	}
	*ppInterface = listed[0];
#elif defined(MOCK_ONLY_30)
	if (pVersion != NULL_PTR && !is_version(pVersion, 3, 0)) {
		return CKR_ARGUMENTS_BAD;
	}
	*ppInterface = &iface30;
#else
	if (pVersion == NULL_PTR || is_version(pVersion, 3, 0)) {
		*ppInterface = &iface30;
	} else if (is_version(pVersion, 3, 2)) {
		*ppInterface = &iface32;
	} else {
		return CKR_ARGUMENTS_BAD;
	}
#endif
	return CKR_OK;
}
