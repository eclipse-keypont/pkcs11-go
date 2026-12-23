// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
// SPDX-License-Identifier: MIT

package cryptoki

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// NewAttribute builds an Attribute for a CKA_ type, encoding value into the raw
// bytes Cryptoki expects:
//
//	nil            → no value (length query / absent)
//	bool           → CK_BBOOL (1 byte)
//	int, uint      → CK_ULONG in the platform's native width
//	string, []byte → the bytes as-is (copied, so later mutation/wipe is safe)
//
// It panics on an unsupported value type, a negative int, or a value that does
// not fit the platform's CK_ULONG, mirroring how a misuse here is a programming
// error rather than a runtime condition.
func NewAttribute(typ uint, value any) *Attribute {
	a := &Attribute{Type: typ}
	switch v := value.(type) {
	case nil:
		// leave Value nil
	case bool:
		a.Value = ckBBool(v)
	case int:
		if v < 0 {
			panic("cryptoki: NewAttribute: negative int is not a valid CK_ULONG")
		}
		a.Value = ckULong(uint(v))
	case uint:
		a.Value = ckULong(v)
	case string:
		a.Value = []byte(v)
	case []byte:
		// Copy so the attribute does not alias (and is not corrupted by a later
		// wipe of) the caller's slice.
		a.Value = append([]byte(nil), v...)
	default:
		panic(fmt.Sprintf("cryptoki: NewAttribute: unsupported value type %T", value))
	}
	return a
}

// CopyObject creates a copy of an object on the same session, applying an
// optional template to override or add attributes in the copy (C_CopyObject).
func (c *Ctx) CopyObject(sh SessionHandle, obj ObjectHandle, tmpl []*Attribute) (ObjectHandle, error) {
	m, release, err := c.grab()
	if err != nil {
		return 0, err
	}
	defer release()
	arr, n, freeAttrs, err := cAttributes(tmpl)
	if err != nil {
		return 0, err
	}
	defer freeAttrs()

	var newObj C.CK_OBJECT_HANDLE
	rv := C.ck_copy_object(m, C.CK_SESSION_HANDLE(sh), C.CK_OBJECT_HANDLE(obj), arr, n, &newObj)
	if err := toError(uint(rv)); err != nil {
		return 0, err
	}
	return ObjectHandle(newObj), nil
}

// CreateObject creates a new object from a template (C_CreateObject).
func (c *Ctx) CreateObject(sh SessionHandle, tmpl []*Attribute) (ObjectHandle, error) {
	m, release, err := c.grab()
	if err != nil {
		return 0, err
	}
	defer release()
	arr, n, freeAttrs, err := cAttributes(tmpl)
	if err != nil {
		return 0, err
	}
	defer freeAttrs()

	var obj C.CK_OBJECT_HANDLE
	rv := C.ck_create_object(m, C.CK_SESSION_HANDLE(sh), arr, n, &obj)
	if err := toError(uint(rv)); err != nil {
		return 0, err
	}
	return ObjectHandle(obj), nil
}

// DestroyObject destroys an object (C_DestroyObject).
func (c *Ctx) DestroyObject(sh SessionHandle, obj ObjectHandle) error {
	m, release, err := c.grab()
	if err != nil {
		return err
	}
	defer release()
	rv := C.ck_destroy_object(m, C.CK_SESSION_HANDLE(sh), C.CK_OBJECT_HANDLE(obj))
	return toError(uint(rv))
}

// GetObjectSize returns the size of an object in bytes (C_GetObjectSize).
func (c *Ctx) GetObjectSize(sh SessionHandle, obj ObjectHandle) (uint, error) {
	m, release, err := c.grab()
	if err != nil {
		return 0, err
	}
	defer release()
	var size C.CK_ULONG
	rv := C.ck_get_object_size(m, C.CK_SESSION_HANDLE(sh), C.CK_OBJECT_HANDLE(obj), &size)
	if err := toError(uint(rv)); err != nil {
		return 0, err
	}
	return infoULong(uint(size)), nil
}

// GetAttributeValue reads attribute values for an object (C_GetAttributeValue).
// Pass a template of Attributes with nil Value naming the types to read; the
// returned slice has the same length and order, with values filled in.
// Attributes the token reports as unavailable — including ones it refuses
// because they are sensitive — come back with a nil Value.
//
// When some requested attributes are sensitive or type-invalid, Cryptoki still
// fills in the readable ones and returns CKR_ATTRIBUTE_SENSITIVE or
// CKR_ATTRIBUTE_TYPE_INVALID. In that case GetAttributeValue returns the
// (partially populated) slice together with that error, so a caller can tell
// "sensitive/absent" apart from a hard failure. Value buffers are scrubbed
// before being freed, since they may hold key material.
func (c *Ctx) GetAttributeValue(sh SessionHandle, obj ObjectHandle, tmpl []*Attribute) ([]*Attribute, error) {
	m, release, err := c.grab()
	if err != nil {
		return nil, err
	}
	defer release()

	n := len(tmpl)
	if n == 0 {
		return nil, nil
	}
	// Template attributes (CKA_WRAP_TEMPLATE, CKA_UNWRAP_TEMPLATE,
	// CKA_DERIVE_TEMPLATE, ...) carry arrays of CK_ATTRIBUTE structures rather
	// than opaque bytes. This API only supports flat byte values, and a provider
	// supporting nested templates would interpret the nested pValue/ulValueLen
	// fields as caller-supplied buffer descriptors and dereference them. Reject
	// these types up front. CKA_ALLOWED_MECHANISMS is a flat array of
	// CK_MECHANISM_TYPE and is read like any other value.
	for i, a := range tmpl {
		if a == nil {
			return nil, fmt.Errorf("cryptoki: GetAttributeValue: template entry %d is nil", i)
		}
		if isTemplateAttribute(a.Type) {
			return nil, fmt.Errorf("cryptoki: GetAttributeValue: %s holds a nested template, which is not supported", AttributeName(a.Type))
		}
	}
	// cAttributeArray guards n * sizeof(CK_ATTRIBUTE) against overflow, the
	// same guard cAttributes applies to a template. n is the caller's template
	// length: on a 32-bit target a large n would wrap the multiplication and
	// make the unsafe.Slice below describe more elements than were allocated.
	arr := cAttributeArray(n, "GetAttributeValue")
	defer C.free(unsafe.Pointer(arr))
	list := unsafe.Slice(arr, n)
	for i, a := range tmpl {
		list[i]._type = C.CK_ATTRIBUTE_TYPE(a.Type)
		C.ck_attribute_set_value(&list[i], nil)
		list[i].ulValueLen = 0
	}

	// partialOK reports whether rv is a "soft" failure: the call still filled in
	// the lengths of the attributes it could read.
	partialOK := func(rv uint) bool {
		return rv == CKR_OK ||
			rv == CKR_ATTRIBUTE_SENSITIVE ||
			rv == CKR_ATTRIBUTE_TYPE_INVALID
	}

	// First pass: learn each readable value's length.
	rv := uint(C.ck_get_attribute_value(m, C.CK_SESSION_HANDLE(sh),
		C.CK_OBJECT_HANDLE(obj), arr, C.CK_ULONG(n)))
	if !partialOK(rv) {
		return nil, toError(rv)
	}

	unavailable := C.CK_ULONG(C.CK_UNAVAILABLE_INFORMATION)

	// The lengths come from the module. Bound each one before allocating, as
	// outOp bounds an output, so a bogus value cannot drive the allocation.
	for i := range list {
		if l := list[i].ulValueLen; l != unavailable && uint64(l) > maxOutBuf {
			return nil, fmt.Errorf("cryptoki: GetAttributeValue: module reported %d bytes for %s, exceeds limit %d",
				uint64(l), AttributeName(uint(list[i]._type)), uint64(maxOutBuf))
		}
	}

	// allocs records each value buffer's pointer and allocation size separately
	// from the CK_ATTRIBUTE structures. The second C_GetAttributeValue call can
	// overwrite ulValueLen — for example with CK_UNAVAILABLE_INFORMATION when an
	// attribute becomes sensitive between the two calls, or with a length that
	// no longer fits — so the allocation size must be retained and used for
	// cleanup rather than the possibly-mutated ulValueLen. Scrubbing with a
	// changed length could write past the allocation and corrupt the C heap.
	type alloc struct {
		p unsafe.Pointer
		n C.CK_ULONG
	}
	allocs := make([]alloc, n)
	for i := range list {
		if list[i].ulValueLen != unavailable && list[i].ulValueLen > 0 {
			// Zeroed, so that a module reading the buffer as an array of
			// CK_ATTRIBUTE (an array attribute this package does not know
			// about) finds NULL value pointers rather than heap garbage.
			p := C.calloc(1, cSize(list[i].ulValueLen))
			if p == nil {
				panic("cryptoki: C.calloc failed (out of memory)")
			}
			C.ck_attribute_set_value(&list[i], p)
			allocs[i] = alloc{p, list[i].ulValueLen}
		}
	}
	defer func() {
		for i := range allocs {
			if allocs[i].p != nil {
				zfree(allocs[i].p, allocs[i].n)
			}
		}
	}()

	// Second pass: read the values into the allocated buffers. Re-check for the
	// soft codes (they can also surface here).
	rv = uint(C.ck_get_attribute_value(m, C.CK_SESSION_HANDLE(sh),
		C.CK_OBJECT_HANDLE(obj), arr, C.CK_ULONG(n)))
	if !partialOK(rv) {
		return nil, toError(rv)
	}

	out := make([]*Attribute, n)
	for i := range list {
		a := &Attribute{Type: uint(list[i]._type)}
		// Copy a value only when the buffer was allocated, the second call did
		// not report the attribute unavailable, and the returned length still
		// fits both the allocation and the C.int length C.GoBytes accepts. A
		// returned length larger than the allocation would read past the buffer;
		// one that overflows C.int would mis-size the copy.
		if allocs[i].p != nil && list[i].ulValueLen != unavailable &&
			list[i].ulValueLen <= allocs[i].n {
			if cn := C.int(list[i].ulValueLen); cn > 0 {
				a.Value = C.GoBytes(C.ck_attribute_value(&list[i]), cn)
			}
		}
		out[i] = a
	}
	// Surface the soft failure (if any) alongside the partial results.
	return out, toError(rv)
}

// isTemplateAttribute reports whether attributes of type t hold a template, an
// array of CK_ATTRIBUTE structures, rather than a flat value. Such types
// normally carry CKF_ARRAY_ATTRIBUTE, but the v3.2 header defines
// CKA_ENCAPSULATE_TEMPLATE and CKA_DECAPSULATE_TEMPLATE without it, although
// they are templates like CKA_WRAP_TEMPLATE and CKA_UNWRAP_TEMPLATE.
// CKA_ALLOWED_MECHANISMS carries the flag but is a flat array of
// CK_MECHANISM_TYPE. Any other type with the flag, a vendor's for instance,
// counts as a template, since nothing says what its elements are.
func isTemplateAttribute(t uint) bool {
	switch t {
	case CKA_ENCAPSULATE_TEMPLATE, CKA_DECAPSULATE_TEMPLATE:
		return true
	case CKA_ALLOWED_MECHANISMS:
		return false
	}
	return t&CKF_ARRAY_ATTRIBUTE != 0
}

// SetAttributeValue modifies attribute values on an object (C_SetAttributeValue).
func (c *Ctx) SetAttributeValue(sh SessionHandle, obj ObjectHandle, tmpl []*Attribute) error {
	m, release, err := c.grab()
	if err != nil {
		return err
	}
	defer release()
	arr, n, freeAttrs, err := cAttributes(tmpl)
	if err != nil {
		return err
	}
	defer freeAttrs()
	rv := C.ck_set_attribute_value(m, C.CK_SESSION_HANDLE(sh), C.CK_OBJECT_HANDLE(obj), arr, n)
	return toError(uint(rv))
}

// FindObjectsInit begins a search for objects matching a template
// (C_FindObjectsInit). An empty template matches all objects.
func (c *Ctx) FindObjectsInit(sh SessionHandle, tmpl []*Attribute) error {
	m, release, err := c.grab()
	if err != nil {
		return err
	}
	defer release()
	arr, n, freeAttrs, err := cAttributes(tmpl)
	if err != nil {
		return err
	}
	defer freeAttrs()
	return toError(uint(C.ck_find_objects_init(m, C.CK_SESSION_HANDLE(sh), arr, n)))
}

// FindObjects returns up to maxObjects object handles from the active search
// (C_FindObjects). A returned slice shorter than maxObjects means the search is
// exhausted. Call FindObjectsFinal when done.
func (c *Ctx) FindObjects(sh SessionHandle, maxObjects int) ([]ObjectHandle, error) {
	if maxObjects <= 0 {
		return nil, nil
	}
	m, release, err := c.grab()
	if err != nil {
		return nil, err
	}
	defer release()
	buf := make([]C.CK_OBJECT_HANDLE, maxObjects)
	var count C.CK_ULONG
	rv := C.ck_find_objects(m, C.CK_SESSION_HANDLE(sh), &buf[0], C.CK_ULONG(maxObjects), &count)
	if err := toError(uint(rv)); err != nil {
		return nil, err
	}
	if uint64(count) > uint64(maxObjects) {
		return nil, fmt.Errorf("cryptoki: FindObjects: module reported %d objects for a buffer of %d", uint64(count), maxObjects)
	}
	out := make([]ObjectHandle, count)
	for i := range out {
		out[i] = ObjectHandle(buf[i])
	}
	return out, nil
}

// FindObjectsFinal ends an object search (C_FindObjectsFinal).
func (c *Ctx) FindObjectsFinal(sh SessionHandle) error {
	m, release, err := c.grab()
	if err != nil {
		return err
	}
	defer release()
	return toError(uint(C.ck_find_objects_final(m, C.CK_SESSION_HANDLE(sh))))
}
