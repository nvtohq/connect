//go:build darwin && cgo

package main

// On macOS a lease's secrets are generic password items in the user's
// login keychain, through the Security framework. The secret goes to the
// framework in memory: never on a command line, as the security tool would
// need, where other processes could read it.

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include <string.h>
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>

static CFStringRef nvto_str(const char *s) {
	return CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8);
}

// nvto_query is the dictionary that names one item: its class, service
// and account. The caller adds to it and releases it.
static CFMutableDictionaryRef nvto_query(const char *service, const char *account) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFStringRef s = nvto_str(service), a = nvto_str(account);
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(q, kSecAttrService, s);
	CFDictionarySetValue(q, kSecAttrAccount, a);
	CFRelease(s);
	CFRelease(a);
	return q;
}

// nvto_get copies the item's secret into *out (to be freed by the caller).
static OSStatus nvto_get(const char *service, const char *account, void **out, long *len) {
	CFMutableDictionaryRef q = nvto_query(service, account);
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
	CFTypeRef result = NULL;
	OSStatus st = SecItemCopyMatching(q, &result);
	CFRelease(q);
	*out = NULL;
	*len = 0;
	if (st != errSecSuccess) {
		return st;
	}
	if (result == NULL || CFGetTypeID(result) != CFDataGetTypeID()) {
		if (result) CFRelease(result);
		return errSecDecode;
	}
	CFIndex n = CFDataGetLength((CFDataRef)result);
	*out = malloc(n > 0 ? n : 1);
	memcpy(*out, CFDataGetBytePtr((CFDataRef)result), n);
	*len = n;
	CFRelease(result);
	return errSecSuccess;
}

// nvto_set adds the item, or replaces the secret of the one there.
static OSStatus nvto_set(const char *service, const char *account, const char *label, const void *data, long len) {
	CFDataRef value = CFDataCreate(NULL, data, len);
	CFMutableDictionaryRef q = nvto_query(service, account);
	CFMutableDictionaryRef change = CFDictionaryCreateMutable(NULL, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(change, kSecValueData, value);
	OSStatus st = SecItemUpdate(q, change);
	CFRelease(change);
	if (st == errSecItemNotFound) {
		CFStringRef l = nvto_str(label);
		CFDictionarySetValue(q, kSecAttrLabel, l);
		CFDictionarySetValue(q, kSecValueData, value);
		CFRelease(l);
		st = SecItemAdd(q, NULL);
	}
	CFRelease(q);
	CFRelease(value);
	return st;
}

static OSStatus nvto_delete(const char *service, const char *account) {
	CFMutableDictionaryRef q = nvto_query(service, account);
	OSStatus st = SecItemDelete(q);
	CFRelease(q);
	return st;
}

// nvto_message is the framework's description of a status, or NULL.
static char *nvto_message(OSStatus st) {
	CFStringRef m = SecCopyErrorMessageString(st, NULL);
	if (m == NULL) return NULL;
	CFIndex n = CFStringGetMaximumSizeForEncoding(CFStringGetLength(m), kCFStringEncodingUTF8) + 1;
	char *buf = malloc(n);
	if (!CFStringGetCString(m, buf, n, kCFStringEncodingUTF8)) buf[0] = 0;
	CFRelease(m);
	return buf;
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// keychainService names Connect's items in the keychain.
const keychainService = "com.nvto.connect"

// keychain is the login keychain, as a secretStore.
type keychain struct{ service string }

func platformSecrets() secretStore { return keychain{service: keychainService} }

func (k keychain) Get(account string) (string, bool, error) {
	service, acct := C.CString(k.service), C.CString(account)
	defer C.free(unsafe.Pointer(service))
	defer C.free(unsafe.Pointer(acct))
	var out unsafe.Pointer
	var n C.long
	st := C.nvto_get(service, acct, &out, &n)
	if st == C.errSecItemNotFound {
		return "", false, nil
	}
	if st != C.errSecSuccess {
		return "", false, keychainError("read", st)
	}
	defer C.free(out)
	return C.GoStringN((*C.char)(out), C.int(n)), true, nil
}

func (k keychain) Set(account, label, value string) error {
	service, acct, lbl := C.CString(k.service), C.CString(account), C.CString(label)
	defer C.free(unsafe.Pointer(service))
	defer C.free(unsafe.Pointer(acct))
	defer C.free(unsafe.Pointer(lbl))
	// C.CBytes copies, so the secret is passed without a C string's NUL.
	data := C.CBytes([]byte(value))
	defer C.free(data)
	if st := C.nvto_set(service, acct, lbl, data, C.long(len(value))); st != C.errSecSuccess {
		return keychainError("save", st)
	}
	return nil
}

func (k keychain) Delete(account string) error {
	service, acct := C.CString(k.service), C.CString(account)
	defer C.free(unsafe.Pointer(service))
	defer C.free(unsafe.Pointer(acct))
	if st := C.nvto_delete(service, acct); st != C.errSecSuccess && st != C.errSecItemNotFound {
		return keychainError("delete", st)
	}
	return nil
}

func keychainError(what string, st C.OSStatus) error {
	msg := ""
	if m := C.nvto_message(st); m != nil {
		msg = C.GoString(m)
		C.free(unsafe.Pointer(m))
	}
	if msg == "" {
		msg = "error"
	}
	return fmt.Errorf("could not %s a secret in the login keychain: %s (%d)", what, msg, int(st))
}
