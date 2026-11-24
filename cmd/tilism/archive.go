//go:build archive

package main

// This is the one file that uses cgo, because a c-archive can export a C symbol only through cgo, and make cross fails
// on an import "C" anywhere else. Importing unsafe is banned outside generated code, so a C helper reads argv.

/*
#include <stdlib.h>
#include <string.h>

// tilismSignerFn is the app's signer, which TilismSetSigner registers: see there for the request and the answer.
typedef char *(*tilismSignerFn)(const char *request, int length);

static inline char *tilismArg(char **argv, int i) { return argv[i]; }
// C.GoBytes takes a void *, which Go spells unsafe.Pointer, so the conversion is made here.
static inline const void *tilismBytes(const char *p) { return p; }
static inline void tilismFree(char *p) { free(p); }
// tilismLen is the length of the C string p, or max when it is longer, so that it is never read past max bytes.
static inline int tilismLen(const char *p, int max) { return (int)strnlen(p, (size_t)max); }
// cgo can't call a C function pointer, so Go calls it through this.
static inline char *tilismSign(tilismSignerFn f, const char *request, int length) { return f(request, length); }

// tilismVerifierFn is the app's check of a signature, which TilismSetVerifier registers: see there for its arguments.
typedef int (*tilismVerifierFn)(const char *armored, int armoredLen, const char *message, int messageLen,
	const char *namespace, const char *keyLine, char **refusal);
// tilismVerify calls f, and frees the refusal that f may have made, which Go never reads.
static inline int tilismVerify(tilismVerifierFn f, const void *armored, int armoredLen, const void *message, int messageLen,
	const char *namespace, const char *keyLine) {
	char *refusal = NULL;
	int code = f(armored, armoredLen, message, messageLen, namespace, keyLine, &refusal);
	free(refusal);
	return code;
}
// TilismJudge is declared as _cgo_export.h declares it, which the preamble can't include, so that tilismIsJudge can
// take its address.
extern int TilismJudge(char *armored, int armoredLen, char *message, int messageLen, char *namespace, char *keyLine, char **refusal);
static inline int tilismIsJudge(tilismVerifierFn f) { return f == (tilismVerifierFn)TilismJudge; }
*/
import "C"

import (
	"context"
	"os"
	"sync"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/verifycode"
)

// TilismRun is the CLI as a C function, which the Mac app calls with the process's own argc and argv. It runs the same
// run as the command-line build and returns the exit code for the caller to end the process with, because only main may
// call os.Exit.
//
//export TilismRun
func TilismRun(argc C.int, argv **C.char) C.int {
	args := []string{} // not a nil slice, so that nilaway sees no nil flow into run
	if argv != nil {
		for i := C.int(1); i < argc; i++ {
			args = append(args, C.GoString(C.tilismArg(argv, i)))
		}
	}
	return C.int(run(context.Background(), args, os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}

// inProcess is the entry that TilismCall runs, with the signer and signature check that TilismSetSigner and
// TilismSetVerifier registered when the call started.
var inProcess = &entry{
	run:    run,
	sign:   func() signer.Callback { return hostSigner(registeredSigner()) },
	verify: func() signer.VerifyCallback { return hostVerifier(registeredVerifier()) },
}

// TilismCall runs 1 command in this process for a caller that cannot start a process, and returns its answer as JSON in a C
// string that the caller frees with TilismFree. A malformed request, a command a call does not run, or a call while another
// runs gets an exit code, never a crash. It returns only after every call of its signer and check has returned, whatever the
// timeout.
//
//export TilismCall
func TilismCall(request *C.char, length C.int) *C.char {
	if int(length) > maxRequest {
		return C.CString(string(requestTooLong(int(length))))
	}
	var raw []byte
	if request != nil && length > 0 {
		raw = C.GoBytes(C.tilismBytes(request), length)
	}
	return C.CString(string(inProcess.call(context.Background(), raw)))
}

// TilismJudge checks 1 signature against the trusted key keyLine and returns 0 when it is good, 1 when the check refused
// it and 2 when the check gave no verdict. *refusal is NULL for 0 and otherwise a C string that the caller frees with
// TilismFree. It takes no lock and keeps no state, so it never waits for a TilismCall.
//
//export TilismJudge
func TilismJudge(armored *C.char, armoredLen C.int, message *C.char, messageLen C.int, namespace, keyLine *C.char, refusal **C.char) C.int {
	code, reason := verifycode.None, judgeInternal
	if armored != nil && message != nil && namespace != nil && keyLine != nil {
		ns, key := string(cBytesAtMost(namespace, maxNamespace)), string(cBytesAtMost(keyLine, maxKeyLine))
		if judgeable(int(armoredLen), int(messageLen), len(ns), len(key)) {
			code, reason = judge(C.GoBytes(C.tilismBytes(armored), armoredLen), C.GoBytes(C.tilismBytes(message), messageLen), ns, key)
		}
	}
	if refusal != nil {
		*refusal = nil
		if code != verifycode.Good {
			*refusal = C.CString(reason)
		}
	}
	return C.int(code)
}

// TilismSealRecoveryKey seals the P-256 key with the 32-byte big-endian scalar under passphrase and returns the recovery key
// file's PEM text, which the caller frees with TilismFree. On failure it returns NULL and *refusal is "EmptyPassphrase",
// "Scalar", "TooLong" or "internal". It zeroes only its own copies of the scalar and the passphrase, and the app must not
// count on more.
//
//export TilismSealRecoveryKey
func TilismSealRecoveryKey(scalar *C.char, scalarLen C.int, passphrase *C.char, passphraseLen C.int, comment *C.char, commentLen C.int, refusal **C.char) *C.char {
	file, reason := sealRecoveryKey(cBytesUpTo(scalar, scalarLen, maxSealScalar), cBytesUpTo(passphrase, passphraseLen, maxSealPassphrase),
		cBytesUpTo(comment, commentLen, maxSealComment))
	if refusal != nil {
		*refusal = nil
		if reason != "" {
			*refusal = C.CString(reason)
		}
	}
	if reason != "" {
		return nil
	}
	return C.CString(string(file))
}

// TilismFree frees an answer that TilismCall returned, a refusal of TilismJudge, or a file or a refusal of
// TilismSealRecoveryKey. A nil pointer is ignored.
//
//export TilismFree
func TilismFree(p *C.char) { C.tilismFree(p) }

// registered is a function that the app registers, which each call reads once when it starts, so that the app may
// register it once or again.
type registered[T any] struct {
	mu sync.RWMutex
	fn T
}

func (r *registered[T]) set(fn T) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fn = fn
}

func (r *registered[T]) get() T {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.fn
}

var (
	signerFn   registered[C.tilismSignerFn]
	verifierFn registered[C.tilismVerifierFn]
)

// TilismSetSigner registers the function that signs, over the exec signer protocol as JSON, for every TilismCall that starts
// after it. TilismCall returns only after it has returned, whatever the timeout, because Go can't cancel it. It may run on
// the thread that called TilismCall or one Go made, so a signer that dispatches synchronously to that thread, or to a serial
// queue it runs, deadlocks.
//
//export TilismSetSigner
func TilismSetSigner(fn C.tilismSignerFn) { signerFn.set(fn) }

func registeredSigner() appSigner {
	fn := signerFn.get()
	if fn == nil {
		return nil
	}
	return func(request []byte) ([]byte, bool) {
		in := C.CString(string(request))
		defer C.tilismFree(in)
		out := C.tilismSign(fn, in, C.int(len(request)))
		if out == nil {
			return nil, false
		}
		defer C.tilismFree(out)
		return cBytesAtMost(out, maxSignerAnswer), true
	}
}

// TilismSetVerifier registers the app's own check of a signature, called and answering as TilismJudge does, which every
// later TilismCall makes as its second check. It must never be TilismJudge, the first check: TilismJudge's own address is
// refused and leaves every signature of a call without a verdict. A check that dispatches synchronously to the thread that
// called TilismCall, or to a serial queue it runs, deadlocks.
//
//export TilismSetVerifier
func TilismSetVerifier(fn C.tilismVerifierFn) {
	if C.tilismIsJudge(fn) != 0 {
		fn = nil
	}
	verifierFn.set(fn)
}

// registeredVerifier is the registered check as hostVerifier calls it, or nil when none is registered. It copies the
// inputs into C memory for the length of 1 call.
func registeredVerifier() appVerifier {
	fn := verifierFn.get()
	if fn == nil {
		return nil
	}
	return func(armored, message []byte, namespace, keyLine string) int {
		a, m := C.CBytes(armored), C.CBytes(message)
		defer C.free(a)
		defer C.free(m)
		ns, key := C.CString(namespace), C.CString(keyLine)
		defer C.tilismFree(ns)
		defer C.tilismFree(key)
		return int(C.tilismVerify(fn, a, C.int(len(armored)), m, C.int(len(message)), ns, key))
	}
}

// cBytesUpTo copies the n bytes at p, but no more than limit+1 of them, so that a buffer over limit is still refused by the
// plain-Go check and the app can't make Go copy more. A nil p and an n of 0 or less are no bytes.
func cBytesUpTo(p *C.char, n C.int, limit int) []byte {
	if p == nil || n <= 0 {
		return nil
	}
	return C.GoBytes(C.tilismBytes(p), C.int(min(int(n), limit+1)))
}

// cBytesAtMost copies the C string p, but no more than n+1 bytes of it, so that a string over n bytes is still over n for
// the plain-Go check that refuses it, and the app can't make Go copy more.
func cBytesAtMost(p *C.char, n int) []byte {
	return C.GoBytes(C.tilismBytes(p), C.tilismLen(p, C.int(n+1)))
}
