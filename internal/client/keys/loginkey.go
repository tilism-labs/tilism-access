package keys

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// No login key may sit in a plain file: it is held by the login holder, sealed in [SealedLoginKeyFile] by the read key's
// store or, under a passphrase, never written, so a new key replaces it when the holder ends.
const (
	SealedLoginKeyFile = "login/id.sealed"
	// LoginPubFile is the public half of the login key, the 1 plain file of it. ssh names it as the IdentityFile so that it
	// asks the agent for that key.
	LoginPubFile = localstate.LoginPubFile

	loginDir           = "login"
	legacyLoginKeyFile = "id"
	loginAgentCommand  = "login-agent"
	loginPubCap        = 4 << 10
	// maxLoginAuthData caps what the login key is asked to sign, and is checked before any parse. It leaves room for a
	// user-auth request that names a certificate of 256 principals, about 74 KiB.
	maxLoginAuthData = 256 << 10
)

const plainLoginKeyAdvice = "This version refuses a login key in a plain file, because no key may sit in a plain file, and it never deletes yours. Move it away, and Tilism Access makes its own login key."

var (
	// ErrLoginKeyNotHeld is a login key that no holder keeps, when the caller did not allow a start. Nothing was opened or
	// started.
	ErrLoginKeyNotHeld = errors.New("keys: the owner's login key is not held on this device, and this command may not start its holder")
	errNoReadKey       = errors.New("keys: this device has no read key, so it has no login key. Run tilism init owner first")
)

// LoginKey is the public half of the owner's login key, held by the login holder at [readagent.LoginSocketPath] of dir. Without
// start, any holder but one of the key that LoginPubFile names is [ErrLoginKeyNotHeld], and nothing is opened or started. With
// start, the sealed file, the holder and LoginPubFile are made durable in that order, and the next run repairs a failure between
// them.
func (a Admin) LoginKey(ctx context.Context, dir string, s State, start bool) (ssh.PublicKey, error) {
	if err := refuseLegacyKey(filepath.Join(dir, loginDir), legacyLoginKeyFile, loginKeyKind()); err != nil {
		return nil, err
	}
	if s.ReadKey == "" {
		return nil, errNoReadKey
	}
	store, err := a.readKeyStore(ctx, dir, s)
	if errors.Is(err, errReadKeyHeldByHelper) {
		store, err = nil, nil
	}
	if err != nil {
		return nil, err
	}
	sock, err := readagent.LoginSocketPath(dir)
	if err != nil {
		return nil, err
	}
	pubPath := filepath.Join(dir, LoginPubFile)
	held, started, err := a.holdKey(ctx, holdInput{
		sock:    sock,
		what:    "the login key",
		start:   start,
		notHeld: ErrLoginKeyNotHeld,
		isHeld:  func(held ssh.PublicKey) bool { return isLoginPub(held, pubPath) },
		keyToHold: func(ctx context.Context) ([]byte, ssh.PublicKey, error) {
			return a.loginKeyToHold(ctx, dir, os.Geteuid(), store)
		},
	})
	if err != nil || !started {
		return held, err
	}
	if err := localstate.WriteFile(pubPath, []byte(keyLine(held)+"\n")); err != nil {
		return nil, fmt.Errorf("keys: the login holder runs, but its public key could not be saved, so the next run starts it again: %w", err)
	}
	return held, nil
}

// isLoginPub is false for a file that is missing, too large or not 1 key line, so the holder is then started again, which
// repairs the file.
func isLoginPub(held ssh.PublicKey, pubPath string) bool {
	if held.Type() != ssh.KeyAlgoED25519 {
		return false
	}
	named, err := readLoginPub(pubPath)
	if err != nil {
		return false
	}
	return bytes.Equal(named.Marshal(), held.Marshal())
}

// readLoginPub returns the key in the file at pubPath. A missing file is an error that [errors.Is] matches with
// [fs.ErrNotExist].
func readLoginPub(pubPath string) (ssh.PublicKey, error) {
	return parseLoginPub(localstate.ReadFile(pubPath, loginPubCap))
}

func parseLoginPub(raw []byte, err error) (ssh.PublicKey, error) {
	if err != nil {
		return nil, err
	}
	return names.KeyLine(strings.TrimSpace(string(raw)))
}

// loginKeyInMemory is whether the login key has no sealed file and is new each time its holder starts: when the read key sits
// under a passphrase or a signer helper holds it.
func loginKeyInMemory(store secretstore.Store) bool { return store == nil || usesHolder(store) }

// loginKeyToHold is the private key that the login holder is started with, and its public half: new where no login key is
// sealed, else the key of SealedLoginKeyFile, which must belong to euid. The caller clears the key.
func (a Admin) loginKeyToHold(ctx context.Context, dir string, euid int, store secretstore.Store) ([]byte, ssh.PublicKey, error) {
	if loginKeyInMemory(store) {
		return newEd25519Key()
	}
	key, s, err := sealedKey(ctx, filepath.Join(dir, SealedLoginKeyFile), loginKeyKind(), euid, store, true)
	if err != nil {
		return nil, nil, err
	}
	return key, s.PublicKey(), nil
}

// startLoginHolder starts the holder of key at sock, or joins one that is already running there when it holds pub
// ([joinRunning]).
func (a Admin) startLoginHolder(ctx context.Context, sock string, pub ssh.PublicKey, key []byte) error {
	err := joinRunning(a.startLoginAgent(ctx, sock, pub, key), func() error {
		held, err := readagent.Holds(ctx, sock)
		if err == nil && !bytes.Equal(held.Marshal(), pub.Marshal()) {
			err = fmt.Errorf("%w: it holds another key", readagent.ErrNotTheHolder)
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("keys: the holder did not start: %w", err)
	}
	return nil
}

func (a Admin) startLoginAgent(ctx context.Context, sock string, pub ssh.PublicKey, key []byte) error {
	if a.StartLoginAgent != nil {
		return a.StartLoginAgent(ctx, sock, pub, key)
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("keys: the tilism program that starts the holder: %w", err)
	}
	return readagent.StartAt(ctx, exe, loginAgentCommand, sock, pub, key)
}

// ServeLoginKey is the body of the hidden `tilism login-agent` process, serving the key read from the pipe key on l until ctx
// ends or sock is no longer l's socket. The key is never kept anywhere but in the holder's memory, and the caller closes key.
func ServeLoginKey(ctx context.Context, key *os.File, l *net.UnixListener, sock string) error {
	s, err := pipedSigner(key, loginKeyKind())
	if err != nil {
		return err
	}
	return readagent.ServeBound(ctx, l, loginSigner{s}, sock)
}

// loginSigner is the login key's signer. [loginSigner.SignBound] is the 1 owner of what the login key signs.
type loginSigner struct{ s ssh.Signer }

func (l loginSigner) PublicKey() ssh.PublicKey { return l.s.PublicKey() }

// What an ssh public key login signs: the user-auth request message, its service, and the 2 methods that the login key signs
// for, the plain one and OpenSSH's, which adds the server's host key to what is signed.
const (
	userAuthRequest = 50
	userAuthService = "ssh-connection"
	methodPublicKey = "publickey"
	methodHostBound = "publickey-hostbound-v00@openssh.com"
)

// errLoginRefused is a request that the login key does not sign, with a fixed reason: no key, blob or byte of the request
// is in it.
func errLoginRefused(why string) error {
	return fmt.Errorf("%w: %s", readagent.ErrRefused, why)
}

// SignBound signs only an ssh login request, of at most [maxLoginAuthData] bytes, for the holder's key or its user
// certificate, whose session identifier is the last bind's on a connection with no forwarded bind. That last rule keeps a
// forwarded holder from signing: the local ssh binds an `ssh -A` connection first with is_forwarding set.
func (l loginSigner) SignBound(binds []readagent.Bind, data []byte) (*ssh.Signature, error) {
	if len(data) > maxLoginAuthData {
		return nil, errLoginRefused("a login request is far larger than any that ssh makes")
	}
	req, ok := parseLoginAuth(data)
	switch {
	case !ok:
		return nil, errLoginRefused("that is not an ssh login request")
	case !l.isOwnKeyBlob(req.keyBlob):
		return nil, errLoginRefused("that login is not for its key or its certificate")
	case len(binds) == 0:
		return nil, errLoginRefused("ssh has not bound this connection to a session")
	}
	for _, b := range binds {
		if b.Forwarding {
			return nil, errLoginRefused("this connection was bound for a forwarded agent")
		}
	}
	if !bytes.Equal(req.sessionID, binds[len(binds)-1].SessionID) {
		return nil, errLoginRefused("that login is for another session than the one ssh bound")
	}
	return l.s.Sign(rand.Reader, data)
}

func (l loginSigner) isOwnKeyBlob(blob []byte) bool {
	pk, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return false
	}
	if cert, ok := pk.(*ssh.Certificate); ok {
		if cert.CertType != ssh.UserCert {
			return false
		}
		pk = cert.Key
	}
	return bytes.Equal(pk.Marshal(), l.s.PublicKey().Marshal())
}

type loginAuth struct {
	sessionID []byte
	keyBlob   []byte
}

// parseLoginAuth reads data as the bytes that ssh signs for a public key login, and reports false for anything else,
// extra bytes included.
func parseLoginAuth(data []byte) (loginAuth, bool) {
	r := &wireReader{rest: data}
	sessionID := r.string()
	msgType := r.byte()
	_ = r.string()
	service := r.string()
	method := r.string()
	hasSignature := r.byte()
	_ = r.string()
	keyBlob := r.string()
	switch string(method) {
	case methodPublicKey:
	case methodHostBound:
		_ = r.string()
	default:
		return loginAuth{}, false
	}
	if r.bad || len(r.rest) != 0 || msgType != userAuthRequest || string(service) != userAuthService || hasSignature == 0 {
		return loginAuth{}, false
	}
	return loginAuth{sessionID: sessionID, keyBlob: keyBlob}, true
}

// wireReader reads the fields of an SSH wire message in order. A read past the end sets bad and every later read gives
// nothing, so a parse reads all its fields and checks once.
type wireReader struct {
	rest []byte
	bad  bool
}

func (r *wireReader) string() []byte {
	if r.bad || len(r.rest) < 4 {
		r.bad = true
		return nil
	}
	n := binary.BigEndian.Uint32(r.rest)
	if uint64(n) > uint64(len(r.rest))-4 { // len(r.rest) >= 4, so the subtraction does not wrap
		r.bad = true
		return nil
	}
	field := r.rest[4 : 4+n]
	r.rest = r.rest[4+n:]
	return field
}

func (r *wireReader) byte() byte {
	if r.bad || len(r.rest) < 1 {
		r.bad = true
		return 0
	}
	b := r.rest[0]
	r.rest = r.rest[1:]
	return b
}
