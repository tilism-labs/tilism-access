package keys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var ErrReadNamespace = errors.New("keys: the read key signs only read tokens, call tokens, agent revocation records and device invites")

// readKeyNamespaces are the namespaces that the read key, which signs with no touch, may sign in. A device invite is safe
// among them because it adds no device until the owner types the code and the admin keys sign the publish.
var readKeyNamespaces = []string{readauth.Namespace, readauth.CallNamespace, bundle.NamespaceRevokeAgent, agentdoc.NamespaceDeviceInvite}

func readNamespace(namespace string) bool { return slices.Contains(readKeyNamespaces, namespace) }

// namespaceSigner is the read key's signer, which signs a preimage only when [readNamespace] allows its namespace.
type namespaceSigner struct{ ssh.Signer }

// Sign refuses data that is not an SSHSIG preimage, because the namespace of anything else can't be read.
func (n namespaceSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	if ns, ok := sshsig.PreimageNamespace(data); !ok || !readNamespace(ns) {
		return nil, ErrReadNamespace
	}
	return n.Signer.Sign(r, data)
}

// ErrAgentNamespace is a request for the agent key to sign outside its 5 namespaces, or data that is no SSHSIG preimage.
var ErrAgentNamespace = errors.New("keys: the agent key signs only read tokens, call tokens, joins, requests and asks")

// agentNamespace reports whether the agent key may sign in namespace. The policy, the invite and the revocation records are
// the owner's, so an agent key that signed in them would be an owner's.
func agentNamespace(namespace string) bool {
	switch namespace {
	case readauth.Namespace, readauth.CallNamespace, agentdoc.NamespaceJoin, agentdoc.NamespaceRequest, agentdoc.NamespaceAsk:
		return true
	}
	return false
}

// agentNamespaceSigner signs a preimage only when [agentNamespace] allows its namespace. It holds only the [ssh.Signer]
// interface, so a caller can't reach the inner signer's other methods through it.
type agentNamespaceSigner struct{ ssh.Signer }

// Sign refuses data that is not an SSHSIG preimage, because the namespace of anything else can't be read.
func (n agentNamespaceSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	if ns, ok := sshsig.PreimageNamespace(data); !ok || !agentNamespace(ns) {
		return nil, ErrAgentNamespace
	}
	return n.Signer.Sign(r, data)
}

// ServeReadKey is the body of the process that holds the unlocked read key for a login session, serving it on l until ctx
// ends or sock is no longer l's socket. A process of this user that reaches the socket gets only a read token, a call token
// or an agent revocation record.
func ServeReadKey(ctx context.Context, key *os.File, l *net.UnixListener, sock string) error {
	s, err := pipedSigner(key, readKeyKind())
	if err != nil {
		return err
	}
	return readagent.Serve(ctx, l, namespaceSigner{s}, sock)
}

// pipedSigner is the signer of the key that a holder's starter wrote to key, its pipe. The key is read with the cap of a key
// file and cleared once it is parsed.
func pipedSigner(key *os.File, kind sealedKind) (ssh.Signer, error) {
	raw, err := ReadKeyFile(key)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	s, err := parseEd25519Key(raw)
	if err != nil {
		return nil, fmt.Errorf("keys: the %s that the holder was given: %w", kind.name, err)
	}
	return s, nil
}

// ReadKey is this device's read key, which signs with no touch. Its signer never leaves the type, so it signs only what its
// methods make: a read token, a call token, an agent revocation record and a device invite.
type ReadKey struct {
	signer ssh.Signer
	now    func() time.Time
	cache  *tokenCache
}

// reuseFor is how much of a read token's life ([readauth.Life]) must be left for a [tokenCache] to hand it out again, so that
// a token never reaches the coordination service on its last seconds.
const reuseFor = time.Minute

// tokenCache reuses the read token that an admin key signed for each audience and procedure, and makes a new one when less
// than [reuseFor] of its life is left. A call token covers 1 body and is never kept here.
type tokenCache struct {
	mu   sync.Mutex
	made map[[2]string]cachedToken
}

type cachedToken struct {
	token string
	at    time.Time
}

func newTokenCache() *tokenCache { return &tokenCache{made: map[[2]string]cachedToken{}} }

// read is the kept read token while it is still good, otherwise a new one that s signs. A clock that moved back before the
// kept token was made gets a new one, because the kept token would be from the future.
func (c *tokenCache) read(s ssh.Signer, aud, proc string, now time.Time) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := [2]string{aud, proc}
	if t, ok := c.made[key]; ok {
		if age := now.Sub(t.at); age >= 0 && readauth.Life-age >= reuseFor {
			return t.token, nil
		}
	}
	token, err := readauth.Make(s, aud, proc, now)
	if err != nil {
		return "", err
	}
	c.made[key] = cachedToken{token: token, at: now}
	return token, nil
}

var errAdminTokenNamespace = errors.New("keys: while this device's read key is in no policy, the admin key signs read tokens and call tokens and nothing else")

var errStagedAgentRecord = errors.New("keys: this device's read key is in no policy yet, so it can't sign an agent's record. Publish first")

// gateTokens is a key behind its gate that signs this device's tokens, and only a preimage in one of namespaces, so that the
// key signs nothing else. refuse is the error of any other request, or "" for bytes that are no preimage.
type gateTokens struct {
	g          *gate.Gate
	namespaces []string
	refuse     func(namespace string) error
}

// adminTokens is the admin key behind g, which signs only read tokens and call tokens: not a policy, a key list, an invite,
// a certificate or an agent's record.
func adminTokens(g *gate.Gate) gateTokens {
	return gateTokens{g: g, namespaces: []string{readauth.Namespace, readauth.CallNamespace}, refuse: func(namespace string) error {
		if namespace == bundle.NamespaceRevokeAgent {
			return errStagedAgentRecord
		}
		return errAdminTokenNamespace
	}}
}

func appTokens(g *gate.Gate) gateTokens {
	return gateTokens{g: g, namespaces: readKeyNamespaces, refuse: func(string) error { return ErrReadNamespace }}
}

func (t gateTokens) PublicKey() ssh.PublicKey { return t.g.PublicKey() }

// Sign refuses, because a token is signed by [gateTokens.SignMessage], which [sshsig.Sign] calls first.
func (t gateTokens) Sign(io.Reader, []byte) (*ssh.Signature, error) { return nil, t.refuse("") }

// SignMessage signs data, which must be the preimage of msg in one of t's namespaces. The gate signs it once, and only after
// the registration here.
func (t gateTokens) SignMessage(data, msg []byte) (*ssh.Signature, error) {
	for _, namespace := range t.namespaces {
		if bytes.Equal(data, sshsig.Preimage(namespace, msg)) {
			if err := t.g.Register(namespace, msg); err != nil {
				return nil, err
			}
			return t.g.SignMessage(data, msg)
		}
	}
	namespace, _ := sshsig.PreimageNamespace(data)
	return nil, t.refuse(namespace)
}

func plainReadKeyAdvice() string {
	return "This version refuses a read key in a plain file, because no key may sit in a plain file, and a later version moves it into your keyring. " +
		"Until then this device can't sign as the owner. " + machine.SetUpAgain("to make a new owner device with tilism init owner") + "."
}

// ErrReadKeyLocked is a read key under a passphrase, with no holder running and nothing here to ask for the passphrase.
// Nothing was changed, and its message holds no path and no key.
var ErrReadKeyLocked = errors.New("keys: this device's read key is locked, and nothing here can ask for its passphrase. Run tilism key unlock in a terminal")

// errReadKeyInCall is a call into the app that would sign this device's tokens with a read key from a store, a holder
// socket or the Secret Service, so that something other than the app's callback would sign.
var errReadKeyInCall = errors.New("keys: a call into the app signs only through the app's signer, and this device's tokens are signed by its read key, which a call does not open")

// appReadKeyStore is what state.json records for a read key that the tilism app holds. It names no [secretstore.Store] and no
// sealed file, because the key never leaves the app, and it is a persisted value that never changes.
const appReadKeyStore = "app"

const (
	appReadKeyRole  = "read"
	appAdminKeyRole = "admin"
)

func appKeyConfig(role string) signer.Config {
	return signer.Config{Kind: signer.KindExec, Cmd: []string{"--key", role}, Presence: role == appAdminKeyRole}
}

var errAppReadKeyOutsideCall = errors.New("keys: this device's read key is held by the Tilism Access app, and only a call from the app can sign with it. Run the command in the app")

var errNoReadKeyAsk = errors.New("keys: this device has no desktop keyring (Secret Service) and no systemd-creds to seal your read key under, and there is no terminal and no SSH_ASKPASS program to ask for a passphrase to seal it with, and a read key is never kept in a plain file. Run this in a terminal, or set SSH_ASKPASS to a program that asks. Nothing was made")

var ErrNoAgentKeyAsk = errors.New("keys: this machine has no desktop keyring (Secret Service) and no systemd-creds to seal the agent's key under, and there is no terminal and no SSH_ASKPASS program to ask for a passphrase to seal it with, and an agent key is never kept in a plain file. Run this in a terminal, or set SSH_ASKPASS to a program that prints the passphrase. Nothing was made")

// readKeyStore decides which store holds this device's read key: the one that s records. A state that records a read key
// and no store predates the sealed key and is refused, and only a state with neither is a setup with no key yet. A read key
// that the app holds is [errAppReadKeyOutsideCall], and one that a signer helper holds is [errReadKeyHeldByHelper], before
// any store, holder or passphrase is reached.
func (a Admin) readKeyStore(ctx context.Context, dir string, s State) (secretstore.Store, error) {
	switch {
	case s.ReadKeyStore == appReadKeyStore:
		return nil, errAppReadKeyOutsideCall
	case s.ReadKeyStore == helperReadKeyStore:
		return nil, errReadKeyHeldByHelper
	case s.ReadKeyStore == "" && s.ReadKey != "":
		return nil, fmt.Errorf("keys: state.json records a read key and no store that sealed it, so the key is in a plain file. %s", plainReadKeyAdvice())
	}
	return a.sealingStore(ctx, s.ReadKeyStore, &passphraseStore{a: a, dir: dir}, errNoReadKeyAsk)
}

// AgentKeyStore decides which store holds the agent key, for the store that the agent directory's record names, or for ""
// when it names none. Its passphrase store starts no read-key holder, because that holder is the owner's, so such a key asks
// each time it opens.
func (a Admin) AgentKeyStore(ctx context.Context, recorded string) (secretstore.Store, error) {
	return a.sealingStore(ctx, recorded, &passphraseStore{a: a, agent: true}, ErrNoAgentKeyAsk)
}

// sealingStore is the 1 place that decides which store seals a key and opens it again. The store that recorded names is the
// one and never another, because a key sealed by one store is not opened by the next, and a store that fails is an error that
// names it. With no recorded name, a machine with no keyring gets passphrase when something can ask and noAsk when nothing
// can, before anything is asked or made.
func (a Admin) sealingStore(ctx context.Context, recorded string, passphrase *passphraseStore, noAsk error) (secretstore.Store, error) {
	finder := a.Stores
	if finder == nil {
		finder = secretstore.System(a.Getenv, MaxKeyFile)
	}
	switch {
	case recorded == passphraseStoreName:
		return passphrase, nil
	case recorded != "":
		return finder.ByName(recorded)
	}
	store, err := finder.Detect(ctx)
	switch {
	case !errors.Is(err, secretstore.ErrNoStore):
		return store, err
	case !signer.CanAskPassphrase(a.Terminal, a.Getenv):
		return nil, noAsk
	}
	return passphrase, nil
}

// OpenReadKey opens the sealed read key in dir through the store that s records and refuses a file that is not the recorded
// key, so a file swapped in later never signs. While the read key is staged ([State.ReadKeyStaged]), the admin key signs this
// device's tokens through [adminTokens] instead. In a call into the app ([signer.InProcess]) every key signs through the app's
// callback, and outside a call a read key that a signer helper holds signs through that helper.
func (a Admin) OpenReadKey(ctx context.Context, dir string, s State) (*ReadKey, error) {
	if s.ReadKeyStaged {
		i := s.signerIndex()
		if i < 0 {
			return nil, errNoSigner
		}
		return a.adminTokensOf(ctx, s.Keys[i])
	}
	if signer.InProcess(ctx) {
		return a.appReadKey(ctx, s)
	}
	if s.ReadKeyStore == helperReadKeyStore {
		return a.helperReadKey(ctx, s)
	}
	recorded, store, err := a.readKeyTarget(ctx, dir, s)
	if err != nil {
		return nil, err
	}
	key, _, err := a.openFrom(ctx, dir, store, recorded)
	return key, err
}

// appReadKey is the read key of a call into the app, which signs through the call's callback as `--key read`. A state that
// does not record [appReadKeyStore] is [errReadKeyInCall] before the callback is asked, and an app whose `pub` answers
// another key is refused before anything is signed.
func (a Admin) appReadKey(ctx context.Context, s State) (*ReadKey, error) {
	if s.ReadKeyStore != appReadKeyStore {
		return nil, errReadKeyInCall
	}
	return a.heldReadKey(ctx, s, appKeyConfig(appReadKeyRole), "the app's read key")
}

// heldReadKey is the read key of s that the signer of cfg holds. Its baseline is published because a read key is opened
// only once a policy holds it, and it keeps no [tokenCache] because both such keys sign with no prompt.
func (a Admin) heldReadKey(ctx context.Context, s State, cfg signer.Config, what string) (*ReadKey, error) {
	held := Key{Label: "the read key", Pub: s.ReadKey, Signer: cfg}
	g, _, err := a.open(ctx, held)
	if err != nil {
		return nil, fmt.Errorf("keys: %s, so nothing was signed: %w", what, err)
	}
	return &ReadKey{signer: appTokens(g.WithBaseline(gate.Baseline{Published: s.Published})), now: a.Now}, nil
}

// BackupTokens is the [ReadKey] whose tokens the admin key k signs through its gate, for a device whose read key no policy
// holds yet. Its callers are the recovery, with a backup key that [Admin.RecoveryKey] has checked, and a sign-in join's later
// runs, under the admin key of the begin's owner state.
func (a Admin) BackupTokens(ctx context.Context, k Key) (*ReadKey, error) {
	return a.adminTokensOf(ctx, k)
}

// sharedTokens is the [ReadKey] that 1 run of a recovery signs every token with. It holds the tokens of 1 key at a time
// and is asked for that key by its secret ([secretID]), so a run never gets the tokens of a key it did not ask for.
type sharedTokens struct {
	mu  sync.Mutex
	id  string
	key *ReadKey
}

// ShareTokens returns a copy of a that opens the admin key that signs the tokens once and gives every reader the same [ReadKey]
// and read-token cache. Without it, a recovery would ask for the passphrase, or a touch, for each step before its read key is in
// a policy.
func (a Admin) ShareTokens() Admin {
	a.shared = &sharedTokens{}
	return a
}

func (a Admin) adminTokensOf(ctx context.Context, k Key) (*ReadKey, error) {
	open := func() (*ReadKey, error) {
		g, _, err := a.open(ctx, k)
		if err != nil {
			return nil, err
		}
		return a.adminReadKey(g), nil
	}
	if a.shared == nil {
		return open()
	}
	a.shared.mu.Lock()
	defer a.shared.mu.Unlock()
	if id := secretID(k.Pub); a.shared.key == nil || a.shared.id != id {
		key, err := open()
		if err != nil {
			return nil, err
		}
		a.shared.id, a.shared.key = id, key
	}
	return a.shared.key, nil
}

func (a Admin) adminReadKey(g *gate.Gate) *ReadKey {
	return &ReadKey{signer: adminTokens(g), now: a.Now, cache: newTokenCache()}
}

func (a Admin) readKeyTarget(ctx context.Context, dir string, s State) (ssh.PublicKey, secretstore.Store, error) {
	recorded, err := names.KeyLine(s.ReadKey)
	if err != nil {
		return nil, nil, fmt.Errorf("keys: the read key that state.json records: %w", err)
	}
	store, err := a.readKeyStore(ctx, dir, s)
	if err != nil {
		return nil, nil, err
	}
	return recorded, store, nil
}

func (a Admin) openFrom(ctx context.Context, dir string, store secretstore.Store, recorded ssh.PublicKey) (*ReadKey, bool, error) {
	opened, err := a.openSigner(ctx, dir, store, recorded)
	if err != nil {
		return nil, false, err
	}
	if !bytes.Equal(opened.signer.PublicKey().Marshal(), recorded.Marshal()) {
		return nil, false, fmt.Errorf("keys: %s is not the read key that state.json records, %s", opened.from, ssh.FingerprintSHA256(opened.signer.PublicKey()))
	}
	return &ReadKey{signer: namespaceSigner{opened.signer}, now: a.Now}, opened.held, nil
}

type openedSigner struct {
	signer ssh.Signer
	from   string
	held   bool
}

// openSigner is the signer that opens the read key that recorded names. For a key under a passphrase the holder is dialed before
// the file is opened, and the file is never opened when the holder is not there and nothing can ask ([ErrReadKeyLocked]). A
// holder that holds another key is refused ([readagent.ErrNotTheHolder]) and never replaced.
func (a Admin) openSigner(ctx context.Context, dir string, store secretstore.Store, recorded ssh.PublicKey) (openedSigner, error) {
	fromFile := "the read key file in " + dir
	if !usesHolder(store) {
		key, err := readKeySigner(ctx, dir, os.Geteuid(), store, false)
		return openedSigner{signer: key, from: fromFile}, err
	}
	switch held, err := readagent.Dial(ctx, a.Getenv, dir, recorded); {
	case err == nil:
		return openedSigner{signer: held, from: "the holder of the read key", held: true}, nil
	case !errors.Is(err, readagent.ErrNotRunning):
		return openedSigner{}, err
	case !signer.CanAskPassphrase(a.Terminal, a.Getenv):
		return openedSigner{}, ErrReadKeyLocked
	}
	key, err := readKeySigner(ctx, dir, os.Geteuid(), store, false)
	return openedSigner{signer: key, from: fromFile}, err
}

// Read is the read token of the key for the procedure proc of the audience aud. A read token covers no body.
func (k *ReadKey) Read(aud, proc string, _ []byte) (string, error) {
	if k.cache != nil {
		return k.cache.read(k.signer, aud, proc, k.now())
	}
	return readauth.Make(k.signer, aud, proc, k.now())
}

// Call is the call token of the key for the procedure proc of the audience aud, which covers body. The key may sign it for
// every OwnerService procedure because the document that a call carries is what makes it count, and a call token is never
// kept for another call.
func (k *ReadKey) Call(aud, proc string, body []byte) (string, error) {
	return readauth.MakeCall(k.signer, aud, proc, body, k.now())
}

// SignAgentRecord signs msg, the canonical bytes of a revocation record, in the agent namespace. Whether a read key may
// revoke the record's entries is [bundle.Admit]'s rule, which the caller runs on the result before it sends the record.
func (k *ReadKey) SignAgentRecord(msg []byte) ([]byte, error) {
	return sshsig.Sign(k.signer, bundle.NamespaceRevokeAgent, msg)
}

// SignDeviceInvite signs msg, the canonical bytes of a device invite, in [agentdoc.NamespaceDeviceInvite], with no
// touch. The invite's own rules are the caller's, which made msg with them.
func (k *ReadKey) SignDeviceInvite(msg []byte) ([]byte, error) {
	return sshsig.Sign(k.signer, agentdoc.NamespaceDeviceInvite, msg)
}

// AgentKey is the agent's key, which signs with no touch. It is a limited [ssh.Signer] that signs a preimage only in the
// agent's 5 namespaces ([agentNamespace]), and the signer under it never leaves this package.
type AgentKey struct {
	signer ssh.Signer
	now    func() time.Time
}

var _ ssh.Signer = (*AgentKey)(nil)

// OpenAgentKey opens the sealed agent key file at path through store, and makes the file when create is set and it is missing.
// A file that is a link, is not private, is a plain key or is not an ed25519 key is refused before store sees it.
func (a Admin) OpenAgentKey(ctx context.Context, path string, store secretstore.Store, create bool) (*AgentKey, error) {
	defer forgetKept(store)
	s, err := sealedKeySigner(ctx, path, agentKeyKind(), os.Geteuid(), store, create)
	if err != nil {
		return nil, err
	}
	return &AgentKey{signer: agentNamespaceSigner{s}, now: a.Now}, nil
}

func (k *AgentKey) PublicKey() ssh.PublicKey { return k.signer.PublicKey() }

// Sign signs data, which must be an SSHSIG preimage in one of the agent's 5 namespaces, and is refused with
// [ErrAgentNamespace] otherwise.
func (k *AgentKey) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return k.signer.Sign(r, data)
}

// Read is the read token of the key for the procedure proc of the audience aud. A read token covers no body.
func (k *AgentKey) Read(aud, proc string, _ []byte) (string, error) {
	return readauth.Make(k.signer, aud, proc, k.now())
}

func (k *AgentKey) Call(aud, proc string, body []byte) (string, error) {
	return readauth.MakeCall(k.signer, aud, proc, body, k.now())
}
