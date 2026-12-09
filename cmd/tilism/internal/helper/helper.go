// Package helper is the apps' decode-and-sign helper: it reads 1 request of the exec signer protocol and answers the
// approval to show and the bytes to sign, or the refusal. It reads nothing but its request: no environment, file or
// clock.
package helper

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
)

// Verifier is the app's second check of 1 signature, which answers as TilismJudge does: 0 good, 1 refused, 2 no verdict.
type Verifier func(armored, message []byte, namespace, keyLine string) int

type hash32 [32]byte

func (h hash32) MarshalText() ([]byte, error) { return []byte(hex.EncodeToString(h[:])), nil }

func (h *hash32) UnmarshalText(b []byte) error {
	if n, err := hex.Decode(h[:], b); err != nil || n != len(h) || len(b) != 2*len(h) {
		return errors.New("not 64 hexadecimal digits")
	}
	return nil
}

type head struct {
	Version   uint64 `json:"version"`
	Hash      hash32 `json:"hash"`
	Document  []byte `json:"document"`
	Delegated bool   `json:"delegated,omitempty"`
}

type origin struct {
	Kind    string `json:"kind"`
	Before  *head  `json:"before,omitempty"`
	Matched bool   `json:"matched,omitempty"`
}

type anchor struct {
	Tenant  string `json:"tenant"`
	Version uint64 `json:"version"`
	Hash    hash32 `json:"hash"`
}

// request is 1 call of the helper with everything the app holds that the call may read. Its JSON and the answer's are
// the wire of TilismHelper, which the apps' GoHelper.swift mirrors.
type request struct {
	Op                string          `json:"op"`
	Argv              []string        `json:"argv,omitempty"`
	Role              string          `json:"role,omitempty"`
	Key               string          `json:"key,omitempty"`
	Now               int64           `json:"now,omitempty"`
	Policy            *head           `json:"policy,omitempty"`
	Origin            *origin         `json:"origin,omitempty"`
	Tenant            string          `json:"tenant,omitempty"`
	Anchor            *anchor         `json:"anchor,omitempty"`
	HeldTenants       []string        `json:"held_tenants,omitempty"`
	SealPub           string          `json:"seal_pub,omitempty"`
	Bases             map[string]head `json:"bases,omitempty"`
	CertificateRecord []hash32        `json:"certificate_record,omitempty"`
	Stdin             []byte          `json:"stdin,omitempty"`
	Approved          []byte          `json:"approved,omitempty"`
	Signatures        [][]byte        `json:"signatures,omitempty"`
	Agreement         []byte          `json:"agreement,omitempty"`
	Typed             []byte          `json:"typed,omitempty"`
	Scanned           []byte          `json:"scanned,omitempty"`
}

type detail struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

type description struct {
	Reason    string   `json:"reason"`
	Kind      string   `json:"kind"`
	Headlines []string `json:"headlines"`
	Change    string   `json:"change,omitempty"`
	Details   []detail `json:"details,omitempty"`
}

type toSign struct {
	Namespace string `json:"namespace,omitempty"`
	Bytes     []byte `json:"bytes"`
}

type decoded struct {
	Description  description  `json:"description"`
	ToSign       []toSign     `json:"to_sign"`
	PolicyHead   *head        `json:"policy_head,omitempty"`
	PolicyTenant string       `json:"policy_tenant,omitempty"`
	AgentKeys    []agentKey   `json:"agent_keys,omitempty"`
	Bundles      []bundleHead `json:"bundles,omitempty"`
	// PublishDigest is the approved publish of sign-host-certs, which a sign-publish that answers it may spend.
	PublishDigest *hash32    `json:"publish_digest,omitempty"`
	HostCerts     *hostCerts `json:"host_certs,omitempty"`
}

type answer struct {
	Refusal        string          `json:"refusal,omitempty"`
	UnknownCommand bool            `json:"unknown_command,omitempty"`
	Decoded        *decoded        `json:"decoded,omitempty"`
	JoinHead       *joinHead       `json:"join_head,omitempty"`
	JoinConfirm    map[string]any  `json:"join_confirm,omitempty"`
	OpenSeal       *openSealAnswer `json:"open_seal,omitempty"`
	PolicyTenant   string          `json:"policy_tenant,omitempty"`
	PolicyAccount  *policyAccount  `json:"policy_account,omitempty"`
	Limits         map[string]int  `json:"limits,omitempty"`
	FollowOn       *followOn       `json:"follow_on,omitempty"`
	DeviceToken    *deviceToken    `json:"device_token,omitempty"`
	Follow         *followed       `json:"follow,omitempty"`
}

type refusal struct{ line string }

func (r refusal) Error() string { return r.line }

func refuse(answer, format string, args ...any) error {
	return refusal{answer + ": " + fmt.Sprintf(format, args...)}
}

const (
	toSignAnswer   = "refusing to sign"
	unknownCommand = "unknown command"
)

type call struct {
	*request
	key    ssh.PublicKey
	admin  bool
	second Verifier
}

// Answer answers 1 request, which is JSON of the shape of [request], as JSON. It never panics on its input: a request it
// cannot read is a refusal.
func Answer(raw []byte, second Verifier) []byte {
	var req request
	a := answer{}
	if err := json.Unmarshal(raw, &req); err != nil {
		a.Refusal = toSignAnswer + ": the request is not the helper's JSON"
	} else if err := req.answerOp(second, &a); err != nil {
		a = answer{Refusal: err.Error(), UnknownCommand: errors.Is(err, refusal{unknownCommand})}
	}
	out, err := json.Marshal(a)
	if err != nil {
		panic(err)
	}
	return out
}

func (r *request) answerOp(second Verifier, a *answer) (err error) {
	c := &call{request: r, second: second}
	switch r.Op {
	case "decode":
		a.Decoded, err = r.answer(second)
		return err
	case "join_head", "join_confirm":
		if c.key, err = names.KeyLine(r.Key); err != nil {
			return refuse(confirmAnswer, "the helper's own key is not a key line")
		}
		if r.Op == "join_head" {
			a.JoinHead, err = c.joinHead()
		} else {
			a.JoinConfirm, err = c.joinConfirm()
		}
		return err
	case "open_seal":
		a.OpenSeal, err = r.openSeal()
		return err
	case "policy_tenant":
		a.PolicyTenant, err = r.policyTenant()
		return err
	case "limits":
		a.Limits = limits()
		return nil
	case "policy_account":
		a.PolicyAccount, err = r.policyAccount()
		return err
	case "follow_on":
		a.FollowOn, err = c.followOn()
		return err
	case "device_token":
		a.DeviceToken, err = c.deviceToken()
		return err
	case "follow":
		a.Follow = c.follow()
		return nil
	}
	return refusal{unknownCommand}
}

func (r *request) answer(second Verifier) (*decoded, error) {
	if len(r.Argv) == 0 {
		return nil, refusal{unknownCommand}
	}
	c := &call{request: r, admin: r.Role == "admin", second: second}
	key, err := names.KeyLine(r.Key)
	if err != nil || (r.Role != "admin" && r.Role != "read") {
		return nil, refuse(toSignAnswer, "the helper's own key or role is not one it can sign with")
	}
	c.key = key
	sub := strings.Join(r.Argv, " ")
	if sub != "sign-record" {
		if err := c.holdUnmatchedRecovery(sub); err != nil {
			return nil, err
		}
	}
	if len(r.Argv) == 2 && r.Argv[0] == "forget-first-publish" {
		return c.forgetFirstPublish(r.Argv[1])
	}
	switch sub {
	case "sign":
		if err := c.signable(""); err != nil {
			return nil, err
		}
		return c.signCertificate()
	case "sign --message-stdin":
		if err := c.signable(keyCheckNamespace); err != nil {
			return nil, err
		}
		return c.signMessage()
	case "sign-record":
		return c.signRecord()
	case "sign-first-publish":
		return c.signFirstPublish()
	case "sign-publish":
		return c.signPublish()
	case "sign-host-certs":
		return c.signHostCerts()
	case "sign-recovery-publish":
		return c.signRecoveryPublish()
	default:
		return nil, refusal{unknownCommand}
	}
}

const stdinLimit = 4<<20 + 64<<10

// signable holds a `sign` to its stdin's bounds and, for an admin key, to the stored policy that names it, unless it
// signs a key check in namespace ns.
func (c *call) signable(ns string) error {
	switch {
	case len(c.Stdin) > stdinLimit:
		return refuse(toSignAnswer, "stdin is longer than %d bytes", stdinLimit)
	case len(c.Stdin) == 0:
		return refuse(toSignAnswer, "stdin is empty")
	case !c.admin || ns == keyCheckNamespace || c.Policy == nil:
		return nil
	}
	head, err := openPolicy(*c.Policy)
	if err != nil {
		return err
	}
	if head.IsAdminKey(c.key) {
		return nil
	}
	return refuse(toSignAnswer, "this Mac's key is refused: the stored policy does not hold it as an admin key")
}

const keyCheckNamespace = "tlmaccess-key-check"

// holdUnmatchedRecovery refuses every call but the 3 that settle it while the baseline is a recovery that no follow has
// matched.
func (c *call) holdUnmatchedRecovery(sub string) error {
	o := c.Origin
	if c.Policy == nil || o == nil || o.Matched || o.Kind != "recovery" {
		return nil
	}
	answer := map[string]string{
		"sign": toSignAnswer, "sign --message-stdin": toSignAnswer, "sign-record": toSignAnswer,
		"sign-publish": "refusing to sign this publish as a pair", "sign-first-publish": "refusing to sign the first publish",
		"sign-host-certs": "refusing to sign these host certificates",
	}[sub]
	if answer == "" {
		return nil
	}
	if answer == toSignAnswer {
		return refusal{"refusing to sign: unconfirmed baseline"}
	}
	return refuse(answer, "the baseline is an unconfirmed %s at version %d", o.Kind, c.Policy.Version)
}
