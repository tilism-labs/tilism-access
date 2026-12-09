package helper

import (
	"bytes"
	"encoding/binary"

	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type message struct {
	namespace         string
	preimage, message []byte
}

// bind holds preimage to message: it is the one sha512 preimage that the namespace it names gives for message.
func bind(preimage, msg []byte) (message, bool) {
	ns, ok := sshsig.PreimageNamespace(preimage)
	if !ok || !bytes.Equal(preimage, sshsig.Preimage(ns, msg)) {
		return message{}, false
	}
	return message{ns, preimage, msg}, true
}

type describer func(c *call, m message) (*decoded, error)

// signer is who may sign in a namespace, and how its message is described. A namespace with signers and no describer is
// refused.
type signer struct {
	admin, read bool
	describe    describer
}

var namespaces = map[string]signer{
	"tlmaccess-grants":                {admin: true, describe: describeGrants},
	"tlmaccess-revoke-owner":          {admin: true, describe: describeOwnerMessage},
	"tlmaccess-revoke-agent":          {read: true, describe: describeAgentMessage},
	"tlmaccess-host-key":              {admin: true, describe: describeHostKey},
	"tlmaccess-agent-invite":          {admin: true, describe: describeInvite},
	"tlmaccess-join-request":          {admin: true, describe: describeJoin},
	"tlmaccess-device-invite":         {read: true, describe: describeInvite},
	"tlmaccess-device-join":           {admin: true, describe: describeJoin},
	"tlmaccess-policy":                {admin: true, describe: describePolicy},
	"tlmaccess-keylist":               {admin: true, describe: describeKeyList},
	"tlmaccess-key-handle":            {admin: true, describe: describeKeyHandle},
	"tlmaccess-read":                  {admin: true, read: true, describe: describeToken},
	"tlmaccess-call":                  {admin: true, read: true, describe: describeToken},
	"tlmaccess-console":               {admin: true, describe: describeToken},
	"tlmaccess-signin-method":         {admin: true, describe: describeMethodChange},
	"tlmaccess-signup":                {admin: true, describe: describeSignUp},
	"tlmaccess-closure":               {admin: true, describe: describeClosure},
	keyCheckNamespace:                 {admin: true, describe: describeKeyCheck},
	"tlmaccess-grants-delegated":      {},
	"tlmaccess-revoke-narrowing":      {},
	"tlmaccess-revoke-delegated":      {},
	"tlmaccess-sync":                  {},
	"tlmaccess-host-report":           {},
	"tlmaccess-host-logins":           {},
	"tlmaccess-host-claims":           {},
	"tlmaccess-agent-request":         {},
	"tlmaccess-cert-ask":              {},
	"tlmaccess-agent-join":            {},
	"tlmaccess-audit-head":            {},
	"tlmaccess-ca-binding":            {},
	"tlmaccess-release":               {},
	"tlmaccess-agent-invite-approval": {},
}

func (c *call) mayDescribe(ns string) (signer, error) {
	s, ok := namespaces[ns]
	switch {
	case !ok:
		return s, refuse(toSignAnswer, "the namespace %s is not one Tilism Access defines", quoted(ns))
	case c.admin && !s.admin, !c.admin && !s.read:
		return s, refuse(toSignAnswer, "the %s key never signs in the namespace %q", c.Role, ns)
	}
	return s, nil
}

// signMessage is `sign --message-stdin`: the preimage's length as 4 bytes, the preimage, then the message.
func (c *call) signMessage() (*decoded, error) {
	in := c.Stdin
	// The preimage must leave at least 1 byte of message.
	if len(in) < 4 || int64(binary.BigEndian.Uint32(in)) >= int64(len(in))-4 {
		return nil, refuse(toSignAnswer, "bad --message-stdin framing")
	}
	n := 4 + int(binary.BigEndian.Uint32(in))
	m, ok := bind(in[4:n], in[n:])
	if !ok {
		return nil, refuse(toSignAnswer, "not an SSHSIG preimage of sha512 that holds the SHA-512 of its message")
	}
	if err := c.signable(m.namespace); err != nil {
		return nil, err
	}
	s, err := c.mayDescribe(m.namespace)
	if err != nil {
		return nil, err
	}
	if s.describe == nil {
		return nil, refuse(toSignAnswer, "documents in the namespace %q are not described yet", m.namespace)
	}
	return s.describe(c, m)
}

func quoted(s string) string {
	r := []rune(s)
	more := ""
	if len(r) > 64 {
		r, more = r[:64], "..."
	}
	return `"` + escape(string(r)) + more + `"`
}

func signed(m message, d description) *decoded {
	return &decoded{Description: d, ToSign: []toSign{{Namespace: m.namespace, Bytes: m.preimage}}}
}
