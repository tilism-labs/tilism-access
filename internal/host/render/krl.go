package render

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
)

type caSpec struct {
	blob string
	line []byte
	spec bytes.Buffer
}

// krl makes the KRL's passes and checks. Every key and CA of a revoked entry was held to the grammar of a key line when
// admitted, and every certificate ID to [names.ValidCertID], so the list holds every entry as written.
func (r *renderer) krl() KRL {
	k := KRL{Version: r.g.Version}
	var keys bytes.Buffer
	for _, key := range r.in.Revoked.Keys() {
		line := ssh.MarshalAuthorizedKey(key)
		keys.Write(line)
		k.Checks = append(k.Checks, KRLCheck{Key: line, Revoked: true})
	}
	k.Passes = append(k.Passes, KRLPass{Spec: keys.Bytes()})
	passes, listed := r.caPasses()
	k.Passes = append(k.Passes, passes...)
	k.Listed = listed
	if control, ok := r.control(); ok {
		k.Checks = append(k.Checks, KRLCheck{Key: control})
	}
	return k
}

// control is the first admin key, as an authorized_keys line. The KRL never lists an admin key, because [bundle.Revoke]
// leaves such an entry out, so it is the key that a list that revokes everything would show.
func (r *renderer) control() ([]byte, bool) {
	for _, l := range items(r.g.AdminKeys) {
		if key, err := names.KeyLine(l); err == nil {
			return ssh.MarshalAuthorizedKey(key), true
		}
	}
	return nil, false
}

// caPasses gives 1 pass of the serials and IDs for each CA, since `ssh-keygen -k` scopes a `serial:` or `id:` line to
// the CA given with -s. An ID is written as it is: `ssh-keygen -k` ends a spec line at `#` and trims the space around an
// ID, and [names.ValidCertID] refuses both.
func (r *renderer) caPasses() ([]KRLPass, []KRLListed) {
	var cas []*caSpec
	byCA := map[string]*caSpec{}
	spec := func(ca ssh.PublicKey) *caSpec {
		c, seen := byCA[string(ca.Marshal())]
		if !seen {
			c = &caSpec{blob: string(ca.Marshal()), line: ssh.MarshalAuthorizedKey(ca)}
			byCA[c.blob] = c
			cas = append(cas, c)
		}
		return c
	}
	for _, s := range r.in.Revoked.Serials() {
		fmt.Fprintf(&spec(s.CA).spec, "serial: %d\n", s.Serial)
	}
	var listed []KRLListed
	for _, id := range r.in.Revoked.IDs() {
		fmt.Fprintf(&spec(id.CA).spec, "id: %s\n", id.ID)
		listed = append(listed, KRLListed{CA: ssh.FingerprintSHA256(id.CA), Line: "id: " + id.ID})
	}
	slices.SortFunc(cas, func(a, b *caSpec) int { return strings.Compare(a.blob, b.blob) })
	passes := make([]KRLPass, 0, len(cas))
	for _, c := range cas {
		if c.spec.Len() > 0 {
			passes = append(passes, KRLPass{CA: c.line, Spec: c.spec.Bytes()})
		}
	}
	return passes, listed
}
