package helper

import (
	"encoding/binary"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	recordFraming = "bad sign-record framing"
	recordAnswer  = "refusing to sign this record"
	namedLimit    = 256
	// recordLimit is the preimage's chunk and 257 chunks of a record at its cap of 65,536 bytes.
	recordLimit = 4 + 114 + (1+namedLimit)*(4+65_536)
)

func recordChunks(in []byte) ([][]byte, error) {
	if len(in) > recordLimit {
		return nil, refuse(recordFraming, "stdin is longer than %d bytes", recordLimit)
	}
	var chunks [][]byte
	for len(in) > 0 {
		switch {
		case len(chunks) == 2+namedLimit:
			return nil, refuse(recordFraming, "more than %d named records", namedLimit)
		case len(in) < 4 || int64(binary.BigEndian.Uint32(in)) > int64(len(in))-4:
			return nil, refuse(recordFraming, "a chunk length is cut short or runs past the end of stdin")
		}
		n := 4 + int(binary.BigEndian.Uint32(in))
		chunks, in = append(chunks, in[4:n]), in[n:]
	}
	if len(chunks) < 2 {
		return nil, refuse(recordFraming, "fewer than the 2 chunks of the preimage and the record")
	}
	return chunks, nil
}

func (c *call) signRecord() (*decoded, error) {
	chunks, err := recordChunks(c.Stdin)
	if err != nil {
		return nil, err
	}
	m, ok := bind(chunks[0], chunks[1])
	switch {
	case !ok:
		return nil, refuse(recordFraming, "the preimage is not one of sha512 that holds the SHA-512 of the record")
	case m.namespace != ownerNamespace:
		return nil, refuse(recordFraming, "the preimage is not of the namespace %s", ownerNamespace)
	}
	if err := c.holdUnmatchedRecovery("sign-record"); err != nil {
		return nil, err
	}
	d, err := c.describeRecord(m, chunks[2:])
	if err != nil {
		return nil, reanswer(err, recordAnswer)
	}
	return d, nil
}

func (c *call) describeRecord(m message, named [][]byte) (*decoded, error) {
	if _, err := c.mayDescribe(m.namespace); err != nil {
		return nil, err
	}
	var head *policydoc.Doc
	if c.Policy != nil {
		var err error
		if head, err = c.ownBaseline(toSignAnswer); err != nil {
			return nil, err
		}
	}
	rev, err := readRecord(bundle.KindRevokeOwner, m.message)
	if err != nil {
		return nil, err
	}
	targets, err := heldRecords(rev, named)
	if err != nil {
		return nil, err
	}
	desc, err := describeOwner(rev, head, targets)
	if err != nil {
		return nil, err
	}
	return signed(m, desc), nil
}

// heldRecords holds the named records to the IDs that rev's retire names, each once in the order of first naming, and
// to records that a retire of rev acts on: of rev's tenant, and holding no retire.
func heldRecords(rev bundle.Revocation, named [][]byte) ([]held, error) {
	ids := make([]string, 0, rev.Retire.Len())
	seen := map[string]bool{}
	for _, id := range rev.Retire.All() {
		if !seen[id] {
			ids, seen[id] = append(ids, id), true
		}
	}
	switch {
	case len(named) < len(ids):
		return nil, refuse(toSignAnswer, "the request holds no record for the ID %s that the retire names", ids[len(named)])
	case len(named) > len(ids):
		return nil, refuse(toSignAnswer, "the request holds more records than the retire names")
	}
	out := make([]held, len(named))
	for i, raw := range named {
		id := bundle.RecordID(raw)
		if id != ids[i] {
			return nil, refuse(toSignAnswer, "named record %d is not the record that the retire names %d", i+1, i+1)
		}
		r, err := anyRecord(raw)
		switch {
		case err != nil:
			return nil, refuse(toSignAnswer, "named record %d is refused: %v", i+1, err)
		case r.Tenant != rev.Tenant:
			return nil, refuse(toSignAnswer, "named record %d is of another tenant, so a retire of it never acts", i+1)
		case r.Retire.Len() > 0:
			return nil, refuse(toSignAnswer, "named record %d holds a retire, so a retire of it never acts", i+1)
		}
		out[i] = held{id, r}
	}
	return out, nil
}

// anyRecord reads a record of any role, which a retire names by ID alone. Each kind holds the record to its own role.
func anyRecord(raw []byte) (bundle.Revocation, error) {
	var first error
	for _, kind := range []bundle.Kind{bundle.KindRevokeOwner, bundle.KindRevokeNarrowing, bundle.KindRevokeAgent,
		bundle.KindRevokeDelegated} {
		d, err := bundle.ParseDraft(kind, raw)
		if err == nil {
			rev, _ := d.DraftRevocation()
			return rev, nil
		}
		if first == nil {
			first = err
		}
	}
	return bundle.Revocation{}, first
}
