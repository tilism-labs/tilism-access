package difffuzz

import (
	"fmt"

	"github.com/tilism-labs/tilism-access/testvectors"
)

type Document struct {
	ID    string
	Bytes []byte
	Want  Verdict
}

// corpusSources says each kind's corpus family and SSHSIG namespace. A case in another namespace is not a document of
// the kind, because the namespace is what picks the parser.
var corpusSources = map[Kind]struct{ family, namespace string }{
	Policy:      {"policydoc", "tlmaccess-policy"},
	Grants:      {"bundle", "tlmaccess-grants"},
	RevokeOwner: {"bundle", "tlmaccess-revoke-owner"},
	RevokeAgent: {"bundle", "tlmaccess-revoke-agent"},
}

// CorpusDocuments returns the documents of the corpus that kind reads, in manifest order. They seed the fuzz and are the
// documents on which both sides must give the corpus's verdict.
func CorpusDocuments(kind Kind) ([]Document, error) {
	src, ok := corpusSources[kind]
	if !ok {
		return nil, fmt.Errorf("difffuzz: no corpus family for the kind %q", kind)
	}
	cases, err := testvectors.Load(src.family)
	if err != nil {
		return nil, err
	}
	var docs []Document
	for _, c := range cases {
		if c.Namespace != src.namespace {
			continue
		}
		docs = append(docs, Document{ID: c.ID, Bytes: c.File("msg"), Want: Verdict{Accept: c.Want == testvectors.Accept, Reason: c.Reason}})
	}
	return docs, nil
}
