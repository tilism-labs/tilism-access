package publish

import (
	"io"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const recoverAppDocVersion = 1

// recoverAppDoc is the document of the app's recovery, with its keys in the order of the schema and every one always printed
// ([writeRecoverAppDoc]). It holds only public facts.
type recoverAppDoc struct {
	V           int                   `json:"v"`
	Key         recoverAppKey         `json:"key"`
	Account     keys.AccountDoc       `json:"account"`
	Candidates  []recoverAppCandidate `json:"candidates"`
	LabelsTaken []string              `json:"labels_taken"`
	// ChainReached is the oldest version that this device verified when its drops take no base. This form's drops take no
	// base yet, so it is always null.
	ChainReached *uint64          `json:"chain_reached"`
	Drops        *recoverAppDrops `json:"drops"`
	Posted       bool             `json:"posted"`
	// CutRefused is `[]` at every wait but `publish`, and at that wait and at exit 0 it is each key whose cut the coordination
	// service refused.
	CutRefused []droppedKeyDoc `json:"cut_refused"`
	// Retired is the state directory that this recovery's swap retired, at exit 0 while it exists, and null at every other
	// end.
	Retired        *recoverAppRetired `json:"retired"`
	Methods        []recoverAppMethod `json:"methods"`
	ConfirmMethods *string            `json:"confirm_methods"`
	// Threshold is the head's admin_threshold at the `threshold` stop, and null at every other end. Stop is the id of the cause
	// on exit 1 and at the `publish` wait, and null elsewhere.
	Threshold  *uint64  `json:"threshold"`
	Stop       *string  `json:"stop"`
	WaitingFor []string `json:"waiting_for"`
}

// recoverAppKey is `key` of the document. Storage is what the signer helper declared, and null in the document of a run
// that stopped before the helper declared it.
type recoverAppKey struct {
	Label   string  `json:"label"`
	Pub     string  `json:"pub"`
	Storage *string `json:"storage"`
}

func appKeyDocOf(app keys.Key) recoverAppKey {
	doc := recoverAppKey{Label: app.Label, Pub: app.Pub}
	if app.Storage != "" {
		doc.Storage = &app.Storage
	}
	return doc
}

type droppedKeyDoc struct {
	Field       string  `json:"field"`
	Label       *string `json:"label"`
	Fingerprint string  `json:"fingerprint"`
}

// cutRefusedDoc is `cut_refused` of cuts, in their order. A refused cut of a removal's agents names no key, and
// `cut_refused` names only admin keys and break-glass keys, so it is left out.
func cutRefusedDoc(cuts []keys.RefusedCut) []droppedKeyDoc {
	var out []droppedKeyDoc
	for _, c := range cuts {
		if c.Field == keys.CutFieldAgents {
			continue
		}
		k := droppedKeyDoc{Field: c.Field, Fingerprint: c.Fingerprint}
		if c.Label != "" {
			k.Label = &c.Label
		}
		out = append(out, k)
	}
	return out
}

// doneDocOf is the document of exit 0. The close and every rerun after it print it from the same report, so they print the
// same document.
func doneDocOf(app keys.Key, acct keys.Account, report recoveryDone) recoverAppDoc {
	doc := appRecoverDocOf(app, acct, keys.State{})
	doc.CutRefused, doc.Retired = cutRefusedDoc(report.CutRefused), report.Retired
	return doc
}

// recoverAppRetired is `retired` of the document, whose `dir` and `since` match those in `status --json`. It has no `removable`,
// because the head of step 4 lacked the retired state's keys.
type recoverAppRetired struct {
	Dir   string `json:"dir"`
	Since string `json:"since"`
}

// recoverAppCandidate is a device that could be lost, named by the label of its admin key, which `--lost` takes. Kind is a
// hint that nothing verifies.
type recoverAppCandidate struct {
	Label           string   `json:"label"`
	Fingerprint     string   `json:"fingerprint"`
	Kind            string   `json:"kind"`
	ReadFingerprint string   `json:"read_fingerprint"`
	Added           *uint64  `json:"added"`
	Signers         []string `json:"signers"`
}

// recoverAppDrops is the recorded drops that wait for the owner's yes, with the hash of their policy that
// `--confirm-drops` takes. It holds no byte of the policy or the records.
type recoverAppDrops struct {
	Policy  string   `json:"policy"`
	Records []string `json:"records"`
	Lines   []string `json:"lines"`
	dropsFacts
}

func candidateDocsOf(head policydoc.Doc, devices []policydoc.AdminKey, ownRead string) ([]recoverAppCandidate, error) {
	var out []recoverAppCandidate
	for _, k := range devices {
		c, err := candidateDoc(head, k, ownRead)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// writeRecoverAppDoc writes doc as the schema's version 1 document. The lists that the schema never prints as null are made
// empty here, so that no caller has to remember it.
func writeRecoverAppDoc(w io.Writer, doc recoverAppDoc) error {
	doc.V = recoverAppDocVersion
	doc.Candidates = listOrEmpty(slices.Clone(doc.Candidates))
	for i := range doc.Candidates {
		doc.Candidates[i].Signers = listOrEmpty(doc.Candidates[i].Signers)
	}
	doc.LabelsTaken = listOrEmpty(doc.LabelsTaken)
	if doc.Drops != nil {
		drops := *doc.Drops
		drops.dropsFacts = drops.withEmptyLists()
		doc.Drops = &drops
	}
	doc.CutRefused = listOrEmpty(doc.CutRefused)
	doc.Methods = listOrEmpty(doc.Methods)
	doc.WaitingFor = listOrEmpty(doc.WaitingFor)
	return jsondoc.Write(w, doc)
}

func listOrEmpty[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

// errAppRecoverSKKey is a recovery key whose public file is a security key's, a handle that the app's form does not
// take.
var errAppRecoverSKKey = machine.Usage("the recovery key is a security key's handle, which this form does not take. Recover with the recovery key file, or with the terminal's tilism init --recover --key FILE on a machine whose OpenSSH has FIDO support")

var errAppRecoverFile = machine.Usage("the file of --key and its public file, which is the file with .pub added, are not a recovery key file that Tilism Access reads, 1 key line beside an encrypted key. Run tilism help init for the forms")

// appRecoverFiles is what step 1 read of the files that the flags name. The run never reads the files for them again, so that
// a file swapped between 2 reads can't change the key that is pinned or reach the path of a security key's handle.
type appRecoverFiles struct {
	pub      ssh.PublicKey
	recovery keys.RecoveryFile
}

// checkAppRecoverFlags is step 1's check of the flags that need a file: LABEL, the `--pub` key line, and FILE as a recovery
// key and not a security key's handle. The setup runs it before it asks a passphrase or runs a helper. Every refusal exits
// 2, and none repeats a value of the flags.
func checkAppRecoverFlags(in machine.SetupInput) (appRecoverFiles, error) {
	if !keys.LabelAllowed(in.Owner.Label) {
		return appRecoverFiles{}, machine.Usage("--label is not a name that a key may have, which starts with a lower-case letter or _, has up to 32 letters, digits, - and _, and is not the name of a recovery key")
	}
	pub, err := keys.ReadPublicKeyFile(in.Owner.Pub)
	if err != nil || !names.AppKey.Allows(pub) {
		return appRecoverFiles{}, machine.Usage("the file of --pub does not hold 1 " + names.AppKey.Wanted() + " public key line, which is the key of an app's signer")
	}
	recovery, err := keys.ReadRecoveryFile(in.RecoverKey, "")
	switch {
	case recovery.Kind == signer.KindSK:
		return appRecoverFiles{}, errAppRecoverSKKey
	case err != nil:
		return appRecoverFiles{}, errAppRecoverFile
	}
	return appRecoverFiles{pub: pub, recovery: recovery}, nil
}
