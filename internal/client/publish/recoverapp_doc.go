package publish

import (
	"io"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

const recoverAppDocVersion = 1

// recoverAppDoc is the document of the app's recovery, with its keys in the order of the schema and every one always printed
// ([writeRecoverAppDoc]). It holds only public facts.
type recoverAppDoc struct {
	V           int                   `json:"v"`
	Key         keys.KeyDoc           `json:"key"`
	Account     keys.AccountDoc       `json:"account"`
	Candidates  []recoverAppCandidate `json:"candidates"`
	LabelsTaken []string              `json:"labels_taken"`
	Drops       *recoverAppDrops      `json:"drops"`
	Posted      bool                  `json:"posted"`
	WaitingFor  []string              `json:"waiting_for"`
}

type recoverAppCandidate struct {
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint"`
}

// recoverAppDrops is the recorded drops that wait for the owner's yes, with the hash of their policy that
// `--confirm-drops` takes. It holds no byte of the policy or the records.
type recoverAppDrops struct {
	Policy  string   `json:"policy"`
	Records []string `json:"records"`
	Lines   []string `json:"lines"`
}

// writeRecoverAppDoc writes doc as the schema's version 1 document. The lists that the schema never prints as null are made
// empty here, so that no caller has to remember it.
func writeRecoverAppDoc(w io.Writer, doc recoverAppDoc) error {
	doc.V = recoverAppDocVersion
	doc.Candidates = listOrEmpty(doc.Candidates)
	doc.LabelsTaken = listOrEmpty(doc.LabelsTaken)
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

var errAppRecoverFile = machine.Usage("the file of --key and its public file, which is the file with .pub added, are not a recovery key file that tilism reads, 1 key line beside an encrypted key. Run tilism help init for the forms")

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
	if err != nil || pub.Type() != ssh.KeyAlgoECDSA256 {
		return appRecoverFiles{}, machine.Usage("the file of --pub does not hold 1 ecdsa-sha2-nistp256 public key line, which is the key of an app's signer")
	}
	recovery, err := keys.ReadRecoveryFile(in.RecoverKey)
	switch {
	case recovery.Kind == signer.KindSK:
		return appRecoverFiles{}, errAppRecoverSKKey
	case err != nil:
		return appRecoverFiles{}, errAppRecoverFile
	}
	return appRecoverFiles{pub: pub, recovery: recovery}, nil
}
