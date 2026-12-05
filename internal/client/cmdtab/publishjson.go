package cmdtab

import (
	"context"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

// publishVersion is the `v` of `publish --json`. A change to a key, a type or a meaning of it is the next version.
const publishVersion = 1

// publishDoc is the document that `publish --json` prints. Every key is always present and every list is `[]` and never null.
type publishDoc struct {
	V          int             `json:"v"`
	Changes    []publishChange `json:"changes"`
	Policy     *statusPolicy   `json:"policy"`
	PostedTo   []string        `json:"posted_to"`
	Refused    []string        `json:"refused"`
	WaitingFor []string        `json:"waiting_for"`
}

type publishChange struct {
	ChangeID  string  `json:"change_id"`
	Kind      string  `json:"kind"`
	Label     *string `json:"label"`
	Threshold *uint64 `json:"threshold"`
}

func newPublishDoc(r publish.AppResult) publishDoc {
	doc := publishDoc{V: publishVersion, Changes: make([]publishChange, 0, len(r.Changes)), PostedTo: nonNil(r.PostedTo), Refused: nonNil(r.Refused), WaitingFor: []string{}}
	for _, c := range r.Changes {
		doc.Changes = append(doc.Changes, newPublishChange(c))
	}
	if r.Policy != nil {
		doc.Policy = &statusPolicy{Version: r.Policy.Version, Hash: r.Policy.Hash}
	}
	if r.Waiting != "" {
		doc.WaitingFor = []string{r.Waiting}
	}
	return doc
}

func newPublishChange(c keys.StagedChange) publishChange {
	out := publishChange{ChangeID: c.ID, Kind: c.Kind}
	if c.Label != "" {
		out.Label = &c.Label
	}
	if c.Threshold != 0 {
		out.Threshold = &c.Threshold
	}
	return out
}

func nonNil[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

// publishJSON refuses the flags that its form can't take as a usage error before it opens anything, and prints the document in 1
// write after the run has finished, so that an error leaves stdout empty. A run that ends at a wait that the app answers is exit
// 3.
func publishJSON(ctx context.Context, c *Call) error {
	// The passphrase's file is removed first, so that no refusal leaves it on disk.
	key, err := c.callRecoveryKey()
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	defer key.Clear()
	return publishJSONWith(ctx, c, func(ctx context.Context, change string) (publish.AppResult, error) {
		p := c.appPublisher()
		p.RecoveryKey = key
		return p.PublishApp(ctx, change)
	})
}

var publishRecoveryFlags = [2]string{"recovery-key", "recovery-passphrase-file"}

// recoveryPassphraseFileFlag keeps each PATH of a repeat, so that [Call.callRecoveryKey] removes every one before it refuses
// the repeat.
func recoveryPassphraseFileFlag(app string) Flag {
	return Flag{Name: publishRecoveryFlags[1], Kind: String, Value: "PATH", KeepEvery: true,
		Help: "in a call from " + app + ", the private file that holds the passphrase of --recovery-key, which the run removes"}
}

// callRecoveryKey takes the phone's recovery key with [keys.TakeCallRecoveryKey], which reads and removes the passphrase's
// file. Every PATH is taken before either flag is held to its rules, and the flag keeps each PATH of a repeat
// ([Flag.KeepEvery]), so that no refusal leaves a passphrase on disk. The caller clears it.
func (c *Call) callRecoveryKey() (keys.CallRecoveryKey, error) {
	files, passFiles := c.Values(publishRecoveryFlags[0]), c.Values(publishRecoveryFlags[1])
	if len(files) == 0 && len(passFiles) == 0 {
		return keys.CallRecoveryKey{}, nil
	}
	var file string
	if len(files) > 0 {
		file = files[0]
	}
	key, err := keys.TakeCallRecoveryKey(file, passFiles...)
	if err != nil {
		return keys.CallRecoveryKey{}, err
	}
	for _, name := range publishRecoveryFlags {
		if _, err := c.absolutePath(name); err != nil {
			key.Clear()
			return keys.CallRecoveryKey{}, err
		}
	}
	return key, nil
}

// appPublisher is the publisher of `publish --json`, whose `--republish` is the one flag that makes it renew the head.
func (c *Call) appPublisher() publish.Publisher {
	return publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife, Republish: c.Has("republish")}
}

func publishJSONWith(ctx context.Context, c *Call, run func(ctx context.Context, change string) (publish.AppResult, error)) error {
	change, err := c.publishJSONFlags()
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	res, err := run(ctx, change)
	switch {
	case errors.Is(err, publish.ErrRemovalHold):
		// The hold ends the run before it lists what is staged or posted, so the document is that of a run that published
		// nothing.
		res = publish.AppResult{Waiting: publish.WaitRemoval}
	case err != nil:
		return err
	}
	if err := jsondoc.Write(c.Stdout, newPublishDoc(res)); err != nil {
		return err
	}
	if res.Waiting != "" {
		return &ExitError{Code: ExitLook}
	}
	return nil
}

// publishJSONFlags takes `--change` at most once, never `--policy-life` or `--drop-refused-records`, which are the terminal's,
// and never `--republish` beside `--change`, because a renewal publishes no staged change. It returns the ID, or "" for a Force
// publish and for a renewal.
func (c *Call) publishJSONFlags() (string, error) {
	switch {
	case c.Has("policy-life"):
		return "", errors.New("--policy-life is the terminal's, so publish --json takes none")
	case c.Has("drop-refused-records"):
		return "", errors.New("--drop-refused-records asks you to confirm, which needs a terminal, so publish --json takes none")
	case c.Has("republish") && c.Has("change"):
		return "", errors.New("--republish renews the head and publishes no staged change, so it takes no --change")
	case c.Repeated("change"):
		return "", errors.New("--change comes at most once")
	}
	if !c.Has("change") {
		return "", nil
	}
	// An empty ID is no ID, and it must not fall through to the Force publish of every staged change.
	if given := c.Values("change"); len(given) > 0 && given[0] != "" {
		return given[0], nil
	}
	return "", errors.New("--change takes the ID of a staged change, and an empty one names none")
}
