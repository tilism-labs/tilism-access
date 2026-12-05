package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/console"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/loopback"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/client/recovery"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

// consoleEntry is not InCall, because it opens the system's browser and listens on 127.0.0.1 for it, which a call into the
// app's process doesn't do.
func consoleEntry() Entry {
	return Entry{Name: "console", Sets: Owner, Summary: "sign 1 browser in to your account's Console",
		Flags: []Flag{{Name: "path", Kind: String, Value: "PATH",
			Help: "the Console page that the browser opens once it is signed in, such as /servers, and / when it is not given"}},
		Output:  "console --json (cmd/tilism/JSON.md)",
		Example: "tilism console --path /servers", Handler: consoleHandler}
}

// consoleSignals end a run as the end of its stdin does: SIGTERM, which the app sends, and the terminal's Ctrl-C.
var consoleSignals = []os.Signal{syscall.SIGTERM, os.Interrupt}

type consoleRun func(ctx context.Context, path string, p console.Prompter) (console.Result, error)

// consoleHandler's other output to the owner goes to stderr, so that stdout holds only the form's own.
func consoleHandler(ctx context.Context, c *Call) error {
	a := c.adminFor()
	a.Out = c.Stderr
	return consoleOver(console.Owner{Admin: a, Open: loopback.OpenBrowser}.Run)(ctx, c)
}

// consoleOver holds the path to its grammar as a usage error before anything is read or opened, and SIGTERM and Ctrl-C end the
// run as a closed stdin does.
func consoleOver(run consoleRun) Handler {
	return func(ctx context.Context, c *Call) error {
		if len(c.Args) > 0 {
			return &ExitError{ExitUsage, errors.New("console takes no arguments. Run tilism help console for its form")}
		}
		path := console.DefaultPath
		if c.Has("path") {
			path = c.Values("path")[0]
		}
		if err := console.CheckPath(path); err != nil {
			return &ExitError{ExitUsage, err}
		}
		ctx, stop := signal.NotifyContext(ctx, consoleSignals...)
		defer stop()
		if c.Has("json") {
			return consoleJSON(ctx, c, run, path)
		}
		res, err := run(ctx, path, console.NewWords(console.TypedAnswers(c.Stdin), c.Stderr))
		if err != nil {
			return err
		}
		console.Report(c.Stdout, res)
		return nil
	}
}

// consoleJSON is the `--json` form: JSON Lines on stdout, answers on stdin, and the end of stdin as a cancel. Exit 0 is `done`
// and exit 1 is `stop`, whose `tilism:` line says why. A busy lock or a locked read key met before the first line prints
// no line and exits 75 or 77, and met after one it is a `stop`, at exit 1.
func consoleJSON(ctx context.Context, c *Call, run consoleRun, path string) error {
	ctx, answers, cancel := console.StreamAnswers(ctx, c.Stdin)
	defer cancel()
	lines := console.NewLines(answers, c.Stdout, time.Now)
	res, err := run(ctx, path, lines)
	if code := exitCode(err, false); err != nil && !lines.Printed() && (code == ExitBusy || code == ExitLocked) {
		return err
	}
	if err = errors.Join(err, lines.End(res, err)); err != nil {
		// A new error with the same words, so that no busy lock or locked key in err's chain makes the exit 75 or 77.
		return &ExitError{ExitFailed, errors.New(err.Error())}
	}
	return nil
}

// consoleMoveEntry is InCall, because the app runs its --json form in a call. `resolve` prefers 2 words, so `tilism console`
// keeps taking no argument.
func consoleMoveEntry() Entry {
	return inCall(Entry{Name: "console move", Sets: Owner, Args: "URL",
		Summary: "move your account's Console to URL, which needs your recovery key's signature",
		Flags: []Flag{
			{Name: "recovery", Kind: String, Value: "LABEL", Help: "the recovery key of your policy that signs the move, and the first one that this device has the file of when it is not given"},
			{Name: "recovery-key", Kind: String, Value: "FILE", Help: "the recovery key file that signs the move, as tilism init --recover --key takes one"},
			recoveryPassphraseFileFlag("the app"),
			{Name: "confirm-move", Kind: String, Value: "HASH", Help: "with --json, the owner's yes to the keys that the recovery key's signature keeps, by the hash that the run before printed"},
		},
		Output:  "console move --json (cmd/tilism/JSON.md)",
		Example: "tilism console move https://console.example.com", Handler: consoleMoveHandler})
}

type consoleMoveRun func(ctx context.Context, a publish.ConsoleMoveArgs) (publish.ConsoleMoved, error)

// consoleMoveHandler, in the --json form, sends the owner's sentences to stderr, so that stdout holds only the document.
func consoleMoveHandler(ctx context.Context, c *Call) error {
	return consoleMoveOver(func(ctx context.Context, a publish.ConsoleMoveArgs) (publish.ConsoleMoved, error) {
		admin := c.adminFor()
		if a.JSON {
			admin.Out = c.Stderr
		}
		return publish.Publisher{Admin: admin, Life: publish.DefaultLife}.PublishConsoleMove(ctx, a)
	})(ctx, c)
}

// consoleMoveOver is an adapter: [publish.Publisher.PublishConsoleMove] decides everything, and this refuses a bad
// command line as a usage error before anything is opened.
func consoleMoveOver(run consoleMoveRun) Handler {
	return func(ctx context.Context, c *Call) error {
		inCall := signer.InProcess(ctx)
		// The passphrase's file is removed first, so that no refusal leaves it on disk.
		key, err := c.consoleMoveRecoveryKey(inCall)
		if err != nil {
			return &ExitError{ExitUsage, err}
		}
		defer key.Clear()
		a, err := c.consoleMoveArgs(inCall)
		if err != nil {
			return &ExitError{ExitUsage, err}
		}
		a.Recovery.Call = key
		moved, err := run(ctx, a)
		if a.JSON {
			return endConsoleMove(c.Stdout, a.URL, moved, err)
		}
		switch {
		case errors.Is(err, publish.ErrConsoleUnchanged):
			say(c.Stdout, "Your published policy already names the Console %s, so nothing was signed.\n", a.URL)
			return nil
		case err != nil:
			return err
		case moved.Published != nil:
			say(c.Stdout, "Published version %d, which moves your Console to %s. Each of your devices asks you to confirm the new Console the next time it signs a browser in.\n", moved.Published.Version, a.URL)
		}
		return nil
	}
}

// consoleMoveArgs checks the flags of c: 1 URL that is a console_url, each flag at most once, --confirm-move only with
// --json and as a policy hash, and in a call only the --json form.
func (c *Call) consoleMoveArgs(inCall bool) (publish.ConsoleMoveArgs, error) {
	a := publish.ConsoleMoveArgs{JSON: c.Has("json")}
	if len(c.Args) != 1 {
		return a, errors.New("console move takes 1 URL, the new Console's https origin. Run tilism help console move for its form")
	}
	a.URL = c.Args[0]
	if err := publish.CheckConsoleMoveURL(a.URL); err != nil {
		return a, err
	}
	// A repeated --recovery-passphrase-file is refused where its every PATH is taken.
	for _, name := range []string{"recovery", publishRecoveryFlags[0], "confirm-move"} {
		if c.Repeated(name) {
			return a, fmt.Errorf("--%s comes at most once", name)
		}
	}
	if given := c.Values("recovery"); len(given) > 0 {
		a.Recovery.Label = given[0]
	}
	if given := c.Values(publishRecoveryFlags[0]); len(given) > 0 && !inCall {
		a.Recovery.File = given[0]
	}
	if given := c.Values("confirm-move"); len(given) > 0 {
		a.ConfirmMove = given[0]
	}
	switch {
	case inCall && !a.JSON:
		return a, errors.New("a call into the app runs only console move --json, because the form with no --json asks its questions at a terminal")
	// The pair comes together in a call, so --recovery-key stands for both.
	case inCall && !c.Has(publishRecoveryFlags[0]):
		return a, errors.New("in a call from the app, console move --json takes --recovery-key FILE and --recovery-passphrase-file PATH, because a recovery key file that this device records would ask its passphrase inside the app")
	case c.Has("confirm-move") && !a.JSON:
		return a, errors.New("--confirm-move is a flag of console move --json. Run tilism help console move for its forms")
	case c.Has("confirm-move") && !names.ValidPreviousHash(a.ConfirmMove):
		return a, errors.New("--confirm-move takes the hash that the confirm-move stop printed, which is sha256: and 64 lower-case hexadecimal digits")
	}
	return a, nil
}

// consoleMoveRecoveryKey is the recovery key file and passphrase that a call passes, and the zero key outside a call,
// where a key file asks its own passphrase, so --recovery-passphrase-file there is refused.
func (c *Call) consoleMoveRecoveryKey(inCall bool) (keys.CallRecoveryKey, error) {
	switch {
	case inCall:
		return c.callRecoveryKey()
	case c.Has(publishRecoveryFlags[1]):
		return keys.CallRecoveryKey{}, errors.New("--recovery-passphrase-file comes only in a call from the app, and outside one the recovery key file asks its passphrase. Run tilism help console move for its forms")
	}
	return keys.CallRecoveryKey{}, nil
}

const consoleMoveVersion = 1

// consoleMoveDoc is the document of `console move --json`. Every key is always present, and `keeps` is `[]` and never null.
type consoleMoveDoc struct {
	V            int              `json:"v"`
	From         *string          `json:"from"`
	To           string           `json:"to"`
	Policy       *statusPolicy    `json:"policy"`
	ConfirmMove  *string          `json:"confirm_move"`
	Keeps        []consoleMoveKey `json:"keeps"`
	ChainReached *uint64          `json:"chain_reached"`
	Stop         *string          `json:"stop"`
}

// consoleMoveKey is 1 key that the recovery key's signature keeps: its role in the policy, its name there (null for a
// break-glass key), and its SHA256 fingerprint.
type consoleMoveKey struct {
	Role        string  `json:"role"`
	Name        *string `json:"name"`
	Fingerprint string  `json:"fingerprint"`
}

// endConsoleMove prints the document of a --json run that ended with moved and err, and returns its exit: 0 for a move that
// the coordination service holds or a console that the head already names, and 1 for a stop. A busy lock and a locked read
// key print nothing and keep their own exits, 75 and 77.
func endConsoleMove(out io.Writer, to string, moved publish.ConsoleMoved, err error) error {
	if publish.LockedOut(err) {
		return err
	}
	if errors.Is(err, publish.ErrConsoleUnchanged) {
		err = nil
	}
	doc := consoleMoveDoc{V: consoleMoveVersion, To: to, Keeps: []consoleMoveKey{}}
	if moved.From != "" {
		doc.From = &moved.From
	}
	if moved.Published != nil {
		doc.Policy = &statusPolicy{Version: moved.Published.Version, Hash: moved.Published.Hash}
	}
	var stop publish.ConfirmMoveStop
	if errors.As(err, &stop) {
		doc.ConfirmMove = &stop.Hash
		for _, k := range stop.Keys {
			doc.Keeps = append(doc.Keeps, keptKeyOf(k))
		}
		if stop.ChainReached != 0 {
			doc.ChainReached = &stop.ChainReached
		}
	}
	if err != nil {
		id := publish.ConsoleMoveStopID(err)
		doc.Stop = &id
	}
	if werr := jsondoc.Write(out, doc); werr != nil {
		return errors.Join(err, werr)
	}
	if err != nil {
		// A new error with the same words, so that the exit is the stop's 1 whatever err wraps.
		return &ExitError{ExitFailed, errors.New(err.Error())}
	}
	return nil
}

// keptKeyOf is k as `keeps` lists it. A line that is no key has no fingerprint, which no key of a verified policy lacks.
func keptKeyOf(k recovery.Key) consoleMoveKey {
	out := consoleMoveKey{Role: string(k.Kind)}
	if k.Kind != recovery.BreakGlass {
		out.Name = &k.Name
	}
	if pub, err := names.KeyLine(k.Line); err == nil {
		out.Fingerprint = ssh.FingerprintSHA256(pub)
	}
	return out
}
