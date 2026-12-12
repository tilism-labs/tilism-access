package cmdtab

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tlmaccess/internal/client/jsondoc"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
)

// signinBlockVersion is the `v` of the 3 documents of the sign-in block commands. A change to a key, a type or a meaning of any
// of them is the next version.
const signinBlockVersion = 1

// signinBlockEntry is InCall because the apps run it from the owner's "I didn't do this" on a sign-in row, and it has no stdin
// to read.
func signinBlockEntry() Entry {
	return Entry{Name: "signin block", Sets: Owner, Summary: "block the sign-in identity that a session row names, which is \"I didn't do this\" for a sign-in that made no join request, which an app runs",
		Flags:   []Flag{{Name: "method", Kind: String, Value: "ID", Help: "the method_id that the sign-in's row shows, 32 lower-case hexadecimal digits"}},
		Output:  "signin block --json (cmd/tlmaccess/JSON.md)",
		Example: "tlmaccess signin block --method 4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a --json", InCall: true, Handler: signinBlockHandler}
}

// signinBlocksEntry is InCall because the iPhone app lists the account's blocks from a call, and it has no stdin to read.
func signinBlocksEntry() Entry {
	return Entry{Name: "signin blocks", Sets: Owner, Summary: "list the sign-in identities that are blocked from your account, which an app reads",
		Output:  "signin blocks --json (cmd/tlmaccess/JSON.md)",
		Example: "tlmaccess signin blocks --json", InCall: true, Handler: signinBlocksHandler}
}

// signinUnblockEntry is InCall because the iPhone app lifts a block from a call, where the callback's admin key signs the
// call token, and it has no stdin to read.
func signinUnblockEntry() Entry {
	return Entry{Name: "signin unblock", Sets: Owner, Args: "BLOCK_ID", Summary: "let a blocked sign-in identity sign in to your account again, which asks for your admin key's touch",
		Output:  "signin unblock --json (cmd/tlmaccess/JSON.md)",
		Example: "tlmaccess signin unblock 3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c --json", InCall: true, Handler: signinUnblockHandler}
}

// joinBlockDoc is 1 block of a document. identity is the coordination service's word, with the keys of `device pending`'s
// identity.
type joinBlockDoc struct {
	BlockID   string             `json:"block_id"`
	Identity  pendingIdentityDoc `json:"identity"`
	BlockedAt string             `json:"blocked_at"`
}

func newJoinBlockDoc(b publish.JoinBlock) joinBlockDoc {
	return joinBlockDoc{BlockID: b.BlockID, Identity: newPendingIdentityDoc(b.Identity), BlockedAt: jsondoc.Time(b.BlockedAt)}
}

type signinBlockDoc struct {
	V     int          `json:"v"`
	Block joinBlockDoc `json:"block"`
}

// signinBlocksDoc lists every block, newest first, and is [] when there is none.
type signinBlocksDoc struct {
	V      int            `json:"v"`
	Blocks []joinBlockDoc `json:"blocks"`
}

// signinUnblockDoc is printed only for a lift that the service took.
type signinUnblockDoc struct {
	V       int    `json:"v"`
	BlockID string `json:"block_id"`
}

func signinBlockHandler(ctx context.Context, c *Call) error {
	return signinBlockWith(ctx, c, publish.Publisher{Admin: c.adminFor()}.BlockMethod)
}

// signinBlockWith holds the flags to their rules before anything is read, and prints the document in 1 write after the call,
// so that an error leaves stdout empty.
func signinBlockWith(ctx context.Context, c *Call, block func(context.Context, string) (publish.JoinBlock, error)) error {
	if err := c.signinBlockForm("signin block", "no arguments", 0); err != nil {
		return err
	}
	if c.Repeated("method") || len(c.Values("method")) != 1 {
		return &ExitError{ExitUsage, errors.New("signin block takes --method ID once, the method_id that a sign-in's row shows. Run tlmaccess help signin block for its form")}
	}
	got, err := block(ctx, c.Values("method")[0])
	if err != nil {
		return blockExit(err)
	}
	return jsondoc.Write(c.Stdout, signinBlockDoc{V: signinBlockVersion, Block: newJoinBlockDoc(got)})
}

func signinBlocksHandler(ctx context.Context, c *Call) error {
	return signinBlocksWith(ctx, c, publish.Publisher{Admin: c.adminFor()}.ListJoinBlocks)
}

func signinBlocksWith(ctx context.Context, c *Call, list func(context.Context) ([]publish.JoinBlock, error)) error {
	if err := c.signinBlockForm("signin blocks", "no arguments", 0); err != nil {
		return err
	}
	listed, err := list(ctx)
	if err != nil {
		return err
	}
	doc := signinBlocksDoc{V: signinBlockVersion, Blocks: []joinBlockDoc{}}
	for _, b := range listed {
		doc.Blocks = append(doc.Blocks, newJoinBlockDoc(b))
	}
	return jsondoc.Write(c.Stdout, doc)
}

func signinUnblockHandler(ctx context.Context, c *Call) error {
	return signinUnblockWith(ctx, c, publish.Publisher{Admin: c.adminFor()}.LiftBlock)
}

// signinUnblockWith returns the error of a lift that the service refused and prints no document, so that no reader takes a
// refused lift for a lifted block.
func signinUnblockWith(ctx context.Context, c *Call, lift func(context.Context, string) error) error {
	if err := c.signinBlockForm("signin unblock", "1 argument, the block_id of a block that signin blocks listed", 1); err != nil {
		return err
	}
	if err := lift(ctx, c.Args[0]); err != nil {
		return blockExit(err)
	}
	return jsondoc.Write(c.Stdout, signinUnblockDoc{V: signinBlockVersion, BlockID: c.Args[0]})
}

// signinBlockForm holds a sign-in block command to exactly n positionals and --json, because these commands have no
// terminal form. Both are exit 2 before anything is read.
func (c *Call) signinBlockForm(command, takes string, n int) error {
	switch {
	case len(c.Args) != n:
		return &ExitError{ExitUsage, fmt.Errorf("%s takes %s. Run tlmaccess help %[1]s for its form", command, takes)}
	case !c.Has("json"):
		return &ExitError{ExitUsage, fmt.Errorf("%s is the app's form, so it takes --json. Run tlmaccess help %[1]s for its form", command)}
	}
	return nil
}

// blockExit is exit 2 for a value that the command refuses before it reads any state, and every other error keeps its own exit
// ([exitCode]).
func blockExit(err error) error {
	if usage := (*publish.UsageError)(nil); errors.As(err, &usage) {
		return &ExitError{ExitUsage, err}
	}
	return err
}
