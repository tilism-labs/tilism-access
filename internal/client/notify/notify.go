// Package notify is `tilism notifications register` and `unregister`, which tell the coordination service this device's APNs
// token, or that it holds none. It writes the newest `ts` it sent before each call, because the service answers a repeated
// `ts` with success while it changes nothing.
package notify

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	// jsonVersion is the `v` of the JSON document. A change to a key, a type or a meaning of it is the next version.
	jsonVersion   = 1
	recordVersion = 1
	recordCap     = 256

	unusableRecord = "the record of the notification calls that this device sent can't be used, so nothing was sent, because a repeated ts would be answered with success while it changed nothing"
)

// environments is the 1 table of the words that --environment takes and the environment each names. The app's build decides
// the environment, so the command never infers it.
var environments = []struct {
	word  string
	value ownerv1.ApnsEnvironment
}{
	{"development", ownerv1.ApnsEnvironment_APNS_ENVIRONMENT_DEVELOPMENT},
	{"production", ownerv1.ApnsEnvironment_APNS_ENVIRONMENT_PRODUCTION},
}

var (
	errTokenFlag       = errors.New("--apns-token takes the device token as lower-case hex digits, 2 for each byte, and a refusal never repeats it")
	errEnvironmentFlag = errors.New("--environment takes development or production, in lower case")

	errNoHead = errors.New("this device follows no published policy, so it has no read key that the coordination service takes a registration from. Run tilism publish first")
	errStaged = errors.New("this device's read key is not in a published policy yet, and the coordination service takes a registration only from a read key of the policy. Run tilism publish first")
)

// Refusal is the coordination service's answer that it did not take the call, after the document was printed. The command exits
// 3 on it, because the run ended and nothing changed.
type Refusal struct{ line string }

func (r *Refusal) Error() string { return r.line }

type Registration struct {
	request     *ownerv1.RegisterNotificationsRequest
	environment string
}

// ParseRegistration reads --apns-token and --environment and refuses a value that is not 1 of their spellings, and the token
// must be lower-case hex. No error holds the token or any part of it.
func ParseRegistration(tokenHex, environment string) (Registration, error) {
	token, err := hex.DecodeString(tokenHex)
	if err != nil || hex.EncodeToString(token) != tokenHex {
		return Registration{}, errTokenFlag
	}
	for _, e := range environments {
		if e.word != environment {
			continue
		}
		req := &ownerv1.RegisterNotificationsRequest{ApnsToken: token, Environment: e.value, Ts: 1}
		if err := req.Validate(); err != nil {
			return Registration{}, fmt.Errorf("--apns-token: %w", err)
		}
		return Registration{request: req, environment: e.word}, nil
	}
	return Registration{}, errEnvironmentFlag
}

type Notifier struct {
	Admin keys.Admin
	JSON  bool
}

type document struct {
	V           int     `json:"v"`
	Environment *string `json:"environment"`
	HeadVersion uint64  `json:"head_version"`
	Refused     *string `json:"refused"`
}

type refusal struct{ why, line string }

// refusals are the answers that each have 1 cause. A code that is not here and not `failed_precondition` is a failure and never a
// success.
var refusals = map[connect.Code]refusal{
	connect.CodeUnimplemented: {"unimplemented", "this coordination service sends no notifications, and requests show when the app lists them"},
	connect.CodeOutOfRange:    {"out_of_range", "this device's clock is more than 30 seconds ahead of the coordination service's or more than 300 seconds behind it, so it took nothing. Set the clock right and run the command again"},
	connect.CodeAborted:       {"aborted", "another call of this device's read key came after this one, so the coordination service took nothing. If that was not you, whoever holds the key can register a token of their own: remove this device's read key from your policy"},
}

// operation is what differs between the 2 calls. environment is nil for the end of a registration, which has no environment to
// refuse.
type operation struct {
	environment *string
	done        string
	send        func(ctx context.Context, service *svc.Service, tenant string, sign coordinator.Signer, ts uint64) error
}

func (n Notifier) Register(ctx context.Context, r Registration) error {
	return n.run(ctx, operation{
		environment: &r.environment,
		done:        "Registered this device for notifications in " + r.environment + ".",
		send: func(ctx context.Context, service *svc.Service, tenant string, sign coordinator.Signer, ts uint64) error {
			r.request.Ts = ts
			_, err := coordinator.RegisterNotifications(ctx, service, tenant, sign, r.request)
			return err
		},
	})
}

func (n Notifier) Unregister(ctx context.Context) error {
	return n.run(ctx, operation{
		done: "This device's notifications registration has ended.",
		send: func(ctx context.Context, service *svc.Service, tenant string, sign coordinator.Signer, ts uint64) error {
			_, err := coordinator.UnregisterNotifications(ctx, service, tenant, sign, &ownerv1.UnregisterNotificationsRequest{Ts: ts})
			return err
		},
	})
}

// run holds the owner lock so that no 2nd tilism process of this device takes a `ts` between the record's read and its write.
// The state is refused before any key opens, so a staged read key never makes an admin key sign a call that the service always
// refuses, and the read key opens before the record is written.
func (n Notifier) run(ctx context.Context, op operation) error {
	return n.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		switch {
		case !s.Published || s.Head == nil:
			return errNoHead
		case s.ReadKeyStaged:
			return errStaged
		}
		service, err := s.Service()
		if err != nil {
			return err
		}
		key, err := n.Admin.OpenReadKey(ctx, paths.Owner, *s)
		if err != nil {
			return err
		}
		res, err := n.reserve(filepath.Join(paths.Owner, localstate.NotificationsFile))
		if err != nil {
			return err
		}
		sent := op.send(ctx, service, s.Tenant, key.Call, res.ts)
		if !counted(sent) {
			if err := res.restore(); err != nil {
				return fmt.Errorf("the coordination service did not count the call, and this device's record of its last ts could not be put back, so its next call may be held out until the clock passes it: %w", err)
			}
		}
		return n.answer(document{V: jsonVersion, Environment: op.environment, HeadVersion: s.Head.Version}, op, sent)
	})
}

// counted reports whether a call answered with err counts as the device's last when it picks its next `ts`: every call but one
// that steps 1 to 5 refused. Keeping a refused call's `ts` would hold out a device whose fast clock was corrected, and a
// client-made invalid_argument after an undecodable 200 answer counts like a lost answer.
func counted(err error) bool {
	var e *connect.Error
	if err == nil || !errors.As(err, &e) || !e.IsRemote() {
		return true
	}
	return !slices.Contains(storedNothing, e.Code())
}

var storedNothing = []connect.Code{connect.CodeUnauthenticated, connect.CodeUnimplemented, connect.CodeInvalidArgument, connect.CodeOutOfRange, connect.CodeFailedPrecondition}

// answer ends the command for the service's answer err to the call. A code that it doesn't name is a failure and never a
// success.
func (n Notifier) answer(doc document, op operation, err error) error {
	if err == nil {
		return n.print(doc, op.done)
	}
	code := connect.CodeOf(err)
	r, ok := refusals[code]
	if code == connect.CodeFailedPrecondition && op.environment != nil {
		r, ok = refusal{"failed_precondition", "the coordination service sends no notifications in " + *op.environment + ", so it took no registration. This build of the app is for the other environment"}, true
	}
	switch {
	case ok:
		return n.refused(doc, r)
	case code == connect.CodeUnauthenticated:
		return coordinator.RefusedToken("the notifications call", "Nothing was changed, and the command can run again", err)
	}
	return fmt.Errorf("the coordination service did not take the notifications call: %w", err)
}

func (n Notifier) refused(doc document, r refusal) error {
	doc.Refused = &r.why
	if n.JSON {
		if err := jsondoc.Write(n.Admin.Out, doc); err != nil {
			return err
		}
	}
	return &Refusal{r.line}
}

func (n Notifier) print(doc document, done string) error {
	if n.JSON {
		return jsondoc.Write(n.Admin.Out, doc)
	}
	_, err := fmt.Fprintln(n.Admin.Out, done)
	return err
}

type record struct {
	Version int    `json:"version"`
	LastTS  uint64 `json:"last_ts"`
}

type reservation struct {
	path       string
	ts         uint64
	previously uint64
}

// reserve picks a `ts` above every one this device sent and records it at path before the call, so a crash or a lost answer
// leaves the record at or above anything the service applied. A record that can't be read is an error, because treating it as
// missing could reuse a `ts`.
func (n Notifier) reserve(path string) (reservation, error) {
	last, err := readLast(path)
	if err != nil {
		return reservation{}, fmt.Errorf("%s: %w", unusableRecord, err)
	}
	now := n.Admin.Now().Unix()
	ts := last + 1
	if now > 0 && uint64(now) > ts {
		ts = uint64(now)
	}
	if err := ownerv1.CheckTime("ts", ts); err != nil {
		return reservation{}, fmt.Errorf("%s: %w", unusableRecord, err)
	}
	res := reservation{path: path, ts: ts, previously: last}
	return res, writeRecord(path, ts)
}

func (r reservation) restore() error {
	if r.previously != 0 {
		return writeRecord(r.path, r.previously)
	}
	if err := os.Remove(r.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func writeRecord(path string, ts uint64) error {
	raw, err := json.Marshal(record{Version: recordVersion, LastTS: ts})
	if err != nil {
		return err
	}
	return localstate.WriteFile(path, append(raw, '\n'))
}

func readLast(path string) (uint64, error) {
	raw, err := localstate.ReadFile(path, recordCap)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var r record
	if err := localstate.DecodeJSON(raw, &r); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	if r.Version != recordVersion {
		return 0, fmt.Errorf("%s has version %d, and this Tilism Access reads version %d", path, r.Version, recordVersion)
	}
	if err := ownerv1.CheckTime("last_ts", r.LastTS); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	return r.LastTS, nil
}
