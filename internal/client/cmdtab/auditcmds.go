package cmdtab

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tlmaccess/internal/client/audit"
	"github.com/tilism-labs/tlmaccess/internal/client/jsondoc"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
)

// The handlers of `tlmaccess audit`, `audit dismiss` and `audit restart` run under [keys.Admin.LockedState], so a busy lock is
// exit 75 and a locked read key is exit 77 with nothing on stdout.

var errAuditNoPolicy = errors.New("this device follows no published policy, so it has no log to check. Run tlmaccess publish first")

type auditDevice struct {
	// locked runs fn under the mode lock and then the owner lock.
	locked func(fn func(paths localstate.Paths, s *keys.State) error) error
	// env is the environment of a run for the owner state s. It opens the read key, which is the 1 thing here that can be
	// [keys.ErrReadKeyLocked].
	env func(ctx context.Context, paths localstate.Paths, s *keys.State, store *audit.Store) (audit.Env, error)
}

func auditDeviceOf(c *Call) auditDevice {
	admin := c.adminFor()
	return auditDevice{
		locked: admin.LockedState,
		env: func(ctx context.Context, paths localstate.Paths, s *keys.State, store *audit.Store) (audit.Env, error) {
			if !s.Published || s.Head == nil {
				return audit.Env{}, errAuditNoPolicy
			}
			service, err := s.Service()
			if err != nil {
				return audit.Env{}, err
			}
			key, err := admin.OpenReadKey(ctx, paths.Owner, *s)
			if err != nil {
				return audit.Env{}, err
			}
			publisher := publish.Publisher{Admin: admin, Life: publish.DefaultLife}
			verifier, err := publisher.OpenVerifier(ctx, paths)
			if err != nil {
				return audit.Env{}, err
			}
			policy := audit.OwnerPolicy{Publisher: publisher, Paths: paths, Service: service, State: s, Read: key.Read}
			hostKeys, err := audit.NewOwnerHostKeys(paths, s)
			if err != nil {
				return audit.Env{}, err
			}
			return audit.Env{
				Service: service, Tenant: s.Tenant, Read: key.Read, Verifier: verifier, Policy: policy, Archive: policy.Archive(),
				HostKeys: hostKeys, Now: admin.Now, Store: store,
			}, nil
		},
	}
}

func auditHandler(ctx context.Context, c *Call) error { return runAudit(ctx, c, auditDeviceOf(c)) }

func auditDismissHandler(_ context.Context, c *Call) error {
	return runAuditDismiss(c, auditDeviceOf(c))
}

func auditRestartHandler(ctx context.Context, c *Call) error {
	return runAuditRestart(ctx, c, auditDeviceOf(c))
}

func auditUsage(format string, a ...any) error {
	return &ExitError{ExitUsage, fmt.Errorf(format, a...)}
}

// runAudit treats an alarm, a standing refusal and a run that ended early as no failure. It fails, with nothing on stdout, when
// the run could not start or its state could not be read, because a document of a run that did not happen would read as a clean
// one.
func runAudit(ctx context.Context, c *Call, dev auditDevice) error {
	if len(c.Args) > 0 {
		return auditUsage("audit takes no arguments. Run tlmaccess help audit for its form")
	}
	return dev.locked(func(paths localstate.Paths, s *keys.State) error {
		store, state, err := audit.Open(paths.Owner)
		if err != nil {
			return err
		}
		env, err := dev.env(ctx, paths, s, store)
		if err != nil {
			return err
		}
		after, res, runErr := audit.Run(ctx, env, state)
		if runErr != nil && !runEndedEarly(runErr) {
			return fmt.Errorf("no check completed: %w", runErr)
		}
		doc, err := newAuditDoc(auditRead{
			State: after, Result: res, Ended: runErr, Now: env.Now(),
		})
		if err != nil {
			return err
		}
		if c.Has("json") {
			return jsondoc.Write(c.Stdout, doc)
		}
		writeAuditWords(c.Stdout, doc)
		return nil
	})
}

// runEndedEarly is whether err is a failure of the run that is no verdict on the log, such as a coordinator that did not answer or
// a head that failed its check twice. Any other error is of this device, and the run did not happen.
func runEndedEarly(err error) bool {
	var wire *connect.Error
	return errors.Is(err, audit.ErrHeadFailed) || errors.Is(err, audit.ErrClockAhead) || errors.Is(err, audit.ErrNotServed) ||
		errors.Is(err, audit.ErrHostRead) || errors.As(err, &wire)
}

// runAuditDismiss removes the group that its ID names, which needs no network and no key. An ID of another spelling is a usage
// error before the state is read, and an ID that no group has is a failure that changes nothing.
func runAuditDismiss(c *Call, dev auditDevice) error {
	if len(c.Args) != 1 || !audit.ValidGroupID(c.Args[0]) {
		return auditUsage("audit dismiss takes 1 ID, a- and 32 lower-case hex digits, which tlmaccess audit lists. Run tlmaccess help audit dismiss for its form")
	}
	id := c.Args[0]
	return dev.locked(func(paths localstate.Paths, _ *keys.State) error {
		store, state, err := audit.Open(paths.Owner)
		if err != nil {
			return err
		}
		if err := state.Open.Dismiss(id); err != nil {
			return err
		}
		if err := store.Save(state); err != nil {
			return err
		}
		say(c.Stdout, "Dismissed %s.\n", id)
		return nil
	})
}

// runAuditRestart is the restart of the chain check, offered only while a refusal stands. A restart that ends early or
// refuses again is a failure that drops no head.
func runAuditRestart(ctx context.Context, c *Call, dev auditDevice) error {
	if len(c.Args) > 0 {
		return auditUsage("audit restart takes no arguments. Run tlmaccess help audit restart for its form")
	}
	return dev.locked(func(paths localstate.Paths, s *keys.State) error {
		store, state, err := audit.Open(paths.Owner)
		if err != nil {
			return err
		}
		if !state.RefusalStands {
			return errors.New("no refusal stands, so there is nothing to restart. Run tlmaccess audit to see what the check holds")
		}
		env, err := dev.env(ctx, paths, s, store)
		if err != nil {
			return err
		}
		_, res, err := audit.Restart(ctx, env, state)
		if err == nil && res.Outcome == audit.Refused {
			err = res.Refusal
		}
		if err != nil {
			return fmt.Errorf("the restart ended before it stored anything, and the held head is kept: %w", err)
		}
		say(c.Stdout, "Restarted the check. Run tlmaccess audit to see what it found.\n")
		return nil
	})
}
