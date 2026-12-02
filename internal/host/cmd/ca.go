//go:build unix

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// The CA runs exactly while the applied grants document names this server's pair's ca_pub as its routine_ca. Keys are unique
// to a server, so a document that names the pair names this server.

// A failed keygen is retried after caRetryFirst, each later wait twice the one before and never more than caRetryMost, so a
// failing TPM is not asked every minute and a mended one is asked again within a day.
const (
	caRetryFirst = time.Hour
	caRetryMost  = 24 * time.Hour
)

func caRetryAfter(tries uint64) time.Duration {
	wait := caRetryFirst
	for i := uint64(1); i < tries && wait < caRetryMost; i++ {
		wait *= 2
	}
	return min(wait, caRetryMost)
}

// keygenFault is the fault of a keygen that failed with err. A TPM that fails, or that refuses a key that it made, is
// ca-key-tpm, and an account that tilism did not make is ca-key-account. Any other failure has no kind and is the zero
// Refusal.
func keygenFault(err error) hostreport.Refusal {
	switch {
	case errors.Is(err, errCATPM), errors.Is(err, errCAKeyLost):
		return hostreport.Refusal{Kind: hostreport.KindCAKeyTPM, Text: faultWhy(err)}
	case errors.Is(err, errCAAccount):
		return hostreport.Refusal{Kind: hostreport.KindCAKeyAccount, Text: faultWhy(err)}
	}
	return hostreport.Refusal{}
}

// startFault is the ca-start fault of a start that failed with err. A lost key's WHY is the CA's own refusal, which names the
// remedy, since no later run puts it right.
func startFault(err error) hostreport.Refusal {
	return hostreport.Refusal{Kind: hostreport.KindCAStart, Text: faultWhy(err)}
}

// exitFault is the ca-start fault of a CA that exited, with systemd's word for why its unit stopped. That word is the
// unit's Result, since its state reads activating while systemd restarts it.
func exitFault(run CARun) hostreport.Refusal {
	return hostreport.Refusal{Kind: hostreport.KindCAStart, Text: "systemd says its unit stopped with the result " + names.Plain(run.Result, 32)}
}

func faultWhy(err error) string { return names.Plain(err.Error(), hostreport.MaxRefusedText/2) }

// caRecord is what the host holds of its routine CA. A record that can't be read is told and read as none, so that a damaged
// file never stops an enrol, a join or a report.
func (h *host) caRecord(ctx context.Context) state.CAKeys {
	rec, _, err := h.store.CAKeys(ctx)
	if err != nil {
		noteDanger(h.e, "state/ca-keys.json can't be read, so this server reports no routine CA pair until a keygen writes it again: %v", err)
		return state.CAKeys{}
	}
	return rec
}

// ensureCAPair makes the server's pair when its record holds none and the keygen's backoff has passed, or at once when now is
// set. A keygen that fails is recorded with its fault and backoff and never fails the verb, because the CA is optional. The
// caller holds the state lock.
func (h *host) ensureCAPair(ctx context.Context, now bool) (state.CAKeys, error) {
	rec, err := h.dropGonePair(ctx, h.caRecord(ctx))
	if err != nil {
		return rec, err
	}
	clock := h.e.Clock()
	if rec.Pair.Held() || (!now && clock.Unix() < rec.Retry) {
		return rec, nil
	}
	pair, err := h.ca().Keygen(ctx)
	switch {
	case err == nil:
		rec = state.CAKeys{Pair: pair}
	case errors.Is(err, errNoCA):
		return state.CAKeys{}, nil
	default:
		rec.Tries++
		retry := caRetryAfter(rec.Tries)
		rec.Fault, rec.Retry = keygenFault(err), clock.Add(retry).Unix()
		noteDanger(h.e, "this server holds no routine CA key, and it tries again in %s: %v", retry, err)
	}
	return rec, h.store.SetCAKeys(ctx, rec)
}

// dropGonePair drops a record whose pair's key files are gone, so that no report names a deleted pair. A record whose
// key files can't be told apart is kept, because dropping it would make a second pair beside the first.
func (h *host) dropGonePair(ctx context.Context, rec state.CAKeys) (state.CAKeys, error) {
	if !rec.Pair.Held() {
		return rec, nil
	}
	switch there, err := h.ca().PairThere(ctx); {
	case err != nil:
		note(h.e, "this run keeps the routine CA's record, because it can't tell whether the pair's key files are there: %v", err)
		return rec, nil
	case there:
		return rec, nil
	}
	note(h.e, "the routine CA's key files are gone, so this server drops its record of the pair and makes a new one")
	return state.CAKeys{}, h.store.DropCAKeys(ctx)
}

// freshCAPair removes the server's pair with its CA and makes a new one, so a join or an enrol under another tenant never
// offers an old pair. A removal that fails stops the caller, because a keygen after it could find the old keys and offer
// them.
func (h *host) freshCAPair(ctx context.Context) (state.CAKeys, error) {
	switch err := h.ca().Uninstall(ctx); {
	case errors.Is(err, errNoCA):
		// A server whose binary went missing keeps the old pair's key files, which a later keygen would offer again.
		if there, err := h.ca().PairThere(ctx); err != nil || there {
			return state.CAKeys{}, errors.Join(errors.New("the routine CA's old key files are there and tlmaccess-ca can't remove them, so this server offers no pair"), err)
		}
		return state.CAKeys{}, h.store.DropCAKeys(ctx)
	case errors.Is(err, errCAAccount):
	case err != nil:
		return state.CAKeys{}, fmt.Errorf("the routine CA's old key pair was not removed, so this server offers none: %w", err)
	}
	if err := h.store.DropCAKeys(ctx); err != nil {
		return state.CAKeys{}, err
	}
	return h.ensureCAPair(ctx, true)
}

func (h *host) ca() CAHost {
	if h.e.CA == nil {
		return noCA{}
	}
	return h.e.CA
}

// steerCA is the routine CA's step of every run: a rolled-back host runs no CA, and an enrolled one runs its CA only while
// the applied document names its pair. A failure is told and never fails the run. The caller holds the state lock.
func (h *host) steerCA(ctx context.Context) (changed bool) {
	before, run := h.caRecord(ctx), h.caRuns(ctx)
	if err := h.steer(ctx, run); err != nil {
		noteDanger(h.e, "the routine CA was not started or stopped as the applied document says, and the next run tries again: %v", err)
	}
	after := h.caRecord(ctx)
	_, beforePub, _ := before.Pair.Lines()
	_, afterPub, _ := after.Pair.Lines()
	return beforePub != afterPub || run != h.caRuns(ctx) || before.Fault != after.Fault
}

func (h *host) steer(ctx context.Context, run caRun) error {
	switch off, err := h.store.RolledBack(ctx); {
	case err != nil:
		return err
	case off:
		return h.stopCA(ctx, run, "this server is rolled back")
	}
	if _, err := h.store.Enrolment(ctx); errors.Is(err, state.ErrNotEnrolled) {
		return nil
	} else if err != nil {
		return err
	}
	rec, err := h.ensureCAPair(ctx, false)
	if err != nil {
		return err
	}
	g, named, err := h.namedCA(ctx, rec.Pair)
	switch {
	case err != nil:
		return err
	case !named:
		if err := h.setStartFault(ctx, rec, hostreport.Refusal{}); err != nil {
			return err
		}
		return h.stopCA(ctx, run, "the applied document no longer names its key")
	case !run.known && run.Installed:
		// Only systemd did not answer, and a start would restart a CA that runs and clear the fault of one that exited.
		return errors.New("tlmaccess-ca says the CA is installed and systemd did not say whether it runs, so this run leaves it as it is")
	case !run.known && run.Active():
		// Only tlmaccess-ca did not answer, and a start would restart a CA that systemd says runs.
		return errors.New("systemd says the CA runs and tlmaccess-ca did not say whether it is installed, so this run leaves it as it is")
	case !run.known && run.State == "failed":
		noteDanger(h.e, "the routine CA has exited (its unit is %s), so this run starts it again", run.State)
		return h.startCA(ctx, rec, g, exitFault(run.CARun))
	case !run.known || !run.Installed:
		return h.startCA(ctx, rec, g, hostreport.Refusal{})
	case run.State != "" && !run.Active():
		noteDanger(h.e, "the routine CA has exited (its unit is %s), so this run starts it again", run.State)
		return h.startCA(ctx, rec, g, exitFault(run.CARun))
	case h.reseeded(ctx, rec, g):
		return h.startCA(ctx, rec, g, hostreport.Refusal{})
	}
	return h.setStartFault(ctx, rec, hostreport.Refusal{})
}

func (h *host) setStartFault(ctx context.Context, rec state.CAKeys, fault hostreport.Refusal) error {
	if !rec.Pair.Held() || rec.Fault == fault {
		return nil
	}
	rec.Fault = fault
	return h.store.SetCAKeys(ctx, rec)
}

// stopCA stops the CA and keeps its pair. It skips the stop only when both the CA and systemd say that nothing of a CA is
// in place or runs, because a CA whose state is unknown must never read as one that does not run.
func (h *host) stopCA(ctx context.Context, run caRun, why string) error {
	if run.known && !run.Installed && !run.Active() {
		return nil
	}
	if err := h.ca().Stop(ctx); err != nil {
		return fmt.Errorf("the routine CA, which may still run, did not stop: %w", err)
	}
	note(h.e, "the routine CA stopped, because %s, and its key pair is kept", why)
	return nil
}

// namedCA is the applied grants document and whether it names pair as the customer's routine CA: its routine_ca is pair's
// ca_pub, compared by wire(), and its routine_ca_operator is customer.
func (h *host) namedCA(ctx context.Context, pair hostreport.CAKeys) (bundle.Grants, bool, error) {
	if !pair.Held() {
		return bundle.Grants{}, false, nil
	}
	doc, applied, err := h.store.Applied(ctx)
	if err != nil || !applied {
		return bundle.Grants{}, false, err
	}
	g, ok := doc.Grants()
	return g, ok && g.RoutineCAOperator == names.OperatorCustomer && names.LineIsKey(g.RoutineCA, pair.Pub), nil
}

// reseeded is whether a running CA that holds no head yet must be started again because the seed of the applied document g is
// not the one it was started with. The CA takes its first head only when that head's expires is g's, so a stale seed would take
// none.
func (h *host) reseeded(ctx context.Context, rec state.CAKeys, g bundle.Grants) bool {
	if rec.Started == caSeedHash(g) {
		return false
	}
	_, held := h.caHeld(ctx)
	return !held
}

// startCA runs the CA of rec's pair with the seed of the applied document g. A start that fails records its fault, and the
// next run tries again, since a start leaves no config behind it.
func (h *host) startCA(ctx context.Context, rec state.CAKeys, g bundle.Grants, fault hostreport.Refusal) error {
	cfg, err := h.spool.ReadSyncConfig()
	if err != nil {
		return err
	}
	custody, ca, relay := rec.Pair.Lines()
	err = h.ca().Start(ctx, CAStart{
		CoordinatorURL: cfg.CoordinatorURL, CoordinatorPin: cfg.CoordinatorPin, CoordinatorRoot: cfg.CoordinatorCA, Tenant: cfg.Tenant,
		Custody: custody, CA: ca, Relay: relay, Anchor: caAnchor(g), Expires: g.Expires, Server: g.Server,
	})
	was := rec
	if err != nil {
		rec.Fault = startFault(err)
	} else {
		rec.Fault, rec.Started = fault, caSeedHash(g)
		note(h.e, "the routine CA started, because the applied document names its key")
	}
	if rec.Fault != was.Fault || rec.Started != was.Started {
		return errors.Join(err, h.store.SetCAKeys(ctx, rec))
	}
	return err
}

func caSeedHash(g bundle.Grants) string {
	raw, err := json.Marshal(struct {
		Anchor  policydoc.Anchor
		Expires int64
		Server  string
	}{caAnchor(g), g.Expires, g.Server})
	if err != nil {
		panic("cmd: a seed of strings and numbers does not marshal: " + err.Error())
	}
	return policydoc.Hash(raw)
}

// caAnchor is the admin keys and the threshold of the applied grants document g, at no version, since a grants document
// names no version of its head. The CA takes the version and the hash from the first head that it fetches.
func caAnchor(g bundle.Grants) policydoc.Anchor {
	keys := make([]string, 0, g.AdminKeys.Len())
	for _, k := range g.AdminKeys.All() {
		keys = append(keys, k)
	}
	return policydoc.Anchor{Keys: keys, Threshold: int(g.AdminThreshold)} //nolint:gosec // G115: the threshold is at most 15
}

func (h *host) caReport(ctx context.Context) report.CA {
	rec := h.caRecord(ctx)
	if !rec.Pair.Held() {
		return report.CA{Fault: rec.Fault}
	}
	line, _ := h.caHeld(ctx)
	return report.CA{Pair: rec.Pair, Signs: names.LineIsKey(line, rec.Pair.Pub), Fault: rec.Fault}
}

// caHeld is the routine_ca of the head that a running CA holds, and held false for one that holds none. A status file that
// can't be read is told and read as none, so that the run goes on.
func (h *host) caHeld(ctx context.Context) (routineCA string, held bool) {
	routineCA, held, err := h.ca().Held(ctx)
	if err != nil {
		note(h.e, "this run reads the routine CA as holding no head: %v", err)
	}
	return routineCA, held
}

type caRun struct {
	CARun
	known bool
}

func (h *host) caRuns(ctx context.Context) caRun {
	run, err := h.ca().Runs(ctx)
	if err != nil {
		note(h.e, "this run can't tell whether the routine CA runs: %v", err)
	}
	return caRun{CARun: run, known: err == nil}
}

type noCA struct{}

func (noCA) Keygen(context.Context) (hostreport.CAKeys, error) { return hostreport.CAKeys{}, errNoCA }
func (noCA) Start(context.Context, CAStart) error              { return errNoCA }
func (noCA) Stop(context.Context) error                        { return errNoCA }
func (noCA) Uninstall(context.Context) error                   { return errNoCA }
func (noCA) Runs(context.Context) (CARun, error)               { return CARun{}, nil }
func (noCA) Held(context.Context) (string, bool, error)        { return "", false, nil }
func (noCA) PairThere(context.Context) (bool, error)           { return false, nil }
