package publish

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const newDevice = "desktop"

func deviceFile(t *testing.T) string { return filepath.Join(t.TempDir(), "device.token") }

func (w *inviteWorld) addDevice(t *testing.T, args DeviceArgs) (DeviceResult, error) {
	t.Helper()
	return w.publisher().AddDevice(t.Context(), args)
}

func (w *inviteWorld) addRecord(t *testing.T, label string) (join.AddRecord, bool) {
	t.Helper()
	store, err := join.OpenDeviceInvites(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	rec, found, err := store.ReadAdd(label)
	if err != nil {
		t.Fatal(err)
	}
	return rec, found
}

func (w *inviteWorld) writeRecord(t *testing.T, rec join.AddRecord) {
	t.Helper()
	store, err := join.OpenDeviceInvites(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteAdd(rec); err != nil {
		t.Fatal(err)
	}
}

func (w *inviteWorld) madeDevice(t *testing.T) (DeviceResult, string) {
	t.Helper()
	file := deviceFile(t)
	res, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file})
	if err != nil {
		t.Fatalf("AddDevice: %v\n%s", err, w.out)
	}
	return res, file
}

func TestDeviceAddMakesAnInviteThatVerifiesAndWritesItsToken(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	res, file := w.madeDevice(t)
	_, creates, _ := w.inv.snapshot()
	if len(creates) != 1 {
		t.Fatalf("the service took %d CreateInvite calls, want 1", len(creates))
	}
	sent, head := creates[0].GetInvite(), w.headDoc(t)
	if _, err := agentdoc.VerifyDeviceInvite(t.Context(), w.verifier, policydoc.NamespaceKeys(head), tenant, sent.GetPayload(), sent.GetSig()); err != nil {
		t.Errorf("the invite that the service holds does not verify under the head's admin keys: %v", err)
	}
	raw, err := os.ReadFile(file) //nolint:gosec // G304: a file of the test's own state directory
	if err != nil {
		t.Fatal(err)
	}
	token, err := join.DecodeDeviceToken(string(raw))
	if err != nil {
		t.Fatalf("FILE does not hold a device token: %v", err)
	}
	version, _ := token.Anchor()
	check, err := token.AnchorCheck()
	if err != nil {
		t.Fatal(err)
	}
	want := DeviceInvite{ID: token.InviteID(), Expires: res.Invite.Expires, Tenant: tenant, Version: version, AnchorCheck: check}
	if res.Invite != want || version != head.Version || token.Label() != newDevice {
		t.Errorf("the result's invite is %+v, want %+v of the token's invite, at the head's version %d (the token's is %d, for %q)", res.Invite, want, head.Version, version, token.Label())
	}
	if got := res.Invite.Expires.Unix(); got != w.clock.Now().Unix()+int64(join.InviteLife.Seconds()) {
		t.Errorf("the invite ends at %d, want %s after the clock's %d", got, join.InviteLife, w.clock.Now().Unix())
	}
	if res.Label != newDevice || res.Waiting != DeviceWaitJoin || res.End != "" || res.Refusal != nil {
		t.Errorf("the result is %+v, want the invite for %s waiting for its join", res, newDevice)
	}
	if again, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file}); err != nil || again != res {
		t.Errorf("the run again returned %+v, %v, want the same result", again, err)
	}
	if _, creates, _ := w.inv.snapshot(); len(creates) != 1 {
		t.Errorf("the run again sent the invite again, %d CreateInvite calls in all", len(creates))
	}
}

func TestDeviceAddRefusesBeforeItSigns(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		label    string
		prepare  func(t *testing.T) *inviteWorld
		fileHeld bool
		is       error
		want     string
	}{
		{name: "a label that an admin key has", label: "mac", want: "already has the label", prepare: func(t *testing.T) *inviteWorld {
			return inviteWorldOn(t, sealedWorld(t))
		}},
		{name: "16 admin keys", want: "has 16 admin keys", prepare: func(t *testing.T) *inviteWorld {
			w := inviteWorldOn(t, sealedWorld(t))
			w.phonePublishes(t, func(d *policydoc.Doc) {
				admin := adminKeys(*d)
				for i := len(admin); i < bundle.MaxAdminKeys; i++ {
					admin = append(admin, policydoc.AdminKey{Key: keyLineOf(t), Label: fmt.Sprintf("spare-%d", i), Kind: "software"})
				}
				d.AdminKeys = policydoc.NewList(admin...)
			})
			return w
		}},
		{name: "a device whose read key has no seal key in the head", is: keys.ErrNoSealKey, prepare: func(t *testing.T) *inviteWorld {
			return inviteWorldOn(t, publishedWorld(t))
		}},
		{name: "a signer helper that answers another seal key than the head's", is: keys.ErrSealKeyChanged, prepare: func(t *testing.T) *inviteWorld {
			w := inviteWorldOn(t, sealedWorld(t))
			w.helper.set(t, signertest.SealPubEnv, sealKeyNamed(t, "moved"))
			return w
		}},
		{name: "an open invite under the label", want: "tilism device approve " + newDevice, prepare: func(t *testing.T) *inviteWorld {
			w := inviteWorldOn(t, sealedWorld(t))
			w.inv.hold(strings.Repeat("ab", 16), newDevice, ownerv1.InviteState_INVITE_STATE_OPEN, w.clock.Now())
			return w
		}},
		{name: "a FILE that exists", fileHeld: true, want: "exists", prepare: func(t *testing.T) *inviteWorld {
			return inviteWorldOn(t, sealedWorld(t))
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.prepare(t)
			label, file := newDevice, deviceFile(t)
			if tc.label != "" {
				label = tc.label
			}
			if tc.fileHeld {
				if err := os.WriteFile(file, []byte("held"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			signed := w.signatures(t)
			_, err := w.addDevice(t, DeviceArgs{Label: label, File: file})
			if err == nil || (tc.is != nil && !errors.Is(err, tc.is)) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("AddDevice = %v, want an error that is %v and says %q", err, tc.is, tc.want)
			}
			_, creates, cancels := w.inv.snapshot()
			_, recorded := w.addRecord(t, label)
			if got := w.signatures(t) - signed; got != 0 || len(creates) != 0 || len(cancels) != 0 || recorded {
				t.Errorf("the run recorded %d signatures, sent %d CreateInvite calls and %d cancels, and holds a record %v, want none of them", got, len(creates), len(cancels), recorded)
			}
			held, readErr := os.ReadFile(file) //nolint:gosec // G304: a file of the test's own state directory
			if tc.fileHeld != (readErr == nil) || (tc.fileHeld && string(held) != "held") {
				t.Errorf("FILE is %q with the error %v, want it as it was: held %v", held, readErr, tc.fileHeld)
			}
		})
	}
}

func TestAStopBeforeFileWasWrittenForgetsTheInviteAndSendsNothing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		file func(t *testing.T) string
		stop func(t *testing.T, w *inviteWorld, file string)
	}{
		{name: "FILE that can't be written", file: func(t *testing.T) string { return filepath.Join(t.TempDir(), "gone", "device.token") }, stop: func(t *testing.T, w *inviteWorld, file string) {
			if _, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file}); err == nil {
				t.Fatal("the run wrote FILE in a directory that is not there")
			}
		}},
		{name: "a mark that was lost", file: deviceFile, stop: func(t *testing.T, w *inviteWorld, file string) {
			if _, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file}); err != nil {
				t.Fatalf("AddDevice: %v", err)
			}
			rec, _ := w.addRecord(t, newDevice)
			rec.FileWritten = false
			w.writeRecord(t, rec)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := inviteWorldOn(t, sealedWorld(t))
			file := tc.file(t)
			tc.stop(t, w, file)
			signed := w.signatures(t)
			_, sent, _ := w.inv.snapshot()
			res, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file})
			if err == nil || !strings.Contains(err.Error(), "new --token-out path") {
				t.Fatalf("the rerun returned %+v, %v, want an error that asks for a new --token-out path", res, err)
			}
			_, resent, _ := w.inv.snapshot()
			if got := w.signatures(t) - signed; got != 0 || len(resent) != len(sent) {
				t.Errorf("the rerun recorded %d signatures and sent %d CreateInvite calls, want none", got, len(resent)-len(sent))
			}
			if rec, found := w.addRecord(t, newDevice); !found || rec.FileWritten {
				t.Errorf("the record is %+v after the rerun, want the one that the stop left, never marked as written", rec)
			}
		})
	}
}

func TestAStopAfterTheMarkSendsTheRecordedBytesOnce(t *testing.T) {
	t.Parallel()
	w := inviteWorldOn(t, sealedWorld(t))
	w.inv.createFails = 2
	file := deviceFile(t)
	if res, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file}); err == nil {
		t.Fatalf("the run got %+v from a service that answered nothing", res)
	}
	if rec, _ := w.addRecord(t, newDevice); !rec.FileWritten || rec.Stood {
		t.Fatalf("the record is %+v after a send with no answer, want FILE marked as written and the invite not as stood", rec)
	}
	signed := w.signatures(t)
	res, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file})
	if err != nil || res.Waiting != DeviceWaitJoin {
		t.Fatalf("the rerun returned %+v, %v, want the invite waiting for its join", res, err)
	}
	_, creates, _ := w.inv.snapshot()
	if len(creates) != 3 {
		t.Fatalf("the service took %d CreateInvite calls, want the run's 2 and the rerun's 1", len(creates))
	}
	for i, c := range creates[1:] {
		if !proto.Equal(c, creates[0]) {
			t.Errorf("CreateInvite call %d holds other bytes than the first, want the recorded invite and seal each time", i+1)
		}
	}
	if got := w.signatures(t) - signed; got != 0 {
		t.Errorf("the rerun recorded %d signatures, want none", got)
	}
	if rec, _ := w.addRecord(t, newDevice); !rec.Stood || rec.End != "" {
		t.Errorf("the record is %+v after the rerun, want the invite as stood", rec)
	}
}

func TestARefusedInviteLetsANewFileInviteAtOnce(t *testing.T) {
	t.Parallel()
	w := inviteWorldOn(t, sealedWorld(t))
	w.inv.createAnswer = func(*ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error) {
		why := ownerv1.Refusal_REFUSAL_UNTRUSTED_KEY
		return &ownerv1.CreateInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}, nil
	}
	file := deviceFile(t)
	res, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file})
	if err != nil || res.End != DeviceEndRefused || res.Waiting != "" || !errors.Is(res.Refusal, errInviteRefused) {
		t.Fatalf("the refused run returned %+v, %v, want the end %q with the service's refusal", res, err, DeviceEndRefused)
	}
	if want := "then tilism device add again"; !strings.Contains(res.Refusal.Error(), want) {
		t.Errorf("the refusal says %q, want the device's command %q", res.Refusal, want)
	}
	again, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file})
	if err != nil || again.End != DeviceEndRefused || again.Invite != res.Invite || again.Refusal != nil {
		t.Errorf("the rerun returned %+v, %v, want the same document with no refusal to say again", again, err)
	}
	w.inv.createAnswer = nil
	next, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: deviceFile(t)})
	if err != nil || next.Waiting != DeviceWaitJoin || next.Invite.ID == res.Invite.ID {
		t.Fatalf("the run with a new FILE returned %+v, %v, want a new invite that waits for its join", next, err)
	}
	if _, creates, _ := w.inv.snapshot(); len(creates) != 2 {
		t.Errorf("the service took %d CreateInvite calls, want the refused one and the new one", len(creates))
	}
}

func TestDeviceAddPrintsNoTokenWord(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	made, file := w.madeDevice(t)
	rerun, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file})
	if err != nil {
		t.Fatal(err)
	}
	ended, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file, Cancel: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file) //nolint:gosec // G304: a file of the test's own state directory
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Fields(string(raw))
	if len(words) != 10 {
		t.Fatalf("FILE holds %d words, want the 10 of a device token", len(words))
	}
	said := w.out.String() + fmt.Sprintf("%+v %+v %+v", made, rerun, ended)
	for _, i := range []int{0, 6, 7, 9} {
		if strings.Contains(said, words[i]) {
			t.Errorf("a run said word %d of the token, which only FILE holds", i)
		}
	}
}

func TestDeviceAddCancelsTheRecordedInviteOnceAndARerunPrintsTheEnd(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	made, file := w.madeDevice(t)
	ended, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file, Cancel: true})
	if err != nil || ended.End != DeviceEndCancelled || ended.Waiting != "" || ended.Invite != made.Invite {
		t.Fatalf("the cancel returned %+v, %v, want the end %q of the invite that the run made", ended, err, DeviceEndCancelled)
	}
	again, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file, Cancel: true})
	if err != nil || again != ended {
		t.Errorf("the cancel again returned %+v, %v, want the same document", again, err)
	}
	if _, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: deviceFile(t), Cancel: true}); err == nil || !strings.Contains(err.Error(), "cancels nothing") {
		t.Errorf("the cancel with another FILE returned %v, want the refusal that it cancels nothing", err)
	}
	_, _, cancels := w.inv.snapshot()
	if want := []cancelled{{made.Invite.ID, ownerv1.CancelReason_CANCEL_REASON_OWNER}}; len(cancels) != 1 || cancels[0] != want[0] {
		t.Errorf("the service took the cancels %v, want %v", cancels, want)
	}
}

func TestACancelOfAnInviteThatWasNeverConfirmedSentSendsItFirst(t *testing.T) {
	t.Parallel()
	w := inviteWorldOn(t, sealedWorld(t))
	w.inv.createAnswer = func(*ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error) {
		return nil, connect.NewError(connect.CodeUnavailable, "the service is not there")
	}
	file := deviceFile(t)
	if res, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file}); err == nil {
		t.Fatalf("the run got %+v from a service that answered nothing", res)
	}
	w.inv.createAnswer = nil
	res, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file, Cancel: true})
	if err != nil || res.End != DeviceEndCancelled {
		t.Fatalf("the cancel returned %+v, %v, want the end %q", res, err, DeviceEndCancelled)
	}
	calls, creates, cancels := w.inv.snapshot()
	if n := len(calls); len(creates) != 3 || len(cancels) != 1 || calls[n-2] != "CreateInvite" || calls[n-1] != "CancelInvite" {
		t.Errorf("the service took %d CreateInvite calls and the cancels %v, ending in %v, want the cancel to follow the send that the rerun makes", len(creates), cancels, calls[n-2:])
	}
	if rec, _ := w.addRecord(t, newDevice); !rec.Stood || rec.End != DeviceEndCancelled {
		t.Errorf("the record is %+v, want the invite as stood and ended %q", rec, DeviceEndCancelled)
	}
}

func TestACancelWhoseSendFirstIsRefusedRecordsNoEndAndCancelsNothing(t *testing.T) {
	t.Parallel()
	w := inviteWorldOn(t, sealedWorld(t))
	w.inv.createAnswer = func(*ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error) {
		return nil, connect.NewError(connect.CodeUnavailable, "the service is not there")
	}
	file := deviceFile(t)
	if res, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file}); err == nil {
		t.Fatalf("the run got %+v from a service that answered nothing", res)
	}
	w.inv.createAnswer = func(*ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error) {
		why := ownerv1.Refusal_REFUSAL_CAP
		return &ownerv1.CreateInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}, nil
	}
	if res, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file, Cancel: true}); err == nil || !strings.Contains(err.Error(), "not cancelled") {
		t.Fatalf("the cancel returned %+v, %v, want the error that the invite was not cancelled", res, err)
	}
	if rec, _ := w.addRecord(t, newDevice); rec.Stood || rec.End != "" {
		t.Errorf("the record is %+v, want it unmarked with no end", rec)
	}
	if _, _, cancels := w.inv.snapshot(); len(cancels) != 0 {
		t.Errorf("the service took the cancels %v, want none", cancels)
	}
}

func TestASendThatOutlivesItsInviteMarksNothingOnALaterInviteAtTheSameFile(t *testing.T) {
	t.Parallel()
	w := inviteWorldOn(t, sealedWorld(t))
	var later join.AddRecord
	w.inv.createAnswer = func(req *ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error) {
		id, err := inviteIDOf(req.GetInvite().GetPayload())
		if err != nil {
			return nil, err
		}
		store, err := join.OpenDeviceInvites(w.paths.Owner)
		if err != nil {
			return nil, err
		}
		rec, _, err := store.ReadAdd(newDevice)
		if err != nil {
			return nil, err
		}
		later = rec
		later.Invite = append(bytes.Clone(rec.Invite), ' ')
		if err := store.WriteAdd(later); err != nil {
			return nil, err
		}
		open := ownerv1.InviteState_INVITE_STATE_OPEN
		return &ownerv1.CreateInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, InviteId: &id, State: &open}, nil
	}
	res, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: deviceFile(t)})
	if err == nil || !strings.Contains(err.Error(), "changed while this run called the service") {
		t.Fatalf("the run returned %+v, %v, want the refusal that the record changed", res, err)
	}
	if rec, _ := w.addRecord(t, newDevice); rec.Stood || rec.End != "" || !bytes.Equal(rec.Invite, later.Invite) {
		t.Errorf("the record is %+v, want the later invite as it was, with nothing marked on it", rec)
	}
}
