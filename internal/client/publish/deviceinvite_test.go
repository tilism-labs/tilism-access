package publish

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const newDevice = "desktop"

func deviceFile(t *testing.T) string { return filepath.Join(t.TempDir(), "device.token") }

func (w *inviteWorld) addDevice(t *testing.T, args DeviceArgs) (DeviceResult, error) {
	t.Helper()
	return w.publisher().AddDevice(w.context(t), args)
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
	if _, err := agentdoc.VerifyDeviceInvite(t.Context(), w.verifier, []ssh.PublicKey{w.read.PublicKey()}, tenant, sent.GetPayload(), sent.GetSig()); err != nil {
		t.Errorf("the invite that the service holds does not verify under this device's read key: %v", err)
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
		{name: "an app's signer that answers another seal key than the head's", is: keys.ErrSealKeyChanged, prepare: func(t *testing.T) *inviteWorld {
			w := inviteWorldOn(t, appSealedWorld(t))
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

type joiningDevice struct {
	id   string
	key  ssh.PublicKey
	head string
}

func (w *inviteWorld) deviceJoins(t *testing.T, file, read string) joiningDevice {
	t.Helper()
	raw, err := os.ReadFile(file) //nolint:gosec // G304: a file of the test's own state directory
	if err != nil {
		t.Fatal(err)
	}
	return w.deviceJoinsWith(t, string(raw), read)
}

func (w *inviteWorld) deviceJoinsWith(t *testing.T, raw, read string) joiningDevice {
	t.Helper()
	token, err := join.DecodeDeviceToken(raw)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := hex.DecodeString(strings.Fields(raw)[7])
	if err != nil {
		t.Fatal(err)
	}
	inviteKey, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	deviceKey, deviceLine := ed25519Signer(t)
	if read == "" {
		_, read = ed25519Signer(t)
	}
	doc, err := canon.Encode(agentdoc.DeviceJoin{InviteID: token.InviteID(), Key: deviceLine, Kind: "software", ReadKey: read, Tenant: tenant, TS: uint64(w.clock.Now().Unix())}) //nolint:gosec // G115: the clock is after 1970
	if err != nil {
		t.Fatal(err)
	}
	var sigs [][]byte
	for _, by := range []ssh.Signer{inviteKey, deviceKey} {
		sig, err := sshsig.Sign(by, agentdoc.NamespaceDeviceJoin, doc)
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, sig)
	}
	w.inv.joinWith(t, token.InviteID(), &commonv1.Entry{Object: doc, Sigs: sigs})
	_, head := token.Anchor()
	return joiningDevice{id: token.InviteID(), key: deviceKey.PublicKey(), head: head}
}

func (w *inviteWorld) typesTheCodeOf(d joiningDevice) {
	w.inv.onReveal = func(req *ownerv1.RevealInviteRequest) { w.in.type_(d.codeFor(req)) }
}

func (d joiningDevice) codeFor(req *ownerv1.RevealInviteRequest) string {
	code, err := agentdoc.DeviceInviteCode(tenant, d.id, req.GetDevice(), d.key, req.GetReveal(), d.head)
	if err != nil {
		panic(err)
	}
	return code[:4] + "-" + code[4:] + "\n"
}

func (w *inviteWorld) reveals() int {
	calls, _, _ := w.inv.snapshot()
	n := 0
	for _, c := range calls {
		if c == "RevealInvite" {
			n++
		}
	}
	return n
}

func joinedArgs(file string) DeviceArgs {
	return DeviceArgs{Label: newDevice, File: file, Wait: time.Minute}
}

func TestDeviceAddJoinsTheDeviceOnceItsCodeMatches(t *testing.T) {
	t.Parallel()
	w := inviteWorldOn(t, sealedWorld(t))
	_, file := w.madeDevice(t)
	d := w.deviceJoins(t, file, "")
	w.typesTheCodeOf(d)
	args := joinedArgs(file)
	args.CodeStdin = true
	res, err := w.addDevice(t, args)
	if err != nil || res.End != DeviceEndJoined || res.Approver != "mac" {
		t.Fatalf("the run with the code returned %+v, %v, want the end %q with the approver mac\n%s", res, err, DeviceEndJoined, w.out)
	}
	if got := adminLine(w.headDoc(t), newDevice); got != keyLine(d.key) {
		t.Errorf("the head gives %s the admin key %q, want the join's", newDevice, got)
	}
	calls, _, _ := w.inv.snapshot()
	again, err := w.addDevice(t, args)
	if after, _, _ := w.inv.snapshot(); err != nil || again != res || len(after) != len(calls) {
		t.Errorf("the rerun returned %+v, %v with %d calls, want the same document and no call", again, err, len(after)-len(calls))
	}
}

func TestDeviceAddInATerminalPrintsTheTokenOnceOnStdout(t *testing.T) {
	t.Parallel()
	w := inviteWorldOn(t, sealedWorld(t))
	joined := make(chan struct{})
	w.inv.probe = func(proc string) {
		if proc == "WaitInvite" {
			select {
			case <-joined:
			case <-t.Context().Done():
			}
		}
	}
	stdout, printed := io.Pipe()
	p := w.publisher()
	p.Admin.Out = printed
	done := make(chan error, 1)
	go func() {
		err := p.AddDeviceInTerminal(t.Context(), newDevice, time.Minute)
		_ = printed.Close()
		done <- err
	}()
	out := bufio.NewReader(stdout)
	line, err := out.ReadString('\n')
	if err != nil {
		close(joined)
		t.Fatalf("stdout holds no line: %v, and the run returned %v\n%s", err, <-done, w.out)
	}
	d := w.deviceJoinsWith(t, line, "")
	w.typesTheCodeOf(d)
	close(joined)
	rest, err := io.ReadAll(out)
	if runErr := <-done; err != nil || runErr != nil {
		t.Fatalf("the run returned %v with stdout read to %v, want the device joined\n%s", runErr, err, w.out)
	}
	if len(rest) != 0 {
		t.Errorf("stdout holds %d bytes after the token's line, want none", len(rest))
	}
	token, err := join.DecodeDeviceToken(line)
	if err != nil {
		t.Fatal(err)
	}
	check, err := token.AnchorCheck()
	if err != nil {
		t.Fatal(err)
	}
	said, words := w.out.String(), strings.Fields(line)
	if !strings.Contains(said, check) {
		t.Errorf("stderr does not say the anchor check that the new device asks the owner to compare\n%s", said)
	}
	for _, i := range []int{0, 6, 7} {
		if strings.Contains(said, words[i]) {
			t.Errorf("stderr holds word %d of the token, which only stdout holds", i)
		}
	}
	if got := adminLine(w.headDoc(t), newDevice); got != keyLine(d.key) {
		t.Errorf("the head gives %s the admin key %q, want the join's", newDevice, got)
	}
}

func TestDeviceAddAfterATerminalSendThatFailedMakesANewInvite(t *testing.T) {
	t.Parallel()
	w := inviteWorldOn(t, sealedWorld(t))
	w.inv.createAnswer = func(*ownerv1.CreateInviteRequest) (*ownerv1.CreateInviteResponse, error) {
		return nil, connect.NewError(connect.CodeUnauthenticated, "the call token is refused")
	}
	var stdout bytes.Buffer
	p := w.publisher()
	p.Admin.Out = &stdout
	err := p.AddDeviceInTerminal(t.Context(), newDevice, time.Minute)
	if err == nil || !strings.Contains(err.Error(), "No token was printed") || strings.Contains(err.Error(), "sends it again") || stdout.Len() != 0 {
		t.Fatalf("the terminal run returned %v with %d bytes on stdout, want the error that says no token was printed and not that the command sends it again, and none\n%s", err, stdout.Len(), w.out)
	}
	w.inv.createAnswer = nil
	res, file := w.madeDevice(t)
	if rec, _ := w.addRecord(t, newDevice); res.Waiting != DeviceWaitJoin || rec.File != file || !rec.Stood {
		t.Errorf("the run after it returned %+v and the record is %+v, want a new invite for %s that stood", res, rec, file)
	}
}

func TestTheTerminalPrintsNoTokenForAnInviteThatAConcurrentRunEnded(t *testing.T) {
	t.Parallel()
	w := inviteWorldOn(t, sealedWorld(t))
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
		rec.End = DeviceEndCancelled
		if err := store.WriteAdd(rec); err != nil {
			return nil, err
		}
		open := ownerv1.InviteState_INVITE_STATE_OPEN
		return &ownerv1.CreateInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, InviteId: &id, State: &open}, nil
	}
	var stdout bytes.Buffer
	p := w.publisher()
	p.Admin.Out = &stdout
	err := p.AddDeviceInTerminal(t.Context(), newDevice, time.Minute)
	if err == nil || !strings.Contains(err.Error(), "ended "+DeviceEndCancelled) || stdout.Len() != 0 {
		t.Errorf("the terminal run returned %v with %d bytes on stdout, want the end %q and none\n%s", err, stdout.Len(), DeviceEndCancelled, w.out)
	}
}

func TestTheTerminalStopsRetryingAFollowOnceTheInvitesWaitIsOver(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	refusal := errors.New("the coordination service is not there")
	over := DeviceInvite{ID: strings.Repeat("ab", 16), Expires: w.clock.Now().Add(-time.Hour)}
	res := DeviceResult{Label: newDevice, Invite: over, Waiting: DeviceWaitFollow, Retry: RetryService, Refusal: refusal}
	err := w.publisher().inTerminal(t.Context(), bufio.NewReader(strings.NewReader("")), res, time.Minute)
	if calls, _, _ := w.inv.snapshot(); !errors.Is(err, refusal) || len(calls) != 0 {
		t.Errorf("the loop returned %v after %d calls to the service, want the follow's refusal and none", err, len(calls))
	}
}

func TestDeviceAddWaitsAtMostWaitSecondsAcrossItsWaits(t *testing.T) {
	t.Parallel()
	const hold = 5 * time.Second
	w := newInviteWorld(t)
	_, file := w.madeDevice(t)
	release := make(chan struct{})
	w.inv.probe = func(proc string) {
		if proc == "WaitInvite" {
			w.clock.advance(time.Second)
			select {
			case <-release:
			case <-time.After(hold):
			}
		}
	}
	start := time.Now()
	res, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file, Wait: time.Second})
	took := time.Since(start)
	close(release)
	if err != nil || res.Waiting != DeviceWaitJoin {
		t.Fatalf("the run returned %+v, %v, want the wait for the join\n%s", res, err, w.out)
	}
	if took >= hold {
		t.Errorf("the run took %s, want it to end at its deadline of 1s and not at the service's answer after %s", took, hold)
	}
}

func TestAHeadThatMovedRevealsNothingWithoutContinue(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	_, file := w.madeDevice(t)
	w.deviceJoins(t, file, "")
	w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
	args := joinedArgs(file)
	if res, err := w.addDevice(t, args); err != nil || res.Waiting != DeviceWaitHeadMoved || w.reveals() != 0 {
		t.Fatalf("the run without --continue returned %+v, %v after %d reveals, want the warning and none\n%s", res, err, w.reveals(), w.out)
	}
	args.Continue = true
	if res, err := w.addDevice(t, args); err != nil || res.Waiting != DeviceWaitCode || w.reveals() != 1 {
		t.Errorf("the run with --continue returned %+v, %v after %d reveals, want the wait for the code after 1", res, err, w.reveals())
	}
}

func TestARerunAfterTheRevealIsNotWarnedAgain(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	_, file := w.madeDevice(t)
	w.deviceJoins(t, file, "")
	w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
	args := joinedArgs(file)
	args.Continue = true
	if res, err := w.addDevice(t, args); err != nil || res.Waiting != DeviceWaitCode {
		t.Fatalf("the run with --continue returned %+v, %v, want the wait for the code\n%s", res, err, w.out)
	}
	if res, err := w.addDevice(t, joinedArgs(file)); err != nil || res.Waiting != DeviceWaitCode || w.reveals() != 2 {
		t.Errorf("the rerun returned %+v, %v after %d reveals, want the wait for the code after the duplicate", res, err, w.reveals())
	}
}

func TestACodeFlagOnARunThatEndsEarlierIsNotRead(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	_, file := w.madeDevice(t)
	args := DeviceArgs{Label: newDevice, File: file, Wait: time.Second, CodeFile: filepath.Join(t.TempDir(), "code")}
	if res, err := w.addDevice(t, args); err != nil || res.Waiting != DeviceWaitJoin {
		t.Errorf("the run returned %+v, %v, want the wait for the join", res, err)
	}
}

func TestAFailedCancelLeavesNoEndAndTheRerunCancelsAgain(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	_, file := w.madeDevice(t)
	d := w.deviceJoins(t, file, adminLine(w.headDoc(t), "phone"))
	attempts := 0
	w.inv.cancelAnswer = func(*ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error) {
		if attempts++; attempts == 1 {
			return nil, connect.NewError(connect.CodeUnavailable, "the service is not there")
		}
		return &ownerv1.CancelInviteResponse{State: ownerv1.InviteState_INVITE_STATE_CANCELLED}, nil
	}
	if res, err := w.addDevice(t, joinedArgs(file)); err == nil {
		t.Fatalf("the run whose cancel failed returned %+v, want an error", res)
	}
	if rec, _ := w.addRecord(t, newDevice); rec.End != "" {
		t.Fatalf("the record holds the end %q after a cancel that failed, want none", rec.End)
	}
	res, err := w.addDevice(t, joinedArgs(file))
	if err != nil || res.End != DeviceEndRefused || !errors.Is(res.Refusal, ErrDeviceRefused) {
		t.Errorf("the rerun returned %+v, %v, want the end %q with the refusal of the join", res, err, DeviceEndRefused)
	}
	owner := ownerv1.CancelReason_CANCEL_REASON_OWNER
	if _, _, cancels := w.inv.snapshot(); !slices.Equal(cancels, []cancelled{{d.id, owner}, {d.id, owner}}) || w.reveals() != 0 {
		t.Errorf("the service took the cancels %v and %d reveals, want 2 cancels of %s and none", cancels, w.reveals(), d.id)
	}
}

func (w *inviteWorld) missesAll(t *testing.T, file string, d joiningDevice, n int) {
	t.Helper()
	if res, err := w.addDevice(t, joinedArgs(file)); err != nil || res.Waiting != DeviceWaitCode {
		t.Fatalf("the first run returned %+v, %v, want the wait for the code\n%s", res, err, w.out)
	}
	pins, err := join.OpenPins(w.paths.Owner, w.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	for range n {
		if _, err := pins.Miss(d.id); err != nil {
			t.Fatal(err)
		}
	}
}

func TestACountAt3WithNoCancelIsCancelledByTheNextRun(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	_, file := w.madeDevice(t)
	d := w.deviceJoins(t, file, "")
	w.missesAll(t, file, d, join.MaxMisses)
	typed := "AAAA-AAAA\n"
	w.in.type_(typed)
	args := joinedArgs(file)
	args.CodeStdin = true
	res, err := w.addDevice(t, args)
	if err != nil || res.End != DeviceEndMismatch || res.TriesLeft != 0 || res.CodeResult != DeviceCodeDiffers {
		t.Errorf("the next run returned %+v, %v, want the end %q with no tries left", res, err, DeviceEndMismatch)
	}
	mismatch := ownerv1.CancelReason_CANCEL_REASON_MISMATCH
	if _, _, cancels := w.inv.snapshot(); !slices.Equal(cancels, []cancelled{{d.id, mismatch}}) || w.in.unread() != len(typed) {
		t.Errorf("the service took the cancels %v and %d bytes of stdin are unread, want 1 cancel of %s and all %d", cancels, w.in.unread(), d.id, len(typed))
	}
}

func (w *inviteWorld) othersDeviceRevealFirst(t *testing.T, other policydoc.ReadKey) {
	t.Helper()
	ctx, head := t.Context(), w.headDoc(t)
	key, err := sealKeyFor(other.Device).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	w.inv.getAnswer = func(s *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
		inv := s.GetInvite()
		verified, err := agentdoc.VerifyDeviceInvite(ctx, w.verifier, []ssh.PublicKey{w.read.PublicKey()}, tenant, inv.GetPayload(), inv.GetSig())
		if err != nil {
			return nil, err
		}
		nonce, err := agentdoc.OpenInvite(verified, head, other.Device, key, s.GetSeal())
		if err != nil {
			return nil, err
		}
		s.Reveals = append([]*ownerv1.InviteReveal{{Device: other.Device, Reveal: nonce}}, s.GetReveals()...)
		return s, nil
	}
}

func TestDeviceAddRecordsTheEndsThatTheServiceGivesAndPrintsThemAgain(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		end   string
		reach func(t *testing.T, w *inviteWorld) (file, approver string)
	}{
		{"an invite that the service shows cancelled", DeviceEndCancelled, func(t *testing.T, w *inviteWorld) (string, string) {
			_, file := w.madeDevice(t)
			rec, _ := w.addRecord(t, newDevice)
			id, err := inviteIDOf(rec.Invite)
			if err != nil {
				t.Fatal(err)
			}
			w.inv.setState(t, id, ownerv1.InviteState_INVITE_STATE_CANCELLED)
			return file, ""
		}},
		{"a first reveal of another device", DeviceEndApproveElsewhere, func(t *testing.T, w *inviteWorld) (string, string) {
			other := otherDevice(t, w.headDoc(t))
			w.phonePublishes(t, func(d *policydoc.Doc) { d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), other)...) })
			w.othersDeviceRevealFirst(t, other)
			_, file := w.madeDevice(t)
			w.deviceJoins(t, file, "")
			return file, other.Device
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			file, approver := tc.reach(t, w)
			res, err := w.addDevice(t, joinedArgs(file))
			if err != nil || res.End != tc.end || res.Approver != approver {
				t.Fatalf("the run returned %+v, %v, want the end %q with the approver %q\n%s", res, err, tc.end, approver, w.out)
			}
			calls, _, cancels := w.inv.snapshot()
			again, err := w.addDevice(t, joinedArgs(file))
			if after, _, _ := w.inv.snapshot(); err != nil || again != res || len(after) != len(calls) || len(cancels) != 0 {
				t.Errorf("the rerun returned %+v, %v with %d calls after %d cancels, want the same document, no call and no cancel", again, err, len(after)-len(calls), len(cancels))
			}
		})
	}
}

func TestACancelOverAFirstRevealOfAnotherDeviceRecordsCancelled(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	other := otherDevice(t, w.headDoc(t))
	w.phonePublishes(t, func(d *policydoc.Doc) { d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), other)...) })
	w.othersDeviceRevealFirst(t, other)
	_, file := w.madeDevice(t)
	w.deviceJoins(t, file, "")
	if res, err := w.addDevice(t, joinedArgs(file)); err != nil || res.End != DeviceEndApproveElsewhere {
		t.Fatalf("the first run returned %+v, %v, want the end %q\n%s", res, err, DeviceEndApproveElsewhere, w.out)
	}
	res, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file, Cancel: true})
	rec, _ := w.addRecord(t, newDevice)
	if _, _, cancels := w.inv.snapshot(); err != nil || res.End != DeviceEndCancelled || rec.End != DeviceEndCancelled || len(cancels) != 1 {
		t.Errorf("the --cancel returned %+v, %v with %d cancels and the record holds the end %q, want the end %q after 1 cancel", res, err, len(cancels), rec.End, DeviceEndCancelled)
	}
}

func TestAWaitingRunThatReadsCancelledKeepsApproveElsewhere(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	_, file := w.madeDevice(t)
	w.deviceJoins(t, file, "")
	w.inv.waitAnswer = func(_ int, s *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
		store, err := join.OpenDeviceInvites(w.paths.Owner)
		if err != nil {
			return nil, err
		}
		rec, _, err := store.ReadAdd(newDevice)
		if err != nil {
			return nil, err
		}
		rec.Approver, rec.End = "phone", DeviceEndApproveElsewhere
		if err := store.WriteAdd(rec); err != nil {
			return nil, err
		}
		s.State = ownerv1.InviteState_INVITE_STATE_CANCELLED
		return s, nil
	}
	res, err := w.addDevice(t, joinedArgs(file))
	if rec, _ := w.addRecord(t, newDevice); err != nil || res.End != DeviceEndApproveElsewhere || rec.End != DeviceEndApproveElsewhere {
		t.Errorf("the waiting run returned %+v, %v and the record holds the end %q, want the end %q in both\n%s", res, err, rec.End, DeviceEndApproveElsewhere, w.out)
	}
}

func TestApprovedWithoutTheKeysInTheHeadIsRefused(t *testing.T) {
	t.Parallel()
	approvesTheCancel := func(w *inviteWorld) {
		w.inv.cancelAnswer = func(*ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error) {
			return &ownerv1.CancelInviteResponse{State: ownerv1.InviteState_INVITE_STATE_APPROVED}, nil
		}
	}
	tests := []struct {
		name    string
		approve func(t *testing.T, w *inviteWorld, file string)
		refusal error
	}{
		{"at the wait for the join", func(t *testing.T, w *inviteWorld, file string) {
			d := w.deviceJoins(t, file, "")
			if res, err := w.addDevice(t, joinedArgs(file)); err != nil || res.Waiting != DeviceWaitCode {
				t.Fatalf("the first run returned %+v, %v, want the wait for the code\n%s", res, err, w.out)
			}
			w.inv.setState(t, d.id, ownerv1.InviteState_INVITE_STATE_APPROVED)
		}, nil},
		{"in the answer to the cancel of a refused join", func(t *testing.T, w *inviteWorld, file string) {
			w.deviceJoins(t, file, adminLine(w.headDoc(t), "phone"))
			approvesTheCancel(w)
		}, ErrDeviceRefused},
		{"in the answer to the cancel after the 3rd code that differed", func(t *testing.T, w *inviteWorld, file string) {
			w.missesAll(t, file, w.deviceJoins(t, file, ""), join.MaxMisses)
			approvesTheCancel(w)
		}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			_, file := w.madeDevice(t)
			tc.approve(t, w, file)
			res, err := w.addDevice(t, joinedArgs(file))
			if err == nil || !strings.Contains(err.Error(), "holds no such device") || (tc.refusal != nil && !errors.Is(err, tc.refusal)) {
				t.Errorf("the run returned %+v, %v, want the refusal that the head holds no such device, with %v", res, err, tc.refusal)
			}
			if rec, _ := w.addRecord(t, newDevice); rec.End != "" {
				t.Errorf("the record holds the end %q, want none", rec.End)
			}
		})
	}
}

func TestAPublishThatWasNotSentIsSentAgainByTheRerunWithNoNewSignature(t *testing.T) {
	t.Parallel()
	w := inviteWorldOn(t, sealedWorld(t))
	d, args := w.keepsTheDevicesPublish(t)
	w.typesTheRevealedCodeOf(d)
	signed := len(w.asked(t))
	res, err := w.addDevice(t, args)
	if err != nil || res.End != DeviceEndJoined {
		t.Fatalf("the rerun returned %+v, %v, want the end %q\n%s", res, err, DeviceEndJoined, w.out)
	}
	if asked, got := w.signedSince(t, signed), adminLine(w.headDoc(t), newDevice); slices.Contains(asked, "sign-publish") || w.pending(t) || got != keyLine(d.key) {
		t.Errorf("the rerun asked the helper %v, keeps a publish: %v, and the head gives %s the admin key %q, want no sign-publish, nothing kept and the join's key", asked, w.pending(t), newDevice, got)
	}
}

func (w *inviteWorld) keepsTheDevicesPublish(t *testing.T) (joiningDevice, DeviceArgs) {
	t.Helper()
	return w.stopsTheDevicesPublish(t, w.co.downPublish.Store, true)
}

func (w *inviteWorld) stopsTheDevicesPublish(t *testing.T, stop func(on bool), kept bool) (joiningDevice, DeviceArgs) {
	t.Helper()
	_, file := w.madeDevice(t)
	d := w.deviceJoins(t, file, "")
	w.typesTheCodeOf(d)
	args := joinedArgs(file)
	args.CodeStdin = true
	w.stopsThePublish(t, args, stop, kept)
	return d, args
}

func (w *inviteWorld) stopsThePublish(t *testing.T, args DeviceArgs, stop func(on bool), kept bool) {
	t.Helper()
	stop(true)
	res, err := w.addDevice(t, args)
	stop(false)
	if rec, _ := w.addRecord(t, newDevice); err == nil || w.pending(t) != kept || rec.KeptChange == "" {
		t.Fatalf("the run whose publish stopped returned %+v, %v, keeps a publish: %v and records the change %q, want an error, %v and an ID\n%s", res, err, w.pending(t), rec.KeptChange, kept, w.out)
	}
}

func (w *inviteWorld) declinesThePublish(t *testing.T) func(on bool) {
	return func(on bool) {
		fault := ""
		if on {
			fault = signertest.FaultDecline
		}
		w.helper.set(t, signertest.FaultEnv, fault)
	}
}

func (w *inviteWorld) typesTheRevealedCodeOf(d joiningDevice) {
	w.inv.mu.Lock()
	revealed := w.inv.reveals[0]
	w.inv.mu.Unlock()
	w.in.type_(d.codeFor(revealed))
}

func TestAnEndThatAddsNoDeviceDropsOnlyThePublishThatItRecorded(t *testing.T) {
	t.Parallel()
	unnamed := func(t *testing.T, w *inviteWorld, _ joiningDevice, _ DeviceArgs) {
		rec, _ := w.addRecord(t, newDevice)
		rec.KeptChange = ""
		w.writeRecord(t, rec)
	}
	keepsAnotherChange := func(t *testing.T, w *inviteWorld, _ joiningDevice, _ DeviceArgs) {
		rec, _ := w.addRecord(t, newDevice)
		digits, err := changes.ParseID(rec.KeptChange)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.publisher().CancelChange(t.Context(), digits); err != nil {
			t.Fatal(err)
		}
		w.writePolicy(t, changedFile)
		w.co.downPublish.Store(true)
		err = w.publish(t)
		w.co.downPublish.Store(false)
		if err == nil || !w.pending(t) {
			t.Fatalf("the publish of another change returned %v and keeps a publish: %v, want an error and a kept change\n%s", err, w.pending(t), w.out)
		}
	}
	tests := []struct {
		name      string
		declined  bool
		after     func(t *testing.T, w *inviteWorld, d joiningDevice, args DeviceArgs)
		elsewhere bool
		end       string
		kept      bool
	}{
		{name: "a cancel after a stop between the keep and the send drops the publish that the record names", end: DeviceEndCancelled},
		{name: "a cancel after a stop between the ID and the keep records its end", declined: true, end: DeviceEndCancelled},
		{name: "a cancel drops the publish that a rerun found kept and recorded", end: DeviceEndCancelled, after: func(t *testing.T, w *inviteWorld, d joiningDevice, args DeviceArgs) {
			unnamed(t, w, d, args)
			w.typesTheRevealedCodeOf(d)
			w.stopsThePublish(t, args, w.co.downPublish.Store, true)
		}},
		{name: "a first reveal of another device leaves a publish that the record does not name", after: unnamed, elsewhere: true, end: DeviceEndApproveElsewhere, kept: true},
		{name: "a cancel leaves a publish that the record does not name", after: unnamed, end: DeviceEndCancelled, kept: true},
		{name: "a cancel leaves a publish that is not the change that the record names", after: keepsAnotherChange, end: DeviceEndCancelled, kept: true},
		{name: "a drop that fails records no end", kept: true, after: func(t *testing.T, w *inviteWorld, _ joiningDevice, _ DeviceArgs) {
			if err := os.WriteFile(filepath.Join(w.paths.Owner, localstate.PendingPublishFile), []byte("not a change"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a cancel whose head cannot be followed drops the publish and records no end", after: func(_ *testing.T, w *inviteWorld, _ joiningDevice, _ DeviceArgs) {
			w.inv.cancelAnswer = func(*ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error) {
				w.co.down.Store(true)
				return &ownerv1.CancelInviteResponse{State: ownerv1.InviteState_INVITE_STATE_CANCELLED}, nil
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := inviteWorldOn(t, sealedWorld(t))
			var other policydoc.ReadKey
			if tc.elsewhere {
				other = otherDevice(t, w.headDoc(t))
				w.phonePublishes(t, func(d *policydoc.Doc) { d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), other)...) })
			}
			stop, kept := w.co.downPublish.Store, true
			if tc.declined {
				stop, kept = w.declinesThePublish(t), false
			}
			d, args := w.stopsTheDevicesPublish(t, stop, kept)
			if tc.after != nil {
				tc.after(t, w, d, args)
			}
			if tc.elsewhere {
				w.othersDeviceRevealFirst(t, other)
			} else {
				args = DeviceArgs{Label: newDevice, File: args.File, Cancel: true}
			}
			res, err := w.addDevice(t, args)
			w.co.down.Store(false)
			if rec, _ := w.addRecord(t, newDevice); (err == nil) != (tc.end != "") || res.End != tc.end || rec.End != tc.end {
				t.Fatalf("the run returned %+v, %v and the record holds the end %q, want the end %q\n%s", res, err, rec.End, tc.end, w.out)
			}
			if w.pending(t) != tc.kept {
				t.Fatalf("this device keeps a publish: %v, want %v", w.pending(t), tc.kept)
			}
			if tc.end != "" && !tc.kept {
				_ = w.publish(t)
				if got := adminLine(w.headDoc(t), newDevice); got != "" {
					t.Errorf("after tilism publish the head gives %s the admin key %q, want none", newDevice, got)
				}
			}
		})
	}
}

func TestAnEndThatAnotherRunRecordedFirstStays(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		typed func(t *testing.T, w *inviteWorld, file string)
	}{
		{"before the publish of a code that matches", func(t *testing.T, w *inviteWorld, file string) {
			w.typesTheCodeOf(w.deviceJoins(t, file, ""))
		}},
		{"before the end of the 3rd code that differed", func(t *testing.T, w *inviteWorld, file string) {
			w.missesAll(t, file, w.deviceJoins(t, file, ""), join.MaxMisses-1)
			w.in.type_("AAAA-AAAA\n")
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := inviteWorldOn(t, sealedWorld(t))
			_, file := w.madeDevice(t)
			tc.typed(t, w, file)
			args := joinedArgs(file)
			args.CodeStdin = true
			p := w.publisher()
			p.Admin.In = &endsBeforeRead{Reader: p.Admin.In, end: func() {
				rec, _ := w.addRecord(t, newDevice)
				rec.End = DeviceEndCancelled
				w.writeRecord(t, rec)
			}}
			signed := len(w.asked(t))
			res, err := p.AddDevice(t.Context(), args)
			if rec, _ := w.addRecord(t, newDevice); err != nil || res.End != DeviceEndCancelled || rec.End != DeviceEndCancelled {
				t.Fatalf("the run returned %+v, %v and the record holds the end %q, want the end %q that the other run recorded\n%s", res, err, rec.End, DeviceEndCancelled, w.out)
			}
			if asked, got := w.signedSince(t, signed), adminLine(w.headDoc(t), newDevice); slices.Contains(asked, "sign-publish") || w.pending(t) || got != "" {
				t.Errorf("the run asked the helper %v, keeps a publish: %v, and the head gives %s the admin key %q, want no sign-publish, nothing kept and none", asked, w.pending(t), newDevice, got)
			}
		})
	}
}

func TestAGrantsUploadThatFailsAfterThePolicyLandedRecordsJoined(t *testing.T) {
	t.Parallel()
	w, _ := newHelperAddWorld(t)
	_, file := w.madeDevice(t)
	w.typesTheCodeOf(w.deviceJoins(t, file, ""))
	args := joinedArgs(file)
	args.CodeStdin = true
	failGrants := func(*ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error) {
		return nil, errors.New("the grants upload is down")
	}
	w.co.answerGrants.Store(&failGrants)
	res, err := w.addDevice(t, args)
	w.co.answerGrants.Store(nil)
	if err != nil || res.End != DeviceEndJoined || res.Refusal == nil || !strings.Contains(res.Refusal.Error(), "grants document") {
		t.Fatalf("the run returned %+v, %v, want the end %q with the failed grants upload as its line\n%s", res, err, DeviceEndJoined, w.out)
	}
	w.inv.cancelAnswer = func(*ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error) {
		return &ownerv1.CancelInviteResponse{State: ownerv1.InviteState_INVITE_STATE_CANCELLED}, nil
	}
	res, err = w.addDevice(t, DeviceArgs{Label: newDevice, File: file, Cancel: true})
	if rec, _ := w.addRecord(t, newDevice); err != nil || res.End != DeviceEndJoined || rec.End != DeviceEndJoined {
		t.Errorf("the --cancel returned %+v, %v and the record holds the end %q, want %q", res, err, rec.End, DeviceEndJoined)
	}
	if got := adminLine(w.headDoc(t), newDevice); got == "" {
		t.Errorf("the head gives %s no admin key, want the join's", newDevice)
	}
}

type endsBeforeRead struct {
	io.Reader
	end func()
}

func (e *endsBeforeRead) Read(p []byte) (int, error) {
	if e.end != nil {
		e.end()
		e.end = nil
	}
	return e.Reader.Read(p)
}

func TestARefusalWhoseCancelReadsApprovedKeepsItsLineAtJoined(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	_, file := w.madeDevice(t)
	w.missesAll(t, file, w.deviceJoins(t, file, ""), join.MaxMisses)
	rec, _ := w.addRecord(t, newDevice)
	w.inv.cancelAnswer = func(*ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error) {
		if _, err := w.tryNextPolicy(func(d *policydoc.Doc) {
			d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: rec.JoinKey, Label: newDevice, Kind: "software"})...)
			d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), policydoc.ReadKey{Key: rec.JoinReadKey, Device: newDevice})...)
		}, nil); err != nil {
			return nil, err
		}
		return &ownerv1.CancelInviteResponse{State: ownerv1.InviteState_INVITE_STATE_APPROVED}, nil
	}
	res, err := w.addDevice(t, joinedArgs(file))
	if err != nil || res.End != DeviceEndJoined || !errors.Is(res.Refusal, join.ErrMismatch) || strings.Contains(res.Refusal.Error(), "\n") {
		t.Errorf("the run returned %+v, %v, want the end %q with the refusal of the codes that differed as its 1 line", res, err, DeviceEndJoined)
	}
}

func TestAClockAtTheInvitesExpiresEndsTheRunBeforeTheCodeIsRead(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		toExpires func(w *inviteWorld)
	}{
		{"at step 7 when the join is admitted", func(w *inviteWorld) { w.clock.advance(join.InviteLife) }},
		{"at step 11 after the reveal", func(w *inviteWorld) {
			w.inv.onReveal = func(*ownerv1.RevealInviteRequest) { w.clock.advance(join.InviteLife) }
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			_, file := w.madeDevice(t)
			w.deviceJoins(t, file, "")
			tc.toExpires(w)
			const typed = "AAAA-AAAA\n"
			w.in.type_(typed)
			args := joinedArgs(file)
			args.CodeStdin = true
			res, err := w.addDevice(t, args)
			if err != nil || res.End != DeviceEndExpired || w.in.unread() != len(typed) {
				t.Errorf("the run returned %+v, %v with %d bytes of stdin unread, want the end %q and all %d unread", res, err, w.in.unread(), DeviceEndExpired, len(typed))
			}
		})
	}
}

func TestAListedRevealOfThisDeviceCountsOnlyWhenItMeetsItsCommit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		serve   func(t *testing.T, w *inviteWorld, forged *ownerv1.InviteReveal)
		waiting string
		line    string
	}{
		{name: "at the wait over a head that moved", waiting: DeviceWaitHeadMoved, serve: func(t *testing.T, w *inviteWorld, forged *ownerv1.InviteReveal) {
			w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
			w.inv.waitAnswer = func(_ int, s *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
				s.Reveals = []*ownerv1.InviteReveal{forged}
				return s, nil
			}
		}},
		{name: "first after the reveal of this device", line: "no device of yours sealed", serve: func(_ *testing.T, w *inviteWorld, forged *ownerv1.InviteReveal) {
			w.inv.getAnswer = func(s *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
				s.Reveals = []*ownerv1.InviteReveal{forged}
				return s, nil
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			own, _ := ownRead(t, w.world, w.headDoc(t))
			_, file := w.madeDevice(t)
			w.deviceJoins(t, file, "")
			tc.serve(t, w, &ownerv1.InviteReveal{Device: own.Device, Reveal: make([]byte, agentdoc.NonceSize)})
			res, err := w.addDevice(t, joinedArgs(file))
			if (err == nil) != (tc.line == "") || (err != nil && !strings.Contains(err.Error(), tc.line)) || res.Waiting != tc.waiting {
				t.Errorf("the run returned %+v, %v, want the wait %q or the refusal that says %q", res, err, tc.waiting, tc.line)
			}
		})
	}
}

func labelTaken(label, line, read string) func(*policydoc.Doc) {
	return func(d *policydoc.Doc) {
		admin := slices.DeleteFunc(adminKeys(*d), func(k policydoc.AdminKey) bool { return k.Label == label })
		d.AdminKeys = policydoc.NewList(append(admin, policydoc.AdminKey{Key: line, Label: label, Kind: "software"})...)
		if read != "" {
			d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), policydoc.ReadKey{Key: read, Device: label})...)
		}
	}
}

func TestAJoinRefusedAtStep7WhoseCancelReadsApprovedIsJoinedFromTheHead(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	_, file := w.madeDevice(t)
	w.phonePublishes(t, labelTaken(newDevice, keyLineOf(t), ""))
	_, read := ed25519Signer(t)
	d := w.deviceJoins(t, file, read)
	w.inv.cancelAnswer = func(*ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error) {
		if _, err := w.tryNextPolicy(labelTaken(newDevice, keyLine(d.key), read), nil); err != nil {
			return nil, err
		}
		return &ownerv1.CancelInviteResponse{State: ownerv1.InviteState_INVITE_STATE_APPROVED}, nil
	}
	res, err := w.addDevice(t, joinedArgs(file))
	if err != nil || res.End != DeviceEndJoined || !errors.Is(res.Refusal, ErrDeviceRefused) {
		t.Errorf("the run returned %+v, %v, want the end %q with the refusal of the join as its line\n%s", res, err, DeviceEndJoined, w.out)
	}
}

func TestAnEndThatSaysNothingWasAddedIsRefusedWhileTheHeadHoldsTheDevice(t *testing.T) {
	t.Parallel()
	serves := func(w *inviteWorld, label, line string, state ownerv1.InviteState) func(*ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
		return func(s *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
			if _, err := w.tryNextPolicy(labelTaken(label, line, ""), nil); err != nil {
				return nil, err
			}
			s.State = state
			return s, nil
		}
	}
	cancels := func(w *inviteWorld, label, line string, state ownerv1.InviteState) func(*ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error) {
		serve := serves(w, label, line, state)
		return func(*ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error) {
			s, err := serve(&ownerv1.StoredInvite{})
			if err != nil {
				return nil, err
			}
			return &ownerv1.CancelInviteResponse{State: s.GetState()}, nil
		}
	}
	addEnd := func(t *testing.T, w *inviteWorld) string {
		rec, _ := w.addRecord(t, newDevice)
		return rec.End
	}
	waitsAfterTheJoin := func(t *testing.T, w *inviteWorld, published func(d joiningDevice) string) (string, error) {
		_, file := w.madeDevice(t)
		d := w.deviceJoins(t, file, "")
		if res, err := w.addDevice(t, joinedArgs(file)); err != nil || res.Waiting != DeviceWaitCode {
			t.Fatalf("the run that records the join returned %+v, %v, want the wait for the code\n%s", res, err, w.out)
		}
		hook := serves(w, newDevice, published(d), ownerv1.InviteState_INVITE_STATE_EXPIRED)
		w.inv.waitAnswer = func(_ int, s *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) { return hook(s) }
		_, err := w.addDevice(t, joinedArgs(file))
		return addEnd(t, w), err
	}
	tests := []struct {
		name  string
		label string
		run   func(t *testing.T, w *inviteWorld) (string, error)
	}{
		{"the wait reads cancelled, with no join recorded", newDevice, func(t *testing.T, w *inviteWorld) (string, error) {
			_, file := w.madeDevice(t)
			d := w.deviceJoins(t, file, "")
			hook := serves(w, newDevice, keyLine(d.key), ownerv1.InviteState_INVITE_STATE_CANCELLED)
			w.inv.waitAnswer = func(_ int, s *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) { return hook(s) }
			_, err := w.addDevice(t, joinedArgs(file))
			return addEnd(t, w), err
		}},
		{"the wait reads expired, with the join recorded", newDevice, func(t *testing.T, w *inviteWorld) (string, error) {
			return waitsAfterTheJoin(t, w, func(d joiningDevice) string { return keyLine(d.key) })
		}},
		{"the wait reads expired, with the join recorded and another key published under the label", newDevice, func(t *testing.T, w *inviteWorld) (string, error) {
			return waitsAfterTheJoin(t, w, func(joiningDevice) string { return keyLineOf(t) })
		}},
		{"device approve's listing shows the invite cancelled", deviceLabel, func(t *testing.T, w *inviteWorld) (string, error) {
			d := w.holdDeviceInvite(t, w.followed(t), "", "")
			w.inv.reopen(t, d.id)
			if res, err := w.approveDevice(t, "", nil); err != nil || res.Waiting != DeviceWaitJoin {
				t.Fatalf("the first run returned %+v, %v, want the wait for the join\n%s", res, err, w.out)
			}
			w.inv.setState(t, d.id, ownerv1.InviteState_INVITE_STATE_CANCELLED)
			w.inv.getAnswer = serves(w, deviceLabel, keyLineOf(t), ownerv1.InviteState_INVITE_STATE_CANCELLED)
			_, err := w.approveDevice(t, d.id, nil)
			rec, _ := w.approveRecord(t, deviceLabel, d.id)
			return rec.End, err
		}},
		{"device approve's --cancel reads cancelled", deviceLabel, func(t *testing.T, w *inviteWorld) (string, error) {
			d := w.holdDeviceInvite(t, w.followed(t), "", "")
			w.inv.reopen(t, d.id)
			w.inv.cancelAnswer = cancels(w, deviceLabel, keyLineOf(t), ownerv1.InviteState_INVITE_STATE_CANCELLED)
			_, err := w.approveDevice(t, "", func(a *DeviceArgs) { a.Cancel = true })
			rec, _ := w.approveRecord(t, deviceLabel, d.id)
			return rec.End, err
		}},
		{"device add's --cancel reads expired", newDevice, func(t *testing.T, w *inviteWorld) (string, error) {
			_, file := w.madeDevice(t)
			w.inv.cancelAnswer = cancels(w, newDevice, keyLineOf(t), ownerv1.InviteState_INVITE_STATE_EXPIRED)
			_, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file, Cancel: true})
			return addEnd(t, w), err
		}},
		{"device add's --cancel reads cancelled over approve-elsewhere, with the join's key published", newDevice, func(t *testing.T, w *inviteWorld) (string, error) {
			other := otherDevice(t, w.headDoc(t))
			w.phonePublishes(t, func(d *policydoc.Doc) { d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), other)...) })
			w.othersDeviceRevealFirst(t, other)
			_, file := w.madeDevice(t)
			d := w.deviceJoins(t, file, "")
			if res, err := w.addDevice(t, joinedArgs(file)); err != nil || res.End != DeviceEndApproveElsewhere {
				t.Fatalf("the first run returned %+v, %v, want the end %q\n%s", res, err, DeviceEndApproveElsewhere, w.out)
			}
			w.inv.cancelAnswer = cancels(w, newDevice, keyLine(d.key), ownerv1.InviteState_INVITE_STATE_CANCELLED)
			_, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file, Cancel: true})
			if end := addEnd(t, w); end != DeviceEndApproveElsewhere {
				return end, err
			}
			return "", err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			end, err := tc.run(t, w)
			if err == nil || !strings.Contains(err.Error(), "holds a device called "+tc.label) {
				t.Errorf("the run returned %v, want the refusal that the head holds the device", err)
			}
			if end != "" {
				t.Errorf("the record holds the end %q, want none", end)
			}
		})
	}
}
