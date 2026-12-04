package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/names"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	signinStopConfirm = "confirm-account"
	signinStopExpired = "expired"
)

// handleLife is how long the coordination service keeps a sign-in handle live after the redeem that answered it. This
// device records the end that its own clock gives the handle, so that a yes after it says to start the sign-in again and
// sends nothing.
const handleLife = 60 * time.Second

const maxSigninJoinFile = 4 << 10

var errStartAgain = errors.New("this sign-in can't be used any more, so nothing was sent. Start the sign-in again")

// signinJoinHandle is what the redeem keeps for the owner's yes. Its one-use handle is carried by no output.
type signinJoinHandle struct {
	V           int    `json:"v"`
	Handle      string `json:"handle"`
	Tenant      string `json:"tenant"`
	Expires     int64  `json:"expires"`
	HeadVersion uint64 `json:"head_version"`
	HeadHash    string `json:"head_hash"`
	URL         string `json:"url"`
	Pin         string `json:"pin"`
	Label       string `json:"label"`
}

// signinJoinAccount is the account that the redeem found, every field of which is the coordination service's word, so it is
// `verified` false. Each admin label is Go-quoted, because the service writes it.
type signinJoinAccount struct {
	Verified    bool     `json:"verified"`
	Tenant      string   `json:"tenant"`
	Name        string   `json:"name"`
	CreatedAt   string   `json:"created_at"`
	AdminLabels []string `json:"admin_labels"`
}

type signinJoinFinishDoc struct {
	V       int                `json:"v"`
	Account *signinJoinAccount `json:"account"`
	Stop    string             `json:"stop"`
}

// redeemSigninJoin removes the begin's run file before anything is sent, so that its verifier is used once, and redeems the
// code at the run file's service. It prints the account that the service named with the stop `confirm-account`. No run file, or
// a code that the service refuses as spent or as no live code, is the stop `expired`.
func (p Publisher) redeemSigninJoin(ctx context.Context, in machine.SetupInput) error {
	lock, err := in.Lock.LockOwner(in.Paths)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	owner := in.Paths.Owner
	run, found, err := takeSigninJoinRun(owner)
	switch {
	case err != nil:
		return err
	case !found:
		return p.signinJoinStop(nil, signinStopExpired, errStartAgain)
	}
	code, err := p.signinJoinCode(in.SigninJoin)
	if err != nil {
		return err
	}
	service, err := signinJoinService(run.URL, run.Pin)
	if err != nil {
		return err
	}
	resp, err := coordinator.RedeemJoinCode(ctx, service, &ownerv1.RedeemJoinCodeRequest{Code: string(code), CodeVerifier: run.Verifier})
	switch {
	case coordinator.Unauthenticated(err):
		return p.signinJoinStop(nil, signinStopExpired, errStartAgain)
	case err != nil:
		return fmt.Errorf("the coordination service did not redeem the sign-in, so nothing was sent: %w", err)
	}
	kept := signinJoinHandle{V: 1, Handle: resp.GetHandle(), Tenant: resp.GetTenant(), Expires: p.Admin.Now().Add(handleLife).Unix(),
		HeadVersion: resp.GetHeadVersion(), HeadHash: resp.GetHeadHash(), URL: run.URL, Pin: run.Pin, Label: run.Label}
	raw, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	if err := localstate.WriteFile(filepath.Join(owner, localstate.SigninJoinHandleFile), raw); err != nil {
		return err
	}
	return p.signinJoinStop(foundAccount(resp), signinStopConfirm, nil)
}

// foundAccount is the account of resp, whose tenant ID, 1 to 16 admin labels and creation time from 1 to 2^53-1 the wire's
// check already held to their grammars.
func foundAccount(resp *ownerv1.RedeemJoinCodeResponse) *signinJoinAccount {
	labels := make([]string, 0, len(resp.GetAdminLabels()))
	for _, l := range resp.GetAdminLabels() {
		labels = append(labels, canon.Quote([]byte(l)))
	}
	created := time.Unix(int64(resp.GetCreatedAt()), 0) //nolint:gosec // G115: RedeemJoinCodeResponse.Validate holds created_at to 2^53-1
	return &signinJoinAccount{Tenant: resp.GetTenant(), Name: names.AccountName(resp.GetTenant()), CreatedAt: jsondoc.Time(created), AdminLabels: labels}
}

// signinJoinStop prints the finish's document with acct and stop, beside line on stderr when it is not nil. It exits 3,
// the exit of a run that stops for the app.
func (p Publisher) signinJoinStop(acct *signinJoinAccount, stop string, line error) error {
	if line != nil {
		say(p.Admin.Err, "tilism: %v\n", line)
	}
	if err := jsondoc.Write(p.Admin.Out, signinJoinFinishDoc{V: 1, Account: acct, Stop: stop}); err != nil {
		return err
	}
	return machine.ErrSetupWaiting
}

// takeSigninJoinRun removes the run file before it returns the run, so that its verifier is used once. A file that is not a
// run's is refused and stays, so that the owner can see it.
func takeSigninJoinRun(owner string) (run signinJoinRun, found bool, err error) {
	path := filepath.Join(owner, localstate.SigninJoinVerifierFile)
	f, err := localstate.OpenPrivateFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return signinJoinRun{}, false, nil
	case err != nil:
		return signinJoinRun{}, false, err
	}
	defer func() { _ = f.Close() }()
	if err := decodeStrict(io.LimitReader(f, maxSigninJoinFile), &run); err != nil || run.V != signinJoinRunVersion {
		return signinJoinRun{}, false, fmt.Errorf("the sign-in join's run file %s is not one that tilism init --join-signin --begin wrote. Move it away", path)
	}
	if err := os.Remove(path); err != nil {
		return signinJoinRun{}, false, fmt.Errorf("the sign-in join's run file could not be removed, so its code was not redeemed: %w", err)
	}
	return run, true, nil
}

func decodeStrict(r io.Reader, v any) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// signinJoinCode reads the code that the sign-in's completion carried by [localstate.ReadCodeInput], the 1 bounded reader of
// a code. No error repeats a byte of it.
func (p Publisher) signinJoinCode(f *machine.SigninJoinFlags) ([]byte, error) {
	if f.AppCodeStdin {
		return localstate.ReadCodeInput(p.Admin.In)
	}
	file, err := localstate.OpenPrivateFile(f.AppCodeFile)
	if err != nil {
		return nil, fmt.Errorf("the sign-in's code can't be read, so nothing was sent: %w", err)
	}
	defer func() { _ = file.Close() }()
	return localstate.ReadCodeInput(file)
}
