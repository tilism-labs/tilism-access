// Package drive runs the verbs of tlmaccess-apply on a host that a test owns, over a container exec in T1 or an ssh
// session in T3. It starts nothing by itself: the caller gives it the [Runner] of a host that is up.
package drive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/spool/pushanswer"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const (
	// SyncAccount is the account of tlmaccess-syncd, whose uid must own what sync writes.
	SyncAccount = "tilism-access"
	SpoolDir    = "/var/lib/tilism-access"
	HostKeyPub  = "/etc/ssh/ssh_host_ed25519_key.pub"
)

// Runner runs 1 command on the host as the account that the command names, root when it names none, and returns what it
// printed. A command that exits nonzero is a result, and a failure to run it at all is an error.
type Runner interface {
	Exec(ctx context.Context, cmd lab.Cmd) (lab.Result, error)
}

type Host struct {
	Runner Runner
	Apply  string
}

// AsSync is a command that runs as the sync account, which is the only account that may write the inbox and sync/.
func AsSync(stdin []byte, argv ...string) lab.Cmd {
	return lab.Cmd{User: SyncAccount, Stdin: stdin, Argv: argv}
}

func (h Host) Verb(ctx context.Context, stdin []byte, verb string) (lab.Result, error) {
	res, err := h.Runner.Exec(ctx, lab.Cmd{Stdin: stdin, Argv: []string{h.Apply, verb}})
	if err != nil {
		return res, fmt.Errorf("drive: %s %s: %w", h.Apply, verb, err)
	}
	return res, nil
}

// Receive runs receive as root with each of lines, followed by an LF, as its standard input, as `ssh HOST sudo -n
// tlmaccess-apply receive` gives it. The result is the verb's own, exit status and standard output included.
func (h Host) Receive(ctx context.Context, lines ...[]byte) (lab.Result, error) {
	return h.Verb(ctx, append(bytes.Join(lines, []byte{'\n'}), '\n'), "receive")
}

// Answer decodes the answer that a receive run printed, 1 line in canonical form, as the owner's tool does, and fails
// with what it printed when it is none. It is advisory, since only the applied report that the host signs says what it
// runs.
func Answer(res lab.Result) (pushanswer.Answer, error) {
	line, ok := bytes.CutSuffix(res.Stdout, []byte{'\n'})
	var got pushanswer.Answer
	err := errors.New("it does not end in a line end")
	if ok {
		got, err = pushanswer.Decode(line)
	}
	if err != nil {
		return pushanswer.Answer{}, fmt.Errorf("drive: the answer is not a push answer (%w), exit %d:\nstdout %s\nstderr %s", err, res.Exit, res.Stdout, res.Stderr)
	}
	return got, nil
}

func (h Host) must(ctx context.Context, cmd lab.Cmd) ([]byte, error) {
	res, err := h.Runner.Exec(ctx, cmd)
	switch {
	case err != nil:
		return nil, fmt.Errorf("drive: %s: %w", strings.Join(cmd.Argv, " "), err)
	case res.Exit != 0:
		return nil, fmt.Errorf("drive: %s exited %d:\n%s", strings.Join(cmd.Argv, " "), res.Exit, res.Combined())
	}
	return res.Stdout, nil
}

func decode(res lab.Result, into any) error {
	if err := json.Unmarshal(res.Stdout, into); err != nil {
		return fmt.Errorf("drive: the answer is not JSON (%w), exit %d:\nstdout %s\nstderr %s", err, res.Exit, res.Stdout, res.Stderr)
	}
	return nil
}

// Enrolled is the keys that enroll answered with: sshd's ed25519 host key, the key that the host signs its reports
// with, and DelegatePub, which is nil unless the host holds a delegate key.
type Enrolled struct {
	HostPub, ReportPub, DelegatePub ssh.PublicKey
}

// Enrol runs enroll on the anchor and requires the host_pub that it answers to be the host's own ed25519 host key.
func (h Host) Enrol(ctx context.Context, anchor []byte) error {
	_, err := h.EnrolKeys(ctx, anchor)
	return err
}

// EnrolKeys is [Host.Enrol] that also returns what enroll answered, for a test that signs the host's key document for a
// coordinator.
func (h Host) EnrolKeys(ctx context.Context, anchor []byte) (Enrolled, error) {
	res, err := h.Verb(ctx, anchor, "enroll")
	if err != nil {
		return Enrolled{}, err
	}
	if res.Exit != 0 {
		return Enrolled{}, fmt.Errorf("drive: enroll exited %d:\nstdout %s\nstderr %s", res.Exit, res.Stdout, res.Stderr)
	}
	got, err := hostanchor.DecodeEnrolled(bytes.TrimSuffix(res.Stdout, []byte("\n")))
	if err != nil {
		return Enrolled{}, fmt.Errorf("drive: the answer of enroll is not one that Tilism Access reads: %w\nstdout %s", err, res.Stdout)
	}
	want, err := h.must(ctx, lab.Cmd{Argv: []string{"cat", HostKeyPub}})
	if err != nil {
		return Enrolled{}, err
	}
	if line := string(ssh.MarshalAuthorizedKey(got.HostPub)); !sameKey(line, string(want)) {
		return Enrolled{}, fmt.Errorf("drive: enroll reported the host key %q, and %s holds %q", strings.TrimSpace(line), HostKeyPub, strings.TrimSpace(string(want)))
	}
	return Enrolled{HostPub: got.HostPub, ReportPub: got.ReportPub, DelegatePub: got.DelegatePub}, nil
}

// Build is the build ID of the tlmaccess-apply on the host, which apply refuses an envelope without.
func (h Host) Build(ctx context.Context) (string, error) {
	res, err := h.Verb(ctx, nil, "version")
	if err != nil {
		return "", err
	}
	var got struct {
		Build string `json:"build"`
	}
	if err := decode(res, &got); err != nil {
		return "", err
	}
	if got.Build == "" {
		return "", fmt.Errorf("drive: %s version prints no build", h.Apply)
	}
	return got.Build, nil
}

// Deliver puts entry in the inbox as sync does: written whole into sync/ by the sync account, then renamed into inbox/
// within the same filesystem, so that it appears complete. Each entry needs a name of its own.
func (h Host) Deliver(ctx context.Context, name string, entry []byte) error {
	if _, err := h.must(ctx, AsSync(entry, "tee", SpoolDir+"/sync/"+name)); err != nil {
		return err
	}
	_, err := h.must(ctx, AsSync(nil, "mv", SpoolDir+"/sync/"+name, SpoolDir+"/inbox/"+name))
	return err
}

// RequireApplied runs apply once, as the 1-shot trigger does, and requires its answer to name hash as applied with nothing
// refused. A first document is applied only after the lockout checks and the login probe pass, so this shows both.
func (h Host) RequireApplied(ctx context.Context, hash string) error {
	res, err := h.Verb(ctx, nil, "run")
	if err != nil {
		return err
	}
	var got struct {
		Applied string   `json:"applied"`
		Refused []string `json:"refused"`
		Skipped string   `json:"skipped"`
	}
	if err := json.Unmarshal(res.Stdout, &got); err == nil && res.Exit == 0 && got.Applied == hash && len(got.Refused) == 0 {
		return nil
	}
	status, _ := h.Verb(ctx, nil, "status")
	return fmt.Errorf("drive: run exited %d and applied %q, want %s applied with nothing refused:\nanswer %s\nstderr %s\nstatus %s",
		res.Exit, got.Applied, hash, res.Stdout, res.Stderr, status.Stdout)
}

// LastApplied is the newest applied report, read through root's status, which prints outbox/applied.json as it is.
func (h Host) LastApplied(ctx context.Context) (hostreport.AppliedReport, error) {
	res, err := h.Verb(ctx, nil, "status")
	if err != nil {
		return hostreport.AppliedReport{}, err
	}
	if res.Exit != 0 {
		return hostreport.AppliedReport{}, fmt.Errorf("drive: status exited %d:\nstdout %s\nstderr %s", res.Exit, res.Stdout, res.Stderr)
	}
	sealed, err := wire.ParseSealed(bytes.TrimSpace(res.Stdout))
	if err != nil {
		return hostreport.AppliedReport{}, fmt.Errorf("drive: status printed no sealed report (%w):\n%s", err, res.Stdout)
	}
	last, err := report.Last(sealed)
	if err != nil {
		return hostreport.AppliedReport{}, fmt.Errorf("drive: %w", err)
	}
	return last, nil
}

// RequireDenialInForce requires the report to hold the cap network-denied and no notice of a `network-denial-` kind. A
// notice means that the run's sandbox did not hold, which is a finding for the host's piece and never a reason to loosen
// this check.
func RequireDenialInForce(r hostreport.AppliedReport) error {
	var notices []string
	for _, f := range r.Refused.All() {
		if strings.HasPrefix(f.Kind, "network-denial-") {
			notices = append(notices, f.Kind+": "+f.Text)
		}
	}
	if !canon.ListHas(r.Caps, "network-denied") || len(notices) != 0 {
		return fmt.Errorf("drive: the applied report has the caps %v and the denial notices %q; want the cap network-denied and no notice", r.Caps, notices)
	}
	return nil
}

func sameKey(a, b string) bool {
	ka, _, _, _, err := ssh.ParseAuthorizedKey([]byte(a))
	if err != nil {
		return false
	}
	kb, _, _, _, err := ssh.ParseAuthorizedKey([]byte(b))
	if err != nil {
		return false
	}
	return bytes.Equal(ka.Marshal(), kb.Marshal())
}
