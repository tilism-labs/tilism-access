//go:build unix

package install

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/e2e/drive"
	"github.com/tilism-labs/tlmaccess/e2e/journey"
	"github.com/tilism-labs/tlmaccess/e2e/lab"
	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/cmdtab"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/readagent"
	"github.com/tilism-labs/tlmaccess/internal/followerstore"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

const (
	// phoneLabel is the label of the second owner device, which `device add` names and which is lost.
	phoneLabel = "phone"
	// backupLabel is the recovery key that recovers the account on the fresh device, 1 of the 2 that init owner makes
	// (internal/client/keys, recoveryLabels). The recovered device's admin key is that key, under that label.
	backupLabel = "recovery-1"
)

// The prompts and lines of tlmaccess that the lost-device journey reads, written out here as the second reading of
// internal/client/publish (deviceadd.go, deviceapprove.go, devicejointerminal.go, keyrevoke.go and recover.go).
const (
	promptDeviceCode = "Type the pairing code that the new device shows: "
	promptRevoke     = "Revoke this key and publish the policy without it? [y/N] "
	// promptCarry is the question of [Publisher.carryChoice] (carry.go) about the records that a change signs again. It
	// starts after the count, "Keep the 1 revocation" or "Keep the 2 revocations", so that the rule holds for any count.
	promptCarry = "that this change signs again? Answer y to keep them all, n to drop them all, or c to choose. [Y/n/c] "
	// promptRetire is the question of review.go about retiring the records of the account's offers. It starts after the
	// count, "Retire all 1 records?", so that the rule holds for any count. The journey checks no owner record.
	promptRetire = " records? [a]ll, [c]hoose one by one or [n]o: "
	// deviceTokenNotice ends what `device add` says after it prints the token, so a run that has reached it has printed
	// the whole token.
	deviceTokenNotice = "The token is a secret that works once.\n" //nolint:gosec // G101: a sentence that tlmaccess prints, not a credential
	// devicePairingNotice ends the line of the new device that shows the pairing code, after the owner device that it
	// is typed on.
	devicePairingNotice = " to approve this device.\n"
)

// promptOwnerLost is the question of `init --recover` about the owner device's admin key. The recovery asks it of each
// admin key that a read key of the head names as its device, so it is the 1 question when the head holds no key of the
// phone.
var promptOwnerLost = "Is the device of the admin key " + canon.Quote([]byte(journeyOwnerLabel)) + " lost? [y/N] "

// TestJourneyLostDevice is the owner's lost-device story, through the Terminal forms of tlmaccess, with the real tlmaccess, a
// real coordinator and a real sshd. The owner sets up as in [TestJourneyOwner] and enrols web1. A second owner device,
// the phone, joins by `device add` on the owner device and `init --token-file` on the phone, and logs in to web1 with a
// certificate that its own admin key signed, over an ssh config that the journey writes, because a joined device can't
// pin web1. The phone is lost: `key revoke phone` on the owner device publishes the policy without its admin key and
// read key, web1 applies it, and sshd refuses the phone's certificate, which is still valid, while web1's keys file
// holds no line of its signer and web1's KRL comes to revoke that signer. The owner device still logs in. Then
// every owner device is lost, and a fresh device recovers the account with `init --recover` and a recovery key, which
// revokes the owner device's key and keeps the revocation of the phone's, which the owner record of `key revoke` made.
// web1 applies the recovered policy and its KRL still holds the phone's admin key. The fresh device pins web1 by the
// fingerprint that the owner reads on web1, and logs in to web1 through the ssh config that its login writes, with a
// certificate that the recovery key signed. It needs a coordinator, so without COORDINATOR_BIN it skips, and with
// TLA_REQUIRE_COORDINATOR=1 it fails (journey.Required). `make floor` runs it, by its name, with the inputs that
// [TestJourneyOwner] names.
//
// The refusal of the phone's admin key is asserted at web1, because that key's only use after the revoke is to sign an
// owner certificate, which only a server checks. The coordinator never sees an ssh login, and a document that the phone
// signed is no step of this story.
//
// After a full recovery the servers keep fetching and applying, because the coordinator keeps each host's fetcher binding
// when its host key document stops counting (spec/hostreport.md, "The rules of the host key document", rule 10). Their
// reports are refused, because the admin key that signed web1's host key document is no admin key of the recovered head
// (rule 9), and a full recovery vouches for no host again (the recovery design, D5 and call 8.4) until access#339. So
// status never counts web1 as applied after the recovery, and the step after it reads web1's applied version on web1,
// from the applied report that root's `tlmaccess-apply status` prints, and holds status to web1 as never reported.
//
// A full recovery leaves the fresh device with no pin of web1, because a key that the recovery dropped signed web1's host
// certificate and key document, so the recovery's end tells the owner to read web1's fingerprint on web1 and run `host add
// web1 --fingerprint`. The journey takes those steps as the owner would, and the login after them has to write web1 into
// tlmaccess's own ssh config.
//
// The 3 owner devices are 3 tlmaccess children with homes of their own, on the same pseudo-terminal rules, and every key
// file that a device makes has the journey's passphrase. The fresh device is given the recovery key's 2 files as the
// owner kept them offline, copied from the owner device before the journey takes the owner device for lost.
func TestJourneyLostDevice(t *testing.T) {
	j := newLostDeviceJourney(t)
	journey.Journey{Name: "lost device", Steps: []journey.Step{
		{Name: "init owner makes the owner key and the 2 recovery keys", Run: j.initOwner},
		{Name: "the operator makes the account and init owner takes its token", Run: j.takeAccount},
		{Name: "publish makes the first policy", Run: j.firstPublish},
		{Name: "host add pins web1 on its fingerprint, installs it and enrols it", Run: j.hostAddWeb},
		{Name: "web1 applies the policy that names it", Run: j.hostApplies},
		{Name: "device add and the phone's init run together, and the owner's code approves the join", Run: j.phoneJoins},
		{Name: "the head lists the phone's admin key and read key", Run: j.headListsPhone},
		{Name: "web1 applies the policy that lists the phone", Run: j.hostApplies},
		{Name: "login on the phone signs a certificate with the phone's own admin key", Run: j.phoneLogsIn},
		{Name: "web1 accepts the phone's certificate over an ssh that trusts web1's host key", Run: j.hostAcceptsPhone},
		{Name: "the phone is lost, and key revoke on the owner device publishes the policy without its keys", Run: j.revokePhone},
		{Name: "the head no longer lists the phone's admin key or read key", Run: j.headDropsPhone},
		{Name: "web1 applies the policy without the phone", Run: j.hostApplies},
		{Name: "sshd refuses the phone's certificate, which is still valid, the keys file lacks its signer, and the KRL revokes it", Run: j.hostRefusesPhone},
		{Name: "the owner device still logs in", Run: j.ownerLogsIn},
		{Name: "every owner device is lost, and init --recover on a fresh device recovers the account", Run: j.recoverOnFresh},
		{Name: "the head lists the fresh device and no longer the owner device", Run: j.headListsFresh},
		{Name: "web1's own applied report reaches the version that the recovered head expects, and status shows web1 as never reported", Run: j.hostAppliesUnreported},
		{Name: "web1's KRL still revokes the phone's admin key after the recovered policy applies", Run: j.krlKeepsPhone},
		{Name: "host add pins web1 by its fingerprint after the recovery", Run: j.freshPinsWeb},
		{Name: "the fresh device logs in to web1 through tlmaccess's ssh config with a certificate that the recovery key signed", Run: j.freshLogsIn},
	}, OnFail: j.failureState}.Test(t)
}

// lostDeviceJourney is the owner's journey, whose tlmaccess is the owner device, with the 2 other owner devices and what
// an earlier step made for a later one.
type lostDeviceJourney struct {
	*ownerJourney
	phone, fresh ownerDevice
	freshScratch string        // the fresh device's private directory, in the journey's scratch, which holds the recovery key's files
	phoneAdmin   ssh.PublicKey // the phone's admin key, as the head that its join published lists it
	phoneSSH     string        // the ssh config of the phone's certificate, which [lostDeviceJourney.writePhoneSSHConfig] wrote
	// phoneAdminLine is the line of phoneAdmin, for [lostDeviceJourney.failureState], which may run beside a step.
	phoneAdminLine atomic.Pointer[string]
}

// newLostDeviceJourney builds what the steps need and fails or skips the test when it cannot, as [newAgentJourney]
// does.
func newLostDeviceJourney(t *testing.T) *lostDeviceJourney {
	t.Helper()
	j := &lostDeviceJourney{ownerJourney: newJourneyBase(t, requiredInputs(t))}
	j.freshScratch = mkdir(t, j.scratch, "fresh")
	j.startHost()
	j.startOwner()
	j.phone = j.newDevice(phoneLabel)
	j.fresh = j.newDevice("")
	return j
}

// newDevice makes an owner device's tlmaccess, with a home of its own that is made as the owner's is, so that its holders'
// sockets fit too, and ends its holders with the test. keyFile is the device's [ownerDevice] keyFile. The device's ssh
// has the owner's first-contact key in an agent of its own, as the owner device's has, because the owner's own ssh
// access comes with them to every device and `host add` probes a server with it.
func (j *lostDeviceJourney) newDevice(keyFile string) ownerDevice {
	t := j.t
	home := journey.Home(t)
	if err := holderSocketsFit(home); err != nil {
		t.Fatal(err)
	}
	tl, err := j.newTilism(j.inputs.tilismBin, home, "SSH_AUTH_SOCK="+j.holdFirstContactKey())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { removeHolderSockets(journey.OwnerDir(home)) })
	return ownerDevice{tilism: tl, home: home, keyFile: keyFile}
}

// phoneJoins is the owner device's `device add phone` and the phone's `init --token-file` at once, each on its own
// terminal, as [agentJourney.agentJoins] is for an agent: the device token that the owner's output shows is put in a
// file for the phone, and the pairing code that the phone shows is typed at the owner's question. The phone makes its
// admin key in a key file.
func (j *lostDeviceJourney) phoneJoins(ctx context.Context) error {
	tokenFile := filepath.Join(j.scratch, "phone.token")
	tokenTaken := make(chan struct{})
	codes := make(chan string, 1)
	owner := func(ctx context.Context) error {
		takeToken := journey.Watch(deviceTokenNotice, func(seen []byte) error {
			token, err := journey.ParseDeviceToken(seen)
			if err != nil {
				return err
			}
			if err := journey.WriteDeviceToken(tokenFile, token); err != nil {
				return err
			}
			close(tokenTaken)
			return nil
		})
		takeToken.Max = 1
		_, err := j.run(ctx, 0, []string{phoneLabel + " is in your policy"}, []journey.Rule{
			takeToken,
			{Prompt: promptDeviceCode, Max: 1, Reply: func([]byte) (string, error) { return awaitCode(ctx, codes) }},
			journey.Typed(promptSign, "y"),
		}, "device", "add", phoneLabel)
		return err
	}
	phone := func(ctx context.Context) error {
		select {
		case <-tokenTaken:
		case <-ctx.Done():
			return ctx.Err()
		}
		showCode := journey.Watch(devicePairingNotice, func(seen []byte) error {
			code, err := journey.ParseDevicePairingCode(seen)
			if err != nil {
				return err
			}
			codes <- code
			return nil
		})
		showCode.Max = 1
		_, err := j.runOn(ctx, j.phone, 0, []string{"This device is joined as " + phoneLabel}, []journey.Rule{
			journey.Typed(promptAccount, "y"),
			journey.Typed(promptKeyKind, "3"), // a key file, as the owner device's
			journey.Typed(promptInclude, "n"),
			showCode,
		}, "init", "--token-file", tokenFile)
		return err
	}
	return journey.Together(ctx, owner, phone)
}

// headListsPhone holds the owner device's head to the join: it lists the phone's admin key and a read key of the phone.
// It keeps the admin key, which the later steps prove the phone's certificate signed by and the revoke drops.
func (j *lostDeviceJourney) headListsPhone(ctx context.Context) error {
	doc, err := storedHead(ctx, j.self())
	if err != nil {
		return err
	}
	admin, reads := deviceKeys(doc, phoneLabel)
	if admin == "" || reads == 0 {
		return fmt.Errorf("the head, version %d, lists the phone with %s and %d read keys, want its admin key and a read key", doc.Version, adminWords(admin), reads)
	}
	if j.phoneAdmin, _, _, _, err = ssh.ParseAuthorizedKey([]byte(admin)); err != nil {
		return fmt.Errorf("the phone's admin key in the head: %w", err)
	}
	j.phoneAdminLine.Store(&admin)
	return nil
}

// phoneLogsIn is `tlmaccess login` on the phone, whose certificate has to be signed by the phone's own admin key, so that
// the refusal after the revoke is a refusal of that key. A joined device holds no pin of web1 and no policy.yaml, so
// `host add` can't pin it there, and the login leaves web1 out of the ssh config that it writes. The certificate covers
// web1 all the same, because its principals come from the head and not from the pins.
func (j *lostDeviceJourney) phoneLogsIn(ctx context.Context) error {
	if _, err := j.runOn(ctx, j.phone, 0, []string{"Signed in to 1 servers until"}, nil, "login"); err != nil {
		return err
	}
	cert, err := readCertificate(ownerCertPath(j.phone))
	if err != nil {
		return err
	}
	return requireSignedBy(cert, j.phoneAdmin, "the phone's admin key")
}

// hostAcceptsPhone is the phone's ssh to web1 with the certificate of its login, through the config that
// [lostDeviceJourney.writePhoneSSHConfig] writes, and the check that sshd accepted that certificate. It is what makes
// the refusal after the revoke a proof: the same certificate, through the same config, logs in before it.
func (j *lostDeviceJourney) hostAcceptsPhone(ctx context.Context) error {
	config, err := j.writePhoneSSHConfig(ctx)
	if err != nil {
		return err
	}
	j.phoneSSH = config
	_, err = j.sshWithCertificateThrough(ctx, j.phone, config)
	return err
}

// writePhoneSSHConfig writes the phone's ssh config for web1 and a known_hosts with web1's host key, read on web1, in
// the journey's scratch, and returns the config's path. It is a test-only stand-in for the block that the phone's login
// would write if the phone could pin web1 (#1545): it has that block's options (internal/client/sshconfig, write.go)
// without the `ensure` that renews the certificate, so the certificate that sshd sees is the one that phoneLogsIn read.
func (j *lostDeviceJourney) writePhoneSSHConfig(ctx context.Context) (string, error) {
	hostKey, err := j.host.hostKey(ctx)
	if err != nil {
		return "", err
	}
	owner := journey.OwnerDir(j.phone.home)
	holder, err := readagent.LoginSocketPath(owner)
	if err != nil {
		return "", err
	}
	knownHosts := filepath.Join(j.scratch, "phone.known_hosts")
	if err := os.WriteFile(knownHosts, append([]byte(journeyHost+" "), ssh.MarshalAuthorizedKey(hostKey)...), 0o600); err != nil {
		return "", err
	}
	quoted := func(path string) string { return `"` + path + `"` }
	config := filepath.Join(j.scratch, "phone.ssh_config")
	lines := []string{
		"Host " + journeyHost,
		"HostName " + j.address,
		"User " + journeyAccount,
		"HostKeyAlias " + journeyHost,
		"HostKeyAlgorithms " + hostKey.Type(),
		"IdentityFile " + quoted(filepath.Join(owner, filepath.FromSlash(localstate.LoginPubFile))),
		"CertificateFile " + quoted(ownerCertPath(j.phone)),
		"IdentityAgent " + quoted(holder),
		"UserKnownHostsFile " + quoted(knownHosts),
		"IdentitiesOnly yes", "ForwardAgent no", "GlobalKnownHostsFile /dev/null", "StrictHostKeyChecking yes", "UpdateHostKeys no",
	}
	if err := os.WriteFile(config, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return "", err
	}
	return config, nil
}

// revokePhone is `key revoke phone` on the owner device. The phone made no change of its own, so the review offers
// nothing, and the run asks to confirm the drop and the publish. It is done only once the head that the owner device
// stored lacks the key, which is when it says that it published the policy without it.
func (j *lostDeviceJourney) revokePhone(ctx context.Context) error {
	_, err := j.run(ctx, 0, []string{"Published the policy without the key " + canon.Quote([]byte(phoneLabel))}, []journey.Rule{
		journey.Typed(promptRevoke, "y"),
		journey.Typed(promptSign, "y"),
	}, "key", "revoke", phoneLabel)
	return err
}

func (j *lostDeviceJourney) headDropsPhone(ctx context.Context) error {
	doc, err := storedHead(ctx, j.self())
	if err != nil {
		return err
	}
	if admin, reads := deviceKeys(doc, phoneLabel); admin != "" || reads > 0 {
		return fmt.Errorf("the head, version %d, still lists the phone with %s and %d read keys", doc.Version, adminWords(admin), reads)
	}
	return nil
}

// hostRefusesPhone is the phone's ssh to web1 again, with the certificate that its admin key signed and the config that
// web1 accepted it through ([lostDeviceJourney.hostAcceptsPhone]), while the certificate is still valid. It holds 3
// things in turn.
//
// The first is that sshd refuses the certificate. The ssh has to end in exit 255, which is ssh's own failure, so no
// shell ran, and sshd has to log a failed login with this certificate, which ties the exit to sshd. That line does not
// say which guard refused the login.
//
// The second is the guard that refuses it as soon as web1 applies the policy without the phone: that policy renders no
// cert-authority line of the phone's admin key in the keys file of the account (internal/host/render, adminLines), so
// sshd trusts no CA of the certificate. The step holds the keys file to no line of the key.
//
// The third is the KRL. key revoke posts an owner record with a key entry of the phone's admin key before it
// publishes, and a host skips that entry while the key is an admin key and renders it into the KRL once a policy
// without the key applies (spec/revocation.md, "The owner exception" and "Cutting an admin key by record"). The record
// reaches web1 on the Fetch rounds that bring the policy (spec/proto.md, `Fetch`), so the step waits for the KRL that
// sshd -T names to hold the key for as long as a host gets to apply a document ([appliedTimeout]).
func (j *lostDeviceJourney) hostRefusesPhone(ctx context.Context) error {
	untrusted := j.host.failedCertificate(journeyAccount, "the policy without the phone's admin key")
	if err := requireSSHRefused(ctx, ownerSSHEnv(j.phone), j.phoneSSH, journeyHost, ownerCertPath(j.phone), untrusted); err != nil {
		return err
	}
	if err := j.host.requireKeysFileLacks(ctx, journeyAccount, j.phoneAdmin); err != nil {
		return err
	}
	return j.host.waitKRLHolds(ctx, ssh.MarshalAuthorizedKey(j.phoneAdmin), phoneAdminOnHost, "the phone's admin key")
}

// phoneAdminOnHost is where [lostDeviceJourney.hostRefusesPhone] and [lostDeviceJourney.failureState] put the phone's
// admin key on web1, for `ssh-keygen -Q` to ask the KRL about.
const phoneAdminOnHost = "/root/journey-phone-admin.pub"

// failureState is the owner journey's state of its servers ([ownerJourney.failureState]) and, once a step has read the
// phone's admin key from the head, what web1 holds of it ([sysvHost.trustState]), so that a failed refusal says which
// of web1's 2 guards let the phone's certificate through.
func (j *lostDeviceJourney) failureState() string {
	state := j.ownerJourney.failureState()
	line := j.phoneAdminLine.Load()
	if line == nil {
		return state
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(*line))
	if err != nil {
		return state
	}
	ctx, cancel := context.WithTimeout(context.Background(), trustStateTimeout)
	defer cancel()
	trust := "what web1 holds of the phone's admin key " + ssh.FingerprintSHA256(key) + ":\n" +
		j.host.trustState(ctx, journeyAccount, []byte(*line), phoneAdminOnHost)
	return strings.Join(slices.DeleteFunc([]string{state, trust}, func(s string) bool { return s == "" }), "\n")
}

// trustStateTimeout bounds the commands of [sysvHost.trustState], which a failure runs after its step's own deadline.
const trustStateTimeout = time.Minute

// trustState is what web1 holds of the key line, as fingerprints only and never a key: the KRL's verdict on the key by
// `ssh-keygen -Q`, with the key put at onHost, the fingerprints that the KRL lists, the fingerprints of the CAs that
// the keys file of account trusts, and the last of sshd's lines that name the key's fingerprint. Each part that cannot
// be read says why in its place.
func (h *sysvHost) trustState(ctx context.Context, account string, line []byte, onHost string) string {
	key, _, _, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		return "the key does not parse: " + err.Error()
	}
	var b strings.Builder
	part := func(name, text string, err error) {
		if err != nil {
			text = "unread: " + err.Error()
		}
		fmt.Fprintf(&b, "%s:\n%s\n", name, strings.TrimSpace(text))
	}
	krl, err := h.revokedKeysFile(ctx)
	if err == nil {
		err = h.c.Put(ctx, lab.File{Path: onHost, Data: line, Mode: 0o644})
	}
	verdict, listing := "", ""
	if err == nil {
		verdict, err = h.output(ctx, "ssh-keygen", "-Q", "-f", krl, onHost)
	}
	part("the KRL's verdict on the key", verdict, err)
	if err == nil {
		listing, err = h.output(ctx, "sh", "-c", `ssh-keygen -Q -l -f "$1" | grep -E '^#|SHA256:' || true`, "sh", krl)
	}
	part("the KRL lists", listing, err)
	cas, err := h.keysFileCAs(ctx, account)
	part("the CAs of the keys file of "+account, cas, err)
	lines, err := h.sshdLines(ctx, keyScript, ssh.FingerprintSHA256(key))
	part("sshd's lines that name the key", tail([]byte(strings.Join(lines, "\n"))), err)
	return b.String()
}

// keyScript prints sshd's lines about a key that it accepted, failed or found revoked, from the logs that the
// container's syslog writes. A certificate's lines name its CA's fingerprint.
const keyScript = `grep -rIh -e "publickey for" -e "revoked by file" /var/log || true`

// keysFileCAs are the lines of `ssh-keygen -l` over web1's keys file for account ([sysvHost.keysFile]): each line's
// bits, fingerprint, comment and type, and no key. The cert-authority lines are the CAs that sshd trusts for the account.
func (h *sysvHost) keysFileCAs(ctx context.Context, account string) (string, error) {
	file, err := h.keysFile(ctx, account)
	if err != nil {
		return "", err
	}
	return h.output(ctx, "ssh-keygen", "-l", "-f", file)
}

// requireKeysFileLacks holds web1's keys file for account to no line of key. sshd trusts the signer of a certificate
// for the account only by a cert-authority line of that signer in the file, so a file without the key refuses every
// certificate that the key signed. The fingerprints come from `ssh-keygen -l`, whose exit has to be 0, because a file
// that it can't read lists no line and proves nothing.
func (h *sysvHost) requireKeysFileLacks(ctx context.Context, account string, key ssh.PublicKey) error {
	file, err := h.keysFile(ctx, account)
	if err != nil {
		return err
	}
	res, err := h.c.Exec(ctx, lab.Cmd{Argv: []string{"ssh-keygen", "-l", "-f", file}})
	if err != nil {
		return err
	}
	if res.Exit != 0 {
		return fmt.Errorf("ssh-keygen -l over %s exited %d: %s", file, res.Exit, tail([]byte(strings.TrimSpace(res.Combined()))))
	}
	fingerprint := ssh.FingerprintSHA256(key)
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		if fields := strings.Fields(line); len(fields) > 1 && fields[1] == fingerprint {
			return fmt.Errorf("the keys file %s still holds the key %s: %s", file, fingerprint, line)
		}
	}
	return nil
}

// keysFile is web1's keys file for account, which is the first AuthorizedKeysFile that sshd -T names, with %u as
// account.
func (h *sysvHost) keysFile(ctx context.Context, account string) (string, error) {
	out, err := h.output(ctx, "/usr/sbin/sshd", "-T")
	if err != nil {
		return "", err
	}
	for line := range strings.SplitSeq(out, "\n") {
		if files, ok := strings.CutPrefix(line, "authorizedkeysfile "); ok {
			first, _, _ := strings.Cut(strings.TrimSpace(files), " ")
			return strings.ReplaceAll(first, "%u", account), nil
		}
	}
	return "", errors.New("sshd -T names no authorizedkeysfile")
}

// output is argv on web1, and what it printed on both streams. An exit other than 0 is no error here, since `ssh-keygen
// -Q` exits 1 for a key that the KRL revokes, so the exit is part of the text.
func (h *sysvHost) output(ctx context.Context, argv ...string) (string, error) {
	res, err := h.c.Exec(ctx, lab.Cmd{Argv: argv})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s(exit %d)", res.Combined(), res.Exit), nil
}

// ownerLogsIn is a new login of the owner device after the revoke, and its ssh to web1.
func (j *lostDeviceJourney) ownerLogsIn(ctx context.Context) error {
	if err := j.login(ctx); err != nil {
		return err
	}
	return j.sshWithCertificate(ctx)
}

// recoverOnFresh is `init --recover` on the fresh device, with the backup key's files and the account that the operator
// made. It confirms the account, takes the owner device for lost, which is the 1 device that it may ask about
// ([promptOwnerLost]), confirms the revoke of its key, keeps the revocation of the phone's key that the change signs
// again ([promptCarry]), confirms the publish, and ends with the account recovered on this device.
func (j *lostDeviceJourney) recoverOnFresh(ctx context.Context) error {
	backup, err := j.keepBackup()
	if err != nil {
		return err
	}
	acct := j.account
	_, err = j.runOn(ctx, j.fresh, 0, []string{"Your account is recovered on this device."}, []journey.Rule{
		journey.Typed(promptAccount, "y"),
		{Prompt: promptOwnerLost, Max: 1, Reply: func([]byte) (string, error) { return "y", nil }},
		journey.Typed(promptRevoke, "y"),
		journey.Typed(promptCarry, "y"),
		journey.Typed(promptRetire, "n"),
		journey.Typed(promptSign, "y"),
		journey.Typed(promptInclude, "n"),
	}, "init", "--recover", "--key", backup, "--confirm-tenant", acct.Tenant, "--confirm-url", acct.URL, "--confirm-pin", acct.Pin)
	return err
}

// keepBackup copies the backup key's file and its public file from the owner device into the fresh device's directory,
// under keys/, which the recovery prompts' paths end in ([promptRecoveryKeys]), and returns the key file's path.
func (j *lostDeviceJourney) keepBackup() (string, error) {
	from := filepath.Join(journey.OwnerDir(j.home), "keys", backupLabel)
	dir := filepath.Join(j.freshScratch, "keys")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	to := filepath.Join(dir, backupLabel)
	for _, suffix := range []string{"", ".pub"} {
		data, err := os.ReadFile(from + suffix) //nolint:gosec // G304: a file that tlmaccess wrote in the journey's own directory
		if err != nil {
			return "", fmt.Errorf("the backup key's file: %w", err)
		}
		err = os.WriteFile(to+suffix, data, 0o600) //nolint:gosec // G703: a path in the journey's own scratch directory
		clear(data)
		if err != nil {
			return "", fmt.Errorf("the backup key's copy: %w", err)
		}
	}
	return to, nil
}

// headListsFresh holds the fresh device's head to the recovery: it lists the backup key as an admin key with the fresh
// device's read key under it, and no key of the owner device or of the phone.
func (j *lostDeviceJourney) headListsFresh(ctx context.Context) error {
	doc, err := storedHead(ctx, j.fresh)
	if err != nil {
		return err
	}
	if admin, reads := deviceKeys(doc, backupLabel); admin == "" || reads == 0 {
		return fmt.Errorf("the head, version %d, lists the fresh device with %s and %d read keys, want the backup key and a read key", doc.Version, adminWords(admin), reads)
	}
	for _, lost := range []string{journeyOwnerLabel, phoneLabel} {
		if admin, reads := deviceKeys(doc, lost); admin != "" || reads > 0 {
			return fmt.Errorf("the head, version %d, still lists the lost device %s with %s and %d read keys", doc.Version, lost, adminWords(admin), reads)
		}
	}
	return nil
}

// hostAppliesUnreported waits until web1's own applied report names the grants version that the recovered head expects of
// it, and then holds `tlmaccess status` on the fresh device to web1 as never reported. Status can't count web1 as applied
// here ([hostAppliesFor]): the recovery dropped the admin key that signed web1's host key document, so the coordinator
// refuses web1's reports, and status names the expected version but no applied one. The expected version is status's,
// which gives one only for a grants document that the service serves for web1 and that ties to the head. Each version of
// web1's chain is 1 grants document, so the 2 versions match only when web1 runs the document that the recovered head
// expects.
func (j *lostDeviceJourney) hostAppliesUnreported(ctx context.Context) error {
	expected, _, err := j.freshStatusOfHost(ctx)
	if err != nil {
		return err
	}
	if err := j.host.waitAppliedVersion(ctx, expected); err != nil {
		return err
	}
	_, reported, err := j.freshStatusOfHost(ctx)
	if err != nil {
		return err
	}
	if reported != "never" {
		return fmt.Errorf("status on the fresh device says that %s reported %s, want never, since the coordinator refuses its reports after the recovery", journeyHost, reported)
	}
	return nil
}

// statusLine is the status line of web1 (internal/client/cmdtab, serverText), `web1: applied unknown, expected 4, reported
// never, pin ...`, with the expected version and the reported word.
var statusLine = regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(journeyHost) + `: applied [^,]*, expected (\d+), reported ([^,]*), pin `)

// freshStatusOfHost is what `tlmaccess status web1` on the fresh device says of web1: the grants version that the head
// expects of it, and when its last verified report came, "never" for none. Status exits 3 for the look that a host that
// never reported needs, so 0 and 3 are both answers, and any other exit or a line without an expected version is an
// error.
func (j *lostDeviceJourney) freshStatusOfHost(ctx context.Context) (expected uint64, reported string, err error) {
	ctx, cancel := context.WithTimeout(ctx, stepRunTimeout)
	defer cancel()
	res, err := j.fresh.tilism.Run(ctx, nil, "status", journeyHost)
	if err != nil {
		return 0, "", err
	}
	m := statusLine.FindSubmatch(res.Output)
	if (res.Exit != 0 && res.Exit != cmdtab.ExitLook) || m == nil {
		return 0, "", fmt.Errorf("status on the fresh device exited %d with no expected version of %s: %s", res.Exit, journeyHost, tailOf(j.fresh.tilism, res.Output))
	}
	expected, err = strconv.ParseUint(string(m[1]), 10, 64)
	return expected, string(m[2]), err
}

// waitAppliedVersion waits, for up to [appliedTimeout], until web1's newest applied report names the grants version
// version. It reads the report on web1 by root's `tlmaccess-apply status` ([drive.Host.LastApplied]), which prints
// outbox/applied.json as it is. Apply writes that report from applied.json, which it records only after the render of
// the document has gone live (state.Store.RecordApplied), so its version is the document that web1 runs. The report's
// signature is for the coordinator, which this read does not go through, so the step reads it on web1 unverified.
func (h *sysvHost) waitAppliedVersion(ctx context.Context, version uint64) error {
	host := drive.Host{Runner: h.c, Apply: applyBin}
	for deadline := time.Now().Add(appliedTimeout); ; {
		report, err := host.LastApplied(ctx)
		if err != nil {
			return err
		}
		if report.Host == journeyHost && report.Version == version {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s's applied report names %s at version %d after %s, want %s at version %d", journeyHost, report.Host, report.Version, appliedTimeout, journeyHost, version)
		}
		if err := sleep(ctx, pollEvery); err != nil {
			return err
		}
	}
}

// krlKeepsPhone holds web1's KRL to the phone's admin key once the recovered policy applies, so the recovery leaves the
// lost phone revoked at web1. It does not tell a carried revocation from a dropped one: web1 already holds the owner
// device's record from step 14, and a host keeps the entries of a record that has no signer left (spec/revocation.md).
// The carry itself is held by publish's carry_choice_test.go.
func (j *lostDeviceJourney) krlKeepsPhone(ctx context.Context) error {
	return j.host.waitKRLHolds(ctx, ssh.MarshalAuthorizedKey(j.phoneAdmin), phoneAdminOnHost, "the phone's admin key")
}

// freshPinsWeb is the owner's way back to web1 after a full recovery, as the recovery's end says it: read web1's
// fingerprint on web1, which [sysvHost.fingerprint] stands in for, and run `host add web1 --fingerprint` on the fresh
// device. The run has to end with web1 pinned by that fingerprint. A pin that vouches and has no certificate in its
// record republishes the policy to send one, which asks the owner to sign.
func (j *lostDeviceJourney) freshPinsWeb(ctx context.Context) error {
	fingerprint, err := j.host.fingerprint(ctx)
	if err != nil {
		return err
	}
	_, err = j.runOn(ctx, j.fresh, 0, []string{journeyHost + " is enrolled: pin fingerprint " + fingerprint + "."},
		[]journey.Rule{journey.Typed(promptSign, "y")}, "host", "add", journeyHost, "--fingerprint", fingerprint)
	return err
}

// freshLogsIn is the fresh device's login, which has to leave web1 in tlmaccess's ssh config now that the device pins it,
// and its ssh to web1 through that config, whose certificate has to be signed by the backup key, the only admin key of
// the fresh device, and accepted by sshd.
func (j *lostDeviceJourney) freshLogsIn(ctx context.Context) error {
	if err := j.loginOn(ctx, j.fresh); err != nil {
		return err
	}
	cert, err := j.sshWithCertificateOf(ctx, j.fresh)
	if err != nil {
		return err
	}
	line, err := os.ReadFile(filepath.Join(j.freshScratch, "keys", backupLabel+".pub"))
	if err != nil {
		return err
	}
	backup, _, _, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		return fmt.Errorf("the backup key's public file: %w", err)
	}
	return requireSignedBy(cert, backup, "the backup key")
}

// storedHead is the head of the policy chain that the owner device d follows, as its follower record holds it
// (internal/followerstore). The device verified the head and its chain before it stored it, and it stores the head of
// each publish that the coordination service took, so this is the head that the service holds as of d's last command.
func storedHead(ctx context.Context, d ownerDevice) (policydoc.Doc, error) {
	saved, ok, err := followerstore.New(filepath.Join(journey.OwnerDir(d.home), localstate.FollowerFile)).Load(ctx)
	switch {
	case err != nil:
		return policydoc.Doc{}, err
	case !ok || saved.Version == 0:
		return policydoc.Doc{}, errors.New("the device's follower record holds no head")
	}
	draft, err := policydoc.ParseDraft(saved.Signed.Doc)
	if err != nil {
		return policydoc.Doc{}, fmt.Errorf("the device's head: %w", err)
	}
	return draft.DraftDoc(), nil
}

// deviceKeys is the line of the admin key that doc labels label, or "" when it has none, and the number of doc's read
// keys whose device is label.
func deviceKeys(doc policydoc.Doc, label string) (admin string, reads int) {
	for _, k := range doc.AdminKeys.All() {
		if k.Label == label {
			admin = k.Key
		}
	}
	for _, r := range doc.ReadKeys.All() {
		if r.Device == label {
			reads++
		}
	}
	return admin, reads
}

// adminWords says whether a head holds an admin key, for a failure message, from [deviceKeys]'s admin.
func adminWords(admin string) string {
	if admin == "" {
		return "no admin key"
	}
	return "its admin key"
}

// requireSignedBy is nil when the key that signed cert is key ([signedBy]), and otherwise an error that names what key
// is.
func requireSignedBy(cert *ssh.Certificate, key ssh.PublicKey, what string) error {
	if !signedBy(cert, key) {
		return fmt.Errorf("the certificate was signed by %s, want %s, %s", ssh.FingerprintSHA256(cert.SignatureKey), what, ssh.FingerprintSHA256(key))
	}
	return nil
}
