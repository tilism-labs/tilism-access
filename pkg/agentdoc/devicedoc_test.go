package agentdoc

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	seedDeviceKey  = 6
	seedDeviceRead = 7
	seedDeviceSeal = 8
)

var deviceInviteID = strings.Repeat("3f", 16)

func baseDeviceInvite(t testing.TB) DeviceInvite {
	return DeviceInvite{
		Expires: 1_700_000_900, InviteID: deviceInviteID, InviteKey: keyLine(seededSigner(t, seedInvite), ""), Label: "desktop",
		Tenant: baseAsk().Tenant, TS: 1_700_000_000,
	}
}

func exampleDeviceInvite(t testing.TB) DeviceInvite {
	inv := baseDeviceInvite(t)
	inv.Commits = canon.NewList(
		CommitEntry{Commit: "90c2adfbeb95823a181c56cca853c088855458265b7d5ca5383e270322cef338", Device: "laptop"},
		CommitEntry{Commit: "827207d7c0e1e9752c9212141dabbe8f38cc2f7359f03f1223df4689392254ae", Device: "phone"},
	)
	return inv
}

func baseDeviceJoin(t testing.TB) DeviceJoin {
	return DeviceJoin{
		InviteID: deviceInviteID, Key: keyLine(seededSigner(t, seedDeviceKey), ""), Kind: "software",
		ReadKey: keyLine(seededSigner(t, seedDeviceRead), ""), SealKey: sealKeyOf(sealScalar(t, seedDeviceSeal)),
		Tenant: baseAsk().Tenant, TS: 1_700_000_100,
	}
}

func largestDeviceInvite(t testing.TB) DeviceInvite {
	i := largestInvite(t)
	return DeviceInvite{Commits: i.Commits, Expires: i.Expires, InviteID: i.InviteID, InviteKey: i.InviteKey, Label: i.Agent, Tenant: i.Tenant, TS: i.TS}
}

func largestDeviceJoin(t testing.TB) DeviceJoin {
	j := baseDeviceJoin(t)
	j.Key, j.Kind, j.ReadKey, j.TS = longestBareKeyLine(t), "software", ecdsaLine(t), canon.MaxSafeInt
	return j
}

// verifiedDeviceInvite runs inv through [VerifyDeviceInvite] under the admin key, since only that makes the invite that
// [VerifyDeviceJoin] takes.
func verifiedDeviceInvite(t testing.TB, v sigdoc.Verifier, inv DeviceInvite) VerifiedInvite {
	t.Helper()
	raw := encode(t, inv)
	sig, err := sshsig.Sign(seededSigner(t, seedAdmin), NamespaceDeviceInvite, raw)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyDeviceInvite(t.Context(), v, []ssh.PublicKey{seededSigner(t, seedAdmin).PublicKey()}, inv.Tenant, raw, sig)
	if err != nil {
		t.Fatal(err)
	}
	return verified
}

func TestTheExampleDeviceInviteAndJoinAreTheBytesOfPairingMd(t *testing.T) {
	const invite = `{"commits":[{"commit":"90c2adfbeb95823a181c56cca853c088855458265b7d5ca5383e270322cef338","device":"laptop"},{"commit":"827207d7c0e1e9752c9212141dabbe8f38cc2f7359f03f1223df4689392254ae","device":"phone"}],"expires":1700000900,"invite_id":"3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f","invite_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29c","label":"desktop","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000000}`
	const join = `{"invite_id":"3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f","key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqHX/8es4RRV3rNWv7kBUVlaN18ieCQhjoFV7x69J8X","kind":"software","read_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs","seal_key":"BDrasV1mJWvxXNcWA1s/BBRE5RL+0d1k1Lp1WX0g42bxVG0skKg+uroBWVCZ5fP/u9M4THSU3mdZ/dXmXvrpzGc=","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000100}`
	const hash = "b4d83ef6babedd54bd584786f5929e62c4b6db3e691f54eb7271683eb46fd396"
	if raw := encode(t, exampleDeviceInvite(t)); string(raw) != invite {
		t.Errorf("the example device invite encodes to %s, want %s", raw, invite)
	}
	if raw := encode(t, baseDeviceJoin(t)); string(raw) != join {
		t.Errorf("the example device join encodes to %s, want %s", raw, join)
	}
	if sum := sha256.Sum256([]byte(invite)); hex.EncodeToString(sum[:]) != hash {
		t.Errorf("the device invite's hash is %x, want %s", sum, hash)
	}
	if _, err := DecodeDeviceInvite([]byte(invite)); err != nil {
		t.Errorf("the example device invite is refused: %v", err)
	}
	if _, err := DecodeDeviceJoin([]byte(join)); err != nil {
		t.Errorf("the example device join is refused: %v", err)
	}
}

func TestDecodeDeviceInviteRefusesALabelOutsideItsGrammarAndAnAgentInvite(t *testing.T) {
	refusals(t, exampleDeviceInvite(t), func(b []byte) error { _, err := DecodeDeviceInvite(b); return err }, []refusalRow[DeviceInvite]{
		{name: "1 byte over the cap", raw: pad(MaxDeviceInvite + 1), want: bundle.ErrLimit},
		{name: "a label that is no account name", edit: func(i *DeviceInvite) { i.Label = "A" }, want: bundle.ErrName},
		{name: "no commits", edit: func(i *DeviceInvite) { i.Commits = canon.List[CommitEntry]{} }, want: bundle.ErrMissingField, raw: withoutCommits},
		{name: "an expires equal to ts", edit: func(i *DeviceInvite) { i.Expires = i.TS }, want: bundle.ErrInvalid},
	})
	agent := encode(t, exampleInvite(t))
	if _, err := DecodeDeviceInvite(agent); !errors.Is(err, canon.ErrUnknownField) {
		t.Errorf("an agent invite read as a device invite: got %v, want %v", err, canon.ErrUnknownField)
	}
	if _, err := DecodeInvite(encode(t, exampleDeviceInvite(t))); !errors.Is(err, canon.ErrMissingField) {
		t.Errorf("a device invite read as an agent invite: got %v, want %v", err, canon.ErrMissingField)
	}
}

func TestDecodeDeviceJoinRefusesAFieldThatBreaksItsGrammarAndTakesNoSealKey(t *testing.T) {
	refusals(t, baseDeviceJoin(t), func(b []byte) error { _, err := DecodeDeviceJoin(b); return err }, []refusalRow[DeviceJoin]{
		{name: "1 byte over the cap", raw: pad(MaxDeviceJoin + 1), want: bundle.ErrLimit},
		{name: "a tenant in upper case", edit: func(j *DeviceJoin) { j.Tenant = strings.ToUpper(j.Tenant) }, want: bundle.ErrName},
		{name: "an invite_id of 31 digits", edit: func(j *DeviceJoin) { j.InviteID = j.InviteID[1:] }, want: bundle.ErrInvalid},
		{name: "a kind that no admin key has", edit: func(j *DeviceJoin) { j.Kind = "tpm" }, want: bundle.ErrInvalid},
		{name: "the kind recovery, which no joining device takes", edit: func(j *DeviceJoin) { j.Kind = "recovery" }, want: bundle.ErrInvalid},
		{name: "the kind se", edit: func(j *DeviceJoin) { j.Kind = "se" }},
		{name: "the kind sk", edit: func(j *DeviceJoin) { j.Kind = "sk" }},
		{name: "the kind device", edit: func(j *DeviceJoin) { j.Kind = "device" }},
		{name: "a key that is no key", edit: func(j *DeviceJoin) { j.Key = "ssh-ed25519 AAAA" }, want: bundle.ErrKey},
		{name: "a key with a comment", edit: func(j *DeviceJoin) { j.Key = keyLine(seededSigner(t, seedDeviceKey), "laptop") }, want: bundle.ErrKey},
		{name: "a key that is not ed25519", edit: func(j *DeviceJoin) { j.Key = ecdsaLine(t) }},
		{name: "a read_key with a comment", edit: func(j *DeviceJoin) { j.ReadKey = keyLine(seededSigner(t, seedDeviceRead), "laptop") }, want: bundle.ErrKey},
		{name: "a read_key of a type that a read key may not have", edit: func(j *DeviceJoin) { j.ReadKey = longestBareKeyLine(t) }, want: bundle.ErrKey},
		{name: "a read_key of the other type that it may have", edit: func(j *DeviceJoin) { j.ReadKey = ecdsaLine(t) }},
		{name: "a seal_key that is no point", edit: func(j *DeviceJoin) { j.SealKey = strings.Repeat("A", 88) }, want: bundle.ErrKey},
		{name: "no seal_key, for a device that has no place to hold one", edit: func(j *DeviceJoin) { j.SealKey = "" }},
	})
}

func TestVerifyDeviceInviteAcceptsOnlyAnAdminsSignatureInTheDeviceNamespace(t *testing.T) {
	v := newVerifier(t)
	admins := []ssh.PublicKey{seededSigner(t, seedAdmin).PublicKey()}
	device, agent := encode(t, exampleDeviceInvite(t)), encode(t, baseInvite(t))
	sign := func(t *testing.T, namespace string, raw []byte) []byte {
		sig, err := sshsig.Sign(seededSigner(t, seedAdmin), namespace, raw)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	tenant := baseAsk().Tenant
	for _, row := range []struct {
		name   string
		verify func(t *testing.T) error
		want   error
	}{
		{"a device invite in the device namespace", func(t *testing.T) error {
			got, err := VerifyDeviceInvite(t.Context(), v, admins, tenant, device, sign(t, NamespaceDeviceInvite, device))
			if inv, ok := got.DeviceInvite(); err == nil && (got.Flow() != FlowDeviceInvite || !ok || inv.Label != "desktop") {
				t.Errorf("the verified invite is %q with the label %q, and holds a device invite: %v", got.Flow(), inv.Label, ok)
			}
			if _, ok := got.Invite(); err == nil && ok {
				t.Error("a verified device invite reads as an agent invite")
			}
			return err
		}, nil},
		{"a device invite in the agent namespace", func(t *testing.T) error {
			_, err := VerifyDeviceInvite(t.Context(), v, admins, tenant, device, sign(t, NamespaceInvite, device))
			return err
		}, sshsig.ErrNamespace},
		{"an agent invite in the device namespace", func(t *testing.T) error {
			_, err := VerifyInvite(t.Context(), v, admins, tenant, agent, sign(t, NamespaceDeviceInvite, agent))
			return err
		}, sshsig.ErrNamespace},
		{"a device invite for another tenant", func(t *testing.T) error {
			_, err := VerifyDeviceInvite(t.Context(), v, admins, "1b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", device, sign(t, NamespaceDeviceInvite, device))
			return err
		}, bundle.ErrScope},
		{"a device invite over its cap, before the verifier is asked", func(t *testing.T) error {
			_, err := VerifyDeviceInvite(t.Context(), refuseAll{t}, admins, tenant, make([]byte, MaxDeviceInvite+1), []byte("sig"))
			return err
		}, bundle.ErrLimit},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := row.verify(t); !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
		})
	}
}

func TestVerifyDeviceJoinNeedsBothSignaturesInTheDeviceNamespaceFromADeviceInvite(t *testing.T) {
	v := newVerifier(t)
	invite, device := seededSigner(t, seedInvite), seededSigner(t, seedDeviceKey)
	agentVerified, deviceVerified := verifiedInvite(t, v, exampleInvite(t)), verifiedDeviceInvite(t, v, exampleDeviceInvite(t))
	for _, row := range []struct {
		name      string
		edit      func(*DeviceJoin)
		by        []ssh.Signer
		namespace string
		verified  VerifiedInvite
		want      error
	}{
		{name: "both signatures", by: []ssh.Signer{invite, device}, verified: deviceVerified},
		{
			name: "both signatures, with no seal_key", edit: func(j *DeviceJoin) { j.SealKey = "" },
			by: []ssh.Signer{device, invite}, verified: deviceVerified,
		},
		{name: "both signatures in the agent's join namespace", by: []ssh.Signer{invite, device}, namespace: NamespaceJoin, verified: deviceVerified, want: sshsig.ErrNamespace},
		{name: "a signature by another key in the device key's place", by: []ssh.Signer{invite, seededSigner(t, seedOther)}, verified: deviceVerified, want: sshsig.ErrQuorum},
		{
			name: "a key that is the invite key", edit: func(j *DeviceJoin) { j.Key = keyLine(invite, "") },
			by: []ssh.Signer{invite, invite}, verified: deviceVerified, want: sshsig.ErrDuplicateSigner,
		},
		{
			name: "a read_key that is the invite key", edit: func(j *DeviceJoin) { j.ReadKey = keyLine(invite, "") },
			by: []ssh.Signer{invite, device}, verified: deviceVerified, want: bundle.ErrKey,
		},
		{name: "a device join for an agent invite", by: []ssh.Signer{invite, device}, verified: agentVerified, want: bundle.ErrScope},
		{name: "a device join with no invite", by: []ssh.Signer{invite, device}, want: bundle.ErrKey},
	} {
		t.Run(row.name, func(t *testing.T) {
			join := baseDeviceJoin(t)
			if row.edit != nil {
				row.edit(&join)
			}
			raw := encode(t, join)
			var sigs [][]byte
			for _, s := range row.by {
				sig, err := sshsig.Sign(s, cmp.Or(row.namespace, NamespaceDeviceJoin), raw)
				if err != nil {
					t.Fatal(err)
				}
				sigs = append(sigs, sig)
			}
			got, err := VerifyDeviceJoin(t.Context(), v, row.verified, raw, sigs)
			if !errors.Is(err, row.want) || (row.want == nil && got != join) {
				t.Errorf("got %+v and %v, want %v", got, err, row.want)
			}
		})
	}
}

func TestVerifyJoinRefusesADeviceJoinAndAnAgentInvitesJoinInTheDeviceNamespace(t *testing.T) {
	v := newVerifier(t)
	invite, agent := seededSigner(t, seedInvite), agentSigner(t)
	raw := encode(t, baseJoin(t))
	sigs := func(t *testing.T, namespace string) [][]byte {
		var out [][]byte
		for _, s := range []ssh.Signer{invite, agent} {
			sig, err := sshsig.Sign(s, namespace, raw)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, sig)
		}
		return out
	}
	for _, row := range []struct {
		name      string
		namespace string
		verified  VerifiedInvite
		want      error
	}{
		{"both signatures in the device's join namespace", NamespaceDeviceJoin, verifiedInvite(t, v, exampleInvite(t)), sshsig.ErrNamespace},
		{"a device invite", NamespaceJoin, verifiedDeviceInvite(t, v, exampleDeviceInvite(t)), bundle.ErrScope},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := VerifyJoin(t.Context(), v, row.verified, raw, sigs(t, row.namespace)); !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
		})
	}
}

func TestADeviceInvitesSealAndCommitmentsAreOfTheDeviceFlow(t *testing.T) {
	example := VerifiedInvite{doc: exampleDeviceInvite(t)}
	if err := example.CheckReveal("laptop", nonceOf(0x11)); err != nil {
		t.Errorf("laptop's reveal of the worked example misses its device-invite commitment: %v", err)
	}
	inAgentFlow := exampleDeviceInvite(t)
	inAgentFlow.Commits = exampleInvite(t).Commits
	if err := (VerifiedInvite{doc: inAgentFlow}).CheckReveal("laptop", nonceOf(0x11)); !errors.Is(err, ErrCommit) {
		t.Errorf("a device invite that holds the agent flow's commitment: got %v, want %v", err, ErrCommit)
	}

	head := sealHead(t, "laptop", "phone")
	sealed, raw, err := SealDeviceInvite(baseDeviceInvite(t), head)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeDeviceInvite(encode(t, sealed)); err != nil {
		t.Fatalf("the device invite that SealDeviceInvite made is refused: %v", err)
	}
	if _, err := OpenInvite(VerifiedInvite{doc: sealed}, head, "laptop", sealScalar(t, 2), raw); err != nil {
		t.Errorf("laptop's entry of a device invite's seal: %v", err)
	}
}
