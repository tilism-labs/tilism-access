package ownerv1_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	_ "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	_ "github.com/tilism-labs/tilism-access/pkg/proto/approver/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	_ "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const hash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

const fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

const handleTenant = "00000000-0000-4000-8000-000000000000"

func ptr[T any](v T) *T { return &v }

func entry(object int, sigs ...int) *commonv1.Entry {
	e := &commonv1.Entry{Object: make([]byte, object)}
	for _, n := range sigs {
		e.Sigs = append(e.Sigs, make([]byte, n))
	}
	return e
}

func signed(payload int) *commonv1.Signed {
	return &commonv1.Signed{Payload: make([]byte, payload), Sig: make([]byte, 1)}
}

func repeat[T any](v T, n int) []T { return slices.Repeat([]T{v}, n) }

func storedReport(payload int) *ownerv1.StoredReport {
	return &ownerv1.StoredReport{Report: signed(payload), ReceivedAt: 1700000000}
}

func auditHead(key string, edit ...func(*ownerv1.AuditHead)) *ownerv1.AuditHead {
	h := &ownerv1.AuditHead{Payload: make([]byte, 256), Sig: make([]byte, commonv1.MaxSigBytes), Key: key}
	for _, e := range edit {
		e(h)
	}
	return h
}

func auditPage(key string, rows [][]byte, edit ...func(*ownerv1.ListAuditRowsResponse)) *ownerv1.ListAuditRowsResponse {
	r := &ownerv1.ListAuditRowsResponse{Head: auditHead(key), FirstSeq: 1, Rows: rows}
	for _, e := range edit {
		e(r)
	}
	return r
}

func tagMax(t *testing.T, v any, field string) int {
	t.Helper()
	f, ok := reflect.TypeOf(v).FieldByName(field)
	if !ok {
		t.Fatalf("%T has no field %s", v, field)
	}
	for _, opt := range strings.Split(f.Tag.Get("bundle"), ",") {
		if n, ok := strings.CutPrefix(opt, "max="); ok {
			limit, err := strconv.Atoi(n)
			if err != nil {
				t.Fatalf("%T.%s: %v", v, field, err)
			}
			return limit
		}
	}
	t.Fatalf("%T.%s has no max= in its bundle tag", v, field)
	return 0
}

type validator interface{ Validate() error }

type validateRow struct {
	name string
	msg  validator
	want string
}

func runValidateRows(t *testing.T, rows []validateRow) {
	t.Helper()
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.msg.Validate()
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("got %v, want valid", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func keyLine(t *testing.T, pub any) string {
	t.Helper()
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func serial(s string) *ownerv1.NarrowEntry {
	return &ownerv1.NarrowEntry{Shape: &ownerv1.NarrowEntry_Serial{Serial: s}}
}

func id(s string) *ownerv1.NarrowEntry {
	return &ownerv1.NarrowEntry{Shape: &ownerv1.NarrowEntry_Id{Id: s}}
}

func principal(s string) *ownerv1.NarrowEntry {
	return &ownerv1.NarrowEntry{Shape: &ownerv1.NarrowEntry_Principal{Principal: s}}
}

func line(p, command string) *ownerv1.NarrowEntry {
	return &ownerv1.NarrowEntry{Shape: &ownerv1.NarrowEntry_Line{Line: &ownerv1.NarrowLine{Principal: p, Command: command}}}
}

func event(actor, subject string, detail *string) *ownerv1.ActivityEvent {
	return &ownerv1.ActivityEvent{At: 1700000000, Kind: ownerv1.ActivityKind_ACTIVITY_KIND_LOGIN, Actor: actor, Subject: subject, Detail: detail}
}

func issuedPage(edit func(clear map[string]string)) *ownerv1.ListActivityResponse {
	clear := map[string]string{
		"ca":           "SHA256:+7Mp32er4lydoNiApNjjbYQK0PA6q+yZEYhxADwBN3M",
		"cert":         strings.Repeat("5e", 32),
		"cert_fp":      "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"key_id":       "agent-m",
		"serial":       "42",
		"valid_after":  "1700000000",
		"valid_before": "1700003600",
	}
	edit(clear)
	e := event("agent-m", "cert 42", nil)
	e.Kind, e.Clear = ownerv1.ActivityKind_ACTIVITY_KIND_CERT_ISSUED, clear
	return &ownerv1.ListActivityResponse{Events: []*ownerv1.ActivityEvent{e}}
}

func access(state ownerv1.RequestState, edit func(*ownerv1.AccessRequest)) *ownerv1.AccessRequest {
	r := &ownerv1.AccessRequest{Request: signed(1), State: state}
	if state == ownerv1.RequestState_REQUEST_STATE_APPROVED {
		cert([]byte{1})(r)
	}
	if state == ownerv1.RequestState_REQUEST_STATE_DENIED {
		note("no")(r)
	}
	if edit != nil {
		edit(r)
	}
	return r
}

func cert(b []byte) func(*ownerv1.AccessRequest) {
	return func(r *ownerv1.AccessRequest) { r.Approval = &ownerv1.AccessRequest_Cert{Cert: b} }
}

func note(s string) func(*ownerv1.AccessRequest) {
	return func(r *ownerv1.AccessRequest) { r.Approval = &ownerv1.AccessRequest_DeniedNote{DeniedNote: s} }
}

func noApproval(r *ownerv1.AccessRequest) { r.Approval = nil }

const hexID = "00112233445566778899aabbccddeeff"

func storedInvite(edit func(*ownerv1.StoredInvite)) *ownerv1.StoredInvite {
	i := &ownerv1.StoredInvite{Invite: signed(1), State: ownerv1.InviteState_INVITE_STATE_OPEN}
	if edit != nil {
		edit(i)
	}
	return i
}

func revealsOf(n int) []*ownerv1.InviteReveal {
	var out []*ownerv1.InviteReveal
	for i := range n {
		out = append(out, &ownerv1.InviteReveal{Device: "d" + strconv.Itoa(10+i), Reveal: make([]byte, agentdoc.NonceSize)})
	}
	return out
}

func joinedInvite(edit func(*ownerv1.StoredInvite)) *ownerv1.StoredInvite {
	return storedInvite(func(i *ownerv1.StoredInvite) {
		i.State, i.Join = ownerv1.InviteState_INVITE_STATE_JOINED, entry(1, 1, 1)
		if edit != nil {
			edit(i)
		}
	})
}

func inviteRow(edit func(*ownerv1.InviteRow)) *ownerv1.InviteRow {
	r := &ownerv1.InviteRow{InviteId: hexID, Agent: "agent-m", State: ownerv1.InviteState_INVITE_STATE_JOINED, Expires: 1}
	if edit != nil {
		edit(r)
	}
	return r
}

func candidateChange(edit func(*ownerv1.CandidateChange)) *ownerv1.CandidateChange {
	c := &ownerv1.CandidateChange{Hash: hash, Version: 2, Signers: 1, StoredAt: 1}
	if edit != nil {
		edit(c)
	}
	return c
}

func candidateGrant(edit func(*ownerv1.CandidateGrant)) *ownerv1.CandidateGrant {
	g := &ownerv1.CandidateGrant{Server: "web1", Hash: hash, Fingerprint: fingerprint}
	if edit != nil {
		edit(g)
	}
	return g
}

func changes(rows ...*ownerv1.CandidateChange) *ownerv1.ListChangesResponse {
	return &ownerv1.ListChangesResponse{Changes: rows}
}

func candidateGrants(rows ...*ownerv1.CandidateGrant) *ownerv1.ListCandidateGrantsResponse {
	return &ownerv1.ListCandidateGrantsResponse{Grants: rows}
}

func edLines(t *testing.T, n int) []string {
	t.Helper()
	out := make([]string, n)
	for i := range out {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = keyLine(t, priv.Public())
	}
	return out
}

func fidoTwin(t *testing.T, line string) string {
	t.Helper()
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	var plain struct {
		Name  string
		Point []byte
	}
	if err := ssh.Unmarshal(k.Marshal(), &plain); err != nil {
		t.Fatal(err)
	}
	twin, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name        string
		Point       []byte
		Application string
	}{ssh.KeyAlgoSKED25519, plain.Point, "ssh:"}))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(twin)))
}

func signUpOf(keys []string, edit ...func(*ownerv1.SignUpRequest)) *ownerv1.SignUpRequest {
	r := &ownerv1.SignUpRequest{
		Code:         strings.Repeat("A", 43),
		CodeVerifier: strings.Repeat("v", 43),
		AdminKeys:    keys[:2],
		Threshold:    1,
		ReadKeys:     keys[2:3],
		RecoveryKeys: keys[:1],
		Sigs:         repeat([]byte{1}, 2),
	}
	for _, e := range edit {
		e(r)
	}
	return r
}

func withAdminKeys(keys []string, n int) func(*ownerv1.SignUpRequest) {
	return func(r *ownerv1.SignUpRequest) {
		r.AdminKeys, r.Sigs = keys[:n], repeat([]byte{1}, n)
	}
}

func TestValidateRefusesWhatTheDocsLimit(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed, ec := keyLine(t, edKey.Public()), keyLine(t, &ecKey.PublicKey)
	syncKeys, recordEntries := tagMax(t, policydoc.Doc{}, "SyncKeys"), tagMax(t, bundle.Revocation{}, "Add")
	adminKeys := tagMax(t, policydoc.Doc{}, "AdminKeys")
	k := edLines(t, 24)
	// The rows at 4 and 5 read keys hold the mirror maxAnchorReadKeys of validate.go to the cap of policydoc, which has no
	// exported constant to name.
	anchor := policydoc.Anchor{Keys: k[:2], Threshold: 1}
	if err := policydoc.CheckAnchorReadKeys(anchor, k[2:6]); err != nil {
		t.Fatalf("policydoc refuses 4 read keys, which the rows below take for the most: %v", err)
	}
	if err := policydoc.CheckAnchorReadKeys(anchor, k[2:7]); !errors.Is(err, policydoc.ErrLimit) {
		t.Fatalf("policydoc takes 5 read keys, which the rows below take for 1 over the most: %v", err)
	}
	signUp := func(edit ...func(*ownerv1.SignUpRequest)) *ownerv1.SignUpRequest { return signUpOf(k, edit...) }
	register := func(token int, env ownerv1.ApnsEnvironment, ts uint64) *ownerv1.RegisterNotificationsRequest {
		return &ownerv1.RegisterNotificationsRequest{ApnsToken: make([]byte, token), Environment: env, Ts: ts}
	}
	const (
		development = ownerv1.ApnsEnvironment_APNS_ENVIRONMENT_DEVELOPMENT
		production  = ownerv1.ApnsEnvironment_APNS_ENVIRONMENT_PRODUCTION
	)
	narrow := func(entries ...*ownerv1.NarrowEntry) *ownerv1.NarrowRequest {
		return &ownerv1.NarrowRequest{Scope: "tenant", Ca: ed, Ts: 1700000000, Entries: entries}
	}
	with := func(r *ownerv1.NarrowRequest, scope, ca string, ts uint64) *ownerv1.NarrowRequest {
		r.Scope, r.Ca, r.Ts = scope, ca, ts
		return r
	}

	const (
		stored    = ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED
		refused   = ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED
		pending   = ownerv1.RequestState_REQUEST_STATE_PENDING
		approved  = ownerv1.RequestState_REQUEST_STATE_APPROVED
		denied    = ownerv1.RequestState_REQUEST_STATE_DENIED
		open      = ownerv1.InviteState_INVITE_STATE_OPEN
		joined    = ownerv1.InviteState_INVITE_STATE_JOINED
		cancelled = ownerv1.InviteState_INVITE_STATE_CANCELLED
		logins    = ownerv1.ReportKind_REPORT_KIND_LOGINS
	)
	quorum := ptr(ownerv1.Refusal_REFUSAL_QUORUM)
	host := &ownerv1.Host{Name: "web1.example.com", EnrolledAt: 1700000000, State: ownerv1.HostState_HOST_STATE_FRESH, Applied: ptr(hash)}
	page := func(n int, e *ownerv1.ActivityEvent) *ownerv1.ListActivityResponse {
		return &ownerv1.ListActivityResponse{Events: repeat(e, n)}
	}
	biggest := ptr(strings.Repeat("d", 1982))

	tests := []validateRow{
		{"policy past the format cap", &ownerv1.PublishPolicyRequest{Policy: entry(policydoc.MaxDocument + 1)}, "object"},
		{"policy at the format cap", &ownerv1.PublishPolicyRequest{Policy: entry(policydoc.MaxDocument), Keylist: entry(1, 1)}, ""},
		{"policy with no key list", &ownerv1.PublishPolicyRequest{Policy: entry(1)}, "keylist: entry has no object"},
		{"key list at the format cap", &ownerv1.PublishPolicyRequest{Policy: entry(1), Keylist: entry(policydoc.MaxKeyList, repeat(1, 16)...)}, ""},
		{"key list past the format cap", &ownerv1.PublishPolicyRequest{Policy: entry(1), Keylist: entry(policydoc.MaxKeyList + 1)}, "keylist: entry object"},
		{"policy answer past the format cap", &ownerv1.GetPolicyResponse{Policy: entry(policydoc.MaxDocument + 1)}, "object"},
		{"grants past 4 MiB", &ownerv1.PublishGrantsRequest{Grants: entry(commonv1.MaxGrantsObject + 1)}, "object"},
		{"policy version 0", &ownerv1.GetPolicyRequest{Version: ptr(uint64(0))}, "version"},
		{"policy head", &ownerv1.GetPolicyRequest{}, ""},
		{"policy of a hash", &ownerv1.GetPolicyRequest{Hash: ptr(hash)}, ""},
		{"policy hash that is bare hex", &ownerv1.GetPolicyRequest{Hash: ptr(hash[len("sha256:"):])}, "hash"},
		{"policy version with hash", &ownerv1.GetPolicyRequest{Version: ptr(uint64(2)), Hash: ptr(hash)}, "both"},
		{"grants answer past 4 MiB", &ownerv1.GetGrantsResponse{Grants: entry(commonv1.MaxGrantsObject + 1)}, "object"},
		{"grants answer with no document", &ownerv1.GetGrantsResponse{}, ""},

		{"stored policy", &ownerv1.PublishPolicyResponse{Verdict: stored, Version: ptr(uint64(3))}, ""},
		{"refused policy", &ownerv1.PublishPolicyResponse{Verdict: refused, Refusal: quorum}, ""},
		{"refused key list", &ownerv1.PublishPolicyResponse{Verdict: refused, Refusal: quorum, KeylistRefused: true}, ""},
		{"key list refusal on a stored verdict", &ownerv1.PublishPolicyResponse{Verdict: stored, Version: ptr(uint64(3)), KeylistRefused: true}, "keylist_refused"},
		{"unspecified verdict", &ownerv1.PublishPolicyResponse{Version: ptr(uint64(3))}, "verdict is 0"},
		{"verdict that is not a known value", &ownerv1.PublishPolicyResponse{Verdict: 7, Version: ptr(uint64(3))}, "known value"},
		{"refusal on a stored verdict", &ownerv1.PublishPolicyResponse{Verdict: stored, Refusal: quorum, Version: ptr(uint64(3))}, "refusal is set exactly"},
		{"refused with no refusal", &ownerv1.PublishPolicyResponse{Verdict: refused}, "refusal is set exactly"},
		{"refusal that is not a known value", &ownerv1.PublishPolicyResponse{Verdict: refused, Refusal: ptr(ownerv1.Refusal(99))}, "known value"},
		{"record result refusal that only PostResult carries", &ownerv1.OwnerServicePostRecordsResponse{
			Results: []*ownerv1.RecordResult{{Verdict: refused, Refusal: ptr(ownerv1.Refusal_REFUSAL_RELEASED)}}}, "PostResult"},
		{"upload refusal that only PostResult carries", &ownerv1.PublishPolicyResponse{Verdict: refused, Refusal: ptr(ownerv1.Refusal_REFUSAL_REVOKED)}, "PostResult"},
		{"stored with no version", &ownerv1.PublishPolicyResponse{Verdict: stored}, "version"},
		{"stored with version 0", &ownerv1.PublishPolicyResponse{Verdict: stored, Version: ptr(uint64(0))}, "version"},
		{"stored grants with no hash", &ownerv1.PublishGrantsResponse{Verdict: stored}, "hash"},
		{"stored grants with an upper-case hash", &ownerv1.PublishGrantsResponse{Verdict: stored, Hash: ptr("sha256:" + strings.ToUpper(hash[len("sha256:"):]))}, "hash"},
		{"stored grants", &ownerv1.PublishGrantsResponse{Verdict: stored, Hash: ptr(hash)}, ""},

		{"grants of a bad server", &ownerv1.GetGrantsRequest{Server: "-o"}, "server"},
		{"grants head", &ownerv1.GetGrantsRequest{Server: "web1"}, ""},
		{"grants hash that is present and empty", &ownerv1.GetGrantsRequest{Server: "web1", Hash: ptr("")}, "hash"},
		{"grants if_not that is bare hex", &ownerv1.GetGrantsRequest{Server: "web1", IfNot: ptr(hash[len("sha256:"):])}, "if_not"},
		{"grants hash with if_not", &ownerv1.GetGrantsRequest{Server: "web1", Hash: ptr(hash), IfNot: ptr(hash)}, "both"},

		{"no records", &ownerv1.OwnerServicePostRecordsRequest{}, "records"},
		{"17 records", &ownerv1.OwnerServicePostRecordsRequest{Entries: repeat(entry(1, 1), commonv1.MaxPostRecords+1)}, "records"},
		{"record past 64 KiB", &ownerv1.OwnerServicePostRecordsRequest{Entries: repeat(entry(commonv1.MaxRecordObject+1, 1), 1)}, "object"},
		{"no results", &ownerv1.OwnerServicePostRecordsResponse{}, "results"},
		{"17 results", &ownerv1.OwnerServicePostRecordsResponse{Results: repeat(&ownerv1.RecordResult{Verdict: stored}, commonv1.MaxPostRecords+1)}, "results"},
		{"result that disagrees with its refusal", &ownerv1.OwnerServicePostRecordsResponse{Results: []*ownerv1.RecordResult{{Verdict: stored}, {Verdict: refused}}}, "result 1"},

		{"cursor that is present and empty", &ownerv1.ListRecordsRequest{After: ptr("")}, "after"},
		{"cursor of 129 bytes", &ownerv1.ListRecordsRequest{After: ptr(strings.Repeat("a", 129))}, "after"},
		{"cursor of 128 bytes", &ownerv1.ListRecordsRequest{After: ptr(strings.Repeat("a", 128))}, ""},
		{"cursor with a control character", &ownerv1.ListRecordsRequest{After: ptr("a\nb")}, "after"},
		{"records of a bad server", &ownerv1.ListRecordsRequest{Server: ptr("")}, "server"},
		{"empty page of records", &ownerv1.ListRecordsResponse{}, ""},
		{"records page with a bad cursor", &ownerv1.ListRecordsResponse{Entries: repeat(entry(1, 1), 1), Next: ptr("")}, "next"},
		{"records page of 1 largest record", &ownerv1.ListRecordsResponse{Entries: repeat(entry(commonv1.MaxRecordObject, repeat(commonv1.MaxSigBytes, commonv1.MaxEntrySigs)...), 1)}, ""},
		{"many small records with 16 signatures each", &ownerv1.ListRecordsResponse{
			Entries: repeat(entry(1, repeat(commonv1.MaxSigBytes, commonv1.MaxEntrySigs)...), 9)}, "encode to"},

		{"hosts limit 0", &ownerv1.ListHostsRequest{}, "limit"},
		{"hosts limit 1001", &ownerv1.ListHostsRequest{Limit: 1001}, "limit"},
		{"hosts limit 1000", &ownerv1.ListHostsRequest{Limit: 1000, After: ptr("c")}, ""},
		{"hosts page", &ownerv1.ListHostsResponse{Hosts: []*ownerv1.Host{host}, Next: ptr("c")}, ""},
		{"host with a bad name", &ownerv1.ListHostsResponse{Hosts: []*ownerv1.Host{{Name: "a_b", State: 1}}}, "name"},
		{"host with an applied hash that is not hex", &ownerv1.ListHostsResponse{Hosts: []*ownerv1.Host{{Name: "a", State: 1, Applied: ptr("x")}}}, "applied"},
		{"host enrolled past 2^53-1", &ownerv1.ListHostsResponse{Hosts: []*ownerv1.Host{{Name: "a", State: 1, EnrolledAt: canon.MaxSafeInt + 1}}}, "enrolled_at"},
		{"host with no enrolment time", &ownerv1.ListHostsResponse{Hosts: []*ownerv1.Host{{Name: "a", State: 1}}}, "enrolled_at"},
		{"host with no state", &ownerv1.ListHostsResponse{Hosts: []*ownerv1.Host{{Name: "a", EnrolledAt: 1}}}, "state"},
		{"host with a state that is not a known value", &ownerv1.ListHostsResponse{Hosts: []*ownerv1.Host{{Name: "a", EnrolledAt: 1, State: 9}}}, "state"},

		{"coordinator keys", &ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{ed}, NextSyncKey: ptr(ed), NarrowingKey: ptr(ec), AuditHeadKeys: []string{ec, ed}}, ""},
		{"coordinator with no keys", &ownerv1.GetCoordinatorKeysResponse{}, ""},
		{"sync keys at the format cap", &ownerv1.GetCoordinatorKeysResponse{SyncKeys: repeat(ed, syncKeys)}, ""},
		{"sync keys past the format cap", &ownerv1.GetCoordinatorKeysResponse{SyncKeys: repeat(ed, syncKeys+1)}, "sync keys"},
		{"sync key of another type", &ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{ec}}, "sync key 0"},
		{"next sync key of another type", &ownerv1.GetCoordinatorKeysResponse{NextSyncKey: ptr(ec)}, "next_sync_key"},
		{"narrowing key that is not a key", &ownerv1.GetCoordinatorKeysResponse{NarrowingKey: ptr("junk")}, "narrowing_key"},
		{"audit head key that is not a key", &ownerv1.GetCoordinatorKeysResponse{AuditHeadKeys: []string{ed, "junk"}}, "audit head key 1"},

		{"33 kinds", &ownerv1.ListActivityRequest{Limit: 1, Kinds: repeat(ownerv1.ActivityKind_ACTIVITY_KIND_LOGIN, ownerv1.MaxKinds+1)}, "kinds"},
		{"unspecified kind", &ownerv1.ListActivityRequest{Limit: 1, Kinds: []ownerv1.ActivityKind{0}}, "kind 0"},
		{"kind that is not a known value", &ownerv1.ListActivityRequest{Limit: 1, Kinds: []ownerv1.ActivityKind{99}}, "kind 0"},
		{"activity limit 0", &ownerv1.ListActivityRequest{}, "limit"},
		{"activity request", &ownerv1.ListActivityRequest{Limit: 1, After: ptr("c"), Kinds: repeat(ownerv1.ActivityKind_ACTIVITY_KIND_LOGIN, ownerv1.MaxKinds)}, ""},
		{"empty page of events", &ownerv1.ListActivityResponse{}, ""},
		{"event with no time", &ownerv1.ListActivityResponse{Events: []*ownerv1.ActivityEvent{{Kind: 1, Actor: "a", Subject: "s"}}}, "at 0"},
		{"event with no kind", &ownerv1.ListActivityResponse{Events: []*ownerv1.ActivityEvent{{At: 1, Actor: "a", Subject: "s"}}}, "kind"},
		{"event with an actor that is not printable", &ownerv1.ListActivityResponse{Events: []*ownerv1.ActivityEvent{event("a\x00", "s", nil)}}, "actor"},
		{"event with a bad actor and a bad subject names the actor", &ownerv1.ListActivityResponse{Events: []*ownerv1.ActivityEvent{event("a\x00", "", nil)}}, "actor"},
		{"event with a subject that is empty", &ownerv1.ListActivityResponse{Events: []*ownerv1.ActivityEvent{event("a", "", nil)}}, "subject"},
		{"event with a detail that is present and empty", &ownerv1.ListActivityResponse{Events: []*ownerv1.ActivityEvent{event("a", "s", ptr(""))}}, "detail"},
		{"event 1 character past its limit", &ownerv1.ListActivityResponse{Events: []*ownerv1.ActivityEvent{event("a", "s", ptr(*biggest+"d"))}}, "over the 4096"},
		{"certificate issuance with every member", issuedPage(func(map[string]string) {}), ""},
		{"clear on a kind that has no members", &ownerv1.ListActivityResponse{Events: []*ownerv1.ActivityEvent{{At: 1, Kind: ownerv1.ActivityKind_ACTIVITY_KIND_LOGIN, Actor: "a", Subject: "s", Clear: map[string]string{"ca": "x"}}}}, "gives no cleartext"},
		{"certificate issuance with no clear", &ownerv1.ListActivityResponse{Events: []*ownerv1.ActivityEvent{{At: 1, Kind: ownerv1.ActivityKind_ACTIVITY_KIND_CERT_ISSUED, Actor: "a", Subject: "s"}}}, "clear has 0 members"},
		{"certificate issuance with a member replaced by another", issuedPage(func(c map[string]string) { delete(c, "cert"); c["extra"] = "x" }), "misses the member cert"},
		{"certificate issuance with an 8th member", issuedPage(func(c map[string]string) { c["extra"] = "x" }), "clear has 8 members"},
		{"certificate issuance with a serial that has a leading zero", issuedPage(func(c map[string]string) { c["serial"] = "042" }), "serial is outside"},
		{"certificate issuance with a cert in upper case", issuedPage(func(c map[string]string) { c["cert"] = strings.Repeat("5E", 32) }), "cert is outside"},
		{"certificate issuance with a key_id of 129 bytes", issuedPage(func(c map[string]string) { c["key_id"] = strings.Repeat("k", 129) }), "key_id is outside"},
		{"certificate issuance with 2 bad members names the first in member order", issuedPage(func(c map[string]string) { c["ca"], c["cert"] = "x", "X" }), "member ca is"},
		{"certificate issuance whose valid_before is not above valid_after", issuedPage(func(c map[string]string) { c["valid_before"] = c["valid_after"] }), "valid_before is not above"},
		{"page of events at the batch limit", page(128, event("a", "s", biggest)), ""},
		{"page of events past the batch limit", page(129, event("a", "s", biggest)), "events count"},

		{"narrowing of a server", with(narrow(id("x")), "server:web1", ed, 1), ""},
		{"scope of a bad server", with(narrow(id("x")), "server:-o", ed, 1), "scope"},
		{"scope that is not tenant or a server", with(narrow(id("x")), "web1", ed, 1), "scope"},
		{"ca that is not a key", with(narrow(id("x")), "tenant", "junk", 1), "ca"},
		{"ts 0", with(narrow(id("x")), "tenant", ed, 0), "ts"},
		{"ts past 2^53-1", with(narrow(id("x")), "tenant", ed, canon.MaxSafeInt+1), "ts"},
		{"no entries", narrow(), "entries"},
		{"entries at the format cap", narrow(repeat(id("x"), recordEntries)...), ""},
		{"entries past the format cap", narrow(repeat(id("x"), recordEntries+1)...), "entries"},
		{"entry with no shape", narrow(&ownerv1.NarrowEntry{}), "no shape"},
		{"largest serial", narrow(serial("18446744073709551615")), ""},
		{"serial with a leading zero", narrow(serial("01")), "serial"},
		{"serial 0", narrow(serial("0")), "serial"},
		{"serial past 2^64-1", narrow(serial("18446744073709551616")), "serial"},
		{"id with a space", narrow(id("a b")), "id"},
		{"principal of a reserved account", narrow(principal("toor@web1")), "principal"},
		{"principal with no host", narrow(principal("deploy")), "principal"},
		{"line of a bad principal", narrow(line("deploy", "/bin/true")), "line"},
		{"line with no command", narrow(line("deploy@web1", "")), "line"},
		{"line with a quote in its command", narrow(line("deploy@web1", `say "hi"`)), "line"},
		{"line with a command at the format cap", narrow(line("deploy@web1", strings.Repeat("a", bundle.MaxString))), ""},
		{"line with a command past the format cap", narrow(line("deploy@web1", strings.Repeat("a", bundle.MaxString+1))), "line"},
		{"narrowing answer of 16 records", &ownerv1.NarrowResponse{Records: repeat(entry(1, 1), commonv1.MaxPostRecords)}, ""},
		{"narrowing answer with no records", &ownerv1.NarrowResponse{}, "records"},
		{"narrowing answer with 17 records", &ownerv1.NarrowResponse{Records: repeat(entry(1, 1), commonv1.MaxPostRecords+1)}, "records"},
		{"narrowing answer with a record past 64 KiB", &ownerv1.NarrowResponse{Records: repeat(entry(commonv1.MaxRecordObject+1, 1), 1)}, "object"},
		{"narrowing refusal", &ownerv1.NarrowResponse{Refusal: ptr(ownerv1.Refusal_REFUSAL_SCOPE)}, ""},
		{"narrowing refusal with records", &ownerv1.NarrowResponse{Refusal: ptr(ownerv1.Refusal_REFUSAL_SCOPE), Records: repeat(entry(1, 1), 1)}, "has records"},
		{"narrowing refusal that only PostResult carries", &ownerv1.NarrowResponse{Refusal: ptr(ownerv1.Refusal_REFUSAL_RELEASED)}, "PostResult"},
		{"narrowing refusal that is not a known value", &ownerv1.NarrowResponse{Refusal: ptr(ownerv1.Refusal(0))}, "known value"},

		{"report of a bad host", &ownerv1.GetHostReportRequest{Host: "a_b"}, "host"},
		{"report of a host", &ownerv1.GetHostReportRequest{Host: "web1"}, ""},
		{"report at the applied report cap", &ownerv1.GetHostReportResponse{Report: signed(hostreport.MaxAppliedReport), ReceivedAt: 1}, ""},
		{"report past the applied report cap", &ownerv1.GetHostReportResponse{Report: signed(hostreport.MaxAppliedReport + 1), ReceivedAt: 1}, "payload"},
		{"report with no receipt time", &ownerv1.GetHostReportResponse{Report: signed(1)}, "received_at"},
		{"report received past 2^53-1", &ownerv1.GetHostReportResponse{Report: signed(1), ReceivedAt: canon.MaxSafeInt + 1}, "received_at"},
		{"key document at the format cap", &ownerv1.PutHostKeyRequest{KeyDoc: signed(hostreport.MaxKeyDoc)}, ""},
		{"key document past the format cap", &ownerv1.PutHostKeyRequest{KeyDoc: signed(hostreport.MaxKeyDoc + 1)}, "payload"},
		{"key document answer at the format cap", &ownerv1.GetHostKeyResponse{KeyDoc: signed(hostreport.MaxKeyDoc)}, ""},
		{"key document answer past the format cap", &ownerv1.GetHostKeyResponse{KeyDoc: signed(hostreport.MaxKeyDoc + 1)}, "payload"},
		{"key document of a bad host", &ownerv1.GetHostKeyRequest{Host: "-o"}, "host"},
		{"refused key document", &ownerv1.PutHostKeyResponse{Verdict: refused, Refusal: ptr(ownerv1.Refusal_REFUSAL_NOT_NEWER)}, ""},
		{"refused key document with no refusal", &ownerv1.PutHostKeyResponse{Verdict: refused}, "refusal is set exactly"},
		{"key handle document at the format cap", &ownerv1.PutKeyHandleRequest{HandleDoc: signed(policydoc.MaxHandleDoc)}, ""},
		{"key handle document past the format cap", &ownerv1.PutKeyHandleRequest{HandleDoc: signed(policydoc.MaxHandleDoc + 1)}, "payload"},
		{"key handle document answer at the format cap", &ownerv1.GetKeyHandleResponse{HandleDoc: signed(policydoc.MaxHandleDoc)}, ""},
		{"key handle document answer past the format cap", &ownerv1.GetKeyHandleResponse{HandleDoc: signed(policydoc.MaxHandleDoc + 1)}, "payload"},
		{"refused key handle document", &ownerv1.PutKeyHandleResponse{Verdict: refused, Refusal: ptr(ownerv1.Refusal_REFUSAL_SCOPE)}, ""},
		{"refused key handle document with no refusal", &ownerv1.PutKeyHandleResponse{Verdict: refused}, "refusal is set exactly"},
		{"key handle of a tenant and a key", &ownerv1.GetKeyHandleRequest{Tenant: handleTenant, Fingerprint: fingerprint}, ""},
		{"key handle of a tenant that is a host name and not a UUID", &ownerv1.GetKeyHandleRequest{Tenant: "home", Fingerprint: fingerprint}, "tenant"},
		{"key handle of a bad tenant", &ownerv1.GetKeyHandleRequest{Tenant: "-o", Fingerprint: fingerprint}, "tenant"},
		{"key handle of a fingerprint with a bit past its 32 bytes", &ownerv1.GetKeyHandleRequest{Tenant: handleTenant, Fingerprint: fingerprint[:len(fingerprint)-1] + "B"}, "fingerprint"},

		{"pending request", access(pending, nil), ""},
		{"request with no state", access(0, nil), "state"},
		{"stored request document past 2 KiB", access(pending, func(r *ownerv1.AccessRequest) { r.Request = signed(2049) }), "payload"},
		{"pending request with a certificate", access(pending, cert([]byte{1})), "cert"},
		{"approved request with no certificate", access(approved, noApproval), "cert"},
		{"approved request with an empty certificate", access(approved, cert([]byte{})), "cert"},
		{"approved request with a certificate past 4 KiB", access(approved, cert(make([]byte, 4097))), "cert"},
		{"approved request with a certificate at 4 KiB", access(approved, cert(make([]byte, 4096))), ""},
		{"denied request with no note", access(denied, noApproval), ""},
		{"pending request with a note", access(pending, note("no")), "denied_note"},
		{"denied request with an empty note", access(denied, note("")), "denied_note"},
		{"denied request with a note past 500 bytes", access(denied, note(strings.Repeat("n", 501))), "denied_note"},
		{"denied request with a note at 500 bytes", access(denied, note(strings.Repeat("n", 500))), ""},
		{"denied request with a note that is not printable", access(denied, note("a\nb")), "denied_note"},

		{"requests limit 0", &ownerv1.OwnerServiceListRequestsRequest{}, "limit"},
		{"requests limit 100 of a state", &ownerv1.OwnerServiceListRequestsRequest{Limit: 100, State: ptr(approved)}, ""},
		{"requests of a state that is not a known value", &ownerv1.OwnerServiceListRequestsRequest{Limit: 1, State: ptr(ownerv1.RequestState(9))}, "state"},
		{"requests of the unspecified state", &ownerv1.OwnerServiceListRequestsRequest{Limit: 1, State: ptr(ownerv1.RequestState(0))}, "state"},
		{"requests page", &ownerv1.OwnerServiceListRequestsResponse{Requests: []*ownerv1.ListedRequest{ownerv1.ListedAccess(access(pending, nil))}, Next: ptr("c")}, ""},
		{"requests page with a bad request", &ownerv1.OwnerServiceListRequestsResponse{Requests: []*ownerv1.ListedRequest{{}}}, "request 0"},
		{"request of a bad id", &ownerv1.OwnerServiceGetRequestRequest{Id: hexID[2:]}, "id"},
		{"request answer with a bad request", &ownerv1.OwnerServiceGetRequestResponse{}, "request"},
		{"approval of a request", &ownerv1.ApproveRequestRequest{Id: hexID, Cert: []byte{1}}, ""},
		{"approval of a bad id", &ownerv1.ApproveRequestRequest{Id: "x", Cert: []byte{1}}, "id"},
		{"approval with no certificate", &ownerv1.ApproveRequestRequest{Id: hexID}, "cert"},
		{"approval that disagrees with its refusal", &ownerv1.ApproveRequestResponse{Verdict: refused}, "refusal is set exactly"},
		{"denial with no note", &ownerv1.DenyRequestRequest{Id: hexID}, ""},
		{"denial with a note at 500 bytes", &ownerv1.DenyRequestRequest{Id: hexID, Note: ptr(strings.Repeat("n", 500))}, ""},
		{"denial with a note past 500 bytes", &ownerv1.DenyRequestRequest{Id: hexID, Note: ptr(strings.Repeat("n", 501))}, "note"},
		{"denial with a note that is present and empty", &ownerv1.DenyRequestRequest{Id: hexID, Note: ptr("")}, "note"},
		{"denial of a bad id", &ownerv1.DenyRequestRequest{Id: "x"}, "id"},
		{"denial that disagrees with its refusal", &ownerv1.DenyRequestResponse{Verdict: stored, Refusal: quorum}, "refusal is set exactly"},

		{"invite at the format cap", &ownerv1.CreateInviteRequest{Invite: signed(agentdoc.MaxInvite)}, ""},
		{"invite past the format cap", &ownerv1.CreateInviteRequest{Invite: signed(agentdoc.MaxInvite + 1)}, "payload"},
		{"stored invite past the format cap", &ownerv1.OwnerServiceGetInviteResponse{Invite: storedInvite(func(i *ownerv1.StoredInvite) { i.Invite = signed(agentdoc.MaxInvite + 1) })}, "payload"},
		{"a reveal", &ownerv1.InviteReveal{Device: "laptop", Reveal: make([]byte, agentdoc.NonceSize)}, ""},
		{"a reveal of a device that is no account name", &ownerv1.InviteReveal{Device: "A", Reveal: make([]byte, agentdoc.NonceSize)}, "device"},
		{"a reveal of 31 bytes", &ownerv1.InviteReveal{Device: "laptop", Reveal: make([]byte, agentdoc.NonceSize-1)}, "reveal is 31"},
		{"stored invite with 16 reveals", &ownerv1.OwnerServiceGetInviteResponse{Invite: storedInvite(func(i *ownerv1.StoredInvite) { i.Reveals = revealsOf(agentdoc.MaxSealRecipients) })}, ""},
		{"stored invite with 17 reveals", &ownerv1.OwnerServiceGetInviteResponse{Invite: storedInvite(func(i *ownerv1.StoredInvite) { i.Reveals = revealsOf(agentdoc.MaxSealRecipients + 1) })}, "17 reveals"},
		{"stored invite with a reveal that fails its check", &ownerv1.WaitInviteResponse{Invite: storedInvite(func(i *ownerv1.StoredInvite) {
			i.Reveals = []*ownerv1.InviteReveal{{Device: "laptop"}}
		})}, "reveal 0"},
		{"stored invite with 2 reveals of 1 device", &ownerv1.OwnerServiceGetInviteResponse{Invite: storedInvite(func(i *ownerv1.StoredInvite) {
			i.Reveals = []*ownerv1.InviteReveal{revealsOf(1)[0], revealsOf(1)[0]}
		})}, "repeats device"},
		{"a reveal call", &ownerv1.RevealInviteRequest{InviteId: hexID, Device: "laptop", Reveal: make([]byte, agentdoc.NonceSize)}, ""},
		{"a reveal call of a bad id", &ownerv1.RevealInviteRequest{InviteId: "x", Device: "laptop", Reveal: make([]byte, agentdoc.NonceSize)}, "id"},
		{"a reveal call of a bad device", &ownerv1.RevealInviteRequest{InviteId: hexID, Device: "A", Reveal: make([]byte, agentdoc.NonceSize)}, "device"},
		{"a reveal call of 33 bytes", &ownerv1.RevealInviteRequest{InviteId: hexID, Device: "laptop", Reveal: make([]byte, agentdoc.NonceSize+1)}, "reveal is 33"},
		{"a reveal answer that disagrees with its refusal", &ownerv1.RevealInviteResponse{Verdict: refused}, "refusal is set exactly"},
		{"a stored reveal answer", &ownerv1.RevealInviteResponse{Verdict: stored}, ""},
		{"invite with a seal at the format cap", &ownerv1.CreateInviteRequest{Invite: signed(1), Seal: make([]byte, agentdoc.MaxSeal)}, ""},
		{"invite with a seal past the format cap", &ownerv1.CreateInviteRequest{Invite: signed(1), Seal: make([]byte, agentdoc.MaxSeal+1)}, "seal"},
		{"stored invite with a seal past the format cap", &ownerv1.OwnerServiceGetInviteResponse{Invite: storedInvite(func(i *ownerv1.StoredInvite) { i.Seal = make([]byte, agentdoc.MaxSeal+1) })}, "seal"},
		{"stored invite", &ownerv1.CreateInviteResponse{Verdict: stored, InviteId: ptr(hexID), State: ptr(open)}, ""},
		{"refused invite", &ownerv1.CreateInviteResponse{Verdict: refused, Refusal: ptr(ownerv1.Refusal_REFUSAL_CAP)}, ""},
		{"stored invite with a state that is not a known value", &ownerv1.CreateInviteResponse{Verdict: stored, InviteId: ptr(hexID), State: ptr(ownerv1.InviteState(9))}, "state is 9"},
		{"invite of a bad id", &ownerv1.OwnerServiceGetInviteRequest{InviteId: "x"}, "id"},
		{"invite with no join", &ownerv1.OwnerServiceGetInviteResponse{Invite: storedInvite(nil)}, ""},
		{"joined invite with an address of 64 bytes", &ownerv1.OwnerServiceGetInviteResponse{Invite: joinedInvite(func(i *ownerv1.StoredInvite) { i.JoinedFrom = ptr(strings.Repeat("a", 64)) })}, ""},
		{"cancelled invite that kept its join", &ownerv1.OwnerServiceGetInviteResponse{Invite: joinedInvite(func(i *ownerv1.StoredInvite) { i.State = cancelled })}, ""},
		{"answer with no invite", &ownerv1.OwnerServiceGetInviteResponse{}, "invite"},
		{"invite with no document", &ownerv1.OwnerServiceGetInviteResponse{Invite: storedInvite(func(i *ownerv1.StoredInvite) { i.Invite = nil })}, "invite"},
		{"invite with a state that is not a known value", &ownerv1.WaitInviteResponse{Invite: storedInvite(func(i *ownerv1.StoredInvite) { i.State = 9 })}, "state"},
		{"open invite with a join", &ownerv1.OwnerServiceGetInviteResponse{Invite: joinedInvite(func(i *ownerv1.StoredInvite) { i.State = open })}, "has a join"},
		{"joined invite with no join", &ownerv1.OwnerServiceGetInviteResponse{Invite: storedInvite(func(i *ownerv1.StoredInvite) { i.State = joined })}, "has no join"},
		{"approved invite with no join", &ownerv1.OwnerServiceGetInviteResponse{Invite: storedInvite(func(i *ownerv1.StoredInvite) { i.State = ownerv1.InviteState_INVITE_STATE_APPROVED })}, "has no join"},
		{"invite with a join of 1 signature", &ownerv1.OwnerServiceGetInviteResponse{Invite: joinedInvite(func(i *ownerv1.StoredInvite) { i.Join = entry(1, 1) })}, "join has 1 signatures"},
		{"invite joined from an address with no join", &ownerv1.OwnerServiceGetInviteResponse{Invite: storedInvite(func(i *ownerv1.StoredInvite) { i.JoinedFrom = ptr("a") })}, "without a join"},
		// The newline is past the printable check, so a scan that ran before the length check would give another error.
		{"invite joined from an address of 65 bytes that is not printable", &ownerv1.OwnerServiceGetInviteResponse{Invite: joinedInvite(func(i *ownerv1.StoredInvite) { i.JoinedFrom = ptr(strings.Repeat("a", 64) + "\n") })}, "over the 64"},
		{"invite joined from an address that is not printable", &ownerv1.OwnerServiceGetInviteResponse{Invite: joinedInvite(func(i *ownerv1.StoredInvite) { i.JoinedFrom = ptr("a\nb") })}, "joined_from"},
		{"invite joined from an address that is present and empty", &ownerv1.OwnerServiceGetInviteResponse{Invite: joinedInvite(func(i *ownerv1.StoredInvite) { i.JoinedFrom = ptr("") })}, "joined_from"},

		{"invites limit 0", &ownerv1.ListInvitesRequest{}, "limit"},
		{"empty page of invites", &ownerv1.ListInvitesResponse{}, ""},
		{"page of 100 invites", &ownerv1.ListInvitesResponse{Invites: repeat(inviteRow(nil), 100), Next: ptr("c")}, ""},
		{"page of 101 invites", &ownerv1.ListInvitesResponse{Invites: repeat(inviteRow(nil), 101)}, "invites"},
		{"invites page with a bad cursor", &ownerv1.ListInvitesResponse{Next: ptr("")}, "next"},
		{"invite row of a bad id", &ownerv1.ListInvitesResponse{Invites: []*ownerv1.InviteRow{inviteRow(func(r *ownerv1.InviteRow) { r.InviteId = "x" })}}, "id"},
		{"invite row of a name outside the account name grammar", &ownerv1.ListInvitesResponse{Invites: []*ownerv1.InviteRow{inviteRow(func(r *ownerv1.InviteRow) { r.Agent = "Owner" })}}, "agent"},
		{"invite row of a device label that is no agent name, owner-login", &ownerv1.ListInvitesResponse{Invites: []*ownerv1.InviteRow{inviteRow(func(r *ownerv1.InviteRow) { r.Agent = "owner-login" })}}, ""},
		{"invite row with no state", &ownerv1.ListInvitesResponse{Invites: []*ownerv1.InviteRow{inviteRow(func(r *ownerv1.InviteRow) { r.State = 0 })}}, "state"},
		{"invite row that expires at 0", &ownerv1.ListInvitesResponse{Invites: []*ownerv1.InviteRow{inviteRow(func(r *ownerv1.InviteRow) { r.Expires = 0 })}}, "expires"},
		{"wait for an invite with no state", &ownerv1.WaitInviteRequest{InviteId: hexID}, ""},
		{"wait for an invite state that is not a known value", &ownerv1.WaitInviteRequest{InviteId: hexID, StateWas: ptr(ownerv1.InviteState(9))}, "state_was"},
		{"wait for an invite of a bad id", &ownerv1.WaitInviteRequest{InviteId: "x"}, "id"},
		{"cancel for a mismatch", &ownerv1.CancelInviteRequest{InviteId: hexID, Reason: ownerv1.CancelReason_CANCEL_REASON_MISMATCH}, ""},
		{"cancel with no reason", &ownerv1.CancelInviteRequest{InviteId: hexID}, "reason"},
		{"cancel with a reason that is not a known value", &ownerv1.CancelInviteRequest{InviteId: hexID, Reason: 9}, "reason"},
		{"cancel of a bad id", &ownerv1.CancelInviteRequest{InviteId: "x", Reason: 1}, "id"},
		{"cancel answered cancelled", &ownerv1.CancelInviteResponse{State: cancelled}, ""},
		{"cancel answered with no state", &ownerv1.CancelInviteResponse{}, "state"},
		{"cancel answered open", &ownerv1.CancelInviteResponse{State: open}, "never answers"},
		{"cancel answered joined", &ownerv1.CancelInviteResponse{State: joined}, "never answers"},

		{"no key lists", &ownerv1.ListKeyListsResponse{}, ""},
		{"key lists of every admin key", &ownerv1.ListKeyListsResponse{Keylists: repeat(entry(policydoc.MaxKeyList, 1), adminKeys)}, ""},
		{"key lists past the admin keys", &ownerv1.ListKeyListsResponse{Keylists: repeat(entry(1, 1), adminKeys+1)}, "keylists"},
		{"key list answer past the format cap", &ownerv1.ListKeyListsResponse{Keylists: []*commonv1.Entry{entry(policydoc.MaxKeyList+1, 1)}}, "object"},
		{"key list with 2 signatures", &ownerv1.ListKeyListsResponse{Keylists: []*commonv1.Entry{entry(1, 1, 1)}}, "want 1"},
		{"key list with no signature", &ownerv1.ListKeyListsResponse{Keylists: []*commonv1.Entry{entry(1)}}, "want 1"},

		{"changes request", &ownerv1.ListChangesRequest{}, ""},
		{"no changes", changes(), ""},
		{"changes of every admin key", changes(repeat(candidateChange(func(c *ownerv1.CandidateChange) {
			c.Signers, c.Version, c.StoredAt = 16, canon.MaxSafeInt, canon.MaxSafeInt
		}), adminKeys)...), ""},
		{"changes past the admin keys", changes(repeat(candidateChange(nil), adminKeys+1)...), "changes"},
		{"change of a hash that is bare hex", changes(candidateChange(func(c *ownerv1.CandidateChange) { c.Hash = hash[len("sha256:"):] })), "hash"},
		{"change of version 0", changes(candidateChange(func(c *ownerv1.CandidateChange) { c.Version = 0 })), "version"},
		{"change with no signers", changes(candidateChange(func(c *ownerv1.CandidateChange) { c.Signers = 0 })), "signers"},
		{"change with more signers than admin keys", changes(candidateChange(func(c *ownerv1.CandidateChange) { c.Signers = 17 })), "signers"},
		{"change stored at 0", changes(candidateChange(func(c *ownerv1.CandidateChange) { c.StoredAt = 0 })), "stored_at"},

		{"candidate grants of 1 server", &ownerv1.ListCandidateGrantsRequest{After: ptr("c"), Limit: ownerv1.MaxPage, Server: ptr("web1")}, ""},
		{"candidate grants limit 0", &ownerv1.ListCandidateGrantsRequest{}, "limit"},
		{"candidate grants limit 101", &ownerv1.ListCandidateGrantsRequest{Limit: ownerv1.MaxPage + 1}, "limit"},
		{"candidate grants of a bad server", &ownerv1.ListCandidateGrantsRequest{Limit: 1, Server: ptr("a_b")}, "server"},
		{"no candidate grants", candidateGrants(), ""},
		{"page of 100 candidate grants", &ownerv1.ListCandidateGrantsResponse{Grants: repeat(candidateGrant(nil), ownerv1.MaxPage), Next: ptr("c")}, ""},
		{"page of 101 candidate grants", candidateGrants(repeat(candidateGrant(nil), ownerv1.MaxPage+1)...), "grants"},
		{"candidate grants page with a bad cursor", &ownerv1.ListCandidateGrantsResponse{Next: ptr("")}, "next"},
		{"candidate grant of a bad server", candidateGrants(candidateGrant(func(g *ownerv1.CandidateGrant) { g.Server = "a_b" })), "server"},
		{"candidate grant of a hash that is bare hex", candidateGrants(candidateGrant(func(g *ownerv1.CandidateGrant) { g.Hash = hash[len("sha256:"):] })), "hash"},
		{"candidate grant of a fingerprint of 42 characters", candidateGrants(candidateGrant(func(g *ownerv1.CandidateGrant) { g.Fingerprint = fingerprint[:42] })), "fingerprint"},

		{"login reports of a host", &ownerv1.ListLoginReportsRequest{Host: "web1", Kind: logins, Since: ptr(uint64(1)), After: ptr("c"), Limit: 1000}, ""},
		{"claim reports of a host", &ownerv1.ListLoginReportsRequest{Host: "web1", Kind: ownerv1.ReportKind_REPORT_KIND_CLAIMS, Limit: 1}, ""},
		{"login reports of a bad host", &ownerv1.ListLoginReportsRequest{Host: "a_b", Kind: logins, Limit: 1}, "host"},
		{"login reports of no kind", &ownerv1.ListLoginReportsRequest{Host: "web1", Limit: 1}, "kind is 0"},
		{"login reports since 0", &ownerv1.ListLoginReportsRequest{Host: "web1", Kind: logins, Since: ptr(uint64(0)), Limit: 1}, "since"},
		{"login reports with a cursor that is present and empty", &ownerv1.ListLoginReportsRequest{Host: "web1", Kind: logins, After: ptr(""), Limit: 1}, "after"},
		{"login reports limit 1001", &ownerv1.ListLoginReportsRequest{Host: "web1", Kind: logins, Limit: 1001}, "limit"},
		{"empty page of reports", &ownerv1.ListLoginReportsResponse{}, ""},
		{"page of the largest report", &ownerv1.ListLoginReportsResponse{Reports: []*ownerv1.StoredReport{storedReport(commonv1.MaxLoginsDocBytes)}, Next: ptr("c")}, ""},
		{"report past the larger payload cap", &ownerv1.ListLoginReportsResponse{Reports: []*ownerv1.StoredReport{storedReport(commonv1.MaxLoginsDocBytes + 1)}}, "payload"},
		{"stored report with no receipt time", &ownerv1.ListLoginReportsResponse{Reports: []*ownerv1.StoredReport{{Report: signed(1)}}}, "received_at"},
		{"page of 1,001 reports", &ownerv1.ListLoginReportsResponse{Reports: repeat(storedReport(1), ownerv1.MaxLimit+1)}, "1001 reports"},
		{"page of reports past the budget", &ownerv1.ListLoginReportsResponse{Reports: repeat(storedReport(commonv1.MaxLoginsDocBytes), 2)}, "reports count"},
		{"page of reports with a bad cursor", &ownerv1.ListLoginReportsResponse{Next: ptr("")}, "next"},

		{"sign-up of 2 admin keys, 1 read key and 1 recovery key", signUp(), ""},
		{"sign-up code of 42 characters", signUp(func(r *ownerv1.SignUpRequest) { r.Code = strings.Repeat("A", 42) }), "code is not"},
		{"sign-up code with a character outside the URL-safe alphabet", signUp(func(r *ownerv1.SignUpRequest) { r.Code = strings.Repeat("A", 42) + "+" }), "code is not"},
		{"sign-up code with a bit past its 32 bytes", signUp(func(r *ownerv1.SignUpRequest) { r.Code = strings.Repeat("A", 42) + "B" }), "code is not"},
		{"sign-up verifier of 42 characters", signUp(func(r *ownerv1.SignUpRequest) { r.CodeVerifier = strings.Repeat("v", 42) }), "code_verifier is 42"},
		{"sign-up verifier of 128 characters", signUp(func(r *ownerv1.SignUpRequest) { r.CodeVerifier = strings.Repeat("v", 128) }), ""},
		{"sign-up verifier of 129 characters", signUp(func(r *ownerv1.SignUpRequest) { r.CodeVerifier = strings.Repeat("v", 129) }), "code_verifier is 129"},
		{"sign-up verifier of every unreserved punctuation mark", signUp(func(r *ownerv1.SignUpRequest) { r.CodeVerifier = strings.Repeat("-._~", 11) }), ""},
		{"sign-up verifier that RFC 7636 gives as its example, with upper case and digits", signUp(func(r *ownerv1.SignUpRequest) { r.CodeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" }), ""},
		{"sign-up verifier with a character outside the unreserved set", signUp(func(r *ownerv1.SignUpRequest) { r.CodeVerifier = strings.Repeat("v", 42) + "+" }), "not a letter"},

		{"sign-up with no admin keys", signUp(func(r *ownerv1.SignUpRequest) { r.AdminKeys, r.Sigs = nil, nil }), "0 admin_keys"},
		{"sign-up with the most admin keys", signUp(withAdminKeys(k, adminKeys)), ""},
		{"sign-up with more admin keys than a policy holds", signUp(withAdminKeys(k, adminKeys+1)), "17 admin_keys"},
		{"sign-up with an admin key that is no key line", signUp(func(r *ownerv1.SignUpRequest) { r.AdminKeys = []string{"junk", k[1]} }), "admin_keys 0"},
		{"sign-up with a threshold of 0", signUp(func(r *ownerv1.SignUpRequest) { r.Threshold = 0 }), "threshold 0"},
		{"sign-up with the largest threshold", signUp(func(r *ownerv1.SignUpRequest) { r.Threshold = bundle.MaxThreshold }), ""},
		{"sign-up with a threshold above the largest", signUp(func(r *ownerv1.SignUpRequest) { r.Threshold = bundle.MaxThreshold + 1 }), "threshold 16"},

		{"sign-up with no read keys", signUp(func(r *ownerv1.SignUpRequest) { r.ReadKeys = nil }), "0 read_keys"},
		{"sign-up with 4 read keys", signUp(func(r *ownerv1.SignUpRequest) { r.ReadKeys = k[2:6] }), ""},
		{"sign-up with 5 read keys", signUp(func(r *ownerv1.SignUpRequest) { r.ReadKeys = k[2:7] }), "5 read_keys"},
		{"sign-up with a read key that is no key line", signUp(func(r *ownerv1.SignUpRequest) { r.ReadKeys = []string{ed, "junk"} }), "read_keys 1"},

		{"sign-up with no recovery keys", signUp(func(r *ownerv1.SignUpRequest) { r.RecoveryKeys = nil }), "0 recovery_keys"},
		{"sign-up with the most recovery keys", signUp(func(r *ownerv1.SignUpRequest) { r.RecoveryKeys = k[6 : 6+bundle.MaxRecoveryKeys] }), ""},
		{"sign-up with more recovery keys than a policy holds", signUp(func(r *ownerv1.SignUpRequest) { r.RecoveryKeys = k[6 : 7+bundle.MaxRecoveryKeys] }), "5 recovery_keys"},
		{"sign-up with a recovery key that is no key line", signUp(func(r *ownerv1.SignUpRequest) { r.RecoveryKeys = []string{"junk"} }), "recovery_keys 0"},
		{"sign-up with a recovery key that is no admin key", signUp(func(r *ownerv1.SignUpRequest) { r.RecoveryKeys = k[6:7] }), ""},
		{"sign-up with a recovery key that is an admin key with another comment", signUp(func(r *ownerv1.SignUpRequest) { r.RecoveryKeys = []string{k[0] + " laptop"} }), ""},
		{"sign-up with 1 recovery key twice", signUp(func(r *ownerv1.SignUpRequest) { r.RecoveryKeys = []string{k[6], k[6]} }), "identity of an earlier"},
		{"sign-up with a recovery key and its FIDO twin", signUp(func(r *ownerv1.SignUpRequest) { r.RecoveryKeys = []string{k[6], fidoTwin(t, k[6])} }), "identity of an earlier"},
		{"sign-up with a recovery key that is the FIDO twin of an admin key", signUp(func(r *ownerv1.SignUpRequest) { r.RecoveryKeys = []string{fidoTwin(t, k[0])} }), "is no admin key"},

		{"sign-up with fewer signatures than admin keys", signUp(func(r *ownerv1.SignUpRequest) { r.Sigs = r.Sigs[:1] }), "1 sigs for 2"},
		{"sign-up with more signatures than admin keys", signUp(func(r *ownerv1.SignUpRequest) { r.Sigs = repeat([]byte{1}, 3) }), "3 sigs for 2"},
		{"sign-up with an empty signature", signUp(func(r *ownerv1.SignUpRequest) { r.Sigs = [][]byte{{1}, {}} }), "sig 1"},
		{"sign-up with a signature of 4,096 bytes", signUp(func(r *ownerv1.SignUpRequest) { r.Sigs = [][]byte{make([]byte, commonv1.MaxSigBytes), {1}} }), ""},
		{"sign-up with a signature of 4,097 bytes", signUp(func(r *ownerv1.SignUpRequest) { r.Sigs = [][]byte{{1}, make([]byte, commonv1.MaxSigBytes+1)} }), "sig 1"},

		{"sign-up answer with a tenant", &ownerv1.SignUpResponse{Tenant: handleTenant}, ""},
		{"sign-up answer with the creation time of another tenant", &ownerv1.SignUpResponse{ExistingCreatedAt: canon.MaxSafeInt}, ""},
		{"sign-up answer with a creation time past 2^53-1", &ownerv1.SignUpResponse{ExistingCreatedAt: canon.MaxSafeInt + 1}, "existing_created_at"},
		{"sign-up answer with a tenant and a creation time", &ownerv1.SignUpResponse{Tenant: handleTenant, ExistingCreatedAt: 1}, "exactly when"},
		{"sign-up answer with neither", &ownerv1.SignUpResponse{}, "exactly when"},
		{"sign-up answer with a tenant that is not a UUID", &ownerv1.SignUpResponse{Tenant: "home"}, "tenant is not"},

		{"a registration of a 1-byte token", register(1, production, 1700000000), ""},
		{"a registration of the largest token at the largest time", register(ownerv1.MaxApnsToken, development, canon.MaxSafeInt), ""},
		{"a registration of no token", register(0, production, 1700000000), "apns_token is 0"},
		{"a registration of a token 1 byte over the largest", register(ownerv1.MaxApnsToken+1, production, 1700000000), "apns_token is 257"},
		{"a registration with no environment", register(32, ownerv1.ApnsEnvironment_APNS_ENVIRONMENT_UNSPECIFIED, 1700000000), "environment"},
		{"a registration with an environment that is not a known value", register(32, 3, 1700000000), "environment"},
		{"a registration with no ts", register(32, production, 0), "ts 0"},
		{"a registration with a ts past 2^53-1", register(32, production, canon.MaxSafeInt+1), "ts"},
		{"an unregistration at 1 second", &ownerv1.UnregisterNotificationsRequest{Ts: 1}, ""},
		{"an unregistration with no ts", &ownerv1.UnregisterNotificationsRequest{}, "ts 0"},
		{"an unregistration with a ts past 2^53-1", &ownerv1.UnregisterNotificationsRequest{Ts: canon.MaxSafeInt + 1}, "ts"},

		{"audit rows from the largest seq", &ownerv1.ListAuditRowsRequest{FromSeq: canon.MaxSafeInt, Limit: ownerv1.MaxLimit}, ""},
		{"audit rows since 1 with no from_seq", &ownerv1.ListAuditRowsRequest{SinceTs: ptr(uint64(1)), Limit: 1}, ""},
		{"audit rows from a seq past 2^53-1", &ownerv1.ListAuditRowsRequest{FromSeq: canon.MaxSafeInt + 1, Limit: 1}, "from_seq"},
		{"audit rows since 0", &ownerv1.ListAuditRowsRequest{SinceTs: ptr(uint64(0)), Limit: 1}, "since_ts"},
		{"audit rows since a time past 2^53-1", &ownerv1.ListAuditRowsRequest{SinceTs: ptr(uint64(canon.MaxSafeInt + 1)), Limit: 1}, "since_ts"},
		{"audit rows since a time and from a seq", &ownerv1.ListAuditRowsRequest{FromSeq: 1, SinceTs: ptr(uint64(1)), Limit: 1}, "both set"},
		{"audit rows with no limit", &ownerv1.ListAuditRowsRequest{}, "limit"},
		{"audit head at its caps", auditHead(ed), ""},
		{"audit head with a payload of 257 bytes", auditHead(ed, func(h *ownerv1.AuditHead) { h.Payload = make([]byte, 257) }), "payload is 257"},
		{"audit head with a key that is no key line", auditHead(ed, func(h *ownerv1.AuditHead) { h.Key = "junk" }), "key:"},
		{"audit page with no rows", auditPage(ed, nil), ""},
		{"audit page of 1,000 rows at the largest seq", auditPage(ed, repeat([]byte{1}, ownerv1.MaxLimit), func(r *ownerv1.ListAuditRowsResponse) { r.FirstSeq = canon.MaxSafeInt }), ""},
		{"audit page of 4 rows of 131,072 bytes", auditPage(ed, repeat(make([]byte, 128<<10), 4)), ""},
		{"audit page with no head", auditPage(ed, nil, func(r *ownerv1.ListAuditRowsResponse) { r.Head = nil }), "head: payload is empty"},
		{"audit page with a head that fails its check", auditPage(ed, nil, func(r *ownerv1.ListAuditRowsResponse) { r.Head.Key = "junk" }), "head: key"},
		{"audit page with a first_seq of 0", auditPage(ed, nil, func(r *ownerv1.ListAuditRowsResponse) { r.FirstSeq = 0 }), "first_seq"},
		{"audit page with a first_seq past 2^53-1", auditPage(ed, nil, func(r *ownerv1.ListAuditRowsResponse) { r.FirstSeq = canon.MaxSafeInt + 1 }), "first_seq"},
		{"audit page of 1,001 rows", auditPage(ed, repeat([]byte{1}, ownerv1.MaxLimit+1)), "1001 rows"},
		{"audit page with an empty row", auditPage(ed, [][]byte{{1}, {}}), "row 1 is empty"},
		{"audit page with a row of 131,073 bytes", auditPage(ed, [][]byte{make([]byte, 128<<10+1)}), "row 0 is 131073"},
		{"audit page of 5 rows of 131,072 bytes", auditPage(ed, repeat(make([]byte, 128<<10), 5)), "rows count"},
	}
	runValidateRows(t, append(tests, signinRows()...))
}

func TestRefusalHasAValueNamedForEachSshsigReasonAKeyDocumentReaches(t *testing.T) {
	tests := []struct {
		reason string
		value  ownerv1.Refusal
	}{
		{"Armor", ownerv1.Refusal_REFUSAL_ARMOR},
		{"Format", ownerv1.Refusal_REFUSAL_FORMAT},
		{"Namespace", ownerv1.Refusal_REFUSAL_NAMESPACE},
		{"HashAlgorithm", ownerv1.Refusal_REFUSAL_HASH_ALGORITHM},
		{"SignatureAlgorithm", ownerv1.Refusal_REFUSAL_SIGNATURE_ALGORITHM},
		{"UntrustedKey", ownerv1.Refusal_REFUSAL_UNTRUSTED_KEY},
		{"BadSignature", ownerv1.Refusal_REFUSAL_BAD_SIGNATURE},
		{"UserPresence", ownerv1.Refusal_REFUSAL_USER_PRESENCE},
		{"OpenSSHRefused", ownerv1.Refusal_REFUSAL_OPENSSH_REFUSED},
	}
	for _, tc := range tests {
		t.Run(tc.reason, func(t *testing.T) {
			got := strings.ReplaceAll(ownerv1.Refusal_name[int32(tc.value)], "_", "")
			if want := "REFUSAL" + strings.ToUpper(tc.reason); got != want {
				t.Errorf("value %d is named %s, want the name of %s", tc.value, got, want)
			}
		})
	}
}

func TestEveryRefusalFieldOfTheServicePackagesRefusesTheTwoThatOnlyPostResultCarries(t *testing.T) {
	heldByParent := map[protoreflect.FullName]bool{"tilism.access.owner.v1.RecordResult": true}
	swept := 0
	protoregistry.GlobalTypes.RangeMessages(func(mt protoreflect.MessageType) bool {
		md := mt.Descriptor()
		refusal := md.Fields().ByName("refusal")
		if !strings.HasPrefix(string(md.FullName()), "tilism.access.") || strings.HasPrefix(string(md.FullName()), "tilism.access.ca.") ||
			refusal == nil || refusal.Enum() == nil || refusal.Enum().FullName() != "tilism.access.owner.v1.Refusal" {
			return true
		}
		if _, ok := mt.New().Interface().(validator); !ok {
			if !heldByParent[md.FullName()] {
				t.Errorf("%s has a refusal and no Validate", md.FullName())
			}
			return true
		}
		for _, value := range []ownerv1.Refusal{ownerv1.Refusal_REFUSAL_RELEASED, ownerv1.Refusal_REFUSAL_REVOKED} {
			swept++
			m := mt.New()
			m.Set(refusal, protoreflect.ValueOfEnum(protoreflect.EnumNumber(value)))
			if verdict := md.Fields().ByName("verdict"); verdict != nil {
				m.Set(verdict, protoreflect.ValueOfEnum(protoreflect.EnumNumber(ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED)))
			}
			v, _ := m.Interface().(validator)
			if err := v.Validate(); err == nil || !strings.Contains(err.Error(), "only CAService.PostResult") {
				t.Errorf("%s with %s: got %v, want the refusal that only PostResult carries", md.FullName(), value, err)
			}
		}
		return true
	})
	if swept == 0 {
		t.Error("no message with a refusal is registered, so nothing was checked")
	}
}

// A filter that names every kind is the only way to select ACTIVITY_KIND_CERT_ISSUED with the rest, so a new kind that
// takes the count past the cap fails here.
func TestTheKindsCapHoldsEveryActivityKind(t *testing.T) {
	kinds := len(ownerv1.ActivityKind_name) - 1
	if ownerv1.MaxKinds < kinds {
		t.Fatalf("MaxKinds is %d, under the %d activity kinds that a filter of every kind names", ownerv1.MaxKinds, kinds)
	}
}
