package ownerv1_test

import (
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/canon"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

var (
	code43   = strings.Repeat("A", 43)
	verifier = strings.Repeat("v", 43)
	keyHash  = hash
)

func identity(method string, edit ...func(*ownerv1.JoinIdentity)) *ownerv1.JoinIdentity {
	id := &ownerv1.JoinIdentity{MethodId: hexID, Method: method}
	switch method {
	case "apple", "google":
		id.Email = proto.String("owner@example.com")
	case "github":
		id.Login = proto.String("octo-cat")
	case "passkey":
		id.PasskeyLabel = proto.String("iCloud Keychain")
	}
	for _, e := range edit {
		e(id)
	}
	return id
}

func storedJoin(state ownerv1.JoinRequestState, edit ...func(*ownerv1.StoredJoinRequest)) *ownerv1.StoredJoinRequest {
	r := &ownerv1.StoredJoinRequest{Request: signed(1), State: state, Identity: identity("google")}
	nonce := make([]byte, 32)
	if state == ownerv1.JoinRequestState_JOIN_REQUEST_STATE_ANSWERED {
		r.Answer = nonce
	}
	if state == ownerv1.JoinRequestState_JOIN_REQUEST_STATE_REVEALED || state == ownerv1.JoinRequestState_JOIN_REQUEST_STATE_APPROVED {
		r.Answer, r.Reveal, r.Proof = nonce, nonce, nonce
	}
	for _, e := range edit {
		e(r)
	}
	return r
}

func record(provider string, edit ...func(*ownerv1.MethodRecord)) *ownerv1.MethodRecord {
	r := &ownerv1.MethodRecord{Provider: provider}
	switch provider {
	case "apple", "google":
		r.Subject, r.Email = proto.String("110169484474386276334"), proto.String("owner@example.com")
	case "github":
		r.Subject, r.Login = proto.String("583231"), proto.String("octo-cat")
	case "passkey":
		r.Credential, r.KeyHash = proto.String("AAECAwQFBgcICQoLDA0ODw"), proto.String(keyHash)
	}
	for _, e := range edit {
		e(r)
	}
	return r
}

func method(kind string, edit ...func(*ownerv1.SignInMethod)) *ownerv1.SignInMethod {
	id := identity(kind)
	r := record(kind)
	m := &ownerv1.SignInMethod{Id: hexID, Kind: kind, Email: id.Email, Login: id.Login, PasskeyLabel: id.PasskeyLabel,
		AddedAt: 1700000000, Subject: r.Subject, Credential: r.Credential, KeyHash: r.KeyHash}
	if kind == "passkey" {
		m.Synced = proto.Bool(true)
	}
	for _, e := range edit {
		e(m)
	}
	return m
}

func block(edit ...func(*ownerv1.JoinBlock)) *ownerv1.JoinBlock {
	b := &ownerv1.JoinBlock{BlockId: hexID, Identity: identity("google"), BlockedAt: 1700000000}
	for _, e := range edit {
		e(b)
	}
	return b
}

func blocks(n int) []*ownerv1.JoinBlock {
	out := make([]*ownerv1.JoinBlock, n)
	for i := range out {
		out[i] = block(func(b *ownerv1.JoinBlock) { b.BlockId = strings.Repeat("0", 29) + threeHex(i) })
	}
	return out
}

func methods(n int) []*ownerv1.SignInMethod {
	out := make([]*ownerv1.SignInMethod, n)
	for i := range out {
		out[i] = method("google", func(m *ownerv1.SignInMethod) { m.Id = strings.Repeat("0", 29) + threeHex(i) })
	}
	return out
}

func threeHex(i int) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[i>>8&15], digits[i>>4&15], digits[i&15]})
}

func redeemed(edit ...func(*ownerv1.RedeemJoinCodeResponse)) *ownerv1.RedeemJoinCodeResponse {
	r := &ownerv1.RedeemJoinCodeResponse{Handle: code43, Tenant: handleTenant, HeadVersion: canon.MaxSafeInt, HeadHash: hash,
		AdminLabels: []string{"laptop", "phone"}, CreatedAt: 1700000000}
	for _, e := range edit {
		e(r)
	}
	return r
}

func signinRows() []validateRow {
	const (
		stored   = ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED
		refused  = ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED
		open     = ownerv1.JoinRequestState_JOIN_REQUEST_STATE_OPEN
		answered = ownerv1.JoinRequestState_JOIN_REQUEST_STATE_ANSWERED
		revealed = ownerv1.JoinRequestState_JOIN_REQUEST_STATE_REVEALED
		approved = ownerv1.JoinRequestState_JOIN_REQUEST_STATE_APPROVED
		cancel   = ownerv1.JoinRequestState_JOIN_REQUEST_STATE_CANCELLED
	)
	nonce := make([]byte, 32)
	return []validateRow{
		{"a join request in each state that holds its nonces", &ownerv1.ListJoinRequestsResponse{Requests: []*ownerv1.StoredJoinRequest{storedJoin(open), storedJoin(answered), storedJoin(revealed)}}, ""},
		{"an approved join request with its proof", storedJoin(approved), ""},
		{"a join request with no document", storedJoin(open, func(r *ownerv1.StoredJoinRequest) { r.Request = nil }), "request: payload is empty"},
		{"a join request past 2 KiB", storedJoin(open, func(r *ownerv1.StoredJoinRequest) { r.Request = signed(2049) }), "request: payload"},
		{"a join request with no state", storedJoin(open, func(r *ownerv1.StoredJoinRequest) { r.State = 0 }), "state is 0"},
		{"a join request with an answer of 31 bytes", storedJoin(answered, func(r *ownerv1.StoredJoinRequest) { r.Answer = make([]byte, 31) }), "answer is 31"},
		{"a join request with a reveal of 33 bytes", storedJoin(revealed, func(r *ownerv1.StoredJoinRequest) { r.Reveal = make([]byte, 33) }), "reveal is 33"},
		{"a join request with a proof of 31 bytes", storedJoin(revealed, func(r *ownerv1.StoredJoinRequest) { r.Proof = make([]byte, 31) }), "proof is 31"},
		{"a join request with a reveal and no answer", storedJoin(cancel, func(r *ownerv1.StoredJoinRequest) { r.Reveal = nonce }), "reveal is set with no answer"},
		{"a join request with a proof and no reveal", storedJoin(answered, func(r *ownerv1.StoredJoinRequest) { r.Proof = nonce }), "proof is set with no reveal"},
		{"an open join request with an answer", storedJoin(open, func(r *ownerv1.StoredJoinRequest) { r.Answer = nonce }), "has an answer"},
		{"an answered join request with no answer", storedJoin(answered, func(r *ownerv1.StoredJoinRequest) { r.Answer = nil }), "has no answer"},
		{"an answered join request with a reveal", storedJoin(answered, func(r *ownerv1.StoredJoinRequest) { r.Reveal = nonce }), "has a reveal"},
		{"a revealed join request with no reveal", storedJoin(revealed, func(r *ownerv1.StoredJoinRequest) { r.Reveal, r.Proof = nil, nil }), "has no reveal"},
		{"a join request with no identity", storedJoin(open, func(r *ownerv1.StoredJoinRequest) { r.Identity = nil }), "identity is missing"},
		{"a join request whose identity fails its check", storedJoin(open, func(r *ownerv1.StoredJoinRequest) { r.Identity.Method = "facebook" }), "identity: method"},

		{"a join request upload past 2 KiB", &ownerv1.CreateJoinRequestRequest{Request: signed(2049)}, "payload"},
		{"a stored join request upload", &ownerv1.CreateJoinRequestResponse{Verdict: stored, State: ptr(open)}, ""},
		{"a stored join request upload with no state", &ownerv1.CreateJoinRequestResponse{Verdict: stored}, "state is set exactly"},
		{"a stored join request upload with a state that is not a known value", &ownerv1.CreateJoinRequestResponse{Verdict: stored, State: ptr(ownerv1.JoinRequestState(9))}, "state is 9"},
		{"an answer upload with a state on a refusal, which shows that it runs the upload check", &ownerv1.AnswerJoinRequestResponse{Verdict: refused, Refusal: ptr(ownerv1.Refusal_REFUSAL_STALE), State: ptr(open)}, "state is set exactly"},
		{"a reveal upload with no state, which shows that it runs the upload check", &ownerv1.RevealJoinRequestResponse{Verdict: stored}, "state is set exactly"},
		{"a list of join requests", &ownerv1.ListJoinRequestsRequest{}, ""},
		{"a list of 17 join requests", &ownerv1.ListJoinRequestsResponse{Requests: repeat(storedJoin(open), 17)}, "17 requests"},
		{"a list with a join request that fails its check", &ownerv1.ListJoinRequestsResponse{Requests: []*ownerv1.StoredJoinRequest{storedJoin(open, func(r *ownerv1.StoredJoinRequest) { r.State = 0 })}}, "request 0: state"},
		{"a list with a cancelled join request", &ownerv1.ListJoinRequestsResponse{Requests: []*ownerv1.StoredJoinRequest{storedJoin(cancel)}}, "not live"},
		{"a read of a join request with a bad id", &ownerv1.GetJoinRequestRequest{RequestId: "x"}, "id"},
		{"a read answer with no join request", &ownerv1.GetJoinRequestResponse{}, "request: payload is empty"},
		{"an answer with a bad id", &ownerv1.AnswerJoinRequestRequest{RequestId: "x", Answer: nonce}, "id"},
		{"an answer of 33 bytes", &ownerv1.AnswerJoinRequestRequest{RequestId: hexID, Answer: make([]byte, 33)}, "answer is 33"},
		{"a reveal with a bad id", &ownerv1.RevealJoinRequestRequest{RequestId: "x", Reveal: nonce}, "id"},
		{"a reveal of 31 bytes", &ownerv1.RevealJoinRequestRequest{RequestId: hexID, Reveal: make([]byte, 31)}, "reveal is 31"},
		{"a cancel of a join request with a bad id", &ownerv1.CancelJoinRequestRequest{RequestId: "x", Reason: ownerv1.CancelReason_CANCEL_REASON_OWNER}, "id"},
		{"a cancel of a join request with no reason", &ownerv1.CancelJoinRequestRequest{RequestId: hexID}, "reason"},
		{"a cancel answer with no state", &ownerv1.CancelJoinRequestResponse{}, "state is 0"},
		{"a cancel answer with a live state", &ownerv1.CancelJoinRequestResponse{State: revealed}, "never answers"},
		{"a cancel answer of a cancelled request", &ownerv1.CancelJoinRequestResponse{State: cancel}, ""},

		{"an invite with a reveal and its proof", storedInvite(func(i *ownerv1.StoredInvite) { i.Reveals, i.Proof = revealsOf(1), nonce }), ""},
		{"an invite with a proof of 31 bytes", storedInvite(func(i *ownerv1.StoredInvite) { i.Reveals, i.Proof = revealsOf(1), make([]byte, 31) }), "proof is 31"},
		{"an invite with a proof and no reveal", storedInvite(func(i *ownerv1.StoredInvite) { i.Proof = nonce }), "proof is set with no reveal"},
		{"a proof of 32 bytes", &ownerv1.ProveJoinRequestRequest{RequestId: hexID, Proof: nonce}, ""},
		{"a proof with a bad id", &ownerv1.ProveJoinRequestRequest{RequestId: "x", Proof: nonce}, "id"},
		{"a proof of 31 bytes", &ownerv1.ProveJoinRequestRequest{RequestId: hexID, Proof: make([]byte, 31)}, "proof is 31"},
		{"a proof answer that disagrees with its refusal", &ownerv1.ProveJoinRequestResponse{Verdict: refused}, "refusal is set exactly"},

		{"an apple identity", identity("apple"), ""},
		{"a github identity", identity("github"), ""},
		{"a passkey identity", identity("passkey"), ""},
		{"a google identity with no email", identity("google", func(i *ownerv1.JoinIdentity) { i.Email = nil }), ""},
		{"an identity with a bad method_id", identity("google", func(i *ownerv1.JoinIdentity) { i.MethodId = "x" }), "method_id"},
		{"an identity of the method facebook", identity("facebook"), "method \"facebook\""},
		{"an identity with an email of 2 @", identity("google", func(i *ownerv1.JoinIdentity) { i.Email = proto.String("a@b@c") }), "email"},
		{"a github identity with an email", identity("github", func(i *ownerv1.JoinIdentity) { i.Email = proto.String("a@b.c") }), "email"},
		{"an identity with a login of 40 characters", identity("github", func(i *ownerv1.JoinIdentity) { i.Login = proto.String(strings.Repeat("a", 40)) }), "login"},
		{"a google identity with a login", identity("google", func(i *ownerv1.JoinIdentity) { i.Login = proto.String("octo") }), "login"},
		{"a passkey identity with a label of 65 bytes", identity("passkey", func(i *ownerv1.JoinIdentity) { i.PasskeyLabel = proto.String(strings.Repeat("a", 65)) }), "passkey_label is not"},
		{"a google identity with a passkey label", identity("google", func(i *ownerv1.JoinIdentity) { i.PasskeyLabel = proto.String("Passkey") }), "set exactly for a passkey"},
		{"a passkey identity with no label", identity("passkey", func(i *ownerv1.JoinIdentity) { i.PasskeyLabel = nil }), "set exactly for a passkey"},

		{"a redeem of a join code", &ownerv1.RedeemJoinCodeRequest{Code: code43, CodeVerifier: verifier}, ""},
		{"a redeem of a code of 42 characters", &ownerv1.RedeemJoinCodeRequest{Code: code43[:42], CodeVerifier: verifier}, "code is not"},
		{"a redeem with a verifier of 42 characters", &ownerv1.RedeemJoinCodeRequest{Code: code43, CodeVerifier: verifier[:42]}, "code_verifier is 42"},
		{"a redeem answer with 16 admin labels", redeemed(func(r *ownerv1.RedeemJoinCodeResponse) { r.AdminLabels = repeat("laptop", 16) }), ""},
		{"a redeem answer with a handle of 42 characters", redeemed(func(r *ownerv1.RedeemJoinCodeResponse) { r.Handle = code43[:42] }), "handle"},
		{"a redeem answer with a tenant that is not a UUID", redeemed(func(r *ownerv1.RedeemJoinCodeResponse) { r.Tenant = "home" }), "tenant"},
		{"a redeem answer with a head version of 0", redeemed(func(r *ownerv1.RedeemJoinCodeResponse) { r.HeadVersion = 0 }), "head_version"},
		{"a redeem answer with a head hash in upper case", redeemed(func(r *ownerv1.RedeemJoinCodeResponse) { r.HeadHash = strings.ToUpper(hash) }), "head_hash"},
		{"a redeem answer with no admin labels", redeemed(func(r *ownerv1.RedeemJoinCodeResponse) { r.AdminLabels = nil }), "0 admin_labels"},
		{"a redeem answer with 17 admin labels", redeemed(func(r *ownerv1.RedeemJoinCodeResponse) { r.AdminLabels = repeat("laptop", 17) }), "17 admin_labels"},
		{"a redeem answer with a label that is no account name", redeemed(func(r *ownerv1.RedeemJoinCodeResponse) { r.AdminLabels = []string{"Laptop"} }), "admin_labels 0"},
		{"a redeem answer with a creation time past 2^53-1", redeemed(func(r *ownerv1.RedeemJoinCodeResponse) { r.CreatedAt = canon.MaxSafeInt + 1 }), "created_at"},

		{"a block by a request", &ownerv1.BlockJoinIdentityRequest{From: &ownerv1.BlockJoinIdentityRequest_RequestId{RequestId: hexID}}, ""},
		{"a block by nothing", &ownerv1.BlockJoinIdentityRequest{}, "from has no member"},
		{"a block by a bad request_id", &ownerv1.BlockJoinIdentityRequest{From: &ownerv1.BlockJoinIdentityRequest_RequestId{RequestId: "x"}}, "id"},
		{"a block by a bad method_id", &ownerv1.BlockJoinIdentityRequest{From: &ownerv1.BlockJoinIdentityRequest_MethodId{MethodId: "x"}}, "method_id"},
		{"a block answer with no block", &ownerv1.BlockJoinIdentityResponse{}, "block is missing"},
		{"a block answer whose block fails its check", &ownerv1.BlockJoinIdentityResponse{Block: block(func(b *ownerv1.JoinBlock) { b.BlockedAt = 0 })}, "blocked_at"},
		{"a block with a bad block_id", block(func(b *ownerv1.JoinBlock) { b.BlockId = "x" }), "block_id"},
		{"a block with no identity", block(func(b *ownerv1.JoinBlock) { b.Identity = nil }), "identity is missing"},
		{"a block whose identity fails its check", block(func(b *ownerv1.JoinBlock) { b.Identity.MethodId = "x" }), "identity: method_id"},
		{"a list of blocks", &ownerv1.ListJoinBlocksRequest{}, ""},
		{"a list of 64 blocks", &ownerv1.ListJoinBlocksResponse{Blocks: blocks(64)}, ""},
		{"a list of 65 blocks", &ownerv1.ListJoinBlocksResponse{Blocks: blocks(65)}, "65 blocks"},
		{"a list with a block that fails its check", &ownerv1.ListJoinBlocksResponse{Blocks: []*ownerv1.JoinBlock{block(func(b *ownerv1.JoinBlock) { b.BlockedAt = 0 })}}, "block 0: blocked_at"},
		{"a list with 1 block_id twice", &ownerv1.ListJoinBlocksResponse{Blocks: []*ownerv1.JoinBlock{block(), block()}}, "repeats block_id"},
		{"a lift with a bad block_id", &ownerv1.LiftJoinBlockRequest{BlockId: "x"}, "block_id"},
		{"a lift answer", &ownerv1.LiftJoinBlockResponse{}, ""},

		{"a start of a passkey add", &ownerv1.StartMethodAddRequest{Change: hexID, Provider: "passkey", CodeChallenge: code43}, ""},
		{"a start with a bad change", &ownerv1.StartMethodAddRequest{Change: "x", Provider: "google", CodeChallenge: code43}, "change"},
		{"a start of the provider facebook", &ownerv1.StartMethodAddRequest{Change: hexID, Provider: "facebook", CodeChallenge: code43}, "provider"},
		{"a start with a challenge of 42 characters", &ownerv1.StartMethodAddRequest{Change: hexID, Provider: "google", CodeChallenge: code43[:42]}, "code_challenge"},
		{"a start answer with a run of 42 characters", &ownerv1.StartMethodAddResponse{Run: code43[:42]}, "run"},
		{"a finish of a run", &ownerv1.FinishMethodAddRequest{Run: code43, Code: code43, CodeVerifier: verifier}, ""},
		{"a finish of a run of 42 characters", &ownerv1.FinishMethodAddRequest{Run: code43[:42], Code: code43, CodeVerifier: verifier}, "run"},
		{"a finish with a code of 42 characters", &ownerv1.FinishMethodAddRequest{Run: code43, Code: code43[:42], CodeVerifier: verifier}, "code is not"},
		{"a finish with a verifier of 42 characters", &ownerv1.FinishMethodAddRequest{Run: code43, Code: code43, CodeVerifier: verifier[:42]}, "code_verifier"},
		{"a finish answer with no record", &ownerv1.FinishMethodAddResponse{}, "record is missing"},
		{"a finish answer whose record fails its check", &ownerv1.FinishMethodAddResponse{Record: record("google", func(r *ownerv1.MethodRecord) { r.Subject = nil })}, "subject"},

		{"an apple record", record("apple"), ""},
		{"a github record", record("github"), ""},
		{"a passkey record", record("passkey"), ""},
		{"a record of the provider facebook", record("facebook"), "method \"facebook\""},
		{"a github record with an email", record("github", func(r *ownerv1.MethodRecord) { r.Email = proto.String("a@b.c") }), "email"},
		{"a passkey record with a subject", record("passkey", func(r *ownerv1.MethodRecord) { r.Subject = proto.String("1") }), "subject is set exactly"},
		{"a github record whose subject has a leading zero", record("github", func(r *ownerv1.MethodRecord) { r.Subject = proto.String("0583231") }), "subject is outside"},
		{"a google record with a credential", record("google", func(r *ownerv1.MethodRecord) { r.Credential = proto.String("AAAA") }), "credential and key_hash"},
		{"a passkey record whose credential is padded", record("passkey", func(r *ownerv1.MethodRecord) { r.Credential = proto.String("AAAA==") }), "credential is not"},
		{"a passkey record whose key hash is no hash", record("passkey", func(r *ownerv1.MethodRecord) { r.KeyHash = proto.String("sha256:00") }), "key_hash is not"},

		{"a method change at 2 KiB", &ownerv1.ApplyMethodChangeRequest{Change: signed(2048)}, ""},
		{"a method change past 2 KiB", &ownerv1.ApplyMethodChangeRequest{Change: signed(2049)}, "payload"},
		{"a method change answer that disagrees with its refusal", &ownerv1.ApplyMethodChangeResponse{Verdict: refused}, "refusal is set exactly"},
		{"a list of method changes", &ownerv1.ListMethodChangesRequest{}, ""},
		{"a list of 100 method changes", &ownerv1.ListMethodChangesResponse{Changes: repeat(&ownerv1.AppliedMethodChange{Change: signed(1), AppliedAt: 1}, 100)}, ""},
		{"a list of 101 method changes", &ownerv1.ListMethodChangesResponse{Changes: repeat(&ownerv1.AppliedMethodChange{Change: signed(1), AppliedAt: 1}, 101)}, "101 changes"},
		{"a list with a change that fails its check", &ownerv1.ListMethodChangesResponse{Changes: []*ownerv1.AppliedMethodChange{{Change: signed(1)}}}, "change 0: applied_at"},
		{"an applied change past 2 KiB", &ownerv1.AppliedMethodChange{Change: signed(2049), AppliedAt: 1}, "change: payload"},

		{"a list of sign-in methods", &ownerv1.ListSignInMethodsRequest{}, ""},
		{"a list of 64 methods of each kind", &ownerv1.ListSignInMethodsResponse{Methods: append(methods(61), method("apple", withID("f1")), method("github", withID("f2")), method("passkey", withID("f3"))), AccountCreatedAt: 1}, ""},
		{"a list of 65 methods", &ownerv1.ListSignInMethodsResponse{Methods: methods(65), AccountCreatedAt: 1}, "65 methods"},
		{"a list with a method that fails its check", &ownerv1.ListSignInMethodsResponse{Methods: []*ownerv1.SignInMethod{method("google", func(m *ownerv1.SignInMethod) { m.AddedAt = 0 })}, AccountCreatedAt: 1}, "method 0: added_at"},
		{"a list with 1 id twice", &ownerv1.ListSignInMethodsResponse{Methods: []*ownerv1.SignInMethod{method("google"), method("google")}, AccountCreatedAt: 1}, "repeats id"},
		{"a list with no creation time", &ownerv1.ListSignInMethodsResponse{}, "account_created_at"},
		{"a method with a bad id", method("google", func(m *ownerv1.SignInMethod) { m.Id = "x" }), "id is not"},
		{"a method of the kind facebook", method("google", func(m *ownerv1.SignInMethod) { m.Kind = "facebook" }), "method \"facebook\""},
		{"a passkey method with no label, which shows that it runs the display check", method("passkey", func(m *ownerv1.SignInMethod) { m.PasskeyLabel = nil }), "set exactly for a passkey"},
		{"a google method with synced", method("google", func(m *ownerv1.SignInMethod) { m.Synced = proto.Bool(false) }), "synced"},
		{"a method added from a label that is no account name", method("google", func(m *ownerv1.SignInMethod) { m.AddedFrom = proto.String("Laptop") }), "added_from"},
		{"a method that was last used at 0", method("google", func(m *ownerv1.SignInMethod) { m.LastUsedAt = proto.Uint64(0) }), "last_used_at"},
		{"a method of this session", method("google", func(m *ownerv1.SignInMethod) { m.ThisSession = true }), "this_session"},
		{"a google method with no subject", method("google", func(m *ownerv1.SignInMethod) { m.Subject = nil }), "subject is set exactly"},
		{"a passkey method with no key hash", method("passkey", func(m *ownerv1.SignInMethod) { m.KeyHash = nil }), "credential and key_hash"},

		{"a closure at 2 KiB with 16 signatures", &ownerv1.PostClosureRequest{Closure: entry(2048, repeat(1, 16)...)}, ""},
		{"a closure past 2 KiB", &ownerv1.PostClosureRequest{Closure: entry(2049, 1)}, "closure: entry object is 2049"},
		{"a closure with 17 signatures", &ownerv1.PostClosureRequest{Closure: entry(1, repeat(1, 17)...)}, "closure:"},
		{"a closure with no signature", &ownerv1.PostClosureRequest{Closure: entry(1)}, "no signature"},
		{"a closure answer that disagrees with its refusal", &ownerv1.PostClosureResponse{Verdict: refused}, "refusal is set exactly"},
		{"a closure answer that deleted the tenant", &ownerv1.PostClosureResponse{Verdict: stored, Deleted: true}, ""},
		{"a refused closure answer that says deleted", &ownerv1.PostClosureResponse{Verdict: refused, Refusal: ptr(ownerv1.Refusal_REFUSAL_STALE), Deleted: true}, "deleted is true"},
		{"a read of the closure", &ownerv1.GetClosureRequest{}, ""},
		{"a read answer with no closure", &ownerv1.GetClosureResponse{}, ""},
		{"a read answer whose closure has no signature, which shows that it runs the closure check", &ownerv1.GetClosureResponse{Closure: entry(1)}, "no signature"},
	}
}

func withID(tail string) func(*ownerv1.SignInMethod) {
	return func(m *ownerv1.SignInMethod) { m.Id = strings.Repeat("0", 30) + tail }
}
