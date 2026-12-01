package ownerv1_test

import (
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	hostJoinSidBytes    = 16
	hostJoinPointBytes  = 32
	hostJoinSecretBytes = 32
	hostJoinTagBytes    = 64
	hostJoinMaxOffer    = 8192
	hostJoinMaxAnswer   = 81920
	hostJoinHandle      = "4F7K"
)

const (
	hostJoinWaiting   = ownerv1.HostJoinState_HOST_JOIN_STATE_WAITING
	hostJoinClaimed   = ownerv1.HostJoinState_HOST_JOIN_STATE_CLAIMED
	hostJoinAnswered  = ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED
	hostJoinConfirmed = ownerv1.HostJoinState_HOST_JOIN_STATE_CONFIRMED
	hostJoinRefused   = ownerv1.HostJoinState_HOST_JOIN_STATE_REFUSED
	hostJoinCancelled = ownerv1.HostJoinState_HOST_JOIN_STATE_CANCELLED
)

func bytesOf(n int) []byte { return make([]byte, n) }

func TestRegisterHostJoinMessagesAreHeldToTheirSizes(t *testing.T) {
	register := func(sid, ya, offer, hash int) *ownerv1.RegisterHostJoinRequest {
		return &ownerv1.RegisterHostJoinRequest{Sid: bytesOf(sid), Ya: bytesOf(ya), Offer: bytesOf(offer), PollSecretHash: bytesOf(hash)}
	}
	runValidateRows(t, []validateRow{
		{"request with the largest offer", register(hostJoinSidBytes, hostJoinPointBytes, hostJoinMaxOffer, hostJoinSecretBytes), ""},
		{"request with a sid of 15 bytes", register(hostJoinSidBytes-1, hostJoinPointBytes, 1, hostJoinSecretBytes), "sid is 15"},
		{"request with a ya of 31 bytes", register(hostJoinSidBytes, hostJoinPointBytes-1, 1, hostJoinSecretBytes), "ya is 31"},
		{"request with no offer", register(hostJoinSidBytes, hostJoinPointBytes, 0, hostJoinSecretBytes), "0 offer bytes"},
		{"request with an offer of 8,193 bytes", register(hostJoinSidBytes, hostJoinPointBytes, hostJoinMaxOffer+1, hostJoinSecretBytes), "8193 offer bytes"},
		{"request with a poll secret hash of 31 bytes", register(hostJoinSidBytes, hostJoinPointBytes, 1, hostJoinSecretBytes-1), "poll_secret_hash is 31"},

		{"answer with a handle and the largest time", &ownerv1.RegisterHostJoinResponse{Handle: hostJoinHandle, Expires: canon.MaxSafeInt}, ""},
		{"answer with a handle of 3 characters", &ownerv1.RegisterHostJoinResponse{Handle: "4F7", Expires: 1}, "handle"},
		{"answer with a handle in lower case", &ownerv1.RegisterHostJoinResponse{Handle: "4f7k", Expires: 1}, "handle"},
		{"answer with no expires", &ownerv1.RegisterHostJoinResponse{Handle: hostJoinHandle}, "expires 0"},
		{"answer with an expires past 2^53-1", &ownerv1.RegisterHostJoinResponse{Handle: hostJoinHandle, Expires: canon.MaxSafeInt + 1}, "expires"},
	})
}

func TestGetHostJoinAnswerMessagesAreHeldToTheirStates(t *testing.T) {
	answer := func(state ownerv1.HostJoinState, yb, answer, tb []byte) *ownerv1.GetHostJoinAnswerResponse {
		return &ownerv1.GetHostJoinAnswerResponse{State: state, Yb: yb, Answer: answer, Tb: tb}
	}
	runValidateRows(t, []validateRow{
		{"request with no state", &ownerv1.GetHostJoinAnswerRequest{PollSecret: bytesOf(hostJoinSecretBytes)}, ""},
		{"request with a state", &ownerv1.GetHostJoinAnswerRequest{PollSecret: bytesOf(hostJoinSecretBytes), StateWas: ptr(hostJoinConfirmed)}, ""},
		{"request with a poll secret of 31 bytes", &ownerv1.GetHostJoinAnswerRequest{PollSecret: bytesOf(hostJoinSecretBytes - 1)}, "poll_secret is 31"},
		{"request with a state that is unspecified", &ownerv1.GetHostJoinAnswerRequest{PollSecret: bytesOf(hostJoinSecretBytes), StateWas: ptr(ownerv1.HostJoinState(0))}, "state_was"},

		{"answer of a record that is answered, at its caps", answer(hostJoinAnswered, bytesOf(hostJoinPointBytes), bytesOf(hostJoinMaxAnswer), bytesOf(hostJoinTagBytes)), ""},
		{"answer of a record that is waiting", answer(hostJoinWaiting, nil, nil, nil), ""},
		{"answer with no state", answer(0, nil, nil, nil), "state is 0"},
		{"answer of a record that is waiting, with a yb", answer(hostJoinWaiting, bytesOf(hostJoinPointBytes), nil, nil), "yb is set exactly when"},
		{"answer of a record that is answered, with no tb", answer(hostJoinAnswered, bytesOf(hostJoinPointBytes), bytesOf(1), nil), "tb is set exactly when"},
		{"answer with a yb of 31 bytes", answer(hostJoinAnswered, bytesOf(hostJoinPointBytes-1), bytesOf(1), bytesOf(hostJoinTagBytes)), "yb is 31"},
		{"answer with an answer that is set and empty", answer(hostJoinAnswered, bytesOf(hostJoinPointBytes), []byte{}, bytesOf(hostJoinTagBytes)), "0 answer bytes"},
		{"answer with an answer of 81,921 bytes", answer(hostJoinAnswered, bytesOf(hostJoinPointBytes), bytesOf(hostJoinMaxAnswer+1), bytesOf(hostJoinTagBytes)), "81921 answer bytes"},
		{"answer with a tb of 63 bytes", answer(hostJoinAnswered, bytesOf(hostJoinPointBytes), bytesOf(1), bytesOf(hostJoinTagBytes-1)), "tb is 63"},
	})
}

func TestConfirmHostJoinMessagesAreHeldToTheirOutcome(t *testing.T) {
	secret := bytesOf(hostJoinSecretBytes)
	runValidateRows(t, []validateRow{
		{"request with a ta", &ownerv1.ConfirmHostJoinRequest{PollSecret: secret, Outcome: &ownerv1.ConfirmHostJoinRequest_Ta{Ta: bytesOf(hostJoinTagBytes)}}, ""},
		{"request that refuses", &ownerv1.ConfirmHostJoinRequest{PollSecret: secret, Outcome: &ownerv1.ConfirmHostJoinRequest_Refused{Refused: true}}, ""},
		{"request with a poll secret of 31 bytes", &ownerv1.ConfirmHostJoinRequest{PollSecret: bytesOf(hostJoinSecretBytes - 1), Outcome: &ownerv1.ConfirmHostJoinRequest_Refused{Refused: true}}, "poll_secret is 31"},
		{"request with no outcome", &ownerv1.ConfirmHostJoinRequest{PollSecret: secret}, "no outcome"},
		{"request with a ta of 63 bytes", &ownerv1.ConfirmHostJoinRequest{PollSecret: secret, Outcome: &ownerv1.ConfirmHostJoinRequest_Ta{Ta: bytesOf(hostJoinTagBytes - 1)}}, "ta is 63"},
		{"request that refuses with false", &ownerv1.ConfirmHostJoinRequest{PollSecret: secret, Outcome: &ownerv1.ConfirmHostJoinRequest_Refused{}}, "refused is false"},

		{"answer of a record that is confirmed", &ownerv1.ConfirmHostJoinResponse{State: hostJoinConfirmed}, ""},
		{"answer with no state", &ownerv1.ConfirmHostJoinResponse{}, "state is 0"},
	})
}

func TestClaimHostJoinMessagesAreHeldToTheirClaims(t *testing.T) {
	claim := func(c ownerv1.HostJoinClaim, sid, ya, offer []byte, expires *uint64) *ownerv1.ClaimHostJoinResponse {
		return &ownerv1.ClaimHostJoinResponse{Claim: c, Sid: sid, Ya: ya, Offer: offer, Expires: expires}
	}
	const (
		claimTook  = ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_CLAIMED
		claimInUse = ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_IN_USE
	)
	sid, ya, offer := bytesOf(hostJoinSidBytes), bytesOf(hostJoinPointBytes), bytesOf(hostJoinMaxOffer)
	runValidateRows(t, []validateRow{
		{"request with a handle", &ownerv1.ClaimHostJoinRequest{Handle: hostJoinHandle}, ""},
		{"request with no handle", &ownerv1.ClaimHostJoinRequest{}, "handle"},

		{"answer of a claim that took, at its caps", claim(claimTook, sid, ya, offer, ptr(uint64(canon.MaxSafeInt))), ""},
		{"answer of a record that is in use", claim(claimInUse, nil, nil, nil, nil), ""},
		{"answer with no claim", claim(0, nil, nil, nil, nil), "claim is 0"},
		{"answer of a record that is in use, with a sid", claim(claimInUse, sid, nil, nil, nil), "sid is set exactly when"},
		{"answer of a claim that took, with no expires", claim(claimTook, sid, ya, offer, nil), "expires is set exactly when"},
		{"answer with a sid of 15 bytes", claim(claimTook, bytesOf(hostJoinSidBytes-1), ya, offer, ptr(uint64(1))), "sid is 15"},
		{"answer with a ya of 31 bytes", claim(claimTook, sid, bytesOf(hostJoinPointBytes-1), offer, ptr(uint64(1))), "ya is 31"},
		{"answer with an offer of 8,193 bytes", claim(claimTook, sid, ya, bytesOf(hostJoinMaxOffer+1), ptr(uint64(1))), "8193 offer bytes"},
		{"answer with an expires of 0", claim(claimTook, sid, ya, offer, ptr(uint64(0))), "expires 0"},
	})
}

func TestAnswerHostJoinMessagesAreHeldToTheirSizesAndStates(t *testing.T) {
	answer := func(sid, yb, answer, tb int) *ownerv1.AnswerHostJoinRequest {
		return &ownerv1.AnswerHostJoinRequest{Sid: bytesOf(sid), Yb: bytesOf(yb), Answer: bytesOf(answer), Tb: bytesOf(tb)}
	}
	runValidateRows(t, []validateRow{
		{"request with the largest answer", answer(hostJoinSidBytes, hostJoinPointBytes, hostJoinMaxAnswer, hostJoinTagBytes), ""},
		{"request with a sid of 15 bytes", answer(hostJoinSidBytes-1, hostJoinPointBytes, 1, hostJoinTagBytes), "sid is 15"},
		{"request with a yb of 31 bytes", answer(hostJoinSidBytes, hostJoinPointBytes-1, 1, hostJoinTagBytes), "yb is 31"},
		{"request with no answer", answer(hostJoinSidBytes, hostJoinPointBytes, 0, hostJoinTagBytes), "0 answer bytes"},
		{"request with an answer of 81,921 bytes", answer(hostJoinSidBytes, hostJoinPointBytes, hostJoinMaxAnswer+1, hostJoinTagBytes), "81921 answer bytes"},
		{"request with a tb of 63 bytes", answer(hostJoinSidBytes, hostJoinPointBytes, 1, hostJoinTagBytes-1), "tb is 63"},

		{"answer of a record that is answered", &ownerv1.AnswerHostJoinResponse{State: hostJoinAnswered}, ""},
		{"answer with no state", &ownerv1.AnswerHostJoinResponse{}, "state is 0"},
		{"answer of a record that is claimed", &ownerv1.AnswerHostJoinResponse{State: hostJoinClaimed}, "never gives"},
	})
}

func TestWaitHostJoinMessagesAreHeldToTheirStates(t *testing.T) {
	wait := func(state ownerv1.HostJoinState, ta []byte) *ownerv1.WaitHostJoinResponse {
		return &ownerv1.WaitHostJoinResponse{State: state, Ta: ta}
	}
	sid := bytesOf(hostJoinSidBytes)
	runValidateRows(t, []validateRow{
		{"request with no state", &ownerv1.WaitHostJoinRequest{Sid: sid}, ""},
		{"request with a sid of 15 bytes", &ownerv1.WaitHostJoinRequest{Sid: bytesOf(hostJoinSidBytes - 1)}, "sid is 15"},
		{"request with a state that is unspecified", &ownerv1.WaitHostJoinRequest{Sid: sid, StateWas: ptr(ownerv1.HostJoinState(0))}, "state_was"},

		{"answer of a record that is confirmed", wait(hostJoinConfirmed, bytesOf(hostJoinTagBytes)), ""},
		{"answer of a record that is answered", wait(hostJoinAnswered, nil), ""},
		{"answer with no state", wait(0, nil), "state is 0"},
		{"answer of a record that is waiting", wait(hostJoinWaiting, nil), "never gives"},
		{"answer of a record that is answered, with a ta", wait(hostJoinAnswered, bytesOf(hostJoinTagBytes)), "ta is set exactly when"},
		{"answer of a record that is confirmed, with no ta", wait(hostJoinConfirmed, nil), "ta is set exactly when"},
		{"answer with a ta of 63 bytes", wait(hostJoinConfirmed, bytesOf(hostJoinTagBytes-1)), "ta is 63"},
	})
}

func TestCancelHostJoinMessagesAreHeldToTheirStates(t *testing.T) {
	runValidateRows(t, []validateRow{
		{"request with a sid", &ownerv1.CancelHostJoinRequest{Sid: bytesOf(hostJoinSidBytes)}, ""},
		{"request with a sid of 15 bytes", &ownerv1.CancelHostJoinRequest{Sid: bytesOf(hostJoinSidBytes - 1)}, "sid is 15"},

		{"answer of a record that is cancelled", &ownerv1.CancelHostJoinResponse{State: hostJoinCancelled}, ""},
		{"answer of a record that the server refused", &ownerv1.CancelHostJoinResponse{State: hostJoinRefused}, ""},
		{"answer with no state", &ownerv1.CancelHostJoinResponse{}, "state is 0"},
		{"answer of a record that is answered", &ownerv1.CancelHostJoinResponse{State: hostJoinAnswered}, "never gives"},
	})
}
