package ownerv1_test

import (
	"testing"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func TestBindHostedCAMessagesAreHeldToTheirRows(t *testing.T) {
	keys := edLines(t, 17)
	request := func(admin []string, threshold uint32, nonce int) *ownerv1.BindHostedCARequest {
		return &ownerv1.BindHostedCARequest{AdminKeys: admin, Threshold: threshold, Nonce: bytesOf(nonce)}
	}
	binding := func(e *commonv1.Entry) *ownerv1.BindHostedCAResponse {
		return &ownerv1.BindHostedCAResponse{Result: &ownerv1.BindHostedCAResponse_Binding{Binding: e}}
	}
	refusal := func(r ownerv1.Refusal) *ownerv1.BindHostedCAResponse {
		return &ownerv1.BindHostedCAResponse{Result: &ownerv1.BindHostedCAResponse_Refusal{Refusal: r}}
	}
	runValidateRows(t, []validateRow{
		{"request of 2 keys at a threshold of 1", request(keys[:2], 1, 32), ""},
		{"request of 16 keys at a threshold of 15", request(keys[:16], 15, 32), ""},
		{"request with no admin keys", request(nil, 1, 32), "threshold"},
		{"request with 17 admin keys", request(keys, 1, 32), "over the 16"},
		{"request with a line that is no key", request([]string{"junk"}, 1, 32), "key 0"},
		{"request with a key and its FIDO twin", request([]string{keys[0], fidoTwin(t, keys[0])}, 1, 32), "1 secret"},
		{"request with a threshold of 0", request(keys[:2], 0, 32), "threshold 0"},
		{"request with a threshold above the number of keys", request(keys[:2], 3, 32), "threshold 3"},
		{"request with a threshold of 16", request(keys[:16], 16, 32), "threshold 16"},
		{"request with a nonce of 31 bytes", request(keys[:2], 1, 31), "nonce is 31 bytes"},
		{"request with a nonce of 33 bytes", request(keys[:2], 1, 33), "nonce is 33 bytes"},

		{"response with a binding of the cap and 2 signatures", binding(entry(64<<10, 1, 1)), ""},
		{"response with a refusal INVALID", refusal(ownerv1.Refusal_REFUSAL_INVALID), ""},
		{"response with no result", &ownerv1.BindHostedCAResponse{}, "result is unset"},
		{"response with a binding over 65,536 bytes", binding(entry(64<<10+1, 1, 1)), "over the 65536"},
		{"response with a binding of 1 signature", binding(entry(1, 1)), "1 signatures"},
		{"response with a binding of 3 signatures", binding(entry(1, 1, 1, 1)), "3 signatures"},
		{"response with a refusal other than INVALID", refusal(ownerv1.Refusal_REFUSAL_SCOPE), "only refusal"},
	})
}
