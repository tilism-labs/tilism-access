package wire_test

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
)

func TestCodecRefusesWhatProtojsonRefuses(t *testing.T) {
	tests := []struct {
		name string
		msg  proto.Message
		body string
		want string
	}{
		{"duplicate field", &hostsyncv1.FetchRequest{}, `{"previous":"a","previous":"b"}`, "duplicate"},
		{"one field spelled 2 ways", &hostsyncv1.FetchRequest{}, `{"afterRecord":"a","after_record":"b"}`, "duplicate"},
		{"bytes after the message", &hostsyncv1.FetchRequest{}, `{} {}`, "unexpected token"},
		{"an empty body", &hostsyncv1.FetchRequest{}, ``, "unexpected token"},
		{"null as the whole body", &hostsyncv1.FetchRequest{}, `null`, "unexpected token"},
		{"a number for a string field", &hostsyncv1.FetchRequest{}, `{"nonce":1}`, "invalid value for string field"},
		{"a string that is not UTF-8", &hostsyncv1.FetchRequest{}, "{\"nonce\":\"\xff\"}", "invalid UTF-8"},
		{"a bytes field that is not base64", &hostsyncv1.ReportRequest{}, `{"report":{"payload":"*"}}`, "invalid value for bytes field"},
		{"an enum name that names no value", &hostsyncv1.PostRecordsResponse{}, `{"verdicts":["NOPE"]}`, "invalid value for enum field"},
		{"2 members of 1 oneof", &hostsyncv1.FetchResponse{}, `{"grants":{},"records":{}}`, "oneof tilism.access.hostsync.v1.FetchResponse.answer is already set"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := wire.Codec().UnmarshalRead(t.Context(), strings.NewReader(tc.body), tc.msg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
}
