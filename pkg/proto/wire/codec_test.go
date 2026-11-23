package wire_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
)

func TestCodecWritesABytesFieldInStandardBase64WithPadding(t *testing.T) {
	var out bytes.Buffer
	msg := &hostsyncv1.ReportRequest{Report: &commonv1.Signed{Payload: []byte{0xff}, Sig: []byte{0xfb, 0xff}}}
	if err := wire.Codec().MarshalWrite(t.Context(), &out, msg); err != nil {
		t.Fatal(err)
	}
	var got struct{ Report struct{ Payload, Sig string } }
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Report.Payload != "/w==" || got.Report.Sig != "+/8=" {
		t.Errorf("wrote %s, want payload %q and sig %q", out.Bytes(), "/w==", "+/8=")
	}
}

func TestCodecWritesNoNullForAnyMessage(t *testing.T) {
	swept := 0
	defer func() {
		if swept == 0 {
			t.Error("no message of the schema is registered, so nothing was written")
		}
	}()
	protoregistry.GlobalTypes.RangeMessages(func(mt protoreflect.MessageType) bool {
		name := mt.Descriptor().FullName()
		if !strings.HasPrefix(string(name), "tilism.access.") {
			return true
		}
		swept++
		var out bytes.Buffer
		if err := wire.Codec().MarshalWrite(t.Context(), &out, mt.New().Interface()); err != nil {
			t.Errorf("%s: %v", name, err)
		} else if strings.Contains(out.String(), "null") {
			t.Errorf("%s was written as %s, which has a null", name, out.String())
		}
		return true
	})
}

func TestCodecReadsWhatAReaderTakesInTheJSONEncoding(t *testing.T) {
	tests := []struct {
		name string
		body string
		want proto.Message
	}{
		{"an empty string without presence is absent", `{"nonce":""}`, &hostsyncv1.FetchRequest{}},
		{"false without presence is absent", `{"hold":false}`, &hostsyncv1.FetchRequest{}},
		{"empty bytes without presence are absent", `{"report":{"payload":"","sig":""}}`, &hostsyncv1.ReportRequest{Report: &commonv1.Signed{}}},
		{"an empty string with presence is set", `{"previous":""}`, &hostsyncv1.FetchRequest{Previous: proto.String("")}},
		{"space, tab, CR and LF between tokens", " {\r\n\t\"nonce\" :\n \"abc\" ,\t\"hold\"\r:  true }\n", &hostsyncv1.FetchRequest{Nonce: "abc", Hold: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := proto.Clone(tc.want)
			proto.Reset(got)
			if err := wire.Codec().UnmarshalRead(t.Context(), strings.NewReader(tc.body), got); err != nil {
				t.Fatal(err)
			}
			if !proto.Equal(got, tc.want) {
				t.Errorf("read %v, want %v", got, tc.want)
			}
		})
	}
}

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
