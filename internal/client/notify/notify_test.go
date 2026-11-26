package notify

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

type command struct {
	name string
	proc string
	run  func(*world) error
	env  string
}

var commands = []command{
	{"register", registerProc, func(w *world) error { return w.register("production") }, "production"},
	{"unregister", unregisterProc, (*world).unregister, ""},
}

func (c command) document(refused string) string {
	env, why := "null", "null"
	if c.env != "" {
		env = `"` + c.env + `"`
	}
	if refused != "" {
		why = `"` + refused + `"`
	}
	return fmt.Sprintf(`{"v":1,"environment":%s,"head_version":%d,"refused":%s}`+"\n", env, headVersion, why)
}

func tsOf(t *testing.T, s seen) uint64 {
	t.Helper()
	if s.proc == registerProc {
		var req ownerv1.RegisterNotificationsRequest
		if err := protojson.Unmarshal(s.body, &req); err != nil {
			t.Fatal(err)
		}
		return req.GetTs()
	}
	var req ownerv1.UnregisterNotificationsRequest
	if err := protojson.Unmarshal(s.body, &req); err != nil {
		t.Fatal(err)
	}
	return req.GetTs()
}

func recordedTS(t *testing.T, raw []byte) uint64 {
	t.Helper()
	var r record
	if err := localstate.DecodeJSON(raw, &r); err != nil {
		t.Fatalf("the record %q is not the record's form: %v", raw, err)
	}
	return r.LastTS
}

func noToken(t *testing.T, w *world, err error) {
	t.Helper()
	for name, text := range map[string]string{"stdout": w.out.String(), "stderr": w.errOut.String(), "the error": fmt.Sprint(err)} {
		if strings.Contains(text, token) {
			t.Errorf("%s holds the APNs token: %q", name, text)
		}
	}
}

func isRefusal(err error) bool {
	var r *Refusal
	return errors.As(err, &r)
}

func TestNotificationsRefuseADeviceWhoseReadKeyNoHeadHoldsBeforeAnyKeyOpens(t *testing.T) {
	rows := []struct {
		name   string
		change func(*keys.State)
	}{
		{"a staged read key", func(s *keys.State) { s.ReadKeyStaged = true }},
		{"no published policy", func(s *keys.State) { s.Published = false }},
		{"no head", func(s *keys.State) { s.Head = nil }},
	}
	for _, row := range rows {
		for _, c := range commands {
			t.Run(row.name+", "+c.name, func(t *testing.T) {
				w := newWorld(t, true, row.change)
				err := c.run(w)
				if err == nil || isRefusal(err) || len(w.asked) > 0 || len(w.fake.seen()) > 0 || w.out.Len() > 0 {
					t.Errorf("error %v, the app was asked %q, %d requests, stdout %q; want an error, no ask, no request and no output", err, w.asked, len(w.fake.seen()), w.out)
				}
				if _, statErr := os.Stat(w.fake.recordPath); statErr == nil {
					t.Error("the record of ts was written for a refused call")
				}
			})
		}
	}
}

func TestNotificationsSignACallTokenWithTheReadKeyOverTheBodySent(t *testing.T) {
	rows := []struct {
		name string
		run  func(*world) error
		proc string
		env  ownerv1.ApnsEnvironment
	}{
		{"register in production", func(w *world) error { return w.register("production") }, registerProc, ownerv1.ApnsEnvironment_APNS_ENVIRONMENT_PRODUCTION},
		{"register in development", func(w *world) error { return w.register("development") }, registerProc, ownerv1.ApnsEnvironment_APNS_ENVIRONMENT_DEVELOPMENT},
		{"unregister", (*world).unregister, unregisterProc, ownerv1.ApnsEnvironment_APNS_ENVIRONMENT_UNSPECIFIED},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			w := newWorld(t, false, nil)
			if err := row.run(w); err != nil {
				t.Fatal(err)
			}
			got := w.fake.seen()
			if len(got) != 1 {
				t.Fatalf("%d requests, want 1", len(got))
			}
			s := got[0]
			parsed, err := readauth.ParseCall(s.header)
			if err != nil || s.read != "" {
				t.Fatalf("the call header parses with error %v, and %d bytes came in the read header, want a call token and no read token", err, len(s.read))
			}
			claims := parsed.Claims()
			if claims.Key != ssh.FingerprintSHA256(w.readPub) || claims.Body != readauth.BodyHash(s.body) || claims.Proc != row.proc || s.proc != row.proc {
				t.Errorf("claims key %q body %q proc %q for the request to %q, want the read key %q, the hash of %q and %q",
					claims.Key, claims.Body, claims.Proc, s.proc, ssh.FingerprintSHA256(w.readPub), s.body, row.proc)
			}
			if row.proc == registerProc {
				var req ownerv1.RegisterNotificationsRequest
				if err := protojson.Unmarshal(s.body, &req); err != nil {
					t.Fatal(err)
				}
				if req.GetEnvironment() != row.env || fmt.Sprintf("%x", req.GetApnsToken()) != token {
					t.Errorf("the request holds environment %v, want %v, and a token that is not the one given", req.GetEnvironment(), row.env)
				}
			}
		})
	}
}

func TestNotificationsSendAtsAboveTheLastOneAndRecordItBeforeTheCall(t *testing.T) {
	now := uint64(epoch)
	rows := []struct {
		name  string
		last  uint64
		calls []command
		want  []uint64
	}{
		{"no record gives the clock", 0, commands[:1], []uint64{now}},
		{"a record ahead of the clock", now + 50, commands[:1], []uint64{now + 51}},
		{"a register and an unregister in 1 second", 0, commands, []uint64{now, now + 1}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			w := newWorld(t, false, nil)
			if row.last != 0 {
				w.writeRecord(fmt.Sprintf(`{"version": 1, "last_ts": %d}`, row.last))
			}
			for _, c := range row.calls {
				if err := c.run(w); err != nil {
					t.Fatalf("%s: %v", c.name, err)
				}
			}
			got := w.fake.seen()
			if len(got) != len(row.want) {
				t.Fatalf("%d requests, want %d", len(got), len(row.want))
			}
			for i, s := range got {
				if sent, onDisk := tsOf(t, s), recordedTS(t, s.record); sent != row.want[i] || onDisk != sent {
					t.Errorf("call %d sent ts %d with %d on disk when it arrived, want %d on both", i+1, sent, onDisk, row.want[i])
				}
			}
		})
	}
}

func TestNotificationsKeepTheTsOfACallOnlyWhenTheServiceCountsIt(t *testing.T) {
	const before = uint64(epoch) - 100
	rows := []struct {
		name    string
		code    connect.Code
		hangUp  bool
		badBody bool
		counted bool
	}{
		{"success", 0, false, false, true},
		{"aborted", connect.CodeAborted, false, false, true},
		{"unavailable", connect.CodeUnavailable, false, false, true},
		{"a connection that ends", 0, true, false, true},
		{"a 200 answer that does not decode", 0, false, true, true},
		{"unauthenticated", connect.CodeUnauthenticated, false, false, false},
		{"unimplemented", connect.CodeUnimplemented, false, false, false},
		{"invalid_argument", connect.CodeInvalidArgument, false, false, false},
		{"out_of_range", connect.CodeOutOfRange, false, false, false},
		{"failed_precondition", connect.CodeFailedPrecondition, false, false, false},
	}
	for _, row := range rows {
		for _, hadRecord := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, with a record: %v", row.name, hadRecord), func(t *testing.T) {
				w := newWorld(t, false, nil)
				if hadRecord {
					w.writeRecord(fmt.Sprintf(`{"version": 1, "last_ts": %d}`, before))
				}
				w.answer(row.code)
				w.fake.hangUp.Store(row.hangUp)
				w.fake.badBody.Store(row.badBody)
				_ = w.register("production")
				raw, err := os.ReadFile(w.fake.recordPath)
				switch {
				case row.counted:
					if err != nil || recordedTS(t, raw) != uint64(epoch) {
						t.Errorf("record %q (%v), want last_ts %d", raw, err, epoch)
					}
				case hadRecord:
					if err != nil || recordedTS(t, raw) != before {
						t.Errorf("record %q (%v), want last_ts %d as it was", raw, err, before)
					}
				case !errors.Is(err, fs.ErrNotExist):
					t.Errorf("record %q (%v), want none, as it was", raw, err)
				}
			})
		}
	}
}

func TestNotificationsSendNothingWhenTheTsRecordCannotBeRead(t *testing.T) {
	rows := []struct{ name, record string }{
		{"over 256 bytes", strings.Repeat(" ", 300) + `{"version": 1, "last_ts": 5}`},
		{"not JSON", "not json"},
		{"an unknown field", `{"version": 1, "last_ts": 5, "extra": 1}`},
		{"another version", `{"version": 2, "last_ts": 5}`},
		{"a last_ts of 0", `{"version": 1, "last_ts": 0}`},
		{"a last_ts of 2^53", `{"version": 1, "last_ts": 9007199254740992}`},
	}
	for _, row := range rows {
		for _, c := range commands {
			t.Run(row.name+", "+c.name, func(t *testing.T) {
				w := newWorld(t, false, nil)
				w.writeRecord(row.record)
				err := c.run(w)
				kept, readErr := os.ReadFile(w.fake.recordPath)
				if err == nil || isRefusal(err) || !strings.Contains(err.Error(), "nothing was sent") || len(w.fake.seen()) > 0 || readErr != nil || string(kept) != row.record {
					t.Errorf("error %v, %d requests, record %q (%v); want an error that says nothing was sent, no request and the record as it was", err, len(w.fake.seen()), kept, readErr)
				}
			})
		}
	}
}

func TestNotificationsMapEachAnswerOfTheServiceToItsExit(t *testing.T) {
	rows := []struct {
		name         string
		code         connect.Code
		hangUp       bool
		text         bool
		refused      string
		failedIn     string
		registerOnly bool
	}{
		{name: "success"},
		{name: "success, in words", text: true},
		{name: "unimplemented", code: connect.CodeUnimplemented, refused: "unimplemented"},
		{name: "out_of_range", code: connect.CodeOutOfRange, refused: "out_of_range"},
		{name: "failed_precondition", code: connect.CodeFailedPrecondition, refused: "failed_precondition", registerOnly: true},
		{name: "aborted", code: connect.CodeAborted, refused: "aborted"},
		{name: "unauthenticated", code: connect.CodeUnauthenticated, failedIn: "refused the call token"},
		{name: "invalid_argument", code: connect.CodeInvalidArgument, failedIn: "did not take the notifications call"},
		{name: "unavailable", code: connect.CodeUnavailable, failedIn: "did not take the notifications call"},
		{name: "data_loss, which nothing names", code: connect.CodeDataLoss, failedIn: "did not take the notifications call"},
		{name: "a connection that ends", hangUp: true, failedIn: "did not take the notifications call"},
	}
	sentences := map[string]string{"register": "Registered this device for notifications in production.\n", "unregister": "This device's notifications registration has ended.\n"}
	for _, row := range rows {
		for _, c := range commands {
			t.Run(row.name+", "+c.name, func(t *testing.T) {
				w := newWorld(t, false, nil)
				w.answer(row.code)
				w.fake.hangUp.Store(row.hangUp)
				w.notify.JSON = !row.text
				err := c.run(w)
				noToken(t, w, err)
				refused, failedIn := row.refused, row.failedIn
				if row.registerOnly && c.env == "" {
					refused, failedIn = "", "did not take the notifications call"
				}
				switch {
				case failedIn != "":
					if err == nil || isRefusal(err) || !strings.Contains(err.Error(), failedIn) || w.out.Len() > 0 {
						t.Errorf("error %v and stdout %q, want a failure that says %q and no output", err, w.out, failedIn)
					}
				case refused != "":
					var r *Refusal
					if !errors.As(err, &r) || w.out.String() != c.document(refused) {
						t.Fatalf("error %v and stdout %q, want a refusal and %q", err, w.out, c.document(refused))
					}
					if mentions := strings.Contains(r.Error(), "production"); mentions != (refused == "failed_precondition") {
						t.Errorf("the line %q names the environment: %v", r.Error(), mentions)
					}
				case row.text:
					if err != nil || w.out.String() != sentences[c.name] {
						t.Errorf("error %v and stdout %q, want %q", err, w.out, sentences[c.name])
					}
				default:
					if err != nil || w.out.String() != c.document("") {
						t.Errorf("error %v and stdout %q, want %q", err, w.out, c.document(""))
					}
				}
			})
		}
	}
}

func TestNotificationsJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, "`tilism notifications register --json` and `unregister --json`")
	if len(examples) != len(commands) {
		t.Fatalf("the section holds %d json examples, want %d, the register's and the unregister's", len(examples), len(commands))
	}
	for i, c := range commands {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, false, nil)
			if err := c.run(w); err != nil || w.out.String() != examples[i] {
				t.Errorf("%s printed %q (%v), and the example of cmd/tilism/JSON.md is %q", c.name, w.out, err, examples[i])
			}
		})
	}
}

func TestNotificationsInACallSignWithTheAppsReadKeyAlone(t *testing.T) {
	for _, c := range commands {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, true, nil)
			if err := c.run(w); err != nil {
				t.Fatal(err)
			}
			got := w.fake.seen()
			if len(got) != 1 {
				t.Fatalf("%d requests, want 1", len(got))
			}
			parsed, err := readauth.ParseCall(got[0].header)
			if err != nil {
				t.Fatal(err)
			}
			if key := parsed.Claims().Key; key != ssh.FingerprintSHA256(w.readPub) {
				t.Errorf("the token's key is %q, want the app's read key %q", key, ssh.FingerprintSHA256(w.readPub))
			}
			if asked := strings.Join(w.asked, ", "); asked != "read pub, read sign" {
				t.Errorf("the app was asked %q, want its read key's pub and 1 sign, and no admin key", asked)
			}
		})
	}
}
