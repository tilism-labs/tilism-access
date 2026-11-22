package render

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestRenderRefusesWhatSshdWouldReadAsSyntax(t *testing.T) {
	withAccount := func(name string, edit func(*bundle.Account)) func(*bundle.Grants) {
		return func(g *bundle.Grants) {
			a, _ := g.Accounts.Get("deploy")
			edit(&a)
			g.Accounts = ents(t, bundle.Entry[bundle.Account]{Name: name, Value: a})
		}
	}
	line := func(l bundle.Line) func(*bundle.Grants) {
		return withAccount("deploy", func(a *bundle.Account) { a.Bounded = bundle.NewList(l) })
	}
	for _, row := range []struct {
		name string
		edit func(*bundle.Grants)
		in   func(*Input)
	}{
		{"an account name that is a path", withAccount("../root", func(*bundle.Account) {}), nil},
		{"a principal with a quote", withAccount("deploy", func(a *bundle.Account) { a.AdminPrincipals = bundle.NewList(`a"@s2`) }), nil},
		{"a bounded command with a quote", line(bundle.Line{CA: "dev", Principal: "x@s2", Command: `a" ,command="b`}), nil},
		{"bounded addresses with a space", line(bundle.Line{CA: "dev", Principal: "x@s2", Command: "/bin/x", From: "192.0.2.1 evil"}), nil},
		{"a key with options", func(g *bundle.Grants) { g.AdminKeys = bundle.NewList(`command="rm -rf /",from="*" ` + key(1)) }, nil},
		{"a live path with a space", nil, func(in *Input) { in.Live = "/etc/a b" }},
		{"a live path that is relative", nil, func(in *Input) { in.Live = "etc/current" }},
		{"a live path with a percent sign", nil, func(in *Input) { in.Live = "/etc/%h" }},
		{"a static key file with a newline", nil, func(in *Input) { in.Static = []string{".ssh/a\nPermitRootLogin yes"} }},
	} {
		t.Run(row.name, func(t *testing.T) {
			var edits []func(*bundle.Grants)
			if row.edit != nil {
				edits = append(edits, row.edit)
			}
			var inEdits []func(*Input)
			if row.in != nil {
				inEdits = append(inEdits, row.in)
			}
			out, err := Render(input(fixture(t, edits...), inEdits...))
			if err == nil || out.Files != nil {
				t.Errorf("Render = %d files, %v; want an error and no files", len(out.Files), err)
			}
		})
	}
}

func TestAKeyLineWithNoCommentIsWrittenFromTheParsedKey(t *testing.T) {
	plain := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(pubKey(1))), "\n")
	if got, err := keyLine("cert-authority", plain); err != nil || got != "cert-authority "+plain+"\n" {
		t.Errorf("keyLine = %q, %v; want the key under its option, and no comment", got, err)
	}
}

// The expiry form has no `Z`, which OpenSSH 8.2 refuses, and is early by an hour, so that a repeated hour never makes it
// late.
func TestExpiryTimeIsTheLocalTimeOfTheEndAnHourEarlyWithNoZ(t *testing.T) {
	plus530 := time.FixedZone("+0530", 5*3600+1800)
	plus14 := time.FixedZone("+1400", 14*3600)
	for _, row := range []struct {
		name string
		end  int64
		zone *time.Location
		want string
	}{
		{"no end", 0, time.UTC, ""},
		{"an end in UTC", 2_000_000_000, time.UTC, "20330518023320"},
		{"an end in a zone with a half hour", 2_000_000_000, plus530, "20330518080320"},
		{"an end after year 9999, which ends at the last day that has 4 digits in every zone", maxExpiry + 1, time.UTC, "99991230225959"},
		{"that end in the zone farthest east", maxExpiry + 1, plus14, "99991231125959"},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := expiryTime(row.end, row.zone); got != row.want {
				t.Errorf("expiryTime = %q; want %q", got, row.want)
			}
		})
	}
}

// FuzzKeyLine holds the builder of a key line to what OpenSSH reads of it: an accepted line is 1 line that parses as
// the same key, with only the options the caller gave.
func FuzzKeyLine(f *testing.F) {
	for _, seed := range []string{key(1), key(1) + " two words", `command="x" ` + key(1), key(1) + "\n" + key(2), "ssh-ed25519 AAAA", "", " " + key(1), key(1) + "\t"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, line string) {
		const options = `cert-authority,principals="a@s2"`
		got, err := keyLine(options, line)
		if err != nil {
			return
		}
		if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "\n") {
			t.Fatalf("%q is not 1 line", got)
		}
		k, _, opts, rest, perr := ssh.ParseAuthorizedKey([]byte(got))
		orig, oerr := names.KeyLine(line)
		if perr != nil || oerr != nil || len(rest) != 0 || !bytes.Equal(k.Marshal(), orig.Marshal()) ||
			len(opts) != 2 || opts[0] != "cert-authority" || opts[1] != `principals="a@s2"` {
			t.Fatalf("%q parses as %v with options %q, rest %q, error %v, and %q is key %v (%v)", got, k, opts, rest, perr, line, orig, oerr)
		}
		if plain, err := keyLine("", line); err != nil || !strings.HasSuffix(got, plain) {
			t.Fatalf("%q is not the options and the plain line %q (%v)", got, plain, err)
		}
	})
}
