package spec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	_ "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	_ "github.com/tilism-labs/tilism-access/pkg/proto/approver/v1"
	_ "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
	_ "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	_ "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
	"github.com/tilism-labs/tilism-access/testvectors"
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := fs.ReadFile(os.DirFS("."), name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func markdown(t *testing.T) []string {
	t.Helper()
	names, err := filepath.Glob("*.md")
	if err != nil || len(names) == 0 {
		t.Fatalf("no Markdown files in the spec directory: %v", err)
	}
	return names
}

var vectorRef = regexp.MustCompile(`\[vector: ([a-z]+)/([A-Za-z0-9._-]+)\]`)

func TestEveryVectorReferenceResolvesToACaseOfTheCorpus(t *testing.T) {
	ids := map[string]map[string]bool{}
	for _, name := range markdown(t) {
		text := read(t, name)
		if name != "README.md" {
			if open, ok := strings.Count(text, "[vector: "), len(vectorRef.FindAllString(text, -1)); open != ok {
				t.Errorf("%s: %d vector references are written, and %d have the form [vector: <family>/<case id>]", name, open, ok)
			}
		}
		for _, m := range vectorRef.FindAllStringSubmatch(text, -1) {
			family, id := m[1], m[2]
			if ids[family] == nil {
				familyIDs, err := testvectors.IDs(family)
				if err != nil {
					t.Errorf("%s: %s names the family %q, which does not load: %v", name, m[0], family, err)
					continue
				}
				ids[family] = map[string]bool{}
				for _, known := range familyIDs {
					ids[family][known] = true
				}
			}
			if !ids[family][id] {
				t.Errorf("%s: %s names a case that the %s family does not have", name, m[0], family)
			}
		}
	}
}

func jsonExamples(t *testing.T, name string) []string {
	t.Helper()
	var examples []string
	for _, m := range regexp.MustCompile("(?s)```json\n(.*?)\n```").FindAllStringSubmatch(read(t, name), -1) {
		examples = append(examples, m[1])
	}
	return examples
}

func TestTheExamplesOfTheAgentDocumentsDecode(t *testing.T) {
	examples := jsonExamples(t, "agentdoc.md")
	if len(examples) != 5 {
		t.Fatalf("agentdoc.md has %d examples, want 5", len(examples))
	}
	if _, err := agentdoc.DecodeSeal([]byte(examples[4])); err != nil {
		t.Errorf("the seal example: %v", err)
	}
	if _, err := agentdoc.DecodeRequest([]byte(examples[0])); err != nil {
		t.Errorf("the request example: %v", err)
	}
	if _, err := agentdoc.DecodeAsk([]byte(examples[1])); err != nil {
		t.Errorf("the ask example: %v", err)
	}
	if _, err := agentdoc.DecodeInvite([]byte(examples[2])); err != nil {
		t.Errorf("the invite example: %v", err)
	}
	if _, err := agentdoc.DecodeJoin([]byte(examples[3])); err != nil {
		t.Errorf("the join example: %v", err)
	}
}

func TestTheDeviceInviteAndDeviceJoinExamplesOfPairingMdDecode(t *testing.T) {
	text := read(t, "pairing.md")
	block := func(intro string) string {
		_, after, ok := strings.Cut(text, intro)
		if !ok {
			t.Fatalf("pairing.md has no sentence that starts %q", intro)
		}
		m := regexp.MustCompile("(?s)```\n(.*?)\n```").FindStringSubmatch(after)
		if m == nil {
			t.Fatalf("pairing.md has no block after %q", intro)
		}
		return m[1]
	}
	if _, err := agentdoc.DecodeDeviceInvite([]byte(block("The device invite is the 450 bytes below"))); err != nil {
		t.Errorf("the device invite example: %v", err)
	}
	if _, err := agentdoc.DecodeDeviceJoin([]byte(block("The device join is the 415 bytes below"))); err != nil {
		t.Errorf("the device join example: %v", err)
	}
}

func TestTheMethodChangeExamplesOfSigninMdParseAndEncodeToTheirBytes(t *testing.T) {
	lines, ok := section(read(t, "signin.md"), "Examples")
	text := strings.Join(lines, "\n")
	examples := regexp.MustCompile("(?s) is (\\d+) bytes, and its SHA-256 is `([0-9a-f]{64})`.*?```\n(.*?)\n```").FindAllStringSubmatch(text, -1)
	if !ok || len(examples) != 2 {
		t.Fatalf("signin.md's method change examples are %d blocks with a length and a SHA-256, want 2", len(examples))
	}
	for i, m := range examples {
		size, sum, doc := m[1], m[2], m[3]
		c, err := readauth.ParseMethodChange([]byte(doc))
		if err != nil {
			t.Errorf("example %d: %v", i, err)
			continue
		}
		out, err := c.Encode()
		got := sha256.Sum256(out)
		if err != nil || string(out) != doc || strconv.Itoa(len(out)) != size || hex.EncodeToString(got[:]) != sum {
			t.Errorf("example %d encodes to %s (%d bytes, SHA-256 %x, %v); want signin.md's %s bytes with SHA-256 %s:\n%s", i, out, len(out), got, err, size, sum, doc)
		}
	}
}

func TestTheExampleOfTheSignUpClaimsIsWhatTheBuilderWrites(t *testing.T) {
	fence := regexp.MustCompile("(?s)```\n(.*?)\n```")
	_, worked, _ := strings.Cut(read(t, "readauth.md"), "## A worked example")
	workedAud := fence.FindStringSubmatch(worked)
	lines, ok := section(read(t, "signin.md"), "Example of the sign-up claims")
	text := strings.Join(lines, "\n")
	blocks := fence.FindAllStringSubmatch(text, -1)
	code := regexp.MustCompile("The code is `([A-Za-z0-9_-]+)`").FindStringSubmatch(text)
	size := regexp.MustCompile(`The object is (\d+) bytes long`).FindStringSubmatch(text)
	sum := regexp.MustCompile("its SHA-256 is `([0-9a-f]{64})`").FindStringSubmatch(text)
	if workedAud == nil || !ok || len(blocks) != 2 || code == nil || size == nil || sum == nil {
		t.Fatal("readauth.md has no worked audience, or signin.md's example has not its 2 blocks, its code, its length and its SHA-256")
	}
	f := strings.Fields(workedAud[1])
	if len(f) != 3 {
		t.Fatalf("readauth.md's worked audience %q is not TENANT URL PIN", workedAud[1])
	}
	s, err := svc.New(f[1], f[2], "", "")
	if err != nil {
		t.Fatal(err)
	}
	aud, err := readauth.SignUpAudience(s)
	if err != nil || aud != blocks[0][1] {
		t.Fatalf("SignUpAudience = %q, %v; want signin.md's %q", aud, err, blocks[0][1])
	}
	keys := os.DirFS("../testvectors/keys")
	key := func(name string) string {
		b, err := fs.ReadFile(keys, name+".pub")
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	hash, err := readauth.SignUpCodeHash(code[1])
	if err != nil {
		t.Fatal(err)
	}
	other := key("ed25519-other")
	doc, err := readauth.SignUpPayload(aud, hash, []string{key("ed25519"), other}, []string{key("ecdsa-p256")}, []string{other}, 1)
	if err != nil {
		t.Fatal(err)
	}
	got := sha256.Sum256(doc)
	if string(doc) != blocks[1][1] || strconv.Itoa(len(doc)) != size[1] || hex.EncodeToString(got[:]) != sum[1] {
		t.Errorf("SignUpPayload = %s (%d bytes, SHA-256 %x); want signin.md's %s bytes with SHA-256 %s:\n%s", doc, len(doc), got, size[1], sum[1], blocks[1][1])
	}
}

func TestTheExamplesOfTheHostReportsDecode(t *testing.T) {
	examples := jsonExamples(t, "hostreport.md")
	if len(examples) != 4 {
		t.Fatalf("hostreport.md has %d examples, want 4", len(examples))
	}
	if _, err := hostreport.DecodeApplied([]byte(examples[0])); err != nil {
		t.Errorf("the applied-state example: %v", err)
	}
	if _, err := hostreport.DecodeLogins([]byte(examples[1])); err != nil {
		t.Errorf("the login example: %v", err)
	}
	if _, err := hostreport.DecodeClaims([]byte(examples[2])); err != nil {
		t.Errorf("the claim example: %v", err)
	}
	if _, err := hostreport.DecodeKeyDoc([]byte(examples[3])); err != nil {
		t.Errorf("the host key document example: %v", err)
	}
}

func TestTheExampleOfTheKeyListDecodesAndNamesTheSmallestPolicy(t *testing.T) {
	text := read(t, "policydoc.md")
	smallest := regexp.MustCompile("(?s)```\n(.*?)\n```").FindStringSubmatch(text)
	lines, _ := section(text, "Example")
	example := regexp.MustCompile("(?s)```json\n(.*?)\n```").FindStringSubmatch(strings.Join(lines, "\n"))
	if smallest == nil || example == nil {
		t.Fatal("policydoc.md has no smallest policy document or no example of a key list")
	}
	kl, err := policydoc.DecodeKeyList([]byte(example[1]))
	if err != nil {
		t.Fatalf("the key list example: %v", err)
	}
	if want := policydoc.Hash([]byte(smallest[1])); kl.Policy != want {
		t.Errorf("the key list example names the policy %s, and the smallest policy document hashes to %s", kl.Policy, want)
	}
}

func TestTheExampleOfTheKeyHandleDocumentDecodesAndNamesTheCorpusKey(t *testing.T) {
	lines, ok := section(read(t, "policydoc.md"), "Example of a key handle document")
	example := regexp.MustCompile("(?s)```json\n(.*?)\n```").FindStringSubmatch(strings.Join(lines, "\n"))
	if !ok || example == nil {
		t.Fatal("policydoc.md has no example of a key handle document")
	}
	d, err := policydoc.DecodeHandleDoc([]byte(example[1]))
	if err != nil {
		t.Fatalf("the key handle document example: %v", err)
	}
	pub, err := os.ReadFile("../testvectors/sshsig/pub/sk-ecdsa-sha512-authored.pub")
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.TrimSpace(string(pub)); d.Key != want {
		t.Errorf("the example names the key %s, and the spec says it is %s", d.Key, want)
	}
}

func TestTheNotificationExamplesAreWhatTheirTextSays(t *testing.T) {
	_, after, ok := strings.Cut(read(t, "proto.md"), "A `RegisterNotifications` request from a phone")
	block := regexp.MustCompile("(?s)```\n(.*?)\n```").FindStringSubmatch(after)
	if !ok || block == nil {
		t.Fatal("proto.md has no RegisterNotifications example")
	}
	req := &ownerv1.RegisterNotificationsRequest{}
	if err := wire.Codec().UnmarshalRead(context.Background(), strings.NewReader(block[1]), req); err != nil {
		t.Fatalf("the RegisterNotifications example does not decode: %v", err)
	}
	if err := req.Validate(); err != nil {
		t.Errorf("the RegisterNotifications example fails its check: %v", err)
	}
	for _, want := range []string{
		"is the " + strconv.Itoa(len(block[1])) + " bytes below",
		"is `" + readauth.BodyHash([]byte(block[1])) + "`",
		"at the path `/3/device/" + hex.EncodeToString(req.GetApnsToken()) + "`",
	} {
		if !strings.Contains(after, want) {
			t.Errorf("proto.md's RegisterNotifications example does not say %q", want)
		}
	}

	examples := jsonExamples(t, "notify.md")
	if len(examples) != 1 {
		t.Fatalf("notify.md has %d examples, want 1", len(examples))
	}
	var payload struct {
		Aps struct {
			Alert struct {
				Body string `json:"body"`
			} `json:"alert"`
			MutableContent int    `json:"mutable-content"`
			Sound          string `json:"sound"`
		} `json:"aps"`
		Tlmaccess struct {
			Request string `json:"request"`
		} `json:"tlmaccess"`
	}
	dec := json.NewDecoder(strings.NewReader(examples[0]))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		t.Fatalf("the payload example holds a member that its table does not name: %v", err)
	}
	if a := payload.Aps; a.Alert.Body != "A request is waiting for you" || a.MutableContent != 1 || a.Sound != "default" {
		t.Errorf("the payload example's aps is %+v, which is not the table's", a)
	}
	if err := ownerv1.CheckID(payload.Tlmaccess.Request); err != nil {
		t.Errorf("the payload example's request: %v", err)
	}
	if want := "is the " + strconv.Itoa(len(examples[0])) + " bytes below"; !strings.Contains(read(t, "notify.md"), want) {
		t.Errorf("notify.md does not say %q of its payload example", want)
	}
}

func section(text, heading string) (lines []string, ok bool) {
	in := false
	for line := range strings.SplitSeq(text, "\n") {
		switch {
		case line == "### "+heading:
			in, ok = true, true
		case in && strings.HasPrefix(line, "#"):
			return lines, ok
		case in:
			lines = append(lines, line)
		}
	}
	return lines, ok
}

// refusalFiles are the files that must list the sentinels of each package, by its directory. The decoder's sentinels are
// also in canonical-form.md, and each package lists the ones it re-exports in its own file.
var refusalFiles = map[string][]string{
	"../pkg/bundle":      {"bundle.md", "revocation.md", "canonical-form.md"},
	"../pkg/policydoc":   {"policydoc.md"},
	"../pkg/hostreport":  {"hostreport.md"},
	"../pkg/hostedca":    {"hostedca.md"},
	"../pkg/agentdoc":    {"agentdoc.md", "pairing.md"},
	"../pkg/sshsig":      {"sshsig.md"},
	"../pkg/readauth":    {"readauth.md", "signin.md"},
	"../pkg/approval":    {"proto.md"},
	"../pkg/routinecert": {"proto.md"},
}

func sentinels(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files in %s: %v", dir, err)
	}
	var out []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			for _, s := range gd.Specs {
				vs, ok := s.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, n := range vs.Names {
					if n.IsExported() && strings.HasPrefix(n.Name, "Err") {
						out = append(out, strings.TrimPrefix(n.Name, "Err"))
					}
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// refusalText returns the text of files, each followed by a newline so that the last line of one file never joins the
// first line of the next.
func refusalText(t *testing.T, files []string) string {
	t.Helper()
	var text string
	for _, f := range files {
		text += read(t, f) + "\n"
	}
	return text
}

var tableRowName = regexp.MustCompile("(?m)^\\| `([^`]+)` \\|")

func refusalRows(text string) []string {
	var rows []string
	for _, m := range tableRowName.FindAllStringSubmatch(text, -1) {
		rows = append(rows, m[1])
	}
	return rows
}

func TestEveryRefusalOfEveryPackageHasARowInItsFile(t *testing.T) {
	for dir, files := range refusalFiles {
		rows := refusalRows(refusalText(t, files))
		names := sentinels(t, dir)
		if len(names) == 0 {
			t.Errorf("%s declares no exported sentinel, so the test reads nothing", dir)
		}
		for _, name := range names {
			if !slices.Contains(rows, name) {
				t.Errorf("%s: no table row for the refusal %s in %s", dir, name, strings.Join(files, " or "))
			}
		}
	}
}

// refusalNormalForm returns an enum value of the owner schema without its REFUSAL_ prefix and its underscores. Go names
// use Go initialisms (OpenSSHRefused, IDMismatch), so the two are compared with case folded, which a CamelCase
// conversion could not guarantee.
func refusalNormalForm(value string) string {
	return strings.ReplaceAll(strings.TrimPrefix(value, "REFUSAL_"), "_", "")
}

func TestEveryValueOfTheRefusalEnumNamesARowOfARefusalFile(t *testing.T) {
	d, err := protoregistry.GlobalFiles.FindDescriptorByName("tilism.access.owner.v1.Refusal")
	if err != nil {
		t.Fatal(err)
	}
	enum, ok := d.(protoreflect.EnumDescriptor)
	if !ok {
		t.Fatalf("%s is not an enum", d.FullName())
	}
	values := enum.Values()
	var rows []string
	for _, files := range refusalFiles {
		rows = append(rows, refusalRows(refusalText(t, files))...)
	}
	for i := 1; i < values.Len(); i++ { // value 0 is REFUSAL_UNSPECIFIED, which names no refusal
		value := string(values.Get(i).Name())
		form := refusalNormalForm(value)
		if !slices.ContainsFunc(rows, func(row string) bool { return strings.EqualFold(row, form) }) {
			t.Errorf("%s: no refusal file has a table row that matches %s with case folded", value, form)
		}
	}
	if values.Len() < 2 {
		t.Error("the Refusal enum has no value but the unspecified one, so the test reads nothing")
	}
}
