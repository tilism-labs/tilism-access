package held

import (
	"bytes"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/version"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/testvectors"
)

func TestEncodeWritesTheLinesOfThePushCorpusUpToTheBuildID(t *testing.T) {
	cases, err := testvectors.LoadPush()
	if err != nil {
		t.Fatal(err)
	}
	compared := 0
	for _, c := range cases {
		lines := bytes.SplitAfter(c.Raw(), []byte{'\n'})
		for i, outcome := range c.Lines.All() {
			if outcome.Reason != "" {
				continue
			}
			line := bytes.TrimSuffix(lines[i], []byte{'\n'})
			env, err := wire.Parse(line)
			if err != nil {
				t.Fatalf("%s line %d: the case's own line does not parse: %v", c.ID, i+1, err)
			}
			want := bytes.Replace(line, []byte(`"build":"`+env.Build+`"`), []byte(`"build":"`+version.BuildID()+`"`), 1)
			if len(want) > wire.Cap(wire.Kind(outcome.Kind)) {
				continue
			}
			compared++
			got, err := encode(wire.Kind(outcome.Kind), &commonv1.Entry{Object: env.Object, Sigs: env.Sigs})
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s line %d: encode wrote %d bytes and %v; want the case's line with build ID %q (%d bytes)", c.ID, i+1, len(got), err, version.BuildID(), len(want))
			}
		}
	}
	if compared == 0 {
		t.Error("no line of the push corpus was compared")
	}
}
