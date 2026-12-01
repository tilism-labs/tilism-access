package accounts

import (
	"context"
	"errors"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

func TestTheRootAccountRefusalIsWhatPlanWouldRefuseOfTheAccount(t *testing.T) {
	const name = "tlmaccess-root"
	for _, row := range []struct {
		desc    string
		answers map[string]string
		files   fstest.MapFS
		want    error
	}{
		{desc: "an account that the host lacks, with no home", files: fstest.MapFS{"etc/shadow": {}, "etc/ssh/sshd_config": {}}},
		{desc: "an account that the host has, with a key file of its own", want: ErrOwnLogin,
			answers: map[string]string{
				"getent passwd " + name: name + ":x:1001:1001::/home/" + name + ":/bin/bash\n", "id -nG " + name: name + "\n",
				sshdFor(name): sshdSays(".ssh/authorized_keys"),
			},
			files: fstest.MapFS{
				"etc/shadow": {Data: []byte(name + ":!:19000:::::\n")}, "etc/ssh/sshd_config": {},
				"home/" + name + "/.ssh/authorized_keys": {Data: []byte("ssh-ed25519 AAAA")},
			}},
	} {
		t.Run(row.desc, func(t *testing.T) {
			f := installed()
			f.Script = answers(row.answers)
			env := newEnv(t, f, f, t.TempDir())
			env.Host = row.files
			if err := env.RootAccountRefusal(context.Background(), rootgroups.Linux, name); !errors.Is(err, row.want) || (row.want == nil) != (err == nil) {
				t.Errorf("RootAccountRefusal = %v; want %v", err, row.want)
			}
		})
	}
}
