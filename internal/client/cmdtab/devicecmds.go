package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

// The bounds of --wait-s, in seconds, and its default. A call into the app lasts at most 300 seconds, so 270 leaves it the time
// to print its document.
const (
	minWaitS     = 1
	maxWaitS     = 270
	defaultWaitS = 60
)

var deviceAddFlags = []Flag{
	{Name: "token-out", Kind: String, Value: "FILE", Help: "the absolute path where the run that makes the invite writes the device token, which leaves the run by no other way"},
	{Name: "wait-s", Kind: Int, Value: "N", Help: "the most seconds that 1 run waits for the coordination service, from 1 to 270, and 60 when it is not given"},
	{Name: "continue", Kind: Bool, Help: "answer yes to the warning that this device's head moved after the invite was made"},
	{Name: "code-stdin", Kind: Bool, Help: "outside a call into the app, read the pairing code that the new device shows from the first line of stdin"},
	{Name: "code-file", Kind: String, Value: "PATH", Help: "in a call into the app, read the pairing code that the new device shows from the first line of the file at the absolute PATH"},
	{Name: "cancel", Kind: Bool, Help: "cancel the invite that this device made for LABEL"},
}

// deviceActFlags are the flags of `device add` that each say what the run does next, of which a run takes at most 1.
var deviceActFlags = []string{"continue", "code-stdin", "code-file", "cancel"}

func deviceAddHandler(ctx context.Context, c *Call) error {
	return deviceAddJSONWith(ctx, c, func(ctx context.Context, args publish.DeviceArgs) (publish.DeviceResult, error) {
		return publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}.AddDevice(ctx, args)
	})
}

// deviceAddJSONWith is [deviceAddHandler] over run, which a test replaces. It holds the flags to their rules before
// anything is opened and prints the document in 1 write after the run, so that an error leaves stdout empty, and exits by
// [deviceExit].
func deviceAddJSONWith(ctx context.Context, c *Call, run func(context.Context, publish.DeviceArgs) (publish.DeviceResult, error)) error {
	args, err := c.deviceAddArgs(ctx)
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	res, err := run(ctx, args)
	if err != nil {
		return err
	}
	if err := jsondoc.Write(c.Stdout, newDeviceDoc(res)); err != nil {
		return err
	}
	return deviceExit(res)
}

// deviceAddArgs is step 1 of `device add`. The code flag is --code-file in a call into the app and --code-stdin outside one,
// because a call has no stdin and a run outside one has no file that the app writes.
func (c *Call) deviceAddArgs(ctx context.Context) (publish.DeviceArgs, error) {
	if len(c.Args) != 1 {
		return publish.DeviceArgs{}, errors.New("device add takes 1 device label. Run tilism help device add for its form")
	}
	label := c.Args[0]
	if !names.ValidAccount(label) {
		return publish.DeviceArgs{}, fmt.Errorf("%s is not an account name, which a device label is", canon.Quote([]byte(label)))
	}
	if !c.Has("json") {
		return publish.DeviceArgs{}, errors.New("device add runs with --json, the app's form, and its form for a terminal is not built yet")
	}
	for _, f := range deviceAddFlags {
		if c.Repeated(f.Name) {
			return publish.DeviceArgs{}, fmt.Errorf("--%s comes at most once", f.Name)
		}
	}
	file, err := c.absolutePath("token-out")
	switch {
	case err != nil:
		return publish.DeviceArgs{}, err
	case file == "":
		return publish.DeviceArgs{}, errors.New("--token-out FILE is required on every run of device add")
	}
	wait, err := c.waitS()
	if err != nil {
		return publish.DeviceArgs{}, err
	}
	if err := c.checkAct(signer.InProcess(ctx)); err != nil {
		return publish.DeviceArgs{}, err
	}
	codeFile, err := c.absolutePath("code-file")
	if err != nil {
		return publish.DeviceArgs{}, err
	}
	return publish.DeviceArgs{
		Label: label, File: file, Wait: wait, Continue: c.Has("continue"), CodeStdin: c.Has("code-stdin"), CodeFile: codeFile, Cancel: c.Has("cancel"),
	}, nil
}

// absolutePath refuses a path that is not absolute, because the app's working directory is not this run's.
func (c *Call) absolutePath(name string) (string, error) {
	v := c.Values(name)
	switch {
	case len(v) == 0:
		return "", nil
	case !filepath.IsAbs(v[0]):
		return "", fmt.Errorf("--%s takes an absolute path", name)
	}
	return v[0], nil
}

func (c *Call) waitS() (time.Duration, error) {
	n := defaultWaitS
	if c.Has("wait-s") {
		n = c.Int("wait-s")
	}
	if n < minWaitS || n > maxWaitS {
		return 0, fmt.Errorf("--wait-s takes a whole number of seconds from %d to %d", minWaitS, maxWaitS)
	}
	return time.Duration(n) * time.Second, nil
}

func (c *Call) checkAct(inCall bool) error {
	given := 0
	for _, name := range deviceActFlags {
		if c.Has(name) {
			given++
		}
	}
	switch {
	case given > 1:
		return errors.New("device add takes at most 1 of --continue, --code-stdin, --code-file and --cancel")
	case c.Has("code-stdin") && inCall:
		return errors.New("--code-stdin is for a run that has a stdin, and a call into the app has none. Pass the code with --code-file")
	case c.Has("code-file") && !inCall:
		return errors.New("--code-file is for a call into the app, which has no stdin. A run outside one passes the code with --code-stdin")
	}
	return nil
}
