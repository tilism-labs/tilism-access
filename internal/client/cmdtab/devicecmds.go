package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

// The bounds of --wait-s and its default are machine's, which init's device-token form takes too.
const (
	minWaitS     = machine.MinWaitS
	maxWaitS     = machine.MaxWaitS
	defaultWaitS = machine.DefaultWaitS
)

var deviceRunFlags = []Flag{
	{Name: "wait-s", Kind: Int, Value: "N", Help: "the most seconds that 1 run waits for the coordination service, from 1 to 270, and 60 when it is not given"},
	{Name: "continue", Kind: Bool, Help: "answer yes to the warning that this device's head moved after the invite was made"},
	{Name: "code-stdin", Kind: Bool, Help: "outside a call into the app, read the pairing code that the new device shows from the first line of stdin"},
	{Name: "code-file", Kind: String, Value: "PATH", Help: "in a call into the app, read the pairing code that the new device shows from the first line of the file at the absolute PATH"},
	{Name: "scan-stdin", Kind: Bool, Help: "outside a call into the app, read the bytes that the camera read from the new device's QR code from stdin, unchanged"},
	{Name: "scan-file", Kind: String, Value: "PATH", Help: "in a call into the app, read the bytes that the camera read from the new device's QR code from the file at the absolute PATH, unchanged"},
	{Name: "compare", Kind: Bool, Help: "show the code that this device expects as text, for the owner to compare with the new device's and approve with --approve"},
	{Name: "swap", Kind: Bool, Help: "show the role swap's QR code for the new device's camera, and wait for its proof"},
	{Name: "approve", Kind: Bool, Help: "the owner's Approve, after --compare showed the code or the role swap's proof matched"},
}

var deviceAddFlags = slices.Concat(
	[]Flag{{Name: "token-out", Kind: String, Value: "FILE", Help: "the absolute path where the run that makes the invite writes the device token, which leaves the run by no other way"}},
	deviceRunFlags,
	[]Flag{{Name: "cancel", Kind: Bool, Help: "cancel the invite that this device made for LABEL"}},
)

var deviceApproveFlags = slices.Concat(
	[]Flag{{Name: "invite-id", Kind: String, Value: "ID", Help: "act only on the invite ID, the id of the invite of a document that this command printed or of an invite that device pending listed, which the app passes on every run"}},
	[]Flag{{Name: "request-id", Kind: String, Value: "ID", Help: "approve the join request ID of a new device that signed in, the request_id that device pending listed, in place of an invite"}},
	deviceRunFlags,
	[]Flag{
		{Name: "cancel", Kind: Bool, Help: "cancel the open invite for LABEL, or with --invite-id the invite ID only"},
		{Name: "reject", Kind: Bool, Help: "with --request-id, the owner's Reject, which cancels the join request at once"},
		{Name: "not-me", Kind: Bool, Help: "with --request-id, the owner's \"I didn't do this\", which rejects the join request and blocks the sign-in that made it"},
	},
)

// The invite's other flags are refused with --request-id, because a join request's run takes the typed code alone.
var (
	requestFlags     = []string{"request-id", "wait-s", "code-stdin", "code-file", "reject", "not-me"}
	requestOnlyFlags = []string{"request-id", "reject", "not-me"}
)

// deviceActFlags are the flags of `device add` and `device approve` that each say what the run does next, of which a run takes
// at most 1.
var deviceActFlags = []string{"continue", "code-stdin", "code-file", "scan-stdin", "scan-file", "compare", "swap", "approve", "cancel", "reject", "not-me"}

func deviceAddHandler(ctx context.Context, c *Call) error {
	p := publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}
	if !c.Has("json") {
		return deviceInTerminal(ctx, c, "device add", deviceAddFlags, p.AddDeviceInTerminal)
	}
	return deviceAddJSONWith(ctx, c, p.AddDevice)
}

func deviceApproveHandler(ctx context.Context, c *Call) error {
	p := publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}
	switch {
	case !c.Has("json"):
		return deviceInTerminal(ctx, c, "device approve", deviceApproveFlags, p.ApproveDeviceInTerminal)
	case c.Has("request-id"):
		return requestApproveJSONWith(ctx, c, p.ApproveJoinRequest)
	}
	return deviceApproveJSONWith(ctx, c, p.ApproveDevice)
}

type requestRunner func(context.Context, publish.RequestArgs) (publish.RequestResult, error)

// requestApproveJSONWith is `tilism device approve LABEL --request-id ID --json` over run. It holds the flags to their rules
// ([Call.requestArgs]) before anything is opened and prints the document in 1 write after the run, so that an error leaves
// stdout empty.
func requestApproveJSONWith(ctx context.Context, c *Call, run requestRunner) error {
	args, err := c.requestArgs(ctx)
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	res, err := run(ctx, args)
	if err != nil {
		return err
	}
	if err := jsondoc.Write(c.Stdout, newRequestDoc(res)); err != nil {
		return err
	}
	return requestExit(res)
}

func (c *Call) requestArgs(ctx context.Context) (publish.RequestArgs, error) {
	label, err := c.deviceLabel("device approve")
	if err != nil {
		return publish.RequestArgs{}, err
	}
	for _, f := range deviceApproveFlags {
		switch {
		case c.Repeated(f.Name):
			return publish.RequestArgs{}, fmt.Errorf("--%s comes at most once", f.Name)
		case c.Has(f.Name) && !slices.Contains(requestFlags, f.Name):
			return publish.RequestArgs{}, fmt.Errorf("--%s is for an invite, and a join request's run takes only --%s", f.Name, strings.Join(requestFlags, ", --"))
		}
	}
	ids := c.Values("request-id")
	if len(ids) != 1 || !names.ValidHex16(ids[0]) {
		return publish.RequestArgs{}, errors.New("--request-id takes the request_id of a request that device pending listed, 32 lower-case hexadecimal digits")
	}
	wait, err := c.waitS()
	if err != nil {
		return publish.RequestArgs{}, err
	}
	if err := c.checkAct("device approve", signer.InProcess(ctx)); err != nil {
		return publish.RequestArgs{}, err
	}
	codeFile, err := c.absolutePath("code-file")
	if err != nil {
		return publish.RequestArgs{}, err
	}
	return publish.RequestArgs{Label: label, RequestID: ids[0], Wait: wait, CodeStdin: c.Has("code-stdin"), CodeFile: codeFile, Reject: c.Has("reject"), NotMe: c.Has("not-me")}, nil
}

// deviceInTerminal is the terminal form of command, with no --json and none of flags, run with each wait at --wait-s's
// default. Its exits are [agentAddExit]'s, so a run with no terminal is exit 2.
func deviceInTerminal(ctx context.Context, c *Call, command string, flags []Flag, run func(context.Context, string, time.Duration) error) error {
	label, err := c.deviceLabel(command)
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	if slices.ContainsFunc(flags, func(f Flag) bool { return c.Has(f.Name) }) {
		return &ExitError{ExitUsage, fmt.Errorf("%s takes its flags only with --json, the app's form, and in a terminal it is tilism %[1]s LABEL alone", command)}
	}
	return agentAddExit(run(ctx, label, defaultWaitS*time.Second))
}

type deviceRunner func(context.Context, publish.DeviceArgs) (publish.DeviceResult, error)

func deviceAddJSONWith(ctx context.Context, c *Call, run deviceRunner) error {
	return deviceJSON(ctx, c, c.deviceAddArgs, run)
}

func deviceApproveJSONWith(ctx context.Context, c *Call, run deviceRunner) error {
	return deviceJSON(ctx, c, c.deviceApproveArgs, run)
}

// deviceJSON holds the flags to their rules by parse before anything is opened, then prints the document in 1 write after the
// run, so that an error leaves stdout empty.
func deviceJSON(ctx context.Context, c *Call, parse func(context.Context) (publish.DeviceArgs, error), run deviceRunner) error {
	args, err := parse(ctx)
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

func (c *Call) deviceAddArgs(ctx context.Context) (publish.DeviceArgs, error) {
	args, err := c.deviceArgs(ctx, "device add", deviceAddFlags)
	if err != nil {
		return publish.DeviceArgs{}, err
	}
	switch args.File, err = c.absolutePath("token-out"); {
	case err != nil:
		return publish.DeviceArgs{}, err
	case args.File == "":
		return publish.DeviceArgs{}, errors.New("--token-out FILE is required on every run of device add")
	}
	return args, nil
}

// deviceApproveArgs holds --invite-id to the spelling of a document's invite id, 32 lower-case hexadecimal digits,
// because the ID comes only from a document that this command printed.
func (c *Call) deviceApproveArgs(ctx context.Context) (publish.DeviceArgs, error) {
	args, err := c.deviceArgs(ctx, "device approve", deviceApproveFlags)
	if err != nil {
		return publish.DeviceArgs{}, err
	}
	for _, name := range requestOnlyFlags {
		if c.Has(name) {
			return publish.DeviceArgs{}, fmt.Errorf("--%s comes only with --request-id, for a join request", name)
		}
	}
	if v := c.Values("invite-id"); len(v) > 0 {
		if !names.ValidHex16(v[0]) {
			return publish.DeviceArgs{}, errors.New("--invite-id takes the id of the invite of a document that device approve printed, 32 lower-case hexadecimal digits")
		}
		args.InviteID = v[0]
	}
	return args, nil
}

func (c *Call) deviceLabel(command string) (string, error) {
	if len(c.Args) != 1 {
		return "", fmt.Errorf("%s takes 1 device label. Run tilism help %[1]s for its form", command)
	}
	label := c.Args[0]
	if !names.ValidAccount(label) {
		return "", fmt.Errorf("%s is not an account name, which a device label is", canon.Quote([]byte(label)))
	}
	return label, nil
}

// deviceArgs is what step 1 of command, `device add --json` or `device approve --json`, holds every run to. The code and scan
// flags are --code-file and --scan-file in a call into the app and --code-stdin and --scan-stdin outside one, because a call
// has no stdin and a run outside one has no file that the app writes.
func (c *Call) deviceArgs(ctx context.Context, command string, flags []Flag) (publish.DeviceArgs, error) {
	label, err := c.deviceLabel(command)
	if err != nil {
		return publish.DeviceArgs{}, err
	}
	for _, f := range flags {
		if c.Repeated(f.Name) {
			return publish.DeviceArgs{}, fmt.Errorf("--%s comes at most once", f.Name)
		}
	}
	wait, err := c.waitS()
	if err != nil {
		return publish.DeviceArgs{}, err
	}
	if err := c.checkAct(command, signer.InProcess(ctx)); err != nil {
		return publish.DeviceArgs{}, err
	}
	codeFile, err := c.absolutePath("code-file")
	if err != nil {
		return publish.DeviceArgs{}, err
	}
	scanFile, err := c.absolutePath("scan-file")
	if err != nil {
		return publish.DeviceArgs{}, err
	}
	return publish.DeviceArgs{
		Label: label, Wait: wait, Continue: c.Has("continue"), CodeStdin: c.Has("code-stdin"), CodeFile: codeFile,
		ScanStdin: c.Has("scan-stdin"), ScanFile: scanFile, Compare: c.Has("compare"), Swap: c.Has("swap"), Approve: c.Has("approve"),
		Cancel: c.Has("cancel"),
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

var deviceCodeFlags = localstate.CodeFlags{Stdin: "code-stdin", File: "code-file"}

func (c *Call) checkAct(command string, inCall bool) error {
	given := 0
	for _, name := range deviceActFlags {
		if c.Has(name) {
			given++
		}
	}
	if given > 1 {
		return fmt.Errorf("%s takes at most 1 of --%s", command, strings.Join(deviceActFlags, ", --"))
	}
	if err := deviceCodeFlags.Check(c.Has(deviceCodeFlags.Stdin), c.Has(deviceCodeFlags.File), inCall); err != nil {
		return err
	}
	scanFile := ""
	if v := c.Values("scan-file"); len(v) > 0 {
		scanFile = v[0]
	}
	return machine.ScanSettingRefusal(c.Has("scan-stdin"), scanFile, inCall)
}
