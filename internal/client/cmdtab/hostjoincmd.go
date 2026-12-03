package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var hostJoinFlags = []Flag{
	{Name: "addr", Kind: String, Value: "ADDR", Repeat: true, Help: "an address of the server that you confirmed, once for each, which its host certificate names after NAME"},
	{Name: "peek", Kind: Bool, Help: "with --json and a code and no NAME, show what the server offered, unverified, so that a sheet can prefill from it"},
	{Name: "wait-s", Kind: Int, Value: "N", Help: "the most seconds that each wait of 1 run takes, from 1 to 270, and 60 when it is not given"},
	{Name: "code-stdin", Kind: Bool, Help: "read the code that the server shows from the first line of stdin"},
	{Name: "code-file", Kind: String, Value: "PATH", Help: "read the code that the server shows from the first line of the private file at the absolute PATH, as an app with no stdin passes it"},
	{Name: "cancel", Kind: Bool, Help: "cancel the join of NAME that this device holds"},
	caFlag,
	noTPMFlag,
}

var (
	caFlag    = Flag{Name: "ca", Kind: Bool, Help: "make the server your routine CA, which signs your agents' certificates, in the same approval, with the key that it made"}
	noTPMFlag = Flag{Name: "no-tpm", Kind: Bool, Help: "with --ca, accept a routine CA key that the server keeps in a 0600 file, which is not encrypted, because it has no TPM"}
)

func (c *Call) caChoice() publish.CAChoice {
	return publish.CAChoice{CA: c.Has(caFlag.Name), NoTPM: c.Has(noTPMFlag.Name)}
}

const hostJoinVersion = 2

// hostJoinHandler holds the flags to their rules before anything is opened and leaves every decision to
// [publish.Publisher.Join]. A call into the app runs only the JSON form, because the terminal's form reads the code from a
// terminal.
func hostJoinHandler(ctx context.Context, c *Call) error {
	p := publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}
	switch {
	case c.Has("json"):
		return hostJoinJSONWith(ctx, c, p.Join)
	case signer.InProcess(ctx):
		return &ExitError{ExitUsage, errors.New("host join reads the code at a terminal, and a call into the app has none. Run it with --json and --code-file")}
	}
	return hostJoinInTerminal(ctx, c, p)
}

type hostJoinRunner func(context.Context, publish.JoinArgs) (publish.JoinResult, error)

// hostJoinJSONWith is the JSON form over run: the flags, then the run, then the document in 1 write after it, so that an
// error leaves stdout empty.
func hostJoinJSONWith(ctx context.Context, c *Call, run hostJoinRunner) error {
	args, err := c.hostJoinArgs()
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	res, err := run(ctx, args)
	if err != nil {
		return err
	}
	if err := jsondoc.Write(c.Stdout, newHostJoinDoc(res)); err != nil {
		return err
	}
	return hostJoinExit(res, args.Peek)
}

// hostJoinExit gives exit 0 for `joined` and for a peek's document, exit 1 for a stop and exit 3 for a wait or any other end,
// each with the run's refusal as its 1 line on stderr.
func hostJoinExit(res publish.JoinResult, peek bool) error {
	switch {
	case res.Stop != "":
		return &ExitError{ExitFailed, res.Cause}
	case res.End == publish.JoinEndJoined, peek && res.Waiting == "" && res.End == "":
		return nil
	}
	return &ExitError{ExitLook, res.Cause}
}

// hostJoinArgs holds the command line to its forms: a peek takes no NAME, no --addr and 1 code flag, and every other run
// takes NAME, at most 1 of --code-stdin, --code-file and --cancel, and --addr only with a code. --ca and --no-tpm come only
// with NAME and not with --cancel, and --no-tpm only with --ca ([checkCA]).
func (c *Call) hostJoinArgs() (publish.JoinArgs, error) {
	for _, f := range hostJoinFlags {
		if f.Name != "addr" && c.Repeated(f.Name) {
			return publish.JoinArgs{}, fmt.Errorf("--%s comes at most once", f.Name)
		}
	}
	wait, err := c.waitS()
	if err != nil {
		return publish.JoinArgs{}, err
	}
	codeFile, err := c.absolutePath("code-file")
	if err != nil {
		return publish.JoinArgs{}, err
	}
	a := publish.JoinArgs{Wait: wait, Peek: c.Has("peek"), Cancel: c.Has("cancel"), CodeStdin: c.Has("code-stdin"), CodeFile: codeFile, CAChoice: c.caChoice()}
	if err := checkCA(a); err != nil {
		return publish.JoinArgs{}, err
	}
	if a.Peek {
		return a, c.checkPeek(a)
	}
	if len(c.Args) != 1 {
		return publish.JoinArgs{}, errors.New("host join takes 1 server name, or --peek and no name. Run tilism help host join for its form")
	}
	a.Name = c.Args[0]
	if !bundle.ValidServer(a.Name) {
		return publish.JoinArgs{}, fmt.Errorf("%s is not a server name in lower case", canon.Quote([]byte(a.Name)))
	}
	if a.Addrs, err = c.joinAddrs(); err != nil {
		return publish.JoinArgs{}, err
	}
	code := a.CodeStdin || a.CodeFile != ""
	switch {
	case a.CodeStdin && a.CodeFile != "", code && a.Cancel:
		return publish.JoinArgs{}, errors.New("host join takes at most 1 of --code-stdin, --code-file and --cancel")
	case code && len(a.Addrs) == 0:
		return publish.JoinArgs{}, errors.New("a run with a code needs at least 1 --addr ADDR, the addresses that you confirmed")
	case !code && len(a.Addrs) > 0:
		return publish.JoinArgs{}, errors.New("--addr goes only with a code, because the answer to the code binds the addresses")
	}
	return a, nil
}

// checkCA refuses with exit 2 --no-tpm without --ca, and either of them with --peek or --cancel, which publish nothing that
// the choice could go into.
func checkCA(a publish.JoinArgs) error {
	if (a.CA || a.NoTPM) && (a.Peek || a.Cancel) {
		return errors.New("--ca and --no-tpm come only with NAME, and not with --peek or --cancel")
	}
	return a.Check()
}

// checkPeek holds a peek to its form: no NAME, no --addr, no --cancel, and exactly 1 of --code-stdin and --code-file.
func (c *Call) checkPeek(a publish.JoinArgs) error {
	switch {
	case len(c.Args) != 0 || c.Has("addr") || a.Cancel:
		return errors.New("host join --peek takes no NAME, no --addr and no --cancel")
	case a.CodeStdin == (a.CodeFile != ""):
		return errors.New("host join --peek takes 1 of --code-stdin and --code-file")
	}
	return nil
}

func (c *Call) joinAddrs() ([]string, error) {
	addrs := c.Values("addr")
	for i, a := range addrs {
		if !policydoc.ValidAddr(a) {
			return nil, fmt.Errorf("--addr takes an IP address in its shortest form, and %s is not one", canon.Quote([]byte(a)))
		}
		for _, b := range addrs[:i] {
			if a == b {
				return nil, fmt.Errorf("--addr %s comes twice", a)
			}
		}
	}
	return addrs, nil
}

// hostJoinInTerminal answers the code that the owner types when --addr is given, and otherwise goes on from NAME's record.
// Its exits are the JSON form's.
func hostJoinInTerminal(ctx context.Context, c *Call, p publish.Publisher) error {
	inTerminal := map[string]bool{"addr": true, caFlag.Name: true, noTPMFlag.Name: true}
	for _, f := range hostJoinFlags {
		if !inTerminal[f.Name] && c.Has(f.Name) {
			return &ExitError{ExitUsage, errors.New("host join takes only --addr, --ca and --no-tpm in a terminal, and its other flags with --json, the app's form")}
		}
	}
	ca := c.caChoice()
	if err := ca.Check(); err != nil {
		return &ExitError{ExitUsage, err}
	}
	if len(c.Args) != 1 || !bundle.ValidServer(c.Args[0]) {
		return &ExitError{ExitUsage, errors.New("host join takes 1 server name in lower case. Run tilism help host join for its form")}
	}
	addrs, err := c.joinAddrs()
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	name := c.Args[0]
	if len(addrs) > 0 {
		say(c.Stderr, "Type the code that %s shows: ", name)
	}
	res, err := p.JoinInTerminal(ctx, name, addrs, ca, defaultWaitS*time.Second)
	if err != nil {
		return err
	}
	say(c.Stdout, "%s\n", hostJoinSentence(res))
	return hostJoinExit(res, false)
}

// hostJoinDoc is the document of `host join --json`. Every key is always present, so a key that the run did not reach
// is a nil pointer, which is null.
type hostJoinDoc struct {
	V            int            `json:"v"`
	Server       *string        `json:"server"`
	Handle       *string        `json:"handle"`
	AccountCheck *string        `json:"account_check"`
	Answered     bool           `json:"answered"`
	Offer        *hostJoinOffer `json:"offer"`
	Gets         *hostJoinGets  `json:"gets"`
	WaitingFor   []string       `json:"waiting_for"`
	End          *string        `json:"end"`
	Reason       *string        `json:"reason"`
	Detail       *string        `json:"detail"`
	Stop         *string        `json:"stop"`
}

// hostJoinOffer is `offer`. hostname and install_user are the server's free text, Go-quoted.
type hostJoinOffer struct {
	Verified      bool     `json:"verified"`
	Hostname      *string  `json:"hostname"`
	SuggestedName *string  `json:"suggested_name"`
	Addrs         []string `json:"addrs"`
	Fingerprint   string   `json:"fingerprint"`
	OS            string   `json:"os"`
	Arch          string   `json:"arch"`
	Build         string   `json:"build"`
	RootLogin     string   `json:"root_login"`
	InstallUser   *string  `json:"install_user"`
	Delegation    bool     `json:"delegation"`
	CACustody     *string  `json:"ca_custody"`
	CAFingerprint *string  `json:"ca_fingerprint"`
}

// hostJoinGets is `gets`. break_glass_account is Go-quoted.
type hostJoinGets struct {
	RootAccount       *string `json:"root_account"`
	BreakGlassAccount *string `json:"break_glass_account"`
	Delegation        bool    `json:"delegation"`
	HostCert          bool    `json:"host_cert"`
	RootLogin         *string `json:"root_login"`
	RoutineCA         bool    `json:"routine_ca"`
	CAMovesFrom       *string `json:"ca_moves_from"`
}

func newHostJoinDoc(res publish.JoinResult) hostJoinDoc {
	doc := hostJoinDoc{
		V: hostJoinVersion, Server: orNull(res.Server), Handle: orNull(res.Handle), AccountCheck: orNull(res.AccountCheck), Answered: res.Answered,
		WaitingFor: []string{}, End: orNull(res.End), Reason: orNull(res.Reason), Detail: orNull(res.Detail), Stop: orNull(res.Stop),
	}
	if res.Waiting != "" {
		doc.WaitingFor = []string{res.Waiting}
	}
	if o := res.Offer; o != nil {
		doc.Offer = &hostJoinOffer{
			Verified: o.Verified, Hostname: quotedOrNull(o.Offer.Hostname), SuggestedName: orNull(o.SuggestedName),
			Addrs: append([]string{}, o.Offer.Addrs...), OS: o.Offer.OS, Arch: o.Offer.Arch, Build: o.Offer.Build,
			RootLogin: string(o.Offer.RootLogin), InstallUser: quotedOrNull(o.Offer.InstallUser), Delegation: o.Offer.DelegatePub != nil,
		}
		if o.Offer.HostPub != nil {
			doc.Offer.Fingerprint = ssh.FingerprintSHA256(o.Offer.HostPub)
		}
		if ca := o.Offer.CA; ca.Held() {
			doc.Offer.CACustody, doc.Offer.CAFingerprint = orNull(ca.Custody), orNull(ssh.FingerprintSHA256(ca.Pub))
		}
	}
	if g := res.Gets; g != nil {
		doc.Gets = &hostJoinGets{RootAccount: orNull(g.RootAccount), BreakGlassAccount: quotedOrNull(g.BreakGlassAccount),
			Delegation: g.Delegation, HostCert: g.HostCert, RootLogin: orNull(g.RootLogin), RoutineCA: g.RoutineCA, CAMovesFrom: orNull(g.CAMovesFrom)}
	}
	return doc
}

func quotedOrNull(s string) *string {
	if s == "" {
		return nil
	}
	return orNull(canon.Quote([]byte(s)))
}

func hostJoinSentence(res publish.JoinResult) string {
	name := res.Server
	if name == "" {
		name = "the server"
	}
	afterAnswer := map[string]string{
		publish.JoinNameTaken: fmt.Sprintf("Another server took the name %s before this one was added, so it wasn't. Run sudo tlmaccess-apply join on the server again and give it another name.", name),
		publish.JoinAddrTaken: fmt.Sprintf("Another server now holds an address of %s, so it wasn't added. Run sudo tlmaccess-apply join on %[1]s again and confirm its addresses.", name),
	}
	words := map[string]string{
		publish.JoinWaitAnswer:        fmt.Sprintf("Check that %s shows this account check, and answer y on %[1]s if it does. Waiting for %[1]s…", name),
		publish.JoinWaitReport:        fmt.Sprintf("%s is added and will pick it up when it next checks in.", name),
		"expired":                     fmt.Sprintf("That code expired. %s shows a new one.", name),
		"wrong-code":                  fmt.Sprintf("%s didn't take that answer, because the code didn't match or the account check was declined on %[1]s. Type the new code that %[1]s shows, or run the install's join on %[1]s again if it shows none.", name),
		"tried":                       fmt.Sprintf("This device already tried that code. When %s shows a new one, type that.", name),
		"no-server":                   "No server is waiting with that code.",
		"in-use":                      "Someone else is entering this code. If that wasn't you, type it again in 5 minutes.",
		"claimed-twice":               fmt.Sprintf("This account already tried this code twice. Type the new code that %s shows after this one expires.", name),
		"used":                        fmt.Sprintf("Another account answered this code. If %s shows a new code, type that. If it shows an account, that account isn't yours, so reinstall %[1]s.", name),
		publish.JoinEndJoined:         fmt.Sprintf("Added %s.", name),
		"lost":                        fmt.Sprintf("%s's answer was lost on the way, and %[1]s wasn't added. Run sudo tlmaccess-apply join on %[1]s again.", name),
		publish.JoinEndOldBuild:       fmt.Sprintf("%s installed a Tilism Access release older than this device accepts. Copy the install command again and run it on %[1]s.", name),
		publish.JoinEndDeclined:       fmt.Sprintf("%s wasn't added. Nothing changed on it.", name),
		"cancelled":                   fmt.Sprintf("%s wasn't added. Nothing changed on it.", name),
		"mismatch":                    fmt.Sprintf("This device couldn't confirm the code with %s, so nothing was signed. Someone between %[1]s and this device may have changed what %[1]s sent. Run sudo tlmaccess-apply join on %[1]s again for a new code.", name),
		publish.JoinOfferRefused:      fmt.Sprintf("%s sent something this device can't accept, so it wasn't added.", name),
		publish.JoinEndRootBlocked:    fmt.Sprintf("%s's sshd won't let tlmaccess-root log in.", name),
		publish.JoinEndNoBreakGlass:   fmt.Sprintf("Run the install with sudo from your own account on %s, so your emergency keys have an account there.", name),
		publish.JoinEndApplyRefused:   fmt.Sprintf("%s refused its first access.", name),
		publish.JoinEndPublishRefused: "Your policy refused this server, so it wasn't added. Start a new join on the server to try again.",
		publish.JoinStopBadCode:       fmt.Sprintf("That isn't a code that %s showed. Check it and type it again.", name),
		publish.JoinNameTaken:         fmt.Sprintf("There's already a server called %s. Choose another name.", name),
		publish.JoinAddrTaken:         fmt.Sprintf("An address of %s already belongs to another server, so nothing was sent to %[1]s. Remove that address from %[1]s's addresses, or remove the other server first.", name),
		publish.JoinStopNoRecord:      fmt.Sprintf("There's no join of %s waiting on this device. Type the code that the server shows.", name),
		publish.JoinStopTooMany:       "Too many codes didn't match. Try again in a few minutes.",
		publish.JoinStopTooManyJoins:  "This account has 10 servers waiting to join. Finish adding one, or cancel it, then type the code again.",
		publish.JoinStopService:       "Couldn't reach your account's service. Nothing is lost. Try again.",
		publish.JoinStopOther:         "Something went wrong, and nothing more changed. Try again.",
		publish.JoinStopNoCAKey: fmt.Sprintf("%s has no key for a routine CA, so it can't sign your agents' certificates. Run tilism host join %[1]s again without --ca to add it without that choice, and tilism ca host %[1]s once it has a key.",
			name),
		publish.JoinStopCAKeyInFile: fmt.Sprintf("%s has no TPM, so its routine CA key would sit unencrypted in a file on its disk. Run tilism host join %[1]s --ca --no-tpm if you accept that, or without --ca to add it without that choice.",
			name),
	}
	reasons := map[string]string{
		publish.JoinReasonFormat:     fmt.Sprintf("Reinstall Tilism Access on %s.", name),
		publish.JoinReasonKRLListing: fmt.Sprintf("%s couldn't check its own SSH key revocation list. Run the install's join again on %[1]s.", name),
		publish.JoinReasonCAKeyInUse: fmt.Sprintf("%s offered a routine CA key that your account already uses. Reinstall Tilism Access on %[1]s, then run the install's join again.", name),
	}
	id := res.Stop
	if id == "" {
		id = res.End
	}
	if id == "" {
		id = res.Waiting
	}
	s := words[id]
	if after, ok := afterAnswer[res.End]; ok {
		s = after
	}
	switch {
	case res.Reason != "" && reasons[res.Reason] != "":
		s += " " + reasons[res.Reason]
	case res.Detail != "":
		s += " " + res.Detail
	}
	if ca := routineCASentence(res, name); ca != "" {
		s += " " + ca
	}
	return s
}

// routineCASentence says which CA signs once a --ca run's publish is stored: name with its key in place of the CA of
// ca_moves_from, or at apply-refused nothing until name applies the policy. It is "" for every other run.
func routineCASentence(res publish.JoinResult, name string) string {
	landed := res.End == publish.JoinEndJoined || res.End == publish.JoinEndApplyRefused || res.Waiting == publish.JoinWaitReport
	if res.Gets == nil || !res.Gets.RoutineCA || !landed || res.Offer == nil || !res.Offer.Offer.CA.Held() {
		return ""
	}
	from := res.Gets.CAMovesFrom
	if res.End == publish.JoinEndApplyRefused {
		s := fmt.Sprintf("%s is your routine CA, but it refused the policy, so nothing signs your agents' certificates until it applies it. If you remove %[1]s, choose another server to sign them.", name)
		switch from {
		case "":
		case publish.HostedCA:
			s += " Tilism Access's hosted CA doesn't come back by itself."
		default:
			s += fmt.Sprintf(" %s can sign them again if you make it your routine CA.", from)
		}
		return s
	}
	s := fmt.Sprintf("%s is your routine CA, so it signs your agents' everyday certificates. Its key is %s.", name, ssh.FingerprintSHA256(res.Offer.Offer.CA.Pub))
	switch from {
	case "":
	case publish.HostedCA:
		s += fmt.Sprintf(" Your routine CA moves from Tilism Access's hosted CA to %s, which then signs your agents' certificates in its place.", name)
	default:
		s += fmt.Sprintf(" Your routine CA moves from %s to %s.", from, name)
	}
	return s
}
