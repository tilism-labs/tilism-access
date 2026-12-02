package publish

import (
	"cmp"
	"io"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const routineOnWeb1 = "{who: bot, as: deploy, on: web1}"

func TestARoutineGrantOnAnAccountTheServersOwnIsRefusedOrWarnedOf(t *testing.T) {
	t.Parallel()
	capped := func(r *hostreport.AppliedReport) { r.Caps = bundle.NewList(hostreport.CapServerAccounts) }
	lists := func(r *hostreport.AppliedReport) {
		capped(r)
		r.ServerAccounts = bundle.NewList("deploy", "ubuntu")
	}
	web1 := func(change func(*hostreport.AppliedReport)) func(t *testing.T, w *world) {
		return reportOf("web1", change)
	}
	bothList := func(t *testing.T, w *world) {
		reportOf("web1", lists)(t, w)
		reportOf("web2", lists)(t, w)
	}
	tests := []struct {
		name    string
		report  func(t *testing.T, w *world)
		grant   string
		held    string
		servers string
		refused bool
		warning string
		quiet   bool
	}{
		{name: "an account that the one covered server lists", report: web1(lists), refused: true},
		{name: "an account that the server listed in a report that is older than the chain takes", report: web1(func(r *hostreport.AppliedReport) {
			lists(r)
			r.TS -= 600
		}), refused: true},
		{name: "an account on a server whose chain this device can't follow", report: func(t *testing.T, w *world) {
			w.serveReissued(t, nil, func(g *bundle.Grants) { g.RoutineSyncHours = 12 })
			web1(lists)(t, w)
		}, refused: true},
		{name: "an account on a server that has no document yet", report: func(t *testing.T, w *world) {
			w.phonePublishes(t, func(d *policydoc.Doc) {
				d.Hosts = entries(t, policydoc.Entry[policydoc.Host]{Name: "web1"}, policydoc.Entry[policydoc.Host]{Name: "web2"}, policydoc.Entry[policydoc.Host]{Name: "web3"})
			})
			w.co.reports = map[string]func(*hostreport.AppliedReport){"web3": lists}
		}, grant: "{who: bot, as: deploy, on: web3}", servers: threeServers, refused: true},
		{name: "an account that only 1 of the covered servers lists", report: func(t *testing.T, w *world) {
			reportOf("web1", lists)(t, w)
			reportOf("web2", func(r *hostreport.AppliedReport) { capped(r); r.ServerAccounts = bundle.NewList("ubuntu") })(t, w)
		}, grant: "{who: bot, as: deploy, on: \"*\"}", warning: "own account on web1, so it renders nothing"},
		{name: "an account that the head's grant already has", report: web1(lists), held: routineOnWeb1, warning: "own account on web1, so it renders nothing"},
		{name: "a grant on every server where the head's grant is on 1", report: bothList, grant: "{who: bot, as: deploy, on: \"*\"}", held: routineOnWeb1, refused: true},
		{name: "a routine grant where the head's grant is an approval grant", report: web1(lists), held: "{who: bot, as: deploy, on: web1, approval: required, max: 1h}", refused: true},
		{name: "a server with no verified report", report: func(_ *testing.T, w *world) { w.co.reports = map[string]func(*hostreport.AppliedReport){"web1": nil} }, warning: "no applied-state report"},
		{name: "a report without the cap", report: web1(nil), warning: "does not list the server's own accounts"},
		{name: "a report without the cap, in a form whose standard output is discarded", report: web1(nil), warning: "does not list the server's own accounts", quiet: true},
		{name: "a cut list that lists the account", report: web1(func(r *hostreport.AppliedReport) {
			lists(r)
			r.ServerAccountsCut = true
		}), refused: true},
		{name: "a cut list that holds the account in neither list", report: web1(func(r *hostreport.AppliedReport) {
			capped(r)
			r.ServerAccounts, r.ServerAccountsCut = bundle.NewList("ubuntu"), true
		}), warning: "may leave some of the server's own accounts out"},
		{name: "a cut list whose routine accounts hold the account", report: web1(func(r *hostreport.AppliedReport) {
			capped(r)
			r.ServerAccounts, r.ServerAccountsCut, r.RoutineAccounts = bundle.NewList("ubuntu"), true, bundle.NewList("deploy")
		})},
		{name: "an uncut list that lacks the account", report: web1(func(r *hostreport.AppliedReport) {
			capped(r)
			r.ServerAccounts = bundle.NewList("ubuntu")
		})},
		{name: "an owner grant of the listed account", report: web1(lists), grant: "{who: owner, as: deploy, on: web1}"},
		{name: "a grant on the server that does not list the account", report: web1(lists), grant: "{who: bot, as: deploy, on: web2}", warning: "own account on web2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			grant, servers, agents := cmp.Or(tc.grant, routineOnWeb1), cmp.Or(tc.servers, serversChanged), withAnAgent(t)
			file := servers + agents + "grants:\n  - " + grant + "\n"
			w := newAgentWorld(t).world
			if tc.held != "" {
				if _, err := w.publishFile(t, servers+agents+"grants:\n  - "+tc.held+"\n"); err != nil {
					t.Fatalf("the publish that the head's grant comes from: %v. It said %q", err, w.out.String())
				}
				file = servers + moreRoles + agents + "grants:\n  - " + grant + "\n"
			}
			tc.report(t, w)
			documents, requests := len(w.co.grants), len(w.co.requests)
			w.out.Reset()
			var err error
			if tc.quiet {
				w.writePolicy(t, file)
				w.admin.In = strings.NewReader("y\n")
				p := w.publisher()
				p.Admin.Out = io.Discard
				_, err = p.PublishWithHashes(t.Context())
			} else {
				_, err = w.publishFile(t, file)
			}
			said := w.out.String()
			if tc.refused {
				for _, want := range []string{"nothing was signed", strings.ReplaceAll(grant, `"`, ""), "deploy", "(report ts ", "server's own account"} {
					if err == nil || !strings.Contains(err.Error(), want) {
						t.Errorf("the publish ended with %v, want a refusal that says %q", err, want)
					}
				}
				if len(w.co.grants) != documents || len(w.co.requests) != requests || strings.Contains(said, "Warning:") {
					t.Errorf("the refused publish sent %d documents and %d policies and said %q, want nothing sent and no warning", len(w.co.grants)-documents, len(w.co.requests)-requests, said)
				}
				return
			}
			if err != nil || len(w.co.grants) == documents {
				t.Fatalf("the publish ended with %v after sending %d documents, want it to go on and send them. It said %q", err, len(w.co.grants)-documents, said)
			}
			warned := warningsOf(said, grant)
			if (tc.warning == "") != (len(warned) == 0) || len(warned) > 1 || (len(warned) == 1 && !strings.Contains(warned[0], tc.warning)) {
				t.Errorf("the owner was warned %q, want 1 warning that says %q, or none when that is empty", warned, tc.warning)
			}
		})
	}
}

func warningsOf(said, grant string) []string {
	var warned []string
	for line := range strings.Lines(said) {
		if strings.HasPrefix(line, "Warning: the grant "+strings.ReplaceAll(grant, `"`, "")) {
			warned = append(warned, line)
		}
	}
	return warned
}

func reportOf(server string, change func(*hostreport.AppliedReport)) func(t *testing.T, w *world) {
	return func(t *testing.T, w *world) { w.co.hostRuns(t, server, len(w.co.chains[server])-1, change) }
}
