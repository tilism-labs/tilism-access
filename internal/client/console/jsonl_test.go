package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const heading = "`tilism console [--path PATH] --json`"

var epoch = time.Unix(1_800_000_000, 0)

type pipe struct {
	w       *io.PipeWriter
	answers *Answers
	ctx     context.Context
}

func newPipe(t *testing.T) *pipe {
	t.Helper()
	r, w := io.Pipe()
	ctx, answers, cancel := StreamAnswers(t.Context(), r)
	t.Cleanup(func() {
		cancel()
		_ = w.Close()
	})
	return &pipe{w: w, answers: answers, ctx: ctx}
}

func (p *pipe) answer(lines ...string) {
	go func() {
		for _, l := range lines {
			if _, err := io.WriteString(p.w, l+"\n"); err != nil {
				return
			}
		}
	}()
}

func TestTheJSONLinesAreJSONMdsExamples(t *testing.T) {
	p := newPipe(t)
	var out bytes.Buffer
	l := NewLines(p.answers, &out, func() time.Time { return epoch })
	ex := Purpose{Site: site, Tenant: "t-4k2", Service: "https://coord.example.com", Path: "/", Life: 300 * time.Second}
	p.answer("yes", right)
	if yes, err := l.NewConsole(p.ctx, "", site); !yes || err != nil {
		t.Fatalf("NewConsole = %v, %v, want a yes", yes, err)
	}
	if _, err := l.Code(p.ctx, CodeAsk{Again: AskFirst, TriesLeft: 3, Purpose: ex, Until: epoch.Add(287 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	l.Signed(ex, epoch)
	if err := l.End(Result{Site: site, Path: "/"}, nil); err != nil {
		t.Fatal(err)
	}
	if want := strings.Join(jsondoctest.Examples(t, heading), ""); out.String() != want {
		t.Errorf("printed\n%s\nwant JSON.md's examples\n%s", out.String(), want)
	}
}

func TestAGoodRunPrintsItsStagesInJSONMdsOrder(t *testing.T) {
	p := newPipe(t)
	var out syncBuffer
	f := &fakes{heads: []policydoc.Doc{doc(site)}, token: token, urls: make(chan string, 1)}
	flow := f.flow(waitLong)
	l := NewLines(p.answers, &out, time.Now)
	flow.Prompt = l
	ctx, cancel := context.WithCancel(p.ctx)
	defer cancel()
	done := make(chan outcome, 1)
	go func() {
		res, err := flow.Run(ctx, "/servers")
		done <- outcome{res, err}
	}()
	p.answer("yes", typo, wrong, right)
	url := <-f.urls
	m := opened.FindStringSubmatch(url)
	port, _ := strconv.Atoi(m[1])
	if got := send(t, port, http.MethodGet, actChal, m[2]); got.status != http.StatusSeeOther {
		t.Fatalf("the browser got %d, want 303", got.status)
	}
	cancel()
	o := <-done
	if err := l.End(o.res, o.err); err != nil {
		t.Fatal(err)
	}
	var stages []string
	for i, line := range strings.SplitAfter(out.String(), "\n") {
		if line == "" {
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(line), &doc); err != nil || doc["v"] != 1.0 {
			t.Fatalf("line %d %q is not a version 1 document: %v", i+1, line, err)
		}
		stages = append(stages, fmt.Sprintf("%v %v %v", doc["stage"], doc["last"], doc["tries_left"]))
	}
	want := []string{"new-origin <nil> <nil>", "code <nil> 3", "code unreadable 3", "code wrong 2", "signed <nil> <nil>", "done <nil> <nil>"}
	if strings.Join(stages, "|") != strings.Join(want, "|") {
		t.Errorf("printed the stages %q, want %q", stages, want)
	}
}

func TestEachEndIsItsStopID(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{nil, `{"v":1,"stage":"done","origin":"` + site + `","path":"/servers","another_browser":true}`},
		{ErrRefused, stopOf("refused")},
		{ErrTwoBrowsers, stopOf("two-browsers")},
		{ErrCodesDiffer, stopOf("codes-mismatch")},
		{ErrMoved, stopOf("console-moved")},
		{ErrDeclined, stopOf("declined")},
		{fmt.Errorf("signing: %w", signer.ErrDeclined), stopOf("declined")},
		{ErrTimeout, stopOf("timeout")},
		{ErrCancelled, stopOf("cancelled")},
		{ErrNoConsole, stopOf("other")},
		{errSign, stopOf("other")},
	}
	for _, tt := range tests {
		var out bytes.Buffer
		l := NewLines(nil, &out, time.Now)
		if err := l.End(Result{Site: site, Path: "/servers", AnotherBrowser: true}, tt.err); err != nil {
			t.Fatal(err)
		}
		if out.String() != tt.want+"\n" {
			t.Errorf("%v: printed %q, want %q", tt.err, out.String(), tt.want)
		}
	}
}

func TestAStopBeforeTheHeadIsReadHasANullOrigin(t *testing.T) {
	var out bytes.Buffer
	if err := NewLines(nil, &out, time.Now).End(Result{Path: "/"}, ErrNoConsole); err != nil {
		t.Fatal(err)
	}
	want := `{"v":1,"stage":"stop","stop":"other","origin":null,"path":"/"}` + "\n"
	if out.String() != want {
		t.Errorf("printed %q, want %q", out.String(), want)
	}
}

func stopOf(id string) string {
	return `{"v":1,"stage":"stop","stop":"` + id + `","origin":"` + site + `","path":"/servers"}`
}

func TestUnreadableEntriesEndTheRunWithinItsBounds(t *testing.T) {
	var out bytes.Buffer
	answers := &Answers{lines: make(chan []byte, 1)}
	l := NewLines(answers, &out, time.Now)
	long := Purpose{Site: "https://" + strings.Repeat("c", 200) + ".example", Tenant: tenant, Service: coordinator, Path: "/" + strings.Repeat("p", 127), Life: time.Minute}
	var err error
	for asked := 0; err == nil; asked++ {
		if asked > maxOutput {
			t.Fatal("the questions never stopped")
		}
		answers.lines <- []byte(typo)
		_, err = l.Code(t.Context(), CodeAsk{Again: AskAfterTypo, TriesLeft: 3, Purpose: long})
	}
	if !errors.Is(err, errOutputFull) {
		t.Fatalf("the questions ended with %v, want errOutputFull", err)
	}
	if err := l.End(Result{Site: long.Site, Path: long.Path}, err); err != nil {
		t.Fatalf("the final line was not written: %v", err)
	}
	lines := strings.SplitAfter(out.String(), "\n")
	last := lines[len(lines)-2]
	if out.Len() > maxOutput || !strings.Contains(last, `"stop":"other"`) {
		t.Errorf("the run printed %d bytes and ended with %q, want at most %d and a stop", out.Len(), last, maxOutput)
	}
	for _, line := range lines {
		if len(line) > maxLine {
			t.Errorf("a line is %d bytes, over %d", len(line), maxLine)
		}
	}
}

func TestNewOriginIsAYesOnlyForYes(t *testing.T) {
	tests := []struct {
		name    string
		answer  string
		want    bool
		wantErr error
	}{
		{"yes", "yes", true, nil},
		{"no", "no", false, nil},
		{"another spelling of yes", "YES", false, nil},
		{"y", "y", false, nil},
		{"a closed stdin", "", false, ErrCancelled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPipe(t)
			if tt.answer == "" {
				_ = p.w.Close()
			} else {
				p.answer(tt.answer)
			}
			got, err := NewLines(p.answers, io.Discard, time.Now).NewConsole(t.Context(), site, otherSite)
			if got != tt.want || !errors.Is(err, tt.wantErr) {
				t.Errorf("NewConsole = %v, %v, want %v, %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestAClosedStdinCancelsBeforeTheTokenAndEndsTheWaitAfterIt(t *testing.T) {
	tests := []struct {
		name      string
		afterSign bool
		wantLast  string
	}{
		{"before the touch", false, `"stage":"stop","stop":"cancelled"`},
		{"after signed", true, `"stage":"done"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPipe(t)
			var out syncBuffer
			f := &fakes{heads: []policydoc.Doc{doc(site)}, pinned: site, token: token, urls: make(chan string, 1)}
			flow := f.flow(waitLong)
			l := NewLines(p.answers, &out, time.Now)
			flow.Prompt = l
			done := make(chan outcome, 1)
			go func() {
				res, err := flow.Run(p.ctx, "/")
				done <- outcome{res, err}
			}()
			m := opened.FindStringSubmatch(<-f.urls)
			port, _ := strconv.Atoi(m[1])
			acted := make(chan reply, 1)
			go func() { acted <- send(t, port, http.MethodGet, actChal, m[2]) }()
			wantStatus, closeAt := http.StatusBadRequest, `"stage":"code"`
			if tt.afterSign {
				wantStatus, closeAt = http.StatusSeeOther, `"stage":"signed"`
				p.answer(right)
			}
			waitFor(t, &out, closeAt)
			_ = p.w.Close()
			if got := <-acted; got.status != wantStatus {
				t.Errorf("the browser got %d, want %d", got.status, wantStatus)
			}
			o := <-done
			if err := l.End(o.res, o.err); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(lastLine(out.String()), tt.wantLast) {
				t.Errorf("the run ended with %q, want %s", lastLine(out.String()), tt.wantLast)
			}
			if signs := b2i(tt.afterSign); len(f.signs) != signs {
				t.Errorf("signed %d times, want %d", len(f.signs), signs)
			}
		})
	}
}

func waitFor(t *testing.T, out *syncBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(patience)
	for !strings.Contains(out.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("the run never printed %s, only %q", want, out.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	return lines[len(lines)-1]
}
