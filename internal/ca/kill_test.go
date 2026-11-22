package ca

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	cav1 "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

const (
	childDirEnv     = "TLMACCESS_CA_TEST_CHILD_DIR"
	childScratchEnv = "TLMACCESS_CA_TEST_CHILD_SCRATCH"
	jobsName        = "jobs.json"
)

type signedAsk struct{ Payload, Sig []byte }

func TestMain(m *testing.M) {
	if dir := os.Getenv(childDirEnv); dir != "" {
		if err := child(dir, os.Getenv(childScratchEnv)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func child(dir, scratch string) error {
	ctx := context.Background()
	v, err := openVerifier(ctx, scratch)
	if err != nil {
		return err
	}
	head, err := parseHead(ctx, v, headDoc())
	if err != nil {
		return err
	}
	spends, err := OpenSpends(ctx, filepath.Join(dir, "spends"), epoch, quiet)
	if err != nil {
		return err
	}
	var signed atomic.Int32
	j, err := newJudge(head, v, spends, false, &signed)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(dir, jobsName)) //nolint:gosec // G304: the test's own temporary directory
	if err != nil {
		return err
	}
	var jobs []signedAsk
	if err := json.Unmarshal(raw, &jobs); err != nil {
		return err
	}
	for _, ask := range jobs {
		r, err := j.Judge(ctx, &cav1.AskJob{Agent: "agent-m", Ask: &commonv1.Signed{Payload: ask.Payload, Sig: ask.Sig}}, epoch)
		if err != nil {
			return err
		}
		fmt.Printf("%v %v %d %s\n", r.Outcome, r.Refusal, signed.Load(), certTag(r.Cert))
	}
	_, err = io.Copy(io.Discard, os.Stdin)
	return err
}

func certTag(cert []byte) string {
	if len(cert) == 0 {
		return "none"
	}
	sum := sha256.Sum256(cert)
	return fmt.Sprintf("%x", sum[:8])
}

func runChild(t *testing.T, dir, scratch string, jobs ...*cav1.AskJob) []string {
	t.Helper()
	asks := make([]signedAsk, len(jobs))
	for i, job := range jobs {
		asks[i] = signedAsk{job.GetAsk().GetPayload(), job.GetAsk().GetSig()}
	}
	raw, err := json.Marshal(asks)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, jobsName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^$") //nolint:gosec // G204: the test binary itself
	cmd.Env = append(os.Environ(), childDirEnv+"="+dir, childScratchEnv+"="+scratch, "GORACE=atexit_sleep_ms=0")
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = stdin.Close()
	}()
	lines := make(chan []string, 1)
	go func() {
		var got []string
		for s := bufio.NewScanner(stdout); len(got) < len(jobs) && s.Scan(); {
			got = append(got, s.Text())
		}
		lines <- got
	}()
	select {
	case got := <-lines:
		if len(got) != len(jobs) {
			t.Fatalf("the CA printed %d lines and stopped; want %d", len(got), len(jobs))
		}
		return got
	case <-time.After(time.Minute):
		t.Fatal("the CA printed nothing for a minute")
	}
	return nil
}
