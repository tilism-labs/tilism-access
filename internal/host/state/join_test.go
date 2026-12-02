package state

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

func (e *env) pendingJoin() PendingJoin {
	e.t.Helper()
	coord, err := svc.New("https://coordinator.example.com", "sha256:"+strings.Repeat("0a", 32), "", "")
	e.must(err)
	anchor := hostanchor.Anchor{Tenant: testTenant, Server: "s1", AdminKeys: []ssh.PublicKey{e.a.pub(), e.b.pub()}, Threshold: 1, Version: 4,
		Coordinator: coord}
	policy := policydoc.Anchor{Keys: []string{e.a.line, e.b.line}, Threshold: 1, Version: 3, Hash: "sha256:" + strings.Repeat("a", 64)}
	return PendingJoin{Anchor: anchor, Policy: policy, Expires: time.Unix(nowUnix, 0).Add(7 * 24 * time.Hour)}
}

func TestAPendingJoinReadsBackAsItWasWritten(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	want := e.pendingJoin()
	e.must(e.store.SetPendingJoin(ctx, want))
	got, ok, err := e.open().PendingJoin(ctx)
	if err != nil || !ok || got.Anchor.Server != want.Anchor.Server || !got.Expires.Equal(want.Expires) || got.Anchor.Tenant != want.Anchor.Tenant ||
		got.Anchor.Coordinator.URL() != want.Anchor.Coordinator.URL() || got.Policy.Hash != want.Policy.Hash || len(got.Anchor.AdminKeys) != 2 {
		t.Fatalf("PendingJoin = %+v, ok %v, %v; want %+v", got, ok, err, want)
	}
	e.must(e.store.DropPendingJoin(ctx))
	if _, ok, err := e.open().PendingJoin(ctx); err != nil || ok {
		t.Errorf("PendingJoin after the drop = ok %v, %v; want false and no error", ok, err)
	}
}
