package cahosted

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/ca"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	cav1 "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// manageEvery is the wait between 2 looks of the host at which tenants hold a key, which is also how often it destroys the
// pending keys that have lived their [PendingLife].
const manageEvery = 5 * time.Second

// Host runs the hosted CA: the relay of the vendor tenant, which answers bind jobs, and 1 relay for each tenant that holds a
// current or a pending key. All of them call the coordinator as the vendor relay key.
type Host struct {
	Store    *Store
	Service  *svc.Service
	Relay    ssh.Signer
	Verifier sigdoc.Verifier
	Now      func() time.Time
	Log      *slog.Logger
	Obs      Observer
	// Every is the wait between looks at the store, [manageEvery] when zero.
	Every time.Duration
}

// Run serves until ctx ends, which returns nil, or until the vendor tenant's relay fails, which returns that error. A
// tenant's relay that fails is logged and made again at the next look.
func (h *Host) Run(ctx context.Context) error {
	obs := obsOr(h.Obs)
	remote, err := ca.DialRemote(h.Service, cav1.VendorTenant, h.Relay, h.Now)
	if err != nil {
		return err
	}
	bind, err := ca.NewBindRelay(ca.BindConfig{
		Remote: remote.WithObserver(obs), Binder: NewBinder(h.Store, h.Relay, obs), Now: h.Now, Log: h.Log, Observer: obs,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	var bindErr error
	wg.Go(func() {
		defer cancel()
		bindErr = bind.Run(ctx)
	})
	h.manage(ctx)
	cancel()
	wg.Wait()
	return bindErr
}

func (h *Host) manage(ctx context.Context) {
	every := h.Every
	if every == 0 {
		every = manageEvery
	}
	running := map[string]*tenantRelay{}
	defer func() {
		for _, r := range running {
			r.stop()
		}
	}()
	for {
		h.look(ctx, running)
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

func (h *Host) look(ctx context.Context, running map[string]*tenantRelay) {
	if n := h.Store.Sweep(h.Now()); n > 0 {
		obsOr(h.Obs).Expired(n)
	}
	for tenant, r := range running {
		if r.ended() {
			delete(running, tenant)
		}
	}
	held := h.Store.Tenants()
	want := make(map[string]bool, len(held))
	for _, tenant := range held {
		want[tenant] = true
		if running[tenant] != nil {
			continue
		}
		r, err := h.start(ctx, tenant)
		if err != nil {
			h.Log.Error("a tenant's relay is not started", slog.String("tenant", tenant), slog.String("error", err.Error()))
			continue
		}
		running[tenant] = r
	}
	for tenant, r := range running {
		if !want[tenant] {
			r.stop()
			delete(running, tenant)
		}
	}
}

type tenantRelay struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func (r *tenantRelay) ended() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

func (r *tenantRelay) stop() {
	r.cancel()
	<-r.done
}

func (h *Host) start(ctx context.Context, tenant string) (*tenantRelay, error) {
	obs := obsOr(h.Obs)
	remote, err := ca.DialRemote(h.Service, tenant, h.Relay, h.Now)
	if err != nil {
		return nil, err
	}
	remote.WithObserver(obs)
	relay, err := ca.NewHostedRelay(ca.HostedConfig{
		Remote: remote, Now: h.Now, Log: h.Log.With(slog.String("tenant", tenant)), Observer: obs,
		Tenant: &tenantRun{tenant: tenant, store: h.Store, remote: remote, fetch: remote.Fetch, verifier: h.Verifier, vendor: h.Relay.PublicKey(), now: h.Now, log: h.Log, obs: obs},
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	r := &tenantRelay{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		if err := relay.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			h.Log.Error("a tenant's relay stops", slog.String("tenant", tenant), slog.String("error", fmt.Sprint(err)))
		}
	}()
	return r, nil
}
