//go:build unix

package syncd

import (
	"fmt"
	"net/http"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1/hostsyncv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
	"github.com/tilism-labs/tilism-access/pkg/svc/dial"
)

// tenantHeader is the request header that chooses the tenant of a host-service call.
const tenantHeader = "Tlmaccess-Tenant"

type conn struct {
	cfg  spool.SyncConfig
	http *http.Client
	api  hostsyncv1connect.HostSyncServiceClient
	// aud is the audience that Fetch names, so that a coordinator at 1 URL with 2 pins signs the proof for the pin that
	// this host was configured with.
	aud string
}

// client returns the client for etc/sync.json, made again only when the config changed, pinned TLS to the configured
// coordinator with sync's key as its client certificate. A tenant that is not a UUID is refused as
// [spool.ErrSyncConfig].
func (s *syncd) client() (hostsyncv1connect.HostSyncServiceClient, error) {
	cfg, err := s.side.SyncConfig()
	if err != nil {
		return nil, err
	}
	if s.conn != nil && s.conn.cfg == cfg {
		return s.conn.api, nil
	}
	if !readauth.ValidTenant(cfg.Tenant) {
		return nil, fmt.Errorf("spool: %s: %w: tenant %s is not a lower-case UUID", spool.SyncConfigName, spool.ErrSyncConfig, canon.Quote([]byte(cfg.Tenant)))
	}
	coord, err := svc.New(cfg.CoordinatorURL, cfg.CoordinatorPin, cfg.CoordinatorCA, "")
	if err != nil {
		return nil, err
	}
	aud, err := readauth.Audience(cfg.Tenant, coord)
	if err != nil {
		return nil, err
	}
	hc, err := dial.Client(coord, dial.WithClientKey(s.key))
	if err != nil {
		return nil, err
	}
	s.dropConn()
	api := hostsyncv1connect.NewHostSyncServiceClient(wire.NewClient(tenantClient{next: hc, tenant: cfg.Tenant}, coord.URL()))
	s.conn = &conn{cfg: cfg, http: hc, api: api, aud: aud}
	s.posted, s.accepted = [32]byte{}, ""
	s.noDelegationSeen = false
	s.Log.Info("coordinator", "url", coord.URL(), "server", cfg.Server, "tenant", cfg.Tenant)
	return s.conn.api, nil
}

func (s *syncd) dropConn() {
	if s.conn != nil {
		s.conn.http.CloseIdleConnections()
	}
}

type tenantClient struct {
	next   *http.Client
	tenant string
}

func (c tenantClient) Do(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set(tenantHeader, c.tenant)
	return c.next.Do(req) //nolint:gosec // G704: next is dial.Client's, which sends to the pinned coordinator only and refuses any other origin
}
