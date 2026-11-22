package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/scan"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// The handlers of scan and inventory read each server over the owner's own ssh, and check every name before the first
// ssh runs.

// scanHandler writes the report in the current directory unless --out says where, and fails when no server could be
// read.
func scanHandler(ctx context.Context, c *Call) error {
	if len(c.Args) == 0 {
		return &ExitError{ExitUsage, errors.New("scan takes 1 or more hosts. Run tilism help scan for its form")}
	}
	for _, host := range c.Args {
		if !scan.ValidTarget(host) {
			return &ExitError{ExitUsage, fmt.Errorf("%s is not a host name or an ssh alias", canon.Quote([]byte(host)))}
		}
	}
	sudo, now := c.Has("sudo"), time.Now()
	if c.Has("show-commands") {
		for _, host := range c.Args {
			say(c.Stdout, "%s\n", scan.Show(ctx, os.Environ(), host, sudo))
		}
	}
	reader := scan.NewReader(os.Environ(), sudo)
	reports, anyRead := make([]scan.HostReport, 0, len(c.Args)), false
	for _, host := range c.Args {
		r := scan.Analyse(scan.Collect(ctx, reader, host, host, now), nil, now)
		reports, anyRead = append(reports, r), anyRead || r.Skipped == ""
	}
	path := "tilism-scan-" + now.Format("2006-01-02") + ".html"
	if v := c.Values("out"); len(v) == 1 {
		path = v[0]
	}
	if err := scan.WriteReport(path, reports, now); err != nil {
		return err
	}
	say(c.Stdout, "%s", scan.Summary(reports, path, now))
	if !anyRead {
		return errors.New("no server could be read")
	}
	return nil
}

// inventoryHandler is the hidden `tilism inventory NAME[=TARGET]...`, where TARGET is what ssh is given and is NAME when
// left out. Every name is checked before the first ssh runs.
func inventoryHandler(ctx context.Context, c *Call) error {
	if len(c.Args) == 0 {
		return &ExitError{ExitUsage, errors.New("inventory takes 1 or more NAME[=TARGET]. Run tilism help inventory for its form")}
	}
	type spec struct{ name, target string }
	specs := make([]spec, len(c.Args))
	for i, arg := range c.Args {
		name, target, hasTarget := strings.Cut(arg, "=")
		if !hasTarget {
			target = name
		}
		if !names.ValidHost(name) || !scan.ValidTarget(target) {
			return &ExitError{ExitUsage, fmt.Errorf("%s is not a host name, or its target is not a host name or an ssh alias", canon.Quote([]byte(arg)))}
		}
		specs[i] = spec{name, target}
	}
	dir := "inventory"
	if v := c.Values("out"); len(v) == 1 {
		dir = v[0]
	}
	reader, now := scan.NewReader(os.Environ(), c.Has("sudo")), time.Now()
	for _, s := range specs {
		h := scan.Collect(ctx, reader, s.name, s.target, now)
		if err := scan.WriteInventory(dir, h); err != nil {
			return err
		}
		if h.Skipped != "" {
			say(c.Stdout, "%s   not read: %s\n", s.name, h.Skipped)
		} else {
			say(c.Stdout, "%s   read, %d accounts\n", s.name, len(h.Accounts))
		}
	}
	return nil
}
