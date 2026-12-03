package coordinator

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
)

const (
	// LimitWait is how long a client waits after the service refuses a head with resource_exhausted: the window of the limit on a head that
	// no recovery key signed. A client does not read a time out of the refusal.
	LimitWait = 60 * time.Second
	// LimitRetries is how many times a publish sends the same bytes again after a refusal by the limit, so that a broken service,
	// or a limit that a thief keeps spending, never holds the owner's command for good.
	LimitRetries = 2

	policyLimitLine = "The coordination service takes 10 new policies at once and then 1 a minute until a recovery key signs one, so this sends again in %d s.\n"
	grantsLimitLine = "The coordination service takes 10 new sets of access rules for each server at once and then 1 a minute until a recovery key signs one, so this sends again in %d s.\n"
)

// Waiter is how [PublishPolicy] and [PublishGrants] wait out the service's limit on new heads. The zero value waits on a real
// timer and says nothing.
type Waiter struct {
	// Sleep waits for d and returns early with ctx's error when ctx ends. A test sets it so that no test sleeps.
	Sleep func(ctx context.Context, d time.Duration) error
	// Out is where the notice of a wait goes. A call into the app gives its own stream, so the notice never reaches the
	// process's stderr.
	Out io.Writer
}

func (w Waiter) wait(ctx context.Context, line string) error {
	if w.Out != nil {
		_, _ = fmt.Fprintf(w.Out, line, int(LimitWait/time.Second))
	}
	if w.Sleep != nil {
		return w.Sleep(ctx, LimitWait)
	}
	t := time.NewTimer(LimitWait)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// resendAfterLimit calls send, and calls it again after [LimitWait] when the service answers resource_exhausted to a request within the
// procedure's cap, up to [LimitRetries] times. The request is the same bytes each time and is never built again, because the service never
// limits a retry of bytes it holds. A request over the cap, or a procedure whose cap cannot be read, is not sent again.
func resendAfterLimit[R any](ctx context.Context, w Waiter, line, procedure string, req proto.Message, send func() (*R, error)) (*R, error) {
	for retry := 0; ; retry++ {
		resp, err := send()
		if connect.CodeOf(err) != connect.CodeResourceExhausted || retry == LimitRetries {
			return resp, err
		}
		within, capErr := withinCap(ctx, procedure, req)
		if capErr != nil {
			return nil, fmt.Errorf("%s was refused and is not sent again, because its size cap could not be read: %w (the service said: %w)", procedure, capErr, err)
		}
		if !within {
			return resp, err
		}
		if waitErr := w.wait(ctx, line); waitErr != nil {
			return nil, fmt.Errorf("%w (stopped waiting to send again: %w)", err, waitErr)
		}
	}
}

// withinCap reports whether req, encoded as the client sends it, is within the request cap of the OwnerService procedure. It
// tells the limit on new heads from the limit on request size, which answer with the same code.
func withinCap(ctx context.Context, procedure string, req proto.Message) (bool, error) {
	limit, err := requestCap(procedure)
	if err != nil {
		return false, err
	}
	var body bytes.Buffer
	if err := wire.Codec().MarshalWrite(ctx, &body, req); err != nil {
		return false, err
	}
	return body.Len() <= limit, nil
}

// requestCap is the largest request that the OwnerService procedure takes, in bytes of its JSON encoding. procedure is one of the
// generated names, such as ownerv1connect.OwnerServicePublishPolicyProcedure, and a made-up name fails here with the name.
func requestCap(procedure string) (int, error) {
	method := procedure[strings.LastIndex(procedure, "/")+1:]
	m := ownerv1.File_tilism_access_owner_v1_owner_proto.Services().ByName("OwnerService").Methods().ByName(protoreflect.Name(method))
	req, _, err := wire.Caps(connect.Spec{Procedure: procedure, Schema: m})
	return req, err
}
