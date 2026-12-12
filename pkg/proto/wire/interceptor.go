package wire

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
)

type validator interface{ Validate() error }

// Server is a connect server whose first interceptor validates each request after it is decoded. It is the only
// server type [Handler] takes, so a procedure cannot be served without that interceptor.
type Server struct{ server *connect.Server }

// NewServer returns a [Server]. extra interceptors run inside the validating one, so they see only requests that
// passed.
func NewServer(extra ...connect.ServerInterceptor) *Server {
	return &Server{server: connect.NewServer(append([]connect.ServerInterceptor{validateRequests}, extra...)...)}
}

// Connect returns the underlying connect server, which generated Register functions take. Serve it only through
// [Handler].
func (s *Server) Connect() *connect.Server { return s.server }

// validateRequests refuses a request that fails Validate or whose type has none. Streaming procedures never get this far,
// because [Handler] answers only the unary content type.
func validateRequests(next connect.ServerFunc) connect.ServerFunc {
	return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
		return next(ctx, spec, validatingServerStream{ServerStream: stream})
	}
}

type validatingServerStream struct{ connect.ServerStream }

func (s validatingServerStream) Receive(msg any) error {
	if err := s.ServerStream.Receive(msg); err != nil {
		return err
	}
	v, ok := msg.(validator)
	if !ok {
		return connect.NewError(connect.CodeInternal, fmt.Sprintf("wire: request type %T has no Validate method", msg))
	}
	if err := v.Validate(); err != nil {
		return connect.NewError(connect.CodeInvalidArgument, err.Error())
	}
	return nil
}

// NewClient returns a client for baseURL over httpClient, built with [ClientOptions]. Its first interceptor refuses a
// call whose procedure has no usable caps, and a response that fails Validate or whose type has none, so a coordinator
// cannot hand back more than an answer may hold.
func NewClient(httpClient connecthttp.HTTPClient, baseURL string, extra ...connect.ClientInterceptor) *connect.Client {
	interceptors := append([]connect.ClientInterceptor{validateResponses}, extra...)
	return connect.NewClient(connecthttp.NewTransport(httpClient, baseURL, ClientOptions()...), interceptors...)
}

// Verdict is the error that the service itself answered a call with, if err holds one. Connect marks every error of a call
// remote, the client's own too, such as an answer that does not decode or a dropped connection, but those keep their local
// cause, which never crosses the wire.
func Verdict(err error) (*connect.Error, bool) {
	e, ok := errors.AsType[*connect.Error](err)
	return e, ok && e.IsRemote() && errors.Unwrap(e) == nil
}

func validateResponses(next connect.ClientFunc) connect.ClientFunc {
	return func(ctx context.Context, spec connect.Spec) (connect.ClientStream, error) {
		if _, _, err := Caps(spec); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err.Error())
		}
		stream, err := next(ctx, spec)
		if err != nil {
			return nil, err
		}
		return validatingClientStream{ClientStream: stream}, nil
	}
}

type validatingClientStream struct{ connect.ClientStream }

func (s validatingClientStream) Receive(msg any) error {
	if err := s.ClientStream.Receive(msg); err != nil {
		return err
	}
	v, ok := msg.(validator)
	if !ok {
		return connect.NewError(connect.CodeInternal, fmt.Sprintf("wire: response type %T has no Validate method", msg))
	}
	if err := v.Validate(); err != nil {
		return connect.NewError(connect.CodeInternal, "wire: invalid response: "+err.Error())
	}
	return nil
}
