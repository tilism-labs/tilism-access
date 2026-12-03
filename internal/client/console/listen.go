package console

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	statePrefix = "/console?state="
	chalPrefix  = "&chal="
	refusedTail = "&error=refused"
)

// The pages that the listener answers with. Neither holds the state, the challenge or the code.
const (
	endedPage = "The sign-in ended. Tilism Access, where you started it, says why.\n"
	otherPage = "This address takes only the console's sign-in.\n"
)

// readHeaderTimeout bounds how long a connection may take to send its request line and headers, so that a connection
// that sends nothing holds no handler.
const readHeaderTimeout = 10 * time.Second

// stateRequest is answered by the flow once on reply, which holds 1, so the answer never waits.
type stateRequest struct {
	chal    [challengeSize]byte
	refused bool
	reply   chan answer
}

type answer struct {
	status   int
	location string
	page     string
}

var ended = answer{status: http.StatusBadRequest, page: endedPage}

func redirect(location string) answer { return answer{status: http.StatusSeeOther, location: location} }

func (r *stateRequest) answerWith(a answer) { r.reply <- a }

// repeats reports whether r is a repeat of first, which a browser sends when it fetches 1 navigation twice: the same query
// byte for byte. Each part of the query has 1 spelling, so the same query is the same challenge, or the same refusal.
func (r *stateRequest) repeats(first *stateRequest) bool {
	return r.refused == first.refused && r.chal == first.chal
}

// listener hands each request with its state to requests, in the order that they come, and answers every other request
// with 400 itself.
type listener struct {
	state    string
	requests chan *stateRequest
	closed   chan struct{}
	server   *http.Server
	port     int
}

// listen starts the listener on 127.0.0.1 alone, on a port that the system gives. The caller ends it with [listener.close].
func listen(ctx context.Context, state string) (*listener, error) {
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("console: listening on 127.0.0.1: %w", err)
	}
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		_ = l.Close()
		return nil, errors.New("console: the listener has no TCP port")
	}
	ln := &listener{state: state, requests: make(chan *stateRequest), closed: make(chan struct{}), port: addr.Port}
	ln.server = &http.Server{Handler: ln, ReadHeaderTimeout: readHeaderTimeout}
	go func() { _ = ln.server.Serve(l) }()
	return ln, nil
}

// close ends the listener: every request that waits for the flow and every later one gets [ended], and the server stops once
// those answers are written, or after a second.
func (l *listener) close() {
	close(l.closed)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if l.server.Shutdown(ctx) != nil {
		_ = l.server.Close()
	}
}

// ServeHTTP hands a request that [listener.match] takes to the flow and answers it with what the flow replies. Every other
// request is answered with 400 and never reaches the flow.
func (l *listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	req, ok := l.match(r)
	if !ok {
		write(w, answer{status: http.StatusBadRequest, page: otherPage})
		return
	}
	select {
	case l.requests <- req:
	case <-l.closed:
		write(w, ended)
		return
	}
	select {
	case a := <-req.reply:
		write(w, a)
	case <-l.closed:
		write(w, ended)
	case <-r.Context().Done():
	}
}

// match is the request with the state that r is: a GET of /console whose query, as sent, is exactly `state=S&chal=C` or
// `state=S&error=refused`, with S the device's state byte for byte. Any other request, another spelling of either query
// included, is false.
func (l *listener) match(r *http.Request) (*stateRequest, bool) {
	rest, ok := strings.CutPrefix(r.RequestURI, statePrefix)
	if r.Method != http.MethodGet || !ok || len(rest) < len(l.state) {
		return nil, false
	}
	state, tail := rest[:len(l.state)], rest[len(l.state):]
	if subtle.ConstantTimeCompare([]byte(state), []byte(l.state)) != 1 {
		return nil, false
	}
	req := &stateRequest{reply: make(chan answer, 1)}
	if tail == refusedTail {
		req.refused = true
		return req, true
	}
	c, ok := strings.CutPrefix(tail, chalPrefix)
	if !ok {
		return nil, false
	}
	if req.chal, ok = parseChallenge(c); !ok {
		return nil, false
	}
	return req, true
}

// write writes a to w, with the headers that keep the answer out of every cache and its address out of every Referer.
func write(w http.ResponseWriter, a answer) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	if a.location != "" {
		h.Set("Location", a.location)
		w.WriteHeader(a.status)
		return
	}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(a.status)
	_, _ = w.Write([]byte(a.page))
}
