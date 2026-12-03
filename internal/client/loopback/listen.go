// Package loopback is the device's side of a loopback redirect: 1 HTTP listener on 127.0.0.1 that reads only its
// route's requests, and [Hold], the 1 rule for the request a run acts on, its repeats and a second request. It imports
// only the standard library and pkg/readauth, so that any client package can use it without an import cycle.
package loopback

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

// Neither page holds the state, a challenge, a code or an identity. EndedPage answers with 400 every request after a run
// has ended, and OtherPage every request that the route does not read.
const (
	EndedPage = "The sign-in ended. Tilism Access, where you started it, says why.\n"
	OtherPage = "This address takes only the sign-in that Tilism Access started.\n"
)

// readHeaderTimeout bounds how long a connection may take to send its request line and headers, so that a connection
// that sends nothing holds no handler.
const readHeaderTimeout = 10 * time.Second

// Fields is what a route read from a request's query: Value is the challenge or code, Refused the console's refused
// redirect, and Provider and Identity the hand-off's.
type Fields struct {
	Value    string
	Provider string
	Identity string
	Refused  bool
}

// Route is the 1 form of request that a listener hands to its run: a GET of Path whose query Read takes. Read answers
// false for every query that is not exactly the route's, and the listener then answers 400.
type Route struct {
	Path string
	Read func(query string) (Fields, bool)
}

type Answer struct {
	status   int
	location string
	page     string
}

var Ended = Answer{status: http.StatusBadRequest, page: EndedPage}

func Redirect(location string) Answer { return Answer{status: http.StatusSeeOther, location: location} }

func Page(status int, body string) Answer { return Answer{status: status, page: body} }

// Request is a request that the route read. The run answers it once with [Request.Answer], and the answer never waits.
type Request struct {
	fields Fields
	reply  chan Answer
}

func (r *Request) Fields() Fields { return r.fields }

func (r *Request) Answer(a Answer) { r.reply <- a }

// Repeats reports whether r is a repeat of first, which a browser sends when it fetches 1 navigation twice, as a preload
// and then the load. Every request has the run's state and a route reads each field in 1 spelling, so the same fields are
// the same challenge, refusal or code.
func (r *Request) Repeats(first *Request) bool { return r.fields == first.fields }

// Listener is the loopback HTTP listener of 1 run. It hands each request that its route reads to [Listener.Requests] in
// order, and answers every other request with 400 and [OtherPage].
type Listener struct {
	route    Route
	requests chan *Request
	closed   chan struct{}
	server   *http.Server
	port     int
}

// Listen starts a listener for route on 127.0.0.1 alone, on a port that the system gives. The caller ends it with
// [Listener.Close].
func Listen(ctx context.Context, route Route) (*Listener, error) {
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("loopback: listening on 127.0.0.1: %w", err)
	}
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		_ = l.Close()
		return nil, errors.New("loopback: the listener has no TCP port")
	}
	ln := &Listener{route: route, requests: make(chan *Request), closed: make(chan struct{}), port: addr.Port}
	ln.server = &http.Server{Handler: ln, ReadHeaderTimeout: readHeaderTimeout}
	go func() { _ = ln.server.Serve(l) }()
	return ln, nil
}

func (l *Listener) Port() int { return l.port }

func (l *Listener) Requests() <-chan *Request { return l.requests }

// Close ends the listener: every waiting and later request gets [Ended], and the server stops once those answers are
// written, or after a second.
func (l *Listener) Close() {
	close(l.closed)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if l.server.Shutdown(ctx) != nil {
		_ = l.server.Close()
	}
}

// ServeHTTP hands a request that [Listener.match] takes to the run and answers it with the run's reply. Every other
// request gets 400 and never reaches the run.
func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	req, ok := l.match(r)
	if !ok {
		write(w, Page(http.StatusBadRequest, OtherPage))
		return
	}
	select {
	case l.requests <- req:
	case <-l.closed:
		write(w, Ended)
		return
	}
	if a, ok := answerOf(req, l.closed, r.Context().Done()); ok {
		write(w, a)
	}
}

// answerOf waits for the answer of req: the run's answer, [Ended] once the listener closed with req unanswered, and
// false once the browser went away. An answer and the close can both be ready, and the answer wins, so a browser whose
// sign-in finished is told so.
func answerOf(req *Request, closed, gone <-chan struct{}) (Answer, bool) {
	select {
	case a := <-req.reply:
		return a, true
	case <-gone:
		return Answer{}, false
	case <-closed:
	}
	select {
	case a := <-req.reply:
		return a, true
	default:
		return Ended, true
	}
}

// match accepts only a GET whose target, as it was sent, is the route's path, "?", and a query that the route reads.
func (l *Listener) match(r *http.Request) (*Request, bool) {
	path, query, ok := strings.Cut(r.RequestURI, "?")
	if r.Method != http.MethodGet || !ok || path != l.route.Path {
		return nil, false
	}
	f, ok := l.route.Read(query)
	if !ok {
		return nil, false
	}
	return &Request{fields: f, reply: make(chan Answer, 1)}, true
}

// sameState reports whether got is the run's state, in a time that does not depend on where they differ.
func sameState(got, state string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(state)) == 1
}

// write writes a to w, with the headers that keep the answer out of every cache and its address out of every Referer.
func write(w http.ResponseWriter, a Answer) {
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
