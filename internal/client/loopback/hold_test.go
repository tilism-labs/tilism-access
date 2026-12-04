package loopback

import "testing"

func TestAWorkThatReturnedWinsOverASecondRequestOrTheEndThatIsReadyBesideIt(t *testing.T) {
	recorded := Page(200, "You can close this tab.\n")
	ended := make(chan struct{})
	close(ended)
	for range 64 {
		done := make(chan result, 1)
		done <- result{a: recorded}
		requests := make(chan *Request, 1)
		requests <- &Request{reply: make(chan Answer, 1)}
		if r, returned, _ := next(done, requests, ended); !returned || r.a != recorded {
			t.Fatalf("next = %+v, %v, want the work's result %+v, true", r, returned, recorded)
		}
	}
}
