package publish

import (
	"strconv"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/hostjoin"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
)

func TestABlockedHostsReasonReachesTheOwnerWholeAndTheRefusalSaysTheServiceStays(t *testing.T) {
	why := strings.Repeat("x", hostanchor.MaxRootLoginWhy)
	shown := strconv.Quote(why)
	_, err := rootAccountFor("web1", hostanchor.Enrolled{KRLListing: true, RootLogin: hostanchor.RootBlocked, RootLoginWhy: why}, "tilism host add web1")
	if err == nil || !strings.Contains(err.Error(), "says that "+shown+". Change that") || !strings.Contains(err.Error(), "The host service stays installed on web1, and that run uses it") {
		t.Errorf("host add's refusal is %v; want the reason %s and the service that stays", err, shown)
	}
	joined := hostjoin.Joined{Name: "web1", Offer: hostanchor.Offer{RootLogin: hostanchor.RootBlocked, RootLoginWhy: why}}
	if got, want := rootBlockedDetail(joined), "It says "+shown+". Add tlmaccess-root there"; !strings.HasPrefix(got, want) {
		t.Errorf("the join's detail is %q; want it to start with %q", got, want)
	}
}
