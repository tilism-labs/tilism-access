package repocheck

import (
	"fmt"
	"testing"
)

// publishFences keep the upload of a policy in Publisher.sendPolicy, which posts the records that the pair signs again before
// the policy and turns an answer into the head or the refusal. A second caller of coordinator.PublishPolicy would send a
// policy without either.
var publishFences = fenceTable{
	"coordinator.PublishPolicy": {pkg: "github.com/tilism-labs/tilism-access/internal/client/coordinator", sites: map[string]string{
		"internal/client/publish/first.go Publisher.sendPolicy": "the 1 sender of a policy",
	}},
}

func TestOnlySendPolicyCallsPublishPolicy(t *testing.T) {
	checkFences(t, publishFences, func(u processUse, site string) string {
		return fmt.Sprintf("%s: Publisher.sendPolicy is the 1 sender of a policy, which posts the carried records before it and records the head after it, so no other code calls %s. Send through sendPolicy, or add %q to the fence's sites with the reason that it can't", u, u.Name, site)
	})
}
