package helper

import "github.com/tilism-labs/tilism-access/pkg/policydoc"

type policyAccount struct {
	Tenant         string `json:"tenant"`
	CoordinatorURL string `json:"coordinator_url"`
	CoordinatorPin string `json:"coordinator_pin"`
}

func (r *request) policyTenant() (string, error) {
	head, err := storedPolicy(r.Policy)
	switch {
	case err != nil:
		return "", err
	case head == nil:
		return "", refuse(toSignAnswer, "no policy is given")
	}
	return head.Tenant, nil
}

// policyAccount reads stdin, the app's own copy of a policy, which no other source gave, so it checks no hash.
func (r *request) policyAccount() (*policyAccount, error) {
	d, err := policydoc.ParseDraft(r.Stdin)
	if err != nil {
		return nil, refuse(toSignAnswer, "the policy document is refused: %v", err)
	}
	doc := d.DraftDoc()
	if doc.Services.CoordinatorURL == "" || doc.Services.CoordinatorPin == "" {
		return nil, refuse(toSignAnswer, "the policy document writes no coordinator")
	}
	return &policyAccount{doc.Tenant, doc.Services.CoordinatorURL, doc.Services.CoordinatorPin}, nil
}
