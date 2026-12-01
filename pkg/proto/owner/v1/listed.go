package ownerv1

// ListedAccess is the listing of an agent's request, as ListRequests and GetRequest give it.
func ListedAccess(r *AccessRequest) *ListedRequest {
	return &ListedRequest{Kind: &ListedRequest_Access{Access: r}}
}

// AccessRequests is the agent's requests of the page, in order, without its owner changes. A caller that approves or
// revokes on an agent's request reads the page through it, because an owner change is no request of an agent.
func (x *OwnerServiceListRequestsResponse) AccessRequests() []*AccessRequest {
	var out []*AccessRequest
	for _, listed := range x.GetRequests() {
		if access := listed.GetAccess(); access != nil {
			out = append(out, access)
		}
	}
	return out
}
