// Package agentdoc holds the documents that add an agent and that the agent signs with its own key: the invite, the join, the
// request and the ask. The reader picks the key of [Expect] from the verified policy and never from the document, and checks
// itself that the id is unspent and the clock is fresh ([CheckWindow]).
package agentdoc
