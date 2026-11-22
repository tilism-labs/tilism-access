// Package proto is the schema of the Connect wire protocol between hosts, clients and the coordinator, and the
// generated Go for it. Signed objects never become protobuf: they travel as bytes fields in an Entry, Signed or Proof
// and are verified over the bytes received, because the protobuf encoding is not canonical.
package proto
