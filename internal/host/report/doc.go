// Package report builds what the host tells the coordinator, before anything signs it: the applied-state report, the
// login report and the claim report. A login line is proof only when no process but sshd could have written it, and
// a line from any other source is sent as a claim.
package report
