// Package wire is the bytes of the spool's formats and of the owner's push: the spool envelope ([Envelope], [Parse], [Encode])
// and its caps, the sealed report ([Sealed]) and the push ([ParsePush]). It links only canon, since the spool imports it and
// holds its dependency list to no network package.
package wire
