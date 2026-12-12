// Package images holds the Dockerfiles of the integration-sshd rows and the files they copy, 1 image per row running that version's
// real sshd under its distribution's init. The files are embedded so that the test binary on the runner VM carries what it builds from.
package images

import "embed"

// FS is every Dockerfile, at the top, and the files that they copy, under files/, and it is the build context.
//
//go:embed *.Dockerfile files
var FS embed.FS

func Dockerfile(service string) string { return service + ".Dockerfile" }
