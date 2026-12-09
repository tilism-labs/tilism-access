// Package images holds the Dockerfiles of the T1 rows and the files they copy: 1 image for each row's OpenSSH version,
// which runs its real sshd under the init that the distribution ships. The Alpine image is the exception: no row runs it,
// and the lab's network tests do.
package images

import "embed"

// FS is every Dockerfile, at the top, and the files that they copy, under files/, and it is the build context.
//
//go:embed *.Dockerfile files
var FS embed.FS

func Dockerfile(service string) string { return service + ".Dockerfile" }
