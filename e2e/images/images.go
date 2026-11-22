// Package images holds the Dockerfiles of the T1 rows and the files they copy: 1 image for each OpenSSH version of the
// corpus, which runs that version's real sshd under the init that the distribution ships.
package images

import "embed"

// FS is every Dockerfile, at the top, and the files that they copy, under files/, and it is the build context.
//
//go:embed *.Dockerfile files
var FS embed.FS

func Dockerfile(service string) string { return service + ".Dockerfile" }
