// Package sshconfig checks a path that goes into an ssh config ([CheckPath]), offers tlmaccess's Include line at the top of
// ~/.ssh/config ([Offer]), and writes the owner's config and known_hosts ([Write]). The Include line is the only change
// tlmaccess makes to a file that it does not own.
package sshconfig
