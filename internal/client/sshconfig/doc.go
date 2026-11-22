// Package sshconfig checks a path that goes into an ssh config ([CheckPath]), offers tilism's Include line at the top of
// ~/.ssh/config ([Offer]), and writes the owner's config and known_hosts ([Write]). The Include line is the only change
// tilism makes to a file that it does not own.
package sshconfig
