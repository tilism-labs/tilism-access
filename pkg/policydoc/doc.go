// Package policydoc reads the owner-signed policy document: who the owner's agents are, what they may get on which hosts,
// and which keys vouch for it. [Parse] takes only an [sshsig.Verified], so nothing unchecked reaches the decoder.
package policydoc
