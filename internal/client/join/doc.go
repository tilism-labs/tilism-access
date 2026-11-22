// Package join holds the pure half of an agent machine's join; it reads no file, opens no connection and keeps no state
// between calls, so the commands that drive it own every effect. The invite secret lives only in memory, in a [Token] and a
// [Pending], and only [Token.Encode] writes it.
package join
