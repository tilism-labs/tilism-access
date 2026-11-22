// Package spool is the only code that reads and writes the files that tlmaccess-apply and tlmaccess-syncd exchange.
// Inbox files are sync's unverified bytes, which apply reads under caps, removes and decodes strictly, and the package
// imports no network package so that apply can show it cannot dial.
package spool
