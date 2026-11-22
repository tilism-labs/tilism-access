// Package wire is the one place that decides how tilism access messages cross the network: only Connect with JSON over
// POST, unknown fields refused, no compression, a size cap per procedure, and every request validated. A server requires
// the Connect-Protocol-Version header, which also serves as the console's CSRF guard.
package wire
