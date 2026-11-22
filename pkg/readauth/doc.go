// Package readauth is the signed token that every coordinator call carries: a read token for a read-only procedure, or a
// call token that also names its one request by the hash of its message bytes. The coordinator runs [Parse] or
// [ParseCall], Check, Verify and, for a call token, [CallToken.CheckBody] in that order, so a hostile token stays cheap.
// A cache holds acceptances only, keyed on CacheKey.
package readauth
