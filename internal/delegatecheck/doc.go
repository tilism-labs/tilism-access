// Package delegatecheck holds the owner's local checks on a request that a delegation's scope already allows, and the
// config file that names them ([Config], which is the host's delegate.json). It lives apart from the approver because the
// approver links the owner's keys and local state, which root-run tlmaccess-apply must not.
package delegatecheck
