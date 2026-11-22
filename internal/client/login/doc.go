// Package login makes the owner's login certificate, which logs the owner in to every server that the owner's grants give a
// login, signed by 1 admin key of the followed head. [Build] is its 1 builder and [Check] its 1 check, and both take the
// principals from [policydoc.OwnerLogins] alone.
package login
