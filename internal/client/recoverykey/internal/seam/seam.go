// Package seam holds the bcrypt rounds that recoverykey.Seal writes. Only recoverykey and recoverykey/recoverykeytest can
// import it, and only tests may import recoverykeytest.
package seam

// SealRounds is the 100 that the owner's tool writes, as `ssh-keygen -a 100` does. It is the cost of a guess at the
// passphrase of a file that was copied off the device.
var SealRounds uint32 = 100
