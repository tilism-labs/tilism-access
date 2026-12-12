package helper

const (
	pairBytes       = 4_268_265
	signaturesBytes = 245_824
	afterPairBytes  = 16 << 20
	lineBytes       = 256

	batchLimit    = pairBytes + afterPairBytes + lineBytes
	recoveryLimit = pairBytes + signaturesBytes
	followLimit   = 16 << 20
	openSealLimit = 2*4 + maxSeal + maxInviteKeyLine
)

func limits() map[string]int {
	return map[string]int{"stdin": stdinLimit, "batch": batchLimit, "recovery": recoveryLimit,
		"record": recordLimit, "follow": followLimit, "open_seal": openSealLimit, "join_confirm": joinConfirmLimit}
}
