package commonv1

// A wire cap is the base64 size of the object cap plus room for 16 signatures and the envelope, so every object that
// bundle.Parse accepts fits in its message.
const (
	MaxGrantsObject = 4 << 20
	MaxRecordObject = 64 << 10
	MaxEntrySigs    = 16
	// MaxSigBytes is the most bytes in 1 armored signature. 16 of them as base64 fit in the room that the wire caps leave.
	MaxSigBytes = 4096
	// MaxRecordBatch is the most encoded entry bytes in a Fetch records answer. The coordinator stops before the record
	// that would pass it, and 1 entry is at most RecordEntryWireMax, so an answer holds a record.
	MaxRecordBatch = 512 << 10
	MaxPostRecords = 16
	// MaxProofDocBytes is the largest sync proof, in bytes. It is bundle.MaxSyncProof, which this package does not
	// import so that the wire package stays free of the verifier.
	MaxProofDocBytes = 1024
	// MaxProofSigBytes is the longest armored SSHSIG of a sync proof, in bytes: only a P-384 key signs a proof, and its
	// signature is longest when r and s are both 49-byte mpints.
	MaxProofSigBytes = 493
	MaxProofWire     = (MaxProofDocBytes+2)/3*4 + (MaxProofSigBytes+2)/3*4
	// MaxAudienceBytes is the longest audience, in bytes, and the cap of the FetchRequest audience. It copies
	// readauth's maxAudience, because this package imports no verifier.
	MaxAudienceBytes = 224

	// MaxAppliedDocBytes, MaxLoginsDocBytes and MaxClaimsDocBytes are the payload caps of a Signed applied-state, login
	// and claims report. They copy hostreport.MaxAppliedReport, hostreport.MaxLoginReport and
	// hostreport.MaxClaimReport, which this package does not import so that the wire package stays free of the
	// verifier.
	MaxAppliedDocBytes = 20 << 10
	MaxLoginsDocBytes  = 448 << 10
	MaxClaimsDocBytes  = 320 << 10

	GrantsEntryWireMax = 5632 << 10
	RecordEntryWireMax = 192 << 10
	PostRecordsWireMax = 3328 << 10
	// GetKeyHandleWireMax is the cap of a GetKeyHandle request, which anyone can send because it takes no token.
	GetKeyHandleWireMax = 256
	// GetSignUpWireMax is the cap of a GetSignUp request, which anyone can send because it takes no token.
	GetSignUpWireMax = 256
	// SignUpWireMax is the cap of a SignUp request, which anyone can send because it takes no token: 136 KiB. The largest
	// legal one is 135,020 bytes, and the 4,244 over it are the space that a writer may add after each of its 49 colons
	// and commas.
	SignUpWireMax = 136 << 10
	// RegisterHostJoinWireMax is the cap of a RegisterHostJoin request, which anyone can send because it takes no token:
	// 12 KiB. The largest legal one is 11,085 bytes, and the 1,203 over it are the space that a writer may add after each
	// of its 7 colons and commas.
	RegisterHostJoinWireMax = 12 << 10
	// HostJoinServerWireMax is the cap of a GetHostJoinAnswer request and of a ConfirmHostJoin request, which anyone can
	// send because they take no token. The largest legal ones are 100 and 157 bytes, which leaves room for the space that
	// a writer may add.
	HostJoinServerWireMax = 256
	// RedeemJoinCodeWireMax is the cap of a RedeemJoinCode request, which anyone can send because it takes no token. The
	// largest legal one is 200 bytes, which leaves room for the space that a writer may add after each of its 3 colons and
	// commas.
	RedeemJoinCodeWireMax = 256
	// ApplyMethodChangeWireMax is the cap of an ApplyMethodChange request: 12 KiB. The largest legal one, a document of
	// 2,048 bytes and a signature of 4,096, is 8,230 bytes.
	ApplyMethodChangeWireMax = 12 << 10
	// PostClosureWireMax is the cap of a PostClosure request, whose repeat of an applied closure anyone can send because
	// it takes no token: 96 KiB. The largest legal one, a document of 2,048 bytes and 16 signatures of 4,096, is 90,238
	// bytes.
	PostClosureWireMax = 96 << 10
	DefaultWireMax     = 1 << 20
)
