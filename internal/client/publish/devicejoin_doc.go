package publish

import (
	"io"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

const deviceJoinDocVersion = 2

const (
	waitReveal       = "reveal"
	waitCode         = "code"
	waitPublish      = "publish"
	waitFollow       = "follow"
	endJoined        = "joined"
	endCancelled     = "cancelled"
	endExpired       = "expired"
	endRevealRefused = "reveal-refused"
	endRefused       = "refused"
	endOffChain      = "off-chain"
)

const (
	forkByAnchor = "anchor"
	forkBySigner = "signer"
)

const (
	retryHelperAhead   = "helper-ahead"
	retryHelperRefused = "helper-refused"
)

// deviceJoinDoc holds only public facts and the code that this device shows. Its keys are in the order of the schema, and
// every one is always printed, with null for a value that the rules give none.
type deviceJoinDoc struct {
	V             int              `json:"v"`
	Key           keys.KeyDoc      `json:"key"`
	Account       keys.AccountDoc  `json:"account"`
	Invite        deviceJoinInvite `json:"invite"`
	JoinSent      bool             `json:"join_sent"`
	SignerFollows bool             `json:"signer_follows"`
	Approver      *string          `json:"approver"`
	Code          *string          `json:"code"`
	WaitingFor    []string         `json:"waiting_for"`
	Retry         *string          `json:"retry"`
	End           *string          `json:"end"`
	ForkAt        *uint64          `json:"fork_at"`
	ForkBy        *string          `json:"fork_by"`
	// Stop is the id of the cause of an exit 1 after the join was recorded, and null at every other end.
	Stop *string `json:"stop"`
	// Payload is the 7-field scan payload of Code, set exactly when Code is.
	Payload       *string `json:"payload"`
	ScanResult    *string `json:"scan_result"`
	PayloadReason *string `json:"payload_reason"`
}

// deviceJoinInvite is the document's `invite`. Expires is null only for an invite key that the service refused before it
// served the invite.
type deviceJoinInvite struct {
	ID      string  `json:"id"`
	Expires *string `json:"expires"`
}

// deviceJoinDocOf sets `join_sent` once the record says the join stood, or holds its 2 signatures with no mark of a
// REFUSAL_STALE, because a send may have stood with its answer lost.
func deviceJoinDocOf(key keys.Key, rec join.DeviceJoinRecord, waiting, end string) deviceJoinDoc {
	doc := deviceJoinDoc{
		Key:           keys.KeyDoc{Label: key.Label, Pub: key.Pub, Storage: key.Storage},
		Account:       keys.AccountDoc{Tenant: rec.Tenant, URL: rec.URL, Pin: rec.Pin},
		Invite:        deviceJoinInvite{ID: rec.InviteID},
		JoinSent:      rec.Stood || (rec.AdminSig != nil && !rec.Stale),
		SignerFollows: rec.SignerFollows,
		Approver:      nullIfEmpty(rec.Approver),
		End:           nullIfEmpty(end),
	}
	if rec.Expires != 0 {
		expires := jsondoc.Time(time.Unix(int64(rec.Expires), 0)) //nolint:gosec // G115: DecodeDeviceInvite holds expires to 2^53-1
		doc.Invite.Expires = &expires
	}
	if waiting != "" {
		doc.WaitingFor = []string{waiting}
	}
	if end == endOffChain {
		doc.ForkAt, doc.ForkBy = &rec.ForkAt, &rec.ForkBy
	}
	return doc
}

func codeDocOf(key keys.Key, rec join.DeviceJoinRecord, code, payload string) deviceJoinDoc {
	doc := deviceJoinDocOf(key, rec, waitCode, "")
	shown := join.FormatCode(code)
	doc.Code, doc.Payload = &shown, &payload
	return doc
}

// followDocOf is the document of rec waiting for a walk of step 7 that a rerun can retry, whose `retry` is word, 1 of the
// words of [followRetry]. It is the 1 document that holds a `retry`.
func followDocOf(key keys.Key, rec join.DeviceJoinRecord, word string) deviceJoinDoc {
	doc := deviceJoinDocOf(key, rec, waitFollow, "")
	doc.Retry = &word
	return doc
}

// writeDeviceJoinDoc writes doc with `waiting_for` as [] when it waits for nothing.
func writeDeviceJoinDoc(w io.Writer, doc deviceJoinDoc) error {
	doc.V = deviceJoinDocVersion
	doc.WaitingFor = listOrEmpty(doc.WaitingFor)
	return jsondoc.Write(w, doc)
}

func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
