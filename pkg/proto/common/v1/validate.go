package commonv1

import (
	"errors"
	"fmt"
)

// ValidateEntry refuses a nil entry, an entry with no object, an object over maxObject bytes, more than MaxEntrySigs signatures, or
// an empty or oversize signature. It does not look inside the object or the signatures.
func ValidateEntry(e *Entry, maxObject int) error {
	if n := len(e.GetObject()); n == 0 {
		return errors.New("entry has no object")
	} else if n > maxObject {
		return fmt.Errorf("entry object is %d bytes, over the %d limit", n, maxObject)
	}
	if n := len(e.GetSigs()); n > MaxEntrySigs {
		return fmt.Errorf("entry has %d signatures, over the %d limit", n, MaxEntrySigs)
	}
	for i, sig := range e.GetSigs() {
		if err := ValidateSig(sig); err != nil {
			return fmt.Errorf("entry signature %d: %w", i, err)
		}
	}
	return nil
}

// ValidateRecords holds each entry to the limits of a revocation record. It accepts an empty list, which the caller
// holds to its own count.
func ValidateRecords(entries []*Entry) error {
	for i, e := range entries {
		if err := ValidateEntry(e, MaxRecordObject); err != nil {
			return fmt.Errorf("record %d: %w", i, err)
		}
	}
	return nil
}

// ValidateRecordPage is [ValidateRecords] and the rule of a page of records that a coordinator stops at and a client
// refuses past: the entries count at most [MaxRecordBatch] by [EncodedLen]. It accepts an empty page, which the last
// page may be.
func ValidateRecordPage(entries []*Entry) error {
	if err := ValidateRecords(entries); err != nil {
		return err
	}
	total := 0
	for _, e := range entries {
		total += EncodedLen(e)
	}
	if total > MaxRecordBatch {
		return fmt.Errorf("%d records encode to %d bytes, over the %d limit", len(entries), total, MaxRecordBatch)
	}
	return nil
}

// ValidateSigned refuses a payload and signature that are missing or over their limits; a nil s is a missing payload.
func ValidateSigned(s *Signed, maxPayload int) error {
	if n := len(s.GetPayload()); n == 0 {
		return errors.New("payload is empty")
	} else if n > maxPayload {
		return fmt.Errorf("payload is %d bytes, over the %d limit", n, maxPayload)
	}
	if err := ValidateSig(s.GetSig()); err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	return nil
}

// ValidateSig refuses an armored signature that is empty or over [MaxSigBytes]. It does not look inside it.
func ValidateSig(sig []byte) error {
	if len(sig) == 0 {
		return errors.New("is empty")
	}
	if len(sig) > MaxSigBytes {
		return fmt.Errorf("is %d bytes, over the %d limit", len(sig), MaxSigBytes)
	}
	return nil
}

// Base64Len is the length of n bytes in padded standard base64, which is how JSON carries a bytes field.
func Base64Len(n int) int { return (n + 2) / 3 * 4 }

// EncodedLen is an upper bound on the JSON encoding of e: its object and signatures as base64, and 64 bytes for field
// names, quotes, separators and the whitespace that protojson adds at random. A server stops a Fetch records answer by
// this count, and a client refuses an answer past it, so both sides count the same way.
func EncodedLen(e *Entry) int {
	n := 64 + Base64Len(len(e.GetObject()))
	for _, sig := range e.GetSigs() {
		n += Base64Len(len(sig)) + 3
	}
	return n
}
