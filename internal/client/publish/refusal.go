package publish

import (
	"context"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// recordRefusal records in the file that keeps the pair that the coordination service refused it: "final" when [finalRefusal] says the
// same bytes are refused again, and "retrying" otherwise. It returns failure as it is, and when the record can't be made, failure also
// says that the record is missing, so that no one reads it as "no refusal".
func recordRefusal(ctx context.Context, file string, r ownerv1.Refusal, failure error) error {
	if err := markRefused(ctx, file, r); err != nil {
		return fmt.Errorf("%w. This device could not record the refusal beside the pair, so tilism status --json does not show it: %w", failure, err)
	}
	return failure
}

func markRefused(ctx context.Context, file string, r ownerv1.Refusal) error {
	return markChange(ctx, file, func(kept *changes.Change) {
		kept.Refused = changes.RefusedRetrying
		if finalRefusal(r) {
			kept.Refused = changes.RefusedFinal
		}
	})
}

func markChange(ctx context.Context, file string, mark func(*changes.Change)) error {
	kept, err := changes.Read(ctx, file)
	if err != nil {
		return err
	}
	mark(&kept)
	raw, err := changes.Encode(ctx, kept)
	if err != nil {
		return err
	}
	return localstate.WriteFile(file, raw)
}
