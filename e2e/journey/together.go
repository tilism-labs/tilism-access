package journey

import (
	"context"
	"errors"
	"sync"
)

// Together runs every function in runs at once under 1 context derived from ctx, waits for all, and returns their errors
// joined in the order of runs. The first error cancels that context, so a run must turn a wrong exit code into an error,
// because [Tilism.Run] and [Tilism.Converse] return a nonzero exit as a result.
func Together(ctx context.Context, runs ...func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make([]error, len(runs))
	var wg sync.WaitGroup
	for i, run := range runs {
		wg.Go(func() {
			if errs[i] = run(ctx); errs[i] != nil {
				cancel()
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}
