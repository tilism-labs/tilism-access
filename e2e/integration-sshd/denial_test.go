package integrationsshd

import (
	"context"

	"github.com/tilism-labs/tilism-access/e2e/drive"
)

func (h *host) requireDenialInForce() {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.t.Context(), commandTimeout)
	defer cancel()
	last, err := h.drive().LastApplied(ctx)
	if err == nil {
		err = drive.RequireDenialInForce(last)
	}
	if err != nil {
		h.fatal(err)
	}
}
