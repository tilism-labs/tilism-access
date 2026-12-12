package cmdtab

import (
	"context"
	"errors"

	"github.com/tilism-labs/tlmaccess/internal/client/notify"
)

// notificationsRegisterHandler is `tlmaccess notifications register`. A flag that is missing or spelt wrong is a usage error before
// any state is read.
func notificationsRegisterHandler(ctx context.Context, c *Call) error {
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("notifications register takes no arguments. Run tlmaccess help notifications register for its form")}
	}
	r, err := notify.ParseRegistration(flagValue(c, "apns-token"), flagValue(c, "environment"))
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	return notifyExit(notify.Notifier{Admin: c.adminFor(), JSON: c.Has("json")}.Register(ctx, r))
}

func notificationsUnregisterHandler(ctx context.Context, c *Call) error {
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("notifications unregister takes no arguments. Run tlmaccess help notifications unregister for its form")}
	}
	return notifyExit(notify.Notifier{Admin: c.adminFor(), JSON: c.Has("json")}.Unregister(ctx))
}

// notifyExit gives exit 3 for an answer of the service that left everything as it was, so that the app tells it from a
// failure by the code and not by the text of a line.
func notifyExit(err error) error {
	var refusal *notify.Refusal
	if errors.As(err, &refusal) {
		return &ExitError{ExitLook, err}
	}
	return err
}

func flagValue(c *Call, name string) string {
	if v := c.Values(name); len(v) > 0 {
		return v[0]
	}
	return ""
}
