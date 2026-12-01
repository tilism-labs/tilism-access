package console

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
)

// OpenBrowser is the production [Opener]: it opens url in the system's default browser with `open` on macOS or `xdg-open` on
// Linux, with url as its 1 argument and no shell. url starts with the console's https origin, so the program never reads it as
// an option.
func OpenBrowser(ctx context.Context, url string) error {
	name, err := browserCommand(runtime.GOOS)
	if err != nil {
		return err
	}
	// The browser outlives the sign-in, so the end of ctx must not kill the program that may hold it.
	cmd := exec.CommandContext(context.WithoutCancel(ctx), name, url) //nolint:gosec // G204: a fixed program, and the address that Run built from the verified head
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("console: opening the browser with %s: %w", name, err)
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func browserCommand(goos string) (string, error) {
	switch goos {
	case "darwin":
		return "open", nil
	case "linux":
		return "xdg-open", nil
	}
	return "", fmt.Errorf("console: this device can't open a browser on %s", goos)
}
