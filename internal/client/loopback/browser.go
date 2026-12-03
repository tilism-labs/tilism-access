package loopback

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
)

// Opener opens url in the system's default browser. [OpenBrowser] is the system's own, and a test passes a fake.
type Opener func(ctx context.Context, url string) error

// OpenBrowser is the production [Opener]: it runs `open` on macOS or `xdg-open` on Linux with url as its 1 argument and no
// shell, and url starts with the console's https origin, so it is never read as an option. It returns once the program has
// started and reaps it in the background, because `xdg-open` may run as long as the browser.
func OpenBrowser(ctx context.Context, url string) error {
	name, err := browserCommand(runtime.GOOS)
	if err != nil {
		return err
	}
	// The browser outlives the sign-in, so the end of ctx must not kill the program that may hold it.
	cmd := exec.CommandContext(context.WithoutCancel(ctx), name, url) //nolint:gosec // G204: a fixed program, and the address that its caller built from a checked console origin
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("loopback: opening the browser with %s: %w", name, err)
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
	return "", fmt.Errorf("loopback: this device can't open a browser on %s", goos)
}
