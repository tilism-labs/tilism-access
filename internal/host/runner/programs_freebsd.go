package runner

import "os"

// platformTools adds OPNsense's programs when one of its marker files exists, and searches /usr/local first. Every copy
// is still found through rootowned, so a planted marker gains nothing a rootowned path would not.
func platformTools() tools {
	for _, m := range opnsenseMarkers {
		if _, err := os.Lstat(m); err == nil {
			return freebsdTools(true)
		}
	}
	return freebsdTools(false)
}
