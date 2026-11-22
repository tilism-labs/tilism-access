//go:build race

package bundle

// raceDetector is true when the tests run under the race detector, so the time budget of the cost table scales by
// raceScale.
const (
	raceDetector = true
	raceScale    = 4
)
