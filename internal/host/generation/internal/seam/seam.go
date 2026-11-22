// Package seam is how generationtest reaches a Store's crash hook. Only generation and generation/generationtest can
// import it.
package seam

var SetCrash func(s any, crash func(point string) error)
