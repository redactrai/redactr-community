//go:build race

package scanner

import "time"

// The race detector slows the regexp engine about 20 times.
const perfBound = 2 * time.Minute
