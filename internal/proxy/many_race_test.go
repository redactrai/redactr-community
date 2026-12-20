//go:build race

package proxy

import "time"

// The race detector slows the scanner about 20 times.
const manyMembersBound = 20 * time.Second
