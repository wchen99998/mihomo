//go:build (386 || amd64 || arm64 || arm64be) && !(ios && ios_ne)

package executor

import "math"

const concurrentCount = math.MaxInt
