//go:build !race

package graphnative

// raceSlowdown scales the wall-clock bounds of timing tests: 1 without the
// race detector (race_on_test.go has the -race value).
const raceSlowdown = 1
