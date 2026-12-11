//go:build race

package graphnative

// raceSlowdown scales the wall-clock bounds of timing tests: the race
// detector runs this code 5-20x slower.
const raceSlowdown = 10
