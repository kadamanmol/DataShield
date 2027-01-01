//go:build race

package mcpproxy

// raceOn: the race detector slows everything about tenfold, so timing budgets are not checked.
const raceOn = true
