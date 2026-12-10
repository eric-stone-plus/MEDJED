package main

import (
	"fmt"

	"medjed.dev/kernel/internal/tool"
)

// cmdDeepdive forwards to the Python deep-dive engine. The engine is a
// subprocess, not a second gate: every target action it takes is a
// `medjed exec` call back into this binary.
func cmdDeepdive(args []string) (int, error) {
	runner, err := tool.New()
	if err != nil {
		return exitError, fmt.Errorf("deepdive: %w", err)
	}
	return runner.Run("medjed_deepdive", args)
}
