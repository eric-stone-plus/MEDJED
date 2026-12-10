package main

import (
	"fmt"

	"medjed.dev/kernel/internal/tool"
)

// cmdRecon forwards to the Python recon engine. The engine is a subprocess,
// not a second gate: every target action it takes is a `medjed exec` call back
// into this binary.
func cmdRecon(args []string) (int, error) {
	runner, err := tool.New()
	if err != nil {
		return exitError, fmt.Errorf("recon: %w", err)
	}
	return runner.Run("medjed_recon", args)
}
