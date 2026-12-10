package main

import (
	"fmt"

	"medjed.dev/kernel/internal/tool"
)

// cmdSpend forwards to the Python credential engine. The engine plans slices;
// the kernel still owns the per-principal budget and the ledger.
func cmdSpend(args []string) (int, error) {
	runner, err := tool.New()
	if err != nil {
		return exitError, fmt.Errorf("spend: %w", err)
	}
	return runner.Run("medjed_spend", args)
}
