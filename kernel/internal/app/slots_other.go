//go:build !unix

package app

// acquireSlot is a no-op on platforms without flock. medjed's executor targets
// Linux; elsewhere the concurrency budget is not enforced across processes.
func acquireSlot(string, string, int) (func(), bool, error) {
	return func() {}, true, nil
}
