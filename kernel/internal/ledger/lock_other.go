//go:build !unix

package ledger

// lockFile is a no-op on platforms without flock. medjed's executor targets
// Linux; on other platforms a single writer is still safe, but concurrent
// processes are not serialised.
func lockFile(string) (func(), error) {
	return func() {}, nil
}
