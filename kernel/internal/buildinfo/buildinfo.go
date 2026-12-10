// Package buildinfo reports what produced a record.
//
// The ledger stores this string with every engagement, so a seal can name the
// exact gate that judged the work. A record whose gate cannot be named is not
// evidence.
package buildinfo

import (
	"fmt"
	"runtime"
)

// Version is set at build time with -ldflags "-X medjed.dev/kernel/internal/buildinfo.Version=<v>".
// The zero value is used by `go run` and by tests.
var Version = "0.0.0-dev"

// Commit is the git describe of the tree that built the binary.
var Commit = "unknown"

// BuiltAt is an RFC 3339 timestamp stamped by the build.
var BuiltAt = "unknown"

// String renders the identity a ledger record carries.
func String() string {
	return fmt.Sprintf("medjed-kernel/%s (%s, %s, %s)", Version, Commit, BuiltAt, runtime.Version())
}
