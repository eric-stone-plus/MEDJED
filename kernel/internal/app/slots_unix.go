//go:build unix

package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// acquireSlot reserves one of an engagement's concurrency slots. The slots are
// flock'd files, so the limit holds across processes: a second `medjed exec`
// sees the first one's lock. It returns ok=false when every slot is taken; the
// caller denies the action rather than queueing it, because an action that
// waits has not been judged against the budget at the moment it runs.
func acquireSlot(ledgerDir, engagement string, max int) (release func(), ok bool, err error) {
	if max <= 0 {
		return func() {}, true, nil
	}
	dir := filepath.Join(ledgerDir, engagement+".slots")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, false, fmt.Errorf("app: slots: %w", err)
	}
	for i := 0; i < max; i++ {
		f, err := os.OpenFile(filepath.Join(dir, strconv.Itoa(i)+".lock"), os.O_CREATE|os.O_RDWR, 0o640)
		if err != nil {
			return nil, false, fmt.Errorf("app: slots: %w", err)
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			f.Close()
			if err == syscall.EWOULDBLOCK || err == syscall.EAGAIN {
				continue
			}
			return nil, false, fmt.Errorf("app: slots: %w", err)
		}
		return func() {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
		}, true, nil
	}
	return func() {}, false, nil
}
