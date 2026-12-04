//go:build !windows && !linux && !darwin

package shrimpslab

import (
	"errors"
	"os"
)

func lockExclusive(_ *os.File) error {
	return errors.New("SHRIMPS state locking is unavailable on this platform")
}
