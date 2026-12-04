package shrimpslab

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
)

var (
	ErrStateLocked   = errors.New("SHRIMPS state replica already locked")
	ErrStateInvalid  = errors.New("SHRIMPS state replica has invalid size, authentication, or counter")
	ErrStatePoisoned = errors.New("SHRIMPS state must be reopened after a failed reservation")
	ErrBudget        = errors.New("SHRIMPS signing or provisioning budget exhausted")
)

const recordBytes = 8 + sha256.Size

// Replicas names the two live copies of one counter. Production storage would
// require independent rollback domains. The qualification uses ordinary files.
type Replicas struct {
	Primary   string
	Secondary string
}

type journal struct {
	primary, secondary *os.File
	key                [32]byte
	used, limit        uint64
	poisoned           bool
}

func openJournal(files Replicas, key [32]byte, limit uint64, create bool) (*journal, error) {
	flags := os.O_RDWR
	if create {
		flags |= os.O_CREATE | os.O_EXCL
	}
	a, err := openLocked(files.Primary, flags)
	if err != nil {
		return nil, err
	}
	b, err := openLocked(files.Secondary, flags)
	if err != nil {
		a.Close()
		return nil, err
	}
	j := &journal{primary: a, secondary: b, key: key, limit: limit}
	if create {
		err = j.writeBoth(0)
	} else {
		err = j.recover()
	}
	if err != nil {
		j.close()
		return nil, err
	}
	return j, nil
}

func openLocked(path string, flags int) (*os.File, error) {
	file, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, err
	}
	if err = lockExclusive(file); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func (j *journal) close() error {
	err := errors.Join(j.primary.Close(), j.secondary.Close())
	clear(j.key[:])
	return err
}

func (j *journal) record(value uint64) [recordBytes]byte {
	var record [recordBytes]byte
	binary.BigEndian.PutUint64(record[:8], value)
	mac := hmac.New(sha256.New, j.key[:])
	mac.Write(record[:8])
	mac.Sum(record[:8])
	return record
}

func (j *journal) read(file *os.File) (uint64, error) {
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() || info.Size() != recordBytes {
		return 0, ErrStateInvalid
	}
	var bytes [recordBytes]byte
	if _, err := file.ReadAt(bytes[:], 0); err != nil {
		return 0, err
	}
	value := binary.BigEndian.Uint64(bytes[:8])
	expected := j.record(value)
	if value > j.limit || !hmac.Equal(bytes[8:], expected[8:]) {
		return 0, ErrStateInvalid
	}
	return value, nil
}

func (j *journal) recover() error {
	a, err := j.read(j.primary)
	if err != nil {
		return err
	}
	b, err := j.read(j.secondary)
	if err != nil {
		return err
	}
	j.used = max(a, b)
	return nil
}

func (j *journal) write(file *os.File, value uint64) error {
	record := j.record(value)
	if n, err := file.WriteAt(record[:], 0); err != nil {
		return err
	} else if n != len(record) {
		return io.ErrShortWrite
	}
	return file.Sync()
}

func (j *journal) writeBoth(value uint64) error {
	j.poisoned = true
	if err := j.write(j.primary, value); err != nil {
		return err
	}
	if err := j.write(j.secondary, value); err != nil {
		return err
	}
	j.used = value
	j.poisoned = false
	return nil
}

func (j *journal) reserve() (uint64, error) {
	if j.poisoned {
		return 0, ErrStatePoisoned
	}
	if j.used == j.limit {
		return 0, ErrBudget
	}
	previous := j.used
	if err := j.writeBoth(previous + 1); err != nil {
		return 0, err
	}
	return previous, nil
}
