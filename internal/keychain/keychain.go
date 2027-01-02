// Package keychain stores one desktop session per platform origin and client.
package keychain

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/gofrs/flock"
	"github.com/zalando/go-keyring"
)

const service = "Elizeba Desktop"

type Store struct{ account string }

func New(origin, clientID string) *Store {
	return &Store{account: fmt.Sprintf("%x", sha256.Sum256([]byte(origin+"\x00"+clientID)))}
}

// Lock serializes refresh token rotation across CLI processes. Only an empty
// advisory lock file lives on disk, even when the OS keychain is unavailable.
func (s *Store) Lock() (func(), error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, errors.New("cannot locate user configuration directory")
	}
	dir = filepath.Join(dir, "elizeba")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, errors.New("cannot create session lock directory")
	}
	lock := flock.New(filepath.Join(dir, s.account+".lock"))
	ok, err := lock.TryLock()
	if err != nil || !ok {
		return nil, errors.New("cannot lock desktop session, retry after other commands finish")
	}
	return func() { _ = lock.Unlock() }, nil
}

func (s *Store) Read() (string, error) {
	value, err := keyring.Get(service, s.account)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", errors.New("cannot read the OS keychain")
	}
	return value, nil
}

func (s *Store) Write(value string) error {
	if keyring.Set(service, s.account, value) != nil {
		return errors.New("cannot save session in the OS keychain, sign in again")
	}
	return nil
}

func (s *Store) Delete() error {
	if err := keyring.Delete(service, s.account); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return errors.New("cannot remove session from the OS keychain")
	}
	return nil
}
