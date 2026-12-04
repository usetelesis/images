// Package privatefile publishes scanner output in the directory selected by its caller.
package privatefile

import (
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// WriteAtomic replaces name only after the writer and the file close succeed.
func WriteAtomic(dir, name string, write func(io.Writer) error) error {
	if !filepath.IsLocal(name) || filepath.Base(name) != name || name == "." {
		return os.ErrInvalid
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	tmp := ".scan-" + rand.Text()
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(tmp) }()
	if err := errors.Join(write(f), f.Close()); err != nil {
		return err
	}
	return root.Rename(tmp, name)
}
