// Package provider reads secrets from the systems that own them.
package provider

import (
	"context"
	"errors"
	"io/fs"
	"os"

	"github.com/contember/posel/core"
)

func init() { core.Register("secrets.file", func() any { return new(File) }) }

// File reads `file://name` from a directory, for local use and for platforms that mount secrets.
type File struct {
	Root string `json:"root"`
}

func (f *File) Provision(*core.Context) error {
	if f.Root == "" {
		return errors.New("root is required")
	}
	return nil
}

func (f *File) Fetch(_ context.Context, name string) ([]byte, error) {
	// A Root keeps `..` and links from leaving the directory.
	root, err := os.OpenRoot(f.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	raw, err := root.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		return nil, core.ErrSecretGone
	}
	return raw, err
}

var (
	_ core.SecretProvider = (*File)(nil)
	_ core.Provisioner    = (*File)(nil)
)
