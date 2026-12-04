// Package cargo reads the public registry coordinates recorded by Cargo.
package cargo

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Masterminds/semver/v3"
	"github.com/pelletier/go-toml/v2"
)

type Pin struct {
	Name, Version string
}

var crateName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func ParseLockfile(data []byte) ([]Pin, error) {
	var lock struct {
		Version *int
		Package []map[string]any
		Root    map[string]any // early lockfiles stored the root separately
	}
	if err := toml.Unmarshal(data, &lock); err != nil {
		return nil, errors.New("invalid Cargo.lock TOML")
	}
	if lock.Version != nil && (*lock.Version < 1 || *lock.Version > 4) {
		return nil, fmt.Errorf("unsupported Cargo.lock version %d", *lock.Version)
	}
	if lock.Root != nil {
		lock.Package = append(lock.Package, lock.Root)
	}
	if lock.Package == nil {
		return nil, errors.New("missing package list in Cargo.lock")
	}

	seen := make(map[Pin]bool)
	var pins []Pin
	unresolved := 0
	for _, entry := range lock.Package {
		source, _ := entry["source"].(string)
		name, _ := entry["name"].(string)
		version, _ := entry["version"].(string)
		_, replaced := entry["replace"]
		_, versionErr := semver.StrictNewVersion(version)
		source = strings.TrimSuffix(source, "/")
		public := source == "registry+https://github.com/rust-lang/crates.io-index" || source == "sparse+https://index.crates.io"
		if replaced || !public || !crateName.MatchString(name) || versionErr != nil {
			unresolved++
			continue
		}
		pin := Pin{name, version}
		if !seen[pin] {
			pins = append(pins, pin)
			seen[pin] = true
		}
	}
	if unresolved > 0 {
		return pins, fmt.Errorf("could not verify every Cargo.lock entry (%d unresolved)", unresolved)
	}
	return pins, nil
}
