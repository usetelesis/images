// Package lockinventory reads resolved public package coordinates from lockfiles.
package lockinventory

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

type Pin struct{ Name, Version string }

func Parse(data []byte, file string) (string, []Pin, error) {
	var ecosystem string
	var pins []Pin
	var gaps int
	var err error
	switch path.Base(file) {
	case "pubspec.lock":
		ecosystem = "Pub"
		pins, gaps, err = pub(data)
	case "Gemfile.lock":
		ecosystem = "RubyGems"
		pins, gaps, err = gems(data)
	case "composer.lock":
		ecosystem = "Packagist"
		pins, gaps, err = composer(data)
	default:
		return "", nil, errors.New("unsupported lockfile")
	}
	if err == nil && gaps > 0 {
		err = fmt.Errorf("could not verify every %s entry (%d unresolved)", path.Base(file), gaps)
	}
	return ecosystem, pins, err
}

func publicURL(raw, expected string) bool {
	return strings.TrimSuffix(raw, "/") == expected
}
