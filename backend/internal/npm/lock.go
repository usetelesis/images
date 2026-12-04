// Package npm reads npm installation paths and locked package identities.
package npm

import (
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/Masterminds/semver/v3"
)

var namePattern = regexp.MustCompile(`^(?:@[a-zA-Z0-9_~-][a-zA-Z0-9._~-]*/)?[a-zA-Z0-9_~-][a-zA-Z0-9._~-]*$`)

func ValidName(name string) bool { return namePattern.MatchString(name) }

// InstalledName accepts package roots, including scoped and nested installs.
func InstalledName(dir string) string {
	parent, leaf := path.Dir(dir), path.Base(dir)
	if scope := path.Base(parent); strings.HasPrefix(scope, "@") {
		leaf = scope + "/" + leaf
		parent = path.Dir(parent)
	}
	if path.Base(parent) != "node_modules" || !ValidName(leaf) {
		return ""
	}
	return leaf
}

type Package struct{ Name, Version string }

type jsonPackage struct {
	Package
	Resolved                                         string
	Link, Optional, Peer, InBundle, Bundled, Private bool
}

type legacyDependency struct {
	jsonPackage
	Dependencies map[string]legacyDependency
}

func ParseLock(data []byte) ([]Package, error) {
	return ParseLockfile(data, "package-lock.json")
}

func parseNPMJSON(data []byte, pins *lockPins) error {
	var lock struct {
		LockfileVersion int
		Packages        map[string]json.RawMessage
		Dependencies    json.RawMessage
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return errors.New("invalid npm lockfile JSON")
	}
	if lock.LockfileVersion < 0 || lock.LockfileVersion > 3 {
		return errors.New("unsupported npm lockfile version")
	}
	if lock.Packages != nil {
		for dir, raw := range lock.Packages {
			location := InstalledName(dir)
			if location == "" {
				continue // root and local workspace manifests do not identify registry packages
			}
			var p jsonPackage
			if err := json.Unmarshal(raw, &p); err != nil {
				pins.unresolved++
				continue
			}
			if p.Name == "" {
				p.Name = location
			}
			p.record(pins, lock.LockfileVersion)
		}
		return nil // v2 mirrors these packages in its legacy dependencies tree
	}
	if len(lock.Dependencies) != 0 {
		var deps map[string]legacyDependency
		if err := json.Unmarshal(lock.Dependencies, &deps); err != nil || deps == nil {
			return errors.New("invalid npm dependency tree")
		}
		recordLegacy(deps, pins)
	}
	if lock.LockfileVersion >= 2 {
		return errors.New("npm packages table is missing")
	}
	if len(lock.Dependencies) == 0 && lock.LockfileVersion == 0 {
		return errors.New("npm lockfile has no package records")
	}
	return nil
}

func (p jsonPackage) record(pins *lockPins, format int) {
	if p.Link || (p.Optional && p.Peer && p.Version == "" && p.Resolved == "") {
		return
	}
	var versionErr error
	if format >= 2 {
		_, versionErr = semver.StrictNewVersion(p.Version)
	} else {
		// Older lockfiles can store abbreviated numeric versions.
		_, versionErr = semver.NewVersion(p.Version)
	}
	if !ValidName(p.Name) || versionErr != nil || p.Private || (p.Resolved == "" && (p.Bundled || p.InBundle)) {
		pins.unresolved++
		return
	}
	if p.Resolved != "" && !registryTarball(p.Resolved, p.Package, format == 1) {
		pins.unresolved++
		return
	}
	pins.packages[p.Package] = true
}

func recordLegacy(deps map[string]legacyDependency, pins *lockPins) {
	for name, dep := range deps {
		p := dep.jsonPackage
		p.Name = name
		if ref, ok := strings.CutPrefix(p.Version, "npm:"); ok {
			p.Name, p.Version, _ = splitReference(ref)
		}
		p.record(pins, 1)
		recordLegacy(dep.Dependencies, pins)
	}
}

// Explicit tarball locations must agree with the package coordinates. Legacy
// npm locks can store the tarball path relative to the configured registry.
func registryTarball(raw string, pkg Package, allowRelative bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return false
	}
	if !allowRelative || u.Scheme != "" || u.Host != "" {
		if (u.Scheme != "https" && u.Scheme != "http") || (u.Host != "registry.npmjs.org" && u.Host != "registry.yarnpkg.com") {
			return false
		}
	}
	return strings.TrimPrefix(u.Path, "/") == pkg.Name+"/-/"+path.Base(pkg.Name)+"-"+pkg.Version+".tgz"
}
