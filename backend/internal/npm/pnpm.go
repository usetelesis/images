package npm

import (
	"errors"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

func parsePNPM(doc map[string]*yaml.Node, pins *lockPins) error {
	version := scalar(doc["lockfileVersion"])
	major, minor, dotted := strings.Cut(version, ".")
	if _, err := strconv.ParseUint(minor, 10, 8); dotted && err != nil {
		return errors.New("invalid pnpm lockfile version")
	}
	switch major {
	case "5", "6", "9":
	default:
		return errors.New("unsupported or missing pnpm lockfile version")
	}

	// Package records describe the resolved package. Importer keys may be local
	// aliases, and snapshots can repeat a package for each peer environment.
	packages, ok := mapping(doc["packages"])
	if !ok && doc["packages"] != nil {
		return errors.New("invalid pnpm packages table")
	}
	patches, ok := mapping(doc["patchedDependencies"])
	if !ok && doc["patchedDependencies"] != nil {
		return errors.New("invalid pnpm patch declarations")
	}
	patched := make(map[string]bool)
	for selector := range patches {
		name, ref, ok := splitReference(selector)
		if !ok {
			patched[selector] = true
		} else if _, exact := exactPackage(name, ref); exact {
			patched[name+"@"+ref] = true
		} else {
			patched[name] = true // the applied versions of a range are uncertain
		}
	}
	snapshots, ok := mapping(doc["snapshots"])
	if !ok && doc["snapshots"] != nil {
		pins.unresolved++
	}
	for key := range snapshots {
		if base, _, patch := strings.Cut(key, "(patch_hash="); patch {
			if pkg, ok := pnpmPackage(base, major); ok {
				patched[pkg.Name+"@"+pkg.Version] = true
			}
		}
	}
	records := make(map[Package]bool, len(packages))
	for key, node := range packages {
		pkg, ok := pnpmPackage(key, major)
		if ok {
			records[pkg] = true
		}
		if !ok || patched[pkg.Name] || patched[pkg.Name+"@"+pkg.Version] || !pnpmRegistryRecord(node, pkg) {
			pins.unresolved++
			continue
		}
		pins.packages[pkg] = true
	}
	// Check declared direct dependencies against this document's package table.
	// Another workspace or boot document must not satisfy a missing resolution.
	pins.unresolved += missingPNPMDeps(doc, records, major)
	if n := doc["importers"]; n != nil {
		importers, ok := mapping(n)
		if !ok {
			return errors.New("invalid pnpm importer table")
		}
		for _, importer := range importers {
			fields, ok := mapping(importer)
			if !ok {
				pins.unresolved++
				continue
			}
			pins.unresolved += missingPNPMDeps(fields, records, major)
		}
	}
	for key := range snapshots {
		if base, _, patch := strings.Cut(key, "(patch_hash="); patch {
			key = base
		}
		if pkg, valid := pnpmPackage(key, major); !valid || !records[pkg] {
			pins.unresolved++
		}
	}
	return nil
}

func pnpmPackage(key, major string) (Package, bool) {
	key = strings.TrimPrefix(key, "/")
	name, ref, ok := splitReference(key)
	if major == "5" {
		i := strings.LastIndexByte(key, '/')
		if i < 1 {
			return Package{}, false
		}
		name, ref, ok = key[:i], key[i+1:], true
		ref, _, _ = strings.Cut(ref, "_")
	} else {
		ref, _, _ = strings.Cut(ref, "(")
	}
	if !ok || strings.Contains(key, "(patch_hash=") {
		return Package{}, false
	}
	return exactPackage(name, ref)
}

func pnpmRegistryRecord(node *yaml.Node, pkg Package) bool {
	fields, ok := mapping(node)
	if !ok {
		return false
	}
	if n := fields["name"]; n != nil && scalar(n) != pkg.Name {
		return false
	}
	if v := fields["version"]; v != nil && scalar(v) != pkg.Version {
		return false
	}
	if fields["resolution"] == nil {
		return true
	}
	resolution, ok := mapping(fields["resolution"])
	if !ok || resolution["type"] != nil || resolution["repo"] != nil || resolution["directory"] != nil || resolution["commit"] != nil {
		return false
	}
	if revision := resolution["revision"]; revision != nil && scalar(revision) != "0" {
		return false
	}
	if tarball := resolution["tarball"]; tarball != nil {
		return registryTarball(scalar(tarball), pkg, false)
	}
	return true
}

func missingPNPMDeps(fields map[string]*yaml.Node, records map[Package]bool, major string) int {
	var missing int
	for _, group := range []string{"dependencies", "devDependencies", "optionalDependencies", "configDependencies", "packageManagerDependencies"} {
		if fields[group] == nil {
			continue
		}
		deps, ok := mapping(fields[group])
		if !ok {
			missing++
			continue
		}
		for name, dep := range deps {
			ref := scalar(dep)
			if decl, ok := mapping(dep); ok {
				ref = scalar(decl["version"])
			}
			if strings.HasPrefix(ref, "link:") || strings.HasPrefix(ref, "workspace:") {
				continue
			}
			if _, exists := records[pnpmDependency(name, ref, major)]; !exists {
				missing++
			}
		}
	}
	return missing
}

func pnpmDependency(name, ref, major string) Package {
	// Aliases carry the canonical package identifier instead of just a version.
	if pkg, ok := pnpmPackage(ref, major); ok {
		return pkg
	}
	if major == "5" {
		ref, _, _ = strings.Cut(ref, "_")
	} else {
		ref, _, _ = strings.Cut(ref, "(")
	}
	pkg, _ := exactPackage(name, ref)
	return pkg
}
