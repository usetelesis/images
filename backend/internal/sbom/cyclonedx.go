package sbom

import (
	"cmp"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Package is one observed installation or manifest entry.
type Package struct {
	Name, Version, Ecosystem, Distro        string
	Path, Source, SourceName, SourceVersion string
	AdditionalPaths                         []string
}

type Hash struct {
	Algorithm string `json:"alg"`
	Content   string `json:"content"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Component struct {
	Type       string     `json:"type"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	PURL       string     `json:"purl,omitempty"`
	Hashes     []Hash     `json:"hashes,omitempty"`
	Properties []Property `json:"properties,omitempty"`
	Evidence   *evidence  `json:"evidence,omitempty"`
}

type occurrence struct {
	Location string `json:"location"`
}
type evidence struct {
	Occurrences []occurrence `json:"occurrences"`
}

type metadata struct {
	Component  Component  `json:"component"`
	Timestamp  string     `json:"timestamp,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

type document struct {
	BOMFormat   string      `json:"bomFormat"`
	SpecVersion string      `json:"specVersion"`
	Version     int         `json:"version"`
	Metadata    metadata    `json:"metadata"`
	Components  []Component `json:"components"`
}

// Prefer evidence observed in the artifact when equivalent package identities
// are also declared in a lockfile.
func evidenceRank(source string) int {
	switch source {
	case "installed-metadata", "buildinfo", "dpkg", "apk", "rpm":
		return 0
	case "lockfile":
		return 1
	default:
		return 2
	}
}

// Encode emits the observed components and their locations in stable order.
func Encode(subject Component, at time.Time, properties []Property, pkgs []Package) ([]byte, error) {
	type entry struct {
		component Component
		paths     map[string]bool
	}
	byIdentity := make(map[string]*entry)
	// Equivalent names can map to a single PURL. Retain a consistent display
	// name and source package regardless of database or scanner input order.
	ordered := slices.Clone(pkgs)
	slices.SortFunc(ordered, func(a, b Package) int {
		return cmp.Or(
			cmp.Compare(evidenceRank(a.Source), evidenceRank(b.Source)),
			strings.Compare(a.Name, b.Name), strings.Compare(a.Ecosystem, b.Ecosystem),
			strings.Compare(a.SourceName, b.SourceName), strings.Compare(a.SourceVersion, b.SourceVersion),
			strings.Compare(a.Source, b.Source),
		)
	})
	for _, pkg := range ordered {
		if pkg.Name == "" {
			continue
		}
		purl := PackageURL(pkg)
		key := purl
		if key == "" {
			key = strings.Join([]string{pkg.Ecosystem, pkg.Distro, pkg.Name, pkg.Version}, "\x00")
		}
		item := byIdentity[key]
		if item == nil {
			c := Component{Type: "library", Name: pkg.Name, Version: pkg.Version, PURL: purl}
			for _, p := range []Property{{"telesis:ecosystem", pkg.Ecosystem}, {"telesis:primary-evidence", pkg.Source}, {"telesis:source-package", pkg.SourceName}, {"telesis:source-version", pkg.SourceVersion}} {
				if p.Value != "" {
					c.Properties = append(c.Properties, p)
				}
			}
			item = &entry{component: c, paths: make(map[string]bool)}
			byIdentity[key] = item
		}
		if pkg.Path != "" {
			item.paths[pkg.Path] = true
		}
		for _, p := range pkg.AdditionalPaths {
			if p != "" {
				item.paths[p] = true
			}
		}
	}
	keys := make([]string, 0, len(byIdentity))
	for k := range byIdentity {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	d := document{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1,
		Metadata: metadata{Component: subject, Properties: properties}, Components: make([]Component, 0, len(keys))}
	if !at.IsZero() {
		d.Metadata.Timestamp = at.UTC().Format(time.RFC3339Nano)
	}
	for _, k := range keys {
		item := byIdentity[k]
		if len(item.paths) > 0 {
			paths := make([]occurrence, 0, len(item.paths))
			for p := range item.paths {
				paths = append(paths, occurrence{p})
			}
			sort.Slice(paths, func(i, j int) bool { return paths[i].Location < paths[j].Location })
			item.component.Evidence = &evidence{Occurrences: paths}
		}
		d.Components = append(d.Components, item.component)
	}
	return json.MarshalIndent(d, "", "  ")
}

var pythonSeparators = regexp.MustCompile(`[-_.]+`)

func escape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

// PackageURL returns the same package coordinate used in CycloneDX exports.
func PackageURL(p Package) string {
	if p.Version == "" {
		return ""
	}
	name := p.Name
	var kind, namespace string
	switch strings.ToLower(p.Ecosystem) {
	case "npm":
		kind = "npm"
		if strings.HasPrefix(name, "@") {
			var scoped bool
			namespace, name, scoped = strings.Cut(name, "/")
			if !scoped || len(namespace) < 2 {
				return ""
			}
		}
	case "maven":
		kind = "maven"
		namespace, name, _ = strings.Cut(name, ":")
		if namespace == "" || strings.Contains(name, ":") {
			return ""
		}
	case "go", "golang", "packagist", "composer":
		kind = "golang"
		if strings.EqualFold(p.Ecosystem, "packagist") || strings.EqualFold(p.Ecosystem, "composer") {
			kind = "composer"
		}
		i := strings.LastIndexByte(name, '/')
		if i < 1 {
			return ""
		}
		namespace, name = strings.ToLower(name[:i]), strings.ToLower(name[i+1:])
	case "debian", "alpine", "rpm":
		vendor, _, _ := strings.Cut(strings.ToLower(p.Distro), ":")
		if vendor == "" {
			return ""
		}
		namespace = vendor
		switch strings.ToLower(p.Ecosystem) {
		case "debian":
			kind = "deb"
			name = strings.ToLower(name)
		case "alpine":
			kind = "apk"
			name = strings.ToLower(name)
		default:
			kind = "rpm"
		}
	case "pypi":
		kind = "pypi"
		name = pythonSeparators.ReplaceAllString(strings.ToLower(name), "-")
	case "crates.io", "cargo":
		kind = "cargo"
	case "rubygems", "gem":
		kind = "gem"
	case "pub":
		kind = "pub"
	case "nuget":
		kind = "nuget"
	default:
		return ""
	}
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return ""
	}
	parts := []string{"pkg:" + kind}
	if namespace != "" {
		for _, segment := range strings.Split(namespace, "/") {
			if segment == "" || segment == "." || segment == ".." {
				return ""
			}
			parts = append(parts, escape(segment))
		}
	}
	return strings.Join(append(parts, escape(name)), "/") + "@" + escape(p.Version)
}
