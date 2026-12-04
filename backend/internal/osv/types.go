package osv

// Dependency is one pinned package discovered in a lockfile.
type Dependency struct {
	Ecosystem string `json:"ecosystem"` // npm, Go, PyPI, crates.io, RubyGems, Packagist, Pub
	Name      string `json:"name"`
	Version   string `json:"version"`
	Manifest  string `json:"manifest"` // lockfile path it was parsed from
}

// Vulnerability is an OSV match on a dependency.
type Vulnerability struct {
	ID           string   `json:"id"`
	Summary      string   `json:"summary,omitempty"`
	Aliases      []string `json:"aliases,omitempty"`
	Severity     string   `json:"severity"` // critical/high/medium/low/unknown
	FixedVersion string   `json:"fixed_version,omitempty"`
	Ecosystem    string   `json:"ecosystem"`
	Package      string   `json:"package"`
	Version      string   `json:"version"`
	Manifest     string   `json:"manifest"`
	// Reachability classifies whether vulnerable code paths are plausibly
	// exercised: reachable | not_reachable | not_imported | unknown.
	Reachability string  `json:"reachability,omitempty"`
	Published    string  `json:"published,omitempty"`
	Modified     string  `json:"modified,omitempty"`
	CVSSScore    float64 `json:"cvss_score,omitempty"`
	Details      string  `json:"details,omitempty"`
	// References + FixedVersions carry the full advisory record through to
	// the index — scan hydration and the dump sync feed the same fields.
	References    []VulnReference `json:"references,omitempty"`
	FixedVersions []string        `json:"fixed_versions,omitempty"`
	// Hydrated is false when OSV detail-fetch failed (rate limit/outage) — the
	// match is real but severity/fixed/reachability detail is absent.
	Hydrated bool `json:"hydrated"`
	// affectedImports carries OSV ecosystem_specific imports metadata — the
	// package paths + symbols the vuln touches (Go records only, today).
	AffectedImports []ImportPath `json:"affected_imports,omitempty"`
}

// ImportPath is one OSV ecosystem_specific.imports entry.
type ImportPath struct {
	Path    string   `json:"path"`
	Symbols []string `json:"symbols,omitempty"`
}
