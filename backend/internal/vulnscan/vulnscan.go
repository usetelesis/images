// Package vulnscan is a fast, narrow vulnerability scanner: filesystem or
// container-image input → package inventory → advisory matches.
//
// Performance design (vs. trivy):
//   - Layers decompress through an io.Pipe and walk a single tar pass —
//     nothing materializes on disk.
//   - Layer scans run concurrently; OCI whiteout/override resolution happens
//     as a merge pass over per-layer records.
//   - Only package-relevant paths are read (package DBs, lockfiles, Go
//     binaries carrying runtime buildinfo); everything else is skipped at the
//     tar header without touching the payload.
//   - Advisory matching batches per ecosystem — one round trip per source
//     instead of per package.
package vulnscan

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

// Package is one detected software artifact.
type Package struct {
	SourceName      string   `json:"source_name,omitempty"`
	SourceVersion   string   `json:"source_version,omitempty"`
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	Ecosystem       string   `json:"ecosystem"`                  // debian | alpine | npm | Go | PyPI | crates.io | ...
	Source          string   `json:"source"`                     // dpkg | apk | lockfile | installed-metadata | buildinfo
	Path            string   `json:"path"`                       // primary evidence location
	AdditionalPaths []string `json:"additional_paths,omitempty"` // other locations for the same package and version
	// Layer is the image layer index that last touched the file (0 for fs scans).
	Layer int `json:"layer,omitempty"`
	// PkgType disambiguates vendor package databases from language manifests.
	PkgType string `json:"pkg_type,omitempty"`
}

// Match is a package ↔ advisory link.
type Match struct {
	Aliases         []string `json:"aliases,omitempty"`
	AdvisoryPackage string   `json:"advisory_package,omitempty"`
	AdvisoryVersion string   `json:"advisory_version,omitempty"`
	VulnID          string   `json:"vuln_id"`
	Summary         string   `json:"summary,omitempty"`
	Severity        string   `json:"severity,omitempty"`
	PackageName     string   `json:"package"`
	Version         string   `json:"version"`
	Ecosystem       string   `json:"ecosystem"`
	Fixed           string   `json:"fixed_version,omitempty"`
	KEV             bool     `json:"kev,omitempty"`
	Path            string   `json:"path,omitempty"`
}

// StageTiming reports per-stage wall time — surfaced by the CLI and used by
// benchmarks to watch for regressions.
type StageTiming struct {
	Stage  string  `json:"stage"`
	Millis float64 `json:"ms"`
}

// Result is the complete scan output.
type Result struct {
	AdvisorySource string        `json:"advisory_source,omitempty"` // osv or offline-index
	AdvisoryCheck  string        `json:"advisory_check,omitempty"`  // complete | partial | estimated; absent for inventory only
	Source         string        `json:"source"`
	Digest         string        `json:"digest,omitempty"`
	Distro         string        `json:"distro,omitempty"` // e.g. "almalinux:9" — os-release hint for rpm matching
	Packages       []Package     `json:"packages"`
	Matches        []Match       `json:"matches,omitempty"`
	FilesSeen      int64         `json:"files_seen"`
	Timings        []StageTiming `json:"timings,omitempty"`
	Warnings       []string      `json:"warnings,omitempty"`
}

// ImageReport is the worker/processor contract. Older workers did not certify
// advisory coverage, so their reports cannot resolve outstanding findings.
type ImageReport struct {
	Digest string  `json:"digest"`
	Result *Result `json:"result"`
}

// ValidImageDigest accepts a SHA-256 image manifest digest.
func ValidImageDigest(digest string) bool {
	sum, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(sum) != 2*sha256.Size {
		return false
	}
	_, err := hex.DecodeString(sum)
	return err == nil
}

// ValidImageInventory checks that a report identifies an immutable image and
// that each advisory names a package and version present in that image.
func (r *Result) ValidImageInventory() bool {
	if !ValidImageDigest(r.Digest) || len(r.Packages) == 0 {
		return false
	}
	type component struct{ name, version string }
	installed := make(map[component]bool, len(r.Packages))
	for _, p := range r.Packages {
		if p.Name == "" || p.Version == "" {
			return false
		}
		installed[component{p.Name, p.Version}] = true
	}
	for _, m := range r.Matches {
		if m.VulnID == "" || !installed[component{m.PackageName, m.Version}] {
			return false
		}
	}
	return true
}

// fileRecord is what each layer contributes to the merge pass — minimal state
// (path → bytes) for package-relevant files only.
type fileRecord struct {
	Directory bool
	Link      string // symlink target inside the image root
	Warning   string // evidence could not be inspected within the scan budget
	Path      string
	Data      []byte
	Layer     int
	Deleted   bool // whiteout marker
	Opaque    bool // hide inherited descendants of this directory
	Shadow    bool // an upper entry replaces a lower file without adding inventory
	Kind      fileKind
}

// scanState accumulates the resolved file set + parsed packages.
type scanState struct {
	mu     sync.Mutex
	files  map[string]fileRecord // resolved image view (later layers win)
	pkgs   []Package
	warns  []string
	seen   int64
	distro string // e.g. "almalinux:9" — from /etc/os-release
}

func newScanState() *scanState {
	return &scanState{files: map[string]fileRecord{}}
}

// Whiteouts only affect lower layers, regardless of their tar entry order.
func (s *scanState) apply(records []fileRecord, layerIdx int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	hidden := make(map[string]bool)
	for _, r := range records {
		if r.Directory {
			delete(s.files, r.Path) // a directory can replace an old inventory file
		} else {
			hidden[r.Path] = true
		}
	}
	if len(hidden) > 0 {
		for name := range s.files {
			for ancestor := name; ; ancestor = path.Dir(ancestor) {
				if hidden[ancestor] {
					delete(s.files, name)
					break
				}
				if ancestor == "/" || ancestor == "." {
					break
				}
			}
		}
	}
	for _, r := range records {
		r.Layer = layerIdx
		if r.Directory || r.Deleted || r.Opaque || r.Shadow {
			continue
		}
		s.files[r.Path] = r
	}
}

// timings is a tiny stage-stopwatch shared by every entry point.
type timings struct {
	mu     sync.Mutex
	stages []StageTiming
}

func (t *timings) mark(stage string, start time.Time) {
	t.mu.Lock()
	t.stages = append(t.stages, StageTiming{Stage: stage, Millis: float64(time.Since(start).Microseconds()) / 1000})
	t.mu.Unlock()
}

// dedupePackages collapses identical (name,version,ecosystem) rows — the same
// package may surface from multiple detection paths (lockfile + buildinfo).
func dedupePackages(in []Package) []Package {
	sort.Slice(in, func(i, j int) bool {
		a, b := in[i], in[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		aInstalled := a.Source == installedMetadata || a.Source == "buildinfo"
		bInstalled := b.Source == installedMetadata || b.Source == "buildinfo"
		if aInstalled != bInstalled {
			return aInstalled
		}
		return a.Path < b.Path
	})
	out := in[:0]
	for _, p := range in {
		if len(out) > 0 {
			last := &out[len(out)-1]
			if p.Name == last.Name && p.Version == last.Version && p.Ecosystem == last.Ecosystem {
				// Identical components and their paths are adjacent after sorting.
				n := len(last.AdditionalPaths)
				if p.Path != "" && p.Path != last.Path && (n == 0 || last.AdditionalPaths[n-1] != p.Path) {
					last.AdditionalPaths = append(last.AdditionalPaths, p.Path)
				}
				continue
			}
		}
		out = append(out, p)
	}
	for i := range out {
		sort.Strings(out[i].AdditionalPaths)
	}
	return out
}
