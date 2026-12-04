package vulnscan

import (
	"context"
	"fmt"
	"strings"

	"github.com/usetelesis/images/backend/internal/osv"
)

// Matcher resolves advisory matches for a package inventory. The default is
// OSV's batch endpoint via the shared reposcan client.
type Matcher interface {
	Match(ctx context.Context, pkgs []Package) ([]Match, error)
}

// OSVMatcher adapts osv.OSVClient — one batch query per 1000 packages.
type OSVMatcher struct {
	Client *osv.OSVClient
	distro string
}

// SetDistro binds the os-release hint — rpm packages get their ecosystem
// remapped to the OSV distro name at query time.
func (m *OSVMatcher) SetDistro(d string) { m.distro = d }

func (m *OSVMatcher) Match(ctx context.Context, pkgs []Package) ([]Match, error) {
	if len(pkgs) == 0 {
		return nil, nil
	}
	client := m.Client
	if client == nil {
		client = osv.NewOSVClient()
	}
	deps := make([]osv.Dependency, 0, len(pkgs))
	installed := make(map[osv.Dependency][]Package)
	var unsupported int
	for _, p := range pkgs {
		eco := p.Ecosystem
		id, release, _ := strings.Cut(m.distro, ":")
		switch p.Source {
		case "dpkg":
			switch {
			case id == "debian" && release != "":
				eco = "Debian:" + release
			case id == "ubuntu" && release != "":
				eco = "Ubuntu:" + release
			default:
				unsupported++
				continue
			}
		case "apk":
			if id != "alpine" || !strings.Contains(release, ".") {
				unsupported++
				continue
			}
			eco = "Alpine:v" + release
		}
		if eco == "rpm" {
			eco = rpmToOSVEcosystem(m.distro)
			if eco == "rpm" {
				unsupported++
				continue
			}
		}
		dep := osv.Dependency{Ecosystem: eco, Name: p.Name, Version: p.Version}
		if p.SourceName != "" {
			dep.Name = p.SourceName
		}
		if p.SourceVersion != "" {
			dep.Version = p.SourceVersion
		}
		if len(installed[dep]) == 0 {
			deps = append(deps, dep)
		}
		installed[dep] = append(installed[dep], p)
	}
	vulns, err := client.QueryBatch(ctx, deps)
	var out []Match
	for _, v := range vulns {
		dep := osv.Dependency{Ecosystem: v.Ecosystem, Name: v.Package, Version: v.Version}
		for _, p := range installed[dep] {
			out = append(out, Match{VulnID: v.ID, Aliases: v.Aliases, Summary: v.Summary, Severity: v.Severity,
				PackageName: p.Name, Version: p.Version, Ecosystem: v.Ecosystem, Fixed: v.FixedVersion, Path: p.Path,
				AdvisoryPackage: dep.Name, AdvisoryVersion: dep.Version})
		}
	}
	if err == nil && unsupported > 0 {
		err = fmt.Errorf("no supported distribution release for %d installed packages", unsupported)
	}
	return out, err
}

// MatchAndAnnotate runs a matcher against a scan result and stamps matches in
// place — callers get one Result with both halves filled.
func MatchAndAnnotate(ctx context.Context, r *Result, m Matcher) error {
	if d, ok := m.(interface{ SetDistro(string) }); ok {
		d.SetDistro(r.Distro)
	}
	matches, err := m.Match(ctx, r.Packages)
	r.Matches = matches
	r.AdvisoryCheck = "complete"
	r.AdvisorySource = ""
	switch m.(type) {
	case *OSVMatcher:
		r.AdvisorySource = "osv"
	case *IndexMatcher:
		r.AdvisorySource = "offline-index"
		r.AdvisoryCheck = "estimated"
	}
	if err != nil || len(r.Warnings) > 0 || len(r.Packages) == 0 {
		r.AdvisoryCheck = "partial"
	}
	return err
}

// rpmToOSVEcosystem maps "almalinux:9" → the OSV ecosystem spelling.
func rpmToOSVEcosystem(distro string) string {
	id, ver, _ := strings.Cut(distro, ":")
	name := map[string]string{
		"almalinux":  "AlmaLinux",
		"rocky":      "Rocky Linux",
		"rockylinux": "Rocky Linux",
		"rhel":       "Red Hat",
		"redhat":     "Red Hat",
		"centos":     "CentOS",
		"fedora":     "Fedora",
		"azurelinux": "Azure Linux",
		"mariner":    "Azure Linux",
		"openEuler":  "openEuler",
	}[id]
	if name == "" {
		return "rpm"
	}
	if ver != "" {
		return name + ":" + ver
	}
	return name
}
