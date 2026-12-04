package vulnscan

import (
	"bufio"
	"bytes"
	"debug/buildinfo"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/usetelesis/images/backend/internal/lockinventory"

	"github.com/usetelesis/images/backend/internal/cargo"
	"github.com/usetelesis/images/backend/internal/npm"
	"github.com/usetelesis/images/backend/internal/pypi"
)

// walkPackageRecords processes complete paragraphs and preserves verified packages
// when another paragraph lacks the fields needed to identify it.
func walkPackageRecords(data []byte, source string, field func(string), finish func() bool) error {
	s := bufio.NewScanner(bytes.NewReader(data))
	s.Buffer(make([]byte, 64<<10), 4<<20)
	present := false
	gaps := 0
	flush := func() {
		if present && !finish() {
			gaps++
		}
		present = false
	}
	for s.Scan() {
		if len(s.Bytes()) == 0 {
			flush()
			continue
		}
		present = true
		field(s.Text())
	}
	if err := s.Err(); err != nil {
		return err
	}
	flush()
	if gaps > 0 {
		return fmt.Errorf("could not verify %d %s package records", gaps, source)
	}
	return nil
}

var dpkgSource = regexp.MustCompile(`^([^()[:space:]]+)(?:[[:space:]]+\(([^()[:space:]]+)\))?$`)

func parseDpkgStatus(data []byte, path string) ([]Package, error) {
	var pkgs []Package
	var name, version, src, status string
	var hasStatus bool
	err := walkPackageRecords(data, "dpkg", func(line string) {
		field, value, _ := strings.Cut(line, ":")
		switch field {
		case "Package":
			name = strings.TrimSpace(value)
		case "Version":
			version = strings.TrimSpace(value)
		case "Source":
			src = strings.TrimSpace(value)
		case "Status":
			status = strings.TrimSpace(value)
			hasStatus = true
		}
	}, func() bool {
		p := Package{Name: name, Version: version, Ecosystem: "Debian", Source: "dpkg", PkgType: "os", Path: path}
		source, state, explicit := src, status, hasStatus
		name, version, src, status, hasStatus = "", "", "", "", false
		if explicit {
			fields := strings.Fields(state)
			if len(fields) != 3 {
				return false
			}
			switch fields[2] {
			case "config-files", "not-installed":
				return true
			case "installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending":
			default:
				return false
			}
		}
		if p.Name == "" || p.Version == "" {
			return false
		}
		if source != "" {
			m := dpkgSource.FindStringSubmatch(source)
			if m == nil {
				return false
			}
			p.SourceName, p.SourceVersion = m[1], m[2]
		}
		pkgs = append(pkgs, p)
		return true
	})
	return pkgs, err
}

func parseApkInstalled(data []byte, path string) ([]Package, error) {
	var pkgs []Package
	var name, version, origin string
	err := walkPackageRecords(data, "apk", func(line string) {
		field, value, _ := strings.Cut(line, ":")
		switch field {
		case "P":
			name = value
		case "V":
			version = value
		case "o":
			origin = value
		}
	}, func() bool {
		p := Package{Name: name, Version: version, Ecosystem: "Alpine", Source: "apk", PkgType: "os", Path: path, SourceName: origin}
		name, version, origin = "", "", ""
		if p.Name == "" || p.Version == "" {
			return false
		}
		pkgs = append(pkgs, p)
		return true
	})
	return pkgs, err
}

func parsePackageLock(data []byte, path string) ([]Package, error) {
	locked, err := npm.ParseLockfile(data, path)
	var pkgs []Package
	for _, p := range locked {
		pkgs = append(pkgs, Package{Name: p.Name, Version: p.Version, Ecosystem: "npm", Source: "lockfile", Path: path})
	}
	return pkgs, err
}

// parseGoMod handles go.sum (one `module version hash` per line) and go.mod
// (require blocks).
func parseGoMod(data []byte, path string) ([]Package, error) {
	var pkgs []Package
	s := bufio.NewScanner(bytes.NewReader(data))
	base := path[strings.LastIndex(path, "/")+1:]
	if base == "go.sum" {
		for s.Scan() {
			fields := strings.Fields(s.Text())
			if len(fields) < 2 || strings.HasSuffix(fields[1], "/go.mod") {
				continue // /go.mod lines are hash-only entries for the same module
			}
			pkgs = append(pkgs, Package{Name: fields[0], Version: fields[1], Ecosystem: "Go", Source: "lockfile", Path: path})
		}
		return pkgs, s.Err()
	}
	// go.mod — require blocks and single-line requires.
	inRequire := false
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if strings.HasPrefix(line, "require (") {
			inRequire = true
			continue
		}
		if inRequire && line == ")" {
			inRequire = false
			continue
		}
		if inRequire || strings.HasPrefix(line, "require ") {
			fields := strings.Fields(strings.TrimPrefix(line, "require "))
			if len(fields) >= 2 && !strings.HasPrefix(fields[0], "//") {
				pkgs = append(pkgs, Package{Name: fields[0], Version: fields[1], Ecosystem: "Go", Source: "lockfile", Path: path})
			}
		}
	}
	return pkgs, s.Err()
}

func parsePythonLock(data []byte, path string) ([]Package, error) {
	pins, err := pypi.ParseLockfile(data, path)
	var pkgs []Package
	for _, pin := range pins {
		pkgs = append(pkgs, Package{Name: pin.Name, Version: pin.Version, Ecosystem: "PyPI", Source: "lockfile", Path: path})
	}
	return pkgs, err
}

func parseCargoLock(data []byte, path string) ([]Package, error) {
	pins, err := cargo.ParseLockfile(data)
	var pkgs []Package
	for _, p := range pins {
		pkgs = append(pkgs, Package{Name: p.Name, Version: p.Version, Ecosystem: "crates.io", Source: "lockfile", Path: path})
	}
	return pkgs, err
}

func parseRegistryLock(data []byte, path string) ([]Package, error) {
	ecosystem, pins, err := lockinventory.Parse(data, path)
	var packages []Package
	for _, p := range pins {
		packages = append(packages, Package{Ecosystem: ecosystem, Name: p.Name, Version: p.Version, Path: path, Source: "lockfile"})
	}
	return packages, err
}

// pomXMLProject is the Maven coordinate subset we need.
type pomXMLProject struct {
	Dependencies []struct {
		GroupID    string `xml:"groupId"`
		ArtifactID string `xml:"artifactId"`
		Version    string `xml:"version"`
	} `xml:"dependencies>dependency"`
	Properties map[string]string `xml:"-"` // unresolved ${} values handled below
}

var propRe = regexp.MustCompile(`<([\w.-]+)>([^<]+)</[\w.-]+>`)

func parsePomXML(data []byte, path string) ([]Package, error) {
	var pom pomXMLProject
	if err := xml.Unmarshal(data, &pom); err != nil {
		return nil, fmt.Errorf("pom: %w", err)
	}
	// ${prop} versions resolve against <properties>.
	props := map[string]string{}
	if i := bytes.Index(data, []byte("<properties>")); i >= 0 {
		if j := bytes.Index(data[i:], []byte("</properties>")); j > 0 {
			for _, m := range propRe.FindAllSubmatch(data[i:i+j], -1) {
				props[string(m[1])] = string(m[2])
			}
		}
	}
	var pkgs []Package
	for _, d := range pom.Dependencies {
		v := d.Version
		if strings.HasPrefix(v, "${") {
			v = props[strings.TrimSuffix(strings.TrimPrefix(v, "${"), "}")]
		}
		if d.GroupID == "" || d.ArtifactID == "" || v == "" || strings.Contains(v, "${") {
			continue
		}
		pkgs = append(pkgs, Package{
			Name:      d.GroupID + ":" + d.ArtifactID,
			Version:   v,
			Ecosystem: "Maven",
			Source:    "lockfile",
			Path:      path,
		})
	}
	return pkgs, nil
}

// isBinaryFile detects ELF/PE/Mach-O binaries by magic — the 4-byte gate
// before we hold a full binary payload for buildinfo extraction.
func isBinaryFile(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch {
	case b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F': // ELF
		return true
	case b[0] == 'M' && b[1] == 'Z': // PE
		return true
	case b[0] == 0xcf && b[1] == 0xfa, // Mach-O 64 LE
		b[0] == 0xce && b[1] == 0xfa, // Mach-O 32 BE
		b[0] == 0xfe && b[1] == 0xed, // Mach-O 32 LE
		b[0] == 0xca && b[1] == 0xfe: // Mach-O fat / Go binaries on Darwin
		return true
	}
	return false
}

// Go binary build records use release tags, while advisories use semantic versions.
var goRelease = regexp.MustCompile(`^go([0-9]+\.[0-9]+)(\.[0-9]+)?(?:(rc|beta)([0-9]+))?$`)

func goLibraryVersion(tag string) string {
	parts := goRelease.FindStringSubmatch(tag)
	if parts == nil {
		return ""
	}
	version := "v" + parts[1] + parts[2]
	if parts[2] == "" {
		version += ".0"
	}
	if parts[3] != "" {
		version += "-" + parts[3] + "." + parts[4]
	}
	return version
}

func parseBuildInfo(r io.ReaderAt, path string) ([]Package, error) {
	bi, err := buildinfo.Read(r)
	if err != nil {
		return nil, nil // Native executables need not carry Go metadata.
	}
	return buildPackages(bi, path)
}

func buildPackages(bi *debug.BuildInfo, path string) ([]Package, error) {
	var pkgs []Package
	add := func(name, version string) {
		pkgs = append(pkgs, Package{Name: name, Version: version, Ecosystem: "Go", Source: "buildinfo", Path: path})
	}
	unresolved := 0
	if version := goLibraryVersion(bi.GoVersion); version != "" {
		add("stdlib", version)
	} else {
		unresolved++
	}
	addModule := func(m *debug.Module) {
		if m.Replace != nil {
			m = m.Replace
		}
		if m.Path == "" || m.Version == "" || m.Version == "(devel)" {
			unresolved++
			return
		}
		add(m.Path, m.Version)
	}
	if bi.Main.Path != "" && (bi.Main.Replace != nil || (bi.Main.Version != "" && bi.Main.Version != "(devel)")) {
		addModule(&bi.Main)
	}
	for _, dep := range bi.Deps {
		if dep != nil {
			addModule(dep)
		}
	}
	if unresolved > 0 {
		return pkgs, fmt.Errorf("could not determine every Go build dependency version (%d unresolved)", unresolved)
	}
	return pkgs, nil
}

// numericVersion compares two version strings numerically-ish — sufficient
// for advisory range matching on semver and semver-like versions.
func numericVersion(v string) []int {
	parts := strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' || r == '+' })
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			break // stop at first non-numeric segment (pre-release tags etc.)
		}
		out = append(out, n)
	}
	return out
}
