package npm

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/Masterminds/semver/v3"
	"gopkg.in/yaml.v3"
)

// MaxLockfileBytes bounds the untrusted input parsed by all scan entry points.
const MaxLockfileBytes = 4 << 20

func IsLockfile(file string) bool {
	switch path.Base(file) {
	case "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock":
		return true
	}
	return false
}

// ParseLockfile returns every verified pin even when other resolutions are incomplete.
func ParseLockfile(data []byte, file string) ([]Package, error) {
	if len(data) > MaxLockfileBytes {
		return nil, fmt.Errorf("inventory file exceeds %d bytes", MaxLockfileBytes)
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	pins := &lockPins{packages: make(map[Package]bool)}
	var err error
	switch path.Base(file) {
	case "package-lock.json", "npm-shrinkwrap.json":
		err = parseNPMJSON(data, pins)
	case "pnpm-lock.yaml":
		err = parseYAML(data, pins, parsePNPM, true)
	case "yarn.lock":
		if berryMetadata.Match(data) {
			err = parseYAML(data, pins, parseBerry, false)
		} else {
			err = parseClassic(data, pins)
		}
	default:
		return nil, errors.New("unknown JavaScript lockfile")
	}
	out := slices.Collect(maps.Keys(pins.packages))
	slices.SortFunc(out, func(a, b Package) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version))
	})
	if pins.unresolved > 0 {
		err = errors.Join(err, fmt.Errorf("could not verify all lockfile entries (%d unresolved)", pins.unresolved))
	}
	return out, err
}

type lockPins struct {
	packages   map[Package]bool
	unresolved int
}

func exactPackage(name, version string) (Package, bool) {
	if !ValidName(name) {
		return Package{}, false
	}
	if _, err := semver.StrictNewVersion(version); err != nil {
		return Package{}, false
	}
	return Package{name, version}, true
}

// splitReference splits after the package name, keeping a scoped name or alias intact.
func splitReference(s string) (name, ref string, ok bool) {
	if len(s) < 2 {
		return "", "", false
	}
	rest, ref, ok := strings.Cut(s[1:], "@")
	name = s[:1] + rest
	return name, ref, ok && ref != "" && ValidName(name)
}

// Read the YAML tree without expanding aliases or including input values in errors.
func parseYAML(data []byte, pins *lockPins, parse func(map[string]*yaml.Node, *lockPins) error, multi bool) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var result error
	for i := 0; ; i++ {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) && i > 0 {
			return result
		}
		if err != nil || len(doc.Content) != 1 {
			return errors.Join(result, fmt.Errorf("invalid lockfile YAML in document %d", i+1))
		}
		if !multi && i > 0 {
			return errors.New("unexpected additional lockfile document")
		}
		fields, ok := mapping(doc.Content[0])
		if !ok {
			return errors.New("invalid lockfile mapping")
		}
		result = errors.Join(result, parse(fields, pins))
	}
}

func mapping(n *yaml.Node) (map[string]*yaml.Node, bool) {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, false
	}
	out := make(map[string]*yaml.Node, len(n.Content)/2)
	for i := 0; i < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode || k.ShortTag() == "!!merge" || out[k.Value] != nil {
			return nil, false
		}
		out[k.Value] = n.Content[i+1]
	}
	return out, true
}

func scalar(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}
