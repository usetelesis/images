package lockinventory

import (
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/Masterminds/semver/v3"
	"gopkg.in/yaml.v3"
)

var pubName = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

func pub(data []byte) ([]Pin, int, error) {
	var lock struct {
		Packages map[string]struct {
			Source, Version string
			Description     yaml.Node
		}
	}
	if err := yaml.Unmarshal(data, &lock); err != nil || lock.Packages == nil {
		return nil, 0, errors.New("invalid pubspec.lock package list")
	}
	var pins []Pin
	var gaps int
	for name, entry := range lock.Packages {
		var desc struct{ Name, URL string }
		_, err := semver.StrictNewVersion(entry.Version)
		if entry.Source != "hosted" || err != nil || !pubName.MatchString(name) ||
			entry.Description.Decode(&desc) != nil || desc.Name != name ||
			(!publicURL(desc.URL, "https://pub.dev") && !publicURL(desc.URL, "https://pub.dartlang.org")) {
			gaps++
			continue
		}
		pins = append(pins, Pin{name, entry.Version})
	}
	slices.SortFunc(pins, func(a, b Pin) int { return strings.Compare(a.Name, b.Name) })
	return pins, gaps, nil
}
