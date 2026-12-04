package lockinventory

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

var composerName = regexp.MustCompile(`^[a-z0-9]([a-z0-9_.-]*[a-z0-9])?/[a-z0-9]([a-z0-9_.-]*[a-z0-9])?$`)
var composerVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,3}([-._]?(alpha|beta|RC|rc|patch|pl|p|a|b)[.-]?[0-9]*)?(\+[0-9A-Za-z.-]+)?$`)

func composer(data []byte) ([]Pin, int, error) {
	type entry struct {
		Name, Version string
		Notify        string `json:"notification-url"`
		Dist          struct{ Type string }
	}
	var lock struct {
		Packages []entry
		Dev      []entry `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &lock); err != nil || lock.Packages == nil {
		return nil, 0, errors.New("invalid composer.lock package list")
	}
	var pins []Pin
	var gaps int
	for _, group := range [][]entry{lock.Packages, lock.Dev} {
		for _, p := range group {
			version := strings.TrimPrefix(p.Version, "v")
			if !publicURL(p.Notify, "https://packagist.org/downloads") || p.Dist.Type == "path" || !composerName.MatchString(p.Name) || !composerVersion.MatchString(version) {
				gaps++
				continue
			}
			pins = append(pins, Pin{p.Name, version})
		}
	}
	return pins, gaps, nil
}
