package pypi

import (
	"fmt"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

func publicIndex(url string) bool {
	switch strings.TrimSuffix(url, "/") {
	case "https://pypi.org/simple", "https://pypi.python.org/simple":
		return true
	}
	return false
}

type lockedDistribution struct {
	Name    string
	Version string
	Source  map[string]any
}

func (d lockedDistribution) publicSource(file string) bool {
	if file == "uv.lock" {
		url, _ := d.Source["registry"].(string)
		return len(d.Source) == 1 && publicIndex(url)
	}
	if d.Source == nil {
		return true // Poetry omits the source for the default PyPI index.
	}
	url, _ := d.Source["url"].(string)
	return d.Source["type"] == "legacy" && publicIndex(url)
}

func parseTOMLLock(data []byte, file string) ([]Pin, error) {
	var lock struct {
		Version int
		Package []lockedDistribution
	}
	if err := toml.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("invalid %s TOML", file)
	}
	if file == "uv.lock" && lock.Version != 1 {
		return nil, fmt.Errorf("unsupported uv.lock schema version %d", lock.Version)
	}
	if lock.Package == nil {
		return nil, fmt.Errorf("missing package list in %s", file)
	}
	var pins []Pin
	seen := make(map[Pin]bool)
	unresolved := 0
	for _, entry := range lock.Package {
		// A virtual project contributes dependencies but is never installed.
		if dir, ok := entry.Source["virtual"].(string); file == "uv.lock" && ok && dir != "" && len(entry.Source) == 1 {
			continue
		}
		pin := Pin{NormalizeName(entry.Name), entry.Version}
		if pin.Name == "" || !ValidVersion(pin.Version) || !entry.publicSource(file) {
			unresolved++
			continue
		}
		if !seen[pin] {
			seen[pin] = true
			pins = append(pins, pin)
		}
	}
	if unresolved > 0 {
		return pins, fmt.Errorf("could not verify every %s entry (%d unresolved)", file, unresolved)
	}
	return pins, nil
}
