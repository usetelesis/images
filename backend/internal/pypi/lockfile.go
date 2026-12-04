package pypi

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
)

// ParseLockfile reports incomplete coverage alongside the coordinates it could read.
func ParseLockfile(data []byte, file string) ([]Pin, error) {
	switch path.Base(file) {
	case "requirements.txt":
		pins, unresolved := Requirements(data)
		if unresolved > 0 {
			return pins, fmt.Errorf("could not determine every Python dependency version (%d unresolved)", unresolved)
		}
		return pins, nil
	case "uv.lock", "poetry.lock":
		return parseTOMLLock(data, path.Base(file))
	case "Pipfile.lock":
		return parsePipfile(data)
	default:
		return nil, errors.New("unsupported Python lockfile format")
	}
}

type pipenvSource struct {
	Name string
	URL  string
}

func parsePipfile(data []byte) ([]Pin, error) {
	var groups map[string]json.RawMessage
	if err := json.Unmarshal(data, &groups); err != nil {
		return nil, errors.New("invalid Pipfile.lock JSON")
	}
	var sourcesList []pipenvSource
	if raw, ok := groups["_meta"]; ok {
		var meta struct{ Sources json.RawMessage }
		if err := json.Unmarshal(raw, &meta); err != nil || string(raw) == "null" {
			return nil, errors.New("invalid Pipfile.lock metadata")
		}
		if meta.Sources != nil {
			if err := json.Unmarshal(meta.Sources, &sourcesList); err != nil || len(sourcesList) == 0 {
				return nil, errors.New("invalid Pipfile.lock sources")
			}
		}
		delete(groups, "_meta")
	}
	if len(groups) == 0 {
		return nil, errors.New("missing dependency groups in Pipfile.lock")
	}
	// Older lockfiles can omit sources. An unqualified pin in a lock that
	// declares private sources cannot establish a public package identity.
	sources := make(map[string]bool, len(sourcesList))
	unqualified := true
	for _, source := range sourcesList {
		public := publicIndex(source.URL)
		_, duplicate := sources[source.Name]
		sources[source.Name] = public && source.Name != "" && !duplicate
		unqualified = unqualified && sources[source.Name]
	}

	seen := make(map[Pin]bool)
	unresolved := 0
	for _, group := range groups {
		var entries map[string]json.RawMessage
		if err := json.Unmarshal(group, &entries); err != nil || entries == nil {
			unresolved++
			continue
		}
		for name, raw := range entries {
			pin, ok := pipenvPin(name, raw, sources, unqualified)
			if !ok {
				unresolved++
				continue
			}
			seen[pin] = true
		}
	}
	pins := slices.Collect(maps.Keys(seen))
	slices.SortFunc(pins, func(a, b Pin) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version))
	})
	if unresolved != 0 {
		return pins, fmt.Errorf("could not verify every Pipfile.lock entry (%d unresolved)", unresolved)
	}
	return pins, nil
}

func pipenvPin(name string, raw json.RawMessage, sources map[string]bool, unqualified bool) (Pin, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return Pin{}, false
	}
	var version string
	public := unqualified
	for key, value := range fields {
		switch key {
		case "version":
			if err := json.Unmarshal(value, &version); err != nil {
				return Pin{}, false
			}
		case "index":
			var index string
			if err := json.Unmarshal(value, &index); err != nil {
				return Pin{}, false
			}
			public = index != "" && sources[index]
		case "editable":
			if string(value) != "false" {
				return Pin{}, false
			}
		case "hashes", "markers", "extras":
			// These qualify a registry pin without changing its source.
		default:
			// VCS, file, path and editable entries can name a different
			// distribution even when they also contain an exact version.
			return Pin{}, false
		}
	}
	if !public {
		return Pin{}, false
	}
	return ExactPin(name, version)
}
