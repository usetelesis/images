package npm

import (
	"bufio"
	"bytes"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var berryMetadata = regexp.MustCompile("(?m)^(?:__metadata|\"__metadata\"|'__metadata')[ \t]*:")

func parseBerry(doc map[string]*yaml.Node, pins *lockPins) error {
	meta, ok := mapping(doc["__metadata"])
	version, err := strconv.Atoi(scalar(meta["version"]))
	if !ok || err != nil || version < 4 || version > 10 {
		return errors.New("unsupported or missing Yarn lockfile version")
	}
	for descriptor, node := range doc {
		if descriptor == "__metadata" {
			continue
		}
		fields, ok := mapping(node)
		name, reference, valid := splitReference(scalar(fields["resolution"]))
		if !ok || !valid {
			pins.unresolved++
			continue
		}
		if strings.HasPrefix(reference, "workspace:") || strings.HasPrefix(reference, "link:") {
			continue
		}
		version, registry := strings.CutPrefix(reference, "npm:")
		pkg, exact := exactPackage(name, version)
		if !registry || !exact || scalar(fields["version"]) != version {
			pins.unresolved++
			continue
		}
		pins.packages[pkg] = true
	}
	return nil
}

type classicEntry struct {
	header, version, resolved string
	invalid                   bool
}

func parseClassic(data []byte, pins *lockPins) error {
	var entry classicEntry
	hasHeader, blocks := false, 0
	lines := bufio.NewScanner(bytes.NewReader(data))
	lines.Buffer(make([]byte, 4096), MaxLockfileBytes+1)
	for lines.Scan() {
		line := strings.TrimRight(lines.Text(), "\r \t")
		switch {
		case line == "":
		case strings.HasPrefix(line, "#"):
			hasHeader = hasHeader || line == "# yarn lockfile v1"
		case line[0] != ' ' && line[0] != '\t':
			entry.record(pins)
			header, ok := strings.CutSuffix(line, ":")
			entry = classicEntry{header: header, invalid: !ok}
			blocks++
		case entry.header == "":
			return errors.New("invalid Yarn Classic lockfile structure")
		default:
			// Only direct scalar fields belong to this entry. Nested
			// dependency declarations may themselves be called version.
			line, ok := strings.CutPrefix(line, "  ")
			if !ok {
				entry.invalid = true
				continue
			}
			key, value, ok := strings.Cut(line, " ")
			if ok && (key == "version" || key == "resolved") {
				value = strings.TrimSpace(value)
				if strings.HasPrefix(value, "\"") {
					var err error
					value, err = strconv.Unquote(value)
					entry.invalid = entry.invalid || err != nil
				}
				field := &entry.version
				if key == "resolved" {
					field = &entry.resolved
				}
				entry.invalid = entry.invalid || *field != "" || value == ""
				*field = value
			}
		}
	}
	entry.record(pins)
	if lines.Err() != nil || (blocks == 0 && !hasHeader) {
		return errors.New("invalid or empty Yarn Classic lockfile")
	}
	return nil
}

func (entry classicEntry) record(pins *lockPins) {
	if entry.header == "" && !entry.invalid {
		return
	}
	name, ok := classicName(entry.header)
	pkg, exact := exactPackage(name, entry.version)
	if entry.invalid || !ok || !exact || (entry.resolved != "" && !registryTarball(entry.resolved, pkg, false)) {
		pins.unresolved++
		return
	}
	pins.packages[pkg] = true
}

func classicName(header string) (string, bool) {
	var canonical string
	for header != "" {
		var selector string
		if header[0] == '"' {
			quoted, err := strconv.QuotedPrefix(header)
			if err != nil {
				return "", false
			}
			selector, _ = strconv.Unquote(quoted)
			header = strings.TrimSpace(header[len(quoted):])
		} else {
			selector, _, _ = strings.Cut(header, ",")
			header = header[len(selector):]
		}
		name, ref, ok := splitReference(strings.TrimSpace(selector))
		if target, alias := strings.CutPrefix(ref, "npm:"); alias {
			if real, realRef, valid := splitReference(target); valid {
				name, ref = real, realRef
			} else {
				ref = target
			}
		}
		if !ok || ref == "" || strings.ContainsAny(ref, ":/#@\\") || (canonical != "" && canonical != name) {
			return "", false
		}
		canonical = name
		if header != "" {
			rest, ok := strings.CutPrefix(header, ",")
			header = strings.TrimSpace(rest)
			if !ok || header == "" {
				return "", false
			}
		}
	}
	return canonical, canonical != ""
}
