// Package pypi reads Python package coordinates without resolving dependencies.
package pypi

import (
	"regexp"
	"strings"
)

var (
	namePattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	separators  = regexp.MustCompile(`[-_.]+`)
	// PEP 440 release, pre-release, post-release, development and local segments.
	versionPattern = regexp.MustCompile(`(?i)^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?(?:-[0-9]+|[-_.]?(?:post|rev|r)[-_.]?[0-9]*)?(?:[-_.]?dev[-_.]?[0-9]*)?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$`)
	requirement    = regexp.MustCompile(`^([A-Za-z0-9._-]+)(?:\[[A-Za-z0-9._,\s-]+\])?\s*(==.*)$`)
	trailingOption = regexp.MustCompile(`\s+(?:#|--hash=)`)
	continuations  = strings.NewReplacer("\\\r\n", " ", "\\\n", " ")
)

func NormalizeName(name string) string {
	if !namePattern.MatchString(name) {
		return ""
	}
	return separators.ReplaceAllString(strings.ToLower(name), "-")
}

func ValidVersion(version string) bool { return versionPattern.MatchString(version) }

type Pin struct{ Name, Version string }

func ExactPin(name, spec string) (Pin, bool) {
	name = NormalizeName(name)
	version, ok := strings.CutPrefix(strings.TrimSpace(spec), "==")
	version = strings.TrimSpace(version)
	if !ok || name == "" || !ValidVersion(version) {
		return Pin{}, false
	}
	return Pin{name, version}, true
}

// Requirements returns exact declared versions and counts entries which need a
// resolver. Environment markers describe declarations, not installed evidence.
func Requirements(data []byte) (pins []Pin, unresolved int) {
	publicSources := true
	for line := range strings.SplitSeq(continuations.Replace(string(data)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Includes and editable installs need external input. Other pip options
		// do not declare a dependency, but can change where all pins resolve.
		if strings.HasPrefix(line, "-") {
			if !allowsPublicPins(line) {
				publicSources = false
			}
			switch {
			case strings.HasPrefix(line, "-r"), strings.HasPrefix(line, "-c"), strings.HasPrefix(line, "-e"),
				strings.HasPrefix(line, "--requirement"), strings.HasPrefix(line, "--constraint"), strings.HasPrefix(line, "--editable"):
				unresolved++
			}
			continue
		}
		line, _, _ = strings.Cut(line, ";")
		if span := trailingOption.FindStringIndex(line); span != nil {
			line = line[:span[0]]
		}
		if m := requirement.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			if pin, ok := ExactPin(m[1], m[2]); ok {
				pins = append(pins, pin)
				continue
			}
		}
		unresolved++
	}
	if !publicSources {
		return nil, unresolved + len(pins)
	}
	return pins, unresolved
}

// Pip reads index and find-links options for the whole requirements file.
func allowsPublicPins(line string) bool {
	fields := strings.Fields(line)
	for i, field := range fields {
		if strings.HasPrefix(field, "#") {
			break
		}
		option, value, assigned := strings.Cut(field, "=")
		switch {
		case option == "--no-index", option == "--find-links", strings.HasPrefix(option, "-f"):
			return false
		case option == "--index-url", option == "--extra-index-url", option == "-i":
			if !assigned && i+1 < len(fields) {
				value = fields[i+1]
			}
		case strings.HasPrefix(option, "-i"):
			value = strings.TrimPrefix(field, "-i")
		default:
			continue
		}
		if !publicIndex(strings.Trim(value, "\"'")) {
			return false
		}
	}
	return true
}
