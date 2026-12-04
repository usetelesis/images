package lockinventory

import (
	"errors"
	"regexp"
	"strings"
)

var gemSpec = regexp.MustCompile(`^    ([a-zA-Z0-9_.-]+) \(([0-9]+(?:\.[0-9A-Za-z]+)*)(?:-[A-Za-z0-9_.-]+)?\)$`)

func gems(data []byte) ([]Pin, int, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var pins []Pin
	var gaps int
	var section string
	var specs, sawSpecs, remote, private bool
	for _, line := range lines {
		switch {
		case line == "":
			continue
		case line[0] != ' ':
			section = line
			specs, remote, private = false, false, false
		case strings.HasPrefix(line, "  remote: "):
			remote = true
			private = private || !publicURL(strings.TrimPrefix(line, "  remote: "), "https://rubygems.org")
		case line == "  specs:":
			specs, sawSpecs = true, true
		case specs && strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "     "):
			match := gemSpec.FindStringSubmatch(line)
			if section != "GEM" || !remote || private || match == nil {
				gaps++
				continue
			}
			pins = append(pins, Pin{match[1], match[2]})
		}
	}
	if !sawSpecs {
		return nil, 0, errors.New("missing Gemfile.lock specs")
	}
	return pins, gaps, nil
}
