package vulnscan

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/mail"
	"strings"

	"github.com/Masterminds/semver/v3"

	"github.com/usetelesis/images/backend/internal/npm"
	"github.com/usetelesis/images/backend/internal/pypi"
)

const installedMetadata = "installed-metadata"

func parseNodeManifest(data []byte, file string) ([]Package, error) {
	var manifest struct{ Name, Version string }
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, errors.New("invalid installed npm manifest")
	}
	if !npm.ValidName(manifest.Name) {
		return nil, errors.New("installed npm manifest has no valid package name")
	}
	version := strings.TrimPrefix(manifest.Version, "v")
	if _, err := semver.StrictNewVersion(version); err != nil {
		return nil, errors.New("installed npm manifest has no concrete version")
	}
	return []Package{{Name: manifest.Name, Version: version, Ecosystem: "npm", Source: installedMetadata, Path: file}}, nil
}

func parsePythonMetadata(data []byte, file string) ([]Package, error) {
	message, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("invalid installed Python metadata headers")
	}
	if len(message.Header["Name"]) != 1 || len(message.Header["Version"]) != 1 {
		return nil, errors.New("installed Python metadata requires one Name and one Version header")
	}
	name := pypi.NormalizeName(message.Header.Get("Name"))
	version := message.Header.Get("Version")
	if name == "" || !pypi.ValidVersion(version) {
		return nil, errors.New("installed Python metadata has an invalid package name or version")
	}
	return []Package{{Name: name, Version: version, Ecosystem: "PyPI", Source: installedMetadata, Path: file}}, nil
}
