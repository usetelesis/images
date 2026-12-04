package vulnscan

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/usetelesis/images/backend/internal/sbom"
)

// ImageSBOM binds a component inventory to the manifest that supplied its bytes.
func ImageSBOM(r *Result, observedAt time.Time, status string) ([]byte, error) {
	if r == nil || r.Source == "" || !r.ValidImageInventory() {
		return nil, fmt.Errorf("image inventory has no verified digest or package evidence")
	}
	name := r.Source
	if p, ok := strings.CutPrefix(name, "tarball:"); ok {
		name = filepath.Base(p)
	}
	subject := sbom.Component{Type: "container", Name: name, Version: r.Digest,
		Hashes: []sbom.Hash{{Algorithm: "SHA-256", Content: strings.TrimPrefix(r.Digest, "sha256:")}}}
	if status == "" && len(r.Warnings) > 0 {
		status = "partial"
	}
	var properties []sbom.Property
	for _, p := range []sbom.Property{{Name: "telesis:scan:status", Value: status}, {Name: "telesis:advisory:check", Value: r.AdvisoryCheck}, {Name: "telesis:distribution", Value: r.Distro}} {
		if p.Value != "" {
			properties = append(properties, p)
		}
	}
	if len(r.Warnings) > 0 {
		properties = append(properties, sbom.Property{Name: "telesis:scan:warning-count", Value: strconv.Itoa(len(r.Warnings))})
	}
	pkgs := make([]sbom.Package, 0, len(r.Packages))
	for _, p := range r.Packages {
		pkgs = append(pkgs, sbom.Package{Name: p.Name, Version: p.Version, Ecosystem: p.Ecosystem, Distro: r.Distro,
			Path: p.Path, Source: p.Source, AdditionalPaths: p.AdditionalPaths, SourceName: p.SourceName, SourceVersion: p.SourceVersion})
	}
	return sbom.Encode(subject, observedAt, properties, pkgs)
}
