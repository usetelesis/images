// Package osv queries the Open Source Vulnerabilities service.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	osvBatchURL   = "https://api.osv.dev/v1/querybatch"
	osvBatchMax   = 1000
	osvHTTPBudget = 30 * time.Second
)

// OSVQuerier resolves dependency vulnerabilities. The live implementation
// hits api.osv.dev; tests substitute a fake.
type OSVQuerier interface {
	QueryBatch(ctx context.Context, deps []Dependency) ([]Vulnerability, error)
}

// OSVClient is the live OSV.dev implementation.
type OSVClient struct {
	HTTP *http.Client
	URL  string // overridable for tests

}

func NewOSVClient() *OSVClient {
	return &OSVClient{
		HTTP: &http.Client{Timeout: osvHTTPBudget},
		URL:  osvBatchURL,
	}
}

type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

type osvVuln struct {
	ID         string   `json:"id"`
	Summary    string   `json:"summary"`
	Details    string   `json:"details"`
	Aliases    []string `json:"aliases"`
	Published  string   `json:"published"`
	Modified   string   `json:"modified"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Fixed        string `json:"fixed,omitempty"`
				Introduced   string `json:"introduced,omitempty"`
				LastAffected string `json:"last_affected,omitempty"`
			} `json:"events"`
		} `json:"ranges"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
		EcosystemSpecific struct {
			Imports []struct {
				Path    string   `json:"path"`
				Symbols []string `json:"symbols"`
			} `json:"imports"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

// QueryBatch resolves vulns for deps in ≤1000-query batches.
func (c *OSVClient) QueryBatch(ctx context.Context, deps []Dependency) ([]Vulnerability, error) {
	var out []Vulnerability
	for i := 0; i < len(deps); i += osvBatchMax {
		batch := deps[i:min(i+osvBatchMax, len(deps))]
		vulns, err := c.queryBatch(ctx, batch)
		out = append(out, vulns...)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

type osvPage struct {
	Vulns []struct {
		ID string `json:"id"`
	} `json:"vulns"`
	Next string `json:"next_page_token"`
}

func (c *OSVClient) fetchPage(ctx context.Context, queries []osvQuery) ([]osvPage, error) {
	payload, err := json.Marshal(struct {
		Queries []osvQuery `json:"queries"`
	}{queries})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "telesis-reposcan")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv querybatch: HTTP %d", resp.StatusCode)
	}
	var page struct {
		Results []osvPage `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		return nil, err
	}
	if len(page.Results) != len(queries) {
		return nil, fmt.Errorf("osv querybatch returned %d rows for %d packages", len(page.Results), len(queries))
	}
	return page.Results, nil
}

func (c *OSVClient) queryBatch(ctx context.Context, deps []Dependency) ([]Vulnerability, error) {
	type match struct {
		dep Dependency
		id  string
	}
	var matches []match
	uniq := map[string]bool{}
	queries := make([]osvQuery, len(deps))
	indices := make([]int, len(deps))
	for i, d := range deps {
		queries[i].Package.Name = d.Name
		queries[i].Package.Ecosystem = d.Ecosystem
		queries[i].Version = d.Version
		indices[i] = i
	}
	type pageKey struct {
		index int
		token string
	}
	tokens := map[pageKey]bool{}
	seen := map[pageKey]bool{}
	var lookupErr error
	for page := 0; len(queries) > 0; page++ {
		if page >= 64 {
			lookupErr = fmt.Errorf("osv pagination limit reached")
			break
		}
		rows, err := c.fetchPage(ctx, queries)
		if err != nil {
			lookupErr = err
			break
		}
		var next []osvQuery
		var nextIndices []int
		for i, row := range rows {
			index := indices[i]
			for _, v := range row.Vulns {
				if v.ID == "" {
					lookupErr = fmt.Errorf("osv returned an empty advisory ID")
					continue
				}
				k := pageKey{index, v.ID}
				if !seen[k] {
					matches = append(matches, match{deps[index], v.ID})
					seen[k] = true
					uniq[v.ID] = true
				}
			}
			if row.Next != "" {
				k := pageKey{index, row.Next}
				if tokens[k] {
					lookupErr = fmt.Errorf("osv repeated a page token")
					continue
				}
				tokens[k] = true
				q := queries[i]
				q.PageToken = row.Next
				next = append(next, q)
				nextIndices = append(nextIndices, index)
			}
		}
		queries, indices = next, nextIndices
	}
	detail := c.hydrate(ctx, uniq)
	var out []Vulnerability
	for _, m := range matches {
		v, ok := detail[m.id]
		if !ok {
			// The match is real even when detail hydration failed (rate limit,
			// outage) — keep it truthfully sparse rather than dropping it.
			out = append(out, Vulnerability{
				ID:        m.id,
				Severity:  "unknown",
				Ecosystem: m.dep.Ecosystem,
				Package:   m.dep.Name,
				Version:   m.dep.Version,
				Manifest:  m.dep.Manifest,
			})
			continue
		}
		vuln := Vulnerability{
			ID:            v.ID,
			Summary:       v.Summary,
			Aliases:       v.Aliases,
			Severity:      osvSeverity(v),
			FixedVersion:  osvFixed(v, m.dep),
			Published:     v.Published,
			Modified:      v.Modified,
			CVSSScore:     osvCVSSScore(v),
			Details:       v.Details,
			References:    osvReferences(v),
			FixedVersions: osvFixedVersions(v),
			Ecosystem:     m.dep.Ecosystem,
			Package:       m.dep.Name,
			Version:       m.dep.Version,
			Manifest:      m.dep.Manifest,
		}
		for _, a := range v.Affected {
			for _, imp := range a.EcosystemSpecific.Imports {
				vuln.AffectedImports = append(vuln.AffectedImports,
					ImportPath{Path: imp.Path, Symbols: imp.Symbols})
			}
		}
		vuln.Hydrated = true
		out = append(out, vuln)
	}
	c.enrichSeverities(ctx, out)
	return out, lookupErr
}

// hydrateCap bounds /v1/vulns/{id} fan-out per scan — beyond it, unhydrated
// matches are dropped rather than slowing the scan unboundedly.
const hydrateCap = 600
const hydrateWorkers = 8

// hydrate fetches full OSV records for unique vuln IDs with a small worker
// pool. Failed IDs are absent from the result — callers skip them.
func (c *OSVClient) hydrate(ctx context.Context, ids map[string]bool) map[string]osvVuln {
	out := map[string]osvVuln{}
	var mu sync.Mutex
	base := strings.TrimSuffix(c.URL, "/querybatch")
	jobs := make(chan string, len(ids))
	count := 0
	for id := range ids {
		if count >= hydrateCap {
			break
		}
		count++
		jobs <- id
	}
	close(jobs)
	var wg sync.WaitGroup
	for i := 0; i < hydrateWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/vulns/"+id, nil)
				if err != nil {
					continue
				}
				req.Header.Set("User-Agent", "telesis-reposcan")
				resp, err := c.HTTP.Do(req)
				if err != nil {
					continue
				}
				var v osvVuln
				err = json.NewDecoder(resp.Body).Decode(&v)
				closeErr := resp.Body.Close()
				if err != nil || closeErr != nil || v.ID == "" {
					continue
				}
				mu.Lock()
				out[v.ID] = v
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out
}

// enrichCap bounds the alias-lookup fan-out per scan.
const enrichCap = 50

// enrichSeverities backfills severity for records that carry none (Go OSV
// records typically omit CVSS entirely) by fetching their GHSA aliases.
// Best-effort — failures leave severity "unknown".
func (c *OSVClient) enrichSeverities(ctx context.Context, vulns []Vulnerability) {
	var need []int
	var ids []string
	for i, v := range vulns {
		if v.Severity != "unknown" {
			continue
		}
		for _, a := range v.Aliases {
			if strings.HasPrefix(a, "GHSA-") {
				need = append(need, i)
				ids = append(ids, a)
				break
			}
		}
	}
	if len(ids) == 0 {
		return
	}
	// OSV has no batch vuln-fetch — /v1/vulns/{id} per alias, capped.
	if len(ids) > enrichCap {
		need = need[:enrichCap]
		ids = ids[:enrichCap]
	}
	base := strings.TrimSuffix(c.URL, "/querybatch")
	var wg sync.WaitGroup
	for j, idx := range need {
		wg.Add(1)
		go func(j, idx int) {
			defer wg.Done()
			if s := c.vulnSeverity(ctx, base, ids[j]); s != "" && s != "unknown" {
				vulns[idx].Severity = s
			}
		}(j, idx)
	}
	wg.Wait()
}

// vulnSeverity fetches one OSV record by ID and returns its severity.
func (c *OSVClient) vulnSeverity(ctx context.Context, base, id string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/vulns/"+id, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "telesis-reposcan")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var v osvVuln
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return ""
	}
	return osvSeverity(v)
}

// osvCVSSScore returns the numeric CVSS v3.x base score when present.
func osvCVSSScore(v osvVuln) float64 {
	for _, s := range v.Severity {
		if strings.HasPrefix(s.Score, "CVSS:3") {
			return CVSS31Base(s.Score)
		}
	}
	return 0
}

// osvSeverity prefers GHSA's database_specific.severity, falls back to a CVSS
// 3.x base-score computation, then "unknown" — never guesses silently.
func osvSeverity(v osvVuln) string {
	if s := normalizeSeverity(v.DatabaseSpecific.Severity); s != "" {
		return s
	}
	for _, a := range v.Affected {
		if s := normalizeSeverity(a.DatabaseSpecific.Severity); s != "" {
			return s
		}
	}
	for _, s := range v.Severity {
		if strings.HasPrefix(s.Type, "CVSS_V3") || strings.HasPrefix(s.Score, "CVSS:3") {
			if score := CVSS31Base(s.Score); score > 0 {
				return cvssToSeverity(score)
			}
		}
	}
	return "unknown"
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "moderate", "medium":
		return "medium"
	case "low":
		return "low"
	}
	return ""
}

func cvssToSeverity(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	default:
		return "low"
	}
}

// Only suggest a package-specific fix when the advisory gives an unambiguous version.
func osvFixed(v osvVuln, dep Dependency) string {
	var fixed string
	for _, a := range v.Affected {
		if a.Package.Name != dep.Name || a.Package.Ecosystem != dep.Ecosystem {
			continue
		}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed == "" {
					continue
				}
				if fixed != "" && fixed != e.Fixed {
					return ""
				}
				fixed = e.Fixed
			}
		}
	}
	return fixed
}

// CVSS31Base computes the CVSS 3.1 base score from a vector string. Returns 0
// on unparseable input.
func CVSS31Base(vector string) float64 {
	metrics := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) == 2 {
			metrics[kv[0]] = kv[1]
		}
	}
	if metrics["AV"] == "" || metrics["AC"] == "" || metrics["PR"] == "" ||
		metrics["UI"] == "" || metrics["S"] == "" || metrics["C"] == "" ||
		metrics["I"] == "" || metrics["A"] == "" {
		return 0
	}
	lookup := func(m string, vals map[string]float64) float64 { return vals[metrics[m]] }
	av := lookup("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	ac := lookup("AC", map[string]float64{"L": 0.77, "H": 0.44})
	ui := lookup("UI", map[string]float64{"N": 0.85, "R": 0.62})
	var pr float64
	if metrics["S"] == "C" {
		pr = lookup("PR", map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5})
	} else {
		pr = lookup("PR", map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27})
	}
	cia := func(m string) float64 {
		return map[string]float64{"H": 0.56, "L": 0.22, "N": 0}[metrics[m]]
	}
	isc := 1 - (1-cia("C"))*(1-cia("I"))*(1-cia("A"))
	var impact float64
	if metrics["S"] == "U" {
		impact = 6.42 * isc
	} else {
		impact = 7.52*(isc-0.029) - 3.25*math.Pow(isc-0.02, 15)
	}
	exploit := 8.22 * av * ac * pr * ui
	if impact <= 0 {
		return 0
	}
	var base float64
	if metrics["S"] == "U" {
		base = roundup(math.Min(impact+exploit, 10))
	} else {
		base = roundup(math.Min(1.08*(impact+exploit), 10))
	}
	return base
}

// roundup implements CVSS's defined round-up-to-1-decimal.
func roundup(x float64) float64 {
	i := math.Round(x * 100000)
	if math.Mod(i, 10000) == 0 {
		return i / 100000
	}
	return (math.Floor(i/10000) + 1) / 10
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// VulnReference is a typed advisory link.
type VulnReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

func osvReferences(v osvVuln) []VulnReference {
	var out []VulnReference
	for _, r := range v.References {
		if r.URL != "" {
			out = append(out, VulnReference{Type: r.Type, URL: r.URL})
		}
	}
	return out
}

// osvFixedVersions collects every fixed event across affected ranges.
func osvFixedVersions(v osvVuln) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range v.Affected {
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" && !seen[e.Fixed] {
					seen[e.Fixed] = true
					out = append(out, e.Fixed)
				}
			}
		}
	}
	return out
}
