package vulnscan

import (
	"bufio"
	"context"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/usetelesis/images/backend/internal/pypi"
)

// Advisory is the minimum record needed to decide "does version X match"
// locally — ecosystems rides along so a package-name hit can be filtered to
// the right ecosystem at match time.
type Advisory struct {
	ID         string
	Severity   string
	Ecosystems []string
	Fixed      []string
	Aliases    []string
	KEV        bool
}

// Index is a flat sorted-pairs snapshot: pairs[] holds one (package, advIdx)
// entry per advisory×package association, sorted by package for binary
// search; advs[] holds the advisory bodies once. A map-of-slices measured
// ~3.4GB on the 844k-advisory corpus (map bucket overhead × cross-product);
// flat slices are roughly an order of magnitude leaner and cache-friendly.
type Index struct {
	pairs         []pair
	advs          []Advisory
	pythonAliases map[string][]pair // only names spelled differently from their PyPI coordinates
}

type pair struct {
	Pkg string
	Adv int32
}

// BuildIndexFromPG pulls vuln_index via COPY — pgx row iteration over a TLS
// pooler is latency-bound (measured ~7ms/row ≈ 6+min on 844k rows); text COPY
// streams the whole table in seconds.
func BuildIndexFromPG(ctx context.Context, dsn string) (*Index, error) {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)

	pr, pw := io.Pipe()
	defer pr.Close()
	go func() {
		_, cerr := conn.PgConn().CopyTo(ctx, pw,
			`COPY (SELECT id, severity, kev, ecosystems, packages, fixed_versions, aliases FROM vuln_index) TO STDOUT`)
		pw.CloseWithError(cerr)
	}()

	idx := &Index{}
	advIDs := map[string]int32{} // dedupe advisory bodies by id
	s := bufio.NewScanner(pr)
	s.Buffer(make([]byte, 256<<10), 16<<20)
	for s.Scan() {
		f := strings.Split(s.Text(), "\t")
		if len(f) < 7 {
			continue
		}
		advIdx, ok := advIDs[f[0]]
		if !ok {
			count := len(idx.advs)
			if count > math.MaxInt32 {
				return nil, errors.New("advisory index exceeds its supported size")
			}
			advIdx = int32(count)
			advIDs[f[0]] = advIdx
			idx.advs = append(idx.advs, Advisory{
				ID:         f[0],
				Severity:   f[1],
				KEV:        f[2] == "t",
				Ecosystems: pgArray(f[3]),
				Fixed:      pgArray(f[5]),
				Aliases:    pgArray(f[6]),
			})
		}
		for _, p := range pgArray(f[4]) {
			idx.pairs = append(idx.pairs, pair{Pkg: p, Adv: advIdx})
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	// KEV propagates across aliases — a GHSA row whose record lists a KEV'd
	// CVE is the same exploited bug under an OSV alias.
	kevIDs := map[string]bool{}
	for _, a := range idx.advs {
		if a.KEV {
			kevIDs[a.ID] = true
		}
	}
	for i := range idx.advs {
		if idx.advs[i].KEV {
			continue
		}
		for _, alias := range idx.advs[i].Aliases {
			if kevIDs[alias] {
				idx.advs[i].KEV = true
				break
			}
		}
	}
	sort.Slice(idx.pairs, func(i, j int) bool { return idx.pairs[i].Pkg < idx.pairs[j].Pkg })
	return idx, idx.indexPythonNames()
}

// WriteIndex / LoadIndex persist the snapshot (gob; the flat structure
// encodes fast).
func (i *Index) WriteIndex(w io.Writer) error {
	return gob.NewEncoder(w).Encode(struct {
		Pairs []pair
		Advs  []Advisory
	}{i.pairs, i.advs})
}

func LoadIndex(r io.Reader) (*Index, error) {
	var s struct {
		Pairs []pair
		Advs  []Advisory
	}
	if err := gob.NewDecoder(r).Decode(&s); err != nil {
		return nil, err
	}
	idx := &Index{pairs: s.Pairs, advs: s.Advs}
	if err := idx.indexPythonNames(); err != nil {
		return nil, err
	}
	return idx, nil
}

// Advisory snapshots retain registry spelling. Build the sparse normalized lookup
// in memory so previously written snapshots remain usable across scanner upgrades.
func (idx *Index) indexPythonNames() error {
	idx.pythonAliases = make(map[string][]pair)
	for _, row := range idx.pairs {
		if row.Adv < 0 || int(row.Adv) >= len(idx.advs) {
			return fmt.Errorf("advisory index contains an invalid package reference")
		}
		if slices.Contains(idx.advs[row.Adv].Ecosystems, "PyPI") {
			name := pypi.NormalizeName(row.Pkg)
			if name != "" && name != row.Pkg {
				idx.pythonAliases[name] = append(idx.pythonAliases[name], row)
			}
		}
	}
	return nil
}

func (idx *Index) packageRows(p Package) []pair {
	name := p.Name
	var aliases []pair
	if p.Ecosystem == "PyPI" {
		if canonical := pypi.NormalizeName(name); canonical != "" {
			name = canonical
			aliases = idx.pythonAliases[name]
		}
	}
	lo := sort.Search(len(idx.pairs), func(i int) bool { return idx.pairs[i].Pkg >= name })
	hi := lo
	for hi < len(idx.pairs) && idx.pairs[hi].Pkg == name {
		hi++
	}
	rows := idx.pairs[lo:hi:hi]
	if len(aliases) == 0 {
		return rows
	}
	// An advisory can list both the published name and its normalized spelling.
	rows = append(rows, aliases...)
	slices.SortFunc(rows, func(a, b pair) int { return int(a.Adv) - int(b.Adv) })
	return slices.CompactFunc(rows, func(a, b pair) bool { return a.Adv == b.Adv })
}

// IndexMatcher matches packages against the local snapshot — zero network.
type IndexMatcher struct {
	Index  *Index
	distro string // "almalinux:9" — expands rpm ecosystem matches
}

// SetDistro binds the os-release hint so rpm packages match distro-scoped
// advisories (AlmaLinux:9, Red Hat:rhel_aus:9.x, Rocky Linux:9…).
func (m *IndexMatcher) SetDistro(d string) { m.distro = d }

func (m *IndexMatcher) Match(ctx context.Context, pkgs []Package) ([]Match, error) {
	if len(pkgs) == 0 || m.Index == nil {
		return nil, nil
	}
	var out []Match
	for _, p := range pkgs {
		for _, row := range m.Index.packageRows(p) {
			a := m.Index.advs[row.Adv]
			if !hasEcosystem(a.Ecosystems, p.Ecosystem, m.distro) {
				continue
			}
			if !affected(p.Version, a.Fixed) {
				continue
			}
			out = append(out, Match{
				VulnID:      a.ID,
				Severity:    a.Severity,
				PackageName: p.Name,
				Version:     p.Version,
				Ecosystem:   p.Ecosystem,
				Fixed:       joinFixed(a.Fixed),
				KEV:         a.KEV,
				Path:        p.Path,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VulnID < out[j].VulnID })
	return out, nil
}

func hasEcosystem(ecos []string, want, distro string) bool {
	for _, e := range ecos {
		if e == want {
			return true
		}
		if want == "rpm" && distro != "" && rpmEcosystemMatch(e, distro) {
			return true
		}
	}
	return false
}

// rpmEcosystemMatch maps a distro hint onto advisory ecosystem strings.
// Advisory ecosystems are product-scoped ("Red Hat:rhel_aus:9.4::server",
// "AlmaLinux:9") — the check is prefix-family + major-version equality.
func rpmEcosystemMatch(eco, distro string) bool {
	id, major, _ := strings.Cut(distro, ":")
	var prefixes []string
	switch id {
	case "almalinux":
		// downstream RHEL rebuild — its own advisories plus Red Hat's apply
		prefixes = []string{"AlmaLinux:", "Red Hat:"}
	case "rocky", "rockylinux":
		prefixes = []string{"Rocky Linux:", "Red Hat:"}
	case "centos":
		prefixes = []string{"CentOS", "Red Hat:"}
	case "rhel", "redhat":
		prefixes = []string{"Red Hat:"}
	case "fedora":
		prefixes = []string{"Fedora:"}
	case "azurelinux", "mariner":
		prefixes = []string{"Azure Linux:"}
	case "openEuler":
		prefixes = []string{"openEuler:"}
	default:
		return false
	}
	matchedPrefix := false
	for _, prefix := range prefixes {
		if strings.HasPrefix(eco, prefix) {
			matchedPrefix = true
			break
		}
	}
	if !matchedPrefix {
		return false
	}
	if major == "" {
		return true // distro known but version unparseable — family match
	}
	// Any colon segment whose leading digits equal the major counts —
	// "rhel_aus:9.4::server" → segment "9.4" matches major 9.
	for _, seg := range strings.Split(eco, ":") {
		digits := seg
		for i, r := range seg {
			if r < '0' || r > '9' {
				digits = seg[:i]
				break
			}
		}
		if digits == major {
			return true
		}
	}
	return false
}

// affected approximates OSV range semantics from the flattened fixed_versions
// list — installed version below ANY fixed version is "affected". Honest
// over-match; the authoritative path stays the OSV querybatch + vuln_matches.
func affected(version string, fixed []string) bool {
	if len(fixed) == 0 {
		return true
	}
	for _, f := range fixed {
		if compareVersions(version, f) < 0 {
			return true
		}
	}
	return false
}

func joinFixed(f []string) string {
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// compareVersions does a semver-ish numeric compare: -1/0/+1.
// Splits on ., -, ~, + and compares numeric segments left-to-right.
func compareVersions(a, b string) int {
	an := numericVersion(a)
	bn := numericVersion(b)
	for i := 0; i < len(an) && i < len(bn); i++ {
		if an[i] != bn[i] {
			if an[i] < bn[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(an) < len(bn):
		return -1
	case len(an) > len(bn):
		return 1
	}
	// Numeric segments equal — semver: a version WITH a pre-release suffix is
	// less than the bare release (1.0.0-alpha < 1.0.0).
	aPre, bPre := strings.Contains(a, "-"), strings.Contains(b, "-")
	if aPre != bPre {
		if aPre {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// pgArray decodes a Postgres text-array literal: "{a,b}" / "{}" → []string.
// Elements may be quoted; we split on commas outside quotes.
func pgArray(lit string) []string {
	lit = strings.TrimSpace(lit)
	if len(lit) < 2 || lit[0] != '{' {
		return nil
	}
	lit = lit[1 : len(lit)-1]
	if lit == "" {
		return nil
	}
	var out []string
	var cur strings.Builder
	inQ := false
	for i := 0; i < len(lit); i++ {
		c := lit[i]
		switch {
		case c == '"':
			inQ = !inQ
		case c == ',' && !inQ:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	out = append(out, cur.String())
	return out
}
