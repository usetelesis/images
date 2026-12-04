// Command vulnscan is a fast, narrow vulnerability scanner — the Telesis
// replacement for `trivy image/fs` on the vulnerability path only.
//
// Usage:
//
//	vulnscan fs     <dir>                    # scan a filesystem root
//	vulnscan image  <ref|tarball:path>       # scan a container image
//	vulnscan match  <packages.json|->        # match a saved inventory
//	vulnscan index build  --dsn <pg> --out <file>   # build a local advisory snapshot
//	vulnscan index match  --index <file>            # match locally, zero network
//
// Flags (any position):
//
//	--format table|json|cyclonedx      output format (default table)
//	--cpu-profile <file>     write a CPU profile
//	--mem-profile <file>     write a heap profile at exit
//	--trace <file>           write an execution trace
//	--timings                print per-stage wall times to stderr
//	--no-match               skip advisory matching (inventory only)
//
// The scanner streams image layers through a single tar pass with concurrent
// layer decode and never materializes a rootfs — package DBs, lockfiles and
// binaries are the only payload bytes it reads.
package main

import (
	"context"
	"crypto/fips140"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"runtime/trace"
	"sort"
	"strings"
	"time"

	"github.com/usetelesis/images/backend/internal/privatefile"

	"github.com/usetelesis/images/backend/internal/vulnscan"
)

type options struct {
	format     string
	cpuProfile string
	memProfile string
	traceFile  string
	showTiming bool
	failOn     string
	noMatch    bool
	dsn        string
	indexFile  string
	out        string
}

func main() {
	os.Exit(run())
}

// parseFlags handles flags in any position relative to the subcommand — the
// stdlib flag pkg stops at the first positional, so we partition manually.
func parseFlags(args []string) (options, []string, error) {
	var o options
	var positional []string
	fs := flag.NewFlagSet("vulnscan", flag.ContinueOnError)
	fs.StringVar(&o.failOn, "fail-on", "", "image CI gate severity (low, medium, high, critical)")
	fs.StringVar(&o.format, "format", "table", "table|json|cyclonedx")
	fs.StringVar(&o.cpuProfile, "cpu-profile", "", "write cpu profile")
	fs.StringVar(&o.memProfile, "mem-profile", "", "write heap profile")
	fs.StringVar(&o.traceFile, "trace", "", "write execution trace")
	fs.BoolVar(&o.showTiming, "timings", false, "print stage timings")
	fs.BoolVar(&o.noMatch, "no-match", false, "skip advisory matching")
	fs.StringVar(&o.dsn, "dsn", os.Getenv("DATABASE_URL"), "postgres DSN for index build")
	fs.StringVar(&o.indexFile, "index", "", "local advisory snapshot file")
	fs.StringVar(&o.out, "out", "", "index build output path")
	fs.Usage = usage
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return o, nil, err
	}
	positional = fs.Args()
	return o, positional, nil
}

// reorderFlags pulls flag tokens ahead of positional args so stdlib flag
// parsing sees them — "--flag value" and "--flag=value" both handled.
func reorderFlags(args []string) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			flags = append(flags, a)
			positional = append(positional, args[i+1:]...)
			break
		}
		if a == "-" || !strings.HasPrefix(a, "-") {
			positional = append(positional, a)
			continue
		}
		flags = append(flags, a)
		// value-taking flags that aren't --x=y consume the next token
		if !strings.Contains(a, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			switch strings.TrimLeft(a, "-") {
			case "format", "fail-on", "cpu-profile", "mem-profile", "trace", "dsn", "out", "index":
				flags = append(flags, args[i+1])
				i++
			}
		}
	}
	return append(flags, positional...)
}

func run() int {
	o, args, err := parseFlags(os.Args[1:])
	if err != nil {
		return 2
	}
	if len(args) < 1 {
		usage()
		return 2
	}

	if o.format == "cyclonedx" && args[0] != "image" {
		fmt.Fprintln(os.Stderr, "CycloneDX export requires an image reference or Docker-save archive")
		return 2
	}

	if o.failOn != "" && (args[0] != "image" || o.noMatch || o.indexFile != "" || sevRank(o.failOn) > 3) {
		fmt.Fprintln(os.Stderr, "--fail-on requires an image scan with live advisory matching and a severity of low, medium, high, or critical")
		return 2
	}

	stopCPU := startCPUProfile(o.cpuProfile)
	defer stopCPU()
	stopTrace := startTrace(o.traceFile)
	defer stopTrace()
	if o.memProfile != "" {
		defer writeMemProfile(o.memProfile)
	}

	ctx := context.Background()
	start := time.Now()

	var res *vulnscan.Result
	switch args[0] {
	case "crypto-status":
		if err := json.NewEncoder(os.Stdout).Encode(struct {
			GoVersion     string `json:"go_version"`
			ModuleVersion string `json:"go_crypto_module_version"`
			Enabled       bool   `json:"fips_mode_enabled"`
		}{runtime.Version(), fips140.Version(), fips140.Enabled()}); err != nil {
			return boolErr(err)
		}
		return 0
	case "fs":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: vulnscan fs <dir>")
			return 2
		}
		res, err = vulnscan.ScanFS(ctx, args[1])
	case "image":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: vulnscan image <ref|tarball:path>")
			return 2
		}
		res, err = vulnscan.ScanImage(ctx, args[1])
	case "match":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: vulnscan match <packages.json|->")
			return 2
		}
		res, err = matchFromFile(ctx, args[1], o.indexFile)
	case "index":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: vulnscan index <build|match>")
			return 2
		}
		switch args[1] {
		case "build":
			if o.dsn == "" || o.out == "" {
				fmt.Fprintln(os.Stderr, "usage: vulnscan index build --dsn <postgres> --out <file>")
				return 2
			}
			err = indexBuild(ctx, o.dsn, o.out)
			return boolErr(err)
		case "match":
			if o.indexFile == "" || len(args) < 3 {
				fmt.Fprintln(os.Stderr, "usage: vulnscan index match --index <file> <packages.json|->")
				return 2
			}
			res, err = matchFromFile(ctx, args[2], o.indexFile)
		default:
			usage()
			return 2
		}
	default:
		usage()
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "vulnscan: "+err.Error())
		return 1
	}

	if !o.noMatch && args[0] != "match" && args[0] != "index" && len(res.Matches) == 0 && len(res.Packages) > 0 {
		mstart := time.Now()
		var m vulnscan.Matcher = &vulnscan.OSVMatcher{}
		if o.indexFile != "" {
			m, err = localMatcher(o.indexFile)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
		if err := vulnscan.MatchAndAnnotate(ctx, res, m); err != nil {
			res.Warnings = append(res.Warnings, "advisory lookup: "+err.Error())
			fmt.Fprintln(os.Stderr, "vulnscan: match: "+err.Error())
		} else {
			res.Timings = append(res.Timings, vulnscan.StageTiming{Stage: "match", Millis: float64(time.Since(mstart).Microseconds()) / 1000})
		}
	}

	res.Timings = append(res.Timings, vulnscan.StageTiming{Stage: "total", Millis: float64(time.Since(start).Microseconds()) / 1000})

	if args[0] == "image" || args[0] == "fs" {
		switch {
		case o.noMatch:
			res.AdvisoryCheck = "not-run"
		case len(res.Packages) == 0:
			res.AdvisoryCheck = "partial"
			res.Warnings = append(res.Warnings, "No supported package inventory found")
		}
	}
	switch o.format {
	case "cyclonedx":
		doc, err := vulnscan.ImageSBOM(res, time.Time{}, "")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if _, err := fmt.Fprintln(os.Stdout, string(doc)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintln(os.Stderr, "vulnscan: "+err.Error())
			return 1
		}
	default:
		printTable(res)
	}

	if o.showTiming {
		for _, t := range res.Timings {
			fmt.Fprintf(os.Stderr, "%-14s %8.1fms\n", t.Stage, t.Millis)
		}
		fmt.Fprintf(os.Stderr, "%-14s %8d\n", "files", res.FilesSeen)
	}
	if o.failOn != "" {
		code, reason := imageGate(res, o.failOn)
		fmt.Fprintln(os.Stderr, reason)
		return code
	}
	return 0
}

// Exit 3 denotes a confirmed policy finding. Exit 1 denotes insufficient evidence.
func imageGate(res *vulnscan.Result, threshold string) (int, string) {
	if !res.ValidImageInventory() || (res.AdvisorySource != "" && res.AdvisorySource != "osv") {
		return 1, "Image gate inconclusive: missing image identity or invalid package evidence"
	}
	var unknown bool
	for _, m := range res.Matches {
		rank := sevRank(strings.ToLower(m.Severity))
		if rank <= sevRank(threshold) {
			return 3, "Image gate failed: " + m.VulnID + " on " + m.PackageName
		}
		if rank > 3 {
			unknown = true
		}
	}
	if res.AdvisoryCheck != "complete" || len(res.Warnings) > 0 || unknown {
		return 1, "Image gate inconclusive: advisory lookup or severity is incomplete"
	}
	return 0, "Image gate passed at severity " + threshold
}

func localMatcher(path string) (vulnscan.Matcher, error) {
	idx, err := loadIndex(path)
	if err != nil {
		return nil, fmt.Errorf("load index: %w", err)
	}
	return &vulnscan.IndexMatcher{Index: idx}, nil
}

func matchFromFile(ctx context.Context, path, indexFile string) (*vulnscan.Result, error) {
	var r io.Reader
	if path == "-" {
		r = os.Stdin
	} else {
		f, err := openInput(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	res := &vulnscan.Result{}
	if err := json.NewDecoder(r).Decode(res); err != nil {
		return nil, err
	}
	res.Source = path
	var m vulnscan.Matcher = &vulnscan.OSVMatcher{}
	if indexFile != "" {
		var err error
		m, err = localMatcher(indexFile)
		if err != nil {
			return nil, err
		}
	}
	if err := vulnscan.MatchAndAnnotate(ctx, res, m); err != nil {
		return res, err
	}
	return res, nil
}

func indexBuild(ctx context.Context, dsn, out string) error {
	idx, err := vulnscan.BuildIndexFromPG(ctx, dsn)
	if err != nil {
		return err
	}
	return privatefile.WriteAtomic(filepath.Dir(out), filepath.Base(out), idx.WriteIndex)
}

func boolErr(err error) int {
	if err != nil {
		fmt.Fprintln(os.Stderr, "vulnscan: "+err.Error())
		return 1
	}
	return 0
}

func printTable(r *vulnscan.Result) {
	fmt.Printf("source: %s\n", r.Source)
	if r.Digest != "" {
		fmt.Printf("digest: %s\n", r.Digest)
	}
	if r.AdvisoryCheck != "" {
		coverage := r.AdvisoryCheck
		if r.AdvisorySource != "" {
			coverage += " (" + r.AdvisorySource + ")"
		}
		fmt.Printf("advisory check: %s\n", coverage)
	}
	fmt.Printf("files seen: %d  packages: %d  matches: %d\n\n", r.FilesSeen, len(r.Packages), len(r.Matches))

	if len(r.Packages) > 0 {
		fmt.Printf("%-40s %-18s %-10s %-10s %s\n", "PACKAGE", "VERSION", "ECOSYSTEM", "SOURCE", "PATH")
		for _, p := range r.Packages {
			fmt.Printf("%-40s %-18s %-10s %-10s %s\n", trunc(p.Name, 40), trunc(p.Version, 18), p.Ecosystem, p.Source, p.Path)
		}
		fmt.Println()
	}

	if len(r.Matches) > 0 {
		sort.Slice(r.Matches, func(i, j int) bool {
			return sevRank(r.Matches[i].Severity) < sevRank(r.Matches[j].Severity)
		})
		fmt.Printf("%-10s %-22s %-40s %-16s %s\n", "SEVERITY", "ADVISORY", "PACKAGE", "VERSION", "FIXED")
		for _, m := range r.Matches {
			fmt.Printf("%-10s %-22s %-40s %-16s %s\n", strings.ToUpper(m.Severity), m.VulnID, trunc(m.PackageName, 40), trunc(m.Version, 16), m.Fixed)
		}
	}
	if len(r.Warnings) > 0 {
		fmt.Println("\nwarnings:")
		for _, w := range r.Warnings {
			fmt.Println("  -", w)
		}
	}
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	}
	return 4
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: vulnscan <command> [flags]

  crypto-status               report Go crypto module version and runtime mode
  fs     <dir>                scan a filesystem root
  image  <ref|tarball:path>   scan a container image
  match  <packages.json|->    match a saved inventory
  index match --index <file> <packages.json|->   match against a local advisory snapshot
  image  <ref> --fail-on high   CI exit codes: 0 pass, 1 incomplete, 2 usage, 3 policy failure

flags: --format table|json|cyclonedx  --cpu-profile  --mem-profile  --trace  --timings  --no-match`)
}

func startCPUProfile(path string) func() {
	if path == "" {
		return func() {}
	}
	f, err := openOutput(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cpu-profile: "+err.Error())
		return func() {}
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		fmt.Fprintln(os.Stderr, "cpu-profile:", errors.Join(err, f.Close()))
		return func() {}
	}
	return func() { pprof.StopCPUProfile(); closeProfile(f) }
}

func startTrace(path string) func() {
	if path == "" {
		return func() {}
	}
	f, err := openOutput(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "trace: "+err.Error())
		return func() {}
	}
	if err := trace.Start(f); err != nil {
		fmt.Fprintln(os.Stderr, "trace:", errors.Join(err, f.Close()))
		return func() {}
	}
	return func() { trace.Stop(); closeProfile(f) }
}

func writeMemProfile(path string) {
	f, err := openOutput(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mem-profile: "+err.Error())
		return
	}
	defer closeProfile(f)
	runtime.GC()
	if err := pprof.WriteHeapProfile(f); err != nil {
		fmt.Fprintln(os.Stderr, "mem-profile:", err)
	}
}

func closeProfile(f *os.File) {
	if err := f.Close(); err != nil {
		fmt.Fprintln(os.Stderr, "profile close:", err)
	}
}

// The operator selects the parent directory. A final symlink cannot redirect
// the scan or a profile write outside it.
func openInput(path string) (*os.File, error) {
	return os.OpenInRoot(filepath.Dir(path), filepath.Base(path))
}

func openOutput(path string) (*os.File, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(filepath.Base(path), os.O_WRONLY|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	if err = f.Chmod(0600); err == nil {
		err = f.Truncate(0)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func loadIndex(path string) (*vulnscan.Index, error) {
	f, err := openInput(path)
	if err != nil {
		return nil, fmt.Errorf("open index: %w", err)
	}
	idx, err := vulnscan.LoadIndex(f)
	return idx, errors.Join(err, f.Close())
}
