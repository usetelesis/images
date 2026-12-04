package vulnscan

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/charlievieth/fastwalk"
	gzip "github.com/klauspost/compress/gzip" // drop-in: ~1.4x faster inflate than stdlib
	"github.com/klauspost/compress/zstd"

	"golang.org/x/sync/errgroup"

	"github.com/usetelesis/images/backend/internal/npm"
)

// ScanFS walks a filesystem root and extracts package records. The walk uses
// fastwalk — parallel directory reads with batched dirent syscalls beat
// filepath.WalkDir's per-file stat roughly 3-10x on big trees.
func ScanFS(ctx context.Context, root string) (*Result, error) {
	var t timings
	state := newScanState()
	rootFS, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer rootFS.Close()
	var seen atomic.Int64
	start := time.Now()
	err = fastwalk.Walk(&fastwalk.Config{
		Follow:     false,
		Sort:       fastwalk.SortFilesFirst, // read manifests early — hides parse latency behind the walk
		NumWorkers: runtime.NumCPU(),
	}, root, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		local, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		if !filepath.IsLocal(local) {
			return nil
		}
		rel := "/" + filepath.ToSlash(local)
		if err != nil {
			state.mu.Lock()
			state.warns = append(state.warns, rel+": filesystem entry could not be read")
			state.mu.Unlock()
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		seen.Add(1)
		kind := classifyFile(rel)
		if kind == skipFile {
			info, statErr := d.Info()
			if statErr != nil {
				state.mu.Lock()
				state.warns = append(state.warns, rel+": file permissions could not be read")
				state.mu.Unlock()
				return nil
			}
			if info.Mode().Perm()&0111 == 0 && !strings.EqualFold(filepath.Ext(local), ".exe") {
				return nil
			}
			pkgs, readErr := scanExecutable(rootFS, local, rel)
			if len(pkgs) > 0 || readErr != nil {
				state.mu.Lock()
				state.pkgs = append(state.pkgs, pkgs...)
				if readErr != nil {
					state.warns = append(state.warns, rel+": "+readErr.Error())
				}
				state.mu.Unlock()
			}
			return nil
		}
		rec := fileRecord{Path: rel, Kind: kind}
		switch kind {
		case kindNodeManifest, kindPythonMetadata, kindPipLock, kindPackageLock, kindCargoLock, kindGemfileLock, kindComposerLock, kindPubspecLock, kindDpkgStatus, kindApkInstalled, kindRPMDB:
			rec.Data, rec.Warning = readInventoryFile(rootFS, local, inventoryLimit(kind, rel))
		default:
			if rec.Data, err = rootFS.ReadFile(local); err != nil {
				rec.Warning = "inventory file could not be read"
			}
		}
		state.mu.Lock()
		state.files[rel] = rec
		state.mu.Unlock()
		return nil
	})
	state.seen = seen.Load()
	t.mark("walk", start)
	if err != nil {
		return nil, err
	}

	start = time.Now()
	parseDetected(state)
	t.mark("detect+parse", start)
	return &Result{
		Source:    root,
		Packages:  dedupePackages(state.pkgs),
		FilesSeen: seen.Load(),
		Distro:    state.distro,
		Timings:   t.stages,
		Warnings:  state.warns,
	}, nil
}

// Read executable headers through the rooted descriptor without buffering the binary.
func scanExecutable(root *os.Root, local, path string) ([]Package, error) {
	f, err := root.Open(local)
	if err != nil {
		return nil, fmt.Errorf("executable could not be read")
	}
	defer f.Close()
	var header [4]byte
	if _, err := f.ReadAt(header[:], 0); err != nil {
		if err == io.EOF {
			return nil, nil
		}
		return nil, fmt.Errorf("executable could not be read")
	}
	if !isBinaryFile(header[:]) {
		return nil, nil
	}
	return parseBuildInfo(f, path)
}

const manifestLimit = npm.MaxLockfileBytes

func inventoryLimit(kind fileKind, file string) int64 {
	if kind == kindRPMDB || kind == kindApkInstalled || (kind == kindDpkgStatus && path.Base(file) == "status" && path.Base(path.Dir(file)) == "dpkg") {
		return 64 << 20
	}
	return manifestLimit
}

func readInventoryFile(root *os.Root, name string, limit int64) ([]byte, string) {
	f, err := root.Open(name)
	if err != nil {
		return nil, "inventory file could not be read"
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, "inventory file could not be read"
	}
	if int64(len(data)) > limit {
		return nil, fmt.Sprintf("inventory file exceeds %d bytes", limit)
	}
	return data, ""
}

// fileKind classifies which detector owns a path. Detection is path-based —
// anything not matching is skipped without a read.
type fileKind int

const (
	skipFile fileKind = iota
	kindDpkgStatus
	kindApkInstalled
	kindPackageLock
	_ // previously separate Yarn lockfile detector
	kindGoSum
	kindPipLock
	kindCargoLock
	kindGemfileLock
	kindComposerLock
	kindPomXML
	kindBuildInfo // Go binary with runtime buildinfo section
	kindRPMDB     // rpmdb.sqlite — RHEL/Fedora package db
	kindOSRelease // /etc/os-release — distro hint for rpm ecosystem matching
	kindNodeManifest
	kindPythonMetadata
	kindPubspecLock
)

func classifyFile(file string) fileKind {
	base := path.Base(file)
	switch {
	case file == "/var/lib/dpkg/status" || strings.HasSuffix(file, "/var/lib/dpkg/status"):
		return kindDpkgStatus
	case path.Dir(file) == "/var/lib/dpkg/status.d":
		switch path.Ext(base) {
		case ".md5sums", ".conffiles", ".triggers", ".shlibs", ".symbols", ".list", ".postinst", ".preinst", ".prerm", ".postrm", ".templates", ".config":
			return skipFile
		}
		return kindDpkgStatus
	case file == "/lib/apk/db/installed" || strings.HasSuffix(file, "/lib/apk/db/installed"):
		return kindApkInstalled
	case npm.IsLockfile(file):
		return kindPackageLock
	case base == "package.json" && npm.InstalledName(path.Dir(file)) != "":
		return kindNodeManifest
	case base == "METADATA":
		dir := path.Base(path.Dir(file))
		if dir != ".dist-info" && strings.HasSuffix(dir, ".dist-info") {
			return kindPythonMetadata
		}
	case base == "go.sum" || base == "go.mod":
		return kindGoSum
	case base == "requirements.txt" || base == "Pipfile.lock" || base == "poetry.lock" || base == "uv.lock":
		return kindPipLock
	case base == "Cargo.lock":
		return kindCargoLock
	case base == "pubspec.lock":
		return kindPubspecLock
	case base == "Gemfile.lock":
		return kindGemfileLock
	case base == "composer.lock":
		return kindComposerLock
	case base == "pom.xml":
		return kindPomXML
	case base == "rpmdb.sqlite":
		return kindRPMDB
	case file == "/etc/os-release" || file == "/usr/lib/os-release":
		return kindOSRelease
	}
	return skipFile
}

// parseDetected runs the right parser per record kind and fills state.pkgs.
func parseDetected(s *scanState) {
	for _, rec := range s.files {
		target := rec
		for hops := 0; target.Link != ""; hops++ {
			next, ok := s.files[target.Link]
			if !ok || hops >= 32 {
				target.Warning = "inventory link target is unavailable"
				break
			}
			target = next
		}
		if target.Warning != "" {
			s.warns = append(s.warns, rec.Path+": "+target.Warning)
			continue
		}
		rec.Data = target.Data
		kind := rec.Kind
		if kind == skipFile {
			kind = classifyFile(rec.Path)
		}
		if kind == skipFile && isBinaryFile(rec.Data) {
			kind = kindBuildInfo
		}
		var pkgs []Package
		var err error
		switch kind {
		case kindDpkgStatus:
			pkgs, err = parseDpkgStatus(rec.Data, rec.Path)
		case kindApkInstalled:
			pkgs, err = parseApkInstalled(rec.Data, rec.Path)
		case kindPackageLock:
			pkgs, err = parsePackageLock(rec.Data, rec.Path)
		case kindNodeManifest:
			pkgs, err = parseNodeManifest(rec.Data, rec.Path)
		case kindPythonMetadata:
			pkgs, err = parsePythonMetadata(rec.Data, rec.Path)
		case kindGoSum:
			pkgs, err = parseGoMod(rec.Data, rec.Path)
		case kindPipLock:
			pkgs, err = parsePythonLock(rec.Data, rec.Path)
		case kindCargoLock:
			pkgs, err = parseCargoLock(rec.Data, rec.Path)
		case kindGemfileLock, kindComposerLock, kindPubspecLock:
			pkgs, err = parseRegistryLock(rec.Data, rec.Path)
		case kindPomXML:
			pkgs, err = parsePomXML(rec.Data, rec.Path)
		case kindBuildInfo:
			pkgs, err = parseBuildInfo(bytes.NewReader(rec.Data), rec.Path)
		case kindRPMDB:
			pkgs, err = parseRPMDB(rec.Data)
		case kindOSRelease:
			if rec.Path == "/etc/os-release" || s.distro == "" {
				s.distro = parseOSRelease(rec.Data)
			}
		}
		if err != nil {
			s.warns = append(s.warns, rec.Path+": "+err.Error())
			// Parsers may return verified entries alongside a coverage warning.
		}
		for j := range pkgs {
			pkgs[j].Layer = rec.Layer
		}
		s.pkgs = append(s.pkgs, pkgs...)
	}
	slices.Sort(s.warns)
}

// OCI image layers may contain raw tar, gzip or zstd.
func walkLayerTar(ctx context.Context, r io.Reader) ([]fileRecord, int64, error) {
	buf := bufio.NewReaderSize(r, 512<<10)
	magic, err := buf.Peek(4)
	if err != nil {
		return nil, 0, err
	}
	var stream io.Reader = buf
	switch {
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		gz, err := gzip.NewReader(buf)
		if err != nil {
			return nil, 0, err
		}
		defer gz.Close()
		stream = gz
	case bytes.Equal(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		zr, err := zstd.NewReader(buf, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(128<<20))
		if err != nil {
			return nil, 0, err
		}
		defer zr.Close()
		stream = zr
	}
	tr := tar.NewReader(stream)
	var out []fileRecord
	var seen int64
	for {
		if err := ctx.Err(); err != nil {
			return nil, seen, err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			// Consume the compressed trailer so checksum/truncation errors propagate.
			_, err = io.Copy(io.Discard, stream)
			return out, seen, err
		}
		if err != nil {
			return nil, seen, err
		}
		name := path.Clean("/" + hdr.Name)
		if hdr.FileInfo().IsDir() {
			out = append(out, fileRecord{Path: name, Directory: true})
			continue
		}
		seen++
		base := path.Base(name)

		// OCI whiteouts: .wh..wh..opq deletes a dir; .wh.<name> deletes a path.
		if base == ".wh..wh..opq" {
			out = append(out, fileRecord{Path: path.Dir(name), Opaque: true})
			continue
		}
		if target, ok := strings.CutPrefix(base, ".wh."); ok {
			out = append(out, fileRecord{Path: path.Join(path.Dir(name), target), Deleted: true})
			continue
		}
		kind := classifyFile(name)
		if hdr.Typeflag != tar.TypeReg {
			r := fileRecord{Path: name, Shadow: true}
			if kind != skipFile {
				r.Shadow = false
				if hdr.Typeflag == tar.TypeSymlink {
					r.Link = path.Clean("/" + hdr.Linkname)
					if !path.IsAbs(hdr.Linkname) {
						r.Link = path.Join(path.Dir(name), hdr.Linkname)
					}
				} else {
					r.Warning = "unsupported package file type"
				}
			}
			out = append(out, r)
			continue
		}
		if kind == skipFile {
			// Binary probe: read just the magic + ELF header window (4KB) —
			// enough for debug/buildinfo to decide, cheap for non-binaries.
			hdr4k, err := io.ReadAll(io.LimitReader(tr, 4<<10))
			if err != nil {
				return nil, seen, err
			}
			if isBinaryFile(hdr4k) {
				if hdr.Size > 64<<20 {
					out = append(out, fileRecord{Path: name, Warning: "binary exceeds 64 MiB build information limit"})
					continue
				}
				// Need the whole file for buildinfo — but 4KB already read;
				// read the remainder.
				rest, rerr := io.ReadAll(io.LimitReader(tr, 64<<20)) // 64MB binary cap
				if rerr != nil {
					return nil, seen, rerr
				}
				out = append(out, fileRecord{Path: name, Data: append(hdr4k, rest...)})
			} else {
				out = append(out, fileRecord{Path: name, Shadow: true})
			}
			continue
		}
		cap := inventoryLimit(kind, name)
		if hdr.Size > cap {
			out = append(out, fileRecord{Path: name, Warning: fmt.Sprintf("inventory file exceeds %d bytes", cap)})
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, cap))
		if err != nil {
			return nil, seen, err
		}
		out = append(out, fileRecord{Path: name, Data: data, Kind: kind})
	}
}

// ScanImageLayersOrdered is ScanImageLayers with an explicit logical-layer
// mapping: readers[i] belongs to manifest layer layerIdx[i] — needed when
// callers dispatch blobs out of order (largest-first straggler scheduling)
// while merge semantics still require manifest order.
func ScanImageLayersOrdered(ctx context.Context, source string, layers []io.ReadCloser, layerIdx []int) (*Result, error) {
	var t timings
	state := newScanState()

	start := time.Now()
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(max(4, runtime.GOMAXPROCS(0)))
	layerRecords := make([][]fileRecord, len(layers))
	for i, lr := range layers {
		i, lr := i, lr
		g.Go(func() error {
			defer lr.Close()
			recs, seen, err := walkLayerTar(gctx, lr)
			if err != nil {
				return err
			}
			layerRecords[i] = recs
			state.mu.Lock()
			state.seen += seen
			state.mu.Unlock()
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	// Validate caller-provided indices before indexing. All layer readers have now been closed.
	if len(layerIdx) != len(layers) {
		return nil, fmt.Errorf("invalid layer mapping length")
	}
	mapped := make([]bool, len(layers))
	for _, n := range layerIdx {
		if n < 0 || n >= len(layers) || mapped[n] {
			return nil, fmt.Errorf("invalid layer index %d", n)
		}
		mapped[n] = true
	}
	// Merge in manifest order so later layers still win over earlier ones.
	byLayer := make([][]fileRecord, len(layers))
	for i, recs := range layerRecords {
		byLayer[layerIdx[i]] = recs
	}
	for i, recs := range byLayer {
		state.apply(recs, i)
	}
	t.mark("layers", start)

	start = time.Now()
	parseDetected(state)
	t.mark("detect+parse", start)
	return &Result{
		Source:    source,
		Packages:  dedupePackages(state.pkgs),
		FilesSeen: state.seen,
		Distro:    state.distro,
		Timings:   t.stages,
		Warnings:  state.warns,
	}, nil
}

// ScanImageLayers walks pre-fetched layer readers in parallel and merges the
// per-layer file views. Entry point shared by registry pulls and tarballs.
func ScanImageLayers(ctx context.Context, source string, layers []io.ReadCloser) (*Result, error) {
	order := make([]int, len(layers))
	for i := range order {
		order[i] = i
	}
	return ScanImageLayersOrdered(ctx, source, layers, order)
}
