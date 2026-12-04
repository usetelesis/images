package vulnscan

import (
	"context"
	"encoding/gob"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"golang.org/x/sync/errgroup"

	"github.com/usetelesis/images/backend/internal/privatefile"
)

// ScanTarballFast scans a `docker save` tarball. Per-layer results are cached
// by content digest — repeat scans and shared base layers (alpine, golang,
// distroless) skip inflate entirely, which is the dominant cost.
func ScanTarballFast(ctx context.Context, path string) (*Result, error) {
	var t timings
	start := time.Now()

	img, err := tarball.ImageFromPath(path, nil)
	if err != nil {
		return nil, fmt.Errorf("open tarball: %w", err)
	}
	layers, err := img.Layers()
	if err != nil {
		return nil, fmt.Errorf("list layers: %w", err)
	}
	digest, err := img.Digest()
	if err != nil {
		return nil, fmt.Errorf("manifest digest: %w", err)
	}
	t.mark("outer-walk", start)

	cache := layerCache()
	layerRecords := make([][]fileRecord, len(layers))
	var seenTotal atomic.Int64
	var hits atomic.Int64
	start = time.Now()
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(max(4, runtime.GOMAXPROCS(0)))
	for i, l := range layers {
		g.Go(func() error {
			if err := gctx.Err(); err != nil {
				return err
			}
			hash := layerDigest(l)
			if cache != nil && hash != "" {
				if hit, ok := cache.get(hash); ok {
					layerRecords[i] = hit.Records
					seenTotal.Add(hit.Seen)
					hits.Add(1)
					return nil
				}
			}
			rc, err := l.Compressed()
			if err != nil {
				return err
			}
			defer rc.Close()
			recs, seen, err := walkLayerTar(gctx, rc)
			if err != nil {
				return err
			}
			seenTotal.Add(seen)
			layerRecords[i] = recs
			if cache != nil && hash != "" {
				var size int64
				for _, r := range recs {
					size += int64(len(r.Data) + len(r.Path) + len(r.Link) + 64)
				}
				if size < 8<<20 {
					cache.put(hash, layerCacheResult{recs, seen})
				}
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	t.mark("layers", start)

	state := newScanState()
	state.seen = seenTotal.Load()
	for i, recs := range layerRecords {
		state.apply(recs, i)
	}

	pstart := time.Now()
	parseDetected(state)
	t.mark("detect+parse", pstart)
	if h := hits.Load(); h > 0 {
		t.stages = append(t.stages, StageTiming{Stage: fmt.Sprintf("cache-hits(%d/%d)", h, len(layers)), Millis: 0})
	}

	return &Result{
		Source:    "tarball:" + path,
		Digest:    digest.String(),
		Packages:  dedupePackages(state.pkgs),
		FilesSeen: state.seen,
		Distro:    state.distro,
		Timings:   t.stages,
		Warnings:  state.warns,
	}, nil
}

func layerDigest(l v1.Layer) string {
	d, err := l.Digest()
	if err != nil {
		return ""
	}
	return d.Hex
}

// The two caches retain their existing gob format and digest filenames.
type digestCache[T any] struct{ dir string }

func openCache[T any](name string) *digestCache[T] {
	base := os.Getenv("VULNSCAN_CACHE_DIR")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		base = filepath.Join(home, ".cache", "vulnscan")
	}
	dir := filepath.Join(base, name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil
	}
	return &digestCache[T]{dir: dir}
}

type layerCacheResult struct {
	Records []fileRecord
	Seen    int64
}

func layerCache() *digestCache[layerCacheResult] { return openCache[layerCacheResult]("layers-v7") }

type imageCacheResult struct {
	Packages  []Package
	Distro    string
	Warnings  []string
	FilesSeen int64
}

func imageCache() *digestCache[imageCacheResult] { return openCache[imageCacheResult]("images-v12") }

func validCacheDigest(digest string) bool {
	h := strings.TrimPrefix(digest, "sha256:")
	if len(h) != 64 {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil
}

func (c *digestCache[T]) get(digest string) (T, bool) {
	var value T
	if !validCacheDigest(digest) {
		return value, false
	}
	f, err := os.OpenInRoot(c.dir, digest+".gob")
	if err != nil {
		return value, false
	}
	defer f.Close()
	err = gob.NewDecoder(f).Decode(&value)
	return value, err == nil
}

func (c *digestCache[T]) put(digest string, value T) {
	if !validCacheDigest(digest) {
		return
	}
	// Cache persistence is optional; concurrent readers see a complete entry.
	_ = privatefile.WriteAtomic(c.dir, digest+".gob", func(w io.Writer) error {
		return gob.NewEncoder(w).Encode(value)
	})
}
