package vulnscan

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// ScanImage resolves an image reference (registry ref, or `tarball:<path>` —
// `docker save | tar` outputs work) and scans its layers.
func ScanImage(ctx context.Context, ref string) (*Result, error) {
	if path, ok := strings.CutPrefix(ref, "tarball:"); ok {
		return ScanTarballFast(ctx, path)
	}
	return ScanRegistryImage(ctx, ref, authn.DefaultKeychain)
}

// ScanRegistryImage scans the selected platform manifest once, including for mutable tags.
func ScanRegistryImage(ctx context.Context, ref string, keychain authn.Keychain) (*Result, error) {
	parsed, err := name.ParseReference(ref)
	if err != nil {
		return nil, fmt.Errorf("parse ref %q: %w", ref, err)
	}
	img, err := remote.Image(parsed, remote.WithAuthFromKeychain(keychain), remote.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("pull %q: %w", ref, err)
	}
	digest, err := img.Digest()
	if err != nil {
		return nil, fmt.Errorf("manifest digest: %w", err)
	}
	cache := imageCache()
	if cache != nil {
		if hit, ok := cache.get(digest.String()); ok {
			return &Result{Source: ref, Digest: digest.String(), Packages: hit.Packages, Distro: hit.Distro,
				Warnings: hit.Warnings, FilesSeen: hit.FilesSeen,
				Timings: []StageTiming{{Stage: "image-cache-hit", Millis: 0}}}, nil
		}
	}
	layers, err := img.Layers()
	if err != nil {
		return nil, fmt.Errorf("list layers: %w", err)
	}
	res, err := scanRemoteLayers(ctx, ref, layers)
	if err != nil {
		return nil, err
	}
	res.Digest = digest.String()
	if cache != nil {
		cache.put(res.Digest, imageCacheResult{Packages: res.Packages, Distro: res.Distro, Warnings: res.Warnings, FilesSeen: res.FilesSeen})
	}
	return res, nil
}

// scanRemoteLayers walks registry layers — each worker opens its own stream
// (Compressed), walks it, and ALWAYS closes. go-containerregistry's
// pullLimiter holds a fetch permit until the body hits EOF/close — a leaked
// stream permanently consumes a permit, which is how the first draft
// deadlocked every subsequent scan after a timeout leaked all of them.
func scanRemoteLayers(ctx context.Context, ref string, layers []v1.Layer) (*Result, error) {
	var t timings
	state := newScanState()
	layerRecords := make([][]fileRecord, len(layers))
	var seenTotal atomic.Int64

	start := time.Now()
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(max(4, runtime.GOMAXPROCS(0)))
	for i, l := range layers {
		i, l := i, l
		g.Go(func() error {
			rc, err := l.Compressed()
			if err != nil {
				return err
			}
			defer rc.Close() // releases the pull permit — must run even on cancel
			recs, seen, err := walkLayerTar(gctx, rc)
			if err != nil {
				return err
			}
			seenTotal.Add(seen)
			layerRecords[i] = recs
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	for i, recs := range layerRecords {
		state.apply(recs, i)
	}
	t.mark("layers", start)

	pstart := time.Now()
	parseDetected(state)
	t.mark("detect+parse", pstart)

	state.seen = seenTotal.Load()
	return &Result{
		Source:    ref,
		Packages:  dedupePackages(state.pkgs),
		FilesSeen: state.seen,
		Distro:    state.distro,
		Timings:   t.stages,
		Warnings:  state.warns,
	}, nil
}
