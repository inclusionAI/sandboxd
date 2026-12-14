// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package nydus

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"golang.org/x/sys/unix"

	"github.com/inclusionAI/sandboxd/internal/keyedlock"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
)

var (
	stageOperations keyedlock.Locks
	errBlobDigest   = errors.New("staged Nydus blob digest mismatch")
)

// StageNydusBlobs runs under the per-daemon mount lock, before the localfs
// backend has any readers. Serialize retries sharing a scratch directory.
func (c *RegistryClient) StageNydusBlobs(ctx context.Context, imageURL, daemonDir, proxyURL string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ref, err := name.NewDigest(imageURL)
	if err != nil {
		return errors.New("Nydus staging requires a pinned manifest")
	}
	unlock, err := stageOperations.Acquire(ctx, filepath.Clean(daemonDir))
	if err != nil {
		return err
	}
	defer unlock()
	info, err := os.Lstat(daemonDir)
	if err != nil || !info.IsDir() || !filepath.IsAbs(daemonDir) {
		return errors.New("invalid Nydus daemon directory")
	}
	blobs, err := c.stageBootstrap(ctx, imageURL, daemonDir, proxyURL)
	if err != nil {
		return err
	}
	// A crash can leave an unpublished download or the previous cache
	// after an atomic exchange. Neither is ever a live backend.
	tmp := filepath.Join(daemonDir, ".blobs.staging")
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	dest := filepath.Join(daemonDir, "blobs")
	repair := false
	if info, err := os.Lstat(dest); err == nil {
		// Recovery must work without access to the original registry.
		if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return errors.New("unsafe staged Nydus directory")
		}
		for id := range blobs {
			err := verifyLocalBlob(ctx, filepath.Join(dest, id.Hex), id)
			switch {
			case err == nil:
				blobs[id] = true
			case os.IsNotExist(err), errors.Is(err, errBlobDigest):
				repair = true
			default:
				// Never follow unsafe paths or confuse cancellation with corruption.
				return err
			}
		}
		if !repair {
			return nil
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	if err := os.Mkdir(tmp, 0700); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	// Only the missing or damaged files need additional disk space. Keep
	// the old directory intact until every replacement has been verified.
	for id, verified := range blobs {
		if verified {
			if err := os.Link(filepath.Join(dest, id.Hex), filepath.Join(tmp, id.Hex)); err != nil {
				return err
			}
		}
	}

	if proxyURL != "" {
		proxyCtx, cancel := context.WithTimeout(ctx, nydusProxyTimeout)
		err = c.downloadBlobs(proxyCtx, ref, proxyURL, blobs, tmp)
		cancel()
		if err == nil {
			return publishBlobs(ctx, tmp, dest, repair)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if err := c.downloadBlobs(ctx, ref, "", blobs, tmp); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return publishBlobs(ctx, tmp, dest, repair)
}

// Only inactive, digest-pinned mounts enter this path. Recovery can reuse a
// verified local bootstrap offline, even after daemon metadata was restored.
// Retry a missing or malformed table once; never retry arbitrary I/O errors.
func (c *RegistryClient) stageBootstrap(ctx context.Context, imageURL, dir, proxy string) (map[v1.Hash]bool, error) {
	path := bootstrapOutputPath(dir)
	ids, err := bootstrapBlobIDs(path)
	if err == nil {
		return ids, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && !os.IsNotExist(err) {
		return nil, err
	}
	cache := c.getBootstrapCache()
	if err := cache.discardBootstrap(imageURL, dir); err != nil {
		return nil, err
	}
	if _, _, _, err := c.FetchAndExtractBootstrapWithImageConfig(ctx, imageURL, dir, proxy); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Transport errors may include credentials.
		return nil, errors.New("refresh staged Nydus bootstrap failed")
	}
	ids, err = bootstrapBlobIDs(path)
	if err != nil && !errors.As(err, &pathErr) {
		return nil, errors.Join(err, cache.discardBootstrap(imageURL, dir))
	}
	return ids, err
}

func publishBlobs(ctx context.Context, tmp, dest string, repair bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if repair {
		return exchangeBlobDirs(tmp, dest)
	}
	return os.Rename(tmp, dest)
}

// localfs joins its directory with the blob IDs from the bootstrap, not the
// manifest. Validate the exact v5 table used by distill_fs before enabling it.
// See nydus rafs/src/metadata/layout/v5.rs, RafsV5SuperBlock/RafsV5BlobTable.
func bootstrapBlobIDs(path string) (map[v1.Hash]bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var header [68]byte
	le := binary.LittleEndian
	if _, err := io.ReadFull(f, header[:]); err != nil {
		return nil, err
	}
	if le.Uint32(header[:]) != 0x52414653 ||
		le.Uint32(header[4:]) != 0x500 || le.Uint32(header[8:]) != 8192 {
		return nil, errors.New("Nydus staging requires RAFS v5")
	}
	offset, size := le.Uint64(header[48:]), le.Uint32(header[64:])
	if offset < 8192 || offset > math.MaxInt64 || size < 72 || size > 1<<20 {
		return nil, errors.New("invalid RAFS v5 blob table")
	}
	table := make([]byte, size)
	if _, err := f.ReadAt(table, int64(offset)); err != nil {
		return nil, err
	}
	ids := make(map[v1.Hash]bool)
	for len(table) > 8 {
		// Two u32 prefetch fields, 64 lowercase hex bytes, NUL except
		// for the last record. The table may end with alignment padding.
		if len(table) < 72 || (len(table) > 72 && table[72] != 0) {
			return nil, errors.New("invalid RAFS v5 blob record")
		}
		id, err := v1.NewHash("sha256:" + string(table[8:72]))
		if err != nil {
			return nil, errors.New("invalid RAFS v5 blob ID")
		}
		ids[id] = false
		table = table[min(73, len(table)):]
	}
	return ids, nil
}

func verifyLocalBlob(ctx context.Context, path string, id v1.Hash) error {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0400 {
		return errors.New("unsafe staged Nydus file")
	}
	hash, _, err := v1.SHA256(bootstrapReader{ctx: ctx, reader: f})
	if err != nil {
		return err
	}
	if hash != id {
		return errBlobDigest
	}
	return nil
}

func (c *RegistryClient) downloadBlobs(ctx context.Context, ref name.Digest, proxy string, blobs map[v1.Hash]bool, dir string) error {
	ctx, stop := imageregistry.WithRateLimitCancellation(ctx)
	defer stop()
	img, err := c.FetchImage(ctx, ref.Name(), proxy, proxy != "")
	if err != nil {
		// Transport errors may include signed blob URLs or proxy credentials.
		return errors.New("fetch Nydus manifest for staging failed")
	}
	digest, err := img.Digest()
	if err != nil || digest.String() != ref.DigestStr() {
		return errors.New("unexpected Nydus manifest digest")
	}
	manifest, err := img.Manifest()
	if err != nil || len(manifest.Layers) < 2 {
		return errors.New("invalid Nydus manifest")
	}
	layers := manifest.Layers
	if layers[len(layers)-1].Annotations[LayerAnnotationNydusBootstrap] != "true" {
		return errors.New("missing Nydus bootstrap layer")
	}
	sizes := make(map[v1.Hash]int64)
	for _, d := range layers[:len(layers)-1] {
		_, annotated := d.Annotations[LayerAnnotationNydusBlob]
		_, ok := blobs[d.Digest]
		if !ok || (!annotated && d.MediaType != MediaTypeNydusBlob) || len(d.URLs) > 0 ||
			d.Size <= 0 || d.Size == math.MaxInt64 {
			return errors.New("invalid Nydus blob descriptor")
		}
		if existing, ok := sizes[d.Digest]; ok && existing != d.Size {
			return errors.New("conflicting Nydus blob sizes")
		}
		sizes[d.Digest] = d.Size
	}
	if len(sizes) != len(blobs) {
		return errors.New("RAFS blob missing from Nydus manifest")
	}
	release, err := c.reserveStageSpace(dir, sizes, blobs)
	if err != nil {
		return err
	}
	defer release()
	for id, done := range blobs {
		if done {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := downloadBlob(ctx, img, id, sizes[id], filepath.Join(dir, id.Hex)); err != nil {
			return err
		}
		blobs[id] = true
	}
	return nil
}

// Reserve space before reading any blob. Concurrent images on the same
// worker must not each spend the same free blocks. Keep the GC margin (10%).
func (c *RegistryClient) reserveStageSpace(dir string, sizes map[v1.Hash]int64, done map[v1.Hash]bool) (func(), error) {
	c.stageMu.Lock()
	defer c.stageMu.Unlock()
	var fs unix.Statfs_t
	statfs := unix.Statfs
	if c.stageStatfsFn != nil {
		statfs = c.stageStatfsFn
	}
	if err := statfs(dir, &fs); err != nil {
		return nil, err
	}
	if fs.Bsize <= 0 || fs.Bavail <= fs.Blocks/10 || c.reservedBlocks >= fs.Bavail-fs.Blocks/10 {
		return nil, errors.New("insufficient disk space for Nydus staging")
	}
	budget := fs.Bavail - fs.Blocks/10 - c.reservedBlocks
	var needed uint64
	for id, size := range sizes {
		if !done[id] {
			blocks := 1 + uint64(size-1)/uint64(fs.Bsize)
			if blocks > budget-needed {
				return nil, errors.New("insufficient disk space for Nydus staging")
			}
			needed += blocks
		}
	}
	c.reservedBlocks += needed
	return func() {
		c.stageMu.Lock()
		c.reservedBlocks -= needed
		c.stageMu.Unlock()
	}, nil
}

func downloadBlob(ctx context.Context, img v1.Image, id v1.Hash, size int64, path string) error {
	layer, err := img.LayerByDigest(id)
	if err != nil {
		return errors.New("resolve Nydus layer failed")
	}
	body, err := layer.Compressed()
	if err != nil {
		return errors.New("fetch Nydus blob failed")
	}
	defer body.Close()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	if err != nil {
		return err
	}
	limited := io.LimitReader(bootstrapReader{ctx: ctx, reader: body}, size+1)
	hash, n, readErr := v1.SHA256(io.TeeReader(limited, f))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || hash != id || n != size {
		os.Remove(path)
		return fmt.Errorf("failed to download or verify Nydus blob %s", id)
	}
	return nil
}
