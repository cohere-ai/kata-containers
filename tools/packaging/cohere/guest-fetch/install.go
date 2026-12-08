// Copyright (c) 2026 Cohere Inc.
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/registry"
)

const (
	guestArtifactType  = "application/vnd.cohere.kata.guest"
	bundleTypePrefix   = "application/vnd.dev.sigstore.bundle"
	guestJSON          = "guest.json"
	maxMetadataBytes   = 4 << 20
	maxLayers          = 16
	guestSchemaVersion = 1
)

// verifyFunc checks a Sigstore bundle's signature over a manifest digest.
type verifyFunc func(bundleJSON []byte, d digest.Digest) (provenance, error)

// provenance is where a guest's verified provenance says it was built.
type provenance struct {
	Tag    string `json:"tag"`
	Commit string `json:"commit"`
	Run    string `json:"run"`
}

// record is what the state directory keeps for each installed digest, so a
// later run can report the guest without verifying it again.
type record struct {
	GuestID    string     `json:"guest_id"`
	Provenance provenance `json:"provenance"`
}

// guestRelease is the part of guest.json the host checks.
type guestRelease struct {
	SchemaVersion int               `json:"schema_version"`
	HostRelease   string            `json:"host_release"`
	Runtime       string            `json:"runtime"`
	GuestID       string            `json:"guest_id"`
	InstallDir    string            `json:"install_dir"`
	DropIn        string            `json:"drop_in"`
	FilesSHA256   map[string]string `json:"files_sha256"`
}

// install installs guest d unless a previous run did, and returns the path
// of its drop-in and its record. Its record's mtime is when gc last saw the
// guest used.
func install(ctx context.Context, cfg *config, src oras.ReadOnlyGraphTarget, verify verifyFunc, d digest.Digest) (string, record, error) {
	indexDir := filepath.Join(cfg.StateDir, "oci")
	index := filepath.Join(indexDir, d.Encoded())
	if err := os.MkdirAll(indexDir, 0o700); err != nil {
		return "", record{}, err
	}
	unlockGC, err := lock(filepath.Join(cfg.StateDir, gcLock), syscall.LOCK_SH)
	if err != nil {
		return "", record{}, err
	}
	defer unlockGC()
	if path, rec, ok := installed(cfg, index); ok {
		return path, rec, touch(index)
	}
	unlock, err := lock(index+".lock", syscall.LOCK_EX)
	if err != nil {
		return "", record{}, err
	}
	defer unlock()
	// Sandboxes started together wait for the first one's download.
	if path, rec, ok := installed(cfg, index); ok {
		return path, rec, touch(index)
	}

	desc, manifest, err := fetchManifest(ctx, src, d)
	if err != nil {
		return "", record{}, err
	}
	prov, err := verifySignature(ctx, src, desc, verify)
	if err != nil {
		return "", record{}, err
	}

	if err := os.MkdirAll(cfg.InstallRoot, 0o755); err != nil {
		return "", record{}, err
	}
	tmp := filepath.Join(cfg.InstallRoot, ".fetch-"+d.Encoded())
	if err := os.RemoveAll(tmp); err != nil {
		return "", record{}, err
	}
	if err := os.Mkdir(tmp, 0o755); err != nil {
		return "", record{}, err
	}
	defer os.RemoveAll(tmp)
	layers, err := pullLayers(ctx, src, manifest, tmp, cfg.MaxBytes)
	if err != nil {
		return "", record{}, err
	}
	guest, err := checkGuest(cfg, tmp, layers)
	if err != nil {
		return "", record{}, err
	}
	if err := os.Remove(filepath.Join(tmp, guestJSON)); err != nil {
		return "", record{}, err
	}

	dir := filepath.Join(cfg.InstallRoot, guest.GuestID)
	if _, err := os.Lstat(dir); err == nil {
		// The host image, or another digest of the same files, installed it.
		if err := checkFiles(dir, guest.FilesSHA256); err != nil {
			return "", record{}, fmt.Errorf("%s holds other files than guest %s: %w", dir, guest.GuestID, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", record{}, err
	} else if err := os.Rename(tmp, dir); err != nil {
		return "", record{}, err
	}
	rec := record{GuestID: guest.GuestID, Provenance: prov}
	raw, err := json.Marshal(rec)
	if err != nil {
		return "", record{}, err
	}
	if err := writeFileAtomic(index, append(raw, '\n'), 0o600); err != nil {
		return "", record{}, err
	}
	return filepath.Join(dir, cfg.DropIn), rec, nil
}

// installed returns the drop-in and record of the guest a previous run
// installed for index's digest.
func installed(cfg *config, index string) (string, record, bool) {
	raw, err := os.ReadFile(index)
	if err != nil {
		return "", record{}, false
	}
	var rec record
	if err := json.Unmarshal(raw, &rec); err != nil || !isHex64(rec.GuestID) {
		return "", record{}, false
	}
	path := filepath.Join(cfg.InstallRoot, rec.GuestID, cfg.DropIn)
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
		return "", record{}, false
	}
	return path, rec, true
}

func fetchManifest(ctx context.Context, src oras.ReadOnlyGraphTarget, d digest.Digest) (ocispec.Descriptor, ocispec.Manifest, error) {
	var manifest ocispec.Manifest
	desc, err := src.Resolve(ctx, d.String())
	if err != nil {
		return desc, manifest, err
	}
	if desc.Digest != d || desc.MediaType != ocispec.MediaTypeImageManifest || desc.Size > maxMetadataBytes {
		return desc, manifest, fmt.Errorf("%s is not a guest release manifest", d)
	}
	raw, err := content.FetchAll(ctx, src, desc)
	if err != nil {
		return desc, manifest, err
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return desc, manifest, err
	}
	if manifest.MediaType != ocispec.MediaTypeImageManifest || manifest.ArtifactType != guestArtifactType {
		return desc, manifest, fmt.Errorf("%s is not a %s artifact", d, guestArtifactType)
	}
	return desc, manifest, nil
}

// verifySignature accepts the manifest if any of its Sigstore bundles
// verifies, and returns that bundle's provenance.
func verifySignature(ctx context.Context, src oras.ReadOnlyGraphTarget, desc ocispec.Descriptor, verify verifyFunc) (provenance, error) {
	referrers, err := registry.Referrers(ctx, src, desc, "")
	if err != nil {
		return provenance{}, fmt.Errorf("list the provenance: %w", err)
	}
	var errs []error
	for _, r := range referrers {
		if !strings.HasPrefix(r.ArtifactType, bundleTypePrefix) {
			continue
		}
		prov, err := func() (provenance, error) {
			if r.Size > maxMetadataBytes {
				return provenance{}, errors.New("bundle manifest too large")
			}
			raw, err := content.FetchAll(ctx, src, r)
			if err != nil {
				return provenance{}, err
			}
			var m ocispec.Manifest
			if err := json.Unmarshal(raw, &m); err != nil {
				return provenance{}, err
			}
			if len(m.Layers) != 1 || !strings.HasPrefix(m.Layers[0].MediaType, bundleTypePrefix) || m.Layers[0].Size > maxMetadataBytes {
				return provenance{}, errors.New("not one Sigstore bundle")
			}
			bundleJSON, err := content.FetchAll(ctx, src, m.Layers[0])
			if err != nil {
				return provenance{}, err
			}
			return verify(bundleJSON, desc.Digest)
		}()
		if err == nil {
			return prov, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", r.Digest, err))
	}
	if len(errs) == 0 {
		return provenance{}, errors.New("no provenance")
	}
	return provenance{}, fmt.Errorf("no provenance verifies: %w", errors.Join(errs...))
}

// pullLayers writes each layer to dir under its title and returns the
// layers by title.
func pullLayers(ctx context.Context, src oras.ReadOnlyGraphTarget, manifest ocispec.Manifest, dir string, maxBytes int64) (map[string]ocispec.Descriptor, error) {
	if len(manifest.Layers) > maxLayers {
		return nil, fmt.Errorf("%d layers", len(manifest.Layers))
	}
	layers := map[string]ocispec.Descriptor{}
	var total int64
	for _, layer := range manifest.Layers {
		name := layer.Annotations[ocispec.AnnotationTitle]
		if !fileName.MatchString(name) {
			return nil, fmt.Errorf("layer %s has no plain file name", layer.Digest)
		}
		if _, dup := layers[name]; dup {
			return nil, fmt.Errorf("two layers named %s", name)
		}
		if layer.Size < 0 || total+layer.Size > maxBytes {
			return nil, fmt.Errorf("guest is larger than %d bytes", maxBytes)
		}
		total += layer.Size
		layers[name] = layer
	}
	for name, layer := range layers {
		if err := pullLayer(ctx, src, layer, filepath.Join(dir, name)); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return layers, nil
}

func pullLayer(ctx context.Context, src oras.ReadOnlyGraphTarget, layer ocispec.Descriptor, path string) error {
	rc, err := src.Fetch(ctx, layer)
	if err != nil {
		return err
	}
	defer rc.Close()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	vr := content.NewVerifyReader(rc, layer)
	if _, err := io.Copy(f, vr); err != nil {
		f.Close()
		return err
	}
	if err := vr.Verify(); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// checkGuest checks guest.json in dir against this host and the pulled
// layers, and recomputes the guest_id that names the install directory.
func checkGuest(cfg *config, dir string, layers map[string]ocispec.Descriptor) (*guestRelease, error) {
	raw, err := os.ReadFile(filepath.Join(dir, guestJSON))
	if err != nil {
		return nil, err
	}
	var g guestRelease
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, fmt.Errorf("%s: %w", guestJSON, err)
	}
	switch {
	case g.SchemaVersion != guestSchemaVersion:
		return nil, fmt.Errorf("%s schema_version %d, not %d", guestJSON, g.SchemaVersion, guestSchemaVersion)
	case g.HostRelease != cfg.HostRelease:
		return nil, fmt.Errorf("guest is for host release %q, not %q", g.HostRelease, cfg.HostRelease)
	case g.Runtime != cfg.Runtime:
		return nil, fmt.Errorf("guest is for runtime %q, not %q", g.Runtime, cfg.Runtime)
	case g.DropIn != cfg.DropIn:
		return nil, fmt.Errorf("guest drop-in %q, not %q", g.DropIn, cfg.DropIn)
	case !isHex64(g.GuestID) || g.InstallDir != filepath.Join(cfg.InstallRoot, g.GuestID):
		return nil, fmt.Errorf("guest_id %q and install_dir %q are not under %s", g.GuestID, g.InstallDir, cfg.InstallRoot)
	}
	if len(g.FilesSHA256) != len(layers)-1 {
		return nil, fmt.Errorf("%s lists %d files, the release has %d", guestJSON, len(g.FilesSHA256), len(layers)-1)
	}
	if _, ok := g.FilesSHA256[g.DropIn]; !ok {
		return nil, fmt.Errorf("%s does not list the drop-in", guestJSON)
	}
	for name, sum := range g.FilesSHA256 {
		layer, ok := layers[name]
		if !ok || name == guestJSON {
			return nil, fmt.Errorf("%s lists %s, which the release does not have", guestJSON, name)
		}
		if layer.Digest.Algorithm() != digest.SHA256 || layer.Digest.Encoded() != sum {
			return nil, fmt.Errorf("%s does not match %s", name, guestJSON)
		}
	}

	var dropIn struct {
		Hypervisor map[string]struct {
			KernelParams string `toml:"kernel_params"`
		} `toml:"hypervisor"`
	}
	if _, err := toml.DecodeFile(filepath.Join(dir, g.DropIn), &dropIn); err != nil {
		return nil, fmt.Errorf("%s: %w", g.DropIn, err)
	}
	if len(dropIn.Hypervisor) != 1 {
		return nil, fmt.Errorf("%s must set one hypervisor", g.DropIn)
	}
	var kernelParams string
	for _, hv := range dropIn.Hypervisor {
		kernelParams = hv.KernelParams
	}
	if id := guestID(g.FilesSHA256, g.DropIn, kernelParams); id != g.GuestID {
		return nil, fmt.Errorf("guest_id is %s, not %s", id, g.GuestID)
	}
	return &g, nil
}

// guestID is assemble-guest.sh's: the sha256 of `sha256sum` output for every
// file but the drop-in, in file name order, then "kernel_params <params>".
func guestID(files map[string]string, dropIn, kernelParams string) string {
	names := make([]string, 0, len(files))
	for name := range files {
		if name != dropIn {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	h := sha256.New()
	for _, name := range names {
		fmt.Fprintf(h, "%s  %s\n", files[name], name)
	}
	fmt.Fprintf(h, "kernel_params %s\n", kernelParams)
	return hex.EncodeToString(h.Sum(nil))
}

// checkFiles checks that dir, not a symlink, holds files with these sha256.
func checkFiles(dir string, files map[string]string) error {
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return errors.New("not a directory")
	}
	for name, want := range files {
		path := filepath.Join(dir, name)
		if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", name)
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		if hex.EncodeToString(h.Sum(nil)) != want {
			return fmt.Errorf("%s does not match", name)
		}
	}
	return nil
}

func touch(path string) error {
	now := time.Now()
	return os.Chtimes(path, now, now)
}

func lock(path string, how int) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}
