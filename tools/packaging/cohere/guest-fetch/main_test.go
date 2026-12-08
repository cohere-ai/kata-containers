// Copyright (c) 2026 Cohere Inc.
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/content/memory"
)

// kata-guest-v4.4.0-cohere.1, whose guest.json and provenance bundle are in
// testdata with the Sigstore trust root that verifies it.
const (
	releaseDigest       = "sha256:faabca9c34ba660d494393561be7e8f04dd877b3a50fc67c2ae6d63cb5006c19"
	releaseKernelParams = "cgroup_no_v1=all pci=realloc pci=nocrs pci=assign-busses nvrc.smi.srs=1 agent.guest_components_rest_api=all agent.require_initdata=true"
)

var releaseProvenance = provenance{
	Tag:    "kata-guest-v4.4.0-cohere.1",
	Commit: "96171a41e204884d1cca8f73f19e0486338235c2",
	Run:    "https://github.com/cohere-ai/kata-containers/actions/runs/47155643055/attempts/1",
}

func releaseConfig(t *testing.T) *config {
	return &config{
		Repository:       "ghcr.io/cohere-ai/kata-containers/kata-guest",
		SourceRepository: "cohere-ai/kata-containers",
		SignerWorkflow:   "cohere-ai/kata-containers/.github/workflows/cohere-kata-guest-release.yaml",
		TagPrefix:        "kata-guest-v",
		HostRelease:      "kata-host-v4.4.0-cohere.2",
		Runtime:          "kata-qemu-nvidia-gpu-tdx-runtime-rs",
		InstallRoot:      filepath.Join(t.TempDir(), "guests"),
		DropIn:           "60-cohere-guest.toml",
		StateDir:         filepath.Join(t.TempDir(), "state"),
		TimeoutSeconds:   60,
		MaxBytes:         1 << 20,
	}
}

func TestGuestIDMatchesTheRelease(t *testing.T) {
	var g guestRelease
	raw, err := os.ReadFile("testdata/guest.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	if id := guestID(g.FilesSHA256, g.DropIn, releaseKernelParams); id != g.GuestID {
		t.Fatalf("guestID = %s, guest.json has %s", id, g.GuestID)
	}
}

func TestSignatureVerifier(t *testing.T) {
	trusted, err := root.NewTrustedRootFromPath("testdata/trusted_root.json")
	if err != nil {
		t.Fatal(err)
	}
	bundleJSON, err := os.ReadFile("testdata/bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	other := digest.FromString("another release")
	for name, tc := range map[string]struct {
		edit   func(*config)
		digest digest.Digest
		want   string
	}{
		"the release":        {func(*config) {}, releaseDigest, ""},
		"another digest":     {func(*config) {}, other, "artifact"},
		"a host release tag": {func(c *config) { c.TagPrefix = "kata-host-v" }, releaseDigest, "SAN"},
		"another workflow":   {func(c *config) { c.SignerWorkflow = "cohere-ai/kata-containers/.github/workflows/other.yaml" }, releaseDigest, "SAN"},
		"another source":     {func(c *config) { c.SourceRepository = "cohere-ai/other" }, releaseDigest, "SourceRepositoryURI"},
		"a prefix of the workflow": {func(c *config) {
			c.SignerWorkflow = "cohere-ai/kata-containers/.github/workflows/cohere-kata-guest-release.y"
		}, releaseDigest, "SAN"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := releaseConfig(t)
			tc.edit(cfg)
			v, err := newSignatureVerifier(cfg, trusted)
			if err != nil {
				t.Fatal(err)
			}
			prov, err := v.verify(bundleJSON, tc.digest)
			if tc.want == "" && err != nil {
				t.Fatalf("verify: %v", err)
			}
			if tc.want == "" && prov != releaseProvenance {
				t.Fatalf("provenance = %+v", prov)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("verify = %v, want an error about %s", err, tc.want)
			}
		})
	}
}

// fakeRelease is a guest release in an in-memory registry, signed with a
// bundle that verifyFake accepts.
type fakeRelease struct {
	files    map[string][]byte
	guest    map[string]any
	titles   map[string]string
	unsigned bool
}

const fakeBundle = `{"fake": "bundle"}`

var fakeProvenance = provenance{Tag: "kata-guest-v0.0.0-test", Commit: "0123456789abcdef0123456789abcdef01234567", Run: "https://example.com/run/1"}

func verifyFake(bundleJSON []byte, _ digest.Digest) (provenance, error) {
	if string(bundleJSON) != fakeBundle {
		return provenance{}, errors.New("bad bundle")
	}
	return fakeProvenance, nil
}

func newFakeRelease(cfg *config) *fakeRelease {
	files := map[string][]byte{
		"vmlinuz":    []byte("kernel"),
		"root.img":   []byte("root image"),
		cfg.DropIn:   []byte("[hypervisor.qemu]\nkernel_params = \"agent.require_initdata=true\"\n"),
		"extra.img":  []byte("extension"),
		"guest.json": nil,
	}
	sums := map[string]string{}
	for name, data := range files {
		if name != guestJSON {
			sums[name] = digest.FromBytes(data).Encoded()
		}
	}
	id := guestID(sums, cfg.DropIn, "agent.require_initdata=true")
	return &fakeRelease{
		files: files,
		guest: map[string]any{
			"schema_version": 1,
			"host_release":   cfg.HostRelease,
			"runtime":        cfg.Runtime,
			"guest_id":       id,
			"install_dir":    filepath.Join(cfg.InstallRoot, id),
			"drop_in":        cfg.DropIn,
			"files_sha256":   sums,
		},
		titles: map[string]string{},
	}
}

func (r *fakeRelease) push(t *testing.T) (*memory.Store, digest.Digest) {
	ctx := context.Background()
	store := memory.New()
	var err error
	r.files[guestJSON], err = json.Marshal(r.guest)
	if err != nil {
		t.Fatal(err)
	}
	var layers []ocispec.Descriptor
	for name, data := range r.files {
		desc := content.NewDescriptorFromBytes("application/octet-stream", data)
		title := name
		if override, ok := r.titles[name]; ok {
			title = override
		}
		desc.Annotations = map[string]string{ocispec.AnnotationTitle: title}
		if err := store.Push(ctx, desc, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		layers = append(layers, desc)
	}
	manifest, err := oras.PackManifest(ctx, store, oras.PackManifestVersion1_1, guestArtifactType,
		oras.PackManifestOptions{Layers: layers})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Tag(ctx, manifest, manifest.Digest.String()); err != nil {
		t.Fatal(err)
	}
	if !r.unsigned {
		b := content.NewDescriptorFromBytes("application/vnd.dev.sigstore.bundle.v0.3+json", []byte(fakeBundle))
		if err := store.Push(ctx, b, strings.NewReader(fakeBundle)); err != nil {
			t.Fatal(err)
		}
		if _, err := oras.PackManifest(ctx, store, oras.PackManifestVersion1_1, b.MediaType,
			oras.PackManifestOptions{Layers: []ocispec.Descriptor{b}, Subject: &manifest}); err != nil {
			t.Fatal(err)
		}
	}
	return store, manifest.Digest
}

func TestInstall(t *testing.T) {
	cfg := releaseConfig(t)
	release := newFakeRelease(cfg)
	store, d := release.push(t)
	path, rec, err := install(context.Background(), cfg, store, verifyFake, d)
	if err != nil {
		t.Fatal(err)
	}
	id := release.guest["guest_id"].(string)
	dir := filepath.Join(cfg.InstallRoot, id)
	if path != filepath.Join(dir, cfg.DropIn) {
		t.Fatalf("path = %s", path)
	}
	if want := (record{GuestID: id, Provenance: fakeProvenance}); rec != want {
		t.Fatalf("record = %+v, want %+v", rec, want)
	}
	for name, data := range release.files {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if name == guestJSON {
			if err == nil {
				t.Fatalf("%s installed", name)
			}
			continue
		}
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s: %q, %v", name, got, err)
		}
	}

	// A digest installed before is not fetched or verified again, and still
	// reports where it was built.
	again, againRec, err := install(context.Background(), cfg, memory.New(), nil, d)
	if err != nil || again != path || againRec != rec {
		t.Fatalf("second install = %s, %+v, %v", again, againRec, err)
	}
}

func TestInstallReusesTheSameFiles(t *testing.T) {
	cfg := releaseConfig(t)
	release := newFakeRelease(cfg)
	store, d := release.push(t)
	first, _, err := install(context.Background(), cfg, store, verifyFake, d)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(cfg.StateDir, "oci")); err != nil {
		t.Fatal(err)
	}
	second, _, err := install(context.Background(), cfg, store, verifyFake, d)
	if err != nil || second != first {
		t.Fatalf("install = %s, %v", second, err)
	}

	if err := os.RemoveAll(filepath.Join(cfg.StateDir, "oci")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(first), "vmlinuz"), []byte("other"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := install(context.Background(), cfg, store, verifyFake, d); err == nil {
		t.Fatal("installed over other files")
	}
}

func TestInstallRejects(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*config, *fakeRelease)
		want string
	}{
		"unsigned": {func(_ *config, r *fakeRelease) { r.unsigned = true }, "no provenance"},
		"another host release": {func(_ *config, r *fakeRelease) {
			r.guest["host_release"] = "kata-host-v4.4.0-cohere.1"
		}, "host release"},
		"another runtime": {func(_ *config, r *fakeRelease) {
			r.guest["runtime"] = "kata-qemu"
		}, "runtime"},
		"install_dir elsewhere": {func(_ *config, r *fakeRelease) {
			r.guest["install_dir"] = "/opt/kata/share/kata-containers/guests/" + r.guest["guest_id"].(string)
		}, "install_dir"},
		"a file guest.json does not list": {func(_ *config, r *fakeRelease) {
			r.files["unlisted.img"] = []byte("unlisted")
		}, "lists"},
		"a file that does not match guest.json": {func(_ *config, r *fakeRelease) {
			r.files["root.img"] = []byte("other root image")
		}, "does not match"},
		"a guest_id that is not its files'": {func(c *config, r *fakeRelease) {
			id := digest.FromString("other").Encoded()
			r.guest["guest_id"] = id
			r.guest["install_dir"] = filepath.Join(c.InstallRoot, id)
		}, "guest_id is"},
		"other kernel_params": {func(c *config, r *fakeRelease) {
			r.files[c.DropIn] = []byte("[hypervisor.qemu]\nkernel_params = \"agent.debug_console\"\n")
			r.guest["files_sha256"].(map[string]string)[c.DropIn] = digest.FromBytes(r.files[c.DropIn]).Encoded()
		}, "guest_id is"},
		"a path in a layer title": {func(_ *config, r *fakeRelease) {
			r.titles["root.img"] = "../root.img"
		}, "plain file name"},
		"too large": {func(c *config, _ *fakeRelease) { c.MaxBytes = 10 }, "larger than"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := releaseConfig(t)
			release := newFakeRelease(cfg)
			tc.edit(cfg, release)
			store, d := release.push(t)
			_, _, err := install(context.Background(), cfg, store, verifyFake, d)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("install = %v, want an error about %q", err, tc.want)
			}
			entries, _ := os.ReadDir(cfg.InstallRoot)
			if len(entries) != 0 {
				t.Fatalf("left %v in %s", entries, cfg.InstallRoot)
			}
		})
	}
}

func TestInstallRejectsAnotherArtifact(t *testing.T) {
	cfg := releaseConfig(t)
	ctx := context.Background()
	store := memory.New()
	manifest, err := oras.PackManifest(ctx, store, oras.PackManifestVersion1_1, "application/vnd.cohere.kata.host", oras.PackManifestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Tag(ctx, manifest, manifest.Digest.String()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := install(ctx, cfg, store, verifyFake, manifest.Digest); err == nil || !strings.Contains(err.Error(), guestArtifactType) {
		t.Fatalf("install = %v", err)
	}
}

func TestLoadConfig(t *testing.T) {
	valid := releaseConfig(t)
	for name, tc := range map[string]struct {
		edit func(map[string]any)
		ok   bool
	}{
		"valid":               {func(map[string]any) {}, true},
		"unknown key":         {func(m map[string]any) { m["allow_any_guest"] = true }, false},
		"relative root":       {func(m map[string]any) { m["install_root"] = "guests" }, false},
		"unclean root":        {func(m map[string]any) { m["install_root"] = "/opt/kata/../guests" }, false},
		"drop-in with a path": {func(m map[string]any) { m["drop_in"] = "../60-cohere-guest.toml" }, false},
		"no tag prefix":       {func(m map[string]any) { m["tag_prefix"] = "" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(valid)
			var m map[string]any
			_ = json.Unmarshal(raw, &m)
			tc.edit(m)
			raw, _ = json.Marshal(m)
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := loadConfig(path)
			if (err == nil) != tc.ok {
				t.Fatal(fmt.Sprint("loadConfig: ", err))
			}
		})
	}
}
