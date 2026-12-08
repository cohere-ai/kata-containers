// Copyright (c) 2026 Cohere Inc.
//
// SPDX-License-Identifier: Apache-2.0

// kata-guest-fetch installs the Kata guest release a sandbox names by OCI
// digest, and prints the path of the guest's runtime config drop-in. The Kata
// shim runs it as guest_fetcher for the
// io.katacontainers.config.hypervisor.guest_digest annotation.
//
// A guest is installed only if:
//   - it is in the configured repository, and its files match the digest
//   - its provenance was signed by the guest release workflow, on a
//     GitHub-hosted runner, for a <tag_prefix>* tag of the source repository
//   - guest.json says it is for this host release and runtime, its files
//     match guest.json, and its guest_id is recomputed from them
//
// "kata-guest-fetch --config <file> gc" removes the guests no sandbox can
// still need; the host runs it from a systemd timer.
//
// Usage: kata-guest-fetch --config <file> sha256:<hex>|gc
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/opencontainers/go-digest"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"oras.land/oras-go/v2/registry/remote"
)

// config is written by the host release, next to the runtime config.
type config struct {
	// Repository the guests are pulled from, e.g.
	// ghcr.io/cohere-ai/kata-containers/kata-guest.
	Repository string `json:"repository"`
	// SourceRepository and SignerWorkflow, as gh attestation verify's --repo
	// and --signer-workflow.
	SourceRepository string `json:"source_repository"`
	SignerWorkflow   string `json:"signer_workflow"`
	// TagPrefix is the start of the tags the workflow may have run for.
	TagPrefix string `json:"tag_prefix"`
	// HostRelease and Runtime must match the guest's guest.json.
	HostRelease string `json:"host_release"`
	Runtime     string `json:"runtime"`
	// InstallRoot holds one directory per guest_id; DropIn is the drop-in's
	// name in it.
	InstallRoot string `json:"install_root"`
	DropIn      string `json:"drop_in"`
	// StateDir holds which guest_id each digest installed, the locks, and
	// the Sigstore trust root cache.
	StateDir       string `json:"state_dir"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	// MaxBytes bounds the size of one guest's files.
	MaxBytes int64 `json:"max_bytes"`
	// gc keeps the guests ConfigD's drop-ins point at, and those named by
	// the OCI specs of the containerd tasks in TaskDir/<namespace>/<id>.
	ConfigD string `json:"config_d"`
	TaskDir string `json:"task_dir"`
	// gc removes the other guests unused for KeepUnusedHours, then more
	// while all installed guests take more than MaxTotalBytes.
	KeepUnusedHours int   `json:"keep_unused_hours"`
	MaxTotalBytes   int64 `json:"max_total_bytes"`
}

var fileName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*$`)

func main() {
	configPath := flag.String("config", "", "the host release's kata-guest-fetch config")
	flag.Parse()
	if *configPath == "" || flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: kata-guest-fetch --config <file> sha256:<hex>|gc")
		os.Exit(2)
	}
	if flag.Arg(0) == "gc" {
		cfg, err := loadConfig(*configPath)
		if err == nil {
			err = gc(cfg, time.Now())
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "kata-guest-fetch gc: %v\n", err)
			os.Exit(1)
		}
		return
	}
	path, rec, err := run(*configPath, flag.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "kata-guest-fetch: %s: %v\n", flag.Arg(0), err)
		os.Exit(1)
	}
	// The shim logs this, so a node's logs say where each sandbox's guest
	// was built.
	fmt.Fprintf(os.Stderr, "kata-guest-fetch: %s: %s\n", flag.Arg(0), rec)
	fmt.Println(path)
}

func (r record) String() string {
	p := r.Provenance
	return fmt.Sprintf("guest %s, built from tag %s at commit %s by %s", r.GuestID, p.Tag, p.Commit, p.Run)
}

func run(configPath, ref string) (string, record, error) {
	cfg, err := loadConfig(configPath)
	if err != nil {
		return "", record{}, err
	}
	d, err := digest.Parse(ref)
	if err != nil || d.Algorithm() != digest.SHA256 {
		return "", record{}, errors.New("not a sha256 digest")
	}
	repo, err := remote.NewRepository(cfg.Repository)
	if err != nil {
		return "", record{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.TimeoutSeconds)*time.Second)
	defer cancel()

	// The trust root is fetched only for a guest that is not installed yet.
	verify := func(bundleJSON []byte, d digest.Digest) (provenance, error) {
		opts := tuf.DefaultOptions()
		opts.CachePath = filepath.Join(cfg.StateDir, "tuf")
		trusted, err := root.FetchTrustedRootWithOptions(opts)
		if err != nil {
			return provenance{}, fmt.Errorf("fetch the Sigstore trust root: %w", err)
		}
		v, err := newSignatureVerifier(cfg, trusted)
		if err != nil {
			return provenance{}, err
		}
		return v.verify(bundleJSON, d)
	}
	return install(ctx, cfg, repo, verify, d)
}

func loadConfig(path string) (*config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var cfg config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for name, v := range map[string]string{
		"repository": cfg.Repository, "source_repository": cfg.SourceRepository,
		"signer_workflow": cfg.SignerWorkflow, "tag_prefix": cfg.TagPrefix,
		"host_release": cfg.HostRelease, "runtime": cfg.Runtime,
	} {
		if v == "" {
			return nil, fmt.Errorf("%s: %s is empty", path, name)
		}
	}
	for name, v := range map[string]string{
		"install_root": cfg.InstallRoot, "state_dir": cfg.StateDir,
		"config_d": cfg.ConfigD, "task_dir": cfg.TaskDir,
	} {
		if !filepath.IsAbs(v) || filepath.Clean(v) != v {
			return nil, fmt.Errorf("%s: %s must be a clean absolute path", path, name)
		}
	}
	if !fileName.MatchString(cfg.DropIn) {
		return nil, fmt.Errorf("%s: drop_in must be a file name", path)
	}
	if cfg.TimeoutSeconds <= 0 || cfg.MaxBytes <= 0 || cfg.KeepUnusedHours <= 0 || cfg.MaxTotalBytes <= 0 {
		return nil, fmt.Errorf("%s: timeout_seconds, max_bytes, keep_unused_hours and max_total_bytes must be positive", path)
	}
	return &cfg, nil
}
