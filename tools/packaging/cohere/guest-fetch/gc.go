// Copyright (c) 2026 Cohere Inc.
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/opencontainers/go-digest"
)

const (
	// Fetches hold gcLock shared and gc holds it exclusive, so gc never
	// runs during a fetch.
	gcLock                = "gc.lock"
	guestDigestAnnotation = "io.katacontainers.config.hypervisor.guest_digest"
	// A fetched guest's sandbox may not have a containerd task yet, or its
	// VM may not have opened the guest's files.
	inUseGrace = time.Hour
)

// fetchedGuest is a guest this helper installed, with the digests recorded
// for it and when a fetch last returned it.
type fetchedGuest struct {
	id       string
	digests  []string
	lastUsed time.Time
}

// gc removes the guests this helper installed that no sandbox can still
// need, least recently used first: every one unused for keep_unused_hours,
// then more while all installed guests take more than max_total_bytes.
//
// It keeps the guests that config.d points at, which the node image
// installed, and those of the digests a containerd task's OCI spec names:
// until containerd deletes the task, the shim's cleanup reloads the config
// with the spec's annotations, which runs the fetch again.
func gc(cfg *config, now time.Time) error {
	indexDir := filepath.Join(cfg.StateDir, "oci")
	if err := os.MkdirAll(indexDir, 0o700); err != nil {
		return err
	}
	unlock, err := lock(filepath.Join(cfg.StateDir, gcLock), syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer unlock()

	if err := removeLeftovers(cfg.InstallRoot); err != nil {
		return err
	}
	keep, err := guestsInUse(cfg, indexDir)
	if err != nil {
		return err
	}
	guests, err := fetchedGuests(indexDir)
	if err != nil {
		return err
	}
	total, err := treeBytes(cfg.InstallRoot)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	var candidates []*fetchedGuest
	for _, g := range guests {
		if !keep[g.id] && now.Sub(g.lastUsed) >= inUseGrace {
			candidates = append(candidates, g)
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].lastUsed.Before(candidates[j].lastUsed) })
	unused := time.Duration(cfg.KeepUnusedHours) * time.Hour
	for _, g := range candidates {
		if now.Sub(g.lastUsed) < unused && total <= cfg.MaxTotalBytes {
			break
		}
		freed, err := removeGuest(cfg, indexDir, g)
		if err != nil {
			return fmt.Errorf("remove guest %s: %w", g.id, err)
		}
		total -= freed
		fmt.Fprintf(os.Stderr, "kata-guest-fetch gc: removed guest %s (%d bytes), last used %s\n",
			g.id, freed, g.lastUsed.UTC().Format(time.RFC3339))
	}
	if total > cfg.MaxTotalBytes {
		fmt.Fprintf(os.Stderr, "kata-guest-fetch gc: guests take %d bytes, over max_total_bytes %d, but sandboxes may still need them\n",
			total, cfg.MaxTotalBytes)
	}
	return nil
}

// removeLeftovers removes what an interrupted fetch or gc left in root.
func removeLeftovers(root string) error {
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".fetch-") || strings.HasPrefix(e.Name(), ".gc-") {
			if err := os.RemoveAll(filepath.Join(root, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// guestsInUse returns the guest_ids that config.d's drop-ins point into, and
// those recorded for the guest_digest of any containerd task.
func guestsInUse(cfg *config, indexDir string) (map[string]bool, error) {
	keep := map[string]bool{}
	dropIns, err := filepath.Glob(filepath.Join(cfg.ConfigD, "*.toml"))
	if err != nil {
		return nil, err
	}
	for _, path := range dropIns {
		var v any
		if _, err := toml.DecodeFile(path, &v); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		eachString(v, func(s string) {
			if rel, ok := strings.CutPrefix(filepath.Clean(s), cfg.InstallRoot+"/"); ok {
				keep[strings.SplitN(rel, "/", 2)[0]] = true
			}
		})
	}

	specs, err := filepath.Glob(filepath.Join(cfg.TaskDir, "*", "*", "config.json"))
	if err != nil {
		return nil, err
	}
	for _, path := range specs {
		raw, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		var spec struct {
			Annotations map[string]string `json:"annotations"`
		}
		if err := json.Unmarshal(raw, &spec); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		ref, ok := spec.Annotations[guestDigestAnnotation]
		if !ok {
			continue
		}
		d, err := digest.Parse(ref)
		if err != nil {
			continue
		}
		if raw, err := os.ReadFile(filepath.Join(indexDir, d.Encoded())); err == nil {
			var rec record
			if json.Unmarshal(raw, &rec) == nil {
				keep[rec.GuestID] = true
			}
		}
	}
	return keep, nil
}

func eachString(v any, f func(string)) {
	switch v := v.(type) {
	case string:
		f(v)
	case map[string]any:
		for _, e := range v {
			eachString(e, f)
		}
	case []any:
		for _, e := range v {
			eachString(e, f)
		}
	case []map[string]any:
		for _, e := range v {
			eachString(e, f)
		}
	}
}

// fetchedGuests groups the records in indexDir by guest_id.
func fetchedGuests(indexDir string) (map[string]*fetchedGuest, error) {
	entries, err := os.ReadDir(indexDir)
	if err != nil {
		return nil, err
	}
	guests := map[string]*fetchedGuest{}
	for _, e := range entries {
		if !isHex64(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		path := filepath.Join(indexDir, e.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var rec record
		if err := json.Unmarshal(raw, &rec); err != nil || !isHex64(rec.GuestID) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			return nil, err
		}
		g := guests[rec.GuestID]
		if g == nil {
			g = &fetchedGuest{id: rec.GuestID}
			guests[rec.GuestID] = g
		}
		g.digests = append(g.digests, e.Name())
		if fi.ModTime().After(g.lastUsed) {
			g.lastUsed = fi.ModTime()
		}
	}
	return guests, nil
}

// removeGuest drops g's records first, so a later fetch installs it again
// instead of finding it half removed, and returns the bytes it freed.
func removeGuest(cfg *config, indexDir string, g *fetchedGuest) (int64, error) {
	for _, d := range g.digests {
		for _, path := range []string{filepath.Join(indexDir, d), filepath.Join(indexDir, d+".lock")} {
			if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return 0, err
			}
		}
	}
	dir := filepath.Join(cfg.InstallRoot, g.id)
	size, err := treeBytes(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	gone := filepath.Join(cfg.InstallRoot, ".gc-"+g.id)
	if err := os.Rename(dir, gone); err != nil {
		return 0, err
	}
	return size, os.RemoveAll(gone)
}

// treeBytes is the size of the regular files under root.
func treeBytes(root string) (int64, error) {
	var total int64
	err := filepath.WalkDir(root, func(_ string, e fs.DirEntry, err error) error {
		if err != nil || !e.Type().IsRegular() {
			return err
		}
		fi, err := e.Info()
		if err != nil {
			return err
		}
		total += fi.Size()
		return nil
	})
	return total, err
}
