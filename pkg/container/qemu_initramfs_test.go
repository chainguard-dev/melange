// Copyright 2026 Chainguard, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package container

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	apko_types "chainguard.dev/apko/pkg/build/types"
	"github.com/chainguard-dev/clog"
	"github.com/chainguard-dev/clog/slogtest"
	"github.com/u-root/u-root/pkg/cpio"
)

// testArchive returns an archive that has the named files, filled with fill.
func testArchive(t *testing.T, fill string, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := cpio.Newc.Writer(&buf)
	for _, name := range names {
		if err := w.WriteRecord(cpio.StaticFile(name, strings.Repeat(fill, 32<<10), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	if err := cpio.WriteTrailer(w); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// testCached returns the content of a cached file that holds archive.
func testCached(t *testing.T, archive []byte) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cached")
	if err := storeCachedInitramfs(path, bytes.NewReader(archive)); err != nil {
		t.Fatal(err)
	}
	return mustRead(t, path)
}

func mustWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// expire makes the file at path too old to be used as a cache.
func expire(t *testing.T, path string) {
	t.Helper()
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
}

// initramfsTest runs generateCpioWith in an empty directory.
type initramfsTest struct {
	cfg    *Config
	path   string // of the cached file, whose directory exists
	builds int
	log    bytes.Buffer
}

func newInitramfsTest(t *testing.T) *initramfsTest {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("QEMU_BASE_INITRAMFS", "")
	t.Setenv("QEMU_ADDITIONAL_PACKAGES", "")
	t.Setenv("QEMU_KERNEL_MODULES", "")
	cfg := testConfigWithSSHKeys(t)
	cfg.Arch = apko_types.ParseArchitecture("x86_64")
	dir := filepath.Join("kernel", "x86_64", "melange-cpio")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return &initramfsTest{cfg: cfg, path: filepath.Join(dir, "melange-guest.initramfs.cpio")}
}

// run generates a guest image, in which a new build gives archive, and checks
// that the image is want followed by the records that are added at run time.
func (it *initramfsTest) run(t *testing.T, archive, want []byte) {
	t.Helper()
	ctx := clog.WithLogger(t.Context(), clog.New(slog.NewTextHandler(&it.log, nil)))
	guest, err := generateCpioWith(ctx, it.cfg, func(_ context.Context, _ apko_types.Architecture, _ MicrovmConfig, path string) error {
		it.builds++
		return os.WriteFile(path, archive, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(guest)
	got := mustRead(t, guest)
	if !bytes.HasPrefix(got, want) || !bytes.HasPrefix(got[len(want):], []byte("070701")) {
		t.Error("the guest image is not the expected archive followed by more records")
	}
	if bytes.Contains(got[len(want):], []byte("initramfs-digest")) {
		t.Error("the guest image contains the digest of the cached file")
	}
}

func TestGenerateCpioCache(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a", observabilityHookSentinel, "usr/bin/b")
	other := testArchive(t, "o", "usr/bin/a", observabilityHookSentinel, "usr/bin/b")
	cached := testCached(t, good)
	digest := cached[len(good):]

	for _, tt := range []struct {
		name       string
		cached     []byte
		expired    bool
		wantBuilds int
	}{
		{name: "none", wantBuilds: 1},
		{name: "whole", cached: cached},
		{name: "too old", cached: cached, expired: true, wantBuilds: 1},
		{name: "from an older version", cached: good, wantBuilds: 1},
		{name: "empty", cached: []byte{}, wantBuilds: 1},
		{name: "zeros", cached: make([]byte, len(cached)), wantBuilds: 1},
		{name: "half", cached: cached[:len(cached)/2], wantBuilds: 1},
		{name: "last byte missing", cached: cached[:len(cached)-1], wantBuilds: 1},
		{name: "stale tail", cached: slices.Concat(cached, cached[len(cached)-1000:]), wantBuilds: 1},
		{name: "other archive", cached: slices.Concat(other, digest), wantBuilds: 1},
		{name: "digest only", cached: digest, wantBuilds: 1},
		{name: "other digest version", cached: slices.Concat(good, bytes.Replace(digest, []byte("v1 "), []byte("v2 "), 1)), wantBuilds: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			if tt.cached != nil {
				mustWrite(t, it.path, tt.cached)
			}
			if tt.expired {
				expire(t, it.path)
			}

			// The second run uses what the first one left.
			for range 2 {
				it.cfg.ObservabilityHook = false
				it.run(t, good, good)
				if !it.cfg.ObservabilityHook {
					t.Error("ObservabilityHook = false, want true")
				}
				if it.builds != tt.wantBuilds {
					t.Errorf("%d builds, want %d", it.builds, tt.wantBuilds)
				}
				if !bytes.Equal(mustRead(t, it.path), cached) {
					t.Error("the cached file is not the archive with its digest")
				}
			}
		})
	}
}

// Whatever part of a file comes from one writer and the rest from another, it is
// used only if the result is what one of them wrote.
func TestLoadCachedInitramfsMix(t *testing.T) {
	// The same length and layout, so that every mix parses.
	names := []string{"usr/bin/a", "usr/bin/b"}
	archives := [][]byte{testArchive(t, "a", names...), testArchive(t, "b", names...)}
	a, b := testCached(t, archives[0]), testCached(t, archives[1])
	if len(a) != len(b) {
		t.Fatalf("the files have %d and %d bytes, want the same", len(a), len(b))
	}

	cuts := []int{0, len(archives[0]), len(a)}
	for cut := 1000; cut < len(a); cut += 4096 {
		cuts = append(cuts, cut)
	}
	used := 0
	path := filepath.Join(t.TempDir(), "cached")
	for _, cut := range cuts {
		mix := slices.Concat(a[:cut], b[cut:])
		mustWrite(t, path, mix)
		guest, err := os.CreateTemp(t.TempDir(), "")
		if err != nil {
			t.Fatal(err)
		}
		defer guest.Close()

		whole := bytes.Equal(mix, a) || bytes.Equal(mix, b)
		if err := loadCachedInitramfs(guest, path); (err == nil) != whole {
			t.Errorf("cut at %d of %d: loadCachedInitramfs() = %v, want success %t", cut, len(a), err, whole)
		}
		if whole {
			used++
		}
	}
	if used != 2 {
		t.Errorf("%d whole files, want 2", used)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// Two runs store at once: the second one does all its work while the first one
// is halfway.
func TestStoreCachedInitramfsTwoWriters(t *testing.T) {
	first := testArchive(t, "a", "usr/bin/a", "usr/bin/b")
	good := testArchive(t, "g", "usr/bin/a")

	for _, tt := range []struct {
		name   string
		second []byte
	}{
		{name: "same length", second: testArchive(t, "b", "usr/bin/a", "usr/bin/b")},
		{name: "second is longer", second: testArchive(t, "b", "usr/bin/a", "usr/bin/b", "usr/bin/c")},
		{name: "second is shorter", second: testArchive(t, "b", "usr/bin/a")},
	} {
		for _, symlink := range []bool{false, true} {
			name := tt.name
			if symlink {
				name += " through a symlink"
			}
			t.Run(name, func(t *testing.T) {
				it := newInitramfsTest(t)
				if symlink {
					if err := os.Symlink(filepath.Join(t.TempDir(), "target"), it.path); err != nil {
						t.Fatal(err)
					}
				}
				half := len(first) / 2
				err := storeCachedInitramfs(it.path, io.MultiReader(
					bytes.NewReader(first[:half]),
					readerFunc(func([]byte) (int, error) {
						if err := storeCachedInitramfs(it.path, bytes.NewReader(tt.second)); err != nil {
							return 0, err
						}
						return 0, io.EOF
					}),
					bytes.NewReader(first[half:])))
				if err != nil {
					t.Fatal(err)
				}

				it.run(t, good, good)
				it.run(t, good, good)
				if it.builds != 1 {
					t.Errorf("%d builds, want 1", it.builds)
				}
			})
		}
	}
}

// A refresh writes to the existing file, which so keeps its owner and ACL too.
func TestGenerateCpioRefreshKeepsFile(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")

	for _, symlink := range []bool{false, true} {
		name := "file"
		if symlink {
			name = "symlink"
		}
		t.Run(name, func(t *testing.T) {
			it := newInitramfsTest(t)
			file := it.path
			if symlink {
				file = filepath.Join(t.TempDir(), "target")
				if err := os.Symlink(file, it.path); err != nil {
					t.Fatal(err)
				}
			}
			mustWrite(t, file, testArchive(t, "o", "usr/bin/a", "usr/bin/b"))
			if err := os.Chmod(file, 0o640); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(file)
			if err != nil {
				t.Fatal(err)
			}

			it.run(t, good, good)
			it.run(t, good, good)
			if it.builds != 1 {
				t.Errorf("%d builds, want 1", it.builds)
			}
			after, err := os.Lstat(file)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(before, after) || after.Mode() != before.Mode() {
				t.Errorf("the cached file was replaced, or its mode changed from %v to %v", before.Mode(), after.Mode())
			}
			if info, err := os.Lstat(it.path); err != nil {
				t.Error(err)
			} else if got := info.Mode()&os.ModeSymlink != 0; got != symlink {
				t.Errorf("the cached path is a symlink: %t, want %t", got, symlink)
			}
		})
	}
}

// A run that cannot write to the cache can still read it.
func TestGenerateCpioReadOnlyCache(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	mustWrite(t, it.path, testCached(t, good))
	if err := os.Chmod(it.path, 0o444); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(it.path)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	it.run(t, good, good)
	if it.builds != 0 {
		t.Errorf("%d builds, want 0", it.builds)
	}
}

// A run does not need the cache once it has built its image. The cases also
// fail for root, who ignores permissions.
func TestGenerateCpioCannotStore(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")

	for _, tt := range []struct {
		name  string
		setup func(t *testing.T, path string) error
	}{
		{name: "path is a directory", setup: func(_ *testing.T, path string) error {
			return os.Mkdir(path, 0o755)
		}},
		{name: "directory cannot be made", setup: func(t *testing.T, _ string) error {
			if err := os.RemoveAll("kernel"); err != nil {
				return err
			}
			mustWrite(t, "kernel", nil)
			return nil
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			if err := tt.setup(t, it.path); err != nil {
				t.Fatal(err)
			}
			it.run(t, good, good)
			if it.builds != 1 {
				t.Errorf("%d builds, want 1", it.builds)
			}
			if !strings.Contains(it.log.String(), "could not cache base initramfs") {
				t.Errorf("no warning in the log:\n%s", it.log.String())
			}
		})
	}
}

func TestGenerateCpioFailedBuild(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	errBuild := errors.New("no network")

	for _, tt := range []struct {
		name    string
		cached  []byte
		expired bool
		want    string
	}{
		{name: "too old", cached: testCached(t, good), expired: true, want: "24 hours"},
		{name: "from an older version", cached: good, want: "no digest"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			mustWrite(t, it.path, tt.cached)
			if tt.expired {
				expire(t, it.path)
			}
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)

			ctx := clog.WithLogger(t.Context(), slogtest.TestLogger(t))
			_, err := generateCpioWith(ctx, it.cfg, func(_ context.Context, _ apko_types.Architecture, _ MicrovmConfig, path string) error {
				return errors.Join(os.WriteFile(path, good[:len(good)/2], 0o644), errBuild)
			})
			if !errors.Is(err, errBuild) {
				t.Fatalf("generateCpioWith() = %v, want %v", err, errBuild)
			}
			for _, want := range []string{it.path, tt.want} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
			if !bytes.Equal(mustRead(t, it.path), tt.cached) {
				t.Error("the cached file changed")
			}
			if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 0 {
				t.Errorf("temporary files are left: %v, %v", entries, err)
			}
		})
	}
}

// An older melange boots the whole cached file, and reads the names in it up to
// the first trailer to find the hook.
func TestCachedInitramfsForOlderVersions(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a", observabilityHookSentinel)
	path := filepath.Join(t.TempDir(), "cached")
	cached := testCached(t, good)
	mustWrite(t, path, cached)

	if found, err := cpioContainsPath(path, observabilityHookSentinel); err != nil || !found {
		t.Errorf("cpioContainsPath() = %t, %v, want true", found, err)
	}

	if len(cached)%4 != 0 || len(good)%4 != 0 {
		t.Errorf("the archives end at %d and %d, want multiples of 4", len(good), len(cached))
	}
	var names []string
	for _, archive := range [][]byte{cached, cached[len(good):]} {
		err := cpio.ForEachRecord(cpio.Newc.Reader(bytes.NewReader(archive)), func(r cpio.Record) error {
			names = append(names, r.Name)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"usr/bin/a", observabilityHookSentinel, ".melange-initramfs-digest"}; !slices.Equal(names, want) {
		t.Errorf("the archives hold %q, want %q", names, want)
	}
}

// The hook is looked for in the image, not in what an older melange stored about
// it, and that file is left alone.
func TestGenerateCpioIgnoresLegacySidecar(t *testing.T) {
	good := testArchive(t, "g", observabilityHookSentinel)
	it := newInitramfsTest(t)
	mustWrite(t, it.path, testCached(t, good))
	mustWrite(t, it.path+".observability", []byte("false\n"))

	it.run(t, good, good)
	if !it.cfg.ObservabilityHook {
		t.Error("ObservabilityHook = false, want true")
	}
	if got := string(mustRead(t, it.path+".observability")); got != "false\n" {
		t.Errorf("the .observability file now holds %q", got)
	}
}

// A file named by QEMU_BASE_INITRAMFS is used as it is.
func TestGenerateCpioPrebuilt(t *testing.T) {
	good := testArchive(t, "g", observabilityHookSentinel, "usr/bin/a")

	for _, tt := range []struct {
		name    string
		archive []byte
	}{
		{name: "whole", archive: good},
		{name: "two archives", archive: slices.Concat(good, testArchive(t, "o", "usr/bin/b"))},
		{name: "cut", archive: good[:len(good)-1000]},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			mustWrite(t, "prebuilt.cpio", tt.archive)
			expire(t, "prebuilt.cpio")
			t.Setenv("QEMU_BASE_INITRAMFS", "prebuilt.cpio")

			it.run(t, nil, tt.archive)
			if it.builds != 0 {
				t.Errorf("%d builds, want 0", it.builds)
			}
			if !it.cfg.ObservabilityHook {
				t.Error("ObservabilityHook = false, want true")
			}
			if !bytes.Equal(mustRead(t, "prebuilt.cpio"), tt.archive) {
				t.Error("the prebuilt file changed")
			}
			if _, err := os.Lstat(it.path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("cached file: %v, want none", err)
			}
		})
	}
}
