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
	"syscall"
	"testing"
	"time"

	apko_types "chainguard.dev/apko/pkg/build/types"
	"github.com/chainguard-dev/clog"
	"github.com/chainguard-dev/clog/slogtest"
	v1 "github.com/google/go-containerregistry/pkg/v1"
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

// writeTo writes data to a file that a build gets.
func writeTo(out *os.File, data []byte) error {
	_, err := out.Write(data)
	return err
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
	built  string // the name that the file of the last build has or had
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
	return &initramfsTest{cfg: cfg, path: filepath.Join(dir, "melange-guest.initramfs.v2")}
}

// run generates a guest image, in which a new build gives archive, and checks
// that the image is want followed by the records that are added at run time.
func (it *initramfsTest) run(t *testing.T, archive, want []byte) {
	t.Helper()
	ctx := clog.WithLogger(t.Context(), clog.New(slog.NewTextHandler(&it.log, nil)))
	guest, err := generateCpioWith(ctx, it.cfg, func(_ context.Context, _ apko_types.Architecture, _ MicrovmConfig, out *os.File) error {
		it.builds++
		it.built = out.Name()
		if info, err := out.Stat(); err != nil || info.Size() != 0 {
			t.Errorf("the build starts with %v, %v, want an empty file", info, err)
		}
		return writeTo(out, archive)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(guest)
	got := mustRead(t, guest)
	if !bytes.HasPrefix(got, want) || !bytes.HasPrefix(got[len(want):], []byte("070701")) {
		t.Error("the guest image is not the expected archive followed by more records")
	}
	if left := it.staging(t); len(left) != 0 {
		t.Errorf("staging files are left: %v", left)
	}
}

// staging returns the staging files in the cache directory.
func (it *initramfsTest) staging(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(filepath.Dir(it.path), "*staging*"))
	if err != nil {
		t.Fatal(err)
	}
	return files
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
		{name: "no digest", cached: good, wantBuilds: 1},
		{name: "empty", cached: []byte{}, wantBuilds: 1},
		{name: "zeros", cached: make([]byte, len(cached)), wantBuilds: 1},
		{name: "half", cached: cached[:len(cached)/2], wantBuilds: 1},
		{name: "last byte missing", cached: cached[:len(cached)-1], wantBuilds: 1},
		{name: "stale tail", cached: slices.Concat(cached, cached[len(cached)-1000:]), wantBuilds: 1},
		{name: "other archive", cached: slices.Concat(other, digest), wantBuilds: 1},
		{name: "digest only", cached: digest, wantBuilds: 1},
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

	cuts := []int{0, len(archives[0]), len(a) - 16, len(a)}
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
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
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

// A refresh writes to the existing file, which so keeps its owner and ACL too.
func TestGenerateCpioRefreshKeepsFile(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	mustWrite(t, it.path, testCached(t, testArchive(t, "o", "usr/bin/a", "usr/bin/b")))
	if err := os.Chmod(it.path, 0o640); err != nil {
		t.Fatal(err)
	}
	expire(t, it.path)
	before, err := os.Lstat(it.path)
	if err != nil {
		t.Fatal(err)
	}

	it.run(t, good, good)
	it.run(t, good, good)
	if it.builds != 1 {
		t.Errorf("%d builds, want 1", it.builds)
	}
	after, err := os.Lstat(it.path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || after.Mode() != before.Mode() {
		t.Errorf("the cached file was replaced, or its mode changed from %v to %v", before.Mode(), after.Mode())
	}
}

// Who can write to the cached file chooses what later guests boot, so the first
// run gives nobody else access, and the second run uses the file. The test changes
// the umask, which all tests share, so it must not run in parallel with others.
func TestGenerateCpioNewFileMode(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	legacy := filepath.Join(filepath.Dir(it.path), "melange-guest.initramfs.cpio")
	mustWrite(t, legacy, good)
	if err := os.Chmod(legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	defer syscall.Umask(syscall.Umask(0o002))

	it.run(t, good, good)
	it.run(t, good, good)
	if it.builds != 1 {
		t.Errorf("%d builds, want 1", it.builds)
	}
	info, err := os.Lstat(it.path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode(); got != 0o600 {
		t.Errorf("the new cached file has mode %v, want %v", got, os.FileMode(0o600))
	}
}

// The builder has its scratch files in the temporary directory until it returns.
// The guest image, which is there too, must not grow before that. The file that
// the build writes to is in the cache directory, but has no name there that others
// could replace, for example with a symlink.
func TestGenerateCpioStaging(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")

	for _, tt := range []struct {
		name   string
		cached []byte
	}{
		{name: "no cache"},
		{name: "damaged cache", cached: good},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			if tt.cached != nil {
				mustWrite(t, it.path, tt.cached)
			}
			dir := filepath.Dir(it.path)
			before, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)

			ctx := clog.WithLogger(t.Context(), slogtest.TestLogger(t))
			guest, err := generateCpioWith(ctx, it.cfg, func(_ context.Context, _ apko_types.Architecture, _ MicrovmConfig, out *os.File) error {
				if got := filepath.Dir(out.Name()); got != dir {
					t.Errorf("the build writes to a file in %s, want %s", got, dir)
				}
				if err := writeTo(out, good); err != nil {
					return err
				}
				during, err := os.ReadDir(dir)
				if err != nil {
					return err
				}
				if len(during) != len(before) {
					t.Errorf("the cache directory has %v during the build, want %v", during, before)
				}
				entries, err := os.ReadDir(tmp)
				if err != nil {
					return err
				}
				for _, entry := range entries {
					info, err := entry.Info()
					if err != nil {
						return err
					}
					if info.Size() != 0 {
						t.Errorf("%s has %d bytes during the build, want 0", entry.Name(), info.Size())
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(mustRead(t, guest), good) {
				t.Error("the guest image does not start with the new archive")
			}
		})
	}
}

// A file at the new path is used only if it belongs to this user and nobody else
// can write to it, even if it is fresh and matches its digest. Another user may
// have put it there before the first run, or changed it.
func TestGenerateCpioForeignCache(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	planted := testCached(t, testArchive(t, "o", "usr/bin/a"))
	withMode := func(mode os.FileMode) func(*testing.T, string) {
		return func(t *testing.T, path string) {
			mustWrite(t, path, planted)
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
		}
	}

	for _, tt := range []struct {
		name  string
		plant func(t *testing.T, path string) // puts planted at path
		want  string                          // in the log
	}{
		{name: "file of another user", want: "it does not belong to the current user", plant: func(t *testing.T, path string) {
			mustWrite(t, path, planted)
			// Only root can give a file away, so the runner changes its user.
			uid := os.Geteuid() + 1
			geteuid = func() int { return uid }
			t.Cleanup(func() { geteuid = os.Geteuid })
		}},
		{name: "group can write", want: "others can write to it", plant: withMode(0o664)},
		{name: "everyone can write", want: "others can write to it", plant: withMode(0o666)},
		{name: "symlink", want: "not using cached base initramfs", plant: func(t *testing.T, path string) {
			file := filepath.Join(t.TempDir(), "elsewhere")
			mustWrite(t, file, planted)
			if err := os.Symlink(file, path); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			mustWrite(t, filepath.Join(filepath.Dir(it.path), "melange-guest.initramfs.cpio"), good)
			tt.plant(t, it.path)
			before, err := os.Lstat(it.path)
			if err != nil {
				t.Fatal(err)
			}

			it.run(t, good, good)
			it.run(t, good, good)
			if it.builds != 2 {
				t.Errorf("%d builds, want 2", it.builds)
			}
			for _, want := range []string{tt.want, "could not cache base initramfs"} {
				if !strings.Contains(it.log.String(), want) {
					t.Errorf("the log does not contain %q:\n%s", want, it.log.String())
				}
			}
			after, err := os.Lstat(it.path)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(before, after) || after.Mode() != before.Mode() || !bytes.Equal(mustRead(t, it.path), planted) {
				t.Error("the planted file changed")
			}
		})
	}
}

// Opening a FIFO can wait forever, both to read and to write.
func TestGenerateCpioFIFO(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	if err := syscall.Mkfifo(it.path, 0o600); err != nil {
		t.Fatal(err)
	}

	it.run(t, good, good)
	it.run(t, good, good)
	if it.builds != 2 {
		t.Errorf("%d builds, want 2", it.builds)
	}
	for _, want := range []string{"it is not a regular file", "could not cache base initramfs"} {
		if !strings.Contains(it.log.String(), want) {
			t.Errorf("the log does not contain %q:\n%s", want, it.log.String())
		}
	}
	if info, err := os.Lstat(it.path); err != nil || info.Mode().Type() != os.ModeNamedPipe {
		t.Errorf("Lstat() = %v, %v, want the FIFO", info, err)
	}
}

// The flag comes from the image, not from its old value or from the file in which
// an older melange kept it.
func TestGenerateCpioNoObservabilityHook(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	mustWrite(t, filepath.Join(filepath.Dir(it.path), "melange-guest.initramfs.cpio.observability"), []byte("true\n"))

	// The first run builds the image, the second one uses the cache.
	for range 2 {
		it.cfg.ObservabilityHook = true
		it.run(t, good, good)
		if it.cfg.ObservabilityHook {
			t.Error("ObservabilityHook = true, want false")
		}
	}
	if it.builds != 1 {
		t.Errorf("%d builds, want 1", it.builds)
	}
}

// A run writes neither to the files of an older melange, which may be reading
// them, nor through a symlink.
func TestGenerateCpioLeavesOtherFiles(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a", observabilityHookSentinel)
	legacy := testArchive(t, "o", "usr/bin/a")

	for _, tt := range []struct {
		name       string
		file       string // in the cache directory
		symlink    bool
		wantBuilds int // of two runs
	}{
		{name: "legacy file", file: "melange-guest.initramfs.cpio", wantBuilds: 1},
		{name: "legacy symlink", file: "melange-guest.initramfs.cpio", symlink: true, wantBuilds: 1},
		{name: "symlink at the new path", file: "melange-guest.initramfs.v2", symlink: true, wantBuilds: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			link := filepath.Join(filepath.Dir(it.path), tt.file)
			file := link
			if tt.symlink {
				file = filepath.Join(t.TempDir(), "outside")
				if err := os.Symlink(file, link); err != nil {
					t.Fatal(err)
				}
			}
			mustWrite(t, file, legacy)
			sidecar := filepath.Join(filepath.Dir(it.path), "melange-guest.initramfs.cpio.observability")
			mustWrite(t, sidecar, []byte("false\n"))
			before, err := os.Lstat(file)
			if err != nil {
				t.Fatal(err)
			}

			// A reader that is halfway when the runs start.
			reader, err := os.Open(link)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			read := make([]byte, len(legacy)/2)
			if _, err := io.ReadFull(reader, read); err != nil {
				t.Fatal(err)
			}

			it.run(t, good, good)
			it.run(t, good, good)
			if it.builds != tt.wantBuilds {
				t.Errorf("%d builds, want %d", it.builds, tt.wantBuilds)
			}
			if !it.cfg.ObservabilityHook {
				t.Error("ObservabilityHook = false, want true")
			}

			rest, err := io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(slices.Concat(read, rest), legacy) {
				t.Error("the reader did not get the whole file")
			}
			after, err := os.Lstat(file)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(before, after) || !after.ModTime().Equal(before.ModTime()) || !bytes.Equal(mustRead(t, file), legacy) {
				t.Error("the file changed")
			}
			if tt.symlink {
				if got, err := os.Readlink(link); err != nil || got != file {
					t.Errorf("Readlink() = %q, %v, want %q", got, err, file)
				}
			}
			if got := string(mustRead(t, sidecar)); got != "false\n" {
				t.Errorf("the .observability file now holds %q", got)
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
		name       string
		setup      func(t *testing.T, path string) error
		wantDirect bool // whether the build writes to the guest image
	}{
		{name: "path is a directory", setup: func(_ *testing.T, path string) error {
			return os.Mkdir(path, 0o755)
		}},
		{name: "directory cannot be made", wantDirect: true, setup: func(t *testing.T, _ string) error {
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
			if direct := filepath.Dir(it.built) != filepath.Dir(it.path); direct != tt.wantDirect {
				t.Errorf("the build wrote to %s, want the guest image: %t", it.built, tt.wantDirect)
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
		{name: "damaged", cached: good, want: "does not match its digest"},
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
			_, err := generateCpioWith(ctx, it.cfg, func(_ context.Context, _ apko_types.Architecture, _ MicrovmConfig, out *os.File) error {
				it.builds++
				return errors.Join(writeTo(out, good[:len(good)/2]), errBuild)
			})
			if it.builds != 1 {
				t.Errorf("%d builds, want 1", it.builds)
			}
			if left := it.staging(t); len(left) != 0 {
				t.Errorf("staging files are left: %v", left)
			}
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

// emptyLayer is a layer without files.
type emptyLayer struct{ v1.Layer }

func (emptyLayer) Uncompressed() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(nil)), nil
}

// failingCloser takes all data, but fails to close.
type failingCloser struct {
	bytes.Buffer
	err error
}

func (c *failingCloser) Close() error { return c.err }

// The runner reads the file that it gave to the builder.
func TestWriteInitramfsKeepOpen(t *testing.T) {
	ctx := clog.WithLogger(t.Context(), slogtest.TestLogger(t))
	f, err := createStagingFile(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := writeInitramfs(ctx, emptyLayer{}, keepOpen{f}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, testArchive(t, "")) {
		t.Errorf("read %q, want an empty archive", got)
	}

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := (keepOpen{f}).Close(); err == nil {
		t.Error("Close() = nil for a file that cannot be synced, want an error")
	}
}

// A file system can report a failed write only when the file is closed.
func TestWriteInitramfsCloseError(t *testing.T) {
	ctx := clog.WithLogger(t.Context(), slogtest.TestLogger(t))
	w := &failingCloser{err: errors.New("disk full")}
	if err := writeInitramfs(ctx, emptyLayer{}, w); !errors.Is(err, w.err) {
		t.Errorf("writeInitramfs() = %v, want %v", err, w.err)
	}
	if !bytes.Equal(w.Bytes(), testArchive(t, "")) {
		t.Errorf("wrote %q, want an empty archive", w.Bytes())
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
