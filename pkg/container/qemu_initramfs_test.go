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
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	apko_types "chainguard.dev/apko/pkg/build/types"
	"github.com/chainguard-dev/clog"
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

// cached returns the content of a cache file.
func cached(archive []byte) []byte {
	return fmt.Appendf(nil, "sha256:%x\n%s", sha256.Sum256(archive), archive)
}

type buildFunc = func(context.Context, apko_types.Architecture, MicrovmConfig, *os.File) error

// initramfsTest runs generateCpioWith in an empty directory.
type initramfsTest struct {
	cfg    *Config
	path   string // of the cache file
	tmp    string // TMPDIR
	builds atomic.Int32
	log    bytes.Buffer
}

func newInitramfsTest(t *testing.T) *initramfsTest {
	t.Helper()
	t.Chdir(t.TempDir())
	it := &initramfsTest{cfg: testConfigWithSSHKeys(t), tmp: t.TempDir()}
	it.cfg.Arch = apko_types.ParseArchitecture("x86_64")
	it.path = "kernel/x86_64/melange-cpio/melange-guest.initramfs.v2"
	t.Setenv("QEMU_BASE_INITRAMFS", "")
	t.Setenv("QEMU_ADDITIONAL_PACKAGES", "")
	t.Setenv("QEMU_KERNEL_MODULES", "")
	t.Setenv("TMPDIR", it.tmp)
	return it
}

// put writes the cache file. The time of an expired one is 25 hours ago.
func (it *initramfsTest) put(t *testing.T, data []byte, expired bool) {
	t.Helper()
	err := errors.Join(os.MkdirAll(filepath.Dir(it.path), 0o755), os.WriteFile(it.path, data, 0o644))
	if expired {
		old := time.Now().Add(-25 * time.Hour)
		err = errors.Join(err, os.Chtimes(it.path, old, old))
	}
	if err != nil {
		t.Fatal(err)
	}
}

// builder returns a build that writes archive and calls between halfway.
func (it *initramfsTest) builder(archive []byte, between func() error) buildFunc {
	return func(_ context.Context, _ apko_types.Architecture, _ MicrovmConfig, out *os.File) error {
		it.builds.Add(1)
		half := len(archive) / 2
		if _, err := out.Write(archive[:half]); err != nil {
			return err
		}
		if err := between(); err != nil {
			return err
		}
		_, err := out.Write(archive[half:])
		return err
	}
}

func nothing() error { return nil }

func (it *initramfsTest) context(t *testing.T) context.Context {
	return clog.WithLogger(t.Context(), clog.New(slog.NewTextHandler(&it.log, &slog.HandlerOptions{Level: slog.LevelDebug})))
}

// run generates a guest image with a build that writes archive, and checks that it is
// want followed by the runtime records.
func (it *initramfsTest) run(t *testing.T, want, archive []byte, between func() error) {
	t.Helper()
	guest, err := generateCpioWith(it.context(t), it.cfg, it.builder(archive, between), io.Copy)
	if err != nil {
		t.Fatal(err)
	}
	checkGuest(t, it.cfg, guest, want)
}

// checkGuest checks that a guest image is one of the archives followed by the runtime
// records for cfg, and removes it.
func checkGuest(t *testing.T, cfg *Config, guest string, archives ...[]byte) {
	t.Helper()
	records, err := injectRuntimeData(t.Context(), &Config{
		VMHostKeySigner:          cfg.VMHostKeySigner,
		VMHostKeyPublic:          cfg.VMHostKeyPublic,
		VMHostKeyPrivateKeyBytes: cfg.VMHostKeyPrivateKeyBytes,
	}, "", func(*os.File) error { return nil })
	if err != nil {
		t.Error(err)
		return
	}
	got, err := os.ReadFile(guest)
	tail, err2 := os.ReadFile(records)
	if err := errors.Join(err, err2, os.Remove(guest), os.Remove(records)); err != nil {
		t.Error(err)
	}
	if !slices.ContainsFunc(archives, func(archive []byte) bool { return bytes.Equal(got, slices.Concat(archive, tail)) }) {
		t.Error("the guest image is not a whole archive followed by the runtime records")
	}
}

func (it *initramfsTest) wantBuilds(t *testing.T, want int32) {
	t.Helper()
	if got := it.builds.Load(); got != want {
		t.Errorf("%d builds, want %d\n%s", got, want, it.log.String())
	}
}

// wantCache checks the content of the cache file, and that there is no other file in
// its directory or in TMPDIR.
func (it *initramfsTest) wantCache(t *testing.T, want []byte) {
	t.Helper()
	if got, err := os.ReadFile(it.path); err != nil || !bytes.Equal(got, want) {
		t.Errorf("the cache file is not as expected: %v", err)
	}
	files, _ := filepath.Glob(filepath.Dir(it.path) + "/*")
	temp, _ := filepath.Glob(it.tmp + "/*")
	if len(files) != 1 || len(temp) > 0 {
		t.Errorf("the cache has %v, want one file; TMPDIR has %v, want nothing", files, temp)
	}
}

// wantWarning checks that the log has one warning, which has text in it.
func (it *initramfsTest) wantWarning(t *testing.T, text string) {
	t.Helper()
	_, warning, _ := strings.Cut(it.log.String(), "level=WARN")
	if !strings.Contains(warning, text) || strings.Contains(warning, "level=WARN") {
		t.Errorf("want one warning with %q in\n%s", text, it.log.String())
	}
}

// An unusable cache costs one build. The run after that uses the cache.
func TestGenerateCpioCache(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a", observabilityHookSentinel, "usr/bin/b")
	other := testArchive(t, "o", "usr/bin/a", observabilityHookSentinel, "usr/bin/b")
	whole := cached(good)
	header := whole[:len(whole)-len(good)]
	badRecord := slices.Clone(whole)
	copy(badRecord[len(header):], "damaged")
	// Longer than good, so that a rebuild over what the load copied leaves a tail of it.
	longer := testArchive(t, "l", "usr/bin/a", "usr/bin/b", "usr/bin/c", "usr/bin/d", "usr/bin/e", "usr/bin/f")

	for _, tt := range []struct {
		name       string
		file       []byte // nil: none
		expired    bool
		wantBuilds int32
	}{
		{name: "whole", file: whole},
		{name: "none", wantBuilds: 1},
		{name: "too old", file: whole, expired: true, wantBuilds: 1},
		{name: "empty", file: []byte{}, wantBuilds: 1},
		{name: "half of the digest", file: whole[:len(header)/2], wantBuilds: 1},
		{name: "only the digest", file: header, wantBuilds: 1},
		{name: "half", file: whole[:len(whole)/2], wantBuilds: 1},
		{name: "last byte missing", file: whole[:len(whole)-1], wantBuilds: 1},
		{name: "other archive", file: slices.Concat(header, other), wantBuilds: 1},
		{name: "no digest", file: good, wantBuilds: 1},
		{name: "damaged record", file: badRecord, wantBuilds: 1},
		{name: "longer archive with another digest", file: slices.Concat(header, longer), wantBuilds: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			if tt.file != nil {
				it.put(t, tt.file, tt.expired)
			}
			for range 2 {
				it.cfg.ObservabilityHook = false
				it.run(t, good, good, nothing)
				it.wantBuilds(t, tt.wantBuilds)
				it.wantCache(t, whole)
				if !it.cfg.ObservabilityHook {
					t.Error("ObservabilityHook = false, want true")
				}
			}
			if strings.Contains(it.log.String(), "could not inspect") {
				t.Error("a damaged archive was parsed")
			}
		})
	}
}

// Opening a FIFO must not wait for a writer.
func TestGenerateCpioFIFO(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	if err := errors.Join(os.MkdirAll(filepath.Dir(it.path), 0o755), syscall.Mkfifo(it.path, 0o600)); err != nil {
		t.Fatal(err)
	}
	defer time.AfterFunc(time.Minute, func() { panic("the runner waits for a writer") }).Stop()
	it.run(t, good, good, nothing)
	it.run(t, good, good, nothing)
	it.wantBuilds(t, 1)
	it.wantCache(t, cached(good))
}

// A run that cannot use the cache builds, logs one warning and changes nothing.
func TestGenerateCpioNoAccess(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root has access to everything")
	}
	good, old := testArchive(t, "g", "usr/bin/a"), testArchive(t, "o", "usr/bin/a")
	chmod := func(t *testing.T, path string, mode os.FileMode) {
		t.Helper()
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(path, 0o755) })
	}

	t.Run("read-only directory", func(t *testing.T) {
		it := newInitramfsTest(t)
		it.put(t, cached(old), true)
		chmod(t, filepath.Dir(it.path), 0o555)
		it.run(t, good, good, nothing)
		it.wantBuilds(t, 1)
		it.wantWarning(t, "permission denied")
		it.wantCache(t, cached(old))
	})
	t.Run("no directory", func(t *testing.T) {
		it := newInitramfsTest(t)
		chmod(t, ".", 0o555)
		it.cfg.ObservabilityHook = true
		it.run(t, good, good, nothing)
		it.wantBuilds(t, 1)
		it.wantWarning(t, "permission denied")
		if it.cfg.ObservabilityHook {
			t.Error("ObservabilityHook = true for an image without the hook")
		}
	})
	t.Run("unreadable file", func(t *testing.T) {
		it := newInitramfsTest(t)
		it.put(t, cached(old), true)
		chmod(t, it.path, 0)
		it.run(t, good, good, nothing)
		it.wantBuilds(t, 1)
		it.wantWarning(t, it.path+": permission denied; delete this file")
		chmod(t, it.path, 0o644)
		it.wantCache(t, cached(old))
	})
	t.Run("unreadable file that appears during the build", func(t *testing.T) {
		it := newInitramfsTest(t)
		it.run(t, good, good, func() error {
			it.put(t, cached(old), false)
			chmod(t, it.path, 0)
			return nil
		})
		it.wantBuilds(t, 1)
		it.wantWarning(t, it.path+": permission denied; delete this file")
		chmod(t, it.path, 0o644)
		it.wantCache(t, cached(old))
	})
}

// A disk without room for a second file costs the cache, not the run.
func TestGenerateCpioCacheFull(t *testing.T) {
	good, old := testArchive(t, "g", "usr/bin/a"), testArchive(t, "o", "usr/bin/a")
	it := newInitramfsTest(t)
	it.put(t, cached(old), true)
	guest, err := generateCpioWith(it.context(t), it.cfg, it.builder(good, nothing), func(w io.Writer, r io.Reader) (int64, error) {
		n, err := io.CopyN(w, r, int64(len(good)/2))
		return n, errors.Join(err, syscall.ENOSPC)
	})
	if err != nil {
		t.Fatal(err)
	}
	checkGuest(t, it.cfg, guest, good)
	it.wantBuilds(t, 1)
	it.wantWarning(t, syscall.ENOSPC.Error())
	it.wantCache(t, cached(old))
}

// The guest image is written whole before the cache gets its copy, so a disk with room
// for the guest but not for both costs the cache, not the run.
func TestGenerateCpioCacheAfterGuest(t *testing.T) {
	good, old := testArchive(t, "g", "usr/bin/a"), testArchive(t, "o", "usr/bin/a")
	it := newInitramfsTest(t)
	it.put(t, cached(old), true)
	guest, err := generateCpioWith(it.context(t), it.cfg, it.builder(good, nothing), func(w io.Writer, r io.Reader) (int64, error) {
		images, err := filepath.Glob(filepath.Join(it.tmp, "melange-initramfs-*.cpio"))
		if err != nil || len(images) != 1 {
			t.Fatalf("TMPDIR has %v (%v), want the guest image", images, err)
		}
		image, err := os.ReadFile(images[0])
		if err != nil {
			t.Fatal(err)
		}
		if n := bytes.Count(image, []byte("TRAILER!!!")); n != 2 {
			t.Errorf("the guest image has %d trailers when the cache is written, want 2: the base's and its own", n)
		}
		return 0, syscall.ENOSPC
	})
	if err != nil {
		t.Fatal(err)
	}
	checkGuest(t, it.cfg, guest, good)
	it.wantWarning(t, syscall.ENOSPC.Error())
	it.wantCache(t, cached(old))
}

// Runs take turns between the last look at the cache file and the rename: another run's
// file cannot appear in between and be replaced.
func TestGenerateCpioPublishTurns(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o022)) // the new file is wider than the other run's
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, cached(testArchive(t, "o", "usr/bin/a")), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	var early []error // the other run's answer, if it came in the window
	publishInitramfsWindow = func() {
		publishInitramfsWindow = func() {}
		go func() { done <- publishInitramfs(t.Context(), other, it.path) }()
		select {
		case err := <-done:
			early = append(early, err)
			t.Errorf("another run published between the last look and the rename: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		if _, err := os.Lstat(it.path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the cache file appeared between the last look and the rename: %v", err)
		}
	}
	t.Cleanup(func() { publishInitramfsWindow = func() {} })
	it.run(t, good, good, nothing)
	if early != nil {
		return
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "others can read") {
		t.Errorf("the other run's publish = %v, want a refusal to narrow access", err)
	}
	it.wantCache(t, cached(good))
}

// Another run that holds the lock too long costs the cache, not the run.
func TestGenerateCpioLockHeld(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	if err := os.MkdirAll(filepath.Dir(it.path), 0o755); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(filepath.Dir(it.path))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer func(wait time.Duration) { publishInitramfsLockWait = wait }(publishInitramfsLockWait)
	publishInitramfsLockWait = 200 * time.Millisecond
	it.run(t, good, good, nothing)
	it.wantWarning(t, "held the lock")
	if _, err := os.Stat(it.path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the cache file was written while another run held the lock: %v", err)
	}
}

// A run whose umask is narrower than the cache file's mode leaves the file to the others.
func TestGenerateCpioRefreshNarrower(t *testing.T) {
	good, old := testArchive(t, "g", "usr/bin/a"), testArchive(t, "o", "usr/bin/a")
	it := newInitramfsTest(t)
	it.put(t, cached(old), true)
	if err := os.Chmod(it.path, 0o644); err != nil {
		t.Fatal(err)
	}
	defer syscall.Umask(syscall.Umask(0o077))
	it.run(t, good, good, nothing)
	it.wantBuilds(t, 1)
	it.wantWarning(t, "others can read")
	it.wantCache(t, cached(old))
}

// A build that fails or is canceled leaves the cache as it was and no other files.
func TestGenerateCpioInterrupted(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	it.put(t, cached(good), true)
	ctx, cancel := context.WithCancel(t.Context())
	_, err := generateCpioWith(ctx, it.cfg, it.builder(good, func() error {
		cancel()
		return ctx.Err()
	}), io.Copy)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("generateCpioWith() = %v, want %v", err, context.Canceled)
	}
	it.wantBuilds(t, 1)
	it.wantCache(t, cached(good))
}

// An error that has nothing to do with the cache does not cause a build.
func TestGenerateCpioNoModules(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	it.put(t, cached(good), false)
	t.Setenv("QEMU_KERNEL_MODULES", "missing")
	if _, err := generateCpioWith(it.context(t), it.cfg, it.builder(good, nothing), io.Copy); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("generateCpioWith() = %v, want %v", err, os.ErrNotExist)
	}
	it.wantBuilds(t, 0)
	it.wantCache(t, cached(good))
}

// The file of an older version stays as it is, and is not used.
func TestGenerateCpioOlderVersion(t *testing.T) {
	good, old := testArchive(t, "g", "usr/bin/a"), testArchive(t, "o", "usr/bin/a")
	it := newInitramfsTest(t)
	it.put(t, nil, true)
	legacy := filepath.Join(filepath.Dir(it.path), "melange-guest.initramfs.cpio")
	if err := os.WriteFile(legacy, old, 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(legacy)
	if err != nil {
		t.Fatal(err)
	}
	it.run(t, good, good, nothing)
	it.wantBuilds(t, 1)
	after, err := os.Stat(legacy)
	if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("the older file was %v and is %v, %v", before, after, err)
	}
	if got, err := os.ReadFile(legacy); err != nil || !bytes.Equal(got, old) {
		t.Errorf("the content of the older file changed: %v", err)
	}
}

// A refresh does not write to the old file, which another run may be reading. The umask
// decides who can read the new one.
func TestGenerateCpioRefresh(t *testing.T) {
	good, old := testArchive(t, "g", "usr/bin/a"), testArchive(t, "o", "usr/bin/a")
	for umask, want := range map[int]os.FileMode{0o022: 0o644, 0o077: 0o600} {
		t.Run(want.String(), func(t *testing.T) {
			defer syscall.Umask(syscall.Umask(umask))
			it := newInitramfsTest(t)
			it.put(t, cached(old), true)
			if err := os.Link(it.path, "old"); err != nil {
				t.Fatal(err)
			}
			it.run(t, good, good, nothing)
			it.wantCache(t, cached(good))
			if got, err := os.ReadFile("old"); err != nil || !bytes.Equal(got, cached(old)) {
				t.Errorf("the old file changed: %v", err)
			}
			if info, err := os.Stat(it.path); err != nil || info.Mode() != want {
				t.Errorf("the cache file is %v, %v, want mode %v", info, err, want)
			}
		})
	}
}

// Another run stores its image while this one is halfway.
func TestGenerateCpioTwoRuns(t *testing.T) {
	first, second := testArchive(t, "a", "usr/bin/a", "usr/bin/b"), testArchive(t, "b", "usr/bin/a")
	it := newInitramfsTest(t)
	it.run(t, first, first, func() error {
		it.run(t, second, second, nothing)
		it.wantBuilds(t, 2)
		return nil
	})
	it.run(t, first, nil, nothing)
	it.wantBuilds(t, 2)
	it.wantCache(t, cached(first))
}

// Many runs at once: each boots one whole archive, and so does the next run, from the
// cache.
func TestGenerateCpioConcurrent(t *testing.T) {
	archives := make([][]byte, 4)
	for i := range archives {
		archives[i] = testArchive(t, fmt.Sprint(i), "usr/bin/a", "usr/bin/b")
	}
	for range 20 {
		it := newInitramfsTest(t)
		var wg sync.WaitGroup
		for _, archive := range archives {
			cfg := testConfigWithSSHKeys(t)
			cfg.Arch = it.cfg.Arch
			wg.Go(func() {
				guest, err := generateCpioWith(t.Context(), cfg, it.builder(archive, nothing), io.Copy)
				if err != nil {
					t.Error(err)
					return
				}
				checkGuest(t, cfg, guest, archives...)
			})
		}
		wg.Wait()
		before := it.builds.Load()
		guest, err := generateCpioWith(t.Context(), it.cfg, it.builder(nil, nothing), io.Copy)
		if err != nil {
			t.Fatal(err)
		}
		checkGuest(t, it.cfg, guest, archives...)
		it.wantBuilds(t, before)
	}
}

// A file named by QEMU_BASE_INITRAMFS is used as it is.
func TestGenerateCpioPrebuilt(t *testing.T) {
	good := testArchive(t, "g", observabilityHookSentinel, "usr/bin/a")
	it := newInitramfsTest(t)
	if err := os.WriteFile("prebuilt.cpio", good, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QEMU_BASE_INITRAMFS", "prebuilt.cpio")
	it.run(t, good, nil, nothing)
	it.wantBuilds(t, 0)
	if !it.cfg.ObservabilityHook {
		t.Error("ObservabilityHook = false, want true")
	}
	if entries, err := os.ReadDir("."); err != nil || len(entries) != 1 {
		t.Errorf("the working directory has %v, %v, want one file", entries, err)
	}
}

// emptyLayer is a layer without files.
type emptyLayer struct{ v1.Layer }

func (emptyLayer) Uncompressed() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(nil)), nil
}

type failingCloser struct{ bytes.Buffer }

var errClose = errors.New("disk full")

func (*failingCloser) Close() error { return errClose }

// A file system can report a failed write only when the file is closed.
func TestWriteInitramfsCloseError(t *testing.T) {
	var w failingCloser
	if err := writeInitramfs(t.Context(), emptyLayer{}, &w); !errors.Is(err, errClose) {
		t.Errorf("writeInitramfs() = %v, want %v", err, errClose)
	}
	if !bytes.Equal(w.Bytes(), testArchive(t, "")) {
		t.Errorf("wrote %q, want an empty archive", w.Bytes())
	}
}
