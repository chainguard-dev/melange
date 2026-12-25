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

func testDigest(archive []byte) []byte { return fmt.Appendf(nil, "%x", sha256.Sum256(archive)) }

// initramfsTest runs generateCpioWith in an empty directory.
type initramfsTest struct {
	cfg    *Config
	path   string // of the cached file
	tmp    string // TMPDIR
	builds atomic.Int32
	log    bytes.Buffer
}

func newInitramfsTest(t *testing.T) *initramfsTest {
	t.Helper()
	t.Chdir(t.TempDir())
	it := &initramfsTest{cfg: testConfigWithSSHKeys(t), tmp: t.TempDir()}
	it.cfg.Arch = apko_types.ParseArchitecture("x86_64")
	it.path = "kernel/x86_64/melange-cpio/melange-guest.initramfs.cpio"
	t.Setenv("QEMU_BASE_INITRAMFS", "")
	t.Setenv("QEMU_ADDITIONAL_PACKAGES", "")
	t.Setenv("QEMU_KERNEL_MODULES", "")
	t.Setenv("TMPDIR", it.tmp)
	return it
}

// put makes a cached image and its digest, unless they are nil.
func (it *initramfsTest) put(t *testing.T, image, digest []byte) {
	t.Helper()
	err := os.MkdirAll(filepath.Dir(it.path), 0o755)
	if image != nil {
		err = errors.Join(err, os.WriteFile(it.path, image, 0o644))
	}
	if digest != nil {
		err = errors.Join(err, os.WriteFile(it.path+".sha256", digest, 0o644))
	}
	if err != nil {
		t.Fatal(err)
	}
}

func (it *initramfsTest) expire(t *testing.T) {
	t.Helper()
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(it.path, old, old); err != nil {
		t.Fatal(err)
	}
}

// builder returns a build that writes archive and calls between halfway.
func (it *initramfsTest) builder(archive []byte, between func() error) func(context.Context, apko_types.Architecture, MicrovmConfig, *os.File) error {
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

// run generates a guest image. It checks that the image is want followed by the
// records that are added at run time, and that no temporary file is left.
func (it *initramfsTest) run(t *testing.T, want, archive []byte, between func() error) {
	t.Helper()
	ctx := clog.WithLogger(t.Context(), clog.New(slog.NewTextHandler(&it.log, nil)))
	guest, err := generateCpioWith(ctx, it.cfg, it.builder(archive, between))
	if err != nil {
		t.Fatal(err)
	}
	checkGuest(t, guest, want)
}

// checkGuest checks a guest image and removes it.
func checkGuest(t *testing.T, guest string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(guest)
	if err != nil {
		t.Error(err)
	}
	if !bytes.HasPrefix(got, want) || !bytes.HasPrefix(got[len(want):], []byte("070701")) {
		t.Error("the guest image is not the expected archive followed by more records")
	}
	if err := os.Remove(guest); err != nil {
		t.Error(err)
	}
}

func (it *initramfsTest) wantBuilds(t *testing.T, want int32) {
	t.Helper()
	if got := it.builds.Load(); got != want {
		t.Errorf("%d builds, want %d\n%s", got, want, it.log.String())
	}
}

// wantFiles checks that there is a cached file with a digest, and nothing else in the
// cache directory or TMPDIR.
func (it *initramfsTest) wantFiles(t *testing.T) {
	t.Helper()
	cache, _ := filepath.Glob(filepath.Dir(it.path) + "/*")
	temp, _ := filepath.Glob(it.tmp + "/*")
	if want := []string{it.path, it.path + ".sha256"}; !slices.Equal(cache, want) || len(temp) > 0 {
		t.Errorf("the cache has %v, want %v; TMPDIR has %v, want nothing", cache, want, temp)
	}
}

// An unusable cache costs one build. The run after that uses the cache.
func TestGenerateCpioCache(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a", observabilityHookSentinel, "usr/bin/b")
	other := testArchive(t, "o", "usr/bin/a", observabilityHookSentinel, "usr/bin/b")
	digest := testDigest(good)

	for _, tt := range []struct {
		name          string
		image, digest []byte
		expired       bool
		wantBuilds    int32
	}{
		{name: "whole", image: good, digest: digest},
		{name: "none", wantBuilds: 1},
		{name: "too old", image: good, digest: digest, expired: true, wantBuilds: 1},
		{name: "half", image: good[:len(good)/2], digest: digest, wantBuilds: 1},
		{name: "last byte missing", image: good[:len(good)-1], digest: digest, wantBuilds: 1},
		{name: "older version", image: good, wantBuilds: 1},
		{name: "stopped after the image", image: other, digest: digest, wantBuilds: 1},
		{name: "stopped after the digest", image: good, digest: testDigest(other), wantBuilds: 1},
		{name: "empty digest", image: good, digest: []byte{}, wantBuilds: 1},
		{name: "long digest", image: good, digest: slices.Concat(digest, digest), wantBuilds: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			it.put(t, tt.image, tt.digest)
			if tt.expired {
				it.expire(t)
			}
			for range 2 {
				it.cfg.ObservabilityHook = false
				it.run(t, good, good, nothing)
				it.wantBuilds(t, tt.wantBuilds)
				it.wantFiles(t)
				if !it.cfg.ObservabilityHook {
					t.Error("ObservabilityHook = false, want true")
				}
			}
		})
	}
}

// Opening a FIFO must not wait for a writer.
func TestGenerateCpioFIFO(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	for _, suffix := range []string{"", ".sha256"} {
		t.Run("cpio"+suffix, func(t *testing.T) {
			it := newInitramfsTest(t)
			it.put(t, good, testDigest(good))
			fifo := it.path + suffix
			if err := errors.Join(os.Remove(fifo), syscall.Mkfifo(fifo, 0o600)); err != nil {
				t.Fatal(err)
			}
			defer time.AfterFunc(time.Minute, func() { panic("the runner waits for a writer") }).Stop()
			it.run(t, good, good, nothing)
			it.run(t, good, good, nothing)
			it.wantBuilds(t, 1)
			it.wantFiles(t)
		})
	}
}

// A run that cannot use the cache directory builds in TMPDIR and stores nothing.
func TestGenerateCpioNoAccess(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root has access to everything")
	}
	good := testArchive(t, "g", "usr/bin/a")
	chmod := func(t *testing.T, path string, mode os.FileMode) {
		t.Helper()
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(path, 0o755) })
	}

	for _, tt := range []struct {
		name  string
		setup func(t *testing.T, it *initramfsTest)
	}{
		{"read-only directory", func(t *testing.T, it *initramfsTest) {
			it.expire(t)
			chmod(t, filepath.Dir(it.path), 0o555)
		}},
		{"unreadable file", func(t *testing.T, it *initramfsTest) { chmod(t, it.path, 0) }},
		{"unreadable digest", func(t *testing.T, it *initramfsTest) { chmod(t, it.path+".sha256", 0) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			it.put(t, good, testDigest(good))
			tt.setup(t, it)
			before, err := os.Stat(it.path)
			if err != nil {
				t.Fatal(err)
			}
			it.run(t, good, good, nothing)
			it.run(t, good, good, nothing)
			it.wantBuilds(t, 2)
			it.wantFiles(t)
			if after, err := os.Stat(it.path); err != nil || !os.SameFile(before, after) {
				t.Errorf("the cached file was replaced: %v", err)
			}
		})
	}
	t.Run("no directory", func(t *testing.T) {
		it := newInitramfsTest(t)
		chmod(t, ".", 0o555)
		it.cfg.ObservabilityHook = true
		it.run(t, good, good, nothing)
		it.wantBuilds(t, 1)
		if it.cfg.ObservabilityHook {
			t.Error("ObservabilityHook = true for an image without the hook")
		}
	})
}

// A build that fails or is canceled leaves the cache as it was and no other files.
func TestGenerateCpioInterrupted(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	it.put(t, good, testDigest(good))
	it.expire(t)
	ctx, cancel := context.WithCancel(t.Context())
	_, err := generateCpioWith(ctx, it.cfg, it.builder(good, func() error {
		cancel()
		return ctx.Err()
	}))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("generateCpioWith() = %v, want %v", err, context.Canceled)
	}
	it.wantBuilds(t, 1)
	it.wantFiles(t)
	if got, err := os.ReadFile(it.path); err != nil || !bytes.Equal(got, good) {
		t.Errorf("the cached file changed: %v", err)
	}
}

// A refresh replaces the name of the cached file, with a private file. It does not
// write to the old file, which another run may be reading.
func TestGenerateCpioRefresh(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0))
	good, old := testArchive(t, "g", "usr/bin/a"), testArchive(t, "o", "usr/bin/a")
	it := newInitramfsTest(t)
	it.put(t, old, testDigest(old))
	if err := os.Link(it.path, "old"); err != nil {
		t.Fatal(err)
	}
	it.expire(t)
	it.run(t, good, good, nothing)
	if got, err := os.ReadFile("old"); err != nil || !bytes.Equal(got, old) {
		t.Errorf("the old file changed: %v", err)
	}
	if info, err := os.Stat(it.path); err != nil || info.Mode() != 0o600 {
		t.Errorf("the cached file is %v, %v, want mode 0600", info, err)
	}
}

// Another run stores its image while this one is halfway.
func TestGenerateCpioTwoRuns(t *testing.T) {
	first, second := testArchive(t, "a", "usr/bin/a", "usr/bin/b"), testArchive(t, "b", "usr/bin/a")
	it := newInitramfsTest(t)
	it.run(t, first, first, func() error {
		it.run(t, second, second, nothing)
		return nil
	})
	it.wantBuilds(t, 2)
	it.run(t, first, nil, nothing)
	it.wantBuilds(t, 2)
	it.wantFiles(t)
}

// Many runs at once: each boots its own archive or a whole one from the cache, and
// whatever they leave costs at most one more build.
func TestGenerateCpioConcurrent(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	for range 20 {
		it := newInitramfsTest(t)
		var wg sync.WaitGroup
		for i := range 4 {
			cfg := testConfigWithSSHKeys(t)
			cfg.Arch = it.cfg.Arch
			// The archives differ in a file after the common part.
			archive := slices.Concat(good, testArchive(t, fmt.Sprint(i), "usr/bin/b"))
			wg.Go(func() {
				guest, err := generateCpioWith(t.Context(), cfg, it.builder(archive, nothing))
				if err != nil {
					t.Error(err)
					return
				}
				checkGuest(t, guest, good)
			})
		}
		wg.Wait()
		before := it.builds.Load()
		it.run(t, good, good, nothing)
		it.run(t, good, good, nothing)
		if got := it.builds.Load() - before; got > 1 {
			t.Errorf("%d builds after the concurrent runs, want at most 1", got)
		}
		it.wantFiles(t)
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
