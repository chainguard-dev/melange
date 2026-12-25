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
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	apko_types "chainguard.dev/apko/pkg/build/types"
	apko_cpio "chainguard.dev/apko/pkg/cpio"
	"github.com/chainguard-dev/clog"
	"github.com/chainguard-dev/clog/slogtest"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// uncompressedLayer is a layer that only has uncompressed content.
type uncompressedLayer struct {
	v1.Layer
	open func() io.Reader
}

func (l uncompressedLayer) Uncompressed() (io.ReadCloser, error) {
	return io.NopCloser(l.open()), nil
}

func testTar(t *testing.T, fill string, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, name := range names {
		content := strings.Repeat(fill, 32<<10)
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func testLayer(t *testing.T, fill string, names ...string) v1.Layer {
	t.Helper()
	data := testTar(t, fill, names...)
	return uncompressedLayer{open: func() io.Reader { return bytes.NewReader(data) }}
}

func testArchive(t *testing.T, fill string, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := apko_cpio.FromLayer(testLayer(t, fill, names...), &buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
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

func testContext(t *testing.T) context.Context {
	t.Helper()
	return clog.WithLogger(t.Context(), slogtest.TestLogger(t))
}

func TestWriteInitramfsFailsHalfway(t *testing.T) {
	errLayer := errors.New("layer failed")
	data := testTar(t, "n", "usr/bin/a", "usr/bin/b")
	layer := uncompressedLayer{open: func() io.Reader {
		return io.MultiReader(bytes.NewReader(data[:len(data)/2]), iotest.ErrReader(errLayer))
	}}

	for _, tt := range []struct {
		name string
		old  []byte
	}{
		{name: "no earlier file"},
		{name: "earlier file", old: testArchive(t, "o", "usr/bin/a")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "base.cpio")
			want := 0
			if tt.old != nil {
				mustWrite(t, out, tt.old)
				want = 1
			}

			if err := writeInitramfs(testContext(t), layer, out); !errors.Is(err, errLayer) {
				t.Fatalf("writeInitramfs() = %v, want %v", err, errLayer)
			}

			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != want {
				t.Errorf("directory holds %v, want %d entries", entries, want)
			}
			if tt.old != nil && !bytes.Equal(mustRead(t, out), tt.old) {
				t.Error("the earlier file changed")
			}
		})
	}
}

func TestWriteInitramfsMode(t *testing.T) {
	out := filepath.Join(t.TempDir(), "base.cpio")
	if err := writeInitramfs(testContext(t), testLayer(t, "n", "usr/bin/a"), out); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o644 {
		t.Errorf("mode = %o, want 644", got)
	}
}

// Every read during a series of replacements gives one of the two archives.
func TestWriteInitramfsConcurrentReader(t *testing.T) {
	ctx := testContext(t)
	out := filepath.Join(t.TempDir(), "base.cpio")
	names := []string{"usr/bin/a", "usr/bin/b", "usr/bin/c"}
	archives := [][]byte{testArchive(t, "o", names...), testArchive(t, "n", names[:2]...)}
	layers := []v1.Layer{testLayer(t, "o", names...), testLayer(t, "n", names[:2]...)}
	mustWrite(t, out, archives[0])

	done := make(chan error, 1)
	go func() {
		for i := range 50 {
			if err := writeInitramfs(ctx, layers[(i+1)%2], out); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()

	for reads := 0; ; reads++ {
		got := mustRead(t, out)
		if !bytes.Equal(got, archives[0]) && !bytes.Equal(got, archives[1]) {
			t.Errorf("read %d gave %d bytes, which is neither archive", reads, len(got))
			<-done
			return
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			return
		default:
		}
	}
}

// cachedInitramfs changes to an empty directory and returns the path of the
// cached base initramfs in it.
func cachedInitramfs(t *testing.T, cfg *Config) string {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("QEMU_BASE_INITRAMFS", "")
	t.Setenv("QEMU_ADDITIONAL_PACKAGES", "")
	t.Setenv("QEMU_KERNEL_MODULES", "")
	cfg.Arch = apko_types.ParseArchitecture("x86_64")
	dir := filepath.Join("kernel", "x86_64", "melange-cpio")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "melange-guest.initramfs.cpio")
}

// fakeBuild writes archive in place of a real build and counts its calls.
func fakeBuild(archive []byte, calls *int) buildInitramfsFunc {
	return func(_ context.Context, _ apko_types.Architecture, _ MicrovmConfig, outputPath string) error {
		*calls++
		return os.WriteFile(outputPath, archive, 0o644)
	}
}

// checkGuest checks that the guest image at path starts with archive.
func checkGuest(t *testing.T, path string, archive []byte) {
	t.Helper()
	defer os.Remove(path)
	if !bytes.HasPrefix(mustRead(t, path), archive) {
		t.Error("the guest image does not start with the expected archive")
	}
}

func TestGenerateCpioCache(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a", observabilityHookSentinel, "usr/bin/b")
	trailerCut := good[:len(good)-8]

	for _, tt := range []struct {
		name      string
		cached    []byte
		age       time.Duration
		wantCalls int
	}{
		{name: "none", wantCalls: 1},
		{name: "whole", cached: good},
		{name: "too old", cached: good, age: 25 * time.Hour, wantCalls: 1},
		{name: "empty", cached: []byte{}, wantCalls: 1},
		{name: "half", cached: good[:len(good)/2], wantCalls: 1},
		{name: "cut after the hook", cached: good[:len(good)*9/10], wantCalls: 1},
		{name: "cut in the trailer", cached: trailerCut, wantCalls: 1},
		{name: "zeros", cached: make([]byte, len(good)), wantCalls: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cfg := testContext(t), testConfigWithSSHKeys(t)
			path := cachedInitramfs(t, cfg)
			if tt.cached != nil {
				mustWrite(t, path, tt.cached)
				mtime := time.Now().Add(-tt.age)
				if err := os.Chtimes(path, mtime, mtime); err != nil {
					t.Fatal(err)
				}
			}

			// The second run uses what the first one left.
			calls := 0
			for run := range 2 {
				cfg.ObservabilityHook = false
				guest, err := generateCpioWith(ctx, cfg, fakeBuild(good, &calls))
				if err != nil {
					t.Fatalf("run %d: %v", run, err)
				}
				checkGuest(t, guest, good)
				if !cfg.ObservabilityHook {
					t.Errorf("run %d: ObservabilityHook = false, want true", run)
				}
				if calls != tt.wantCalls {
					t.Errorf("run %d: %d builds, want %d", run, calls, tt.wantCalls)
				}
			}
		})
	}
}

// A build that gives a bad archive is an error, not a reason to build forever.
func TestGenerateCpioRebuildsOnce(t *testing.T) {
	ctx, cfg := testContext(t), testConfigWithSSHKeys(t)
	path := cachedInitramfs(t, cfg)
	good := testArchive(t, "g", "usr/bin/a")
	bad := good[:len(good)/2]
	mustWrite(t, path, bad)

	calls := 0
	guest, err := generateCpioWith(ctx, cfg, fakeBuild(bad, &calls))
	if err == nil {
		os.Remove(guest)
		t.Error("generateCpioWith() succeeded with an incomplete archive")
	}
	if calls != 1 {
		t.Errorf("%d builds, want 1", calls)
	}
}

func TestGenerateCpioPrebuilt(t *testing.T) {
	good := testArchive(t, "g", observabilityHookSentinel, "usr/bin/a", "usr/bin/b")

	for _, tt := range []struct {
		name     string
		archive  []byte
		wantHook bool
		wantWarn bool
	}{
		{name: "whole", archive: good, wantHook: true},
		{name: "cut after the hook", archive: good[:len(good)/2], wantHook: true, wantWarn: true},
		{name: "empty", archive: []byte{}, wantWarn: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var log bytes.Buffer
			ctx := clog.WithLogger(t.Context(), clog.New(slog.NewTextHandler(&log, nil)))
			cfg := testConfigWithSSHKeys(t)
			cachedInitramfs(t, cfg)
			mustWrite(t, "prebuilt.cpio", tt.archive)
			t.Setenv("QEMU_BASE_INITRAMFS", "prebuilt.cpio")

			calls := 0
			guest, err := generateCpioWith(ctx, cfg, fakeBuild(good, &calls))
			if err != nil {
				t.Fatal(err)
			}
			checkGuest(t, guest, tt.archive)
			if calls != 0 {
				t.Errorf("%d builds, want 0", calls)
			}
			if !bytes.Equal(mustRead(t, "prebuilt.cpio"), tt.archive) {
				t.Error("the prebuilt file changed")
			}
			if cfg.ObservabilityHook != tt.wantHook {
				t.Errorf("ObservabilityHook = %t, want %t", cfg.ObservabilityHook, tt.wantHook)
			}
			if got := strings.Contains(log.String(), "may be incomplete"); got != tt.wantWarn {
				t.Errorf("warned = %t, want %t; log:\n%s", got, tt.wantWarn, log.String())
			}
		})
	}
}

func TestInspectInitramfsSidecar(t *testing.T) {
	ctx := testContext(t)
	with := testArchive(t, "x", observabilityHookSentinel)
	without := testArchive(t, "x", observabilityHookSentinel[:len(observabilityHookSentinel)-1]+"x")
	if len(with) != len(without) {
		t.Fatalf("archives have %d and %d bytes, want the same size", len(with), len(without))
	}
	mtime := time.Now().Add(-time.Hour)

	// setup writes an archive and a sidecar, which is the newer file.
	setup := func(t *testing.T, archive []byte, sidecar string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "base.cpio")
		mustWrite(t, path, archive)
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		if sidecar != "" {
			mustWrite(t, path+".observability", []byte(sidecar))
		}
		return path
	}
	inspect := func(t *testing.T, path string, want bool) {
		t.Helper()
		got, err := inspectInitramfs(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("inspectInitramfs() = %t, want %t", got, want)
		}
	}

	t.Run("old format is ignored", func(t *testing.T) {
		inspect(t, setup(t, with, "false\n"), true)
		inspect(t, setup(t, without, "true\n"), false)
	})

	// The sidecar is made by a scan of one archive, then another archive takes
	// its place. Only the size or only the time differs.
	for _, tt := range []struct {
		name    string
		archive []byte
		mtime   time.Time
	}{
		{name: "other time is ignored", archive: with, mtime: mtime.Add(-time.Minute)},
		{name: "other size is ignored", archive: testArchive(t, "x", observabilityHookSentinel, "usr/bin/a"), mtime: mtime},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := setup(t, without, "")
			inspect(t, path, false)
			mustWrite(t, path, tt.archive)
			if err := os.Chtimes(path, tt.mtime, tt.mtime); err != nil {
				t.Fatal(err)
			}
			inspect(t, path, true)
		})
	}

	t.Run("matching sidecar saves the scan", func(t *testing.T) {
		path := setup(t, with, "")
		inspect(t, path, true)
		// A scan of zeros would fail.
		mustWrite(t, path, make([]byte, len(with)))
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		inspect(t, path, true)
	})

	t.Run("incomplete archive gets no sidecar", func(t *testing.T) {
		path := setup(t, with[:len(with)/2], "")
		if _, err := inspectInitramfs(ctx, path); err == nil {
			t.Error("inspectInitramfs() succeeded with an incomplete archive")
		}
		if _, err := os.Stat(path + ".observability"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("sidecar: %v, want it absent", err)
		}
	})
}
