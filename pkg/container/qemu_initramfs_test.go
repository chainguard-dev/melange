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
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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

// A new file gets its mode from the umask, and a replaced one keeps its mode.
func TestWriteInitramfsMode(t *testing.T) {
	for _, tt := range []struct {
		umask int
		old   os.FileMode // 0 for no earlier file
		want  os.FileMode
	}{
		{umask: 0o022, want: 0o644},
		{umask: 0o002, want: 0o664},
		{umask: 0o077, want: 0o600},
		{umask: 0o022, old: 0o600, want: 0o600},
		{umask: 0o077, old: 0o640, want: 0o640},
	} {
		t.Run(fmt.Sprintf("umask %04o old %04o", tt.umask, tt.old), func(t *testing.T) {
			ctx, layer := testContext(t), testLayer(t, "n", "usr/bin/a")
			out := filepath.Join(t.TempDir(), "base.cpio")
			if tt.old != 0 {
				mustWrite(t, out, []byte("old"))
				if err := os.Chmod(out, tt.old); err != nil {
					t.Fatal(err)
				}
			}

			defer syscall.Umask(syscall.Umask(tt.umask))
			if err := writeInitramfs(ctx, layer, out); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(out)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != tt.want {
				t.Errorf("mode = %04o, want %04o", got, tt.want)
			}
		})
	}
}

func TestWriteInitramfsNamedPipe(t *testing.T) {
	out := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(out, 0o600); err != nil {
		t.Fatal(err)
	}
	read := make(chan []byte, 1)
	go func() {
		data, _ := os.ReadFile(out)
		read <- data
	}()

	if err := writeInitramfs(testContext(t), testLayer(t, "n", "usr/bin/a"), out); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Type() != os.ModeNamedPipe {
		t.Fatalf("the output is now %v, want a named pipe", info.Mode())
	}
	if !bytes.Equal(<-read, testArchive(t, "n", "usr/bin/a")) {
		t.Error("the reader of the pipe did not get the archive")
	}
}

func TestWriteInitramfsSymlink(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	mustWrite(t, target, []byte("old"))
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if err := writeInitramfs(testContext(t), testLayer(t, "n", "usr/bin/a"), link); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Readlink(link); err != nil || got != target {
		t.Errorf("Readlink() = %q, %v, want %q", got, err, target)
	}
	if !bytes.Equal(mustRead(t, target), testArchive(t, "n", "usr/bin/a")) {
		t.Error("the target of the symlink does not hold the archive")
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
	// The name of the trailer record ends 3 bytes before a multiple of 4.
	paddingCut := good[:len(good)-1]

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
		{name: "cut in the trailer padding", cached: paddingCut, wantCalls: 1},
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

// An older melange in the same directory can truncate the cached file at any
// time. The guest must get a whole archive or none.
func TestGenerateCpioCacheTruncatedBeforeCopy(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a", "usr/bin/b")

	for _, tt := range []struct {
		name      string
		truncates int
		wantErr   bool
	}{
		{name: "once", truncates: 1},
		{name: "again after the build", truncates: 2, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfigWithSSHKeys(t)
			path := cachedInitramfs(t, cfg)
			mustWrite(t, path, good)

			// This message comes right before the cached file is opened to copy it.
			truncates := 0
			ctx := clog.WithLogger(t.Context(), clog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{
				Level: slog.LevelDebug,
				ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
					if strings.Contains(a.Value.String(), "injecting SSH host key") && truncates < tt.truncates {
						truncates++
						mustWrite(t, path, good[:len(good)/2])
					}
					return a
				},
			})))

			calls := 0
			guest, err := generateCpioWith(ctx, cfg, fakeBuild(good, &calls))
			if err == nil {
				checkGuest(t, guest, good)
			}
			if (err != nil) != tt.wantErr {
				t.Errorf("generateCpioWith() = %v, want error %t", err, tt.wantErr)
			}
			if truncates != tt.truncates {
				t.Errorf("truncated %d times, want %d", truncates, tt.truncates)
			}
			if calls != 1 {
				t.Errorf("%d builds, want 1", calls)
			}
		})
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestCopyFileReportsChange(t *testing.T) {
	for _, change := range []bool{false, true} {
		t.Run(fmt.Sprintf("change %t", change), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "base.cpio")
			mustWrite(t, path, []byte("old"))
			mtime := time.Now().Add(-time.Hour)
			if err := os.Chtimes(path, mtime, mtime); err != nil {
				t.Fatal(err)
			}
			src, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer src.Close()

			got, err := copyFile(writerFunc(func(p []byte) (int, error) {
				if change {
					mustWrite(t, path, []byte("new")) // the same size
				}
				return len(p), nil
			}), src)
			if err != nil {
				t.Fatal(err)
			}
			if got != change {
				t.Errorf("copyFile() = %t, want %t", got, change)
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

// An older melange stores the result of its scan in <archive>.observability. It
// may share the directory, so that file must stay as it is. Its content does
// not count here.
func TestGenerateCpioKeepsLegacySidecar(t *testing.T) {
	with := testArchive(t, "x", observabilityHookSentinel)
	without := testArchive(t, "x", "usr/bin/a")

	for _, prebuilt := range []bool{false, true} {
		for _, tt := range []struct {
			name     string
			archive  []byte
			sidecar  string
			wantHook bool
		}{
			{name: "none", archive: with, wantHook: true},
			{name: "true", archive: with, sidecar: "true\n", wantHook: true},
			{name: "wrong false", archive: with, sidecar: "false\n", wantHook: true},
			{name: "wrong true", archive: without, sidecar: "true\n"},
		} {
			t.Run(fmt.Sprintf("prebuilt %t sidecar %s", prebuilt, tt.name), func(t *testing.T) {
				ctx, cfg := testContext(t), testConfigWithSSHKeys(t)
				path := cachedInitramfs(t, cfg)
				if prebuilt {
					path = filepath.Join(t.TempDir(), "prebuilt.cpio")
					t.Setenv("QEMU_BASE_INITRAMFS", path)
				}
				mustWrite(t, path, tt.archive)
				wantFiles := 1
				if tt.sidecar != "" {
					mustWrite(t, path+".observability", []byte(tt.sidecar))
					wantFiles = 2
				}

				calls := 0
				guest, err := generateCpioWith(ctx, cfg, fakeBuild(tt.archive, &calls))
				if err != nil {
					t.Fatal(err)
				}
				checkGuest(t, guest, tt.archive)
				if calls != 0 {
					t.Errorf("%d builds, want 0", calls)
				}
				if cfg.ObservabilityHook != tt.wantHook {
					t.Errorf("ObservabilityHook = %t, want %t", cfg.ObservabilityHook, tt.wantHook)
				}
				entries, err := os.ReadDir(filepath.Dir(path))
				if err != nil {
					t.Fatal(err)
				}
				if len(entries) != wantFiles {
					t.Errorf("directory holds %v, want %d entries", entries, wantFiles)
				}
				if tt.sidecar != "" {
					if got := string(mustRead(t, path+".observability")); got != tt.sidecar {
						t.Errorf("sidecar = %q, want %q", got, tt.sidecar)
					}
				}
			})
		}
	}
}
