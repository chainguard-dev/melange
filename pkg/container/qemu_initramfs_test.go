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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
func testCached(archive []byte) []byte {
	digest := sha256.Sum256(archive)
	return slices.Concat(archive, digest[:])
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

// describeTree describes everything at and below path, to find changes.
func describeTree(t *testing.T, path string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(path, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		fmt.Fprintln(&b, p, info.Mode(), info.Size(), info.ModTime().UnixNano())
		switch {
		case info.Mode().IsRegular():
			fmt.Fprintf(&b, "%x\n", sha256.Sum256(mustRead(t, p)))
		case info.Mode().Type() == fs.ModeSymlink:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			fmt.Fprintln(&b, target)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// buildFunc writes an archive to an open file.
type buildFunc = func(context.Context, apko_types.Architecture, MicrovmConfig, *os.File) error

// initramfsTest runs generateCpioWith in an empty directory, for a user with an
// empty home directory.
type initramfsTest struct {
	cfg    *Config
	dir    string // that the runner trusts
	path   string // of the cached file
	tmp    string // the temporary directory
	builds int
	built  string // the name of the file that the last build wrote to
	log    bytes.Buffer
}

func newInitramfsTest(t *testing.T) *initramfsTest {
	t.Helper()
	t.Chdir(t.TempDir())
	it := &initramfsTest{cfg: testConfigWithSSHKeys(t), tmp: t.TempDir()}
	it.cfg.Arch = apko_types.ParseArchitecture("x86_64")
	t.Setenv("QEMU_BASE_INITRAMFS", "")
	t.Setenv("QEMU_ADDITIONAL_PACKAGES", "")
	t.Setenv("QEMU_KERNEL_MODULES", "")
	t.Setenv("TMPDIR", it.tmp)
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", t.TempDir())
	base, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	it.dir = filepath.Join(base, "dev.chainguard.melange")
	it.path = filepath.Join(it.dir, "initramfs", "x86_64", "melange-guest"+getInitramfsCacheSuffix(DefaultMicrovmConfig())+".initramfs")
	return it
}

// put makes a cached file with data.
func (it *initramfsTest) put(t *testing.T, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(it.path), 0o700); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, it.path, data)
}

// entries returns the names in the directory of the cached file.
func (it *initramfsTest) entries(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(it.path))
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// generate generates a guest image.
func (it *initramfsTest) generate(t *testing.T, build buildFunc) (string, error) {
	t.Helper()
	ctx := clog.WithLogger(t.Context(), clog.New(slog.NewTextHandler(&it.log, nil)))
	return generateCpioWith(ctx, it.cfg, func(ctx context.Context, arch apko_types.Architecture, cfg MicrovmConfig, save func(writeArchive) error) error {
		return save(func(w io.WriteCloser) error {
			out, ok := w.(*archiveFile)
			if !ok {
				return fmt.Errorf("the archive goes to a %T", w)
			}
			return build(ctx, arch, cfg, out.f)
		})
	})
}

// run generates a guest image, in which a new build gives archive, and checks
// that the image is want followed by the records that are added at run time.
func (it *initramfsTest) run(t *testing.T, archive, want []byte) {
	t.Helper()
	it.runWith(t, want, func(_ context.Context, _ apko_types.Architecture, _ MicrovmConfig, out *os.File) error {
		it.builds++
		it.built = out.Name()
		if info, err := out.Stat(); err != nil || info.Size() != 0 {
			t.Errorf("the build starts with %v, %v, want an empty file", info, err)
		}
		return writeTo(out, archive)
	})
}

func (it *initramfsTest) runWith(t *testing.T, want []byte, build buildFunc) {
	t.Helper()
	guest, err := it.generate(t, build)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(guest)
	got := mustRead(t, guest)
	if !bytes.HasPrefix(got, want) || !bytes.HasPrefix(got[len(want):], []byte("070701")) {
		t.Error("the guest image is not the expected archive followed by more records")
	}
}

func (it *initramfsTest) wantBuilds(t *testing.T, want int) {
	t.Helper()
	if it.builds != want {
		t.Errorf("%d builds, want %d", it.builds, want)
	}
}

func (it *initramfsTest) wantLog(t *testing.T, want string) {
	t.Helper()
	if !strings.Contains(it.log.String(), want) {
		t.Errorf("the log does not contain %q:\n%s", want, it.log.String())
	}
}

func TestGenerateCpioCache(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a", observabilityHookSentinel, "usr/bin/b")
	other := testArchive(t, "o", "usr/bin/a", observabilityHookSentinel, "usr/bin/b")
	cached := testCached(good)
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
		{name: "end not written", cached: slices.Concat(cached[:len(cached)-4096], make([]byte, 4096)), wantBuilds: 1},
		{name: "other archive", cached: slices.Concat(other, digest), wantBuilds: 1},
		{name: "digest only", cached: digest, wantBuilds: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			if tt.cached != nil {
				it.put(t, tt.cached)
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
				it.wantBuilds(t, tt.wantBuilds)
				if !bytes.Equal(mustRead(t, it.path), cached) {
					t.Error("the cached file is not the archive with its digest")
				}
			}
			if got, want := it.entries(t), []string{filepath.Base(it.path)}; !slices.Equal(got, want) {
				t.Errorf("the cache has %v, want %v", got, want)
			}
		})
	}
}

// Everyone who can write to the working directory can put files in the cache
// directory of older versions. The runner neither reads nor changes them.
func TestGenerateCpioOldCache(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	planted := testCached(testArchive(t, "o", "usr/bin/a"))

	for _, tt := range []struct {
		name  string
		plant func(oldname, newname string) error
	}{
		{name: "file", plant: os.Rename},
		{name: "hard link", plant: os.Link},
		{name: "symlink", plant: os.Symlink},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			old := filepath.Join("kernel", "x86_64", "melange-cpio")
			if err := os.MkdirAll(old, 0o777); err != nil {
				t.Fatal(err)
			}
			outside := t.TempDir()
			for _, name := range []string{filepath.Base(it.path), "melange-guest.initramfs.v2", "melange-guest.initramfs.cpio"} {
				mustWrite(t, filepath.Join(outside, name), planted)
				if err := tt.plant(filepath.Join(outside, name), filepath.Join(old, name)); err != nil {
					t.Fatal(err)
				}
			}
			before := describeTree(t, ".") + describeTree(t, outside)

			it.run(t, good, good)
			it.run(t, good, good)
			it.wantBuilds(t, 1)
			if after := describeTree(t, ".") + describeTree(t, outside); after != before {
				t.Errorf("the old cache changed from\n%s\nto\n%s", before, after)
			}
		})
	}
}

// A directory that others may be able to write to is neither used nor changed,
// even if it holds a fresh file with a correct digest.
func TestGenerateCpioUntrustedDir(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	planted := testCached(testArchive(t, "o", "usr/bin/a"))
	withMode := func(mode os.FileMode) func(*testing.T, *initramfsTest) {
		return func(t *testing.T, it *initramfsTest) {
			if err := os.Chmod(it.dir, mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	withACL := func(attrs []byte, err error) func(*testing.T, *initramfsTest) {
		return func(t *testing.T, _ *initramfsTest) {
			fakeACL(t, func(*os.File) ([]byte, error) { return attrs, err })
		}
	}
	move := func(t *testing.T, it *initramfsTest) string {
		elsewhere := filepath.Join(t.TempDir(), "elsewhere")
		if err := os.Rename(it.dir, elsewhere); err != nil {
			t.Fatal(err)
		}
		return elsewhere
	}

	for _, tt := range []struct {
		name  string
		setup func(*testing.T, *initramfsTest)
		want  string // in the log
	}{
		{name: "group can write", setup: withMode(0o770), want: "is open to other users"},
		{name: "group can read", setup: withMode(0o740), want: "is open to other users"},
		{name: "others can enter", setup: withMode(0o701), want: "is open to other users"},
		{name: "directory of another user", want: "does not belong to the current user", setup: func(t *testing.T, _ *initramfsTest) {
			// Only root can give a directory away, so the runner changes its user.
			uid := os.Geteuid() + 1
			geteuid = func() int { return uid }
			t.Cleanup(func() { geteuid = os.Geteuid })
		}},
		{name: "access control list", setup: withACL(aclResult(aclPresent), nil), want: "has an access control list"},
		{name: "access control list cannot be read", setup: withACL(nil, errors.New("no permission")), want: "no permission"},
		{name: "no support for access control lists", setup: withACL(aclResult(aclUnsupported), nil), want: "list is unknown"},
		{name: "nothing about access control lists", setup: withACL(make([]byte, 64), nil), want: "list is unknown"},
		{name: "short result", setup: withACL([]byte{}, nil), want: "list is unknown"},
		{name: "group can write to the directory of the files", want: "is open to other users", setup: func(t *testing.T, it *initramfsTest) {
			if err := os.Chmod(filepath.Dir(it.path), 0o770); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "access control list of the directory of the files", want: "has an access control list", setup: func(t *testing.T, it *initramfsTest) {
			files, err := os.Stat(filepath.Dir(it.path))
			if err != nil {
				t.Fatal(err)
			}
			fakeACL(t, func(f *os.File) ([]byte, error) {
				if info, err := f.Stat(); err != nil || os.SameFile(info, files) {
					return aclResult(aclPresent), err
				}
				return aclResult(aclNone), nil
			})
		}},
		{name: "symlink", want: "is not a directory", setup: func(t *testing.T, it *initramfsTest) {
			if err := os.Symlink(move(t, it), it.dir); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "file", want: "is not a directory", setup: func(t *testing.T, it *initramfsTest) {
			move(t, it)
			mustWrite(t, it.dir, planted)
		}},
		{name: "no home directory", want: "without a cache", setup: func(t *testing.T, _ *initramfsTest) {
			t.Setenv("HOME", "")
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			it.put(t, planted)
			home := os.Getenv("HOME")
			tt.setup(t, it)
			before := describeTree(t, home)

			it.run(t, good, good)
			it.run(t, good, good)
			it.wantBuilds(t, 2)
			it.wantLog(t, tt.want)
			if got := filepath.Dir(it.built); got != it.tmp {
				t.Errorf("the build wrote to a file in %s, want %s", got, it.tmp)
			}
			if after := describeTree(t, home); after != before {
				t.Errorf("the home directory changed from\n%s\nto\n%s", before, after)
			}
			// The runner must not put its cache in the working directory instead.
			if entries, err := os.ReadDir("."); err != nil || len(entries) != 0 {
				t.Errorf("the working directory has %v, %v, want nothing", entries, err)
			}
		})
	}
}

// aclResult returns what macOS returns for a directory: the length, the bits of the
// common attributes, four other groups of bits, then the attributes.
func aclResult(common uint32) []byte {
	b := binary.NativeEndian.AppendUint32(nil, 64)
	b = binary.NativeEndian.AppendUint32(b, common)
	return append(b, make([]byte, 56)...)
}

const (
	aclNone        = attrReturned | attrUUID
	aclPresent     = attrReturned | attrUUID | attrACL
	aclUnsupported = attrReturned
)

// fakeACL replaces what the kernel says about the access control list of a file.
func fakeACL(t *testing.T, fake func(f *os.File) ([]byte, error)) {
	t.Helper()
	old := aclAttributes
	aclAttributes = fake
	t.Cleanup(func() { aclAttributes = old })
}

func TestGenerateCpioNoACL(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	fakeACL(t, func(*os.File) ([]byte, error) { return aclResult(aclNone), nil })
	it.run(t, good, good)
	it.run(t, good, good)
	it.wantBuilds(t, 1)
}

// While the runner checks its directory, somebody who can write to the parent moves
// it away and puts one without an access control list at its path. The runner must
// judge the directory that it has open.
func TestGenerateCpioDirReplacedDuringCheck(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	it.put(t, testCached(testArchive(t, "o", "usr/bin/a")))
	opened, err := os.Stat(it.dir)
	if err != nil {
		t.Fatal(err)
	}
	moved := it.dir + "-moved"
	checks := 0
	fakeACL(t, func(f *os.File) ([]byte, error) {
		if checks++; checks == 1 {
			if err := os.Rename(it.dir, moved); err != nil {
				return nil, err
			}
			it.put(t, nil)
		}
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if os.SameFile(info, opened) {
			return aclResult(aclPresent), nil
		}
		return aclResult(aclNone), nil
	})

	it.run(t, good, good)
	it.wantBuilds(t, 1)
	it.wantLog(t, "has an access control list")
	if checks != 1 {
		t.Errorf("%d checks, want 1", checks)
	}
	if got := filepath.Dir(it.built); got != it.tmp {
		t.Errorf("the build wrote to a file in %s, want %s", got, it.tmp)
	}
}

// The same as the tests above with real access control lists.
func TestGenerateCpioInheritedACL(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("only macOS has access control lists that the mode does not show")
	}
	good := testArchive(t, "g", "usr/bin/a")
	chmod := func(t *testing.T, args ...string) {
		t.Helper()
		if out, err := exec.Command("/bin/chmod", args...).CombinedOutput(); err != nil {
			t.Fatalf("chmod %q: %v: %s", args, err, out)
		}
	}
	const acl = "everyone allow write,file_inherit,directory_inherit"

	t.Run("none", func(t *testing.T) {
		it := newInitramfsTest(t)
		it.run(t, good, good)
		it.run(t, good, good)
		it.wantBuilds(t, 1)
	})
	t.Run("inherited", func(t *testing.T) {
		it := newInitramfsTest(t)
		base := filepath.Dir(it.dir)
		if err := os.MkdirAll(base, 0o700); err != nil {
			t.Fatal(err)
		}
		chmod(t, "+a", acl, base)
		it.run(t, good, good)
		it.run(t, good, good)
		it.wantBuilds(t, 2)
		it.wantLog(t, "has an access control list")
		info, err := os.Lstat(it.dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o700 {
			t.Errorf("%s has mode %v, want 0700", it.dir, got)
		}
	})
	t.Run("directory of the files", func(t *testing.T) {
		it := newInitramfsTest(t)
		it.put(t, testCached(good))
		chmod(t, "+a", acl, filepath.Dir(it.path))
		it.run(t, good, good)
		it.wantBuilds(t, 1)
		it.wantLog(t, "has an access control list")
	})
	t.Run("replaced during the check", func(t *testing.T) {
		it := newInitramfsTest(t)
		it.put(t, testCached(good))
		chmod(t, "+a", acl, it.dir)
		moved := false
		fakeACL(t, func(f *os.File) ([]byte, error) {
			if !moved {
				moved = true
				if err := os.Rename(it.dir, it.dir+"-moved"); err != nil {
					return nil, err
				}
				it.put(t, testCached(good))
			}
			return fgetACLAttributes(f)
		})
		it.run(t, good, good)
		it.wantBuilds(t, 1)
		it.wantLog(t, "has an access control list")
	})
}

// Once the directory is open, it does not matter what is at its path.
func TestGenerateCpioDirReplaced(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	moved := it.dir + "-moved"
	var before string
	it.runWith(t, good, func(_ context.Context, _ apko_types.Architecture, _ MicrovmConfig, out *os.File) error {
		if err := os.Rename(it.dir, moved); err != nil {
			return err
		}
		it.put(t, []byte("not a cache"))
		// These have the names of the files that the runner has made.
		mustWrite(t, filepath.Join(filepath.Dir(it.path), filepath.Base(out.Name())), []byte("not an archive"))
		before = describeTree(t, it.dir)
		return writeTo(out, good)
	})
	if after := describeTree(t, it.dir); after != before {
		t.Errorf("the new directory changed from\n%s\nto\n%s", before, after)
	}
	if got := mustRead(t, filepath.Join(moved, "initramfs", "x86_64", filepath.Base(it.path))); !bytes.Equal(got, testCached(good)) {
		t.Error("the cached file is not in the directory that was open")
	}
}

// The cache is private whatever the umask, as the next run would not use it if it
// was not. The test changes the umask, which all tests share, so it must not run
// in parallel with others.
func TestGenerateCpioMode(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	defer syscall.Umask(syscall.Umask(0o002))

	it.run(t, good, good)
	it.run(t, good, good)
	it.wantBuilds(t, 1)
	for path, want := range map[string]os.FileMode{it.dir: 0o700 | os.ModeDir, it.path: 0o600} {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		// Some systems pass the setgid bit on to new directories.
		if got := info.Mode() &^ os.ModeSetgid; got != want {
			t.Errorf("%s has mode %v, want %v", path, got, want)
		}
	}
}

// The builder has its scratch files in the temporary directory until it returns.
// The guest image, which is there too, must not grow before that.
func TestGenerateCpioBuildSpace(t *testing.T) {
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
				it.put(t, tt.cached)
			}
			it.runWith(t, good, func(_ context.Context, _ apko_types.Architecture, _ MicrovmConfig, out *os.File) error {
				if err := writeTo(out, good); err != nil {
					return err
				}
				entries, err := os.ReadDir(it.tmp)
				if err != nil {
					return err
				}
				if len(entries) != 1 {
					t.Errorf("%d files in the temporary directory, want the guest image", len(entries))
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
		})
	}
}

// Two runs build at once: the second one does all its work while the first one is
// halfway. Each boots its own archive, and the cache holds one of them.
func TestGenerateCpioTwoRuns(t *testing.T) {
	first := testArchive(t, "a", "usr/bin/a", "usr/bin/b")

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
			it.runWith(t, first, func(_ context.Context, _ apko_types.Architecture, _ MicrovmConfig, out *os.File) error {
				half := len(first) / 2
				if err := writeTo(out, first[:half]); err != nil {
					return err
				}
				it.run(t, tt.second, tt.second)
				return writeTo(out, first[half:])
			})
			it.wantBuilds(t, 1)

			it.run(t, nil, first)
			it.wantBuilds(t, 1)
			if got, want := it.entries(t), []string{filepath.Base(it.path)}; !slices.Equal(got, want) {
				t.Errorf("the cache has %v, want %v", got, want)
			}
		})
	}
}

// A refresh replaces the cached file. It does not write to the old one, which
// another run may be reading, and which may have another name.
func TestGenerateCpioRefresh(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	old := testCached(testArchive(t, "o", "usr/bin/a", "usr/bin/b"))
	it := newInitramfsTest(t)
	it.put(t, old)
	expire(t, it.path)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Link(it.path, link); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(it.path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	read := make([]byte, len(old)/2)
	if _, err := io.ReadFull(reader, read); err != nil {
		t.Fatal(err)
	}

	it.run(t, good, good)
	it.run(t, good, good)
	it.wantBuilds(t, 1)
	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(slices.Concat(read, rest), old) {
		t.Error("the reader did not get the whole old file")
	}
	if !bytes.Equal(mustRead(t, link), old) {
		t.Error("the old file changed")
	}
}

// A refresh that stops halfway leaves the cached file as it was. If the run was
// killed, its new file stays, and a later build removes it, but not one that may
// still be in use.
func TestGenerateCpioInterrupted(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	errBuild := errors.New("no network")

	for _, tt := range []struct {
		name    string
		cached  []byte
		expired bool
		want    string
	}{
		{name: "too old", cached: testCached(good), expired: true, want: "24 hours"},
		{name: "damaged", cached: good, want: "does not match its digest"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			it.put(t, tt.cached)
			if tt.expired {
				expire(t, it.path)
			}
			dir := filepath.Dir(it.path)
			killed := filepath.Join(dir, "staging-1")
			mustWrite(t, killed, good[:len(good)/2])
			expire(t, killed)
			mustWrite(t, filepath.Join(dir, "staging-2"), nil)
			before := describeTree(t, it.path)

			_, err := it.generate(t, func(_ context.Context, _ apko_types.Architecture, _ MicrovmConfig, out *os.File) error {
				it.builds++
				if err := writeTo(out, good[:len(good)/2]); err != nil {
					return err
				}
				if after := describeTree(t, it.path); after != before {
					t.Errorf("during the build, the cached file changed from\n%s\nto\n%s", before, after)
				}
				return errBuild
			})
			it.wantBuilds(t, 1)
			if !errors.Is(err, errBuild) {
				t.Fatalf("generateCpioWith() = %v, want %v", err, errBuild)
			}
			for _, want := range []string{it.path, tt.want} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
			if after := describeTree(t, it.path); after != before {
				t.Errorf("the cached file changed from\n%s\nto\n%s", before, after)
			}
			if got, want := it.entries(t), []string{filepath.Base(it.path), "staging-2"}; !slices.Equal(got, want) {
				t.Errorf("the cache has %v, want %v", got, want)
			}
			if entries, err := os.ReadDir(it.tmp); err != nil || len(entries) != 0 {
				t.Errorf("temporary files are left: %v, %v", entries, err)
			}
		})
	}
}

// A run does not need to write to the cache.
func TestGenerateCpioCannotStore(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	readOnly := func(t *testing.T, it *initramfsTest) {
		dir := filepath.Dir(it.path)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	}

	t.Run("read-only with a cached file", func(t *testing.T) {
		it := newInitramfsTest(t)
		it.put(t, testCached(good))
		readOnly(t, it)
		it.run(t, nil, good)
		it.wantBuilds(t, 0)
	})
	t.Run("read-only with an old cached file", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can write to a read-only directory")
		}
		it := newInitramfsTest(t)
		it.put(t, testCached(good))
		expire(t, it.path)
		readOnly(t, it)
		it.run(t, good, good)
		it.wantBuilds(t, 1)
		it.wantLog(t, "could not cache base initramfs")
	})
	t.Run("a directory has the name of the file", func(t *testing.T) {
		it := newInitramfsTest(t)
		if err := os.MkdirAll(it.path, 0o700); err != nil {
			t.Fatal(err)
		}
		it.run(t, good, good)
		it.wantBuilds(t, 1)
		it.wantLog(t, "could not cache base initramfs")
	})
}

// The disk of the cache can turn out to be full when the archive is written to the
// new file, or only when that is synced. The archive then goes to the guest image,
// without a second build. A closed file stands in for the full disk.
func TestGenerateCpioCacheFull(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	old := testCached(testArchive(t, "o", "usr/bin/a"))

	for _, tt := range []struct {
		name  string
		fails func(w *archiveFile) error
	}{
		{name: "write", fails: func(w *archiveFile) error {
			if _, err := w.Write(good[:len(good)/2]); err != nil {
				return err
			}
			w.f.Close()
			_, err := w.Write(good[len(good)/2:])
			return err
		}},
		{name: "sync", fails: func(w *archiveFile) error {
			if _, err := w.Write(good); err != nil {
				return err
			}
			w.f.Close()
			return w.Close()
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			it := newInitramfsTest(t)
			it.put(t, old)
			expire(t, it.path)
			before := describeTree(t, it.path)
			setups, writes := 0, 0
			ctx := clog.WithLogger(t.Context(), clog.New(slog.NewTextHandler(&it.log, nil)))
			guest, err := generateCpioWith(ctx, it.cfg, func(_ context.Context, _ apko_types.Architecture, _ MicrovmConfig, save func(writeArchive) error) error {
				setups++
				return save(func(w io.WriteCloser) error {
					if writes++; writes == 1 {
						return tt.fails(w.(*archiveFile))
					}
					// The space of the first file is free again.
					if got, want := it.entries(t), []string{filepath.Base(it.path)}; !slices.Equal(got, want) {
						t.Errorf("the cache has %v, want %v", got, want)
					}
					if _, err := w.Write(good); err != nil {
						return err
					}
					return w.Close()
				})
			})
			if err != nil {
				t.Fatal(err)
			}
			defer os.Remove(guest)
			if setups != 1 || writes != 2 {
				t.Errorf("%d builds and %d writes, want 1 and 2", setups, writes)
			}
			if got := mustRead(t, guest); !bytes.HasPrefix(got, good) || !bytes.HasPrefix(got[len(good):], []byte("070701")) {
				t.Error("the guest image is not the expected archive followed by more records")
			}
			it.wantLog(t, "could not cache base initramfs")
			if after := describeTree(t, it.path); after != before {
				t.Errorf("the cached file changed from\n%s\nto\n%s", before, after)
			}
		})
	}
}

// Something else than a file at the name of the cached file is replaced. To open a
// FIFO must not block.
func TestGenerateCpioFIFO(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)
	it.put(t, nil)
	if err := os.Remove(it.path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(it.path, 0o600); err != nil {
		t.Fatal(err)
	}
	// If the runner blocks, this lets it go on.
	unblock := time.AfterFunc(10*time.Second, func() {
		t.Error("the runner waits for a writer")
		if f, err := os.OpenFile(it.path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
	})
	defer unblock.Stop()

	it.run(t, good, good)
	it.wantLog(t, "not a regular file")
	it.run(t, good, good)
	it.wantBuilds(t, 1)
}

// Each package configuration has its own file in the same cache.
func TestGenerateCpioTwoConfigurations(t *testing.T) {
	it := newInitramfsTest(t)
	archives := map[string][]byte{
		"":       testArchive(t, "a", "usr/bin/a"),
		"strace": testArchive(t, "b", "usr/bin/a", "usr/bin/strace"),
	}
	for range 2 {
		for _, packages := range []string{"", "strace"} {
			t.Setenv("QEMU_ADDITIONAL_PACKAGES", packages)
			it.run(t, archives[packages], archives[packages])
		}
	}
	it.wantBuilds(t, 2)
	if got := it.entries(t); len(got) != 2 {
		t.Errorf("the cache has %v, want two files", got)
	}
}

// The flag comes from the image, not from its old value.
func TestGenerateCpioNoObservabilityHook(t *testing.T) {
	good := testArchive(t, "g", "usr/bin/a")
	it := newInitramfsTest(t)

	// The first run builds the image, the second one uses the cache.
	for range 2 {
		it.cfg.ObservabilityHook = true
		it.run(t, good, good)
		if it.cfg.ObservabilityHook {
			t.Error("ObservabilityHook = true, want false")
		}
	}
	it.wantBuilds(t, 1)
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
	f, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := writeInitramfs(ctx, emptyLayer{}, &archiveFile{f: f}); err != nil {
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
	if err := (&archiveFile{f: f}).Close(); err == nil {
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
			it.wantBuilds(t, 0)
			if !it.cfg.ObservabilityHook {
				t.Error("ObservabilityHook = false, want true")
			}
			if !bytes.Equal(mustRead(t, "prebuilt.cpio"), tt.archive) {
				t.Error("the prebuilt file changed")
			}
			if _, err := os.Lstat(it.dir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("cache directory: %v, want none", err)
			}
		})
	}
}
