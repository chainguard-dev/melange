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

//go:build linux

package container

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	apko_types "chainguard.dev/apko/pkg/build/types"
	"golang.org/x/sys/unix"
)

const testXattr = "user.test"

type tarEntry struct {
	hdr  tar.Header
	body string
}

func dirEntry(name string, mode int64) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: mode}}
}

func fileEntry(name, body string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}, body: body}
}

func symlinkEntry(name, target string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777}}
}

func hardlinkEntry(name, target string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeLink, Linkname: target, Mode: 0o644}}
}

func withXattr(e tarEntry, name string) tarEntry {
	e.hdr.Format = tar.FormatPAX
	e.hdr.PAXRecords = map[string]string{"SCHILY.xattr." + name: "v"}
	return e
}

// xattrSupported reports whether dir's filesystem accepts user.* xattrs.
func xattrSupported(t *testing.T, dir string) bool {
	t.Helper()
	probe := filepath.Join(dir, "xattr-probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(probe)
	return unix.Setxattr(probe, testXattr, []byte("v"), 0) == nil
}

func buildTar(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		if err := tw.WriteHeader(&e.hdr); err != nil {
			t.Fatalf("writing header %s: %v", e.hdr.Name, err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatalf("writing body %s: %v", e.hdr.Name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("closing tar: %v", err)
	}
	return buf.Bytes()
}

// snapshot records the mode, link count, content and test xattr of every
// entry under dir. A hardlink to an entry from anywhere raises its link count.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return err
		}
		var content []byte
		if fi.Mode().IsRegular() {
			if content, err = os.ReadFile(path); err != nil {
				return err
			}
		}
		attr := make([]byte, 64)
		n, err := unix.Lgetxattr(path, testXattr, attr)
		if err != nil {
			n = 0
		}
		out[path] = fmt.Sprintf("mode=%v nlink=%d content=%q xattr=%q",
			fi.Mode(), fi.Sys().(*syscall.Stat_t).Nlink, content, attr[:n])
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", dir, err)
	}
	return out
}

// TestBubblewrapLoadImageResolvesLinksInGuest verifies that symlinks and
// hardlinks in a layer resolve inside the guest root while LoadImage extracts
// it on the host: no entry may create, change or link a file outside it.
func TestBubblewrapLoadImageResolvesLinksInGuest(t *testing.T) {
	base := t.TempDir()
	// The outside dirs and the guest share a filesystem, so a hardlink between
	// them cannot fail with EXDEV.
	t.Setenv("TMPDIR", base)
	toHostRoot := strings.Repeat("../", 64)

	tests := []struct {
		name    string
		entries func(outside string) []tarEntry
		// loads marks cases that extract without error and must leave the
		// outside dir unchanged; the others must fail.
		loads     bool
		needXattr bool
	}{{
		name: "relative symlink out of the root, then a file with its name",
		entries: func(o string) []tarEntry {
			return []tarEntry{
				symlinkEntry("rel", toHostRoot+strings.TrimPrefix(filepath.Join(o, "marker"), "/")),
				fileEntry("rel", "changed"),
			}
		},
	}, {
		name: "absolute symlink, then a file with its name",
		entries: func(o string) []tarEntry {
			return []tarEntry{
				symlinkEntry("link", filepath.Join(o, "marker")),
				fileEntry("link", "changed"),
			}
		},
	}, {
		name: "absolute hardlink target",
		entries: func(o string) []tarEntry {
			return []tarEntry{hardlinkEntry("ctl", filepath.Join(o, "marker"))}
		},
	}, {
		name: "absolute symlink to a dir, then a file under it",
		entries: func(o string) []tarEntry {
			return []tarEntry{
				symlinkEntry("dir", o),
				fileEntry("dir/file", "new"),
			}
		},
	}, {
		name: "hardlink through a symlink to /",
		entries: func(o string) []tarEntry {
			return []tarEntry{
				symlinkEntry("x", "/"),
				dirEntry("etc/", 0o755),
				fileEntry("etc/target", "t"),
				dirEntry("z/", 0o755),
				hardlinkEntry("z/link", "x/"+strings.TrimPrefix(filepath.Join(o, "marker"), "/")),
			}
		},
	}, {
		name: "hardlink through an absolute symlink to a dir",
		entries: func(o string) []tarEntry {
			return []tarEntry{
				symlinkEntry("x", o),
				dirEntry("z/", 0o755),
				hardlinkEntry("z/link", "x/marker"),
			}
		},
	}, {
		name: "hardlink through a symlink, then a file with its name",
		entries: func(o string) []tarEntry {
			return []tarEntry{
				symlinkEntry("s", o),
				hardlinkEntry("h", "s/marker"),
				fileEntry("h", "changed"),
			}
		},
	}, {
		name: "directory through an absolute symlink",
		entries: func(o string) []tarEntry {
			return []tarEntry{
				symlinkEntry("d", o),
				dirEntry("d/sub/", 0o1777),
			}
		},
	}, {
		name: "xattr on an absolute symlink",
		entries: func(o string) []tarEntry {
			return []tarEntry{withXattr(symlinkEntry("s", filepath.Join(o, "marker")), testXattr)}
		},
		loads: true, needXattr: true,
	}, {
		name: "xattr on a hardlink to an absolute symlink",
		entries: func(o string) []tarEntry {
			return []tarEntry{
				symlinkEntry("s", filepath.Join(o, "marker")),
				withXattr(hardlinkEntry("h", "s"), testXattr),
			}
		},
		loads: true, needXattr: true,
	}, {
		// filepath.Join cleans x/.. away before resolving x, so a path-based
		// xattr call would land on abs/file, through the absolute symlink.
		name: "xattr on a file whose name goes through a symlink and ..",
		entries: func(o string) []tarEntry {
			return []tarEntry{
				dirEntry("d1/", 0o755), dirEntry("d1/d2/", 0o755), dirEntry("d1/abs/", 0o755),
				symlinkEntry("x", "d1/d2"),
				symlinkEntry("abs", o),
				withXattr(fileEntry("x/../abs/file", "inside"), testXattr),
			}
		},
		loads: true, needXattr: true,
	}, {
		// The dir entry builds, inside the guest, the path a cleaned and
		// re-rooted name would land on, so only a rejected name fails the load.
		name: "file named with ../ out of the root",
		entries: func(o string) []tarEntry {
			return []tarEntry{
				dirEntry(strings.TrimPrefix(o, "/")+"/", 0o755),
				fileEntry(toHostRoot+strings.TrimPrefix(filepath.Join(o, "marker"), "/"), "changed"),
			}
		},
	}, {
		name: "file named with an absolute path",
		entries: func(o string) []tarEntry {
			return []tarEntry{
				dirEntry(strings.TrimPrefix(o, "/")+"/", 0o755),
				fileEntry(filepath.Join(o, "marker"), "changed"),
			}
		},
	}}
	hasXattr := xattrSupported(t, base)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.needXattr && !hasXattr {
				t.Skip("filesystem does not support user.* xattrs")
			}
			parent, err := os.MkdirTemp(base, "case")
			if err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(parent, "outside")
			if err := os.Mkdir(outside, 0o755); err != nil {
				t.Fatal(err)
			}
			// A write or xattr call can only reach an entry that exists, so
			// the outside dir holds a file for each to hit.
			for _, name := range []string{"marker", "file"} {
				if err := os.WriteFile(filepath.Join(outside, name), []byte("original"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			before := snapshot(t, outside)
			loader := &bubblewrapOCILoader{}
			ref, err := loader.LoadImage(t.Context(), tarLayer{tarball: buildTar(t, tt.entries(outside))}, apko_types.ParseArchitecture("amd64"), nil)
			if ref != "" {
				t.Cleanup(func() { _ = (&bubblewrapOCILoader{}).RemoveImage(t.Context(), ref) })
			} else {
				t.Cleanup(func() { _ = os.RemoveAll(loader.guestDir) })
			}
			if tt.loads {
				if err != nil {
					t.Errorf("LoadImage: %v", err)
				}
			} else if err == nil {
				t.Errorf("LoadImage succeeded, want an error")
			}
			after := snapshot(t, outside)
			for path, want := range before {
				if got := after[path]; got != want {
					t.Errorf("%s changed:\n got  %s\n want %s", path, got, want)
				}
			}
			for path := range after {
				if _, ok := before[path]; !ok {
					t.Errorf("%s was created outside the guest root", path)
				}
			}
		})
	}
}

// TestBubblewrapLoadImageExtractsLinks verifies that a normal layer extracts
// with its modes, symlink targets and hardlinks intact.
func TestBubblewrapLoadImageExtractsLinks(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())

	entries := []tarEntry{
		dirEntry("bin/", 0o755),
		dirEntry("tmp/", 0o1777),
		dirEntry("usr/", 0o755),
		dirEntry("usr/bin/", 0o755),
		dirEntry("usr/lib/", 0o755),
		fileEntry("bin/busybox", "busybox"),
		symlinkEntry("bin/sh", "/bin/busybox"),
		fileEntry("usr/lib/libfoo.so.1", "libfoo"),
		symlinkEntry("usr/lib/libfoo.so", "libfoo.so.1"),
		symlinkEntry("lib", "usr/lib"),
		fileEntry("usr/bin/a", "a"),
		hardlinkEntry("usr/bin/b", "usr/bin/a"),
		hardlinkEntry("lib2", "lib/libfoo.so.1"),
		// The name resolves through x before .., to d1/dotdot.
		dirEntry("d1/", 0o755),
		dirEntry("d1/d2/", 0o755),
		symlinkEntry("x", "d1/d2"),
		fileEntry("x/../dotdot", "y"),
		// Nothing goes through the link, so its target stays as written.
		symlinkEntry("up", "../../outside/marker"),
	}

	ref, err := (&bubblewrapOCILoader{}).LoadImage(t.Context(), tarLayer{tarball: buildTar(t, entries)}, apko_types.ParseArchitecture("amd64"), nil)
	if err != nil {
		t.Fatalf("LoadImage: %v", err)
	}
	t.Cleanup(func() { _ = (&bubblewrapOCILoader{}).RemoveImage(t.Context(), ref) })
	in := func(p string) string { return filepath.Join(ref, p) }

	fi, err := os.Stat(in("tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode() & (fs.ModePerm | fs.ModeSticky); got != 0o777|fs.ModeSticky {
		t.Errorf("tmp mode = %v, want sticky 0777", got)
	}
	for link, want := range map[string]string{
		"bin/sh":            "/bin/busybox",
		"usr/lib/libfoo.so": "libfoo.so.1",
		"lib":               "usr/lib",
		"up":                "../../outside/marker",
	} {
		if got, err := os.Readlink(in(link)); err != nil || got != want {
			t.Errorf("Readlink(%s) = %q, %v; want %q", link, got, err, want)
		}
	}
	if got, err := os.ReadFile(in("lib/libfoo.so.1")); err != nil || string(got) != "libfoo" {
		t.Errorf("reading lib/libfoo.so.1 = %q, %v", got, err)
	}
	for a, b := range map[string]string{"usr/bin/a": "usr/bin/b", "usr/lib/libfoo.so.1": "lib2"} {
		fa, errA := os.Lstat(in(a))
		fb, errB := os.Lstat(in(b))
		if err := errors.Join(errA, errB); err != nil {
			t.Errorf("stat %s, %s: %v", a, b, err)
			continue
		}
		if !os.SameFile(fa, fb) {
			t.Errorf("%s and %s are not the same file", a, b)
		}
	}
	if got, err := os.ReadFile(in("d1/dotdot")); err != nil || string(got) != "y" {
		t.Errorf("reading d1/dotdot = %q, %v; want %q", got, err, "y")
	}
	if _, err := os.Lstat(in("dotdot")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("dotdot extracted at the lexical path: %v", err)
	}
}

// TestBubblewrapLoadImageSetsFileXattrs verifies that xattrs land on regular
// files and are dropped from the link entries that name them.
func TestBubblewrapLoadImageSetsFileXattrs(t *testing.T) {
	base := t.TempDir()
	t.Setenv("TMPDIR", base)
	if !xattrSupported(t, base) {
		t.Skip("filesystem does not support user.* xattrs")
	}
	entries := []tarEntry{
		withXattr(fileEntry("attr", "x"), testXattr),
		dirEntry("d1/", 0o755), dirEntry("d1/d2/", 0o755),
		symlinkEntry("x", "d1/d2"),
		// The name resolves through x before .., to d1/dotdot.
		withXattr(fileEntry("x/../dotdot", "y"), testXattr),
		withXattr(hardlinkEntry("attrlink", "attr"), "user.link"),
		withXattr(symlinkEntry("attrsym", "attr"), "user.sym"),
	}
	ref, err := (&bubblewrapOCILoader{}).LoadImage(t.Context(), tarLayer{tarball: buildTar(t, entries)}, apko_types.ParseArchitecture("amd64"), nil)
	if err != nil {
		t.Fatalf("LoadImage: %v", err)
	}
	t.Cleanup(func() { _ = (&bubblewrapOCILoader{}).RemoveImage(t.Context(), ref) })
	in := func(p string) string { return filepath.Join(ref, p) }
	for _, p := range []string{"attr", "d1/dotdot"} {
		buf := make([]byte, 8)
		n, err := unix.Getxattr(in(p), testXattr, buf)
		if err != nil || string(buf[:max(n, 0)]) != "v" {
			t.Errorf("%s on %s = %q, %v; want \"v\"", testXattr, p, buf[:max(n, 0)], err)
		}
	}
	for _, name := range []string{"user.link", "user.sym"} {
		if _, err := unix.Getxattr(in("attr"), name, make([]byte, 8)); !errors.Is(err, unix.ENODATA) {
			t.Errorf("%s on attr: err = %v, want ENODATA", name, err)
		}
	}
}

func TestBubblewrapLoadImageReplacesDuplicateFile(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	entries := []tarEntry{fileEntry("dup", "first, longer content"), fileEntry("dup", "second")}
	ref, err := (&bubblewrapOCILoader{}).LoadImage(t.Context(), tarLayer{tarball: buildTar(t, entries)}, apko_types.ParseArchitecture("amd64"), nil)
	if err != nil {
		t.Fatalf("LoadImage: %v", err)
	}
	t.Cleanup(func() { _ = (&bubblewrapOCILoader{}).RemoveImage(t.Context(), ref) })
	if got, err := os.ReadFile(filepath.Join(ref, "dup")); err != nil || string(got) != "second" {
		t.Errorf("dup = %q, %v; want %q", got, err, "second")
	}
}
