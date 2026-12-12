// Copyright 2023 Chainguard, Inc.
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

package build

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apkofs "chainguard.dev/apko/pkg/apk/fs"

	"chainguard.dev/melange/pkg/config"

	"github.com/stretchr/testify/require"
)

func Test_removeSelfProvidedDeps_WithVersionedProvides(t *testing.T) {
	provides := []string{"so:libfoo.so.3=3", "so:libbar.so.2=2"}
	depends := []string{"so:libbaz.so.4", "so:libfoo.so.3"}

	final := removeSelfProvidedDeps(depends, provides)

	require.Equal(t, len(final), 1, "only one depend in the list")
	require.Equal(t, final[0], "so:libbaz.so.4", "remaining depend should be so:libbaz.so.4")
}

func Test_removeSelfProvidedDeps_WithoutVersionedProvides(t *testing.T) {
	provides := []string{"so:libfoo.so.3", "so:libbar.so.2"}
	depends := []string{"so:libbaz.so.4", "so:libfoo.so.3"}

	final := removeSelfProvidedDeps(depends, provides)

	require.Equal(t, len(final), 1, "only one depend in the list")
	require.Equal(t, final[0], "so:libbaz.so.4", "remaining depend should be so:libbaz.so.4")
}

func Test_removeSelfProvidedDeps_WithEmptyProvides(t *testing.T) {
	provides := []string{}
	depends := []string{"so:libbaz.so.4", "so:libfoo.so.3"}

	final := removeSelfProvidedDeps(depends, provides)

	require.Equal(t, len(final), 2, "only two depends in the list")
	require.Equal(t, final[0], "so:libbaz.so.4", "first remaining depend should be so:libbaz.so.4")
	require.Equal(t, final[1], "so:libfoo.so.3", "second remaining depend should be so:libfoo.so.3")
}

func Test_discardedDeps(t *testing.T) {
	discarded := []string{
		"so:ld-linux-x86-64.so.2",
		"so:libc.so.6",
		"so:libcrypto.so.3",
		"so:libfoo.so.1",
		"so:libssl.so.3",
		"so:libvendored.so.2",
		"so-ver:libbar.so.2>=2.0-r1",
		"so-ver:libfoo.so.1>=1.0-r0",
	}
	vendored := []string{"so:libvendored.so.2=2"}
	deps := config.Dependencies{
		// Declared by name: covered. Declared as a package: still listed,
		// since the build can't tell what openssl-3 provides.
		Runtime:  []string{"glibc", "so:libc.so.6", "openssl-3"},
		Provides: []string{"so:libfoo.so.1=1", "so-ver:libfoo.so.1=1.0-r0"},
	}

	// The package's own so-ver: dep is dropped; another keeps its version.
	got := discardedDeps(discarded, vendored, deps)
	want := []string{"so-ver:libbar.so.2>=2.0-r1", "so:ld-linux-x86-64.so.2", "so:libcrypto.so.3", "so:libssl.so.3"}
	require.Equal(t, want, got)

	require.Empty(t, discardedDeps(nil, nil, deps))
}

// GenerateDependencies on a no-depends package keeps Runtime to what the
// recipe declares and writes the rest of what SCA found as `# discarded`
// lines, minus self-provided and declared deps.
func Test_GenerateDependencies_NoDependsDiscarded(t *testing.T) {
	ctx := t.Context()
	pc := &PackageBuild{
		Build: &Build{
			SourceDateEpoch: time.Unix(0, 0),
			WorkspaceDir:    t.TempDir(),
			Configuration:   &config.Configuration{},
		},
		Origin:       &config.Package{Name: "libcap", Version: "2.69"},
		PackageName:  "libcap",
		Arch:         "aarch64",
		Options:      &config.PackageOption{NoDepends: true},
		Dependencies: config.Dependencies{Runtime: []string{"so:libc.so.6"}},
	}
	extractAPK(t, filepath.Join("..", "sca", "testdata", "libcap-2.69-r0.apk"), pc.WorkspaceSubdir())
	pc.Build.WorkspaceDirFS = apkofs.DirFS(ctx, pc.Build.WorkspaceDir)

	require.NoError(t, pc.GenerateDependencies(ctx, &SCABuildInterface{PackageBuild: pc}))
	require.Equal(t, []string{"so:libc.so.6"}, pc.Dependencies.Runtime)
	require.Equal(t, []string{"so:ld-linux-aarch64.so.1"}, pc.Dependencies.Discarded)

	var buf bytes.Buffer
	require.NoError(t, pc.GenerateControlData(&buf))
	require.Contains(t, buf.String(), "depend = so:libc.so.6\n")
	require.Contains(t, buf.String(), "# discarded = so:ld-linux-aarch64.so.1\n")
	require.NotContains(t, buf.String(), "# discarded = so:libc.so.6")
	require.NotContains(t, buf.String(), "# discarded = so:libcap.so.2")
}

// The -source companion is not analysed for dependencies, so it records no
// discarded ones, though it sets no-depends.
func Test_GenerateDependencies_SourceCompanionNoDiscarded(t *testing.T) {
	ctx := t.Context()
	pc := &PackageBuild{
		Build: &Build{
			SourceDateEpoch: time.Unix(0, 0),
			WorkspaceDir:    t.TempDir(),
			Configuration:   &config.Configuration{},
		},
		Origin:          &config.Package{Name: "libcap", Version: "2.69"},
		PackageName:     "libcap",
		Arch:            "aarch64",
		Options:         &config.PackageOption{NoProvides: true, NoDepends: true, NoCommands: true},
		sourceCompanion: true,
	}
	extractAPK(t, filepath.Join("..", "sca", "testdata", "libcap-2.69-r0.apk"), pc.WorkspaceSubdir())
	pc.Build.WorkspaceDirFS = apkofs.DirFS(ctx, pc.Build.WorkspaceDir)

	require.NoError(t, pc.GenerateDependencies(ctx, &SCABuildInterface{PackageBuild: pc}))
	require.Empty(t, pc.Dependencies.Discarded)
}

// extractAPK writes the regular files and symlinks of an apk under dir,
// skipping its control files.
func extractAPK(t *testing.T, apk, dir string) {
	t.Helper()
	f, err := os.Open(apk)
	require.NoError(t, err)
	defer f.Close()
	zr, err := gzip.NewReader(f)
	require.NoError(t, err)
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return
		}
		require.NoError(t, err)
		if strings.HasPrefix(hdr.Name, ".") {
			continue
		}
		dst := filepath.Join(dir, hdr.Name)
		require.NoError(t, os.MkdirAll(filepath.Dir(dst), 0o755))
		switch hdr.Typeflag {
		case tar.TypeReg:
			b, err := io.ReadAll(tr)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(dst, b, hdr.FileInfo().Mode().Perm()))
		case tar.TypeSymlink:
			require.NoError(t, os.Symlink(hdr.Linkname, dst))
		}
	}
}

func Test_GenerateControlData(t *testing.T) {
	pkg := &config.Package{
		Version: "1.2.3",
		Epoch:   4,
	}

	tests := []struct {
		name string
		pb   *PackageBuild
		want string
	}{{
		name: "simple",
		pb: &PackageBuild{
			Build: &Build{
				SourceDateEpoch: time.Unix(0, 0),
				Namespace:       "wolfi",
			},
			Origin:        pkg,
			PackageName:   "glibc",
			Arch:          "aarch64",
			InstalledSize: 666,
			OriginName:    "bigbang",
			Description:   "I'm a unit test",
			URL:           "https://chainguard.dev",
			Commit:        "deadbeef",
			DataHash:      "baadf00d",
		},
		want: `# Generated by melange
pkgname = glibc
pkgver = 1.2.3-r4
arch = aarch64
size = 666
origin = bigbang
pkgdesc = I'm a unit test
url = https://chainguard.dev
commit = deadbeef
maintainer = wolfi
datahash = baadf00d
`,
	}, {
		name: "source date epoch",
		pb: &PackageBuild{
			Build: &Build{
				SourceDateEpoch: time.Unix(12345678, 0),
			},
			Origin:        pkg,
			PackageName:   "glibc",
			Arch:          "aarch64",
			InstalledSize: 666,
			OriginName:    "bigbang",
			Description:   "I'm a unit test",
			URL:           "https://chainguard.dev",
			Commit:        "deadbeef",
			DataHash:      "baadf00d",
		},
		want: `# Generated by melange
pkgname = glibc
pkgver = 1.2.3-r4
arch = aarch64
size = 666
origin = bigbang
pkgdesc = I'm a unit test
url = https://chainguard.dev
commit = deadbeef
builddate = 12345678
datahash = baadf00d
`,
	}, {
		name: "discarded",
		pb: &PackageBuild{
			Build: &Build{
				SourceDateEpoch: time.Unix(0, 0),
			},
			Origin:        pkg,
			PackageName:   "tool",
			Arch:          "x86_64",
			InstalledSize: 666,
			OriginName:    "tool",
			Description:   "I'm a unit test",
			URL:           "https://chainguard.dev",
			Commit:        "deadbeef",
			DataHash:      "baadf00d",
			Dependencies: config.Dependencies{
				Runtime:   []string{"glibc"},
				Vendored:  []string{"so:libbundled.so.1=1"},
				Discarded: []string{"so:libcrypto.so.3", "so:libssl.so.3"},
			},
		},
		want: `# Generated by melange
pkgname = tool
pkgver = 1.2.3-r4
arch = x86_64
size = 666
origin = tool
pkgdesc = I'm a unit test
url = https://chainguard.dev
commit = deadbeef
depend = glibc
# vendored = so:libbundled.so.1=1
# discarded = so:libcrypto.so.3
# discarded = so:libssl.so.3
datahash = baadf00d
`,
	}}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotBuf := bytes.NewBuffer(nil)
			err := test.pb.GenerateControlData(gotBuf)
			if err != nil {
				t.Fatalf("GenerateControlData() = %v", err)
			}
			got := gotBuf.String()
			if test.want != got {
				t.Errorf("GenerateControlData() = %s, wanted %s", got, test.want)
			}
		})
	}
}

// hardlinkPackage lays out a package with usr/bin/tool hard linked as
// usr/bin/alias and usr/lib/tool, usr/lib/libfoo.so.1 hard linked as
// usr/lib/libfoo.so, and an unrelated usr/lib/other. It returns the
// filesystem EmitPackage reads it through, a view of pc.Build.WorkspaceDirFS.
func hardlinkPackage(t *testing.T) (*PackageBuild, apkofs.FullFS) {
	t.Helper()
	pc := &PackageBuild{
		Build: &Build{
			SourceDateEpoch: time.Unix(0, 0),
			WorkspaceDir:    t.TempDir(),
		},
		PackageName: "hardlinks",
	}
	dir := pc.WorkspaceSubdir()
	for _, d := range []string{"usr/bin", "usr/lib"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tool := filepath.Join(dir, "usr/bin/tool")
	if err := os.WriteFile(tool, []byte("tool contents"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{"usr/bin/alias", "usr/lib/tool"} {
		if err := os.Link(tool, filepath.Join(dir, l)); err != nil {
			t.Fatal(err)
		}
	}
	lib := filepath.Join(dir, "usr/lib/libfoo.so.1")
	if err := os.WriteFile(lib, []byte("lib contents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(lib, filepath.Join(dir, "usr/lib/libfoo.so")); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "usr/lib/other")
	if err := os.WriteFile(other, []byte("other contents"), 0o644); err != nil {
		t.Fatal(err)
	}

	pc.Build.WorkspaceDirFS = apkofs.DirFS(t.Context(), pc.Build.WorkspaceDir)
	fsys, err := apkofs.Sub(
		pc.Build.WorkspaceDirFS,
		filepath.Join(melangeOutputDirName, pc.PackageName),
	)
	if err != nil {
		t.Fatal(err)
	}
	return pc, fsys
}

// A file with several hard links is installed once, so it counts once.
func Test_calculateInstalledSize_Hardlinks(t *testing.T) {
	pc, fsys := hardlinkPackage(t)

	want := int64(len("tool contents") + len("lib contents") + len("other contents"))
	for _, d := range []string{".", "usr", "usr/bin", "usr/lib"} {
		fi, err := os.Lstat(filepath.Join(pc.WorkspaceSubdir(), d))
		if err != nil {
			t.Fatal(err)
		}
		want += fi.Size()
	}

	if err := pc.calculateInstalledSize(fsys); err != nil {
		t.Fatal(err)
	}
	if pc.InstalledSize != want {
		t.Errorf("installed size %d, want %d", pc.InstalledSize, want)
	}
}

// Files hard linked in the workspace are written once, with every other path
// to the same inode as a link to the first one in walk order.
func Test_emitDataSection_Hardlinks(t *testing.T) {
	pc, fsys := hardlinkPackage(t)
	got, contents := readDataSection(t, pc, fsys)

	// usr/bin/alias sorts first, so it carries the contents
	regular := map[string]string{
		"usr/bin/alias": "tool contents",
		"usr/lib/other": "other contents",
	}
	for name, want := range regular {
		hdr, ok := got[name]
		if !ok {
			t.Fatalf("%s: missing", name)
		}
		if hdr.Typeflag != tar.TypeReg {
			t.Errorf("%s: type %q, want regular file", name, hdr.Typeflag)
		}
		if contents[name] != want {
			t.Errorf("%s: contents %q, want %q", name, contents[name], want)
		}
	}
	for _, name := range []string{"usr/bin/tool", "usr/lib/tool"} {
		hdr, ok := got[name]
		if !ok {
			t.Fatalf("%s: missing", name)
		}
		if hdr.Typeflag != tar.TypeLink || hdr.Linkname != "usr/bin/alias" || hdr.Size != 0 {
			t.Errorf("%s: type %q linkname %q size %d, want a link to usr/bin/alias with size 0",
				name, hdr.Typeflag, hdr.Linkname, hdr.Size)
		}
	}
}

// readDataSection writes the data section of the package and returns its
// headers and contents by path.
func readDataSection(
	t *testing.T, pc *PackageBuild, fsys apkofs.FullFS,
) (map[string]*tar.Header, map[string]string) {
	t.Helper()
	out, err := os.Create(filepath.Join(t.TempDir(), "data.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if err := pc.emitDataSection(t.Context(), fsys, fsys, nil, nil, out); err != nil {
		t.Fatal(err)
	}

	zr, err := gzip.NewReader(out)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	got := map[string]*tar.Header{}
	contents := map[string]string{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		got[hdr.Name] = hdr
		contents[hdr.Name] = string(body)
	}
	return got, contents
}

// setCapability sets a capability on path in the package the way the build
// does for package.setcap, through the workspace filesystem.
func setCapability(t *testing.T, pc *PackageBuild, path string) []byte {
	t.Helper()
	capability := config.EncodeCapability(1<<13, 1<<13, 0) // cap_net_raw=ep
	name := filepath.Join(melangeOutputDirName, pc.PackageName, path)
	err := pc.Build.WorkspaceDirFS.SetXattr(name, "security.capability", capability)
	if err != nil {
		t.Fatal(err)
	}
	return capability
}

// A path with xattrs is installed as a file of its own, so it counts in full.
func Test_calculateInstalledSize_HardlinksXattrs(t *testing.T) {
	for _, tt := range []struct {
		name  string
		xattr string
		tools int64 // times "tool contents" is counted
	}{
		// usr/bin/alias is the first path of its inode in walk order
		{name: "first path", xattr: "usr/bin/alias", tools: 3},
		{name: "later path", xattr: "usr/lib/tool", tools: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pc, fsys := hardlinkPackage(t)
			setCapability(t, pc, tt.xattr)

			want := tt.tools*int64(len("tool contents")) +
				int64(len("lib contents")+len("other contents"))
			for _, d := range []string{".", "usr", "usr/bin", "usr/lib"} {
				fi, err := os.Lstat(filepath.Join(pc.WorkspaceSubdir(), d))
				if err != nil {
					t.Fatal(err)
				}
				want += fi.Size()
			}

			if err := pc.calculateInstalledSize(fsys); err != nil {
				t.Fatal(err)
			}
			if pc.InstalledSize != want {
				t.Errorf("installed size %d, want %d", pc.InstalledSize, want)
			}
		})
	}
}

// A path with xattrs is never written as a link entry nor used as the target
// of one: apk-tools chowns a link after creating it, and the chown clears
// security.capability on the inode the link shares.
func Test_emitDataSection_HardlinksXattrs(t *testing.T) {
	for _, tt := range []struct {
		name    string
		xattr   string
		regular []string          // paths of usr/bin/tool's inode with contents
		links   map[string]string // link entry to target
	}{{
		name:    "first path",
		xattr:   "usr/bin/alias",
		regular: []string{"usr/bin/alias", "usr/bin/tool", "usr/lib/tool"},
		links:   map[string]string{"usr/lib/libfoo.so.1": "usr/lib/libfoo.so"},
	}, {
		name:    "later path",
		xattr:   "usr/lib/tool",
		regular: []string{"usr/bin/alias", "usr/lib/tool"},
		links: map[string]string{
			"usr/bin/tool":        "usr/bin/alias",
			"usr/lib/libfoo.so.1": "usr/lib/libfoo.so",
		},
	}} {
		t.Run(tt.name, func(t *testing.T) {
			pc, fsys := hardlinkPackage(t)
			capability := setCapability(t, pc, tt.xattr)
			got, contents := readDataSection(t, pc, fsys)

			for _, name := range tt.regular {
				hdr, ok := got[name]
				if !ok {
					t.Fatalf("%s: missing", name)
				}
				if hdr.Typeflag != tar.TypeReg || contents[name] != "tool contents" {
					t.Errorf("%s: type %q contents %q, want a regular file with %q",
						name, hdr.Typeflag, contents[name], "tool contents")
				}
				xattr, ok := hdr.PAXRecords["SCHILY.xattr.security.capability"]
				if name == tt.xattr && (!ok || xattr != string(capability)) {
					t.Errorf("%s: capability %q, want %q", name, xattr, capability)
				}
				if name != tt.xattr && ok {
					t.Errorf("%s: capability %q, want none", name, xattr)
				}
			}
			for name, target := range tt.links {
				hdr, ok := got[name]
				if !ok {
					t.Fatalf("%s: missing", name)
				}
				if hdr.Typeflag != tar.TypeLink || hdr.Linkname != target {
					t.Errorf("%s: type %q linkname %q, want a link to %s",
						name, hdr.Typeflag, hdr.Linkname, target)
				}
			}
		})
	}
}
